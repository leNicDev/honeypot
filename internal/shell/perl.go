package shell

import (
	"fmt"
	"hash/fnv"
	"io"
	"maps"
	"math"
	"math/rand/v2"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"honeypot/internal/vfs"
)

// An interpreter for Perl scripts. As in Python, a script that needs more than
// is imitated ends without a word. Files, sockets and processes are those of
// the Python interpreter.

// A value is nil, an int64, a float64, a string or a reference, which is a
// pointer to one of these types.
type (
	plScalar struct {
		v     any
		pos   int // of the last match with /g, plus one
		bless string
	}
	plArray struct {
		items []*plScalar
		bless string
	}
	plHash struct {
		vals  map[string]*plScalar
		bless string
		each  []string
	}
	plCode struct {
		name   string
		body   []*plNode
		scope  *plScope
		pack   string
		native func(args []*plScalar, want bool) []any
		bless  string
	}
	plRegex struct {
		text string // with its flags
		re   *btExpr
	}
	plHandle struct {
		name    string
		fd      *pyFD
		buffer  []byte
		ended   bool
		line    int64
		std     int // 1 for output, 2 for errors
		target  *plScalar
		command []string // that gets what is written
		dir     []string
		socket  *pyObject
		status  int
	}
	plScope struct {
		vars  map[string]any // with their sigils
		outer *plScope
	}
	plErrno int
	// plDie is the panic of die.
	plDie  struct{ v any }
	plFlow struct {
		kind  byte // n(ext), l(ast), r(eturn), or 0
		label string
	}
	plJump struct{ plFlow }
)

type perl struct {
	c       *call
	p       *python
	file    string
	args    []string
	scalars map[string]*plScalar
	arrays  map[string]*plArray
	hashes  map[string]*plHash
	subs    map[string]*plCode
	handles map[string]*plHandle
	scope   *plScope
	stack   []*plScope // of the callers
	callers []plCaller
	pack    string
	line    int
	locals  []func()
	ends    []*plNode
	subject string // of the last match
	matched []int
	names   []string
	result  []any // of return
	want    bool  // a list
	depth   int
	random  *rand.Rand
	seed    uint64
	last    *plHandle // that was read
	regexps map[string]*plRegex
	parser  *plParser
	inPlace *string
	output  *plHandle
	argv    *plHandle
	loaded  map[string]bool
	warn    bool
	loop    bool // for -n and -p
	strict  *plStrict
	option  bool // while a module that is named as an option is loaded
	void    bool // nobody wants what the next function returns
	tested  string
}

type plCaller struct {
	pack string
	line int
	sub  string
	void bool
}

const maxPlDepth = 1500

var plFlowNone = plFlow{}

func (p *perl) scalarVar(name string) *plScalar {
	s := p.scalars[name]
	if s == nil {
		p.p.alloc(128)
		s = &plScalar{}
		p.scalars[name] = s
	}
	return s
}

func (p *perl) arrayVar(name string) *plArray {
	a := p.arrays[name]
	if a == nil {
		p.p.alloc(128)
		a = &plArray{}
		p.arrays[name] = a
	}
	return a
}

func (p *perl) hashVar(name string) *plHash {
	h := p.hashes[name]
	if h == nil {
		p.p.alloc(128)
		h = &plHash{vals: map[string]*plScalar{}}
		p.hashes[name] = h
	}
	return h
}

func (p *perl) lexical(name string) any {
	for s := p.scope; s != nil; s = s.outer {
		if v, ok := s.vars[name]; ok {
			return v
		}
	}
	return nil
}

func (s *plScope) declare(name string, v any) {
	if s.vars == nil {
		s.vars = map[string]any{}
	}
	s.vars[name] = v
}

// global returns the full name of a variable of a package.
func (p *perl) global(name string) string {
	if p.pack == "main" || strings.Contains(name, "::") || !isLetter(name[0]) || slices.Contains([]string{"ENV", "ARGV", "INC", "STDIN", "STDOUT", "STDERR"}, name) || len(name) == 1 && (name == "a" || name == "b") {
		return name
	}
	return p.pack + "::" + name
}

// Conversions.

func plNumber(s string) any {
	s = strings.TrimLeft(s, " \t\n\r")
	i := 0
	if i < len(s) && (s[i] == '-' || s[i] == '+') {
		i++
	}
	if rest := strings.ToLower(s[i:]); strings.HasPrefix(rest, "inf") || strings.HasPrefix(rest, "nan") {
		f, _ := strconv.ParseFloat(s[:i+3], 64)
		return f
	}
	digits := i
	for i < len(s) && s[i] >= '0' && s[i] <= '9' {
		i++
	}
	whole := true
	if i < len(s) && s[i] == '.' {
		whole = false
		for i++; i < len(s) && s[i] >= '0' && s[i] <= '9'; i++ {
		}
	}
	if i > digits && i < len(s) && s[i]|32 == 'e' {
		j := i + 1
		if j < len(s) && (s[j] == '-' || s[j] == '+') {
			j++
		}
		if j < len(s) && s[j] >= '0' && s[j] <= '9' {
			for i, whole = j, false; i < len(s) && s[i] >= '0' && s[i] <= '9'; i++ {
			}
		}
	}
	if whole {
		if n, err := strconv.ParseInt(strings.TrimPrefix(s[:i], "+"), 10, 64); err == nil {
			return n
		}
	}
	f, _ := strconv.ParseFloat(s[:i], 64)
	return f
}

// num returns an int64 or a float64.
func (p *perl) num(v any) any {
	switch v := v.(type) {
	case nil:
		return int64(0)
	case int64, float64:
		return v
	case string:
		return plNumber(v)
	case plErrno:
		return int64(v)
	}
	if f, ok := p.overload(v, "0+", `""`); ok {
		return p.num(f)
	}
	n, _ := strconv.ParseInt(pyAddress(v)[2:], 16, 64)
	return n
}

func (p *perl) float(v any) float64 {
	switch v := p.num(v).(type) {
	case int64:
		return float64(v)
	case float64:
		return v
	}
	return 0
}

func (p *perl) integer(v any) int64 {
	switch v := p.num(v).(type) {
	case int64:
		return v
	case float64:
		if v >= math.MaxInt64 {
			return math.MaxInt64
		} else if v <= math.MinInt64 || v != v {
			return math.MinInt64
		}
		return int64(v)
	}
	return 0
}

func plFloat(f float64) string {
	switch {
	case math.IsInf(f, 1):
		return "Inf"
	case math.IsInf(f, -1):
		return "-Inf"
	case f != f:
		return "NaN"
	case f == math.Trunc(f) && math.Abs(f) < 1e15:
		return strconv.FormatFloat(f, 'f', 0, 64)
	}
	s := strconv.FormatFloat(f, 'g', 15, 64)
	mantissa, exponent, ok := strings.Cut(s, "e")
	if strings.Contains(mantissa, ".") {
		mantissa = strings.TrimRight(strings.TrimRight(mantissa, "0"), ".")
	}
	if !ok {
		return mantissa
	}
	if e, _ := strconv.Atoi(exponent); e >= -4 && e < 0 {
		return strings.TrimRight(strconv.FormatFloat(f, 'f', 15-e, 64), "0")
	}
	return mantissa + "e" + exponent
}

func plBless(v any) string {
	switch v := v.(type) {
	case *plScalar:
		return v.bless
	case *plArray:
		return v.bless
	case *plHash:
		return v.bless
	case *plCode:
		return v.bless
	case *plRegex:
		return "Regexp"
	case *plHandle:
		return map[bool]string{true: "IO::Socket::INET", false: ""}[v.socket != nil]
	}
	return ""
}

func plRefType(v any) string {
	switch v := v.(type) {
	case *plScalar:
		switch v.v.(type) {
		case *plScalar, *plArray, *plHash, *plCode:
			return "REF"
		}
		return "SCALAR"
	case *plArray:
		return "ARRAY"
	case *plHash:
		return "HASH"
	case *plCode:
		return "CODE"
	case *plRegex:
		return "Regexp"
	case *plHandle:
		return "GLOB"
	}
	return ""
}

func (p *perl) str(v any) string {
	switch v := v.(type) {
	case nil:
		return ""
	case string:
		return v
	case int64:
		return strconv.FormatInt(v, 10)
	case float64:
		return plFloat(v)
	case plErrno:
		if v == 0 {
			return ""
		}
		return pyErrorText(int(v))
	case *plRegex:
		return v.text
	case *plHandle:
		if v.std > 0 || v.name == "STDIN" {
			return "GLOB(" + pyAddress(v) + ")"
		}
	}
	if s, ok := p.overload(v, `""`); ok {
		return p.str(s)
	}
	text := plRefType(v) + "(" + strings.Replace(pyAddress(v), "0x7f", "0x5", 1) + ")"
	if class := plBless(v); class != "" {
		text = class + "=" + text
	}
	return text
}

// overload looks for an operator of a class.
func (p *perl) overload(v any, operators ...string) (any, bool) {
	class := plBless(v)
	if class == "" {
		return nil, false
	}
	for _, class := range p.line2classes(class) {
		table := p.hashes[class+"::  overload"]
		if table == nil {
			continue
		}
		for _, op := range operators {
			if f := table.vals[op]; f != nil {
				if code, ok := f.v.(*plCode); ok {
					return p.first(p.callSub(code, []*plScalar{{v: v}, {}, {}}, false)), true
				}
			}
		}
	}
	return nil, false
}

func (p *perl) truth(v any) bool {
	switch v := v.(type) {
	case nil:
		return false
	case string:
		return v != "" && v != "0"
	case int64:
		return v != 0
	case float64:
		return v != 0
	case plErrno:
		return v != 0
	}
	if b, ok := p.overload(v, "bool", `""`); ok {
		return p.truth(b)
	}
	return true
}

func plBool(b bool) any {
	if b {
		return int64(1)
	}
	return ""
}

func (p *perl) first(list []any) any {
	if len(list) == 0 {
		return nil
	}
	return list[len(list)-1]
}

// Errors.

func (p *perl) where() string {
	if p.line == 0 {
		return ".\n"
	}
	s := " at " + p.file + " line " + itoa(p.line)
	if h := p.last; h != nil && h.line > 0 {
		s += ", <" + h.name + "> " + map[bool]string{true: "line", false: "chunk"}[p.str(p.scalarVar("/").v) == "\n"] + " " + strconv.FormatInt(h.line, 10)
	}
	return s + ".\n"
}

func (p *perl) die(format string, args ...any) {
	panic(&plDie{fmt.Sprintf(format, args...) + p.where()})
}

func (p *perl) unsupported(what string) { panic(pyUnsupported{"perl: " + what}) }

// try runs a system call and reports whether it worked, leaving $!.
func (p *perl) try(f func()) (ok bool) {
	defer func() {
		if e := recover(); e != nil {
			raised, isRaise := e.(*pyRaise)
			if !isRaise {
				panic(e)
			}
			if !raised.value.class.isA(pyExceptions["OSError"]) {
				panic(e)
			}
			number := 5
			if n, ok := raised.value.attrs["errno"].(interface{ Int64() int64 }); ok {
				number = int(n.Int64())
			} else if args, ok := raised.value.attrs["args"].(pyTuple); ok && len(args) > 1 {
				if n, ok := args[0].(interface{ Int64() int64 }); ok {
					number = int(n.Int64())
				}
			} else if raised.value.class.name == "TimeoutError" {
				number = 110
			}
			p.scalarVar("!").v = plErrno(number)
			ok = false
		}
	}()
	f()
	return true
}

// os calls a function of Python's module os.
func (p *perl) os(name string, args ...any) (v any, ok bool) {
	ok = p.try(func() { v = p.p.call(p.p.importModule("os").attrs[name], args, nil) })
	return v, ok
}

// Memory. See python.collect.

func (p *perl) collect() {
	seen := map[any]bool{}
	size := p.p.held
	for _, s := range append(p.stack, p.scope) {
		size += p.scopeSize(s, seen)
	}
	for _, s := range p.scalars {
		size += p.size(s, seen, 0)
	}
	for _, a := range p.arrays {
		size += p.size(a, seen, 0)
	}
	for _, h := range p.hashes {
		size += p.size(h, seen, 0)
	}
	for _, f := range p.subs {
		size += p.size(f, seen, 0)
	}
	p.c.usage.python.Add(size - p.p.memory)
	p.p.memory = size
	if p.c.scriptsFull() {
		p.p.raise("MemoryError", "")
	}
}

func (p *perl) scopeSize(s *plScope, seen map[any]bool) int64 {
	size := int64(0)
	for ; s != nil && !seen[s]; s = s.outer {
		seen[s] = true
		size += 64
		for _, v := range s.vars {
			size += 64 + p.size(v, seen, 0)
		}
	}
	return size
}

func (p *perl) size(v any, seen map[any]bool, depth int) int64 {
	if p.p.tick(); depth > maxPyNested {
		p.p.raise("MemoryError", "")
	}
	switch v := v.(type) {
	case string:
		return int64(len(v))
	case *plScalar, *plArray, *plHash, *plCode:
		if seen[v] {
			return 0
		}
		seen[v] = true
	}
	size := int64(64)
	switch v := v.(type) {
	case *plScalar:
		if v != nil {
			size += p.size(v.v, seen, depth+1)
		}
	case *plArray:
		for _, item := range v.items {
			size += 16 + p.size(item, seen, depth+1)
		}
	case *plHash:
		for key, item := range v.vals {
			size += 64 + int64(len(key)) + p.size(item, seen, depth+1)
		}
	case *plCode:
		size += p.scopeSize(v.scope, seen)
	case *plHandle:
		size += int64(len(v.buffer))
	}
	return size
}

// Statements.

func (p *perl) block(body []*plNode) (flow plFlow) {
	scope, locals, pack := p.scope, len(p.locals), p.pack
	p.scope = &plScope{outer: scope}
	defer p.leave(scope, locals, pack)
	return p.statements(body)
}

func (p *perl) leave(scope *plScope, locals int, pack string) {
	for len(p.locals) > locals {
		undo := p.locals[len(p.locals)-1]
		p.locals = p.locals[:len(p.locals)-1]
		undo()
	}
	p.scope, p.pack = scope, pack
}

func (p *perl) statements(body []*plNode) plFlow {
	host := p.p
	held, start, entered := host.held, host.start, host.total
	host.held += host.total - host.start
	defer func() { host.held, host.start = held, start+host.total-entered }()
	for _, n := range body {
		host.start = host.total
		if p.c.scriptsFull() {
			p.collect()
		}
		if flow := p.exec(n); flow != plFlowNone {
			return flow
		}
	}
	return plFlowNone
}

// repeats reports whether a loop goes on, and what it hands to its parent.
func (n *plNode) repeats(flow plFlow) (more bool, out plFlow) {
	if flow == plFlowNone {
		return true, flow
	}
	if flow.kind != 'r' && (flow.label == "" || flow.label == n.label) {
		return flow.kind == 'n', plFlowNone
	}
	return false, flow
}

func (p *perl) execute(n *plNode) plFlow {
	p.p.tick()
	p.line = n.line
	switch n.op {
	case "if":
		if p.truth(p.scalar(n.list[0])) {
			if n.value != nil {
				return p.exec(n.body[0])
			}
			return p.block(n.body)
		}
		if n.other != nil {
			return p.block(n.other)
		}
	case "&&":
		if p.truth(p.scalar(n.list[0])) {
			return p.exec(n.list[1])
		}
	case "||", "//":
		if v := p.scalar(n.list[0]); n.op == "||" && !p.truth(v) || n.op == "//" && v == nil {
			return p.exec(n.list[1])
		}
	case "?":
		if p.truth(p.scalar(n.list[0])) {
			return p.exec(n.list[1])
		}
		return p.exec(n.list[2])
	case "do":
		return p.block(n.body)
	case "list":
		if len(n.list) > 0 && n.value == "()" {
			for _, item := range n.list {
				if flow := p.exec(item); flow != plFlowNone {
					return flow
				}
			}
			return plFlowNone
		}
		p.values(n)
	case "block":
		_, flow := n.repeats(p.block(n.body))
		return flow
	case "while", "for", "dowhile":
		return p.whileLoop(n)
	case "foreach":
		return p.foreach(n)
	case "next", "last":
		return plFlow{n.op[0], n.label}
	case "return":
		p.result = nil
		if len(n.list) > 0 {
			p.result = p.wanted(n.list[0], p.want)
		} else if !p.want {
			p.result = []any{nil}
		}
		return plFlow{kind: 'r'}
	case "sub":
		if n.name == "" {
			break
		}
		if code := p.subs[n.name]; code == nil || len(code.body) != len(n.body) || len(n.body) > 0 && code.body[0] != n.body[0] {
			p.define(n)
		}
		p.subs[n.name].scope = p.scope
	case "package":
		if n.value == "block" {
			before := p.pack
			p.pack = n.name
			flow := p.block(n.body)
			p.pack = before
			return flow
		}
		p.pack = n.name
	case "use":
		p.use(n)
	case "no", "END":
	default:
		p.void = n.op == "user" || n.op == "callref"
		p.wanted(n, false)
		p.void = false
	}
	return plFlowNone
}

func (p *perl) define(n *plNode) {
	pack, _, _ := cutLast(n.name, "::")
	p.subs[n.name] = &plCode{name: n.name, body: n.body, pack: pack, scope: p.scope}
}

func cutLast(s, by string) (before, after string, ok bool) {
	i := strings.LastIndex(s, by)
	if i < 0 {
		return s, "", false
	}
	return s[:i], s[i+len(by):], true
}

func (p *perl) whileLoop(n *plNode) plFlow {
	scope, locals, pack := p.scope, len(p.locals), p.pack
	p.scope = &plScope{outer: scope}
	defer p.leave(scope, locals, pack)
	cond := func() bool { return n.list[0] == nil || p.truth(p.scalar(n.list[0])) }
	switch n.op {
	case "for":
		if n.list[0] != nil {
			p.wanted(n.list[0], false)
		}
		cond = func() bool { return n.list[1] == nil || p.truth(p.scalar(n.list[1])) }
	case "dowhile":
		for {
			if flow := p.block(n.body); flow != plFlowNone {
				return flow
			}
			if p.p.tick(); !cond() {
				return plFlowNone
			}
		}
	}
	for cond() {
		p.p.tick()
		if more, flow := n.repeats(p.block(n.body)); !more {
			return flow
		}
		if n.other != nil {
			p.block(n.other)
		}
		if n.op == "for" && n.list[2] != nil {
			p.wanted(n.list[2], false)
		}
		p.line = n.line
	}
	return plFlowNone
}

func (p *perl) foreach(n *plNode) plFlow {
	target := n.list[0]
	items := p.aliases(n.list[1])
	scope, locals, pack := p.scope, len(p.locals), p.pack
	p.scope = &plScope{outer: scope}
	defer p.leave(scope, locals, pack)
	var put func(s *plScalar)
	if target.op == "my" {
		put = func(s *plScalar) { p.scope.declare("$"+target.list[0].name, s) }
	} else if p.lexical("$"+target.name) != nil {
		put = func(s *plScalar) { p.scope.declare("$"+target.name, s) }
	} else {
		name := p.global(target.name)
		before := p.scalarVar(name)
		defer func() { p.scalars[name] = before }()
		put = func(s *plScalar) { p.scalars[name] = s }
	}
	outer := p.scope
	for _, item := range items {
		p.scope = &plScope{outer: outer}
		put(item)
		more, flow := n.repeats(p.block(n.body))
		p.scope = outer
		if !more {
			return flow
		}
	}
	return plFlowNone
}

// last statement values

// body runs a function or an eval, whose last statement gives its value.
func (p *perl) body(body []*plNode, want bool) []any {
	outer := p.want
	p.want = want
	defer func() { p.want = outer }()
	if len(body) == 0 {
		return nil
	}
	flow := p.statements(body[:len(body)-1])
	if flow == plFlowNone {
		var v []any
		if v, flow = p.final(body[len(body)-1], want); flow == plFlowNone {
			return v
		}
	}
	if flow.kind == 'r' {
		v := p.result
		p.result = nil
		return v
	}
	panic(plJump{flow})
}

func (p *perl) final(n *plNode, want bool) (v []any, flow plFlow) {
	p.line = n.line
	inner := func(body []*plNode) ([]any, plFlow) {
		if len(body) == 0 {
			return nil, plFlowNone
		}
		scope, locals, pack := p.scope, len(p.locals), p.pack
		p.scope = &plScope{outer: scope}
		defer p.leave(scope, locals, pack)
		if flow := p.statements(body[:len(body)-1]); flow != plFlowNone {
			return nil, flow
		}
		return p.final(body[len(body)-1], want)
	}
	switch n.op {
	case "if":
		cond := p.scalar(n.list[0])
		if p.truth(cond) {
			return inner(n.body)
		}
		if n.other != nil {
			return inner(n.other)
		}
		return []any{cond}, plFlowNone
	case "block":
		return inner(n.body)
	case "||", "&&", "//":
		if op := n.list[1].op; op == "return" || op == "next" || op == "last" || op == "do" {
			v := p.scalar(n.list[0])
			if n.op == "&&" && !p.truth(v) || n.op == "||" && p.truth(v) || n.op == "//" && v != nil {
				return []any{v}, plFlowNone
			}
			return p.final(n.list[1], want)
		}
	case "while", "for", "foreach", "dowhile", "return", "next", "last", "sub", "package", "use", "no", "END":
		if n.op != "sub" || n.name != "" {
			return nil, p.exec(n)
		}
	}
	return p.wanted(n, want), plFlowNone
}

// Functions.

func (p *perl) callSub(code *plCode, args []*plScalar, want bool) []any {
	p.p.tick()
	if p.depth++; p.depth > maxPlDepth {
		p.p.raise("MemoryError", "")
	}
	defer func() { p.depth-- }()
	if code.native != nil {
		return code.native(args, want)
	}
	if code.body == nil && code.scope == nil {
		p.die("Undefined subroutine &%s called", code.name)
	}
	p.p.alloc(256 + 16*len(args))
	scope, locals, pack, line, caller := p.scope, len(p.locals), p.pack, p.line, p.arrays["_"]
	p.stack = append(p.stack, scope)
	p.callers = append(p.callers, plCaller{pack, line, code.name, p.void})
	p.void = false
	p.scope, p.pack = &plScope{outer: code.scope}, code.pack
	p.arrays["_"] = &plArray{items: args}
	defer func() {
		p.leave(scope, locals, pack)
		p.stack, p.callers, p.line, p.arrays["_"] = p.stack[:len(p.stack)-1], p.callers[:len(p.callers)-1], line, caller
	}()
	v := p.body(code.body, want)
	if !want {
		return []any{p.first(v)}
	}
	return v
}

func (p *perl) sub(name string) *plCode {
	if strings.Contains(name, "::") {
		return p.subs[strings.TrimPrefix(name, "::")]
	}
	if code := p.subs[p.pack+"::"+name]; code != nil {
		return code
	}
	return p.subs["main::"+name]
}

// line2classes returns a class and those that it inherits from.
func (p *perl) line2classes(class string) []string {
	list := []string{class}
	for i := 0; i < len(list) && len(list) < 100; i++ {
		if isa := p.arrays[p.isa(list[i])]; isa != nil {
			for _, s := range isa.items {
				if name := p.str(s.v); !slices.Contains(list, name) {
					list = append(list, name)
				}
			}
		}
	}
	return list
}

func (p *perl) isa(class string) string {
	if class == "main" {
		return "ISA"
	}
	return class + "::ISA"
}

func (p *perl) method(n *plNode, want bool) []any {
	object := p.scalar(n.list[0])
	args := []*plScalar{{v: object}}
	for _, body := range n.body {
		args = append(args, p.aliases(body)...)
	}
	name := n.name
	if len(n.list) > 1 {
		v := p.scalar(n.list[1])
		if code, ok := v.(*plCode); ok {
			return p.callSub(code, args, want)
		}
		name = p.str(v)
	}
	p.line = n.line
	if h, ok := object.(*plHandle); ok {
		return p.handleMethod(h, name, args[1:], want)
	}
	class := plBless(object)
	if class == "" {
		if plRefType(object) != "" {
			p.die("Can't call method \"%s\" on unblessed reference", name)
		}
		if object == nil {
			p.die("Can't call method \"%s\" on an undefined value", name)
		}
		if class = p.str(object); class == "" {
			p.die("Can't call method \"%s\" without a package or object reference", name)
		}
	}
	start := class
	if super, ok := strings.CutPrefix(name, "SUPER::"); ok {
		name = super
		for _, parent := range p.line2classes(p.pack)[1:] {
			if code := p.subs[parent+"::"+name]; code != nil {
				return p.callSub(code, args, want)
			}
		}
		start = p.pack
	}
	if code := p.subs[name]; code != nil && strings.Contains(name, "::") {
		return p.callSub(code, args, want)
	}
	classes := p.line2classes(start)
	for _, class := range classes {
		if code := p.subs[class+"::"+name]; code != nil {
			return p.callSub(code, args, want)
		}
	}
	switch name {
	case "isa":
		return []any{plBool(len(args) > 1 && slices.Contains(p.line2classes(class), p.str(args[1].v)))}
	case "can":
		if len(args) > 1 {
			for _, class := range classes {
				if code := p.subs[class+"::"+p.str(args[1].v)]; code != nil {
					return []any{code}
				}
			}
		}
		return []any{""}
	case "import", "unimport":
		return nil
	case "VERSION":
		return []any{p.scalarVar(class + "::VERSION").v}
	}
	if v, ok := p.nativeMethod(class, name, args, want); ok {
		return v
	}
	for _, class := range classes {
		if code := p.subs[class+"::AUTOLOAD"]; code != nil {
			p.scalarVar(class + "::AUTOLOAD").v = class + "::" + name
			return p.callSub(code, args, want)
		}
	}
	if plRefType(object) == "" && !p.knownClass(class) {
		if h := p.handles[class]; h != nil {
			return p.handleMethod(h, name, args[1:], want)
		}
		p.die("Can't locate object method \"%s\" via package \"%s\" (perhaps you forgot to load \"%s\"?)", name, class, class)
	}
	if plModules[class] {
		p.unsupported(class + "->" + name)
	}
	p.die("Can't locate object method \"%s\" via package \"%s\"", name, class)
	return nil
}

func (p *perl) knownClass(class string) bool {
	if plModules[class] && p.loaded[class] {
		return true
	}
	for name := range p.subs {
		if strings.HasPrefix(name, class+"::") {
			return true
		}
	}
	return false
}

// Places.

func (p *perl) derefArray(v *plScalar) *plArray {
	switch a := v.v.(type) {
	case *plArray:
		return a
	case nil:
		p.p.alloc(128)
		a2 := &plArray{}
		v.v = a2
		return a2
	case string:
		p.die("Can't use string (\"%.32s\") as an ARRAY ref while \"strict refs\" in use", a)
	}
	if a, ok := p.overload(v.v, "@{}"); ok {
		return p.derefArray(&plScalar{v: a})
	}
	p.die("Not an ARRAY reference")
	return nil
}

func (p *perl) derefHash(v *plScalar) *plHash {
	switch h := v.v.(type) {
	case *plHash:
		return h
	case nil:
		p.p.alloc(128)
		h2 := &plHash{vals: map[string]*plScalar{}}
		v.v = h2
		return h2
	case string:
		p.die("Can't use string (\"%.32s\") as a HASH ref while \"strict refs\" in use", h)
	}
	p.die("Not a HASH reference")
	return nil
}

func (p *perl) array(n *plNode) *plArray {
	switch n.op {
	case "array":
		if a, ok := p.lexical("@" + n.name).(*plArray); ok {
			return a
		}
		return p.arrayVar(p.global(n.name))
	case "deref@":
		return p.derefArray(p.place(n.list[0]))
	case "my", "our", "local":
		p.declare(n)
		return p.array(n.list[0])
	case "anon[", "scalar", "elem", "helem", "callref", "method":
		return p.derefArray(p.place(n))
	}
	p.unsupported("array " + n.op)
	return nil
}

func (p *perl) hash(n *plNode) *plHash {
	switch n.op {
	case "hashvar":
		if h, ok := p.lexical("%" + n.name).(*plHash); ok {
			return h
		}
		if n.name == "!" {
			h := &plHash{vals: map[string]*plScalar{}}
			for name, number := range plNumbers {
				if name[0] == 'E' {
					v := int64(0)
					if p.integer(p.scalarVar("!").v) == number {
						v = number
					}
					h.vals[name] = &plScalar{v: v}
				}
			}
			return h
		}
		if n.name == "+" {
			h := &plHash{vals: map[string]*plScalar{}}
			for i, name := range p.names {
				if name != "" && p.matched != nil && p.matched[2*i] >= 0 {
					h.vals[name] = &plScalar{v: p.group(i)}
				}
			}
			return h
		}
		return p.hashVar(p.global(n.name))
	case "deref%":
		return p.derefHash(p.place(n.list[0]))
	case "my", "our", "local":
		p.declare(n)
		return p.hash(n.list[0])
	case "scalar", "elem", "helem", "callref", "method":
		return p.derefHash(p.place(n))
	}
	p.unsupported("hash " + n.op)
	return nil
}

func (a *plArray) at(i int64) int64 {
	if i < 0 {
		i += int64(len(a.items))
	}
	return i
}

func (p *perl) element(a *plArray, i int64) *plScalar {
	at := a.at(i)
	if at < 0 {
		p.die("Modification of non-creatable array value attempted, subscript %d", i)
	}
	p.resize(a, at+1)
	if a.items[at] == nil {
		a.items[at] = &plScalar{}
	}
	return a.items[at]
}

func (p *perl) resize(a *plArray, n int64) {
	if n > maxPyObject/64 {
		p.p.raise("MemoryError", "")
	}
	if more := int(n) - len(a.items); more > 0 {
		p.p.alloc(more * 64)
		a.items = append(a.items, make([]*plScalar, more)...)
	}
}

func (p *perl) entry(h *plHash, key string) *plScalar {
	s := h.vals[key]
	if s == nil {
		p.p.alloc(128 + len(key))
		s = &plScalar{}
		h.vals[key] = s
	}
	return s
}

// place returns the variable that an expression stands for, or a new one with
// its value.
func (p *perl) place(n *plNode) *plScalar {
	switch n.op {
	case "alias":
		return n.value.(*plScalar)
	case "scalar":
		if s, ok := p.lexical("$" + n.name).(*plScalar); ok {
			return s
		}
		if v, ok := p.special(n.name); ok {
			return &plScalar{v: v}
		}
		return p.scalarVar(p.global(n.name))
	case "elem":
		return p.element(p.array(n.list[0]), p.integer(p.scalar(n.list[1])))
	case "helem":
		h := p.hash(n.list[0])
		return p.entry(h, p.subscript(n.list[1]))
	case "deref$":
		target := p.place(n.list[0])
		switch s := target.v.(type) {
		case *plScalar:
			return s
		case nil:
			s2 := &plScalar{}
			target.v = s2
			return s2
		case string:
			return p.scalarVar(s)
		}
		p.die("Not a SCALAR reference")
	case "my", "our", "local":
		p.declare(n)
		return p.place(n.list[0])
	case "?":
		if p.truth(p.scalar(n.list[0])) {
			return p.place(n.list[1])
		}
		return p.place(n.list[2])
	case "list":
		if len(n.list) == 1 {
			return p.place(n.list[0])
		}
	case "=", "op=", "pre++", "pre--":
		p.scalar(n)
		return p.place(p.declared(n.list[0]))
	}
	return &plScalar{v: p.scalar(n)}
}

func (p *perl) subscript(n *plNode) string {
	if n.op == "list" && len(n.list) > 1 {
		var parts []string
		for _, v := range p.values(n) {
			parts = append(parts, p.str(v))
		}
		return strings.Join(parts, "\x1c")
	}
	return p.str(p.scalar(n))
}

// special returns the variables that are not stored.
func (p *perl) special(name string) (any, bool) {
	if name == "" {
		return nil, false
	}
	if c := name[0]; c >= '1' && c <= '9' {
		i, _ := strconv.Atoi(name)
		return p.group(i), true
	}
	switch name {
	case "&":
		return p.group(0), true
	case "`":
		if p.matched == nil {
			return nil, true
		}
		return p.subject[:p.matched[0]], true
	case "'":
		if p.matched == nil {
			return nil, true
		}
		return p.subject[p.matched[1]:], true
	case "+":
		for i := len(p.matched)/2 - 1; i > 0; i-- {
			if p.matched[2*i] >= 0 {
				return p.group(i), true
			}
		}
		return nil, true
	case "$":
		return int64(p.p.pid()), true
	case "<", ">":
		return int64(p.c.user.UID), true
	case "(", ")":
		groups := itoa(p.c.user.GID)
		return groups + " " + groups, true
	case ".":
		if p.last == nil {
			return nil, true
		}
		return p.last.line, true
	}
	return nil, false
}

func (p *perl) group(i int) any {
	if 2*i+1 >= len(p.matched) || p.matched[2*i] < 0 {
		return nil
	}
	return p.subject[p.matched[2*i]:p.matched[2*i+1]]
}

// declare carries out my, our and local.
func (p *perl) declare(n *plNode) {
	for _, item := range p.targets(n.list[0]) {
		p.p.alloc(128)
		switch n.op {
		case "our":
			switch item.op {
			case "scalar":
				p.scope.declare("$"+item.name, p.scalarVar(p.global(item.name)))
			case "array":
				p.scope.declare("@"+item.name, p.arrayVar(p.global(item.name)))
			case "hashvar":
				p.scope.declare("%"+item.name, p.hashVar(p.global(item.name)))
			}
		case "my":
			switch item.op {
			case "scalar":
				p.scope.declare("$"+item.name, &plScalar{})
			case "array":
				p.scope.declare("@"+item.name, &plArray{})
			case "hashvar":
				p.scope.declare("%"+item.name, &plHash{vals: map[string]*plScalar{}})
			case "undef", "call":
			default:
				p.unsupported("my " + item.op)
			}
		case "local":
			p.localize(item)
		}
	}
}

func (p *perl) targets(n *plNode) []*plNode {
	if n.op == "list" {
		return n.flat()
	}
	return []*plNode{n}
}

func (p *perl) localize(n *plNode) {
	switch n.op {
	case "scalar":
		name := p.global(n.name)
		s := p.scalarVar(name)
		before := s.v
		if name != "|" {
			s.v = nil
		}
		p.locals = append(p.locals, func() { s.v = before })
	case "array":
		name := p.global(n.name)
		a := p.arrayVar(name)
		before := a.items
		a.items = nil
		p.locals = append(p.locals, func() { a.items = before })
	case "hashvar":
		name := p.global(n.name)
		h := p.hashVar(name)
		before := h.vals
		h.vals = map[string]*plScalar{}
		p.locals = append(p.locals, func() { h.vals = before })
	case "helem":
		h, key := p.hash(n.list[0]), p.subscript(n.list[1])
		before, had := h.vals[key]
		h.vals[key] = &plScalar{}
		p.locals = append(p.locals, func() {
			if had {
				h.vals[key] = before
			} else {
				delete(h.vals, key)
			}
		})
	case "elem":
		a, i := p.array(n.list[0]), p.integer(p.scalar(n.list[1]))
		s := p.element(a, i)
		before := s.v
		p.locals = append(p.locals, func() { s.v = before })
	case "glob":
		name := n.name
		before := p.handles[name]
		delete(p.handles, name)
		p.locals = append(p.locals, func() { p.handles[name] = before })
	default:
		p.unsupported("local " + n.op)
	}
}

// Expressions.

// wanted evaluates an expression in one of the two contexts.
func (p *perl) wanted(n *plNode, list bool) []any {
	if list {
		return p.values(n)
	}
	return []any{p.scalar(n)}
}

// aliases returns the variables of a list, so that they can be changed.
func (p *perl) aliases(n *plNode) []*plScalar {
	switch n.op {
	case "list":
		var items []*plScalar
		for _, item := range n.list {
			items = append(items, p.aliases(item)...)
		}
		return items
	case "array", "deref@":
		a := p.array(n)
		p.p.alloc(16 * len(a.items))
		for i, s := range a.items {
			if s == nil {
				a.items[i] = &plScalar{}
			}
		}
		return slices.Clone(a.items)
	case "scalar", "deref$", "my":
		if n.op != "my" || n.list[0].op == "scalar" {
			return []*plScalar{p.place(n)}
		}
	case "elem":
		a, i := p.array(n.list[0]), p.integer(p.scalar(n.list[1]))
		if at := a.at(i); at >= 0 && at < int64(len(a.items)) && a.items[at] != nil {
			return []*plScalar{a.items[at]}
		}
		return []*plScalar{{}}
	case "helem":
		if s := p.hash(n.list[0]).vals[p.subscript(n.list[1])]; s != nil {
			return []*plScalar{s}
		}
		return []*plScalar{{}}
	}
	values := p.values(n)
	p.p.alloc(64 * len(values))
	items := make([]*plScalar, len(values))
	for i, v := range values {
		items[i] = &plScalar{v: v}
	}
	return items
}

func (p *perl) scalars2values(items []*plScalar) []any {
	p.p.alloc(32 * len(items))
	values := make([]any, len(items))
	for i, s := range items {
		if s != nil {
			values[i] = s.v
		}
	}
	return values
}

// keys returns the keys of a hash in an order that looks random.
func (p *perl) keys(h *plHash) []string {
	keys := slices.Collect(maps.Keys(h.vals))
	p.p.alloc(48 * len(keys))
	order := func(s string) uint64 {
		f := fnv.New64a()
		_, _ = io.WriteString(f, s)
		x := (f.Sum64() ^ p.seed) * 0x9e3779b97f4a7c15
		return x ^ x>>29
	}
	slices.SortFunc(keys, func(a, b string) int {
		if x, y := order(a), order(b); x < y {
			return -1
		} else if x > y {
			return 1
		}
		return strings.Compare(a, b)
	})
	return keys
}

func (p *perl) pairs(h *plHash) []any {
	var values []any
	for _, key := range p.keys(h) {
		var v any
		if s := h.vals[key]; s != nil {
			v = s.v
		}
		values = append(values, key, v)
	}
	return values
}

// values evaluates an expression in list context.
func (p *perl) values(n *plNode) []any {
	p.p.tick()
	switch n.op {
	case "list":
		var all []any
		for _, item := range n.list {
			more := p.values(item)
			p.p.alloc(32 * len(more))
			all = append(all, more...)
		}
		return all
	case "array", "deref@":
		return p.scalars2values(p.array(n).items)
	case "hashvar", "deref%":
		return p.pairs(p.hash(n))
	case "my", "our", "local":
		p.declare(n)
		return p.values(n.list[0])
	case "slice":
		a := p.array(n.list[0])
		var out []any
		for _, i := range p.values(n.list[1]) {
			var v any
			if at := a.at(p.integer(i)); at >= 0 && at < int64(len(a.items)) && a.items[at] != nil {
				v = a.items[at].v
			}
			out = append(out, v)
		}
		return out
	case "hslice":
		h := p.hash(n.list[0])
		var out []any
		for _, key := range p.values(n.list[1]) {
			var v any
			if s := h.vals[p.str(key)]; s != nil {
				v = s.v
			}
			out = append(out, v)
		}
		return out
	case "lslice":
		all := p.values(n.list[0])
		var out []any
		if len(all) == 0 {
			return nil
		}
		for _, i := range p.values(n.list[1]) {
			at := p.integer(i)
			if at < 0 {
				at += int64(len(all))
			}
			if at >= 0 && at < int64(len(all)) {
				out = append(out, all[at])
			} else {
				out = append(out, nil)
			}
		}
		return out
	case "..":
		return p.sequence(p.scalar(n.list[0]), p.scalar(n.list[1]))
	case "=":
		if target := n.list[0]; plural2(target) {
			p.assignList(target, p.values(n.list[1]))
			return p.values(p.declared(target))
		}
	case "?":
		if p.truth(p.scalar(n.list[0])) {
			return p.values(n.list[1])
		}
		return p.values(n.list[2])
	case "||", "//", "&&":
		v := p.scalar(n.list[0])
		if n.op == "||" && p.truth(v) || n.op == "//" && v != nil || n.op == "&&" && !p.truth(v) {
			return []any{v}
		}
		return p.values(n.list[1])
	case "x":
		if n.list[0].op == "list" && n.list[0].value == "()" {
			items, count := p.values(n.list[0]), p.integer(p.scalar(n.list[1]))
			if count <= 0 {
				return nil
			}
			if count > maxPyObject/32 || int64(len(items))*count > maxPyObject/32 {
				p.p.raise("MemoryError", "")
			}
			p.p.alloc(len(items) * int(count) * 32)
			return slices.Repeat(items, int(count))
		}
	case "\\":
		if n.list[0].op == "list" || n.list[0].op == "my" && n.list[0].list[0].op == "list" {
			var out []any
			for _, item := range p.targets(p.declared2(n.list[0])) {
				out = append(out, p.reference(item))
			}
			return out
		}
	case "call":
		return p.builtin(n, true)
	case "user":
		return p.userCall(n, true)
	case "callref":
		return p.callRef(n, true)
	case "method":
		return p.method(n, true)
	case "do":
		return p.doBlock(n, true)
	case "eval":
		return p.eval(n, true)
	case "dofile":
		return p.doFile(p.str(p.scalar(n.list[0])), true)
	case "readline":
		var lines []any
		for h := p.source(n); ; {
			line, ok := p.readline(h)
			if !ok {
				return lines
			}
			p.p.alloc(len(line) + 32)
			lines = append(lines, line)
		}
	case "glob":
		if len(n.list) == 0 {
			return []any{p.handle(n.name)}
		}
		return p.glob(p.str(p.scalar(n.list[0])))
	case "match":
		return p.match(n, true)
	case "sort", "map", "grep":
		return p.mapping(n)
	case "qx":
		out := p.capture(p.str(p.scalar(n.list[0])))
		var lines []any
		for line := range strings.SplitAfterSeq(out, "\n") {
			if line != "" {
				lines = append(lines, line)
			}
		}
		return lines
	case "next", "last", "return":
		panic(plJump{p.exec(n)})
	}
	return []any{p.scalar(n)}
}

// declared carries out a declaration and returns what it declares, once.
func (p *perl) declared(n *plNode) *plNode {
	if n.op == "my" || n.op == "our" || n.op == "local" {
		return n.list[0]
	}
	return n
}

func (p *perl) declared2(n *plNode) *plNode {
	if n.op == "my" || n.op == "our" || n.op == "local" {
		p.declare(n)
		return n.list[0]
	}
	return n
}

// plural2 reports whether something is assigned to as a list.
func plural2(n *plNode) bool {
	switch n.op {
	case "list", "array", "hashvar", "deref@", "deref%", "slice", "hslice":
		return true
	case "my", "our", "local":
		return plural2(n.list[0])
	}
	return false
}

func (p *perl) sequence(from, to any) []any {
	var out []any
	if s, ok := from.(string); ok && s != "" && !plLooksNumber.MatchString(s) {
		end := p.str(to)
		for i := 0; i < 100_000; i++ {
			p.p.alloc(48)
			out = append(out, s)
			if s == end || len(plNext(s)) > len(end) {
				break
			}
			s = plNext(s)
		}
		return out
	}
	a, b := p.integer(from), p.integer(to)
	if b-a > maxPyObject/32 {
		p.p.raise("MemoryError", "")
	}
	for ; a <= b; a++ {
		p.p.alloc(32)
		out = append(out, a)
	}
	return out
}

var plLooksNumber = regexp.MustCompile(`^\s*[-+]?(?:\d+\.?\d*(?:[eE][-+]?\d+)?|\.\d+(?:[eE][-+]?\d+)?|0[xX][0-9a-fA-F]+|(?i:inf(?:inity)?|nan))\s*$`)

// plNext is what ++ does with a string.
func plNext(s string) string {
	b := []byte(s)
	for i := len(b) - 1; i >= 0; i-- {
		switch b[i] {
		case 'z':
			b[i] = 'a'
		case 'Z':
			b[i] = 'A'
		case '9':
			b[i] = '0'
		default:
			b[i]++
			return string(b)
		}
	}
	first := map[byte]string{'a': "a", 'A': "A", '0': "1"}[b[0]]
	return first + string(b)
}

// assignList assigns to several variables.
func (p *perl) assignList(target *plNode, values []any) {
	target = p.declared2(target)
	values = slices.Clone(values)
	p.p.alloc(64 * len(values))
	fill := func(a *plArray) {
		a.items = make([]*plScalar, len(values))
		for i, v := range values {
			a.items[i] = &plScalar{v: v}
		}
		values = nil
	}
	for _, item := range p.targets(target) {
		switch item.op {
		case "array", "deref@", "hashvar", "deref%", "my", "local", "our":
			if plural2(item) {
				inner := p.declared2(item)
				if inner.op == "array" || inner.op == "deref@" {
					fill(p.array(inner))
					continue
				}
				if inner.op == "list" {
					p.assignList(inner, values)
					values = nil
					continue
				}
				h := p.hash(inner)
				h.vals = map[string]*plScalar{}
				for i := 0; i < len(values); i += 2 {
					var v any
					if i+1 < len(values) {
						v = values[i+1]
					}
					p.entry(h, p.str(values[i])).v = v
				}
				if inner.op == "hashvar" && inner.name == "ENV" {
					p.changed("ENV")
				}
				values = nil
				continue
			}
		case "slice":
			a := p.array(item.list[0])
			for _, i := range p.values(item.list[1]) {
				var v any
				if len(values) > 0 {
					v, values = values[0], values[1:]
				}
				p.element(a, p.integer(i)).v = v
			}
			continue
		case "hslice":
			h := p.hash(item.list[0])
			for _, key := range p.values(item.list[1]) {
				var v any
				if len(values) > 0 {
					v, values = values[0], values[1:]
				}
				p.entry(h, p.str(key)).v = v
			}
			continue
		}
		var v any
		if len(values) > 0 {
			v, values = values[0], values[1:]
		}
		if item.op != "call" || item.name != "undef" {
			p.store(item, v)
		}
	}
}

// store assigns one value.
func (p *perl) store(target *plNode, v any) any {
	switch target.op {
	case "$#":
		p.setLength(p.array(target.list[0]), p.integer(v)+1)
		return v
	case "glob", "deref*":
		p.assignGlob(target, v)
		return v
	case "call":
		if target.name == "substr" {
			p.assignSubstr(target, p.str(v))
			return v
		}
		p.die("Can't modify %s in scalar assignment", target.name)
	case "my", "our", "local":
		inner := p.declared2(target)
		return p.store(inner, v)
	case "array", "deref@", "hashvar", "deref%", "list", "slice", "hslice":
		p.assignList(target, []any{v})
		return v
	case "const":
		p.die("Can't modify constant item in scalar assignment")
	}
	s := p.place(target)
	if v, ok := v.(string); ok {
		p.p.alloc(len(v))
	}
	s.v, s.pos = v, 0
	switch {
	case target.op == "scalar" && target.name == "!":
		s.v = plErrno(p.integer(v))
	case target.op == "scalar" && target.name == "0", target.op == "scalar" && target.name == "|":
		p.changed(target.name)
	case target.op == "helem" && target.list[0].op == "hashvar" && target.list[0].name == "ENV":
		p.changed("ENV")
	}
	return v
}

func (p *perl) setLength(a *plArray, n int64) {
	if n < 0 {
		n = 0
	}
	if n < int64(len(a.items)) {
		a.items = a.items[:n]
		return
	}
	p.resize(a, n)
}

// changed lets the outside know about a special variable.
func (p *perl) changed(name string) {
	switch name {
	case "|":
		if p.truth(p.scalarVar("|").v) {
			p.p.flush()
		}
	}
}

// environment returns %ENV for other programs.
func (p *perl) environment() any {
	d := &pyDict{}
	for name, s := range p.hashVar("ENV").vals {
		if s != nil {
			p.p.put(d, name, p.str(s.v))
		}
	}
	return d
}

func (p *perl) assignGlob(target *plNode, v any) {
	name := p.global(target.name)
	if target.op == "deref*" {
		name = p.global(p.str(p.scalar(target.list[0])))
	}
	switch v := v.(type) {
	case *plCode:
		if !strings.Contains(name, "::") {
			name = p.pack + "::" + name
		}
		p.subs[name] = v
		p.parser.subs[name[strings.LastIndex(name, ":")+1:]] = true
	case *plScalar:
		p.scalars[name] = v
	case *plArray:
		p.arrays[name] = v
	case *plHash:
		p.hashes[name] = v
	case *plHandle:
		p.handles[name] = v
	default:
		p.unsupported("glob")
	}
}

func (p *perl) reference(n *plNode) any {
	switch n.op {
	case "array", "deref@":
		return p.array(n)
	case "hashvar", "deref%":
		return p.hash(n)
	case "callref":
		if n.value == "bare" {
			if n.list[0].op == "deref&" {
				return p.scalar(n.list[0].list[0])
			}
			return p.named(n.list[0].name)
		}
	case "glob":
		return p.handle(n.name)
	case "handle":
		return p.handle(n.name)
	case "sub":
		return &plScalar{v: p.scalar(n)}
	case "my":
		return p.reference(p.declared2(n))
	case "list":
		if len(n.list) == 1 {
			return p.reference(n.list[0])
		}
	}
	return p.place(n)
}

func (p *perl) named(name string) *plCode {
	if code := p.sub(name); code != nil {
		return code
	}
	full := name
	if !strings.Contains(name, "::") {
		full = p.pack + "::" + name
	}
	code := &plCode{name: full}
	p.subs[full] = code
	return code
}

// scalar evaluates an expression in scalar context.
func (p *perl) scalar(n *plNode) any {
	switch n.op {
	case "const":
		return n.value
	case "alias":
		return n.value.(*plScalar).v
	case "scalar":
		if s, ok := p.lexical("$" + n.name).(*plScalar); ok {
			return s.v
		}
		if v, ok := p.special(n.name); ok {
			return v
		}
		return p.scalarVar(p.global(n.name)).v
	}
	p.p.tick()
	if p.p.nested++; p.p.nested > maxPyNested {
		p.p.raise("MemoryError", "")
	}
	defer func() { p.p.nested-- }()
	switch n.op {
	case "interpolate":
		var b strings.Builder
		for _, part := range n.list {
			if b.WriteString(p.str(p.scalar(part))); b.Len() > maxPyObject {
				p.p.raise("MemoryError", "")
			}
		}
		p.p.alloc(b.Len())
		return b.String()
	case "joined":
		return p.join(p.str(p.scalarVar(`"`).v), p.values(n.list[0]))
	case "case":
		var b strings.Builder
		for _, part := range n.list {
			b.WriteString(p.str(p.scalar(part)))
		}
		return plCase(n.name, b.String())
	case "array", "deref@":
		return int64(len(p.array(n).items))
	case "hashvar", "deref%":
		return int64(len(p.hash(n).vals))
	case "$#":
		return int64(len(p.array(n.list[0]).items) - 1)
	case "elem":
		a := p.array(n.list[0])
		if at := a.at(p.integer(p.scalar(n.list[1]))); at >= 0 && at < int64(len(a.items)) && a.items[at] != nil {
			return a.items[at].v
		}
		return nil
	case "helem":
		h := p.hash(n.list[0])
		if s := h.vals[p.subscript(n.list[1])]; s != nil {
			return s.v
		}
		return nil
	case "deref$":
		return p.place(n).v
	case "list":
		for i, item := range n.list {
			if i == len(n.list)-1 {
				return p.scalar(item)
			}
			p.scalar(item)
		}
		return nil
	case "slice", "hslice", "lslice":
		return p.first(p.values(n))
	case "my", "our", "local":
		p.declare(n)
		return p.scalar(n.list[0])
	case "=":
		target := n.list[0]
		if plural2(target) {
			values := p.values(n.list[1])
			p.assignList(target, values)
			return int64(len(values))
		}
		return p.store(target, p.scalar(n.list[1]))
	case "op=":
		return p.update(n)
	case "pre++", "pre--", "post++", "post--":
		s := p.place(n.list[0])
		before := s.v
		if text, ok := before.(string); ok && strings.HasSuffix(n.op, "++") && text != "" && plAlpha.MatchString(text) {
			s.v = plNext(text)
		} else {
			by := int64(1)
			if strings.HasSuffix(n.op, "--") {
				by = -1
			}
			s.v = p.arithmetic("+", before, by)
			if before == nil {
				before = int64(0)
				if by < 0 {
					before = nil
				}
			}
		}
		if n.op[:3] == "pre" {
			return s.v
		}
		return before
	case "binary":
		left := p.scalar(n.list[0])
		return p.binary(n.name, left, p.scalar(n.list[1]))
	case "x":
		if n.list[0].op == "list" && n.list[0].value == "()" && len(n.list[0].list) != 1 {
			return p.first(p.values(n))
		}
		s, count := p.str(p.scalar(n.list[0])), p.integer(p.scalar(n.list[1]))
		return p.repeat(s, count)
	case "&&":
		if v := p.scalar(n.list[0]); !p.truth(v) {
			return v
		}
		return p.scalar(n.list[1])
	case "||":
		if v := p.scalar(n.list[0]); p.truth(v) {
			return v
		}
		return p.scalar(n.list[1])
	case "//":
		if v := p.scalar(n.list[0]); v != nil {
			return v
		}
		return p.scalar(n.list[1])
	case "xor":
		a := p.truth(p.scalar(n.list[0]))
		return plBool(a != p.truth(p.scalar(n.list[1])))
	case "!":
		return plBool(!p.truth(p.scalar(n.list[0])))
	case "~":
		return p.unsigned(^uint64(p.integer(p.scalar(n.list[0]))))
	case "neg":
		v := p.scalar(n.list[0])
		if s, ok := v.(string); ok && s != "" && (isLetter(s[0]) || s[0] == '_') {
			return "-" + s
		}
		return p.arithmetic("-", int64(0), v)
	case "?":
		if p.truth(p.scalar(n.list[0])) {
			return p.scalar(n.list[1])
		}
		return p.scalar(n.list[2])
	case "defined":
		return plBool(p.scalar(n.list[0]) != nil)
	case "\\":
		return p.reference(n.list[0])
	case "anon[":
		a := &plArray{}
		p.p.alloc(128)
		for _, item := range n.list {
			for _, v := range p.values(item) {
				p.p.alloc(64)
				a.items = append(a.items, &plScalar{v: v})
			}
		}
		return a
	case "anon{":
		h := &plHash{vals: map[string]*plScalar{}}
		p.p.alloc(128)
		for _, item := range n.list {
			values := p.values(item)
			for i := 0; i < len(values); i += 2 {
				var v any
				if i+1 < len(values) {
					v = values[i+1]
				}
				p.entry(h, p.str(values[i])).v = v
			}
		}
		return h
	case "sub":
		p.p.alloc(128)
		return &plCode{name: p.pack + "::__ANON__", body: n.body, scope: p.scope, pack: p.pack}
	case "code":
		return p.named(n.name)
	case "handle", "glob":
		if n.op == "glob" && len(n.list) > 0 {
			return p.first(p.glob(p.str(p.scalar(n.list[0]))))
		}
		return p.handle(n.name)
	case "bareword":
		if v, ok := p.constant(n); ok {
			return p.first(v)
		}
		return n.value
	case "qr":
		return p.compile(n.re)
	case "match":
		return p.first(p.match(n, false))
	case "subst":
		return p.substitute(n)
	case "tr":
		return p.translate(n)
	case "readline":
		line, ok := p.readline(p.source(n))
		if !ok {
			return nil
		}
		return line
	case "qx":
		return p.capture(p.str(p.scalar(n.list[0])))
	case "filetest":
		return p.fileTest(n)
	case "call":
		return p.first(p.builtin(n, false))
	case "user":
		return p.first(p.userCall(n, false))
	case "callref":
		return p.first(p.callRef(n, false))
	case "method":
		return p.first(p.method(n, false))
	case "do":
		return p.first(p.doBlock(n, false))
	case "eval":
		return p.first(p.eval(n, false))
	case "dofile":
		return p.first(p.doFile(p.str(p.scalar(n.list[0])), false))
	case "map", "grep":
		return int64(len(p.mapping(n)))
	case "sort":
		return int64(len(p.mapping(n)))
	case "..", "...":
		return p.flipFlop(n)
	case "next", "last", "return":
		panic(plJump{p.exec(n)})
	case "if", "while", "for", "foreach", "block", "use", "package", "no", "dowhile", "END":
		if flow := p.exec(n); flow != plFlowNone {
			panic(plJump{flow})
		}
		return nil
	}
	p.unsupported(n.op)
	return nil
}

// flipFlop is true from when the first condition holds until the second does.
func (p *perl) flipFlop(n *plNode) any {
	holds := func(n *plNode) bool {
		if number, ok := n.value.(int64); ok && n.op == "const" {
			return p.last != nil && p.last.line == number
		}
		return p.truth(p.scalar(n))
	}
	count, _ := n.value.(int64)
	if count == 0 {
		if !holds(n.list[0]) {
			return ""
		}
		if n.value = int64(1); n.op == "..." || !holds(n.list[1]) {
			return int64(1)
		}
		n.value = nil
		return "1E0"
	}
	count++
	n.value = count
	if holds(n.list[1]) {
		n.value = nil
		return strconv.FormatInt(count, 10) + "E0"
	}
	return count
}

var plAlpha = regexp.MustCompile(`^[a-zA-Z]*[0-9]*$`)

func (p *perl) join(by string, values []any) string {
	var b strings.Builder
	for i, v := range values {
		if i > 0 {
			b.WriteString(by)
		}
		if b.WriteString(p.str(v)); b.Len() > maxPyObject {
			p.p.raise("MemoryError", "")
		}
	}
	p.p.alloc(b.Len())
	return b.String()
}

func (p *perl) repeat(s string, count int64) string {
	if count <= 0 || s == "" {
		return ""
	}
	if count > int64(maxPyObject/len(s)) {
		p.p.raise("MemoryError", "")
	}
	p.p.alloc(len(s) * int(count))
	return strings.Repeat(s, int(count))
}

func plCase(how, s string) string {
	switch {
	case how == "U":
		return strings.ToUpper(s)
	case how == "L":
		return strings.ToLower(s)
	case how == "Q":
		return plQuoteMeta(s)
	case s == "":
		return s
	case how == "u":
		return strings.ToUpper(s[:1]) + s[1:]
	}
	return strings.ToLower(s[:1]) + s[1:]
}

func plQuoteMeta(s string) string {
	var b strings.Builder
	for i := range len(s) {
		if !plWord(s[i]) && s[i] < 128 {
			b.WriteByte('\\')
		}
		b.WriteByte(s[i])
	}
	return b.String()
}

func (p *perl) unsigned(u uint64) any {
	if u <= math.MaxInt64 {
		return int64(u)
	}
	return strconv.FormatUint(u, 10)
}

func (p *perl) bits(v any) uint64 {
	if s, ok := v.(string); ok {
		if u, err := strconv.ParseUint(s, 10, 64); err == nil {
			return u
		}
	}
	return uint64(p.integer(v))
}

func (p *perl) update(n *plNode) any {
	op := n.name
	target := n.list[0]
	if plural2(target) {
		if op == "x" {
			p.assignList(target, slices.Repeat(p.values(target), int(max(0, min(10000, p.integer(p.scalar(n.list[1])))))))
			return nil
		}
		p.unsupported("array" + op)
	}
	if op == "||" || op == "&&" || op == "//" {
		v := p.scalar(target)
		if op == "||" && p.truth(v) || op == "&&" && !p.truth(v) || op == "//" && v != nil {
			return v
		}
		return p.store(target, p.scalar(n.list[1]))
	}
	v := p.scalar(n.list[1])
	if target.op == "$#" || target.op == "call" {
		return p.store(target, p.binary(op, p.scalar(target), v))
	}
	s := p.place(target)
	if op == "x" {
		s.v = p.repeat(p.str(s.v), p.integer(v))
	} else {
		s.v = p.binary(op, s.v, v)
	}
	return s.v
}

func (p *perl) binary(op string, a, b any) any {
	switch a.(type) {
	case *plHash, *plArray, *plScalar, *plCode:
		if v, ok := p.overload2(op, a, b, false); ok {
			return v
		}
	}
	switch b.(type) {
	case *plHash, *plArray, *plScalar, *plCode:
		if v, ok := p.overload2(op, b, a, true); ok {
			return v
		}
	}
	switch op {
	case ".":
		s, t := p.str(a), p.str(b)
		if len(s)+len(t) > maxPyObject {
			p.p.raise("MemoryError", "")
		}
		p.p.alloc(len(s) + len(t))
		return s + t
	case "eq":
		return plBool(p.str(a) == p.str(b))
	case "ne":
		return plBool(p.str(a) != p.str(b))
	case "lt":
		return plBool(p.str(a) < p.str(b))
	case "gt":
		return plBool(p.str(a) > p.str(b))
	case "le":
		return plBool(p.str(a) <= p.str(b))
	case "ge":
		return plBool(p.str(a) >= p.str(b))
	case "cmp":
		return int64(strings.Compare(p.str(a), p.str(b)))
	case "==", "!=", "<", ">", "<=", ">=", "<=>":
		return p.compare(op, p.num(a), p.num(b))
	case "&", "|", "^":
		s, ok := a.(string)
		t, both := b.(string)
		if ok && both {
			return plStringBits(op, s, t)
		}
		x, y := p.bits(a), p.bits(b)
		switch op {
		case "&":
			return p.unsigned(x & y)
		case "|":
			return p.unsigned(x | y)
		}
		return p.unsigned(x ^ y)
	case "<<":
		return p.unsigned(p.bits(a) << uint(max(0, min(64, p.integer(b)))))
	case ">>":
		return p.unsigned(p.bits(a) >> uint(max(0, min(64, p.integer(b)))))
	}
	return p.arithmetic(op, a, b)
}

func (p *perl) overload2(op string, a, b any, swapped bool) (any, bool) {
	if plBless(a) == "" {
		return nil, false
	}
	for _, class := range p.line2classes(plBless(a)) {
		if table := p.hashes[class+"::  overload"]; table != nil && table.vals[op] != nil {
			if code, ok := table.vals[op].v.(*plCode); ok {
				return p.first(p.callSub(code, []*plScalar{{v: a}, {v: b}, {v: plBool(swapped)}}, false)), true
			}
		}
	}
	return nil, false
}

func plStringBits(op, a, b string) string {
	if op != "&" {
		n := max(len(a), len(b))
		a, b = a+strings.Repeat("\x00", n-len(a)), b+strings.Repeat("\x00", n-len(b))
	}
	out := make([]byte, min(len(a), len(b)))
	for i := range out {
		switch op {
		case "&":
			out[i] = a[i] & b[i]
		case "|":
			out[i] = a[i] | b[i]
		default:
			out[i] = a[i] ^ b[i]
		}
	}
	return string(out)
}

func (p *perl) compare(op string, a, b any) any {
	order := 0
	x, ok := a.(int64)
	y, both := b.(int64)
	if ok && both {
		order = int(boolInt(x > y) - boolInt(x < y))
	} else {
		f, g := p.float(a), p.float(b)
		if f != f || g != g {
			if op == "<=>" {
				return nil
			}
			return plBool(op == "!=")
		}
		order = boolInt(f > g) - boolInt(f < g)
	}
	switch op {
	case "==":
		return plBool(order == 0)
	case "!=":
		return plBool(order != 0)
	case "<":
		return plBool(order < 0)
	case ">":
		return plBool(order > 0)
	case "<=":
		return plBool(order <= 0)
	case ">=":
		return plBool(order >= 0)
	}
	return int64(order)
}

func (p *perl) arithmetic(op string, a, b any) any {
	x, y := p.num(a), p.num(b)
	i, ok := x.(int64)
	j, both := y.(int64)
	if ok && both {
		switch op {
		case "+":
			if sum := i + j; (sum > i) == (j > 0) || j == 0 {
				return sum
			} else if j > 0 {
				return p.unsigned(uint64(i) + uint64(j))
			}
		case "-":
			if d := i - j; (d < i) == (j > 0) || j == 0 {
				return d
			}
		case "*":
			if i == 0 || j == 0 {
				return int64(0)
			}
			if m := i * j; m/j == i && !(i == -1 && j == math.MinInt64) && !(j == -1 && i == math.MinInt64) {
				return m
			}
		case "/":
			if j != 0 && i%j == 0 {
				return i / j
			}
		case "%":
			if j == 0 {
				p.die("Illegal modulus zero")
			}
			m := i % j
			if m != 0 && (m < 0) != (j < 0) {
				m += j
			}
			return m
		case "**":
			if j >= 0 {
				result, exact := int64(1), true
				for range min(j, 64) {
					if next := result * i; i != 0 && next/i != result {
						exact = false
						break
					} else {
						result = next
					}
				}
				if exact && (j <= 64 || i == 0 || i == 1) {
					return result
				}
			}
		}
	}
	f, g := p.float(x), p.float(y)
	switch op {
	case "+":
		return plNarrow(f + g)
	case "-":
		return plNarrow(f - g)
	case "*":
		return plNarrow(f * g)
	case "/":
		if g == 0 {
			p.die("Illegal division by zero")
		}
		return plNarrow(f / g)
	case "%":
		if p.integer(y) == 0 {
			p.die("Illegal modulus zero")
		}
		return p.arithmetic("%", p.integer(x), p.integer(y))
	case "**":
		return plNarrow(math.Pow(f, g))
	}
	p.unsupported(op)
	return nil
}

func plNarrow(f float64) any { return f }

// Blocks with a value.

func (p *perl) doBlock(n *plNode, want bool) []any {
	scope, locals, pack := p.scope, len(p.locals), p.pack
	p.scope = &plScope{outer: scope}
	defer p.leave(scope, locals, pack)
	if len(n.body) == 0 {
		return nil
	}
	flow := p.statements(n.body[:len(n.body)-1])
	if flow == plFlowNone {
		var v []any
		if v, flow = p.final(n.body[len(n.body)-1], want); flow == plFlowNone {
			return v
		}
	}
	panic(plJump{flow})
}

// eval catches what goes wrong in a block or a string.
func (p *perl) eval(n *plNode, want bool) (v []any) {
	scope, locals, pack, depth, nested := p.scope, len(p.locals), p.pack, p.depth, p.p.nested
	stack, callers, arguments := len(p.stack), len(p.callers), p.arrays["_"]
	failure := p.scalarVar("@")
	defer func() {
		e := recover()
		if died, ok := e.(*plDie); ok {
			p.leave(scope, locals, pack)
			p.depth, p.p.nested, p.stack, p.callers, p.arrays["_"] = depth, nested, p.stack[:stack], p.callers[:callers], arguments
			failure.v = died.v
			if v = nil; !want {
				v = []any{nil}
			}
			return
		}
		if e != nil {
			panic(e)
		}
	}()
	body := n.body
	p.scope = &plScope{outer: scope}
	if n.value != "block" {
		var source any
		if len(n.list) > 0 {
			source = p.scalar(n.list[0])
		} else {
			source = p.scalarVar("_").v
		}
		file, line, parser := p.file, p.line, p.parser
		p.evals()
		p.file = "(eval " + itoa(p.evals()) + ")"
		func() {
			defer func() {
				if e, ok := recover().(plSyntax); ok {
					title := p.file
					p.file = file
					if !strings.HasPrefix(e.message, "Can't find string") {
						e.message += "Execution of " + title + " aborted due to compilation errors.\n"
					}
					panic(&plDie{e.message})
				} else if e := recover(); e != nil {
					panic(e)
				}
			}()
			body = p.parse(p.str(source))
		}()
		defer func() { p.file, p.line, p.parser = file, line, parser }()
	}
	failure.v = ""
	v = p.body(body, want)
	p.leave(scope, locals, pack)
	failure.v = ""
	return v
}

var plEvals = "  evals"

func (p *perl) evals() int {
	s := p.scalarVar(plEvals)
	n := p.integer(s.v) + 1
	s.v = n
	return int(n+1) / 2
}

// parse reads source text and defines its functions.
func (p *perl) parse(src string) []*plNode {
	if p.depth > 200 {
		p.p.raise("MemoryError", "")
	}
	p.p.alloc(len(src) * 8)
	known, fixed := map[string]bool{}, map[string]bool{}
	if p.parser != nil {
		known, fixed = p.parser.subs, p.parser.fixed
	}
	parser := &plParser{src: strings.ReplaceAll(src, "\r\n", "\n"), line: 1, file: p.file, pack: p.pack, subs: known, fixed: fixed}
	for _, m := range plSubNames.FindAllStringSubmatch(parser.src, 1000) {
		parser.subs[m[1]] = true
	}
	parser.strict = p.strict
	body := parser.statements("")
	if s := p.strict; s != nil && len(s.errors) > 0 {
		panic(plSyntax{strings.Join(s.errors, ""), p.line})
	}
	p.strict = nil // the names in other files are not known
	p.parser = parser
	var define func(body []*plNode)
	define = func(body []*plNode) {
		for _, n := range body {
			switch {
			case n.op == "sub" && n.name != "":
				p.define(n)
			case n.op == "END":
				p.ends = append(p.ends, n)
			case n.op == "use":
				line, pack := p.line, p.pack
				p.line, p.pack = n.line, n.label
				if p.option {
					p.line = 0
				}
				p.use(n)
				p.line, p.pack = line, pack
			case n.op != "sub" && n.op != "END":
				define(n.body)
				define(n.other)
			}
		}
	}
	define(body)
	return body
}

func (p *perl) doFile(name string, want bool) []any {
	src, err := p.c.readFile(p.c.abs(name))
	if err != nil {
		p.scalarVar("!").v = plErrno(errnos[err.Error()].number)
		return []any{nil}
	}
	file, line, parser := p.file, p.line, p.parser
	p.file = name
	defer func() { p.file, p.line, p.parser = file, line, parser }()
	return p.body(p.parse(src), want)
}

func (p *perl) constant(n *plNode) ([]any, bool) {
	if code := p.sub(n.name); code != nil {
		return p.callSub(code, nil, false), true
	}
	return nil, false
}

func (p *perl) userCall(n *plNode, want bool) []any {
	void := p.void
	p.void = false
	code := p.sub(n.name)
	if code == nil {
		if v, ok := p.library(n, want); ok {
			return v
		}
		if plModules[strings.TrimSuffix(n.name, "::"+n.name[strings.LastIndex(n.name, ":")+1:])] {
			p.unsupported(n.name)
		}
		p.line = n.line
		full := n.name
		if !strings.Contains(full, "::") {
			full = p.pack + "::" + full
		}
		p.die("Undefined subroutine &%s called", full)
	}
	var args []*plScalar
	for _, arg := range n.list {
		args = append(args, p.aliases(arg)...)
	}
	p.line, p.void = n.line, void
	return p.callSub(code, args, want)
}

func (p *perl) callRef(n *plNode, want bool) []any {
	p.void = false
	var code *plCode
	switch f := n.list[0]; f.op {
	case "code":
		code = p.named(f.name)
	case "deref&":
		code = p.code(p.scalar(f.list[0]))
	default:
		code = p.code(p.scalar(f))
	}
	args := p.aliases(n.list[1])
	p.line = n.line
	return p.callSub(code, args, want)
}

func (p *perl) code(v any) *plCode {
	switch v := v.(type) {
	case *plCode:
		return v
	case string:
		if code := p.sub(v); code != nil {
			return code
		}
		p.die("Undefined subroutine &main::%s called", v)
	}
	p.die("Not a CODE reference")
	return nil
}

func (p *perl) mapping(n *plNode) []any {
	items := p.aliases(n.list[0])
	var out []any
	if n.op == "sort" {
		values := p.scalars2values(items)
		if n.body == nil {
			slices.SortStableFunc(values, func(a, b any) int { p.p.tick(); return strings.Compare(p.str(a), p.str(b)) })
			return values
		}
		a, b := p.scalars["a"], p.scalars["b"]
		x, y := &plScalar{}, &plScalar{}
		p.scalars["a"], p.scalars["b"] = x, y
		defer func() { p.scalars["a"], p.scalars["b"] = a, b }()
		slices.SortStableFunc(values, func(a, b any) int {
			x.v, y.v = a, b
			return int(max(-1, min(1, p.integer(p.first(p.body(n.body, false))))))
		})
		return values
	}
	before := p.scalars["_"]
	defer func() { p.scalars["_"] = before }()
	run := func(want bool) []any {
		if len(n.body) == 1 && n.body[0].op != "if" && n.body[0].op != "block" && n.body[0].op != "my" {
			return p.wanted(n.body[0], want)
		}
		return p.doBlock(&plNode{body: n.body}, want)
	}
	for _, item := range items {
		p.p.tick()
		p.scalars["_"] = item
		if n.op == "map" {
			more := run(true)
			p.p.alloc(32 * len(more))
			out = append(out, more...)
		} else if p.truth(p.first(run(false))) {
			p.p.alloc(32)
			out = append(out, item.v)
		}
	}
	return out
}

// How it is started.

func newPerlRandom(seed uint64) *rand.Rand { return rand.New(rand.NewPCG(seed, 1)) }

var plShebang = regexp.MustCompile(`(?m)^#!.*perl.*\n`)

var plShort = regexp.MustCompile(`^(?:0|-?[1-9]\d{0,8})$`)

// perlCommand is the program perl.
func perlCommand(c *call) int {
	var (
		sources, modules   []string
		loop, print, split bool
		inPlace, separator *string
		chomp, check, warn bool
		by                 = ""
		args               = c.args[1:]
		switches, buried   bool
		one, outputs       = false, "\n"
	)
	for len(args) > 0 && len(args[0]) > 1 && args[0][0] == '-' {
		arg := args[0]
		args = args[1:]
		if arg == "--" {
			break
		}
		value := func(rest string) string {
			if rest == "" && len(args) > 0 {
				rest, args = args[0], args[1:]
			}
			return rest
		}
		if name, long := strings.CutPrefix(arg, "--"); long && name != "" {
			switch name {
			case "help":
				c.printf("%s", readFile("perlhelp.txt"))
				return 0
			case "version":
				c.printf("%s", readFile("perlversion.txt"))
				return 0
			}
			fmt.Fprintf(c.err, "Unrecognized switch: --%s  (-h will show valid options).\n", name)
			return 29
		}
	flags:
		for i := 1; i < len(arg); i++ {
			rest := arg[i+1:]
			switch arg[i] {
			case 'e', 'E':
				if rest == "" && len(args) == 0 {
					fmt.Fprintf(c.err, "No code specified for -%c.\n", arg[i])
					return 2
				}
				sources, one = append(sources, value(rest)), true
				break flags
			case 'n':
				loop = true
			case 'p':
				loop, print = true, true
			case 'a':
				loop, split = true, true
			case 'F':
				loop, split, by = true, true, rest
				break flags
			case 'i':
				inPlace = &rest
				break flags
			case 'l':
				chomp = true
				for i+1 < len(arg) && arg[i+1] >= '0' && arg[i+1] <= '7' {
					i++
				}
			case 'g':
				whole := "whole"
				separator = &whole
			case '0':
				digits := ""
				for i+1 < len(arg) && strings.IndexByte("0123456789abcdefABCDEFx", arg[i+1]) >= 0 && !(arg[i+1] == 'e' && len(arg) == i+2) {
					i++
					digits += arg[i : i+1]
				}
				code, _ := strconv.ParseInt(cmpOr(strings.TrimPrefix(digits, "x"), "0"), map[bool]int{true: 16, false: 8}[strings.HasPrefix(digits, "x")], 32)
				text := string([]byte{byte(code)})
				if code == 0o777 || code > 255 {
					text = "whole"
				} else if digits == "0" {
					text = ""
				}
				separator = &text
			case 'M', 'm':
				modules = append(modules, value(rest))
				break flags
			case 'I':
				value(rest)
				break flags
			case 'w', 'W':
				warn = true
			case 'c':
				check = true
			case 's':
				switches = true
			case 'x':
				buried = true
				break flags
			case 't', 'T', 'U', 'X', 'f', 'S', 'u':
			case 'C', 'D', 'd':
				break flags
			case 'v':
				c.printf("%s", readFile("perlversion.txt"))
				return 0
			case 'V':
				if name, ok := strings.CutPrefix(rest, ":"); ok {
					c.printf("%s\n", plConfig(name))
					return 0
				}
				c.printf("%s", readFile("perlconfig.txt"))
				return 0
			case 'h', '?':
				c.printf("%s", readFile("perlhelp.txt"))
				return 0
			case '-', ' ', '\r':
			default:
				fmt.Fprintf(c.err, "Unrecognized switch: -%s  (-h will show valid options).\n", arg[i:])
				return 29
			}
		}
	}
	file, src := "-e", strings.Join(sources, "\n")+"\n"
	if !one {
		file = "-"
		if len(args) == 0 || args[0] == "-" {
			var b strings.Builder
			_, _ = io.Copy(&limitedWriter{&b, maxPySource + 1}, c.in)
			src = b.String()
			args = args[min(1, len(args)):]
		} else {
			file, args = args[0], args[1:]
			text, err := c.readFile(c.abs(file))
			if err != nil {
				fmt.Fprintf(c.err, "Can't open perl script \"%s\": %s\n", file, err)
				if err.Error() == vfs.ErrIsDir.Error() {
					return 25
				}
				return errnos[err.Error()].number
			}
			src = text
		}
	}
	if buried {
		at := plShebang.FindStringIndex(src)
		if at == nil {
			io.WriteString(c.err, "No Perl script found in input\n")
			return 255
		}
		src = src[at[0]:]
	}
	given := [][2]string{}
	for switches && len(args) > 0 && strings.HasPrefix(args[0], "-") {
		name, value, ok := strings.Cut(args[0][1:], "=")
		args = args[1:]
		if name == "-" {
			break
		}
		given = append(given, [2]string{name, map[bool]string{true: value, false: "1"}[ok]})
	}
	if line, _, _ := strings.Cut(src, "\n"); strings.HasPrefix(line, "#!") && strings.Contains(line, " -") && strings.Contains(line[strings.Index(line, " -"):], "w") {
		warn = true
	}
	before := ""
	for _, m := range modules {
		word := "use"
		if strings.HasPrefix(m, "-") {
			word, m = "no", m[1:]
		}
		if name, list, ok := strings.Cut(m, "="); ok {
			m = name + " split(/,/,q{" + list + "})"
		}
		before += word + " " + m + "; "
	}
	if loop {
		src = plLoop(src, print, split, chomp, by)
	}
	run := &perl{file: file, args: args, inPlace: inPlace, warn: warn, loop: loop}
	return c.perl(run, before, src, func(p *perl) {
		if separator != nil {
			switch *separator {
			case "whole":
				p.scalarVar("/").v = nil
			default:
				p.scalarVar("/").v = *separator
			}
		}
		if chomp {
			p.scalarVar("\\").v = outputs
		}
		for _, s := range given {
			p.scalarVar(s[0]).v = s[1]
		}
	}, check)
}

// plLoop wraps a script like the options -n, -p, -a and -l.
func plLoop(src string, print, split, chomp bool, by string) string {
	begin := "LINE: while (defined($_ = readline ARGV)) { "
	if chomp {
		begin += "chomp; "
	}
	if split {
		if by == "" {
			by = "' '"
		} else if by[0] != '/' && by[0] != '"' && by[0] != '\'' {
			by = "/" + strings.ReplaceAll(by, "/", `\/`) + "/"
		}
		begin += "our @F = split(" + by + ", $_, 0); "
	}
	if print {
		return begin + src + "\n;} continue { die \"-p destination: $!\\n\" unless print $_; }"
	}
	return begin + src + "\n;}"
}

type limitedWriter struct {
	w    io.Writer
	left int
}

func (l *limitedWriter) Write(b []byte) (int, error) {
	n := min(len(b), l.left)
	_, _ = l.w.Write(b[:n])
	if l.left -= n; n < len(b) {
		return n, io.ErrShortWrite
	}
	return n, nil
}

// perl runs a script, again for each process that it forks.
func (c *call) perl(options *perl, before, src string, prepare func(p *perl), check bool) int {
	next := forks{}
	seed := rand.Uint64()
	for {
		p := &perl{file: options.file, args: options.args, inPlace: options.inPlace, warn: options.warn, loop: options.loop, c: c, p: newPython(c, options.file, "", nil), seed: seed}
		p.p.fork = next
		status, background, supported := p.main(before, src, prepare, check)
		stay := func() { c.spawn("/usr/bin/perl", append([]string{"perl"}, c.args[1:]...)) }
		if !supported && len(src) > 2000 {
			stay()
		}
		var more bool
		if next, more = p.p.fork.next(status); !more || !c.alive() {
			return status
		}
		if background {
			stay()
		}
	}
}

func (p *perl) main(before, src string, prepare func(p *perl), check bool) (status int, background, supported bool) {
	defer p.p.close()
	defer func() {
		for _, h := range p.handles {
			if h != nil && h.command != nil {
				p.finish(h)
			}
		}
	}()
	defer func() {
		if e := recover(); e != nil {
			if _, ok := e.(detached); !ok {
				panic(e)
			}
			background, supported = true, true
		}
	}()
	p.scalars, p.arrays, p.hashes, p.subs, p.handles = map[string]*plScalar{}, map[string]*plArray{}, map[string]*plHash{}, map[string]*plCode{}, map[string]*plHandle{}
	p.regexps, p.loaded, p.pack, p.scope, p.random = map[string]*plRegex{}, map[string]bool{}, "main", &plScope{}, newPerlRandom(p.seed)
	for name, v := range map[string]any{"0": p.file, "/": "\n", ",": nil, ";": "\x1c", `"`: " ", "^O": "linux", "^W": int64(boolInt(p.warn)), "^T": time.Now().Unix(), "^X": "/usr/bin/perl", "]": "5.038002", "^V": "v5.38.2", "!": plErrno(0), "@": "", "|": int64(0), "?": int64(0)} {
		p.scalarVar(name).v = v
	}
	for _, arg := range p.args {
		p.arrayVar("ARGV").items = append(p.arrayVar("ARGV").items, &plScalar{v: arg})
	}
	for _, dir := range plInc {
		p.arrayVar("INC").items = append(p.arrayVar("INC").items, &plScalar{v: dir})
	}
	for _, name := range p.c.exported() {
		p.entry(p.hashVar("ENV"), name).v = p.c.vars[name].String()
	}
	p.strict = &plStrict{scopes: []map[string]bool{{}}}
	prepare(p)
	root := p.scope
	supported = true
	status = p.guard(func() {
		var body []*plNode
		if before != "" {
			p.option = true
			strict := p.strict
			body = p.parse(before)
			p.option, p.strict = false, strict
			for _, n := range body {
				n.line = 0
			}
		}
		body = append(body, p.parse(src)...)
		if p.parser.end != "" {
			p.handles["DATA"] = &plHandle{name: "DATA", buffer: []byte(p.parser.end), ended: true}
		}
		if check {
			p.p.complain(p.file + " syntax OK\n")
			return
		}
		if flow := p.statements(body); flow.kind == 'r' {
			p.die("Can't return outside a subroutine")
		} else if flow != plFlowNone {
			p.die("Can't \"%s\" outside a loop block", map[byte]string{'n': "next", 'l': "last"}[flow.kind])
		}
	}, &supported)
	for i := len(p.ends) - 1; i >= 0 && supported; i-- {
		n := p.ends[i]
		p.scope, p.pack = root, "main"
		p.scalarVar("?").v = int64(status)
		if ended := p.guard(func() { p.block(n.body) }, &supported); ended != 0 {
			status = ended
		} else {
			status = int(p.integer(p.scalarVar("?").v)) & 255
		}
	}
	return status, false, supported
}

// guard runs a part of the script and returns its status.
func (p *perl) guard(f func(), supported *bool) (status int) {
	defer func() {
		switch e := recover().(type) {
		case nil:
		case pyExit:
			status = e.status
		case pyStop:
			status = 130
		case pyUnsupported:
			*supported = false
		case plSyntax:
			message := e.message
			if !strings.HasPrefix(message, "Can't find string") {
				message += "Execution of " + p.file + " aborted due to compilation errors.\n"
			}
			p.p.complain(message)
			status = 255
		case *plDie:
			p.p.flush()
			p.p.complain(p.str(e.v))
			status = 255
			if n := int(p.integer(p.scalarVar("!").v)) & 255; n != 0 {
				status = n
			} else if n := int(p.integer(p.scalarVar("?").v)) >> 8 & 255; n != 0 {
				status = n
			}
		case plJump:
			*supported = false
		case *pyRaise:
			if e.value.class.name == "MemoryError" {
				p.p.complain("Out of memory!\n")
				status = 1
				return
			}
			*supported = false
		case detached:
			panic(e)
		default: // a fault of this interpreter
			*supported = false
			if pyFault != nil {
				pyFault(e)
			}
		}
	}()
	f()
	return 0
}

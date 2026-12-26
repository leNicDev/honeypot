package shell

import (
	"bufio"
	"io"
	"maps"
	"math"
	"math/rand/v2"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

// awk is mawk, which Ubuntu calls awk.
func awk(c *call) int {
	args := c.args[1:]
	in := &awkRun{c: c, globals: map[string]*awkValue{}, arrays: map[string]awkArray{}, readers: map[string]*bufio.Reader{}, writers: map[string]*awkWriter{}, regexps: map[string]*regexp.Regexp{}}
	for name, value := range map[string]string{"FS": " ", "OFS": " ", "ORS": "\n", "RS": "\n", "SUBSEP": "\x1c", "CONVFMT": "%.6g", "OFMT": "%.6g", "FILENAME": ""} {
		in.setGlobal(name, awkString(value))
	}
	for _, name := range []string{"NF", "NR", "FNR", "RSTART"} {
		in.setGlobal(name, awkNumber(0))
	}
	in.setGlobal("RLENGTH", awkNumber(-1))
	in.seed = float64(time.Now().Unix())
	in.random = rand.New(rand.NewPCG(uint64(in.seed), 1))
	source, given := "", false
	for len(args) > 0 && len(args[0]) > 1 && args[0][0] == '-' {
		flag := args[0]
		args = args[1:]
		if flag == "--" {
			break
		}
		if strings.HasPrefix(flag, "--") || flag == "-W" {
			if flag == "-W" && len(args) > 0 {
				flag, args = "--"+args[0], args[1:]
			}
			if c.replay("awk " + flag) {
				return c.status
			}
			c.printfErr("awk: not an option: %s\n", flag)
			return 2
		}
		value := flag[2:]
		if value == "" {
			if len(args) == 0 {
				c.printfErr("awk: option requires an argument -- %s\n", flag[1:])
				return 2
			}
			value, args = args[0], args[1:]
		}
		switch flag[1] {
		case 'F':
			if value == "t" {
				value = "\t"
			}
			text, _ := unescapeText(value, formatEscapes)
			in.setGlobal("FS", awkString(text))
		case 'v':
			name, v, ok := strings.Cut(value, "=")
			if !ok {
				c.printfErr("awk: improper assignment: -v %s\n", value)
				return 2
			}
			text, _ := unescapeText(v, formatEscapes)
			in.setGlobal(name, awkInput(text))
		case 'f':
			r, err := c.input(value)
			if err != nil {
				c.printfErr("awk: cannot open \"%s\" (%s)\n", value, err)
				return 2
			}
			data, _ := io.ReadAll(io.LimitReader(r, maxScript))
			source, given = source+string(data)+"\n", true
		default:
			c.printfErr("awk: not an option: %s\n", flag)
			return 2
		}
	}
	if !given {
		if len(args) == 0 {
			c.replay("awk")
			return 2
		}
		source, args = args[0], args[1:]
	}
	p := &awkParser{functions: map[string]*awkFunction{}}
	if err := p.parse(source); err != nil {
		c.printfErr("awk: %s\n", err)
		return 2
	}
	in.functions = p.functions
	argv, environment := awkArray{"0": ptr(awkString("awk"))}, awkArray{}
	for i, arg := range args {
		argv[itoa(i+1)] = ptr(awkInput(arg))
	}
	for name, v := range c.vars {
		if v.Exported {
			environment[name] = ptr(awkInput(v.Str))
		}
	}
	in.arrays["ARGV"], in.arrays["ENVIRON"] = argv, environment
	in.setGlobal("ARGC", awkNumber(float64(len(args)+1)))
	return in.run(p.rules)
}

func ptr[T any](v T) *T { return &v }

// awkValue is a number, a string, or both when it came as input.
type awkValue struct {
	kind byte // 0: not set, 'n', 's', or 'i' for input that looks like a number
	n    float64
	s    string
}

type awkArray map[string]*awkValue

func awkNumber(n float64) awkValue { return awkValue{kind: 'n', n: n} }
func awkString(s string) awkValue  { return awkValue{kind: 's', s: s} }

func awkInput(s string) awkValue {
	text := strings.Trim(s, " \t\n\r")
	if text == "" || strings.IndexByte("0123456789+-.", text[0]) < 0 || strings.ContainsAny(text, "xXpP_") {
		return awkString(s)
	}
	n, err := strconv.ParseFloat(text, 64)
	if err != nil && !math.IsInf(n, 0) {
		return awkString(s)
	}
	return awkValue{kind: 'i', n: n, s: s}
}

func leadingFloat(s string) float64 {
	s = strings.TrimLeft(s, " \t\n\r")
	end, digits, dot, exponent := 0, false, false, false
	for ; end < len(s); end++ {
		switch ch := s[end]; {
		case ch >= '0' && ch <= '9':
			digits = true
		case (ch == '+' || ch == '-') && (end == 0 || (s[end-1]|0x20) == 'e' && exponent):
		case ch == '.' && !dot && !exponent:
			dot = true
		case (ch|0x20) == 'e' && digits && !exponent:
			exponent = true
		default:
			goto done
		}
	}
done:
	for ; end > 0; end-- {
		if n, err := strconv.ParseFloat(s[:end], 64); err == nil || math.IsInf(n, 0) {
			return n
		}
	}
	return 0
}

func (v awkValue) number() float64 {
	if v.kind == 's' {
		return leadingFloat(v.s)
	}
	return v.n
}

func (in *awkRun) text(v awkValue) string { return in.textAs(v, "CONVFMT") }

func (in *awkRun) textAs(v awkValue, format string) string {
	if v.kind != 'n' {
		return v.s
	}
	switch {
	case v.n == math.Trunc(v.n) && math.Abs(v.n) < 1e18:
		return strconv.FormatInt(int64(v.n), 10)
	case math.IsNaN(v.n):
		return map[bool]string{true: "-nan", false: "nan"}[math.Signbit(v.n)]
	case math.IsInf(v.n, 0):
		return map[bool]string{true: "inf", false: "-inf"}[v.n > 0]
	}
	spec := in.globals[format].s
	if spec == "%.6g" {
		return formatG(v.n)
	}
	return in.sprintf(spec, []awkValue{v})
}

func formatG(f float64) string { return verb{conversion: 'g'}.float(f) }

func (v awkValue) truth() bool {
	if v.kind == 's' {
		return v.s != ""
	}
	return v.n != 0
}

// Syntax tree.

type awkRule struct {
	begin, end bool
	from, to   *awkNode
	active     bool // within a from, to range
	body       *awkNode
}

type awkFunction struct {
	params []string
	body   *awkNode
}

// awkNode is an expression or statement: op says which, args are its parts.
type awkNode struct {
	op    string
	text  string
	n     float64
	rx    *regexp.Regexp
	local int // number of the variable in its function, counted from 1
	args  []*awkNode
}

type awkToken struct {
	kind  string // "num", "str", "re", "name", "call", "func", "newline", "end", or the text itself
	text  string
	line  int
	space bool // before it
}

type awkParser struct {
	tokens    []awkToken
	pos       int
	depth     int
	params    []string
	noIn      bool // within the head of a for loop
	noGreater bool // within print, where > means a file
	rules     []*awkRule
	functions map[string]*awkFunction
	openCurly int
}

type awkError string

func (e awkError) Error() string { return string(e) }

var awkKeywords = map[string]bool{"BEGIN": true, "END": true, "if": true, "else": true, "while": true, "for": true, "do": true, "break": true, "continue": true, "next": true, "nextfile": true, "exit": true, "return": true, "delete": true, "in": true, "getline": true, "print": true, "printf": true, "function": true}

var awkBuiltins = map[string]bool{"length": true, "substr": true, "index": true, "split": true, "sub": true, "gsub": true, "match": true, "sprintf": true, "sin": true, "cos": true, "atan2": true, "exp": true, "log": true, "sqrt": true, "int": true, "rand": true, "srand": true, "tolower": true, "toupper": true, "system": true, "close": true, "fflush": true, "strftime": true, "systime": true, "mktime": true}

func (p *awkParser) tokenize(src string) {
	line := 1
	add := func(kind, text string, space bool) {
		p.tokens = append(p.tokens, awkToken{kind, text, line, space})
	}
	operand := func() bool { // whether the last token ends an operand, so that / divides
		if len(p.tokens) == 0 {
			return false
		}
		switch last := p.tokens[len(p.tokens)-1]; last.kind {
		case "num", "str", "re", "name", ")", "]", "$", "++", "--":
			return true
		case "func":
			return last.text == "length"
		}
		return false
	}
	space := false
	for i := 0; i < len(src); {
		ch := src[i]
		switch {
		case ch == ' ' || ch == '\t' || ch == '\r':
			i++
			space = true
			continue
		case ch == '\\' && i+1 < len(src) && src[i+1] == '\n':
			i += 2
			line++
			space = true
			continue
		case ch == '#':
			for i < len(src) && src[i] != '\n' {
				i++
			}
			continue
		case ch == '\n':
			add("newline", "\n", space)
			line++
			i++
		case ch >= '0' && ch <= '9' || ch == '.' && i+1 < len(src) && src[i+1] >= '0' && src[i+1] <= '9':
			end := i
			if ch == '0' && i+2 < len(src) && src[i+1]|0x20 == 'x' && isDigit(src[i+2], 16) {
				for end = i + 2; end < len(src) && isDigit(src[end], 16); end++ {
				}
			} else {
				for end < len(src) && (isDigit(src[end], 10) || src[end] == '.') {
					end++
				}
				if end < len(src) && src[end]|0x20 == 'e' {
					after := end + 1
					if after < len(src) && (src[after] == '+' || src[after] == '-') {
						after++
					}
					for after < len(src) && isDigit(src[after], 10) {
						after++
						end = after
					}
				}
			}
			add("num", src[i:end], space)
			i = end
		case ch == '"':
			end := i + 1
			for end < len(src) && src[end] != '"' && src[end] != '\n' {
				if src[end] == '\\' {
					end++
				}
				end++
			}
			if end >= len(src) || src[end] != '"' {
				panic(awkError("line " + itoa(line) + ": runaway string constant \"" + src[i+1:min(len(src), i+12)] + " ..."))
			}
			text, _ := unescapeText(strings.ReplaceAll(src[i+1:end], `\/`, "/"), formatEscapes)
			add("str", text, space)
			i = end + 1
		case ch == '/' && !operand():
			end, inBracket := i+1, false
			for end < len(src) && (src[end] != '/' || inBracket) && src[end] != '\n' {
				switch src[end] {
				case '\\':
					end++
				case '[':
					inBracket = true
				case ']':
					inBracket = false
				}
				end++
			}
			if end >= len(src) || src[end] != '/' {
				panic(awkError("line " + itoa(line) + ": runaway regular expression /" + src[i+1:min(len(src), i+12)] + " ..."))
			}
			add("re", strings.ReplaceAll(src[i+1:end], `\/`, "/"), space)
			i = end + 1
		case ch == '_' || ch|0x20 >= 'a' && ch|0x20 <= 'z':
			end := i
			for end < len(src) && (src[end] == '_' || isDigit(src[end], 10) || src[end]|0x20 >= 'a' && src[end]|0x20 <= 'z') {
				end++
			}
			word := src[i:end]
			switch {
			case word == "func":
				add("function", word, space)
			case awkKeywords[word]:
				add(word, word, space)
			case awkBuiltins[word]:
				add("func", word, space)
			case end < len(src) && src[end] == '(':
				add("call", word, space)
			default:
				add("name", word, space)
			}
			i = end
		default:
			op := src[i : i+1]
			for _, long := range []string{"**=", "**", "&&", "||", "==", "!=", "<=", ">=", ">>", "++", "--", "+=", "-=", "*=", "/=", "%=", "^=", "!~"} {
				if strings.HasPrefix(src[i:], long) {
					op = long
					break
				}
			}
			i += len(op)
			switch {
			case op == "**":
				op = "^"
			case op == "**=":
				op = "^="
			case len(op) == 1 && strings.IndexByte("{}()[];,+-*/%^!<>|?:~$=&", op[0]) < 0:
				_, size := utf8.DecodeRuneInString(src[i-1:])
				panic(awkError("line " + itoa(line) + ": syntax error at or near " + src[i-1:i-1+size]))
			}
			add(op, op, space)
		}
		space = false
		if len(p.tokens) > 200_000 {
			panic(awkError("program limit exceeded: tokens"))
		}
	}
	add("newline", "\n", false)
	add("end", "end of file", false)
}

func (p *awkParser) peek() string { return p.tokens[p.pos].kind }

func (p *awkParser) next() awkToken {
	t := p.tokens[p.pos]
	if p.pos < len(p.tokens)-1 {
		p.pos++
	}
	return t
}

func (p *awkParser) accept(kind string) bool {
	if p.peek() == kind {
		p.next()
		return true
	}
	return false
}

func (p *awkParser) expect(kind string) {
	if !p.accept(kind) {
		p.fail()
	}
}

func (p *awkParser) fail() {
	for p.peek() == "newline" {
		p.next()
	}
	t := p.tokens[p.pos]
	if t.kind == "end" {
		if p.openCurly > 0 {
			panic(awkError("line " + itoa(t.line) + ": missing } near end of file"))
		}
		panic(awkError("line " + itoa(t.line) + ": syntax error at or near end of file"))
	}
	text := t.text
	if t.kind == "re" {
		text = "/" + text + "/"
	} else if t.kind == "str" {
		text = "\"" + text + "\""
	}
	panic(awkError("line " + itoa(t.line) + ": syntax error at or near " + text))
}

func (p *awkParser) skip() { // newlines
	for p.accept("newline") {
	}
}

func (p *awkParser) enter() func() {
	if p.depth++; p.depth > 500 {
		panic(awkError("program limit exceeded: nesting"))
	}
	return func() { p.depth-- }
}

func (p *awkParser) parse(src string) (err error) {
	defer func() {
		if e := recover(); e != nil {
			message, ok := e.(awkError)
			if !ok {
				panic(e)
			}
			err = message
		}
	}()
	p.tokenize(src)
	for {
		for p.peek() == "newline" || p.peek() == ";" {
			p.next()
		}
		if p.peek() == "end" {
			return nil
		}
		if p.accept("function") {
			name := p.next()
			if name.kind != "name" && name.kind != "call" {
				p.pos--
				p.fail()
			}
			p.expect("(")
			p.params = nil
			for !p.accept(")") {
				t := p.next()
				if t.kind != "name" {
					p.pos--
					p.fail()
				}
				p.params = append(p.params, t.text)
				p.accept(",")
				p.skip()
			}
			p.skip()
			f := &awkFunction{params: p.params}
			p.functions[name.text] = f
			f.body = p.block()
			p.params = nil
			continue
		}
		rule := &awkRule{}
		p.rules = append(p.rules, rule)
		switch {
		case p.accept("BEGIN"):
			rule.begin = true
		case p.accept("END"):
			rule.end = true
		case p.peek() != "{":
			rule.from = p.expr()
			if p.accept(",") {
				p.skip()
				rule.to = p.expr()
			}
		}
		if p.peek() == "{" {
			rule.body = p.block()
		} else if rule.begin || rule.end {
			p.fail()
		}
	}
}

func (p *awkParser) block() *awkNode {
	p.expect("{")
	p.openCurly++
	n := &awkNode{op: "block"}
	for {
		for p.peek() == "newline" || p.peek() == ";" {
			p.next()
		}
		if p.accept("}") {
			p.openCurly--
			return n
		}
		n.args = append(n.args, p.statement())
	}
}

// terminate reads the end of a simple statement.
func (p *awkParser) terminate() {
	switch p.peek() {
	case ";", "newline":
		p.next()
	case "}", "end":
	default:
		p.fail()
	}
}

func (p *awkParser) body() *awkNode {
	p.skip()
	if p.accept(";") {
		return &awkNode{op: "block"}
	}
	return p.statement()
}

func (p *awkParser) statement() *awkNode {
	defer p.enter()()
	switch t := p.tokens[p.pos]; t.kind {
	case "{":
		return p.block()
	case "if":
		p.next()
		p.expect("(")
		n := &awkNode{op: "if", args: []*awkNode{p.expr()}}
		p.expect(")")
		n.args = append(n.args, p.body())
		at := p.pos
		for p.peek() == "newline" || p.peek() == ";" {
			p.next()
		}
		if p.accept("else") {
			n.args = append(n.args, p.body())
		} else {
			p.pos = at
		}
		return n
	case "while":
		p.next()
		p.expect("(")
		condition := p.expr()
		p.expect(")")
		if p.accept(";") {
			return &awkNode{op: "while", args: []*awkNode{condition, {op: "block"}}}
		}
		return &awkNode{op: "while", args: []*awkNode{condition, p.body()}}
	case "do":
		p.next()
		body := p.body()
		for p.peek() == "newline" || p.peek() == ";" {
			p.next()
		}
		p.expect("while")
		p.expect("(")
		n := &awkNode{op: "do", args: []*awkNode{p.expr(), body}}
		p.expect(")")
		p.terminate()
		return n
	case "for":
		p.next()
		p.expect("(")
		if p.peek() == "(" || p.peek() == "name" && p.pos+3 < len(p.tokens) && p.tokens[p.pos+1].kind == "in" && p.tokens[p.pos+2].kind == "name" && p.tokens[p.pos+3].kind == ")" {
			if p.peek() == "name" {
				variable := p.name(p.next().text)
				p.next()
				array := p.name(p.next().text)
				p.next()
				return &awkNode{op: "forin", args: []*awkNode{variable, array, p.body()}}
			}
		}
		n := &awkNode{op: "for", args: make([]*awkNode, 4)}
		if p.peek() != ";" {
			n.args[0] = p.simple()
		}
		p.expect(";")
		p.skip()
		if p.peek() != ";" {
			n.args[1] = p.expr()
		}
		p.expect(";")
		p.skip()
		if p.peek() != ")" {
			n.args[2] = p.simple()
		}
		p.expect(")")
		n.args[3] = p.body()
		return n
	case ";":
		p.next()
		return &awkNode{op: "block"}
	}
	n := p.simple()
	p.terminate()
	return n
}

func (p *awkParser) simple() *awkNode {
	t := p.tokens[p.pos]
	ends := func() bool { return slices.Contains([]string{";", "newline", "}", "end"}, p.peek()) }
	switch t.kind {
	case "next", "nextfile", "break", "continue":
		p.next()
		return &awkNode{op: t.kind}
	case "exit", "return":
		p.next()
		n := &awkNode{op: t.kind}
		if !ends() {
			n.args = []*awkNode{p.expr()}
		}
		return n
	case "delete":
		p.next()
		name := p.next()
		if name.kind != "name" {
			p.pos--
			p.fail()
		}
		n := &awkNode{op: "delete", args: []*awkNode{p.name(name.text)}}
		if p.accept("[") {
			n.args = append(n.args, p.list("]")...)
		}
		return n
	case "print", "printf":
		p.next()
		n := &awkNode{op: t.kind}
		p.noGreater = true
		if p.peek() == "(" { // print (a, b) > "file", but also print (a)(b)
			at := p.pos
			p.next()
			p.noGreater = false
			list := p.list(")")
			p.noGreater = true
			if ends() || p.peek() == ">" || p.peek() == ">>" || p.peek() == "|" {
				n.args = list
			} else {
				p.pos = at
			}
		}
		if n.args == nil && !ends() && p.peek() != ">" && p.peek() != ">>" && p.peek() != "|" {
			n.args = []*awkNode{p.expr()}
			for p.accept(",") {
				p.skip()
				n.args = append(n.args, p.expr())
			}
		}
		if redirect := p.peek(); redirect == ">" || redirect == ">>" || redirect == "|" {
			p.next()
			n = &awkNode{op: "redirect", text: redirect, args: []*awkNode{n, p.binary(9)}}
		}
		p.noGreater = false
		return n
	}
	return p.expr()
}

func (p *awkParser) list(end string) []*awkNode {
	noIn, noGreater := p.noIn, p.noGreater
	p.noIn, p.noGreater = false, false
	defer func() { p.noIn, p.noGreater = noIn, noGreater }()
	var list []*awkNode
	p.skip()
	for !p.accept(end) {
		if len(list) > 0 {
			p.expect(",")
			p.skip()
		}
		list = append(list, p.expr())
		p.skip()
	}
	return list
}

func (p *awkParser) name(text string) *awkNode {
	return &awkNode{op: "name", text: text, local: slices.Index(p.params, text) + 1}
}

func (n *awkNode) isPlace() bool { return n.op == "name" || n.op == "[" || n.op == "$" }

func (p *awkParser) expr() *awkNode {
	defer p.enter()()
	left := p.ternary()
	switch op := p.peek(); op {
	case "=", "+=", "-=", "*=", "/=", "%=", "^=":
		if left.isPlace() {
			p.next()
			p.skip()
			return &awkNode{op: op, args: []*awkNode{left, p.expr()}}
		}
		// !x = y and a == b = c assign to the last operand.
		at := left
		for len(at.args) > 0 && at.op != "group" {
			last := &at.args[len(at.args)-1]
			if (*last).isPlace() {
				p.next()
				p.skip()
				*last = &awkNode{op: op, args: []*awkNode{*last, p.expr()}}
				return left
			}
			at = *last
		}
	}
	return left
}

func (p *awkParser) ternary() *awkNode {
	condition := p.binary(0)
	if !p.accept("?") {
		return condition
	}
	p.skip()
	yes := p.expr()
	p.skip()
	p.expect(":")
	p.skip()
	return &awkNode{op: "?", args: []*awkNode{condition, yes, p.expr()}}
}

// binary parses operators from the given level on: || && in ~ comparison
// concatenation sum product.
func (p *awkParser) binary(level int) *awkNode {
	defer p.enter()()
	if level > 7 {
		if level == 9 { // the target of a redirection
			return p.unary()
		}
		return p.unary()
	}
	left := p.binary(level + 1)
	for {
		op := p.peek()
		switch {
		case level == 0 && op == "||", level == 1 && op == "&&":
			p.next()
			p.skip()
			left = &awkNode{op: op, args: []*awkNode{left, p.binary(level + 1)}}
		case level == 2 && op == "in" && !p.noIn:
			p.next()
			name := p.next()
			if name.kind != "name" {
				p.pos--
				p.fail()
			}
			left = &awkNode{op: "in", args: []*awkNode{p.name(name.text), left}}
		case level == 3 && (op == "~" || op == "!~"):
			p.next()
			left = &awkNode{op: op, args: []*awkNode{left, p.binary(4)}}
		case level == 4 && (slices.Contains([]string{"<", "<=", "==", "!=", ">="}, op) || op == ">" && !p.noGreater):
			p.next()
			return &awkNode{op: op, args: []*awkNode{left, p.binary(5)}}
		case level == 4 && op == "|" && p.pos+1 < len(p.tokens) && p.tokens[p.pos+1].kind == "getline":
			p.next()
			p.next()
			n := &awkNode{op: "getline", text: "|", args: []*awkNode{left}}
			if k := p.peek(); k == "name" || k == "$" {
				n.args = append(n.args, p.primary())
			}
			left = n
		case level == 5 && (slices.Contains([]string{"num", "str", "name", "call", "func", "$", "!", "(", "-", "+", "++", "--", "re"}, op)):
			if op == "-" || op == "+" || op == "!" && false {
				return left
			}
			left = &awkNode{op: "concat", args: []*awkNode{left, p.binary(6)}}
		case level == 6 && (op == "+" || op == "-"), level == 7 && (op == "*" || op == "/" || op == "%"):
			p.next()
			left = &awkNode{op: op, args: []*awkNode{left, p.binary(level + 1)}}
		default:
			return left
		}
	}
}

func (p *awkParser) unary() *awkNode {
	switch op := p.peek(); op {
	case "!", "-", "+":
		p.next()
		return &awkNode{op: "unary" + op, args: []*awkNode{p.unary()}}
	}
	return p.power()
}

func (p *awkParser) power() *awkNode {
	left := p.postfix()
	if p.accept("^") {
		return &awkNode{op: "^", args: []*awkNode{left, p.unary()}} // from right to left
	}
	return left
}

func (p *awkParser) postfix() *awkNode {
	n := p.primary()
	if op := p.peek(); n.isPlace() && (op == "++" || op == "--") {
		p.next()
		return &awkNode{op: "post" + op, args: []*awkNode{n}}
	}
	return n
}

func (p *awkParser) primary() *awkNode {
	defer p.enter()()
	t := p.next()
	switch t.kind {
	case "num":
		n, err := strconv.ParseFloat(t.text, 64)
		if err != nil {
			if i, err := strconv.ParseUint(t.text, 0, 64); err == nil {
				n = float64(i)
			}
		}
		return &awkNode{op: "num", n: n}
	case "str":
		return &awkNode{op: "str", text: t.text}
	case "re":
		rx, err := awkRegexp(t.text)
		if err != nil {
			panic(awkError("line " + itoa(t.line) + ": regular expression compile failed (" + err.Error() + ")\n" + t.text))
		}
		return &awkNode{op: "re", text: t.text, rx: rx}
	case "$":
		if op := p.peek(); op == "++" || op == "--" || op == "-" {
			return &awkNode{op: "$", args: []*awkNode{p.unary2()}}
		}
		return &awkNode{op: "$", args: []*awkNode{p.primary()}}
	case "++", "--":
		n := p.primary()
		if !n.isPlace() {
			p.pos--
			p.fail()
		}
		return &awkNode{op: "pre" + t.kind, args: []*awkNode{n}}
	case "(":
		list := p.list(")")
		if len(list) == 1 {
			return &awkNode{op: "group", args: list}
		}
		if len(list) > 1 && p.peek() == "in" {
			return &awkNode{op: "index", args: list}
		}
	case "name":
		if p.accept("[") {
			list := p.list("]")
			if len(list) == 0 {
				p.pos--
				p.fail()
			}
			return &awkNode{op: "[", args: append([]*awkNode{p.name(t.text)}, list...)}
		}
		return p.name(t.text)
	case "call":
		p.expect("(")
		return &awkNode{op: "call", text: t.text, n: float64(t.line), args: p.list(")")}
	case "func":
		n := &awkNode{op: "func", text: t.text}
		if p.accept("(") {
			n.args = p.list(")")
		} else if t.text != "length" {
			p.fail()
		}
		return n
	case "getline":
		n := &awkNode{op: "getline"}
		if k := p.peek(); k == "name" || k == "$" {
			n.args = []*awkNode{nil, p.primary()}
		}
		if p.accept("<") {
			n.text = "<"
			file := p.primary()
			if n.args == nil {
				n.args = []*awkNode{file}
			} else {
				n.args[0] = file
			}
		}
		return n
	}
	p.pos--
	p.fail()
	return nil
}

func (p *awkParser) unary2() *awkNode {
	if p.peek() == "-" {
		p.next()
		return &awkNode{op: "unary-", args: []*awkNode{p.primary()}}
	}
	return p.primary()
}

func awkRegexp(text string) (*regexp.Regexp, error) {
	if len(text) > 10_000 {
		return nil, awkError("too long")
	}
	// A backslash before an ordinary character means that character.
	var b strings.Builder
	b.WriteString("(?s)")
	for i := 0; i < len(text); i++ {
		switch ch := text[i]; {
		case ch == '\\' && i+1 < len(text):
			i++
			if strings.IndexByte("dDwWsSbBpPQEAzCxuU", text[i]) >= 0 || text[i] >= '1' && text[i] <= '9' {
				b.WriteByte(text[i])
			} else {
				b.WriteString(text[i-1 : i+1])
			}
		case ch == '[':
			end := bracketEnd(text, i)
			b.WriteString(text[i:end])
			i = end - 1
		case ch == '{' && (i == 0 || i+1 == len(text) || text[i+1] < '0' || text[i+1] > '9'):
			b.WriteString(`\{`)
		default:
			b.WriteByte(ch)
		}
	}
	return regexp.Compile(b.String())
}

// Execution.

type awkFlow int

const (
	awkOn awkFlow = iota
	awkBreak
	awkContinue
	awkNext
	awkNextFile
	awkReturn
	awkExit
)

type awkLocal struct {
	value awkValue
	array awkArray
}

type awkWriter struct {
	io.Writer
	buffer  *buffer // of a command
	command string
}

type awkRun struct {
	c         *call
	globals   map[string]*awkValue
	arrays    map[string]awkArray
	functions map[string]*awkFunction
	frame     []*awkLocal
	depth     int
	flow      awkFlow
	result    awkValue
	status    int

	line       string
	fields     []string
	split      bool // fields are up to date with line
	stale      bool // line is not up to date with fields
	input      *bufio.Reader
	argument   int
	usedFile   bool
	readers    map[string]*bufio.Reader
	statuses   map[string]int
	writers    map[string]*awkWriter
	regexps    map[string]*regexp.Regexp
	random     *rand.Rand
	seed       float64
	memory     int
	statements int
}

func (in *awkRun) setGlobal(name string, v awkValue) {
	if old := in.globals[name]; old != nil {
		*old = v
	} else {
		in.globals[name] = &v
	}
}

func (in *awkRun) fatal(message string) { panic(awkError(message)) }

func (in *awkRun) run(rules []*awkRule) (status int) {
	defer func() {
		if e := recover(); e != nil {
			message, ok := e.(awkError)
			if !ok {
				panic(e)
			}
			in.c.printfErr("awk: %s\n", message)
			status = 2
		}
	}()
	reads := false
	for _, rule := range rules {
		reads = reads || !rule.begin
		if rule.begin && in.flow != awkExit {
			in.exec(rule.body)
			if in.flow != awkExit {
				in.flow = awkOn
			}
		}
	}
	if reads && in.flow != awkExit {
		for in.c.alive() {
			line, ok := in.readMain()
			if !ok {
				break
			}
			in.setLine(line)
			for _, rule := range rules {
				if rule.begin || rule.end || !in.matches(rule) {
					continue
				}
				if rule.body == nil {
					in.write(in.c.out, in.record()+in.text(*in.globals["ORS"]))
				} else {
					in.exec(rule.body)
				}
				if in.flow == awkNext || in.flow == awkNextFile || in.flow == awkExit {
					break
				}
			}
			if in.flow == awkExit {
				break
			}
			if in.flow == awkNextFile {
				in.input = nil
			}
			in.flow = awkOn
		}
	}
	if in.c.alive() {
		if in.flow = awkOn; reads {
			for _, rule := range rules {
				if rule.end {
					in.exec(rule.body)
				}
				if in.flow == awkExit {
					break
				}
			}
		}
	}
	for _, name := range slices.Sorted(maps.Keys(in.writers)) {
		in.close(name)
	}
	return in.status
}

func (in *awkRun) write(w io.Writer, s string) { io.WriteString(w, s) }

// readMain reads a record from the files named as arguments.
func (in *awkRun) readMain() (string, bool) {
	for {
		if in.input == nil {
			argc := int(in.globals["ARGC"].number())
			found := false
			for in.argument+1 < argc && !found {
				in.argument++
				v := in.arrays["ARGV"][itoa(in.argument)]
				if v == nil || in.text(*v) == "" {
					continue
				}
				arg := in.text(*v)
				if name, value, ok := strings.Cut(arg, "="); ok && name != "" && isName(name) {
					text, _ := unescapeText(value, formatEscapes)
					in.setGlobal(name, awkInput(text))
					continue
				}
				found = true
				r, err := in.c.input(arg)
				if err == nil && in.c.isDir(arg) && arg != "-" {
					err = awkError("Is a directory")
				}
				in.usedFile = true
				if err != nil {
					in.c.printfErr("awk: cannot open \"%s\" (%s)\n", arg, err)
					in.status = 2
					found = false
					continue
				}
				in.input = bufio.NewReader(r)
				in.setGlobal("FILENAME", awkInput(arg))
			}
			if !found {
				if in.usedFile {
					return "", false
				}
				in.usedFile = true
				in.input = bufio.NewReader(in.c.in)
			}
			in.setGlobal("FNR", awkNumber(0))
		}
		if line, ok := in.readRecord(in.input); ok {
			in.setGlobal("NR", awkNumber(in.globals["NR"].number()+1))
			in.setGlobal("FNR", awkNumber(in.globals["FNR"].number()+1))
			return line, true
		}
		in.input = nil
	}
}

func isName(s string) bool {
	for i := range len(s) {
		if s[i] != '_' && (s[i]|0x20 < 'a' || s[i]|0x20 > 'z') && (i == 0 || !isDigit(s[i], 10)) {
			return false
		}
	}
	return s != ""
}

func (in *awkRun) readRecord(r *bufio.Reader) (string, bool) {
	separator := in.text(*in.globals["RS"])
	if separator == "\n" {
		line, err := readLine(r)
		return line, err == nil
	}
	var b []byte
	var rx *regexp.Regexp
	if len(separator) > 1 {
		rx = in.regexp(separator)
	}
	if separator == "" { // paragraphs
		for {
			ch, err := r.ReadByte()
			if err != nil {
				return "", false
			}
			if ch != '\n' {
				r.UnreadByte()
				break
			}
		}
	}
	for n := 0; len(b) < maxText; n++ {
		ch, err := r.ReadByte()
		if err != nil {
			if len(b) == 0 {
				return "", false
			}
			return strings.TrimSuffix(string(b), map[bool]string{true: "\n"}[separator == ""]), true
		}
		b = append(b, ch)
		switch {
		case separator == "":
			if ch == '\n' && len(b) > 1 && b[len(b)-2] == '\n' {
				return string(b[:len(b)-2]), true
			}
		case rx == nil:
			if ch == separator[0] {
				return string(b[:len(b)-1]), true
			}
		default:
			if at := rx.FindIndex(b); at != nil && at[1] > at[0] {
				if next, err := r.Peek(1); err != nil || !(func() bool {
					more := rx.FindIndex(append(slices.Clone(b), next[0]))
					return more != nil && more[1] > at[1]
				})() {
					return string(b[:at[0]]), true
				}
			}
			if len(b) > 64<<10 { // looking through it again and again takes too long
				return string(b), true
			}
		}
		if n%4096 == 0 && !in.c.alive() {
			return "", false
		}
	}
	return string(b), true
}

func (in *awkRun) setLine(line string) {
	in.line, in.split, in.stale = line, false, false
}

func (in *awkRun) splitFields() {
	if in.split {
		return
	}
	in.split = true
	in.fields = in.splitText(in.line, in.text(*in.globals["FS"]), nil)
	in.setGlobal("NF", awkNumber(float64(len(in.fields))))
}

// maxPieces is how many parts a text is taken apart into.
const maxPieces = maxText / 16

func (in *awkRun) few(found [][]int) [][]int {
	if len(found) >= maxPieces {
		in.fatal("run time error: out of memory")
	}
	return found
}

func (in *awkRun) splitText(s, separator string, rx *regexp.Regexp) []string {
	if rx == nil && len(separator) < 2 && len(s) > maxPieces && (separator == "" || strings.Count(s, separator) >= maxPieces) {
		in.fatal("run time error: out of memory")
	}
	switch {
	case rx == nil && separator == " ":
		return strings.FieldsFunc(s, func(r rune) bool { return r == ' ' || r == '\t' || r == '\n' })
	case s == "":
		return nil
	case rx == nil && separator == "":
		return strings.Split(s, "")
	case rx == nil && len(separator) == 1 && separator != "\\":
		return strings.Split(s, separator)
	case rx == nil:
		rx = in.regexp(separator)
	}
	var list []string
	last := 0
	for _, at := range in.few(rx.FindAllStringIndex(s, maxPieces)) {
		if at[1] > at[0] {
			list = append(list, s[last:at[0]])
			last = at[1]
		}
	}
	return append(list, s[last:])
}

func (in *awkRun) record() string {
	if in.stale {
		in.line = strings.Join(in.fields, in.text(*in.globals["OFS"]))
		in.stale = false
	}
	return in.line
}

func (in *awkRun) matches(rule *awkRule) bool {
	if rule.from == nil {
		return true
	}
	if rule.to == nil {
		return in.eval(rule.from).truth()
	}
	if !rule.active {
		if !in.eval(rule.from).truth() {
			return false
		}
		rule.active = true
	}
	if in.eval(rule.to).truth() {
		rule.active = false
	}
	return true
}

func (in *awkRun) tick() bool {
	if in.statements++; in.statements%256 == 0 && !in.c.alive() {
		in.flow = awkExit
	}
	return in.flow != awkExit
}

func (in *awkRun) exec(n *awkNode) {
	if n == nil || !in.tick() {
		return
	}
	loop := func(body *awkNode) bool { // whether to go on
		in.exec(body)
		if in.flow == awkBreak {
			in.flow = awkOn
			return false
		}
		if in.flow == awkContinue {
			in.flow = awkOn
		}
		return in.flow == awkOn && in.tick()
	}
	switch n.op {
	case "block":
		for _, statement := range n.args {
			if in.exec(statement); in.flow != awkOn {
				return
			}
		}
	case "if":
		if in.eval(n.args[0]).truth() {
			in.exec(n.args[1])
		} else if len(n.args) > 2 {
			in.exec(n.args[2])
		}
	case "while":
		for in.eval(n.args[0]).truth() && loop(n.args[1]) {
		}
	case "do":
		for loop(n.args[1]) && in.eval(n.args[0]).truth() {
		}
	case "for":
		if n.args[0] != nil {
			in.exec(n.args[0])
		}
		for (n.args[1] == nil || in.eval(n.args[1]).truth()) && loop(n.args[3]) {
			if n.args[2] != nil {
				in.exec(n.args[2])
			}
		}
	case "forin":
		array := in.array(n.args[1])
		for _, key := range awkOrder(array) {
			if array[key] == nil {
				continue
			}
			in.assign(n.args[0], awkInput(key))
			if !loop(n.args[2]) {
				break
			}
		}
	case "break":
		in.flow = awkBreak
	case "continue":
		in.flow = awkContinue
	case "next":
		in.flow = awkNext
	case "nextfile":
		in.flow = awkNextFile
	case "exit":
		if len(n.args) > 0 {
			in.status = int(in.eval(n.args[0]).number()) & 255
		}
		in.flow = awkExit
	case "return":
		in.result = awkValue{}
		if len(n.args) > 0 {
			in.result = in.eval(n.args[0])
		}
		in.flow = awkReturn
	case "delete":
		array := in.array(n.args[0])
		if len(n.args) > 1 {
			delete(array, in.key(n.args[1:]))
		} else {
			clear(array)
		}
	case "print", "printf":
		in.write(in.c.out, in.output(n))
	case "redirect":
		text := in.output(n.args[0])
		name := in.text(in.eval(n.args[1]))
		if w := in.writer(n.text, name); w != nil {
			in.write(w, text)
		}
	default:
		in.eval(n)
	}
}

// awkOrder is the order in which mawk walks over an array: numbers from the
// last hash bucket on, which for small lists means upwards.
func awkOrder(array awkArray) []string {
	keys := slices.Collect(maps.Keys(array))
	slices.SortFunc(keys, func(a, b string) int {
		x, errX := strconv.Atoi(a)
		y, errY := strconv.Atoi(b)
		switch {
		case errX == nil && errY == nil:
			return x - y
		case errX == nil:
			return -1
		case errY == nil:
			return 1
		}
		return strings.Compare(a, b)
	})
	return keys
}

func (in *awkRun) output(n *awkNode) string {
	if n.op == "printf" {
		if len(n.args) == 0 {
			in.fatal("run time error: no arguments in call to printf")
		}
		values := make([]awkValue, len(n.args)-1)
		format := in.text(in.eval(n.args[0]))
		for i := range values {
			values[i] = in.eval(n.args[i+1])
		}
		return in.sprintf(format, values)
	}
	end := in.text(*in.globals["ORS"])
	if len(n.args) == 0 {
		return in.record() + end
	}
	parts := make([]string, len(n.args))
	for i, arg := range n.args {
		parts[i] = in.textAs(in.eval(arg), "OFMT")
	}
	return strings.Join(parts, in.text(*in.globals["OFS"])) + end
}

func (in *awkRun) writer(kind, name string) io.Writer {
	if w := in.writers[name]; w != nil {
		return w
	}
	switch {
	case name == "/dev/stdout" || name == "-" || name == "/dev/fd/1":
		return in.c.out
	case name == "/dev/stderr" || name == "/dev/fd/2":
		return in.c.err
	case len(in.writers) >= 200:
		in.fatal("run time error: too many open files")
	case kind == "|":
		b := &buffer{}
		in.writers[name] = &awkWriter{Writer: b, buffer: b, command: name}
	default:
		f, err := in.c.create(name, kind == ">>")
		if err != nil {
			in.fatal("cannot open \"" + name + "\" for output (" + err.Error() + ")")
		}
		in.writers[name] = &awkWriter{Writer: f}
	}
	return in.writers[name]
}

// shell runs a command and returns its exit status.
func (in *awkRun) shell(command string, input io.Reader, out io.Writer) int {
	sub := in.c.subshell()
	if input != nil {
		sub.in = input
	}
	sub.out = out
	return (&call{Shell: sub, args: []string{"awk"}, called: "awk"}).runProgram([]string{"sh", "-c", command}, nil, 0, 0)
}

func (in *awkRun) close(name string) float64 {
	result := -1.0
	if w := in.writers[name]; w != nil {
		result = 0
		if delete(in.writers, name); w.buffer != nil {
			result = float64(in.shell(w.command, strings.NewReader(string(w.buffer.bytes())), in.c.out))
		}
	}
	if in.readers[name] != nil {
		delete(in.readers, name)
		result = float64(in.statuses[name])
	}
	return result
}

func (in *awkRun) getline(n *awkNode) awkValue {
	var place *awkNode
	if len(n.args) > 1 {
		place = n.args[1]
	}
	var line string
	var ok bool
	if n.text == "" {
		if line, ok = in.readMain(); !ok {
			return awkNumber(0)
		}
	} else {
		name := in.text(in.eval(n.args[0]))
		r := in.readers[name]
		if r == nil {
			if len(in.readers) >= 200 {
				return awkNumber(-1)
			}
			if n.text == "|" {
				out := &buffer{}
				status := in.shell(name, nil, out)
				if in.statuses == nil {
					in.statuses = map[string]int{}
				}
				in.statuses[name] = status
				r = bufio.NewReader(strings.NewReader(string(out.bytes())))
			} else {
				f, err := in.c.input(name)
				if err != nil || in.c.isDir(name) && name != "-" {
					return awkNumber(-1)
				}
				r = bufio.NewReader(f)
			}
			in.readers[name] = r
		}
		if line, ok = in.readRecord(r); !ok {
			return awkNumber(0)
		}
		if n.text == "|" {
			in.setGlobal("NR", awkNumber(in.globals["NR"].number()+1))
		}
	}
	if place != nil {
		in.assign(place, awkInput(line))
	} else {
		in.setLine(line)
	}
	return awkNumber(1)
}

func (in *awkRun) regexp(text string) *regexp.Regexp {
	rx := in.regexps[text]
	if rx == nil {
		var err error
		if rx, err = awkRegexp(text); err != nil {
			in.fatal("run time error: regular expression compile failed (" + strings.TrimPrefix(err.Error(), "error parsing regexp: ") + ")\n" + text)
		}
		if len(in.regexps) > 500 {
			clear(in.regexps)
		}
		in.regexps[text] = rx
	}
	return rx
}

func (in *awkRun) pattern(n *awkNode) *regexp.Regexp {
	if n.op == "re" {
		return n.rx
	}
	return in.regexp(in.text(in.eval(n)))
}

func (in *awkRun) array(n *awkNode) awkArray {
	if n.local > 0 && n.local <= len(in.frame) {
		local := in.frame[n.local-1]
		if local.array == nil {
			local.array = awkArray{}
		}
		return local.array
	}
	if in.arrays[n.text] == nil {
		in.arrays[n.text] = awkArray{}
	}
	return in.arrays[n.text]
}

func (in *awkRun) key(parts []*awkNode) string {
	if len(parts) == 1 {
		if parts[0].op == "index" {
			parts = parts[0].args
		} else {
			return in.text(in.eval(parts[0]))
		}
	}
	keys := make([]string, len(parts))
	for i, part := range parts {
		keys[i] = in.text(in.eval(part))
	}
	return strings.Join(keys, in.text(*in.globals["SUBSEP"]))
}

func (in *awkRun) grow(bytes int) {
	if in.memory += bytes; in.memory > 2*maxText || in.memory > fairMemory && in.c.Host.memoryTaken() > shortMemory {
		in.fatal("run time error: out of memory")
	}
}

func (in *awkRun) assign(n *awkNode, v awkValue) {
	if len(v.s) > maxText {
		in.fatal("run time error: out of memory")
	}
	switch n.op {
	case "name":
		if n.local > 0 && n.local <= len(in.frame) {
			in.frame[n.local-1].value = v
			return
		}
		if n.text == "NF" {
			in.splitFields()
			in.resize(int(v.number()))
			return
		}
		if n.text == "FS" || n.text == "RS" { // the current line is split as before
			in.splitFields()
		}
		if in.globals[n.text] == nil {
			in.grow(len(n.text) + 64)
		}
		in.setGlobal(n.text, v)
	case "[":
		array, key := in.array(n.args[0]), in.key(n.args[1:])
		if old := array[key]; old != nil {
			in.grow(max(0, len(v.s)-len(old.s)))
			*old = v
		} else {
			in.grow(len(key) + len(v.s) + 80)
			array[key] = &v
		}
	case "$":
		at := int(in.eval(n.args[0]).number())
		if at < 0 {
			in.fatal("run time error: negative field index $" + itoa(at))
		}
		if at == 0 {
			in.setLine(in.text(v))
			return
		}
		if in.splitFields(); at > len(in.fields) {
			in.resize(at)
		}
		in.fields[at-1], in.stale = in.text(v), true
	}
}

func (in *awkRun) resize(n int) {
	if n < 0 || n > 100_000 {
		in.fatal("run time error: field index out of range")
	}
	for len(in.fields) < n {
		in.fields = append(in.fields, "")
	}
	in.fields, in.stale = in.fields[:n], true
	in.setGlobal("NF", awkNumber(float64(n)))
}

func (in *awkRun) field(at int) awkValue {
	switch {
	case at < 0:
		in.fatal("run time error: negative field index $" + itoa(at))
	case at == 0:
		return awkInput(in.record())
	}
	if in.splitFields(); at > len(in.fields) {
		return awkValue{}
	}
	return awkInput(in.fields[at-1])
}

func awkBool(b bool) awkValue { return awkNumber(float64(boolInt(b))) }

func (in *awkRun) arithmetic(op string, a, b float64) awkValue {
	switch op[0] {
	case '+':
		return awkNumber(a + b)
	case '-':
		return awkNumber(a - b)
	case '*':
		return awkNumber(a * b)
	case '/':
		if b == 0 && a == 0 {
			return awkNumber(math.Copysign(math.NaN(), -1))
		}
		return awkNumber(a / b)
	case '%':
		return awkNumber(math.Mod(a, b))
	}
	return awkNumber(math.Pow(a, b))
}

func (in *awkRun) eval(n *awkNode) awkValue {
	if in.depth++; in.depth > 2000 {
		in.fatal("function call nesting too deep")
	}
	defer func() { in.depth-- }()
	switch n.op {
	case "num":
		return awkNumber(n.n)
	case "str":
		return awkString(n.text)
	case "group":
		return in.eval(n.args[0])
	case "re":
		return awkBool(n.rx.MatchString(in.record()))
	case "name":
		if n.local > 0 && n.local <= len(in.frame) {
			return in.frame[n.local-1].value
		}
		if n.text == "NF" {
			in.splitFields()
		}
		if v := in.globals[n.text]; v != nil {
			return *v
		}
		return awkValue{}
	case "[":
		array, key := in.array(n.args[0]), in.key(n.args[1:])
		v := array[key]
		if v == nil { // looking creates it
			in.grow(len(key) + 80)
			v = &awkValue{}
			array[key] = v
		}
		return *v
	case "$":
		return in.field(int(in.eval(n.args[0]).number()))
	case "=":
		v := in.eval(n.args[1])
		in.assign(n.args[0], v)
		return v
	case "+=", "-=", "*=", "/=", "%=", "^=":
		by := in.eval(n.args[1]).number()
		v := in.arithmetic(n.op, in.eval(n.args[0]).number(), by)
		in.assign(n.args[0], v)
		return v
	case "pre++", "pre--", "post++", "post--":
		old := in.eval(n.args[0]).number()
		v := old + 1
		if strings.HasSuffix(n.op, "--") {
			v = old - 1
		}
		in.assign(n.args[0], awkNumber(v))
		if strings.HasPrefix(n.op, "post") {
			v = old
		}
		return awkNumber(v)
	case "unary!":
		return awkBool(!in.eval(n.args[0]).truth())
	case "unary-":
		return awkNumber(-in.eval(n.args[0]).number())
	case "unary+":
		return awkNumber(in.eval(n.args[0]).number())
	case "+", "-", "*", "/", "%", "^":
		a := in.eval(n.args[0]).number()
		return in.arithmetic(n.op, a, in.eval(n.args[1]).number())
	case "concat":
		a := in.text(in.eval(n.args[0]))
		b := in.text(in.eval(n.args[1]))
		if len(a)+len(b) > maxText {
			in.fatal("run time error: out of memory")
		}
		return awkString(a + b)
	case "&&":
		return awkBool(in.eval(n.args[0]).truth() && in.eval(n.args[1]).truth())
	case "||":
		return awkBool(in.eval(n.args[0]).truth() || in.eval(n.args[1]).truth())
	case "?":
		if in.eval(n.args[0]).truth() {
			return in.eval(n.args[1])
		}
		return in.eval(n.args[2])
	case "~", "!~":
		s := in.text(in.eval(n.args[0]))
		return awkBool(in.pattern(n.args[1]).MatchString(s) == (n.op == "~"))
	case "in":
		_, ok := in.array(n.args[0])[in.key(n.args[1:])]
		return awkBool(ok)
	case "<", "<=", "==", "!=", ">", ">=":
		a := in.eval(n.args[0])
		b := in.eval(n.args[1])
		var order int
		if a.kind == 's' || b.kind == 's' {
			order = strings.Compare(in.text(a), in.text(b))
		} else {
			switch {
			case a.n < b.n:
				order = -1
			case a.n > b.n:
				order = 1
			}
		}
		return awkBool(map[string]bool{"<": order < 0, "<=": order <= 0, "==": order == 0, "!=": order != 0, ">": order > 0, ">=": order >= 0}[n.op])
	case "getline":
		return in.getline(n)
	case "call":
		return in.function(n)
	case "func":
		return in.builtin(n)
	}
	return awkValue{}
}

func (in *awkRun) function(n *awkNode) awkValue {
	f := in.functions[n.text]
	if f == nil {
		in.fatal("line " + itoa(int(n.n)) + ": function " + n.text + " never defined")
	}
	if len(n.args) > len(f.params) {
		in.fatal("line " + itoa(int(n.n)) + ": too many arguments in call to " + n.text)
	}
	if in.depth > 1000 {
		in.fatal("function call nesting too deep")
	}
	frame := make([]*awkLocal, len(f.params))
	type passed struct {
		local *awkLocal
		node  *awkNode
	}
	var maybe []passed
	for i := range frame {
		frame[i] = &awkLocal{}
		if i >= len(n.args) {
			continue
		}
		arg := n.args[i]
		if arg.op != "name" {
			frame[i].value = in.eval(arg)
			continue
		}
		if arg.local > 0 && arg.local <= len(in.frame) {
			local := in.frame[arg.local-1]
			if frame[i].value, frame[i].array = local.value, local.array; local.array == nil && local.value.kind == 0 {
				maybe = append(maybe, passed{frame[i], arg})
			}
			continue
		}
		if array, ok := in.arrays[arg.text]; ok {
			frame[i].array = array
		} else if frame[i].value = in.eval(arg); frame[i].value.kind == 0 {
			maybe = append(maybe, passed{frame[i], arg})
		}
	}
	old, depth := in.frame, in.depth
	in.frame = frame
	in.exec(f.body)
	in.frame, in.depth = old, depth
	for _, m := range maybe { // the function made an array of it
		if m.local.array != nil {
			if m.node.local > 0 {
				in.frame[m.node.local-1].array = m.local.array
			} else {
				in.arrays[m.node.text] = m.local.array
			}
		}
	}
	result := awkValue{}
	if in.flow == awkReturn {
		in.flow, result = awkOn, in.result
	}
	return result
}

func (in *awkRun) builtin(n *awkNode) awkValue {
	text := func(i int) string {
		if i < len(n.args) {
			return in.text(in.eval(n.args[i]))
		}
		return ""
	}
	number := func(i int) float64 {
		if i < len(n.args) {
			return in.eval(n.args[i]).number()
		}
		return 0
	}
	need := func(least, most int) {
		if len(n.args) < least || len(n.args) > most {
			in.fatal("line 1: wrong number of arguments in call to " + n.text)
		}
	}
	switch n.text {
	case "length":
		if len(n.args) == 0 {
			return awkNumber(float64(len(in.record())))
		}
		if arg := n.args[0]; arg.op == "name" {
			if arg.local > 0 && arg.local <= len(in.frame) && in.frame[arg.local-1].array != nil || arg.local == 0 && in.arrays[arg.text] != nil && in.globals[arg.text] == nil {
				return awkNumber(float64(len(in.array(arg))))
			}
		}
		return awkNumber(float64(len(text(0))))
	case "substr":
		need(2, 3)
		s := text(0)
		start := math.Round(number(1))
		end := math.Inf(1)
		if len(n.args) > 2 {
			end = start + math.Round(number(2))
		}
		from, to := max(1, start), min(float64(len(s)+1), end)
		if !(from < to) {
			return awkString("")
		}
		return awkString(s[int(from)-1 : int(to)-1])
	case "index":
		need(2, 2)
		s := text(0)
		return awkNumber(float64(strings.Index(s, text(1)) + 1))
	case "split":
		need(2, 3)
		s := text(0)
		array := in.array(n.args[1])
		var parts []string
		if len(n.args) > 2 && n.args[2].op == "re" {
			parts = in.splitText(s, "", n.args[2].rx)
		} else {
			separator := in.text(*in.globals["FS"])
			if len(n.args) > 2 {
				separator = text(2)
			}
			parts = in.splitText(s, separator, nil)
		}
		clear(array)
		for i, part := range parts {
			in.grow(len(part) + 80)
			array[itoa(i+1)] = ptr(awkInput(part))
		}
		return awkNumber(float64(len(parts)))
	case "sub", "gsub":
		need(2, 3)
		rx := in.pattern(n.args[0])
		with := text(1)
		place := &awkNode{op: "$", args: []*awkNode{{op: "num"}}}
		if len(n.args) > 2 {
			place = n.args[2]
		}
		s := in.text(in.eval(place))
		var b strings.Builder
		last, count := 0, 0
		limit := maxPieces
		if n.text == "sub" {
			limit = 1
		}
		for _, at := range in.few(rx.FindAllStringIndex(s, limit)) {
			b.WriteString(s[last:at[0]])
			for i := 0; i < len(with); i++ {
				switch {
				case with[i] == '\\' && i+1 < len(with) && (with[i+1] == '&' || with[i+1] == '\\'):
					i++
					b.WriteByte(with[i])
				case with[i] == '&':
					b.WriteString(s[at[0]:at[1]])
				default:
					b.WriteByte(with[i])
				}
			}
			if last = at[1]; b.Len() > maxText {
				in.fatal("run time error: out of memory")
			}
			count++
		}
		if count > 0 && place.isPlace() {
			b.WriteString(s[last:])
			in.assign(place, awkString(b.String()))
		}
		return awkNumber(float64(count))
	case "match":
		need(2, 2)
		s := text(0)
		start, length := 0, -1
		if at := in.pattern(n.args[1]).FindStringIndex(s); at != nil {
			start, length = at[0]+1, at[1]-at[0]
		}
		in.setGlobal("RSTART", awkNumber(float64(start)))
		in.setGlobal("RLENGTH", awkNumber(float64(length)))
		return awkNumber(float64(start))
	case "sprintf":
		if len(n.args) == 0 {
			in.fatal("run time error: no arguments in call to sprintf")
		}
		format := text(0)
		values := make([]awkValue, len(n.args)-1)
		for i := range values {
			values[i] = in.eval(n.args[i+1])
		}
		return awkString(in.sprintf(format, values))
	case "sin":
		return awkNumber(math.Sin(number(0)))
	case "cos":
		return awkNumber(math.Cos(number(0)))
	case "atan2":
		a := number(0)
		return awkNumber(math.Atan2(a, number(1)))
	case "exp":
		return awkNumber(math.Exp(number(0)))
	case "log":
		return awkNumber(math.Log(number(0)))
	case "sqrt":
		return awkNumber(math.Sqrt(number(0)))
	case "int":
		return awkNumber(math.Trunc(number(0)))
	case "rand":
		return awkNumber(in.random.Float64())
	case "srand":
		old := in.seed
		if in.seed = float64(time.Now().Unix()); len(n.args) > 0 {
			in.seed = number(0)
		}
		in.random = rand.New(rand.NewPCG(uint64(int64(in.seed)), 1))
		return awkNumber(old)
	case "tolower":
		return awkString(strings.ToLower(text(0)))
	case "toupper":
		return awkString(strings.ToUpper(text(0)))
	case "system":
		return awkNumber(float64(in.shell(text(0), nil, in.c.out)))
	case "close":
		return awkNumber(in.close(text(0)))
	case "fflush":
		return awkNumber(0)
	case "systime":
		return awkNumber(float64(time.Now().Unix()))
	case "mktime":
		f := strings.Fields(text(0))
		var v [6]int
		for i := range min(6, len(f)) {
			v[i], _ = strconv.Atoi(f[i])
		}
		return awkNumber(float64(time.Date(v[0], time.Month(v[1]), v[2], v[3], v[4], v[5], 0, time.UTC).Unix()))
	case "strftime":
		format, when := "%c", time.Now()
		if len(n.args) > 0 {
			format = text(0)
		}
		if len(n.args) > 1 {
			when = time.Unix(int64(number(1)), 0)
		}
		return awkString(strftime(format, when.UTC()))
	}
	return awkValue{}
}

func (in *awkRun) sprintf(format string, args []awkValue) string {
	var b strings.Builder
	all := format
	next := func() awkValue {
		if len(args) == 0 {
			in.fatal("run time error: not enough arguments passed to sprintf(\"" + escapeNewlines(all) + "\")")
		}
		v := args[0]
		args = args[1:]
		return v
	}
	for {
		at := strings.IndexByte(format, '%')
		if at < 0 || at+1 == len(format) {
			b.WriteString(format)
			return b.String()
		}
		b.WriteString(format[:at])
		format = format[at+1:]
		if format[0] == '%' {
			b.WriteByte('%')
			format = format[1:]
			continue
		}
		v, size, err := parseVerb(format, func() int { return int(max(-maxValue, min(maxValue, next().number()))) })
		if err != nil {
			b.WriteString("%" + format)
			return b.String()
		}
		switch v.conversion {
		case 'd', 'i', 'o', 'x', 'X', 'u':
			n := next().number()
			switch {
			case math.IsNaN(n):
				b.WriteString("nan")
			case n >= math.MaxInt64:
				b.WriteString(v.integer(math.MaxInt64))
			case n <= math.MinInt64:
				b.WriteString(v.integer(math.MinInt64))
			default:
				b.WriteString(v.integer(int64(n)))
			}
		case 'e', 'E', 'f', 'F', 'g', 'G', 'a', 'A':
			b.WriteString(v.float(next().number()))
		case 's':
			b.WriteString(v.string(in.text(next())))
		case 'c':
			value := next()
			text := value.s
			if value.kind == 'n' || value.kind == 'i' {
				text = string([]byte{byte(int64(value.n))})
			} else if len(text) > 1 {
				text = text[:1]
			}
			v.hasPrec = false
			b.WriteString(v.string(text))
		default:
			in.fatal("run time error: improper conversion(number " + itoa(1) + ") in sprintf(\"" + escapeNewlines(all) + "\")")
		}
		if format = format[size:]; b.Len() > maxText {
			in.fatal("run time error: out of memory")
		}
	}
}

func escapeNewlines(s string) string {
	return strings.NewReplacer("\n", `\n`, "\t", `\t`).Replace(s)
}

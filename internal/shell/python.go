package shell

import (
	"fmt"
	"maps"
	"math"
	"math/big"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

// An interpreter for the part of Python that scripts of attackers use. It
// works on values of its own and reaches nothing but the fake host.
//
// None is nil, True and False are bool, int is *big.Int, float is float64,
// str is string.
type (
	pyBytes string
	pyTuple []any
	pyList  struct{ items []any }
	pyDict  struct {
		index map[string]int
		keys  []any // nil slots are not used: deleting moves the rest
		vals  []any
		set   bool
	}
	pyRange struct{ from, to, step int }
	pyFunc  struct {
		name      string
		params    []*pyNode
		defaults  []any
		body      []*pyNode
		scope     *pyFrame
		yields    bool
		async     bool
		owner     *pyClass // the class it is defined in
		qualified string
		attrs     map[string]any // set by the script
	}
	pyBuiltin struct {
		name   string
		call   func(args []any, kw map[string]any) any
		module string // that it belongs to
	}
	pyMethod struct {
		self any
		f    *pyFunc
	}
	pyClass struct {
		qualified string
		name      string
		base      *pyClass
		mro       []*pyClass // itself and all that it inherits from, or nil if there is only base
		module    string
		make      func(args []any, kw map[string]any) any // creates its objects
		attrs     map[string]any
		native    bool // its objects have attributes that are not imitated
	}
	pyObject struct {
		class *pyClass
		attrs map[string]any
		order []string // in which the attributes were set
	}
	pyModule struct {
		name  string
		attrs map[string]any
		file  string // of the script's own modules
	}
	pyIter struct { // an iterator
		items []any // computed already
		at    int
		pull  func() (any, bool) // computes the next one after that, or nil
		*pyGenerator
	}
	pyArray struct{ data []byte } // bytearray
)

// pyRaise is the panic for a Python exception, pyExit the one to end.
type (
	pyRaise struct {
		value   *pyObject
		trace   []pyCallSite
		library string // the function of the library that raised it
	}
	pyExit     struct{ status int }
	pyStop     struct{} // the visitor is gone, or nobody reads the output
	pyCallSite struct {
		line int
		name string
		file string
		at   *pyNode
	}
)

type pyFrame struct {
	vars    map[string]any
	parent  *pyFrame // the enclosing function, or nil
	globals map[string]any
	outer   map[string]bool // declared global
	name    string
	file    string // if it is not the script
	line    int
	at      *pyNode // the expression, if known
	inlined bool    // it is part of the one before, for tracebacks
	result  any

	generator *pyGenerator // that it runs in
	class     *pyClass     // whose body it is
	function  *pyFunc
}

type pyFlow int

const (
	pyNext pyFlow = iota
	pyBreak
	pyContinue
	pyReturn
)

// pyFault lets tests see the faults that a visitor does not.
var pyFault func(any)

const (
	maxPyMemory = 16 << 20 // of a session's scripts together, estimated
	maxPyObject = 4 << 20
	maxPyDepth  = 1000
	maxPyNested = 8000    // expressions within each other
	pyFrameSize = 8 << 10 // what a call takes of the real stack
	maxPyBits   = 1 << 17
	pyBuffer    = 8 << 10
)

type python struct {
	c             *call
	script        string // for tracebacks
	source        []string
	argv          []string
	globals       map[string]any
	modules       map[string]*pyModule
	builtins      map[string]*pyBuiltin
	frames        []*pyFrame
	stacks        [][]*pyFrame // of what waits for the generators that are running
	closers       []func()     // ends the generators
	threads       pyThreads
	fork          forks
	fds           map[int]*pyFD
	listeners     map[int]*pyListener
	socketTimeout time.Duration // negative for none
	signals       pySignals
	atExit        []func()
	given         []string // of the keyword arguments of the current call
	steps         int      // since checking the limits
	nested        int
	deepest       int
	stdout        []byte

	// Memory is counted as it is allocated. Once that reaches the limit,
	// what variables can still reach is added up, between two statements.
	// Values that the enclosing statements work with are not in variables:
	// for them, all that these have allocated counts.
	memory      int64 // counted now
	total       int64 // ever allocated
	start       int64 // the total when the current statement began
	held        int64 // by enclosing statements
	calling     *pyBuiltin
	interrupted bool
	second      string        // file of a system call that has two
	augmented   bool          // the operation is x += y
	below       int64         // held by those who wait for the current generator or thread
	woken       chan struct{} // when something arrived from outside
	awaits      bool          // whether that ends the current wait
}

func newPython(c *call, file, source string, argv []string) *python {
	p := &python{c: c, woken: make(chan struct{}, 1), script: file, argv: argv, modules: map[string]*pyModule{}, builtins: map[string]*pyBuiltin{}}
	if file != "<string>" && file != "<stdin>" {
		p.source = strings.Split(source, "\n")
	}
	p.globals = map[string]any{"__name__": "__main__", "__doc__": nil, "__annotations__": &pyDict{}, "__package__": nil, "__spec__": nil}
	p.globals["__loader__"] = &pyClass{name: "BuiltinImporter", module: "_frozen_importlib", native: true}
	p.globals["__builtins__"] = p.importModule("builtins")
	if p.source != nil {
		p.globals["__file__"] = file
	}
	p.frames = []*pyFrame{{vars: p.globals, globals: p.globals, name: "<module>"}}
	return p
}

// close must be called at the end.
func (p *python) close() {
	if max(p.c.proc.signal.Load(), p.c.signal.Load()) > 2 {
		p.stdout = nil // what a killed program has not written yet is lost
	}
	p.flush()
	for _, stop := range p.closers {
		stop()
	}
	p.c.usage.python.Add(-p.memory)
}

// run executes source text and reports whether all of it is imitated.
func (p *python) run(src string, interactive bool) (status int, exits, supported bool) {
	supported = true
	root := p.frames[:1]
	defer func() {
		switch e := recover().(type) {
		case nil:
		case pyExit:
			status, exits = e.status, true
		case pyStop:
			status, exits = 130, true
		case *pyRaise:
			p.traceback(e)
			status = 1
			if p.interrupted {
				status = 130
			}
		case pySyntax:
			p.syntaxError(src, e)
			status = 1
		case pyUnsupported:
			supported = false
		default: // a fault of this interpreter, which must not end the visit
			supported = false
			if pyFault != nil {
				pyFault(e)
			}
		}
		p.frames, p.stacks = p.frames[:1], nil
		p.nested = 0
	}()
	defer func() { // what is still running holds the end up
		switch e := recover().(type) {
		case nil, *pyRaise, pySyntax:
			if !interactive {
				if raised, ok := e.(*pyRaise); ok {
					p.traceback(raised)
					status = 1
					if p.interrupted {
						status = 130
					}
					e = nil
				}
				p.frames, p.stacks = root, nil
				p.joinThreads()
			}
			if e != nil {
				panic(e)
			}
		default:
			panic(e)
		}
	}()
	body := pyParse(src)
	p.frames[0].line = 1
	for _, n := range body {
		p.held, p.start = 0, p.total
		if p.c.scriptsFull() {
			p.collect()
		}
		if interactive && n.op == "expr" {
			p.frames[0].line = n.line
			if v := p.eval(n.a); v != nil {
				p.write(p.repr(v) + "\n")
				p.globals["_"] = v
			}
			continue
		}
		p.exec(n)
	}
	return 0, false, true
}

// handled returns the exception of the except clause that is running, here or
// in a caller.
func (p *python) handled() *pyObject {
	for _, f := range slices.Backward(p.frames) {
		if e, ok := f.vars["  exception"].(*pyObject); ok {
			return e
		}
	}
	return nil
}

// tick is called for every step, so that no script gets around the limits.
func (p *python) tick() {
	if p.steps++; p.steps >= 64 {
		if p.steps = 0; !p.c.alive() {
			panic(pyStop{})
		}
	}
}

func (p *python) alloc(bytes int) {
	if bytes < 64 {
		bytes = 64
	}
	p.total += int64(bytes)
	p.memory += int64(bytes)
	if p.c.usage.python.Add(int64(bytes)) > 3*maxPyMemory || bytes > maxPyObject {
		p.raise("MemoryError", "")
	}
}

// release takes back what alloc has counted.
func (p *python) release(bytes int64) {
	if bytes > 0 {
		p.total -= bytes
		p.memory -= bytes
		p.c.usage.python.Add(-bytes)
	}
}

// collect counts again what is in use.
func (p *python) collect() {
	seen := map[any]bool{}
	size := p.held + p.below
	for _, frames := range append(p.stacks, p.frames) {
		for _, f := range frames {
			size += p.scopeSize(f, seen)
		}
	}
	p.c.usage.python.Add(size - p.memory)
	p.memory = size
	if p.c.scriptsFull() {
		p.raise("MemoryError", "")
	}
}

func (p *python) scopeSize(f *pyFrame, seen map[any]bool) int64 {
	size := int64(0)
	for ; f != nil && !seen[f]; f = f.parent {
		seen[f] = true
		size += pyFrameSize
		for _, v := range f.vars {
			size += 64 + p.size(v, seen, 0)
		}
		size += p.size(f.result, seen, 0)
	}
	return size
}

func (p *python) size(v any, seen map[any]bool, depth int) int64 {
	p.tick()
	if depth > maxPyNested {
		p.raise("MemoryError", "")
	}
	list := func(items []any, each int64) int64 {
		size := 64 + each*int64(len(items))
		for _, item := range items {
			size += p.size(item, seen, depth+1)
		}
		return size
	}
	switch v := v.(type) {
	case string:
		return int64(len(v))
	case pyBytes:
		return int64(len(v))
	case *pyArray:
		return int64(len(v.data))
	case *big.Int:
		return int64(v.BitLen() / 8)
	case pyTuple:
		return list(v, 32)
	case *pyList, *pyDict, *pyObject, *pyClass, *pyFunc, *pyMethod, *pyIter:
		if seen[v] {
			return 0
		}
		seen[v] = true
	}
	attrs := map[string]any{}
	switch v := v.(type) {
	case *pyList:
		return list(v.items, 32)
	case *pyIter:
		size := list(v.items, 32)
		if v.pyGenerator != nil {
			size += p.scopeSize(v.frame, seen)
		}
		return size
	case *pyDict:
		return list(v.keys, 128) + list(v.vals, 0)
	case *pyFunc:
		return list(v.defaults, 32) + p.scopeSize(v.scope, seen)
	case *pyMethod:
		return 64 + p.size(v.self, seen, depth+1)
	case *pyClass:
		attrs = v.attrs
	case *pyObject:
		attrs = v.attrs
	}
	size := int64(0)
	for _, item := range attrs {
		size += 64 + p.size(item, seen, depth+1)
	}
	return size
}

func (p *python) write(s string) {
	p.stdout = append(p.stdout, s...)
	// Like the real one, it holds back output that does not go to a terminal.
	if p.c.toTTY(p.c.out) && strings.Contains(s, "\n") || len(p.stdout) > pyBuffer {
		p.flush()
	}
}

func (p *python) flush() {
	if len(p.stdout) > 0 {
		switch fd := p.fds[1]; {
		case p.fork.replaying():
		case fd != nil:
			text := p.stdout
			p.stdout = nil
			fd.write(p, text)
			return
		default:
			p.c.out.Write(p.stdout)
		}
		p.stdout = p.stdout[:0]
	}
}

func (p *python) syntaxError(src string, e pySyntax) {
	kind := "SyntaxError"
	if strings.Contains(e.message, "indent") {
		kind = "IndentationError"
	}
	if strings.Contains(e.message, "use of tabs") {
		kind = "TabError"
	}
	quote := ""
	if lines := strings.Split(src, "\n"); e.line > 0 && e.line <= len(lines) {
		text := strings.TrimLeft(strings.TrimRight(lines[e.line-1], "\r"), " \t\f")
		at, size := strings.Index(text, e.at), len(e.at)
		switch {
		case e.from.line == e.line:
			skipped := len(lines[e.line-1]) - len(strings.TrimLeft(lines[e.line-1], " \t\f"))
			if at, size = e.from.col-skipped, max(1, e.to.col-e.from.col); e.to.line != e.line {
				size = max(1, len(text)-at)
			}
			if at >= 0 && at <= len(text) {
				size = max(1, utf8.RuneCountInString(text[at:min(at+size, len(text))]))
				at = utf8.RuneCountInString(text[:at])
			}
		case strings.HasPrefix(e.message, "Missing parentheses"):
			if size = len(text) - max(at, 0); strings.Contains(text, ";") {
				size = max(1, strings.IndexByte(text+";", ';')-at)
			}
		case strings.HasSuffix(e.message, "was never closed"):
			at, size = strings.Index(text, e.message[1:2]), 1
		case e.at == "" || at < 0:
			at, size = len(text), 1
		}
		quote = "    " + text + "\n"
		if e.from.line == e.line && e.from.col < 0 {
			kind += " "
		}
		if e.from.line == e.line && e.from.col < 0 {
			kind += " "
		}
		if kind == "SyntaxError" || kind == "IndentationError" {
			quote += "    " + strings.Repeat(" ", max(at, 0)) + strings.Repeat("^", size) + "\n"
		}
		if e.message == "unexpected indent" {
			quote = "    " + text + "\n"
		}
		if e.late && strings.HasPrefix(p.script, "<") {
			quote = ""
		}
	}
	fmt.Fprintf(p.c.err, "  File \"%s\", line %d\n%s%s: %s\n", p.script, e.line, quote, strings.TrimSpace(kind), e.message)
}

// libraryTrace is what the files of the library add to a traceback.
func (e *pyRaise) libraryTrace(function, suffix string) string {
	class := e.value.class.name
	keys := []string{function + " " + class, function + " *"}
	switch reason := e.value.attrs["reason"].(type) {
	case *pyObject:
		key := function + " " + class + " " + reason.class.name
		if e.value.attrs["  https"] == true {
			keys = append([]string{key + " https"}, append(keys, key)...)
		} else {
			keys = append([]string{key}, keys...)
		}
	}
	if args, ok := e.value.attrs["args"].(pyTuple); ok && len(args) > 0 {
		if text, ok := args[0].(string); ok {
			text, _, _ = strings.Cut(text, ":")
			keys = append([]string{function + " " + class + " " + text}, keys...)
		}
	}
	for _, key := range keys {
		if text, ok := pyTraces[key+suffix]; ok {
			return text
		}
	}
	return ""
}

var pyTraces = func() map[string]string {
	traces := map[string]string{}
	for _, part := range strings.Split("\n"+string(readFile("pytrace.txt")), "\n#: ")[1:] {
		key, text, _ := strings.Cut(part, "\n")
		traces[key] = strings.TrimSuffix(text, "\n") + "\n"
	}
	return traces
}()

// quote shows the line and marks the part of it that failed.
func (s pyCallSite) quote(b *strings.Builder, lines []string) {
	if s.line <= 0 || s.line > len(lines) {
		return
	}
	line := strings.TrimRight(lines[s.line-1], " \t\r\f")
	text := strings.TrimLeft(line, " \t\f")
	b.WriteString("    " + text + "\n")
	n, skipped := s.at, len(line)-len(text)
	if n == nil || n.from.line != s.line || n.from.col < skipped || n.from.col >= len(line) {
		return
	}
	from, to := n.from.col, min(n.to.col, len(line))
	left, right := from, from // what is marked differently
	if n.to.line != s.line {
		to = len(line)
	} else if n.mid.line == s.line && n.op == "binary" {
		if left, right = n.mid.col, n.mid.col+1; n.b != nil && n.b.from.col > right && right < len(line) && line[right] != ' ' {
			right++
		}
	} else if n.mid.line == s.line && n.op == "index" {
		left, right = n.mid.col, to
	}
	if to <= from || to-from >= len(text) && left == right {
		return
	}
	width := func(from, to int) int {
		return utf8.RuneCountInString(line[min(from, len(line)):min(max(from, to), len(line))])
	}
	b.WriteString("    " + strings.Repeat(" ", width(skipped, from)))
	if left == right {
		b.WriteString(strings.Repeat("^", width(from, to)) + "\n")
		return
	}
	b.WriteString(strings.Repeat("~", width(from, left)) + strings.Repeat("^", width(left, right)) + strings.Repeat("~", width(right, to)) + "\n")
}

// mark notes which expression is about to be worked out, for tracebacks.
func (f *pyFrame) mark(n *pyNode) {
	if n.to.line > 0 {
		f.at, f.line = n, n.from.line
	}
}

func (p *python) traceback(e *pyRaise) {
	var b strings.Builder
	hidden := e.value.attrs["  hide"] != nil
	if cause, ok := e.value.attrs["__cause__"].(*pyObject); ok {
		if before, ok := cause.attrs["  raise"].(*pyRaise); ok && before != e {
			p.traceback(before)
		} else {
			fmt.Fprintf(&b, "%s: %s\n", cause.class.name, p.str(cause))
		}
		b.WriteString("\nThe above exception was the direct cause of the following exception:\n\n")
	} else if context, ok := e.value.attrs["  context"].(*pyObject); ok && !hidden {
		if before, ok := context.attrs["  raise"].(*pyRaise); ok && before != e {
			delete(e.value.attrs, "  context") // there may be a loop
			p.traceback(before)
			b.WriteString("\nDuring handling of the above exception, another exception occurred:\n\n")
		}
	}
	if reason, ok := e.value.attrs["reason"].(*pyObject); ok {
		if before := e.libraryTrace(e.library, " context"); before != "" {
			fmt.Fprintf(&b, "Traceback (most recent call last):\n%s%s: %s\n\nDuring handling of the above exception, another exception occurred:\n\n", before, map[bool]string{true: "socket."}[reason.class.name == "gaierror"]+reason.class.name, p.str(reason))
		}
	}
	b.WriteString("Traceback (most recent call last):\n")
	inLibrary := false
	same := 0
	repeated := func() {
		if same > 3 {
			fmt.Fprintf(&b, "  [Previous line repeated %d more time%s]\n", same-3, plural(same-3))
		}
		same = 0
	}
	for i, site := range e.trace {
		if i > 0 && (site.line != e.trace[i-1].line || site.name != e.trace[i-1].name || site.file != e.trace[i-1].file) {
			repeated()
		}
		if same++; same > 3 {
			continue
		}
		if strings.HasPrefix(site.file, "<") && site.file != p.script { // in the library
			if !inLibrary {
				b.WriteString(e.libraryTrace(site.file[1:len(site.file)-1]+"."+site.name, ""))
			}
			inLibrary = true
			continue
		}
		inLibrary = false
		fmt.Fprintf(&b, "  File \"%s\", line %d, in %s\n", cmpOr(site.file, p.script), site.line, site.name)
		if site.file != p.script {
			if text, err := p.c.readFile(site.file); err == nil {
				site.quote(&b, strings.Split(text, "\n"))
			}
		} else {
			site.quote(&b, p.source)
		}
	}
	repeated()
	if !inLibrary {
		b.WriteString(e.libraryTrace(e.library, ""))
	}
	if text, ok := e.value.attrs["  inner"].(string); ok {
		b.WriteString(text)
	}
	name := e.value.class.name
	if m := e.value.class.module; m != "" && m != "__main__" {
		name = m + "." + name
	}
	if module := map[string]string{"gaierror": "socket", "URLError": "urllib.error", "CalledProcessError": "subprocess", "TimeoutExpired": "subprocess", "Error": "binascii", "JSONDecodeError": "json.decoder", "UnsupportedOperation": "io", "BadGzipFile": "gzip", "HTTPError": "urllib.error", "RequestsError": "requests.exceptions",
		"StructError": "struct", "ZlibError": "zlib", "ReError": "re", "TermiosError": "termios"}[name]; module != "" {
		if name == "RequestsError" || name == "TermiosError" || slices.Contains([]string{"StructError", "ZlibError", "ReError"}, name) {
			name = map[string]string{"RequestsError": "ConnectionError"}[name]
			name = cmpOr(name, "error")
		}
		name = module + "." + name
	}
	message := ""
	if func() (ok bool) {
		defer func() { ok = recover() == nil }()
		message = p.str(e.value)
		return
	}(); message != "" {
		name += ": " + message
	}
	if hint, ok := e.value.attrs["  hint"].(string); ok {
		name += hint
	}
	b.WriteString(name + "\n")
	if e.value.class.name == "KeyboardInterrupt" {
		p.interrupted = true
	}
	p.complain(b.String())
}

// Exceptions.

var pyExceptionBases = [][2]string{
	{"BaseException", ""}, {"Exception", "BaseException"}, {"SystemExit", "BaseException"}, {"KeyboardInterrupt", "BaseException"}, {"GeneratorExit", "BaseException"},
	{"ArithmeticError", "Exception"}, {"ZeroDivisionError", "ArithmeticError"}, {"OverflowError", "ArithmeticError"}, {"AssertionError", "Exception"},
	{"AttributeError", "Exception"}, {"EOFError", "Exception"}, {"ImportError", "Exception"}, {"ModuleNotFoundError", "ImportError"}, {"LookupError", "Exception"},
	{"IndexError", "LookupError"}, {"KeyError", "LookupError"}, {"MemoryError", "Exception"}, {"NameError", "Exception"}, {"OSError", "Exception"},
	{"FileNotFoundError", "OSError"}, {"FileExistsError", "OSError"}, {"PermissionError", "OSError"}, {"IsADirectoryError", "OSError"}, {"NotADirectoryError", "OSError"},
	{"ConnectionError", "OSError"}, {"ConnectionRefusedError", "ConnectionError"}, {"ConnectionResetError", "ConnectionError"}, {"BrokenPipeError", "ConnectionError"}, {"TimeoutError", "OSError"},
	{"gaierror", "OSError"}, {"URLError", "OSError"}, {"RuntimeError", "Exception"}, {"NotImplementedError", "RuntimeError"}, {"RecursionError", "RuntimeError"},
	{"StopIteration", "Exception"}, {"SyntaxError", "Exception"}, {"TypeError", "Exception"}, {"ValueError", "Exception"}, {"UnicodeError", "ValueError"},
	{"UnicodeDecodeError", "UnicodeError"}, {"UnicodeEncodeError", "UnicodeError"}, {"Warning", "Exception"}, {"DeprecationWarning", "Warning"}, {"JSONDecodeError", "ValueError"}, {"Error", "ValueError"},
	{"ChildProcessError", "OSError"}, {"BlockingIOError", "OSError"}, {"InterruptedError", "OSError"}, {"ProcessLookupError", "OSError"}, {"ConnectionAbortedError", "ConnectionError"}, {"UnsupportedOperation", "OSError"}, {"BadGzipFile", "OSError"},
	{"HTTPError", "URLError"}, {"RequestsError", "OSError"}, {"StructError", "Exception"}, {"ZlibError", "Exception"}, {"ReError", "Exception"}, {"TermiosError", "Exception"}, {"BufferError", "Exception"}, {"ReferenceError", "Exception"}, {"StopAsyncIteration", "Exception"},
	{"FloatingPointError", "ArithmeticError"}, {"UnboundLocalError", "NameError"}, {"IndentationError", "SyntaxError"}, {"TabError", "IndentationError"}, {"UserWarning", "Warning"}, {"RuntimeWarning", "Warning"}, {"FutureWarning", "Warning"}, {"SyntaxWarning", "Warning"},
	{"ResourceWarning", "Warning"}, {"ImportWarning", "Warning"}, {"BytesWarning", "Warning"}, {"PendingDeprecationWarning", "Warning"}, {"UnicodeWarning", "Warning"}, {"EncodingWarning", "Warning"}, {"BaseExceptionGroup", "BaseException"}, {"ExceptionGroup", "Exception"}, {"SystemError", "Exception"},
	{"SubprocessError", "Exception"}, {"CalledProcessError", "SubprocessError"}, {"TimeoutExpired", "SubprocessError"},
}

// pyExceptions and pyObjectClass are shared: nothing may change them.
var pyExceptions = func() map[string]*pyClass {
	classes := map[string]*pyClass{}
	for _, e := range pyExceptionBases {
		classes[e[0]] = &pyClass{name: e[0], base: classes[e[1]]}
	}
	return classes
}()

var pyObjectClass = &pyClass{name: "object"}

func (c *pyClass) isA(other *pyClass) bool {
	if c.mro != nil {
		return slices.Contains(c.mro, other) || other == pyObjectClass
	}
	for i := 0; c != nil && i < 100; i++ {
		if c == other {
			return true
		}
		c = c.base
	}
	return other == pyObjectClass
}

func (c *pyClass) find(name string) (any, bool) {
	for _, class := range c.mro {
		if v, ok := class.attrs[name]; ok {
			return v, true
		}
	}
	if c.mro != nil {
		return nil, false
	}
	for i := 0; c != nil && i < 100; i++ {
		if v, ok := c.attrs[name]; ok {
			return v, true
		}
		c = c.base
	}
	return nil, false
}

// noAttribute raises an AttributeError that may suggest another name.
func (p *python) noAttribute(o any, name, format string, args ...any) {
	hint := pySuggestion(name, p.dir(o))
	p.throw(&pyObject{class: pyExceptions["AttributeError"], attrs: map[string]any{"args": pyTuple{fmt.Sprintf(format, args...)}, "name": name, "obj": o, "  hint": hint}})
}

// pySuggestion looks for a name that looks like another one.
func pySuggestion(name string, names []string) string {
	best, least := "", 1<<30
	if len(name) > 40 {
		return ""
	}
	for _, other := range names[:min(len(names), 750)] {
		if other == name || len(other) > 40 || strings.HasPrefix(other, " ") {
			continue
		}
		if d := pyDistance(name, other); d <= min((len(name)+len(other)+3)*2/6, least-1) {
			best, least = other, d
		}
	}
	if best == "" {
		return ""
	}
	return ". Did you mean: '" + best + "'?"
}

func pyDistance(a, b string) int {
	row := make([]int, len(b)+1)
	for j := range row {
		row[j] = 2 * j
	}
	for i := range len(a) {
		before := row[0]
		row[0] = 2 * (i + 1)
		for j := range len(b) {
			cost := 2
			if a[i] == b[j] {
				cost = 0
			} else if a[i]|32 == b[j]|32 && isAlnum(a[i]) {
				cost = 1
			}
			cost = min(before+cost, row[j]+2, row[j+1]+2)
			before, row[j+1] = row[j+1], cost
		}
	}
	return row[len(b)]
}

func (p *python) raise(class, format string, args ...any) {
	message := pyTuple{}
	if format != "" {
		message = pyTuple{fmt.Sprintf(format, args...)}
	}
	p.throw(&pyObject{class: pyExceptions[class], attrs: map[string]any{"args": message}})
}

func (p *python) throw(e *pyObject) {
	var trace []pyCallSite
	stacks := append(p.stacks, p.frames)
	if t := p.threads.current; t != nil && t.depth < len(stacks) {
		stacks = stacks[t.depth:]
	}
	for _, frames := range stacks {
		for _, f := range frames {
			if f.inlined && len(trace) > 0 {
				trace[len(trace)-1].line, trace[len(trace)-1].at = f.line, f.at
				continue
			}
			trace = append(trace, pyCallSite{f.line, f.name, cmpOr(f.file, p.script), f.at})
		}
	}
	if e.attrs["  context"] == nil {
		if context, ok := p.frame().vars["  exception"].(*pyObject); ok && context != e {
			e.attrs["  context"] = context
		}
	}
	raised := &pyRaise{value: e, trace: trace}
	if f := p.calling; f != nil && f.module != "" {
		raised.library = f.module + "." + f.name
	}
	e.attrs["  raise"] = raised
	panic(raised)
}

var errnos = map[string]struct {
	number int
	class  string
}{
	"No such file or directory": {2, "FileNotFoundError"}, "Permission denied": {13, "PermissionError"}, "Operation not permitted": {1, "PermissionError"},
	"File exists": {17, "FileExistsError"}, "Not a directory": {20, "NotADirectoryError"}, "Is a directory": {21, "IsADirectoryError"}, "Invalid argument": {22, "OSError"},
	"No space left on device": {28, "OSError"}, "File name too long": {36, "OSError"}, "Directory not empty": {39, "OSError"}, "Too many levels of symbolic links": {40, "OSError"},
	"Connection timed out": {110, "TimeoutError"}, "Connection refused": {111, "ConnectionRefusedError"}, "No route to host": {113, "OSError"}, "No such process": {3, "ProcessLookupError"},
}

// osError raises the exception for a failed system call.
func (p *python) osError(err error, file string) {
	known := errnos[err.Error()]
	if known.class == "" {
		known.number, known.class = 5, "OSError"
	}
	attrs := map[string]any{"args": pyTuple{pyInt(known.number), err.Error()}, "errno": pyInt(known.number), "strerror": err.Error(), "filename": nil}
	if file != "" {
		attrs["filename"] = file
	}
	if p.second != "" {
		attrs["filename2"], p.second = p.second, ""
	}
	p.throw(&pyObject{class: pyExceptions[known.class], attrs: attrs})
}

// Statements.

func (p *python) frame() *pyFrame { return p.frames[len(p.frames)-1] }

func (p *python) block(body []*pyNode) pyFlow {
	held, start, entered := p.held, p.start, p.total
	p.held += p.total - p.start
	defer func() { p.held, p.start = held, start+p.total-entered }()
	for _, n := range body {
		p.start = p.total
		if p.c.scriptsFull() {
			p.collect()
		}
		if flow := p.exec(n); flow != pyNext {
			return flow
		}
	}
	return pyNext
}

func (p *python) exec(n *pyNode) pyFlow {
	p.tick()
	f := p.frame()
	f.line, f.at = n.line, nil
	if n.op != "assert" {
		f.mark(n)
	}
	switch n.op {
	case "expr":
		p.eval(n.a)
	case "=":
		v := p.eval(n.a)
		for _, target := range n.list {
			p.assign(target, v)
		}
	case "aug":
		old := p.eval(n.a)
		v := p.eval(n.b)
		if l, ok := old.(*pyList); ok && n.name == "+" {
			items := p.items(v)
			p.alloc(len(items) * 32)
			l.items = append(l.items, items...)
			break
		}
		f.mark(n)
		p.augmented = true
		p.assign(n.a, p.binary(n.name, old, v))
		p.augmented = false
	case "pass":
	case "break":
		return pyBreak
	case "continue":
		return pyContinue
	case "return":
		f.result = nil
		if n.a != nil {
			f.result = p.eval(n.a)
		}
		return pyReturn
	case "if":
		if p.truth(p.eval(n.a)) {
			return p.block(n.body)
		}
		return p.block(n.other)
	case "while":
		for p.truth(p.eval(n.a)) {
			p.tick()
			if flow := p.block(n.body); flow == pyBreak {
				return pyNext
			} else if flow == pyReturn {
				return flow
			}
			f.line = n.line
		}
		return p.block(n.other)
	case "for":
		result := pyNext
		over := p.eval(n.b)
		f.at = nil
		pending := p.total - p.start // what an iterator allocates is not kept
		if p.each(over, func(v any) bool {
			p.start = p.total - pending - p.size(v, map[any]bool{}, 0)
			f.line, f.at = n.line, nil
			p.assign(n.a, v)
			result = p.block(n.body)
			f.line, f.at = n.line, nil
			return result != pyBreak && result != pyReturn
		}) {
			return p.block(n.other)
		}
		if result == pyBreak {
			return pyNext
		}
		return result
	case "def":
		p.set(n.name, p.function(n))
	case "class":
		p.set(n.name, p.classOf(n))
	case "annotate":
		if n.b != nil {
			p.assign(n.a, p.eval(n.b))
		}
		if f.class != nil && n.a.op == "name" {
			notes, ok := f.vars["__annotations__"].(*pyDict)
			if !ok {
				notes = &pyDict{}
				f.vars["__annotations__"] = notes
			}
			p.put(notes, n.a.name, nil)
		}
	case "match":
		v := p.eval(n.a)
		for _, c := range n.list {
			if p.matches(c.a, v) && (c.b == nil || p.truth(p.eval(c.b))) {
				return p.block(c.body)
			}
		}
	case "decorate":
		decorator := p.eval(n.a)
		p.exec(n.body[0])
		name := n.body[0]
		for name.op == "decorate" {
			name = name.body[0]
		}
		v := p.lookup(name.name)
		if named, ok := v.(*pyClass); ok && name.op == "class" {
			named.attrs["  fields"] = pyStrings(name.fields())
		}
		p.set(name.name, p.call(decorator, []any{v}, nil))
	case "global", "nonlocal":
		if f.outer == nil {
			f.outer = map[string]bool{}
		}
		for _, name := range n.names {
			f.outer[name] = n.op == "global"
		}
	case "import":
		for _, item := range n.list {
			m := p.importModule(item.name)
			top, _, _ := strings.Cut(item.name, ".")
			if as, ok := item.value.(string); ok {
				p.set(as, m)
			} else {
				p.set(top, p.importModule(top))
			}
		}
	case "from":
		m := p.importModule(n.name)
		for i := 0; i < len(n.names); i += 2 {
			if n.names[i] == "*" {
				for name, v := range m.attrs {
					if !strings.HasPrefix(name, "_") {
						p.set(name, v)
					}
				}
				break
			}
			v, ok := m.attrs[n.names[i]]
			if list, known := pyAttributes["module "+m.name]; known && !ok && m.file == "" && !slices.Contains(strings.Fields(list), n.names[i]) && !pyKnownModules[n.name+"."+n.names[i]] {
				where, _ := m.attrs["__file__"].(string)
				p.throw(&pyObject{class: pyExceptions["ImportError"], attrs: map[string]any{"args": pyTuple{fmt.Sprintf("cannot import name '%s' from '%s' (%s)", n.names[i], m.name, cmpOr(where, "unknown location"))}, "  hint": pySuggestion(n.names[i], strings.Fields(list))}})
			}
			if !ok && m.file != "" {
				if inner := p.importOwn(n.name + "." + n.names[i]); inner != nil {
					v, ok = inner, true
				} else {
					p.raise("ImportError", "cannot import name '%s' from '%s' (%s)", n.names[i], m.name, m.file)
				}
			}
			if !ok {
				if _, isModule := pyKnownModules[n.name+"."+n.names[i]]; !isModule {
					panic(pyUnsupported{n.name + "." + n.names[i]})
				}
				v = p.importModule(n.name + "." + n.names[i])
			}
			p.set(n.names[i+1], v)
		}
	case "del":
		p.delete(n.a)
	case "assert":
		if !p.truth(p.eval(n.a)) {
			f.mark(n.a)
			if n.b != nil {
				message := p.str(p.eval(n.b))
				f.mark(n.a)
				p.raise("AssertionError", "%s", message)
			}
			p.raise("AssertionError", "")
		}
	case "raise":
		if n.a == nil {
			if e, ok := f.vars["  exception"].(*pyObject); ok {
				if raised, ok := e.attrs["  raise"].(*pyRaise); ok {
					panic(raised)
				}
				p.throw(e)
			}
			p.raise("RuntimeError", "No active exception to reraise")
		}
		v := p.eval(n.a)
		var cause any
		if n.b != nil {
			cause = p.eval(n.b)
		}
		f.mark(n)
		if class, ok := v.(*pyClass); ok {
			v = p.call(class, nil, nil)
		}
		p.calling = nil
		e, ok := v.(*pyObject)
		if !ok || !e.class.isA(pyExceptions["BaseException"]) {
			p.raise("TypeError", "exceptions must derive from BaseException")
		}
		if n.b != nil {
			e.attrs["__cause__"], e.attrs["  hide"] = cause, true
		}
		if e.class.isA(pyExceptions["SystemExit"]) {
			p.exit(e.attrs["args"].(pyTuple))
		}
		p.throw(e)
	case "try":
		return p.try(n)
	case "with":
		manager := p.eval(n.a)
		v := p.call(p.attr(manager, "__enter__"), nil, nil)
		if n.b != nil {
			p.assign(n.b, v)
		}
		return p.with(manager, n.body)
	default:
		panic(pyUnsupported{n.op})
	}
	return pyNext
}

// pyFinal reports whether a panic ends the script without any more of it
// running.
func pyFinal(e any) bool {
	switch e.(type) {
	case nil, *pyRaise, pyExit:
		return false
	}
	return true
}

func (p *python) try(n *pyNode) (flow pyFlow) {
	f, depth, nested := p.frame(), len(p.frames), p.nested
	if len(n.final) > 0 {
		defer func() {
			e := recover()
			if pyFinal(e) {
				panic(e)
			}
			p.frames, p.nested = p.frames[:depth], nested
			result := f.result
			if last := p.block(n.final); last != pyNext {
				flow = last
				return
			}
			f.result = result
			if e != nil {
				panic(e)
			}
		}()
	}
	var raised *pyRaise
	func() {
		defer func() {
			if e := recover(); e != nil {
				var ok bool
				if raised, ok = e.(*pyRaise); !ok {
					if exit, isExit := e.(pyExit); isExit {
						raised = &pyRaise{&pyObject{class: pyExceptions["SystemExit"], attrs: map[string]any{"args": pyTuple{pyInt(exit.status)}, "code": pyInt(exit.status)}}, nil, ""}
						return
					}
					panic(e)
				}
			}
		}()
		flow = p.block(n.body)
	}()
	if raised == nil {
		if flow == pyNext {
			flow = p.block(n.other)
		}
		return flow
	}
	p.frames, p.nested, p.calling = p.frames[:depth], nested, nil
	for _, h := range n.list {
		f.line = h.line
		if h.a != nil {
			matches := false
			types := []any{p.eval(h.a)}
			if tuple, ok := types[0].(pyTuple); ok {
				types = tuple
			}
			for _, t := range types {
				class, ok := t.(*pyClass)
				matches = matches || ok && raised.value.class.isA(class)
			}
			if !matches {
				continue
			}
		}
		if h.name != "" {
			p.set(h.name, raised.value)
		}
		before := f.vars["  exception"]
		f.vars["  exception"] = raised.value
		flow = p.block(h.body)
		f.vars["  exception"] = before
		return flow
	}
	if raised.value.class.name == "SystemExit" {
		p.exit(raised.value.attrs["args"].(pyTuple))
	}
	panic(raised)
}

func (p *python) exit(args pyTuple) {
	status := 0
	if len(args) > 0 {
		switch v := args[0].(type) {
		case nil:
		case *big.Int:
			status = int(new(big.Int).And(v, big.NewInt(255)).Int64())
		case bool:
			status = map[bool]int{true: 1}[v]
		default:
			fmt.Fprintf(p.c.err, "%s\n", p.str(v))
			status = 1
		}
	}
	panic(pyExit{status})
}

// enclosing returns the scope that a new function sees.
func (p *python) enclosing() *pyFrame {
	f := p.frame()
	for f != nil && f.class != nil { // methods do not see what is in the class
		f = f.parent
	}
	if f == nil || f.name == "<module>" && f.parent == nil {
		return nil
	}
	return f
}

func (p *python) function(n *pyNode) *pyFunc {
	f := &pyFunc{name: n.name, params: n.list, body: n.body, scope: p.enclosing(), yields: pyYields(n.body), async: n.value == "async", owner: p.frame().class}
	f.qualified = f.name
	if in := p.frame(); in.class != nil {
		f.qualified = cmpOr(in.class.qualified, in.class.name) + "." + f.name
	} else if in.function != nil {
		f.qualified = in.function.qualified + ".<locals>." + f.name
	}
	if f.scope == nil && len(p.frames) > 0 {
		f.scope = &pyFrame{globals: p.frame().globals, file: p.frame().file}
	}
	for _, param := range n.list {
		var v any
		if param.a != nil {
			v = p.eval(param.a)
		}
		f.defaults = append(f.defaults, v)
	}
	return f
}

func pyYields(body []*pyNode) bool {
	return slices.ContainsFunc(body, func(n *pyNode) bool {
		if n == nil {
			return false
		}
		if n.op == "yield" {
			return true
		}
		if n.op == "def" || n.op == "lambda" || n.op == "class" {
			return false
		}
		return pyYields([]*pyNode{n.a, n.b}) || pyYields(n.list) || pyYields(n.body) || pyYields(n.other) || pyYields(n.final)
	})
}

func (p *python) set(name string, v any) {
	f := p.frame()
	if global, declared := f.outer[name]; declared {
		if global {
			f.globals[name] = v
			return
		}
		for s := f.parent; s != nil; s = s.parent {
			if _, ok := s.vars[name]; ok {
				s.vars[name] = v
				return
			}
		}
	}
	if _, exists := f.vars[name]; !exists {
		p.alloc(64)
	}
	f.vars[name] = v
}

func (p *python) lookup(name string) any {
	f := p.frame()
	for s := f; s != nil; s = s.parent {
		if v, ok := s.vars[name]; ok {
			return v
		}
	}
	if v, ok := f.globals[name]; ok {
		return v
	}
	if v, ok := p.builtin(name); ok {
		return v
	}
	hint := ""
	for s := f; s != nil && hint == ""; s = s.parent {
		hint = pySuggestion(name, slices.Sorted(maps.Keys(s.vars)))
	}
	if hint == "" {
		hint = pySuggestion(name, slices.Sorted(maps.Keys(f.globals)))
	}
	if hint == "" {
		hint = pySuggestion(name, strings.Fields(pyAttributes["module builtins"]))
	}
	if pyKnownModules[name] {
		if hint == "" {
			hint = ". Did you forget to import '" + name + "'?"
		} else {
			hint += " Or did you forget to import '" + name + "'?"
		}
	}
	p.throw(&pyObject{class: pyExceptions["NameError"], attrs: map[string]any{"args": pyTuple{"name '" + name + "' is not defined"}, "name": name, "  hint": hint}})
	return nil
}

func (p *python) assign(target *pyNode, v any) {
	switch target.op {
	case "name":
		p.set(target.name, v)
	case "attr":
		p.assignAttr(p.eval(target.a), target.name, v)
	case "index":
		o := p.eval(target.a)
		if target.b.op == "slice" {
			p.assignSlice(o, target.b, v)
			return
		}
		key := p.eval(target.b)
		p.frame().mark(target)
		if object, ok := o.(*pyObject); ok && object.attrs["  value"] != nil {
			if _, own := object.class.find("__setitem__"); !own {
				o = object.attrs["  value"]
			}
		}
		switch o := o.(type) {
		case *pyArray:
			o.data[p.position(key, len(o.data), "bytearray")] = byte(p.int(v))
		case *pyList:
			o.items[p.position(key, len(o.items), "list assignment")] = v
		case *pyDict:
			p.put(o, key, v)
		case *pyObject:
			if m, ok := o.class.find("__setitem__"); ok {
				p.call(m, []any{o, key, v}, nil)
				return
			}
			if o.attrs["  dict"] != nil {
				p.put(o.attrs["  dict"].(*pyDict), key, v)
				return
			}
			panic(pyUnsupported{"item"})
		default:
			p.raise("TypeError", "'%s' object does not support item assignment", pyTypeName(o))
		}
	case "tuple", "list":
		p.frame().mark(target)
		items := p.items(v)
		star := slices.IndexFunc(target.list, func(n *pyNode) bool { return n.op == "star" })
		switch want := len(target.list); {
		case star >= 0 && len(items) >= want-1:
			rest := len(items) - (want - 1)
			p.alloc(rest * 32)
			grouped := append(slices.Clone(items[:star]), &pyList{slices.Clone(items[star : star+rest])})
			items = append(grouped, items[star+rest:]...)
		case len(items) > want:
			p.raise("ValueError", "too many values to unpack (expected %d)", want)
		case len(items) < want:
			p.raise("ValueError", "not enough values to unpack (expected %d, got %d)", want, len(items))
		}
		for i, t := range target.list {
			p.assign(t, items[i])
		}
	case "star":
		p.assign(target.a, v)
	default:
		panic(pyUnsupported{"target"})
	}
}

func (p *python) assignAttr(o any, name string, v any) {
	switch o := o.(type) {
	case *pyObject:
		p.setAttr(o, name, v)
	case *pyClass:
		if o.attrs == nil || pyExceptions[o.name] == o {
			p.raise("TypeError", "cannot set '%s' attribute of immutable type '%s'", name, o.name)
		}
		p.alloc(64)
		o.attrs[name] = v
	case *pyModule:
		o.attrs[name] = v
	case *pyFunc:
		if o.attrs == nil {
			o.attrs = map[string]any{}
		}
		p.alloc(64)
		o.attrs[name] = v
	default:
		p.noAttribute(o, name, "'%s' object has no attribute '%s'", pyTypeName(o), name)
	}
}

func (p *python) delete(target *pyNode) {
	switch target.op {
	case "name":
		p.frame().mark(target)
		p.lookup(target.name)
		if p.frame().outer[target.name] {
			delete(p.frame().globals, target.name)
		}
		delete(p.frame().vars, target.name)
	case "attr":
		o := p.eval(target.a)
		p.attr(o, target.name)
		switch o := o.(type) {
		case *pyObject:
			delete(o.attrs, target.name)
		case *pyClass:
			delete(o.attrs, target.name)
		}
	case "tuple", "list":
		for _, t := range target.list {
			p.delete(t)
		}
	case "index":
		o := p.eval(target.a)
		if object, ok := o.(*pyObject); ok {
			if m, ok := object.class.find("__delitem__"); ok {
				p.call(m, []any{o, p.eval(target.b)}, nil)
				return
			}
			o = plain(o)
		}
		if target.b.op == "slice" {
			p.assignSlice(o, target.b, &pyList{})
			return
		}
		switch o := o.(type) {
		case *pyDict:
			key := p.eval(target.b)
			if _, ok := p.pop(o, key); !ok {
				p.frame().mark(target)
				p.throwKey(key)
			}
			return
		case *pyList:
			if target.b.op != "slice" {
				key := p.eval(target.b)
				p.frame().mark(target)
				i := p.position(key, len(o.items), "list assignment")
				o.items = slices.Delete(o.items, i, i+1)
				return
			}
		}
		panic(pyUnsupported{"del"})
	default:
		panic(pyUnsupported{"del"})
	}
}

// Expressions.

func (p *python) eval(n *pyNode) any {
	switch n.op { // the leaves need no guard
	case "const":
		return n.value
	case "name":
		p.frame().mark(n)
		return p.lookup(n.name)
	}
	p.tick()
	if p.nested++; p.nested > maxPyNested {
		p.raise("RecursionError", "maximum recursion depth exceeded")
	}
	defer func() { p.nested-- }()
	switch n.op {
	case "tuple":
		return pyTuple(p.evalList(n.list))
	case "list":
		return &pyList{p.evalList(n.list)}
	case "set":
		d := &pyDict{set: true}
		for _, v := range p.evalList(n.list) {
			p.put(d, v, nil)
		}
		return d
	case "dict":
		d := &pyDict{}
		for i := 0; i < len(n.list); i += 2 {
			if n.list[i] == nil {
				other, ok := plain(p.eval(n.list[i+1])).(*pyDict)
				if !ok {
					panic(pyUnsupported{"mapping"})
				}
				for j, k := range other.keys {
					p.put(d, k, other.vals[j])
				}
				continue
			}
			key := p.eval(n.list[i])
			p.put(d, key, p.eval(n.list[i+1]))
		}
		return d
	case "listcomp", "setcomp", "dictcomp", "generator":
		return p.comprehension(n)
	case "fstring":
		var b strings.Builder
		for _, part := range n.list {
			if text, ok := part.value.(string); ok && part.op == "const" {
				b.WriteString(text)
				continue
			}
			if text, ok := part.value.(string); ok {
				b.WriteString(text)
			}
			v := p.eval(part.a)
			spec := ""
			if part.b != nil {
				spec = p.str(p.eval(part.b))
			}
			if part.name != "s" {
				v = p.repr(v)
			}
			if b.WriteString(p.format(v, spec)); b.Len() > maxPyObject {
				p.raise("MemoryError", "")
			}
		}
		p.alloc(b.Len())
		return b.String()
	case "attr":
		o := p.eval(n.a)
		p.frame().mark(n)
		return p.attr(o, n.name)
	case "index":
		o := p.eval(n.a)
		if n.b.op == "slice" {
			var bounds [3]any
			for i, b := range n.b.list {
				if b != nil {
					bounds[i] = p.eval(b)
				}
			}
			p.frame().mark(n)
			return p.slice(o, bounds)
		}
		key := p.eval(n.b)
		p.frame().mark(n)
		return p.index(o, key)
	case "call":
		f := p.eval(n.a)
		var args []any
		var kw map[string]any
		var order []string
		for i, arg := range n.list {
			v := p.eval(arg)
			switch how := n.names[i]; how {
			case "":
				args = append(args, v)
			case "*":
				args = append(args, p.items(v)...)
			default:
				if kw == nil {
					kw = map[string]any{}
				}
				if how != "**" {
					kw[how] = v
					order = append(order, how)
					break
				}
				d, ok := plain(v).(*pyDict)
				if !ok {
					panic(pyUnsupported{"mapping"})
				}
				for j, k := range d.keys {
					kw[p.str(k)] = d.vals[j]
					order = append(order, p.str(k))
				}
			}
		}
		p.frame().mark(n)
		p.given = order
		return p.call(f, args, kw)
	case "await":
		return p.await(p.eval(n.a))
	case ":=":
		v := p.eval(n.a)
		p.set(n.name, v)
		return v
	case "lambda":
		return p.function(n)
	case "yield":
		f := p.frame()
		if f.generator == nil {
			panic(pySyntax{message: "'yield' outside function", line: n.line})
		}
		var v any
		if n.a != nil {
			v = p.eval(n.a)
		}
		if n.name == "from" {
			it := p.iterator(v)
			for item, ok := p.next(it); ok; item, ok = p.next(it) {
				p.yield(f.generator, item)
			}
			if it.pyGenerator != nil {
				return it.frame.result
			}
			return nil
		}
		return p.yield(f.generator, v)
	case "ternary":
		if p.truth(p.eval(n.a)) {
			return p.eval(n.list[0])
		}
		return p.eval(n.list[1])
	case "or", "and":
		if v := p.eval(n.a); p.truth(v) == (n.op == "or") {
			return v
		}
		return p.eval(n.b)
	case "not":
		return !p.truth(p.eval(n.a))
	case "compare":
		left := p.eval(n.a)
		for i, op := range n.names {
			right := p.eval(n.list[i])
			p.frame().mark(n)
			if v, ok := p.richCompare(op, left, right); ok {
				if i == len(n.names)-1 || !p.truth(v) {
					return v
				}
			} else if !p.compare(op, left, right) {
				return false
			}
			left = right
		}
		return true
	case "binary":
		left := p.eval(n.a)
		right := p.eval(n.b)
		p.frame().mark(n)
		return p.binary(n.name, left, right)
	case "unary":
		v := p.eval(n.a)
		p.frame().mark(n)
		if i, ok := pyInteger(v); ok {
			switch n.name {
			case "-":
				return new(big.Int).Neg(i)
			case "~":
				return new(big.Int).Not(i)
			}
			return i
		}
		if f, ok := v.(float64); ok && n.name != "~" {
			if n.name == "-" {
				return -f
			}
			return f
		}
		if o, ok := v.(*pyObject); ok {
			if m, ok := o.class.find(map[string]string{"-": "__neg__", "+": "__pos__", "~": "__invert__"}[n.name]); ok {
				return p.call(m, []any{v}, nil)
			}
		}
		p.raise("TypeError", "bad operand type for unary %s: '%s'", n.name, pyTypeName(v))
	}
	panic(pyUnsupported{n.op})
}

func (p *python) evalList(nodes []*pyNode) []any {
	p.alloc(len(nodes) * 32)
	items := make([]any, 0, len(nodes))
	for _, n := range nodes {
		if n.op == "star" {
			more := p.items(p.eval(n.a))
			p.alloc(len(more) * 32)
			items = append(items, more...)
		} else {
			items = append(items, p.eval(n))
		}
	}
	return items
}

func (p *python) comprehension(n *pyNode) any {
	first := p.eval(n.list[0].b)
	f := p.frame()
	inner := &pyFrame{vars: map[string]any{}, parent: f, globals: f.globals, name: f.name, line: n.line, file: f.file, inlined: n.op != "generator"}
	var emit func(v any)
	result, d := []any{}, &pyDict{set: n.op == "setcomp"}
	var clause func(i int)
	clause = func(i int) {
		p.tick()
		if i == len(n.list) {
			switch n.op {
			case "setcomp":
				p.put(d, p.eval(n.a), nil)
			case "dictcomp":
				key := p.eval(n.a)
				p.put(d, key, p.eval(n.b))
			case "generator":
				emit(p.eval(n.a))
			default:
				p.alloc(32)
				result = append(result, p.eval(n.a))
			}
			return
		}
		if n.list[i].op == "if" {
			if p.truth(p.eval(n.list[i].a)) {
				clause(i + 1)
			}
			return
		}
		source := first
		if i > 0 {
			source = p.eval(n.list[i].b)
		}
		p.each(source, func(v any) bool {
			p.assign(n.list[i].a, v)
			clause(i + 1)
			return true
		})
	}
	if n.op == "generator" {
		inner.name = "<genexpr>"
		it := p.generate(inner, func() { clause(0) })
		mark := p.total
		emit = func(v any) {
			if p.size(v, map[any]bool{}, 0) < 64 { // the rest is garbage
				p.release(p.total - mark)
			}
			p.yield(it.pyGenerator, v)
			mark = p.total
		}
		return it
	}
	p.frames = append(p.frames, inner)
	clause(0)
	p.frames = p.frames[:len(p.frames)-1]
	if n.op == "listcomp" {
		return &pyList{result}
	}
	return d
}

func (p *python) call(f any, args []any, kw map[string]any) any {
	p.tick()
	switch f := f.(type) {
	case *pyBuiltin:
		p.augmented = false
		before := p.calling
		if f.module != "" || before == nil || before.module == "" {
			p.calling = f
		}
		v := f.call(args, kw)
		p.calling = before
		return v
	case *pyMethod:
		return p.invoke(f.f, append([]any{f.self}, args...), kw)
	case *pyFunc:
		return p.invoke(f, args, kw)
	case *pyClass:
		if f.make != nil {
			return f.make(args, kw)
		}
		if f.native {
			panic(pyUnsupported{f.name})
		}
		if v, ok := p.enumMember(f, args); ok {
			return v
		}
		p.alloc(256)
		o := &pyObject{class: f, attrs: map[string]any{}}
		if f.isA(pyExceptions["BaseException"]) {
			o.attrs["args"] = pyTuple(args)
			if f.name == "SystemExit" && len(args) > 0 {
				o.attrs["code"] = args[0]
			}
		}
		if create, ok := f.find("__new__"); ok {
			if static, ok := create.(*pyStatic); ok {
				create = static.f
			}
			if made, ok := p.call(create, append([]any{f}, args...), kw).(*pyObject); !ok || made.class != f {
				return made
			} else {
				o = made
			}
		}
		if builtin := f.builtin(); builtin != "" && o.attrs["  value"] == nil {
			o.attrs["  value"] = p.emptyValue(builtin)
			if _, ok := f.find("__init__"); !ok || builtin != "dict" && builtin != "list" && builtin != "set" {
				o.attrs["  value"] = p.call(p.mustBuiltin(builtin), args, kw)
			}
		}
		if init, ok := f.find("__init__"); ok {
			p.call(init, append([]any{o}, args...), kw)
		} else if f.builtin() != "" {
		} else if len(args) > 0 && !f.isA(pyExceptions["BaseException"]) {
			p.raise("TypeError", "%s() takes no arguments", f.name)
		}
		return o
	case *pyObject:
		if m, ok := f.class.find("__call__"); ok {
			return p.call(m, append([]any{f}, args...), kw)
		}
		if m, ok := f.attrs["  call"]; ok {
			return p.call(m, args, kw)
		}
		if f.class.native {
			panic(pyUnsupported{"call"})
		}
	case *pyModule:
		p.raise("TypeError", "'module' object is not callable")
	}
	p.raise("TypeError", "'%s' object is not callable", pyTypeName(f))
	return nil
}

func (p *python) invoke(f *pyFunc, args []any, kw map[string]any) any {
	if len(p.frames) >= maxPyDepth {
		p.raise("RecursionError", "maximum recursion depth exceeded")
	}
	if len(p.frames) > p.deepest {
		p.deepest = len(p.frames)
		p.alloc(pyFrameSize)
	}
	vars := make(map[string]any, len(f.params))
	kw = maps.Clone(kw)
	at := 0
	named := false
	order := p.keywordOrder(kw)
	var missing, keywords []string
	var rest *pyNode
	for i, param := range f.params {
		switch {
		case param.value == "*":
			if named = true; param.name != "" {
				vars[param.name] = append(pyTuple{}, args[min(at, len(args)):]...)
				at = len(args)
			}
			continue
		case param.value == "**":
			rest = param
			continue
		}
		v, given := kw[param.name]
		switch {
		case !named && at < len(args):
			if given {
				p.raise("TypeError", "%s() got multiple values for argument '%s'", f.qualified, param.name)
			}
			v = args[at]
			at++
		case given:
			delete(kw, param.name)
		case param.a != nil:
			v = f.defaults[i]
		case named:
			keywords = append(keywords, "'"+param.name+"'")
		default:
			missing = append(missing, "'"+param.name+"'")
		}
		vars[param.name] = v
	}
	if rest == nil {
		for _, name := range order {
			if _, left := kw[name]; left {
				p.raise("TypeError", "%s() got an unexpected keyword argument '%s'", f.qualified, name)
			}
		}
	}
	kind := "positional"
	if len(missing) == 0 && at >= len(args) {
		missing, kind = keywords, "keyword-only"
	}
	if len(missing) > 0 {
		names := missing[0]
		if n := len(missing); n == 2 {
			names = missing[0] + " and " + missing[1]
		} else if n > 2 {
			names = strings.Join(missing[:n-1], ", ") + ", and " + missing[n-1]
		}
		p.raise("TypeError", "%s() missing %d required %s argument%s: %s", f.qualified, len(missing), kind, plural(len(missing)), names)
	}
	if at < len(args) {
		least := 0
		for i, param := range f.params {
			if param.value == nil && f.defaults[i] == nil && param.a == nil {
				least++
			}
		}
		n := strconv.Itoa(len(f.params))
		if least < len(f.params) {
			n = "from " + itoa(least) + " to " + n
		}
		p.raise("TypeError", "%s() takes %s positional argument%s but %d %s given", f.qualified, n, plural(len(f.params)), len(args), map[bool]string{true: "was", false: "were"}[len(args) == 1])
	}
	if rest != nil {
		d := &pyDict{}
		for _, name := range order {
			if v, ok := kw[name]; ok {
				p.put(d, name, v)
			}
		}
		vars[rest.name] = d
	} else {
		for name := range kw {
			p.raise("TypeError", "%s() got an unexpected keyword argument '%s'", f.name, name)
		}
	}
	p.augmented = false
	frame := &pyFrame{vars: vars, parent: f.scope, globals: f.scope.globals, name: f.name, file: f.scope.file, function: f}
	if len(f.body) > 0 {
		frame.line = f.body[0].line
	}
	calling := p.calling
	p.calling = nil
	defer func() {
		if p.calling == nil {
			p.calling = calling
		}
	}()
	if f.yields || f.async {
		it := p.generate(frame, func() { p.block(f.body) })
		it.async = f.async
		return it
	}
	p.frames = append(p.frames, frame)
	p.block(f.body)
	p.frames = p.frames[:len(p.frames)-1]
	result := frame.result
	if size := p.size(result, map[any]bool{}, 0); size > 64 {
		p.alloc(int(min(size, maxPyObject)))
	}
	return result
}

func plural(n int) string {
	if n == 1 {
		return ""
	}
	return "s"
}

// Values.

func pyInt(i int) *big.Int { return big.NewInt(int64(i)) }

func pyInteger(v any) (*big.Int, bool) {
	switch v := v.(type) {
	case *big.Int:
		return v, true
	case bool:
		if v {
			return big.NewInt(1), true
		}
		return new(big.Int), true
	}
	return nil, false
}

func pyFloat(v any) (float64, bool) {
	if f, ok := v.(float64); ok {
		return f, true
	}
	if i, ok := pyInteger(v); ok {
		f, _ := new(big.Float).SetInt(i).Float64()
		return f, true
	}
	return 0, false
}

// int converts an argument that must be an integer.
func (p *python) int(v any) int {
	i, ok := pyInteger(v)
	if !ok {
		p.raise("TypeError", "'%s' object cannot be interpreted as an integer", pyTypeName(v))
	}
	if !i.IsInt64() || i.BitLen() > 53 {
		p.raise("OverflowError", "Python int too large to convert to C ssize_t")
	}
	return int(i.Int64())
}

func (p *python) string(v any) string {
	s, ok := v.(string)
	if !ok {
		p.raise("TypeError", "expected str, bytes or os.PathLike object, not %s", pyTypeName(v))
	}
	return s
}

// text accepts both strings and bytes.
func (p *python) text(v any) string {
	if b, ok := plain(v).(pyBytes); ok {
		return string(b)
	}
	return p.string(plain(v))
}

func pyTypeName(v any) string {
	switch v := v.(type) {
	case nil:
		return "NoneType"
	case bool:
		return "bool"
	case *big.Int:
		return "int"
	case float64:
		return "float"
	case string:
		return "str"
	case pyBytes:
		return "bytes"
	case pyTuple:
		return "tuple"
	case *pyList:
		return "list"
	case *pyDict:
		if v.set {
			return "set"
		}
		return "dict"
	case *pyRange:
		return "range"
	case *pyFunc:
		return "function"
	case *pyBuiltin:
		if _, isType := pyTypes[v.name]; isType {
			return "type"
		}
		return "builtin_function_or_method"
	case *pyMethod:
		return "method"
	case *pyArray:
		return "bytearray"
	case *pyIter:
		if v.pyGenerator == nil {
			return "iterator"
		} else if v.async {
			return "coroutine"
		}
	case *pyClass:
		return "type"
	case *pyObject:
		return v.class.name
	case *pyModule:
		return "module"
	}
	return "generator"
}

// plain returns the tuple behind a named tuple, and other values as they are.
func plain(v any) any {
	if o, ok := v.(*pyObject); ok {
		if t, ok := o.attrs["  tuple"].(pyTuple); ok {
			return t
		}
		if v := o.attrs["  value"]; v != nil {
			return v
		}
	}
	if a, ok := v.(*pyArray); ok {
		return pyBytes(a.data)
	}
	return v
}

func (p *python) truth(v any) bool {
	if o, ok := v.(*pyObject); ok {
		if m, ok := o.class.find("__bool__"); ok {
			return p.truth(p.call(m, []any{o}, nil))
		}
		if m, ok := o.class.find("__len__"); ok {
			return p.truth(p.call(m, []any{o}, nil))
		}
	}
	switch v := plain(v).(type) {
	case nil:
		return false
	case bool:
		return v
	case *big.Int:
		return v.Sign() != 0
	case float64:
		return v != 0
	case string:
		return v != ""
	case pyBytes:
		return v != ""
	case pyTuple:
		return len(v) > 0
	case *pyList:
		return len(v.items) > 0
	case *pyDict:
		return len(v.keys) > 0
	case *pyRange:
		return v.len() > 0
	}
	return true
}

func (r *pyRange) len() int {
	if r.step > 0 && r.from < r.to {
		return (r.to-r.from-1)/r.step + 1
	} else if r.step < 0 && r.from > r.to {
		return (r.from-r.to-1)/-r.step + 1
	}
	return 0
}

// each calls f for the items of v until it returns false, and reports whether
// that did not happen.
func (p *python) each(v any, f func(any) bool) bool {
	step := func(item any) bool {
		p.tick()
		return f(item)
	}
	switch v := plain(v).(type) {
	case pyTuple:
		for _, item := range v {
			if !step(item) {
				return false
			}
		}
	case *pyList:
		for i := 0; i < len(v.items); i++ {
			if !step(v.items[i]) {
				return false
			}
		}
	case *pyDict:
		size := len(v.keys)
		for i := 0; i < len(v.keys); i++ {
			if !step(v.keys[i]) {
				return false
			}
			if len(v.keys) != size {
				p.raise("RuntimeError", "dictionary changed size during iteration")
			}
		}
	case string:
		for _, r := range v {
			if !step(string(r)) {
				return false
			}
		}
	case pyBytes:
		for i := range len(v) {
			if !step(pyInt(int(v[i]))) {
				return false
			}
		}
	case *pyRange:
		for i, n := 0, v.len(); i < n; i++ {
			if !step(pyInt(v.from + i*v.step)) {
				return false
			}
		}
	case *pyIter:
		for item, ok := p.next(v); ok; item, ok = p.next(v) {
			if !step(item) {
				return false
			}
		}
	case *pyObject, *pyClass:
		return p.each(p.iterator(v), f)
	default:
		p.raise("TypeError", "'%s' object is not iterable", pyTypeName(v))
	}
	return true
}

// items returns all items. The caller must not change them.
func (p *python) items(v any) []any {
	switch v := plain(v).(type) {
	case pyTuple:
		return v
	case *pyList:
		return v.items
	}
	items := []any{}
	p.each(v, func(item any) bool {
		p.alloc(32)
		items = append(items, item)
		return true
	})
	return items
}

// key returns a string that is the same for equal values.
func (p *python) key(v any) string {
	p.tick()
	switch v := v.(type) {
	case nil:
		return "n"
	case bool, *big.Int:
		i, _ := pyInteger(v)
		return "i" + i.Text(62)
	case float64:
		if v == math.Trunc(v) && math.Abs(v) < 1e18 {
			return "i" + big.NewInt(int64(v)).Text(62)
		}
		return "f" + strconv.FormatFloat(v, 'g', -1, 64)
	case string:
		return "s" + v
	case pyBytes:
		return "b" + string(v)
	case pyTuple:
		var b strings.Builder
		b.WriteByte('t')
		for _, item := range v {
			k := p.key(item)
			p.alloc(len(k))
			b.WriteString(itoa(len(k)) + ":" + k)
		}
		return b.String()
	case *pyList, *pyDict, *pyArray:
		p.raise("TypeError", "unhashable type: '%s'", pyTypeName(v))
	case *pyObject:
		if m, ok := v.class.find("__hash__"); ok {
			return "o" + p.repr(p.call(m, []any{v}, nil))
		}
		if value := plain(v); value != any(v) {
			return p.key(value)
		}
	}
	return fmt.Sprintf("p%p", v)
}

func (p *python) put(d *pyDict, key, v any) {
	k := p.key(key)
	if i, ok := d.index[k]; ok {
		d.vals[i] = v
		return
	}
	p.alloc(128 + len(k))
	if d.index == nil {
		d.index = map[string]int{}
	}
	d.index[k] = len(d.keys)
	d.keys, d.vals = append(d.keys, key), append(d.vals, v)
}

func (p *python) get(d *pyDict, key any) (any, bool) {
	if i, ok := d.index[p.key(key)]; ok {
		return d.vals[i], true
	}
	return nil, false
}

func (p *python) pop(d *pyDict, key any) (any, bool) {
	k := p.key(key)
	i, ok := d.index[k]
	if !ok {
		return nil, false
	}
	v := d.vals[i]
	d.keys, d.vals = slices.Delete(d.keys, i, i+1), slices.Delete(d.vals, i, i+1)
	delete(d.index, k)
	if i < len(d.keys) {
		for other, at := range d.index {
			if at > i {
				d.index[other] = at - 1
			}
		}
		p.steps += len(d.keys) / 8
	}
	return v, true
}

func (p *python) throwKey(key any) {
	p.throw(&pyObject{class: pyExceptions["KeyError"], attrs: map[string]any{"args": pyTuple{key}}})
}

func (p *python) position(key any, size int, what string) int {
	if _, ok := pyInteger(key); !ok {
		p.raise("TypeError", "%s indices must be integers or slices, not %s", strings.Fields(what)[0], pyTypeName(key))
	}
	i := p.int(key)
	if i < 0 {
		i += size
	}
	if i < 0 || i >= size {
		p.raise("IndexError", "%s index out of range", what)
	}
	return i
}

func (p *python) index(o, key any) any {
	if object, ok := o.(*pyObject); ok {
		if m, ok := object.class.find("__getitem__"); ok {
			return p.call(m, []any{o, key}, nil)
		}
		if d, ok := object.attrs["  value"].(*pyDict); ok && object.class.name == "environ" {
			if _, found := p.get(d, key); !found {
				defer func(f *pyBuiltin) { p.calling = f }(p.calling)
				p.calling = &pyBuiltin{module: "os", name: "environ"}
				p.throwKey(key)
			}
		}
		if m := object.attrs["__getitem__"]; m != nil {
			return p.call(m, []any{key}, nil)
		}
		if m, ok := object.class.find("__missing__"); ok {
			if d, isDict := plain(o).(*pyDict); isDict {
				if v, found := p.get(d, key); found {
					return v
				}
				return p.call(m, []any{o, key}, nil)
			}
		}
	}
	if class, ok := o.(*pyClass); ok {
		if name, ok := key.(string); ok {
			if v, ok := class.attrs[name]; ok && class.attrs["  members"] != nil {
				return v
			}
			p.throwKey(key)
		}
		return class // list[int] and the like
	}
	if f, ok := o.(*pyBuiltin); ok && pyTypes[f.name] != "" {
		return f
	}
	switch o := plain(o).(type) {
	case *pyList:
		return o.items[p.position(key, len(o.items), "list")]
	case pyTuple:
		return o[p.position(key, len(o), "tuple")]
	case string:
		if len(o) < 1<<16 || utf8.ValidString(o) {
			runes := []rune(o)
			p.steps += len(o) / 256
			return string(runes[p.position(key, len(runes), "string")])
		}
		return o[:1]
	case pyBytes:
		return pyInt(int(o[p.position(key, len(o), "index")]))
	case *pyRange:
		return pyInt(o.from + p.position(key, o.len(), "range object")*o.step)
	case *pyDict:
		if !o.set {
			v, ok := p.get(o, key)
			if !ok {
				p.throwKey(key)
			}
			return v
		}
	case *pyObject:
		if m, ok := o.class.find("__getitem__"); ok {
			return p.call(m, []any{o, key}, nil)
		}
		if d, ok := o.attrs["  dict"].(*pyDict); ok {
			return p.index(d, key)
		}
		if o.class.native {
			panic(pyUnsupported{"item"})
		}
	}
	p.raise("TypeError", "'%s' object is not subscriptable", pyTypeName(o))
	return nil
}

func (p *python) slice(o any, bounds [3]any) any {
	if a, ok := o.(*pyArray); ok {
		return &pyArray{[]byte(p.slice(pyBytes(a.data), bounds).(pyBytes))}
	}
	if object, ok := o.(*pyObject); ok {
		if m, ok := object.class.find("__getitem__"); ok {
			return p.call(m, []any{o, p.record("slice", []string{"start", "stop", "step"}, bounds[0], bounds[1], bounds[2])}, nil)
		}
	}
	o = plain(o)
	size := 0
	var runes []rune
	switch o := o.(type) {
	case *pyList:
		size = len(o.items)
	case pyTuple:
		size = len(o)
	case pyBytes:
		size = len(o)
	case string:
		runes = []rune(o)
		size = len(runes)
	default:
		if _, ok := o.(*pyRange); ok {
			return p.slice(pyTuple(p.items(o)), bounds)
		}
		p.raise("TypeError", "'%s' object is not subscriptable", pyTypeName(o))
	}
	step := 1
	if bounds[2] != nil {
		if step = p.int(bounds[2]); step == 0 {
			p.raise("ValueError", "slice step cannot be zero")
		}
	}
	from, to := 0, size
	if step < 0 {
		from, to = size-1, -1
	}
	limit := func(v any, otherwise int) int {
		if v == nil {
			return otherwise
		}
		n, ok := pyInteger(v)
		if !ok {
			p.raise("TypeError", "slice indices must be integers or None or have an __index__ method")
		}
		i := size
		if n.IsInt64() {
			i = int(max(min(n.Int64(), int64(size)), -int64(size)-1))
		} else if n.Sign() < 0 {
			i = -size - 1
		}
		if i < 0 {
			i += size
		}
		if step < 0 {
			return min(max(i, -1), size-1)
		}
		return min(max(i, 0), size)
	}
	from, to = limit(bounds[0], from), limit(bounds[1], to)
	step = min(max(step, -size-1), size+1)
	var at []int
	for i := from; step > 0 && i < to || step < 0 && i > to; i += step {
		at = append(at, i)
	}
	p.alloc(len(at) * 8)
	p.steps += len(at) / 64
	switch o := o.(type) {
	case *pyList:
		items := make([]any, len(at))
		for i, from := range at {
			items[i] = o.items[from]
		}
		p.alloc(len(at) * 16)
		return &pyList{items}
	case pyTuple:
		items := make(pyTuple, len(at))
		for i, from := range at {
			items[i] = o[from]
		}
		p.alloc(len(at) * 16)
		return items
	case pyBytes:
		data := make([]byte, len(at))
		for i, from := range at {
			data[i] = o[from]
		}
		return pyBytes(data)
	}
	picked := make([]rune, len(at))
	for i, from := range at {
		picked[i] = runes[from]
	}
	return string(picked)
}

func (p *python) equal(a, b any) bool {
	p.tick()
	if p.nested++; p.nested > maxPyNested {
		p.raise("RecursionError", "maximum recursion depth exceeded in comparison")
	}
	defer func() { p.nested-- }()
	for i, o := range []any{a, b} {
		if o, ok := o.(*pyObject); ok {
			if m, ok := o.class.find("__eq__"); ok {
				return p.truth(p.call(m, []any{o, []any{b, a}[i]}, nil))
			}
		}
	}
	a, b = plain(a), plain(b)
	if x, ok := pyInteger(a); ok {
		if y, ok := pyInteger(b); ok {
			return x.Cmp(y) == 0
		}
	}
	if x, ok := pyFloat(a); ok {
		y, ok := pyFloat(b)
		return ok && x == y
	}
	switch a := a.(type) {
	case nil:
		return b == nil
	case string:
		s, ok := b.(string)
		return ok && a == s
	case pyBytes:
		s, ok := b.(pyBytes)
		return ok && a == s
	case pyTuple:
		t, ok := b.(pyTuple)
		return ok && slices.EqualFunc(a, t, p.equal)
	case *pyList:
		l, ok := b.(*pyList)
		return ok && (a == l || slices.EqualFunc(a.items, l.items, p.equal))
	case *pyDict:
		d, ok := b.(*pyDict)
		if !ok || a.set != d.set || len(a.keys) != len(d.keys) {
			return false
		}
		for i, key := range a.keys {
			if v, ok := p.get(d, key); !ok || !p.equal(a.vals[i], v) {
				return false
			}
		}
		return true
	case *pyRange:
		r, ok := b.(*pyRange)
		return ok && *a == *r
	}
	return a == b
}

func (p *python) contains(o, item any) bool {
	if object, ok := o.(*pyObject); ok {
		if _, own := object.class.find("__contains__"); !own {
			o = plain(o)
		}
	}
	if a, ok := o.(*pyArray); ok {
		o = pyBytes(a.data)
	}
	switch o := o.(type) {
	case string:
		s, ok := item.(string)
		if !ok {
			p.raise("TypeError", "'in <string>' requires string as left operand, not %s", pyTypeName(item))
		}
		p.steps += len(o) / 256
		return strings.Contains(o, s)
	case pyBytes:
		if b, ok := item.(pyBytes); ok {
			return strings.Contains(string(o), string(b))
		}
	case *pyDict:
		_, ok := p.get(o, item)
		return ok
	case *pyObject:
		if m, ok := o.class.find("__contains__"); ok {
			return p.truth(p.call(m, []any{o, item}, nil))
		}
		if d, ok := o.attrs["  dict"].(*pyDict); ok {
			return p.contains(d, item)
		}
	}
	switch v := o.(type) {
	case nil, bool, *big.Int, float64, *pyFunc, *pyBuiltin:
		p.raise("TypeError", "argument of type '%s' is not iterable", pyTypeName(v))
	}
	return !p.each(o, func(v any) bool { return !p.equal(v, item) })
}

func (p *python) compare(op string, a, b any) bool {
	switch op {
	case "==":
		return p.equal(a, b)
	case "!=":
		return !p.equal(a, b)
	case "in":
		return p.contains(b, a)
	case "not in":
		return !p.contains(b, a)
	case "is", "is not":
		same := false
		switch a.(type) {
		case nil, bool, string, *big.Int:
			same = pyTypeName(a) == pyTypeName(b) && p.equal(a, b)
		case pyTuple, pyBytes:
		default:
			if _, tuple := b.(pyTuple); !tuple {
				same = a == b
			}
		}
		return same == (op == "is")
	}
	if v, ok := p.richCompare(op, a, b); ok {
		return p.truth(v)
	}
	if s, ok := plain(a).(*pyDict); ok && s.set {
		if t, ok := plain(b).(*pyDict); ok && t.set {
			return p.subset(op, s, t)
		}
	}
	n := p.order(op, plain(a), plain(b))
	switch op {
	case "<":
		return n < 0
	case ">":
		return n > 0 && n != 2
	case "<=":
		return n <= 0
	}
	return n >= 0 && n != 2
}

// order compares two values. It returns 2 if there is a NaN.
func (p *python) order(op string, a, b any) int {
	p.tick()
	if x, ok := pyInteger(a); ok {
		if y, ok := pyInteger(b); ok {
			return x.Cmp(y)
		}
	}
	if x, ok := pyFloat(a); ok {
		if y, ok := pyFloat(b); ok {
			switch {
			case x < y:
				return -1
			case x > y:
				return 1
			case x == y:
				return 0
			}
			return 2
		}
	}
	list := func(a, b []any) int {
		for i := range min(len(a), len(b)) {
			if !p.equal(a[i], b[i]) {
				return p.order(op, a[i], b[i])
			}
		}
		return len(a) - len(b)
	}
	switch a := a.(type) {
	case string:
		if s, ok := b.(string); ok {
			return strings.Compare(a, s)
		}
	case pyBytes:
		if s, ok := b.(pyBytes); ok {
			return strings.Compare(string(a), string(s))
		}
	case pyTuple:
		if t, ok := b.(pyTuple); ok {
			return min(1, list(a, t))
		}
	case *pyList:
		if l, ok := b.(*pyList); ok {
			return min(1, list(a.items, l.items))
		}
	case *pyObject:
		if a.class.native {
			panic(pyUnsupported{"comparison"})
		}
	}
	if v, ok := p.richCompare(op, a, b); ok {
		if p.truth(v) == (op[0] == '<') {
			return -1
		}
		return 1
	}
	p.raise("TypeError", "'%s' not supported between instances of '%s' and '%s'", op, pyTypeName(a), pyTypeName(b))
	return 0
}

func (p *python) repeat(s string, n int) string {
	if n <= 0 || s == "" {
		return ""
	}
	if n > maxPyObject/len(s) {
		p.raise("MemoryError", "")
	}
	p.alloc(n * len(s))
	return strings.Repeat(s, n)
}

func (p *python) operator(op string) string {
	if p.augmented {
		p.augmented = false
		return op + "="
	}
	if op == "**" {
		return "** or pow()"
	}
	return op
}

func (p *python) binary(op string, a, b any) any {
	if v, ok := p.overloaded(op, a, b); ok {
		return v
	}
	if x, ok := a.(*pyArray); ok {
		return &pyArray{[]byte(p.text(p.binary(op, pyBytes(x.data), plain(b))))}
	}
	a, b = operand(a), operand(b)
	x, okX := pyInteger(a)
	y, okY := pyInteger(b)
	if okX && okY {
		return p.integers(op, a, b, x, y)
	}
	if f, ok := pyFloat(a); ok {
		if g, ok := pyFloat(b); ok {
			return p.floats(op, f, g)
		}
	}
	switch op {
	case "+":
		switch a := a.(type) {
		case string:
			if s, ok := b.(string); ok {
				p.alloc(len(a) + len(s))
				return a + s
			}
			p.raise("TypeError", "can only concatenate str (not \"%s\") to str", pyTypeName(b))
		case pyBytes:
			if s, ok := b.(pyBytes); ok {
				p.alloc(len(a) + len(s))
				return a + s
			}
			p.raise("TypeError", "can't concat %s to bytes", pyTypeName(b))
		case *pyList:
			if l, ok := b.(*pyList); ok {
				p.alloc((len(a.items) + len(l.items)) * 32)
				return &pyList{slices.Concat(a.items, l.items)}
			}
			p.raise("TypeError", "can only concatenate list (not \"%s\") to list", pyTypeName(b))
		case pyTuple:
			if t, ok := b.(pyTuple); ok {
				p.alloc((len(a) + len(t)) * 32)
				return slices.Concat(a, t)
			}
		}
	case "*":
		if okX {
			a, b, y, okY = b, a, x, true
		}
		if okY {
			n := 0
			if y.Sign() > 0 {
				n = maxPyObject
				if y.IsInt64() {
					n = int(min(y.Int64(), maxPyObject))
				}
			}
			var items []any
			switch a := a.(type) {
			case string:
				return p.repeat(a, n)
			case pyBytes:
				return pyBytes(p.repeat(string(a), n))
			case *pyList:
				items = a.items
			case pyTuple:
				items = a
			default:
				p.raise("TypeError", "unsupported operand type(s) for *: '%s' and '%s'", pyTypeName(a), pyTypeName(b))
			}
			if len(items) > 0 && n > maxPyObject/32/len(items) {
				p.raise("MemoryError", "")
			}
			p.alloc(n * len(items) * 32)
			items = slices.Repeat(items, n)
			if _, ok := a.(pyTuple); ok {
				return pyTuple(items)
			}
			return &pyList{items}
		}
	case "%":
		switch a := a.(type) {
		case string:
			return p.percent(a, b)
		case pyBytes:
			return pyBytes(p.percent(string(a), b))
		}
	case "|", "&", "-", "^":
		s, ok := a.(*pyDict)
		t, ok2 := b.(*pyDict)
		if ok && ok2 && s.set == t.set && (s.set || op == "|") {
			result := &pyDict{set: s.set}
			for i, key := range s.keys {
				if _, in := p.get(t, key); op == "|" || in == (op == "&") {
					p.put(result, key, s.vals[i])
				}
			}
			for i, key := range t.keys {
				if _, in := p.get(s, key); op == "|" || op == "^" && !in {
					p.put(result, key, t.vals[i])
				}
			}
			return result
		}
	}
	if o, ok := a.(*pyObject); ok && o.class.native {
		panic(pyUnsupported{"operator"})
	}
	if op == "*" {
		for i, v := range []any{plain(a), plain(b)} {
			switch v.(type) {
			case string, pyBytes, *pyList, pyTuple, *pyArray:
				p.raise("TypeError", "can't multiply sequence by non-int of type '%s'", pyTypeName([]any{b, a}[i]))
			}
		}
	}
	p.raise("TypeError", "unsupported operand type(s) for %s: '%s' and '%s'", p.operator(op), pyTypeName(a), pyTypeName(b))
	return nil
}

func (p *python) integers(op string, a, b any, x, y *big.Int) any {
	z := new(big.Int)
	if bits := x.BitLen() + y.BitLen(); bits > 512 {
		p.alloc(bits / 8)
		p.steps += bits / 256
	}
	switch op {
	case "+":
		z.Add(x, y)
	case "-":
		z.Sub(x, y)
	case "*":
		if x.BitLen()+y.BitLen() > maxPyBits {
			p.raise("MemoryError", "")
		}
		z.Mul(x, y)
	case "/":
		if y.Sign() == 0 {
			p.raise("ZeroDivisionError", "division by zero")
		}
		f, _ := new(big.Rat).SetFrac(x, y).Float64()
		if math.IsInf(f, 0) {
			p.raise("OverflowError", "integer division result too large for a float")
		}
		return f
	case "//", "%":
		if y.Sign() == 0 {
			p.raise("ZeroDivisionError", "integer %s by zero", map[string]string{"//": "division or modulo", "%": "modulo"}[op])
		}
		q, m := new(big.Int).QuoRem(x, y, z)
		if m.Sign() != 0 && m.Sign() != y.Sign() {
			q.Sub(q, big.NewInt(1))
			m.Add(m, y)
		}
		if op == "//" {
			return q
		}
		return m
	case "**":
		if y.Sign() < 0 {
			f, _ := pyFloat(a)
			g, _ := pyFloat(b)
			if f == 0 {
				p.raise("ZeroDivisionError", "0.0 cannot be raised to a negative power")
			}
			return math.Pow(f, g)
		}
		if x.BitLen() > 1 && (!y.IsInt64() || y.Int64() > maxPyBits/int64(x.BitLen())) {
			// The real one would compute for ages.
			panic(pyUnsupported{"huge number"})
		}
		if x.BitLen() <= 1 && y.BitLen() > 32 {
			y = new(big.Int).And(y, big.NewInt(1))
			y.Add(y, big.NewInt(2))
		}
		z.Exp(x, y, nil)
	case "<<":
		if y.Sign() < 0 {
			p.raise("ValueError", "negative shift count")
		}
		if !y.IsInt64() || y.Int64()+int64(x.BitLen()) > maxPyBits {
			p.raise("MemoryError", "")
		}
		z.Lsh(x, uint(y.Int64()))
	case ">>":
		if y.Sign() < 0 {
			p.raise("ValueError", "negative shift count")
		}
		n := uint(maxPyBits * 2)
		if y.IsInt64() {
			n = uint(min(y.Int64(), maxPyBits*2))
		}
		z.Rsh(x, n)
	case "&", "|", "^":
		_, okA := a.(bool)
		_, okB := b.(bool)
		switch op {
		case "&":
			z.And(x, y)
		case "|":
			z.Or(x, y)
		default:
			z.Xor(x, y)
		}
		if okA && okB {
			return z.Sign() != 0
		}
	default:
		p.raise("TypeError", "unsupported operand type(s) for %s: '%s' and '%s'", p.operator(op), pyTypeName(a), pyTypeName(b))
	}
	return z
}

func (p *python) floats(op string, x, y float64) any {
	switch op {
	case "+":
		return x + y
	case "-":
		return x - y
	case "*":
		return x * y
	case "/":
		if y == 0 {
			p.raise("ZeroDivisionError", "float division by zero")
		}
		return x / y
	case "//", "%":
		if y == 0 {
			p.raise("ZeroDivisionError", "float floor division by zero")
		}
		m := math.Mod(x, y)
		if m != 0 && (m < 0) != (y < 0) {
			m += y
		}
		if op == "%" {
			return m
		}
		return math.Floor((x-m)/y + 0.5)
	case "**":
		z := math.Pow(x, y)
		if math.IsNaN(z) && !math.IsNaN(x) && !math.IsNaN(y) {
			panic(pyUnsupported{"complex numbers"})
		}
		if math.IsInf(z, 0) && !math.IsInf(x, 0) && !math.IsInf(y, 0) {
			p.throw(&pyObject{class: pyExceptions["OverflowError"], attrs: map[string]any{"args": pyTuple{pyInt(34), "Numerical result out of range"}}})
		}
		return z
	}
	p.raise("TypeError", "unsupported operand type(s) for %s: 'float' and 'float'", op)
	return nil
}

// Text.

func pyFloatText(f float64) string {
	switch {
	case math.IsInf(f, 1):
		return "inf"
	case math.IsInf(f, -1):
		return "-inf"
	case math.IsNaN(f):
		return "nan"
	}
	if a := math.Abs(f); a != 0 && (a < 1e-4 || a >= 1e16) {
		return strconv.FormatFloat(f, 'e', -1, 64)
	}
	s := strconv.FormatFloat(f, 'f', -1, 64)
	if !strings.Contains(s, ".") {
		s += ".0"
	}
	return s
}

func (p *python) intText(i *big.Int) string {
	if i.BitLen() > 14284 {
		p.raise("ValueError", "Exceeds the limit (4300 digits) for integer string conversion; use sys.set_int_max_str_digits() to increase the limit")
	}
	return i.String()
}

func (p *python) str(v any) string {
	switch v := v.(type) {
	case string:
		return v
	case *pyObject:
		if m, ok := v.class.find("__str__"); ok {
			return p.text(p.call(m, []any{v}, nil))
		}
		if text, ok := v.attrs["  str"].(string); ok {
			return text
		}
		if v.class.attrs["  members"] != nil && v.class.builtin() == "" {
			if name, ok := v.attrs["name"].(string); ok {
				return v.class.name + "." + name
			}
			return v.class.name + "(" + p.repr(v.attrs["value"]) + ")"
		}
		if value := v.attrs["  value"]; value != nil {
			if _, own := v.class.find("__repr__"); !own {
				return p.str(value)
			}
		}
		args, ok := v.attrs["args"].(pyTuple)
		if !ok || !v.class.isA(pyExceptions["BaseException"]) {
			break
		}
		switch {
		case v.class.isA(pyExceptions["OSError"]) && len(args) >= 2:
			text := fmt.Sprintf("[Errno %s] %s", p.str(args[0]), p.str(args[1]))
			if file := v.attrs["filename"]; file != nil {
				text += ": " + p.repr(file)
				if second := v.attrs["filename2"]; second != nil {
					text += " -> " + p.repr(second)
				}
			}
			return text
		case len(args) == 0:
			return ""
		case len(args) == 1 && v.class.name == "KeyError":
			return p.repr(args[0])
		case len(args) == 1:
			return p.str(args[0])
		}
		return p.repr(args)
	}
	return p.repr(v)
}

func (p *python) repr(v any) string {
	var b strings.Builder
	p.represent(&b, v, 0)
	p.alloc(b.Len())
	return b.String()
}

func (p *python) represent(b *strings.Builder, v any, depth int) {
	p.tick()
	if b.Len() > maxPyObject {
		p.raise("MemoryError", "")
	}
	if depth > 50 {
		b.WriteString("[...]")
		return
	}
	list := func(items []any) {
		for i, item := range items {
			if i > 0 {
				b.WriteString(", ")
			}
			p.represent(b, item, depth+1)
		}
	}
	switch v := v.(type) {
	case nil:
		b.WriteString("None")
	case bool:
		b.WriteString(map[bool]string{true: "True", false: "False"}[v])
	case *big.Int:
		b.WriteString(p.intText(v))
	case float64:
		b.WriteString(pyFloatText(v))
	case string:
		b.WriteString(pyQuote(v, false))
	case pyBytes:
		b.WriteString("b" + pyQuote(string(v), true))
	case *pyArray:
		b.WriteString("bytearray(b" + pyQuote(string(v.data), true) + ")")
	case pyTuple:
		b.WriteByte('(')
		list(v)
		if len(v) == 1 {
			b.WriteByte(',')
		}
		b.WriteByte(')')
	case *pyList:
		b.WriteByte('[')
		list(v.items)
		b.WriteByte(']')
	case *pyDict:
		if v.set && len(v.keys) == 0 {
			b.WriteString("set()")
			return
		}
		b.WriteByte('{')
		if v.set {
			list(v.keys)
		} else {
			for i, key := range v.keys {
				if i > 0 {
					b.WriteString(", ")
				}
				p.represent(b, key, depth+1)
				b.WriteString(": ")
				p.represent(b, v.vals[i], depth+1)
			}
		}
		b.WriteByte('}')
	case *pyRange:
		fmt.Fprintf(b, "range(%d, %d", v.from, v.to)
		if v.step != 1 {
			fmt.Fprintf(b, ", %d", v.step)
		}
		b.WriteByte(')')
	case *pyFunc:
		fmt.Fprintf(b, "<function %s at %s>", v.qualified, pyAddress(v))
	case *pyBuiltin:
		if name, isType := pyTypes[v.name]; isType {
			fmt.Fprintf(b, "<class '%s'>", name)
			return
		}
		fmt.Fprintf(b, "<built-in function %s>", v.name)
	case *pyModule:
		file := "built-in"
		if !slices.Contains([]string{"sys", "time", "builtins"}, v.name) {
			file = "from '/usr/lib/python3.12/" + strings.ReplaceAll(v.name, ".", "/") + ".py'"
			b.WriteString("<module '" + v.name + "' " + file + ">")
			return
		}
		b.WriteString("<module '" + v.name + "' (" + file + ")>")
	case *pyClass:
		name := v.name
		if v.module != "" {
			name = v.module + "." + name
		}
		fmt.Fprintf(b, "<class '%s'>", name)
	case *pyObject:
		if m, ok := v.class.find("__repr__"); ok {
			b.WriteString(p.text(p.call(m, []any{v}, nil)))
			return
		}
		if text, ok := v.attrs["  repr"].(func() string); ok {
			b.WriteString(text())
			return
		}
		if text, ok := v.attrs["  repr"].(string); ok {
			b.WriteString(text)
			return
		}
		if v.class.isA(pyExceptions["BaseException"]) {
			args, _ := v.attrs["args"].(pyTuple)
			b.WriteString(v.class.name + "(")
			list(args)
			b.WriteByte(')')
			return
		}
		if v.class.attrs["  members"] != nil {
			name, _ := v.attrs["name"].(string)
			if name == "" {
				fmt.Fprintf(b, "<%s: %s>", v.class.name, p.repr(v.attrs["value"]))
			} else {
				fmt.Fprintf(b, "<%s.%s: %s>", v.class.name, name, p.repr(v.attrs["value"]))
			}
			return
		}
		if value := v.attrs["  value"]; value != nil {
			p.represent(b, value, depth+1)
			return
		}
		if v.class.native {
			fmt.Fprintf(b, "<%s object at %s>", v.class.name, pyAddress(v))
			return
		}
		if v.class == pyObjectClass {
			fmt.Fprintf(b, "<object object at %s>", pyAddress(v))
			return
		}
		fmt.Fprintf(b, "<%s.%s object at %s>", cmpOr(v.class.module, "__main__"), v.class.name, pyAddress(v))
	case *pyMethod:
		fmt.Fprintf(b, "<bound method %s of %s>", v.f.name, p.repr(v.self))
	case *pyIter:
		name := "iterator"
		if v.pyGenerator != nil {
			name = map[bool]string{true: "coroutine", false: "generator"}[v.async] + " object " + v.frame.name
		}
		fmt.Fprintf(b, "<%s at %s>", name, pyAddress(v))
	default:
		fmt.Fprintf(b, "<%s object at %s>", pyTypeName(v), pyAddress(v))
	}
}

// pyAddress looks like the address of an object in a Linux process.
func pyAddress(v any) string {
	text := fmt.Sprintf("%p", v)
	return "0x7f" + fmt.Sprintf("%010s", text[max(2, len(text)-10):])
}

func pyQuote(s string, bytes bool) string {
	quote := byte('\'')
	if strings.Contains(s, "'") && !strings.Contains(s, `"`) {
		quote = '"'
	}
	var b strings.Builder
	b.WriteByte(quote)
	for i := 0; i < len(s); {
		r, size := rune(s[i]), 1
		if !bytes {
			r, size = utf8.DecodeRuneInString(s[i:])
		}
		switch {
		case r == rune(quote) || r == '\\':
			b.WriteByte('\\')
			b.WriteRune(r)
		case r == '\n':
			b.WriteString(`\n`)
		case r == '\r':
			b.WriteString(`\r`)
		case r == '\t':
			b.WriteString(`\t`)
		case r < 32 || r == 127 || bytes && r > 127:
			fmt.Fprintf(&b, `\x%02x`, r)
		case r == utf8.RuneError && size == 1:
			fmt.Fprintf(&b, `\udc%02x`, s[i])
		default:
			b.WriteRune(r)
		}
		i += size
	}
	b.WriteByte(quote)
	return b.String()
}

// format applies a format specification such as ">8.2f".
func (p *python) format(v any, spec string) string {
	if spec == "" {
		return p.str(v)
	}
	if o, ok := v.(*pyObject); ok {
		if f, ok := o.attrs["strftime"]; ok {
			return p.str(p.call(f, []any{spec}, nil))
		}
	}
	fill, align := " ", byte(0)
	rest := spec
	if _, size := utf8.DecodeRuneInString(rest); len(rest) > size && strings.IndexByte("<>^=", rest[size]) >= 0 {
		fill, align, rest = rest[:size], rest[size], rest[size+1:]
	} else if strings.IndexByte("<>^=", rest[0]) >= 0 {
		align, rest = rest[0], rest[1:]
	}
	sign, alt, comma := byte('-'), false, ""
	if rest != "" && strings.IndexByte("+- ", rest[0]) >= 0 {
		sign, rest = rest[0], rest[1:]
	}
	if strings.HasPrefix(rest, "#") {
		alt, rest = true, rest[1:]
	}
	if strings.HasPrefix(rest, "0") {
		if rest = rest[1:]; align == 0 {
			fill, align = "0", '='
		}
	}
	number := func() int {
		i := 0
		for i < len(rest) && rest[i] >= '0' && rest[i] <= '9' {
			i++
		}
		n, err := strconv.Atoi("0" + rest[:i])
		if rest = rest[i:]; err != nil || n > 100_000 {
			p.raise("ValueError", "Too many decimal digits in format string")
		}
		return n
	}
	width, precision := number(), -1
	if rest != "" && (rest[0] == ',' || rest[0] == '_') {
		comma, rest = rest[:1], rest[1:]
	}
	if strings.HasPrefix(rest, ".") {
		rest = rest[1:]
		precision = number()
	}
	kind := byte(0)
	if rest != "" {
		kind, rest = rest[0], rest[1:]
	}
	bad := func() {
		p.raise("ValueError", "Unknown format code '%c' for object of type '%s'", kind, pyTypeName(v))
	}
	if rest != "" {
		p.raise("ValueError", "Invalid format specifier '%s' for object of type '%s'", spec, pyTypeName(v))
	}
	text, head := "", ""
	integer, isInt := pyInteger(v)
	float, isNumber := pyFloat(v)
	switch {
	case isInt && (kind == 0 || strings.IndexByte("dnbcoxX", kind) >= 0):
		digits := new(big.Int).Abs(integer)
		switch kind {
		case 'x':
			head, text = "0x", digits.Text(16)
		case 'X':
			head, text = "0X", strings.ToUpper(digits.Text(16))
		case 'o':
			head, text = "0o", digits.Text(8)
		case 'b':
			head, text = "0b", digits.Text(2)
		case 'c':
			text = string(rune(integer.Int64() & 0x1fffff))
		default:
			text = p.intText(digits)
		}
		if !alt {
			head = ""
		}
	case isNumber:
		f := math.Abs(float)
		switch kind {
		case 'f', 'F', 'e', 'E', 'g', 'G':
			if precision < 0 {
				precision = 6
			}
			precision = min(precision, 1000)
			if kind == 'g' || kind == 'G' {
				text = strconv.FormatFloat(f, kind, max(1, precision), 64)
			} else {
				text = strconv.FormatFloat(f, kind|32, precision, 64)
			}
		case '%':
			if precision < 0 {
				precision = 6
			}
			text = strconv.FormatFloat(f*100, 'f', min(precision, 1000), 64) + "%"
		case 0:
			if text = pyFloatText(f); precision >= 0 {
				text = strconv.FormatFloat(f, 'g', max(1, precision), 64)
			}
		default:
			bad()
		}
	default:
		if kind != 0 && kind != 's' {
			bad()
		}
		text = p.str(v)
		if runes := []rune(text); precision >= 0 && precision < len(runes) {
			text = string(runes[:precision])
		}
	}
	if isNumber {
		if comma != "" {
			whole, fraction, dot := strings.Cut(text, ".")
			for i := len(whole) - 3; i > 0; i -= 3 {
				whole = whole[:i] + comma + whole[i:]
			}
			if text = whole; dot {
				text += "." + fraction
			}
		}
		if float < 0 || isInt && integer.Sign() < 0 {
			head = "-" + head
		} else if sign != '-' {
			head = string(sign) + head
		}
		if align == 0 {
			align = '>'
		}
	}
	missing := width - utf8.RuneCountInString(head+text)
	if missing <= 0 {
		return head + text
	}
	pad := func(n int) string { return strings.Repeat(fill, n) }
	switch align {
	case '=':
		return head + pad(missing) + text
	case '>':
		return pad(missing) + head + text
	case '^':
		return pad(missing/2) + head + text + pad(missing-missing/2)
	}
	return head + text + pad(missing)
}

// percent is the % operator of strings.
func (p *python) percent(format string, v any) string {
	var b strings.Builder
	args, isTuple := v.(pyTuple)
	if !isTuple {
		args = pyTuple{v}
	}
	used := 0
	for i := 0; i < len(format); i++ {
		if format[i] != '%' {
			b.WriteByte(format[i])
			continue
		}
		if i++; i == len(format) {
			p.raise("ValueError", "incomplete format")
		}
		var arg any
		has := false
		if format[i] == '(' {
			end := strings.IndexByte(format[i:], ')')
			d, ok := v.(*pyDict)
			if end < 0 || !ok {
				p.raise("TypeError", "format requires a mapping")
			}
			arg, has, used = p.index(d, format[i+1:i+end]), true, len(args)
			i += end + 1
		}
		start := i
		for i < len(format) && strings.IndexByte("-+ #0123456789.*lh", format[i]) >= 0 {
			i++
		}
		if i == len(format) {
			p.raise("ValueError", "incomplete format")
		}
		flags, verb := format[start:i], format[i]
		if verb == '%' {
			b.WriteByte('%')
			continue
		}
		if strings.Contains(flags, "*") {
			panic(pyUnsupported{"format"})
		}
		if !has {
			if used >= len(args) {
				p.raise("TypeError", "not enough arguments for format string")
			}
			arg = args[used]
			used++
		}
		spec := strings.Trim(flags, "lh")
		align := ">"
		if strings.Contains(spec, "-") {
			align, spec = "<", strings.ReplaceAll(strings.ReplaceAll(spec, "-", ""), " 0", " ")
		}
		switch verb {
		case 's', 'r', 'a':
			text := ""
			if verb == 's' {
				text = p.str(arg)
			} else {
				text = p.repr(arg)
			}
			if spec != "" {
				text = p.format(text, align+strings.TrimLeft(spec, "0+# "))
			}
			b.WriteString(text)
		case 'd', 'i', 'u', 'x', 'X', 'o', 'c', 'f', 'F', 'e', 'E', 'g', 'G':
			if s, ok := arg.(string); ok && verb == 'c' {
				b.WriteString(s)
				continue
			}
			if strings.IndexByte("diu", verb) >= 0 {
				verb = 'd'
				if f, ok := arg.(float64); ok {
					arg, _ = big.NewFloat(math.Trunc(f)).Int(nil)
				}
			}
			if _, ok := pyFloat(arg); !ok {
				p.raise("TypeError", "%%%c format: a real number is required, not %s", format[i], pyTypeName(arg))
			}
			if align == "<" {
				spec = "<" + spec
			}
			b.WriteString(p.format(arg, spec+string(verb)))
		default:
			p.raise("ValueError", "unsupported format character '%c' (0x%x) at index %d", verb, verb, i)
		}
		if b.Len() > maxPyObject {
			p.raise("MemoryError", "")
		}
	}
	p.alloc(b.Len())
	if _, isDict := v.(*pyDict); used < len(args) && !isDict {
		p.raise("TypeError", "not all arguments converted during string formatting")
	}
	return b.String()
}

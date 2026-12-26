package shell

import (
	"math/big"
	"slices"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"
)

// A parser for the part of Python that scripts of attackers use.

type pyNode struct {
	op            string // what it is: an operator, "call", "if" and so on
	from, to, mid pyPos  // where it is; mid is where its operator or bracket is
	line          int
	name          string
	value         any
	a, b          *pyNode
	list          []*pyNode
	names         []string // for "call": how each argument is passed

	body, other, final []*pyNode
}

type pyPos struct{ line, col int }

type pyToken struct {
	from, to pyPos
	problem  *pySyntax // at the end: why the source cannot be read on
	open     bool      // the problem is a bracket that is never closed
	kind     byte      // n(ame), 0 (number), s(tring), o(perator), newline, >, <, or 0 at the end
	text     string
	line     int
	// Of strings.
	raw, bytes, format bool
	start              int // the column of the text
}

// pySyntax is the panic for code that Python would refuse, pyUnsupported for
// code that it would run.
type (
	pySyntax struct {
		message  string
		line     int
		at       string // the text to underline, unless from is known
		from, to pyPos
		late     bool // found after parsing, when the source is not at hand
	}
	pyUnsupported struct{ what string }
)

const (
	maxPySource = 256 << 10
	maxPyNest   = 90
	maxPyChain  = 2000 // operators in one expression
)

var pyKeywords = map[string]bool{
	"False": true, "None": true, "True": true, "and": true, "as": true, "assert": true, "async": true, "await": true, "break": true, "class": true, "continue": true,
	"def": true, "del": true, "elif": true, "else": true, "except": true, "finally": true, "for": true, "from": true, "global": true, "if": true, "import": true, "in": true,
	"is": true, "lambda": true, "nonlocal": true, "not": true, "or": true, "pass": true, "raise": true, "return": true, "try": true, "while": true, "with": true, "yield": true,
}

var pyOperators = []string{
	"**=", "//=", ">>=", "<<=", "...", "<>", "**", "//", ">>", "<<", "<=", ">=", "==", "!=", "->", "+=", "-=", "*=", "/=", "%=", "&=", "|=", "^=", "@=", ":=",
	"+", "-", "*", "/", "%", "@", "&", "|", "^", "~", "<", ">", "(", ")", "[", "]", "{", "}", ",", ":", ".", ";", "=",
}

func pyTokens(src string) (tokens []pyToken) {
	if len(src) > maxPySource {
		panic(pyUnsupported{"long source"})
	}
	src = strings.ReplaceAll(src, "\r\n", "\n")
	begin := 0 // of the line
	defer func() {
		switch e := recover().(type) {
		case nil:
		case pySyntax:
			tokens = append(tokens, pyToken{line: e.line, problem: &e})
		default:
			panic(e)
		}
	}()
	here := func(line, at int) pyPos { return pyPos{line, at - begin} }
	var open []pyToken
	indents, narrow := []int{0}, []int{0} // with tabs of eight columns and of one
	nest, line := 0, 1
	fresh := true // at the start of a logical line
	for i := 0; ; {
		if fresh && nest == 0 {
			width, start := 0, i
			for ; i < len(src) && strings.IndexByte(" \t\f", src[i]) >= 0; i++ {
				if width++; src[i] == '\t' {
					width = (width + 7) / 8 * 8
				}
			}
			if i < len(src) && src[i] != '\n' && src[i] != '#' {
				fresh = false
				mixed := func(wrong bool) {
					if wrong {
						panic(pySyntax{message: "inconsistent use of tabs and spaces in indentation", line: line})
					}
				}
				mixed(width == indents[len(indents)-1] && i-start != narrow[len(narrow)-1])
				if width > indents[len(indents)-1] {
					if len(tokens) == 0 || len(indents) > maxPyNest {
						panic(pySyntax{message: "unexpected indent", line: line, from: here(line, i), to: here(line, i+1)})
					}
					mixed(i-start <= narrow[len(narrow)-1])
					indents, narrow = append(indents, width), append(narrow, i-start)
					tokens = append(tokens, pyToken{kind: '>', line: line})
				}
				for width < indents[len(indents)-1] {
					indents, narrow = indents[:len(indents)-1], narrow[:len(narrow)-1]
					tokens = append(tokens, pyToken{kind: '<', line: line})
				}
				if width != indents[len(indents)-1] {
					rest, _, _ := strings.Cut(src[begin:], "\n")
					end := pyPos{line, len(rest)}
					panic(pySyntax{message: "unindent does not match any outer indentation level", line: line, from: end, to: pyPos{line, end.col + 1}})
				}
			}
		}
		if i >= len(src) {
			break
		}
		switch ch := src[i]; {
		case ch == '\n':
			if nest == 0 && !fresh {
				tokens = append(tokens, pyToken{kind: '\n', line: line, from: here(line, i), to: here(line, i+1)})
				fresh = true
			}
			i++
			line++
			begin = i
		case ch == ' ' || ch == '\t' || ch == '\f':
			i++
		case ch == '#':
			for i < len(src) && src[i] != '\n' {
				i++
			}
		case ch == '\\' && i+1 < len(src) && src[i+1] == '\n':
			i += 2
			line++
			begin = i
		case ch >= '0' && ch <= '9' || ch == '.' && i+1 < len(src) && src[i+1] >= '0' && src[i+1] <= '9':
			start := i
			hex := ch == '0' && i+1 < len(src) && strings.ContainsRune("xXoObB", rune(src[i+1]))
			for i < len(src) && (src[i] == '.' || src[i] == '_' || isAlnum(src[i]) || !hex && (src[i] == '+' || src[i] == '-') && (src[i-1] == 'e' || src[i-1] == 'E')) {
				i++
			}
			if message, at := pyBadNumber(src[start:i]); message != "" {
				panic(pySyntax{message: message, line: line, from: here(line, start+at), to: here(line, start+at+1)})
			}
			tokens = append(tokens, pyToken{kind: '0', text: src[start:i], line: line, from: here(line, start), to: here(line, i)})
		case isAlnum(ch) || ch == '_' || ch >= utf8.RuneSelf || ch == '"' || ch == '\'':
			start := i
			for i < len(src) {
				r, size := utf8.DecodeRuneInString(src[i:])
				if r != '_' && !unicode.IsLetter(r) && !unicode.IsDigit(r) {
					break
				}
				i += size
			}
			word := src[start:i]
			if i < len(src) && (src[i] == '"' || src[i] == '\'') && len(word) <= 2 && slices.Contains([]string{"", "r", "b", "f", "u", "br", "rb", "fr", "rf"}, strings.ToLower(word)) {
				token := pyToken{kind: 's', line: line, from: here(line, start)}
				for _, r := range strings.ToLower(word) {
					token.raw = token.raw || r == 'r'
					token.bytes = token.bytes || r == 'b'
					token.format = token.format || r == 'f'
				}
				quote := src[i : i+1]
				if strings.HasPrefix(src[i:], strings.Repeat(quote, 3)) {
					quote = strings.Repeat(quote, 3)
				}
				i += len(quote)
				start = i
				token.start = i - begin
				for !strings.HasPrefix(src[min(i, len(src)):], quote) {
					if i >= len(src) || src[i] == '\n' && len(quote) == 1 {
						if len(quote) == 3 {
							panic(pySyntax{message: "unterminated triple-quoted string literal (detected at line " + itoa(line-boolInt(strings.HasSuffix(src, "\n"))) + ")", line: token.line, from: token.from, to: pyPos{token.from.line, token.from.col + 1}})
						}
						panic(pySyntax{message: "unterminated string literal (detected at line " + itoa(line) + ")", line: token.line, from: token.from, to: pyPos{token.from.line, token.from.col + 1}})
					}
					if src[i] == '\\' {
						i++
					}
					if i < len(src) && src[i] == '\n' {
						line++
						begin = i + 1
					}
					i++
				}
				token.text = src[start:i]
				i += len(quote)
				token.to = here(line, i)
				tokens = append(tokens, token)
				continue
			}
			if i == start {
				panic(pySyntax{message: "invalid non-printable character U+" + strings.ToUpper(strconv.FormatInt(int64([]rune(src[i:])[0]), 16)), line: line, from: here(line, i), to: here(line, i+1)})
			}
			tokens = append(tokens, pyToken{kind: 'n', text: word, line: line, from: here(line, start), to: here(line, i)})
		default:
			op := ""
			for _, o := range pyOperators {
				if strings.HasPrefix(src[i:], o) {
					op = o
					break
				}
			}
			switch op {
			case "":
				panic(pySyntax{message: "invalid syntax", line: line, from: here(line, i), to: here(line, i+1)})
			case "(", "[", "{":
				nest++
				open = append(open, pyToken{text: op, line: line, from: here(line, i)})
			case ")", "]", "}":
				if nest--; nest < 0 {
					panic(pySyntax{message: "unmatched '" + op + "'", line: line, from: here(line, i), to: here(line, i+1)})
				}
				before := open[len(open)-1]
				if want := map[string]string{"(": ")", "[": "]", "{": "}"}[before.text]; want != op {
					message := "closing parenthesis '" + op + "' does not match opening parenthesis '" + before.text + "'"
					if before.line != line {
						message += " on line " + itoa(before.line)
					}
					panic(pySyntax{message: message, line: line, from: here(line, i), to: here(line, i+1)})
				}
				open = open[:len(open)-1]
			}
			tokens = append(tokens, pyToken{kind: 'o', text: op, line: line, from: here(line, i), to: here(line, i+len(op))})
			i += len(op)
		}
	}
	if nest > 0 {
		t := open[len(open)-1]
		return append(tokens, pyToken{line: line, open: true, problem: &pySyntax{message: "'" + t.text + "' was never closed", line: t.line, from: t.from, to: pyPos{t.line, t.from.col + 1}}})
	}
	if !fresh {
		tokens = append(tokens, pyToken{kind: '\n', line: line, from: here(line, len(src)), to: here(line, len(src)+1)})
	}
	for range indents[1:] {
		tokens = append(tokens, pyToken{kind: '<', line: line})
	}
	return append(tokens, pyToken{line: line})
}

func isAlnum(b byte) bool {
	return b >= '0' && b <= '9' || b >= 'a' && b <= 'z' || b >= 'A' && b <= 'Z'
}

type pyParser struct {
	tokens []pyToken
	at     int
	depth  int
	latest *pyNode // the last expression
	inner  bool    // it is part of a string
	elif   bool    // the "if" that comes was one
	// How many of these the current statement is in.
	functions, loops int
}

func pyParse(src string) []*pyNode {
	p := &pyParser{tokens: pyTokens(src)}
	var body []*pyNode
	for p.peek().kind != 0 {
		body = append(body, p.statement()...)
	}
	if p.peek().problem != nil {
		p.bad()
	}
	return body
}

func pyParseExpr(src string) *pyNode {
	p := &pyParser{tokens: pyTokens(strings.TrimSpace(src))}
	n := p.exprList()
	p.newline()
	if p.peek().kind != 0 {
		p.bad()
	}
	return n
}

func (p *pyParser) peek() pyToken { return p.tokens[p.at] }

func (p *pyParser) next() pyToken {
	t := p.tokens[p.at]
	if t.kind != 0 {
		p.at++
	}
	return t
}

func (p *pyParser) bad() { p.fail("invalid syntax", p.peek().from, p.peek().to) }

// fail reports an error, unless the source has a more basic one.
func (p *pyParser) fail(message string, from, to pyPos) {
	last := p.tokens[len(p.tokens)-1]
	if e := last.problem; e != nil && (p.peek().kind == 0 || !last.open || from.line > e.line) {
		panic(*e)
	}
	panic(pySyntax{message: message, line: max(from.line, p.peek().line*boolInt(from.line == 0)), from: from, to: to})
}

// span notes where a node is that starts with a token and has just ended.
func (p *pyParser) span(n *pyNode, start int) *pyNode {
	if p.at > start {
		n.from, n.to = p.tokens[start].from, p.tokens[p.at-1].to
	}
	return n
}

// is reports whether the next token is one of some operators or keywords.
func (p *pyParser) is(texts ...string) bool {
	t := p.peek()
	if t.kind != 'o' && t.kind != 'n' {
		return false
	}
	for _, text := range texts {
		if t.text == text {
			return true
		}
	}
	return false
}

func (p *pyParser) accept(text string) bool {
	if p.is(text) {
		p.at++
		return true
	}
	return false
}

func (p *pyParser) expect(text string) {
	if !p.accept(text) {
		if text == ":" {
			p.fail("expected ':'", p.peek().from, p.peek().to)
		}
		p.bad()
	}
}

func (p *pyParser) newline() {
	if p.peek().kind == '\n' {
		p.at++
	} else if p.peek().kind != 0 || p.peek().problem != nil {
		p.bad()
	}
}

func (p *pyParser) ident() string {
	t := p.next()
	if t.kind != 'n' || pyKeywords[t.text] {
		p.at--
		p.bad()
	}
	return t.text
}

func (p *pyParser) node(op string) *pyNode { return &pyNode{op: op, line: p.peek().line} }

// enter guards the recursion.
func (p *pyParser) enter() func() {
	if p.depth++; p.depth > maxPyNest*4 {
		panic(pyUnsupported{"nesting"})
	}
	return func() { p.depth-- }
}

func (p *pyParser) block(what string, line int) []*pyNode {
	defer p.enter()()
	if forced := []string{"function definition", "'for' statement", "'else' statement", "'try' statement", "'finally' statement"}; !p.is(":") && p.peek().kind != '\n' && !slices.Contains(forced, what) {
		if p.is("=") && (what == "'if' statement" || what == "'while' statement" || what == "'elif' statement") && p.latest != nil && (p.latest.op == "name" || p.latest.op == "attr" || p.latest.op == "index") {
			before := p.latest
			p.next()
			p.fail("invalid syntax. Maybe you meant '==' or ':=' instead of '='?", before.from, p.binary(3).to)
		}
		p.bad()
	}
	p.expect(":")
	if p.peek().kind != '\n' {
		return p.simple()
	}
	p.next()
	if p.peek().kind != '>' {
		t := p.peek()
		for i := p.at; t.kind == '<'; i++ {
			t = p.tokens[i]
		}
		if t.kind == 0 {
			t.from = pyPos{p.tokens[p.at-1].from.line, -1}
		}
		panic(pySyntax{message: "expected an indented block after " + what + " on line " + itoa(line), line: max(t.from.line, 1), from: t.from, to: pyPos{t.from.line, t.from.col + 1}})
	}
	p.next()
	var body []*pyNode
	for p.peek().kind != '<' {
		if p.peek().kind == 0 {
			p.bad()
		}
		body = append(body, p.statement()...)
	}
	p.next()
	return body
}

func (p *pyParser) statement() []*pyNode {
	t := p.peek()
	if t.kind == '>' {
		panic(pySyntax{message: "unexpected indent", line: t.line})
	}
	n := p.node(t.text)
	if t.kind == 'o' && t.text == "@" {
		p.next()
		n.op, n.a = "decorate", p.expr()
		p.newline()
		n.body = p.statement()
		if len(n.body) != 1 || n.body[0].op != "def" && n.body[0].op != "class" && n.body[0].op != "decorate" {
			p.bad()
		}
		return []*pyNode{n}
	}
	if t.kind != 'n' {
		return p.simple()
	}
	switch t.text {
	case "if", "while":
		kind := t.text
		if p.elif {
			kind, p.elif = "elif", false
		}
		p.next()
		n.a = p.namedExpr()
		if t.text == "while" {
			p.loops++
		}
		n.body = p.block("'"+kind+"' statement", t.line)
		if t.text == "while" {
			p.loops--
		}
		if p.is("elif") {
			p.tokens[p.at].text, p.elif = "if", true
			n.other = p.statement()
		} else if p.accept("else") {
			n.other = p.block("'else' statement", p.tokens[p.at-1].line)
		}
	case "for":
		p.next()
		n.a = p.targets()
		p.expect("in")
		n.b = p.exprList()
		p.loops++
		n.body = p.block("'for' statement", t.line)
		p.loops--
		if p.accept("else") {
			n.other = p.block("'else' statement", p.tokens[p.at-1].line)
		}
	case "def":
		p.next()
		n.name = p.ident()
		p.expect("(")
		n.list = p.params(")")
		p.expect(")")
		if p.accept("->") {
			p.expr()
		}
		loops := p.loops
		p.functions, p.loops = p.functions+1, 0
		n.body = p.block("function definition", t.line)
		p.functions, p.loops = p.functions-1, loops
	case "class":
		p.next()
		n.name = p.ident()
		if p.accept("(") {
			call := p.node("call")
			p.arguments(call)
			n.list, n.names = call.list, call.names
		}
		n.body = p.block("class definition", t.line)
	case "try":
		p.next()
		n.body = p.block("'try' statement", t.line)
		for p.is("except") {
			h := p.node("except")
			p.next()
			if !p.is(":") {
				h.a = p.expr()
				if p.is(",") {
					first := h.a
					for p.accept(",") {
						h.a = p.expr()
					}
					p.fail("multiple exception types must be parenthesized", first.from, h.a.to)
				}
				if p.accept("as") {
					h.name = p.ident()
				}
			}
			h.body = p.block("'except' statement", h.line)
			n.list = append(n.list, h)
		}
		if p.accept("else") {
			n.other = p.block("'else' statement", p.tokens[p.at-1].line)
		}
		if p.accept("finally") {
			n.final = p.block("'finally' statement", p.tokens[p.at-1].line)
		} else if len(n.list) == 0 {
			panic(pySyntax{message: "expected 'except' or 'finally' block", line: p.peek().line, from: p.peek().from, to: p.peek().to})
		}
	case "with":
		p.next()
		inner := n
		for {
			inner.a = p.expr()
			if p.accept("as") {
				inner.b = p.primary()
			}
			if !p.accept(",") {
				break
			}
			next := p.node("with")
			inner.body = []*pyNode{next}
			inner = next
		}
		inner.body = p.block("'with' statement", t.line)
	case "async":
		p.next()
		if !p.is("def", "for", "with") {
			p.bad()
		}
		inner := p.statement()
		inner[0].value = "async"
		return inner
	case "match":
		if next := p.tokens[p.at+1]; next.kind == 'o' && !slices.Contains([]string{"(", "[", "{", "-", "*"}, next.text) || next.kind == '\n' || !p.matching() {
			return p.simple()
		}
		p.next()
		n.a = p.exprList()
		p.expect(":")
		p.newline()
		p.next() // the indent
		for p.is("case") {
			c := p.node("case")
			p.next()
			c.a = p.pattern(true)
			if p.accept("if") {
				c.b = p.namedExpr()
			}
			c.body = p.block("'case' statement", t.line)
			n.list = append(n.list, c)
		}
		if p.peek().kind != '<' {
			p.bad()
		}
		p.next()
	default:
		return p.simple()
	}
	return []*pyNode{n}
}

func (p *pyParser) params(end string) []*pyNode {
	var params []*pyNode
	star, defaults := false, false
	for !p.is(end) {
		n := p.node("param")
		switch {
		case p.accept("*"):
			n.value = "*"
		case p.accept("**"):
			n.value = "**"
		case p.accept("/"):
			p.accept(",")
			continue
		}
		if n.value != "*" || !p.is(",") {
			t := p.peek()
			n.name = p.ident()
			for _, other := range params {
				if other.name == n.name {
					panic(pySyntax{message: "duplicate argument '" + n.name + "' in function definition", line: t.line, from: t.from, to: t.to})
				}
			}
			if star = star || n.value == "*"; defaults && !star && n.value == nil && !(p.is("=") || p.is(":")) {
				panic(pySyntax{message: "parameter without a default follows parameter with a default", line: t.line, from: t.from, to: t.to})
			}
		} else {
			star = true
		}
		if end == ")" && p.accept(":") {
			p.expr()
		}
		if p.accept("=") {
			n.a = p.expr()
			defaults = true
		}
		params = append(params, n)
		if !p.accept(",") {
			break
		}
	}
	return params
}

func (p *pyParser) simple() []*pyNode {
	var list []*pyNode
	for {
		list = append(list, p.small())
		if !p.accept(";") {
			break
		}
		if p.peek().kind == '\n' {
			break
		}
	}
	p.newline()
	return list
}

func (p *pyParser) ends() bool { return p.peek().kind == '\n' || p.peek().kind == 0 || p.is(";") }

func (p *pyParser) dotted() string {
	name := p.ident()
	for p.accept(".") {
		name += "." + p.ident()
	}
	return name
}

func (p *pyParser) small() *pyNode {
	start := p.at
	return p.span(p.anySmall(), start)
}

func (p *pyParser) anySmall() *pyNode {
	t := p.peek()
	n := p.node(t.text)
	if t.kind == 'n' {
		switch t.text {
		case "pass", "break", "continue":
			p.next()
			if t.text == "break" && p.loops == 0 {
				panic(pySyntax{message: "'break' outside loop", line: t.line, late: true, from: t.from, to: t.to})
			} else if t.text == "continue" && p.loops == 0 {
				panic(pySyntax{message: "'continue' not properly in loop", line: t.line, late: true, from: t.from, to: t.to})
			}
			return n
		case "return":
			p.next()
			if p.functions == 0 {
				to := t.to
				if !p.ends() {
					to = p.exprList().to
				}
				panic(pySyntax{message: "'return' outside function", line: t.line, late: true, from: t.from, to: to})
			}
			if !p.ends() {
				n.a = p.exprList()
			}
			return n
		case "raise":
			p.next()
			if !p.ends() {
				n.a = p.expr()
				if p.accept("from") {
					n.b = p.expr()
				}
			}
			return n
		case "global", "nonlocal":
			p.next()
			for {
				n.names = append(n.names, p.ident())
				if !p.accept(",") {
					return n
				}
			}
		case "del":
			p.next()
			n.a = p.targets()
			return n
		case "assert":
			p.next()
			n.a = p.expr()
			if p.accept(",") {
				n.b = p.expr()
			}
			return n
		case "import":
			p.next()
			for {
				item := p.node("import")
				item.name = p.dotted()
				if p.accept("as") {
					item.value = p.ident()
				}
				n.list = append(n.list, item)
				if !p.accept(",") {
					return n
				}
			}
		case "from":
			p.next()
			n.name = p.dotted()
			p.expect("import")
			if p.accept("*") {
				n.names = []string{"*", "*"}
				return n
			}
			paren := p.accept("(")
			for !p.is(")") {
				name := p.ident()
				as := name
				if p.accept("as") {
					as = p.ident()
				}
				n.names = append(n.names, name, as)
				if !p.accept(",") {
					break
				}
			}
			if paren {
				p.expect(")")
			}
			return n
		case "print", "exec":
			if next := p.tokens[p.at+1]; next.kind == 's' || next.kind == '0' || next.kind == 'n' && !pyKeywords[next.text] {
				panic(pySyntax{message: "Missing parentheses in call to '" + t.text + "'. Did you mean " + t.text + "(...)?", line: t.line, at: t.text + " "})
			}
		}
	}
	first := p.exprList()
	switch {
	case p.is("="):
		n.op, n.list = "=", []*pyNode{first}
		for p.accept("=") {
			n.list = append(n.list, p.exprList())
		}
		n.a, n.list = n.list[len(n.list)-1], n.list[:len(n.list)-1]
		for _, target := range n.list {
			p.checkTarget(target)
		}
	case p.is("+=", "-=", "*=", "/=", "//=", "%=", "**=", ">>=", "<<=", "&=", "|=", "^="):
		p.checkTarget(first)
		op := p.next().text
		n.op, n.name, n.a, n.b = "aug", op[:len(op)-1], first, p.exprList()
	case p.accept(":"):
		p.expr()
		n.op, n.a = "annotate", first
		if p.accept("=") {
			n.b = p.exprList()
		}
	default:
		n.op, n.a = "expr", first
	}
	return n
}

func (p *pyParser) checkTarget(n *pyNode) {
	switch n.op {
	case "name", "attr", "index":
	case "tuple", "list":
		for _, item := range n.list {
			p.checkTarget(item)
		}
	case "star":
		p.checkTarget(n.a)
	case "call":
		panic(pySyntax{message: "cannot assign to function call here. Maybe you meant '==' instead of '='?", line: n.line, from: n.from, to: n.to})
	default:
		what := "expression"
		switch {
		case n.op == "const" && n.value == nil:
			panic(pySyntax{message: "cannot assign to None", line: n.line, from: n.from, to: n.to})
		case n.op == "const" && (n.value == true || n.value == false):
			panic(pySyntax{message: map[bool]string{true: "cannot assign to True", false: "cannot assign to False"}[n.value.(bool)], line: n.line, from: n.from, to: n.to})
		case n.op == "const":
			what = "literal"
		case n.op == "fstring":
			what = "f-string expression"
		case n.op == "compare":
			what = "comparison"
		case n.op == "listcomp":
			what = "list comprehension"
		case n.op == "dict":
			what = "dict literal"
		case n.op == "lambda":
			what = "lambda"
		case n.op == "ternary":
			what = "conditional expression"
		}
		panic(pySyntax{message: "cannot assign to " + what + " here. Maybe you meant '==' instead of '='?", line: n.line, from: n.from, to: n.to})
	}
}

func (p *pyParser) targets() *pyNode {
	n := p.node("tuple")
	comma := false
	for {
		if p.accept("*") {
			s := p.node("star")
			s.a = p.primary()
			n.list = append(n.list, s)
		} else {
			n.list = append(n.list, p.primary())
		}
		if comma = p.accept(",") || comma; !comma || p.is("in", "=", ")") || p.ends() || p.tokens[p.at-1].text != "," {
			break
		}
	}
	if !comma {
		n = n.list[0]
	}
	p.checkTarget(n)
	return n
}

// exprList parses an expression, or several that make a tuple.
func (p *pyParser) exprList() *pyNode {
	start := p.at
	first := p.starred()
	if !p.is(",") {
		return first
	}
	n := &pyNode{op: "tuple", line: first.line, list: []*pyNode{first}}
	for p.accept(",") {
		if p.ends() || p.is(")", "]", "}", "=", ":") {
			break
		}
		n.list = append(n.list, p.starred())
	}
	return p.span(n, start)
}

func (p *pyParser) starred() *pyNode {
	if p.is("*") {
		n := p.node("star")
		p.next()
		n.a = p.binary(3)
		return n
	}
	return p.namedExpr()
}

func (p *pyParser) namedExpr() *pyNode {
	n := p.expr()
	if p.is(":=") && n.op == "name" {
		p.next()
		return &pyNode{op: ":=", line: n.line, name: n.name, a: p.expr()}
	}
	return n
}

func (p *pyParser) expr() *pyNode {
	start := p.at
	n := p.span(p.anyExpr(), start)
	p.latest = n
	return n
}

func (p *pyParser) anyExpr() *pyNode {
	defer p.enter()()
	if p.is("lambda") {
		n := p.node("lambda")
		p.next()
		n.list = p.params(":")
		p.expect(":")
		body := p.node("return")
		p.functions++
		body.a = p.expr()
		p.functions--
		n.name, n.body = "<lambda>", []*pyNode{body}
		return n
	}
	if p.is("yield") {
		n := p.node("yield")
		t := p.next()
		if p.functions == 0 && !p.inner {
			to := t.to
			if p.accept("from"); !p.ends() && !p.is(")") {
				to = p.exprList().to
			}
			panic(pySyntax{message: "'yield' outside function", line: t.line, late: true, from: t.from, to: to})
		}
		if p.accept("from") {
			n.name = "from"
		}
		if !p.ends() && !p.is(")") {
			n.a = p.exprList()
		}
		return n
	}
	value := p.binary(0)
	if p.is("if") {
		n := p.node("ternary")
		p.next()
		n.a = p.binary(0)
		p.expect("else")
		n.list = []*pyNode{value, p.expr()}
		return n
	}
	return value
}

var pyLevels = [][]string{
	{"or"}, {"and"},
	{"<", ">", "==", ">=", "<=", "!=", "in", "not", "is"},
	{"|"}, {"^"}, {"&"}, {"<<", ">>"}, {"+", "-"}, {"*", "/", "//", "%", "@"},
}

func (p *pyParser) binary(level int) *pyNode {
	if level == len(pyLevels) {
		return p.unary()
	}
	start := p.at
	if level == 2 && p.is("not") {
		defer p.enter()()
		n := p.node("not")
		p.next()
		n.a = p.binary(2)
		return p.span(n, start)
	}
	left := p.binary(level + 1)
	if level == 2 {
		if !p.is(pyLevels[2]...) {
			return left
		}
		n := &pyNode{op: "compare", line: left.line, a: left}
		for p.is(pyLevels[2]...) && len(n.list) < maxPyChain {
			op := p.next().text
			if op == "not" {
				p.expect("in")
				op = "not in"
			} else if op == "is" && p.accept("not") {
				op = "is not"
			}
			n.names, n.list = append(n.names, op), append(n.list, p.binary(3))
		}
		return p.span(n, start)
	}
	for i := 0; p.is(pyLevels[level]...); i++ {
		if i > maxPyChain {
			panic(pyUnsupported{"long expression"})
		}
		n := p.node(p.peek().text)
		n.mid = p.next().from
		n.a, n.b = left, p.binary(level+1)
		p.span(n, start)
		if level > 2 {
			n.op, n.name = "binary", n.op
		}
		left = n
	}
	return left
}

func (p *pyParser) unary() *pyNode {
	start := p.at
	if p.is("-", "+", "~") {
		defer p.enter()()
		n := p.node("unary")
		n.name = p.next().text
		n.a = p.unary()
		return p.span(n, start)
	}
	if p.is("await") {
		defer p.enter()()
		n := p.node("await")
		p.next()
		n.a = p.primary()
		if p.functions == 0 && !p.inner {
			panic(pySyntax{message: "'await' outside function", line: p.tokens[start].line, late: true, from: p.tokens[start].from, to: n.a.to})
		}
		return p.span(n, start)
	}
	left := p.primary()
	if p.is("**") {
		defer p.enter()()
		n := p.node("binary")
		n.mid = p.peek().from
		n.name = p.next().text
		n.a, n.b = left, p.unary()
		return p.span(n, start)
	}
	return left
}

func (p *pyParser) primary() *pyNode {
	start := p.at
	n := p.atom()
	if n.to.line == 0 {
		p.span(n, start)
	}
	for i := 0; ; i++ {
		if i > maxPyChain {
			panic(pyUnsupported{"long expression"})
		}
		switch {
		case p.is("."):
			next := p.node("attr")
			p.next()
			next.a, next.name = n, p.ident()
			n = p.span(next, start)
		case p.is("("):
			next := p.node("call")
			p.next()
			next.a = n
			p.arguments(next)
			n = p.span(next, start)
		case p.is("["):
			next := p.node("index")
			next.mid = p.next().from
			next.a, next.b = n, p.subscript()
			p.close("]")
			n = p.span(next, start)
		default:
			return n
		}
	}
}

func (p *pyParser) subscript() *pyNode {
	n := p.node("slice")
	n.list = make([]*pyNode, 3)
	if p.is("...") {
		return p.atom()
	}
	i := 0
	for !p.is("]") {
		if p.accept(":") {
			if i++; i > 2 {
				p.bad()
			}
			continue
		}
		if n.list[i] != nil {
			p.bad()
		}
		n.list[i] = p.exprList()
	}
	if i == 0 {
		if n.list[0] == nil {
			p.bad()
		}
		return n.list[0]
	}
	return n
}

// arguments parses up to the closing parenthesis.
func (p *pyParser) arguments(call *pyNode) {
	defer p.enter()()
	var before *pyNode
	for !p.is(")") {
		if before != nil && p.tokens[p.at-1].text != "," {
			p.comma(before)
		}
		how := ""
		switch {
		case p.accept("*"):
			how = "*"
		case p.accept("**"):
			how = "**"
		case p.peek().kind == 'n' && p.tokens[p.at+1].kind == 'o' && p.tokens[p.at+1].text == "=":
			how = p.ident()
			p.next()
		}
		if p.is("=") {
			p.bad()
		}
		first := p.at
		if how == "*" && slices.Contains(call.names, "**") {
			first -= 2
		}
		arg := p.namedExpr()
		before = arg
		if how == "*" && slices.Contains(call.names, "**") {
			p.fail("iterable argument unpacking follows keyword argument unpacking", p.tokens[first].from, arg.to)
		}
		if how == "" && p.at > first && !p.is("for") {
			for _, name := range call.names {
				if name != "" && name != "*" {
					message := "positional argument follows keyword argument"
					if name == "**" {
						message += " unpacking"
					}
					p.fail(message, p.peek().from, p.peek().to)
				}
			}
		}
		if how == "" && p.is("for") {
			arg = p.comprehension("generator", arg, nil)
		}
		call.names, call.list = append(call.names, how), append(call.list, arg)
		if !p.accept(",") {
			break
		}
	}
	if !p.is(")") {
		p.comma(before)
	}
	p.next()
}

// comma reports what is wrong between an expression and the next token.
func (p *pyParser) comma(before *pyNode) {
	from, at := p.peek().from, p.at
	func() {
		defer func() { _ = recover() }()
		if p.peek().kind != 0 && p.peek().kind != '\n' && !p.is(":", "=", ")", "]", "}") {
			p.expr()
		}
	}()
	if p.at == at || before == nil {
		p.at = at
		p.fail("invalid syntax", from, p.peek().to)
	}
	to := p.tokens[p.at-1].to
	p.at = at
	p.fail("invalid syntax. Perhaps you forgot a comma?", before.from, to)
}

// comprehension parses the clauses after the first expression.
func (p *pyParser) comprehension(op string, key, value *pyNode) *pyNode {
	n := &pyNode{op: op, line: key.line, a: key, b: value}
	for {
		switch {
		case p.is("for"):
			clause := p.node("for")
			p.next()
			clause.a = p.targets()
			p.expect("in")
			clause.b = p.binary(0)
			n.list = append(n.list, clause)
		case p.is("if"):
			clause := p.node("if")
			p.next()
			clause.a = p.binary(0)
			n.list = append(n.list, clause)
		case p.is("async"):
			p.next()
		default:
			return n
		}
	}
}

func (p *pyParser) atom() *pyNode {
	defer p.enter()()
	t := p.peek()
	n := p.node("const")
	switch t.kind {
	case '0':
		p.next()
		n.value = pyNumber(t)
		return n
	case 's':
		return p.strings()
	case 'n':
		switch t.text {
		case "None":
			p.next()
			return n
		case "True", "False":
			p.next()
			n.value = t.text == "True"
			return n
		}
		n.op, n.name = "name", p.ident()
		return n
	case 'o':
		switch t.text {
		case "...":
			p.next()
			return n
		case "(":
			p.next()
			if p.accept(")") {
				n.op = "tuple"
				return n
			}
			inner := p.exprListOrYield()
			if p.is("for") {
				inner = p.comprehension("generator", inner, nil)
			}
			p.close(")")
			return inner
		case "[":
			p.next()
			n.op = "list"
			if p.accept("]") {
				return n
			}
			first := p.starred()
			if p.is("for") {
				n = p.comprehension("listcomp", first, nil)
			} else {
				n.list = []*pyNode{first}
				for p.accept(",") && !p.is("]") {
					n.list = append(n.list, p.starred())
				}
			}
			p.close("]")
			return n
		case "{":
			p.next()
			n.op = "dict"
			for !p.is("}") {
				if p.accept("**") {
					n.list = append(n.list, nil, p.binary(3))
				} else {
					key := p.starred()
					if n.op == "dict" && len(n.list) == 0 && !p.is(":") {
						n.op = "set"
					}
					if n.op == "set" {
						if p.is("for") {
							n = p.comprehension("setcomp", key, nil)
							break
						}
						n.list = append(n.list, key)
					} else {
						if !p.is(":") && p.is("}", ",") {
							p.fail("':' expected after dictionary key", pyPos{key.to.line, key.to.col - 1}, key.to)
						}
						p.expect(":")
						value := p.expr()
						if p.is("for") {
							n = p.comprehension("dictcomp", key, value)
							break
						}
						n.list = append(n.list, key, value)
					}
				}
				if !p.accept(",") {
					break
				}
			}
			p.close("}")
			return n
		}
	}
	p.bad()
	return nil
}

func (p *pyParser) exprListOrYield() *pyNode {
	if p.is("yield") {
		return p.expr()
	}
	return p.exprList()
}

func (p *pyParser) close(bracket string) {
	if !p.accept(bracket) {
		p.comma(p.latest)
	}
}

// pyBadNumber returns what is wrong with a number, and where.
func pyBadNumber(text string) (message string, at int) {
	base := map[string]string{"0x": "hexadecimal", "0o": "octal", "0b": "binary"}[strings.ToLower(text[:min(2, len(text))])]
	digits := map[string]string{"hexadecimal": "0123456789abcdefABCDEF_", "octal": "01234567_", "binary": "01_", "": "0123456789_"}[base]
	i := 2 * boolInt(base != "")
	for ; i < len(text) && strings.IndexByte(digits, text[i]) >= 0; i++ {
		if text[i] == '_' && i+1 < len(text) && text[i+1] == '_' {
			return "invalid " + cmpOr(base, "decimal") + " literal", i
		}
	}
	switch {
	case base != "" && i < len(text) && text[i] >= '0' && text[i] <= '9':
		return "invalid digit '" + text[i:i+1] + "' in " + base + " literal", i
	case base != "" && (i < len(text) || i == 2), strings.HasSuffix(text, "_"):
		return "invalid " + cmpOr(base, "decimal") + " literal", i - 1
	case base != "":
	case i == len(text):
		if len(text) > 1 && text[0] == '0' && strings.Trim(text, "0_") != "" {
			return "leading zeros in decimal integer literals are not permitted; use an 0o prefix for octal integers", 0
		}
	case strings.IndexByte(".eEjJ", text[i]) < 0:
		return "invalid decimal literal", i - 1
	}
	return "", 0
}

func pyNumber(t pyToken) any {
	text := strings.ReplaceAll(t.text, "_", "")
	lower := strings.ToLower(text)
	if len(text) > 4300 {
		panic(pySyntax{message: "Exceeds the limit (4300 digits) for integer string conversion: value has " + itoa(len(text)) + " digits", line: t.line})
	}
	if i, ok := new(big.Int).SetString(lower, 0); ok && (len(text) == 1 || text[0] != '0' || strings.ContainsAny(lower, "xob") || strings.Trim(text, "0") == "") {
		return i
	}
	if !strings.HasPrefix(lower, "0x") {
		if f, err := strconv.ParseFloat(lower, 64); err == nil && strings.ContainsAny(lower, ".e") || err != nil && strings.Contains(err.Error(), "range") {
			return f
		}
	}
	if strings.HasSuffix(lower, "j") {
		panic(pyUnsupported{"complex numbers"})
	}
	panic(pySyntax{message: "invalid decimal literal", line: t.line})
}

// strings parses adjacent string literals.
func (p *pyParser) strings() *pyNode {
	first := p.peek()
	n := p.node("const")
	var parts []*pyNode
	var text strings.Builder
	flush := func() {
		if text.Len() > 0 {
			parts = append(parts, &pyNode{op: "const", line: first.line, value: text.String()})
			text.Reset()
		}
	}
	for p.peek().kind == 's' {
		t := p.next()
		if t.bytes != first.bytes {
			panic(pySyntax{message: "cannot mix bytes and nonbytes literals", line: t.line})
		}
		if !t.format {
			text.WriteString(pyUnescape(t.text, t))
			continue
		}
		for rest := t.text; rest != ""; {
			i := strings.IndexAny(rest, "{}")
			if i < 0 {
				text.WriteString(pyUnescape(rest, t))
				break
			}
			text.WriteString(pyUnescape(rest[:i], t))
			if i+1 < len(rest) && rest[i+1] == rest[i] {
				text.WriteByte(rest[i])
				rest = rest[i+2:]
				continue
			}
			if rest[i] == '}' {
				panic(pySyntax{message: "f-string: single '}' is not allowed", line: t.line})
			}
			flush()
			var part *pyNode
			part, rest = p.replacement(rest[i+1:], t)
			parts = append(parts, part)
		}
	}
	if len(parts) == 0 {
		if n.value = text.String(); first.bytes {
			n.value = pyBytes(text.String())
		}
		return n
	}
	flush()
	n.op, n.list = "fstring", parts
	return n
}

// replacement parses the inside of {} in an f-string.
func (p *pyParser) replacement(s string, t pyToken) (*pyNode, string) {
	defer p.enter()()
	nest, quote := 0, byte(0)
	end := -1
scan:
	for i := 0; i < len(s); i++ {
		switch ch := s[i]; {
		case quote != 0:
			if ch == quote {
				quote = 0
			}
		case ch == '\'' || ch == '"':
			quote = ch
		case strings.IndexByte("([{", ch) >= 0:
			nest++
		case nest > 0 && strings.IndexByte(")]}", ch) >= 0:
			nest--
		case nest == 0 && (ch == '}' || ch == ':' || ch == '!' && i+1 < len(s) && s[i+1] != '='):
			end = i
			break scan
		}
	}
	if end < 0 {
		panic(pySyntax{message: "f-string: expecting '}'", line: t.line})
	}
	n := &pyNode{op: "format", line: t.line, name: "s"}
	source, rest := s[:end], s[end:]
	if debug := strings.TrimRight(source, " "); strings.HasSuffix(debug, "=") && !strings.HasSuffix(debug, "==") {
		n.value, n.name = source, "r"
		source = strings.TrimSuffix(debug, "=")
	}
	if strings.TrimSpace(source) == "" {
		panic(pySyntax{message: "f-string: valid expression required before '}'", line: t.line})
	}
	inner := &pyParser{tokens: pyTokens(strings.TrimSpace(source)), depth: p.depth, inner: true}
	skipped := len(t.text) - len(s) + len(source) - len(strings.TrimLeft(source, " "))
	for i := range inner.tokens {
		if token := &inner.tokens[i]; t.start > 0 && skipped >= 0 && !strings.Contains(t.text[:skipped], "\n") && token.from.line == 1 {
			token.from = pyPos{t.from.line, token.from.col + t.start + skipped}
			token.to = pyPos{t.from.line, token.to.col + t.start + skipped}
		} else {
			token.from, token.to = pyPos{}, pyPos{}
		}
	}
	n.a = inner.exprList()
	if inner.newline(); inner.peek().kind != 0 {
		inner.bad()
	}
	if rest[0] == '!' && len(rest) > 2 {
		n.name, rest = rest[1:2], rest[2:]
	}
	if rest != "" && rest[0] == ':' {
		depth := 0
		stop := -1
		for i := 1; i < len(rest) && stop < 0; i++ {
			switch rest[i] {
			case '{':
				depth++
			case '}':
				if depth--; depth < 0 {
					stop = i
				}
			}
		}
		if stop < 0 {
			panic(pySyntax{message: "f-string: expecting '}'", line: t.line})
		}
		spec := &pyParser{tokens: []pyToken{{kind: 's', text: rest[1:stop], raw: t.raw, format: true, line: t.line}, {}}, depth: p.depth}
		n.b = spec.strings()
		rest = rest[stop:]
	}
	if rest == "" || rest[0] != '}' {
		panic(pySyntax{message: "f-string: expecting '}'", line: t.line})
	}
	return n, rest[1:]
}

func pyUnescape(s string, t pyToken) string {
	if t.raw || !strings.Contains(s, `\`) {
		return s
	}
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] != '\\' || i+1 == len(s) {
			b.WriteByte(s[i])
			continue
		}
		i++
		if at := strings.IndexByte("abfnrtv\\'\"", s[i]); at >= 0 {
			b.WriteByte("\a\b\f\n\r\t\v\\'\""[at])
			continue
		}
		digits, base := 0, 16
		switch s[i] {
		case '\n':
			continue
		case 'x':
			digits = 2
		case 'u':
			digits = 4
		case 'U':
			digits = 8
		}
		if t.bytes && s[i] != 'x' {
			digits = 0
		}
		start := i + 1
		if s[i] >= '0' && s[i] <= '7' {
			base, start, digits = 8, i, 1
			for digits < 3 && start+digits < len(s) && s[start+digits] >= '0' && s[start+digits] <= '7' {
				digits++
			}
		}
		if digits == 0 {
			b.WriteByte('\\')
			b.WriteByte(s[i])
			continue
		}
		if start+digits > len(s) {
			panic(pySyntax{message: "(unicode error) 'unicodeescape' codec can't decode bytes: truncated escape", line: t.line})
		}
		v, err := strconv.ParseUint(s[start:start+digits], base, 32)
		if err != nil {
			panic(pySyntax{message: "(unicode error) 'unicodeescape' codec can't decode bytes: truncated escape", line: t.line})
		}
		if t.bytes {
			b.WriteByte(byte(v))
		} else {
			b.WriteRune(rune(v))
		}
		i = start + digits - 1
	}
	return b.String()
}

package shell

import (
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// A parser for the part of Perl that scripts of attackers use. Perl cannot be
// split into tokens beforehand, so this reads the text directly.

type plNode struct {
	op    string
	name  string
	value any
	line  int
	list  []*plNode
	body  []*plNode
	other []*plNode
	label string
	re    *plPattern
}

type plParser struct {
	src     string
	at      int
	line    int
	file    string
	depth   int
	pack    string
	heredoc []*plHeredoc
	subs    map[string]bool // known, so that they need no parentheses
	fixed   map[string]bool // those that take no arguments
	modules []string        // that are used
	end     string          // after __END__
	strict  *plStrict       // nil if it cannot be known what is declared
	full    bool            // whether the last name had a package
	naming  bool            // whether a declaration is being read
}

// plStrict knows the declared variables, for "use strict".
type plStrict struct {
	on     bool
	scopes []map[string]bool
	errors []string
}

type plHeredoc struct {
	mark   string
	raw    bool
	indent bool
	node   *plNode
}

// plSyntax is the panic for text that Perl would refuse.
type plSyntax struct {
	message string
	line    int
}

func plParse(src, file string) (body []*plNode, p *plParser) {
	if len(src) > maxPySource {
		panic(pyUnsupported{"long source"})
	}
	p = &plParser{src: strings.ReplaceAll(src, "\r\n", "\n"), line: 1, file: file, pack: "main", subs: map[string]bool{}, fixed: map[string]bool{}}
	for _, m := range plSubNames.FindAllStringSubmatch(p.src, 1000) {
		p.subs[m[1]] = true
	}
	body = p.statements("")
	return body, p
}

var plSubNames = regexp.MustCompile(`(?m)^\s*sub\s+([\w:]+)`)

func (p *plParser) declared(name string) bool {
	for _, scope := range p.strict.scopes {
		if scope[name] {
			return true
		}
	}
	return false
}

// named notes the use of a variable, with its sigil.
func (p *plParser) named(name string) {
	if p.strict == nil || len(name) < 2 {
		return
	}
	if p.naming {
		p.strict.scopes[len(p.strict.scopes)-1][name] = true
		return
	}
	plain := name[1:]
	if !p.strict.on || strings.Contains(plain, "::") || !isLetter(plain[0]) && plain[0] != '_' || plain == "_" || slices.Contains([]string{"a", "b", "ENV", "ARGV", "INC", "STDIN", "STDOUT", "STDERR", "SIG"}, plain) || p.full || p.declared(name) {
		return
	}
	p.strict.errors = append(p.strict.errors, fmt.Sprintf("Global symbol \"%s\" requires explicit package name (did you forget to declare \"my %s\"?) at %s line %d.\n", name, name, p.file, p.line))
}

func (p *plParser) fail(format string, args ...any) {
	panic(plSyntax{fmt.Sprintf(format, args...), p.line})
}

// bad reports a syntax error like Perl, with the text that follows.
func (p *plParser) bad() {
	p.space()
	p.at = min(p.at, len(p.src))
	near := p.src[p.at:]
	if strings.TrimSpace(near) == "" || near[0] == ';' && strings.TrimSpace(near[1:]) == "" && p.file == "-e" && false {
		p.last()
		p.fail("syntax error at %s line %d, at EOF\n", p.file, p.line)
	}
	near = plToken.FindString(near)
	extra := ""
	if near == "}" {
		extra = fmt.Sprintf("Unmatched right curly bracket at %s line %d, at end of line\n", p.file, p.line)
	}
	next := near
	line := p.src[strings.LastIndexByte(p.src[:p.at], '\n')+1 : p.at]
	if before := plTokenBefore.FindString(line); strings.TrimSpace(before) != "" {
		near = before + near
		if c := next[0]; c == '"' || c == '\'' || c == '$' || c >= '0' && c <= '9' {
			if last := strings.TrimSpace(before); plWord(last[len(last)-1]) || last[len(last)-1] == '"' || last[len(last)-1] == '\'' {
				kind := "String"
				if c == '$' {
					kind = "Scalar"
				} else if c >= '0' && c <= '9' {
					kind = "Number"
				}
				extra = fmt.Sprintf("%s found where operator expected (Missing operator before \"%s\"?) at %s line %d, near \"%s\"\n", kind, next, p.file, p.line, near)
			}
		}
	}
	p.fail(extra+"syntax error at %s line %d, near \"%.200s\"\n", p.file, p.line, near)
}

var (
	plToken       = regexp.MustCompile(`^(?s:"(?:[^"\\]|\\.)*"|'(?:[^'\\]|\\.)*'|[$@%]?\w+|=>|->|.)`)
	plTokenBefore = regexp.MustCompile(`(?:"(?:[^"\\]|\\.)*"|'(?:[^'\\]|\\.)*'|[$@%]?\w+|=>|->|[^\s\w])\s*$`)
)

// last goes back to the line that the text ends on.
func (p *plParser) last() {
	if strings.HasSuffix(p.src, "\n") {
		p.line--
	}
}

func (p *plParser) enter() func() {
	if p.depth++; p.depth > maxPyNest*8 {
		panic(pyUnsupported{"nesting"})
	}
	return func() { p.depth-- }
}

func (p *plParser) node(op string, list ...*plNode) *plNode {
	return &plNode{op: op, line: p.line, list: list}
}

// newline reads the here-documents that were announced on the line.
func (p *plParser) newline() {
	p.at++
	p.line++
	documents := p.heredoc
	p.heredoc = nil
	for _, h := range documents {
		var lines []string
		first := p.line
		for {
			if p.at >= len(p.src) {
				p.line = h.node.line
				p.fail("Can't find string terminator \"%s\" anywhere before EOF at %s line %d.\n", h.mark, p.file, h.node.line)
			}
			line, _, _ := strings.Cut(p.src[p.at:], "\n")
			p.at = min(len(p.src), p.at+len(line)+1)
			p.line++
			if line == h.mark || h.indent && strings.TrimLeft(line, " \t") == h.mark {
				break
			}
			lines = append(lines, line+"\n")
		}
		if h.indent {
			cut := 1 << 20
			for _, line := range lines {
				if strings.TrimSpace(line) != "" {
					cut = min(cut, len(line)-len(strings.TrimLeft(line, " \t")))
				}
			}
			for i, line := range lines {
				lines[i] = line[min(cut, len(line)-1):]
			}
		}
		text := strings.Join(lines, "")
		if h.raw {
			h.node.op, h.node.value = "const", text
			continue
		}
		after := p.line
		p.line = first
		*h.node = *p.interpolate(text, false)
		p.line = after
	}
}

// space skips blanks, comments and documentation.
func (p *plParser) space() {
	for p.at < len(p.src) {
		switch c := p.src[p.at]; {
		case c == '\n':
			p.newline()
			if p.at < len(p.src) && p.src[p.at] == '=' && p.at+1 < len(p.src) && plWord(p.src[p.at+1]) {
				end := strings.Index(p.src[p.at:], "\n=cut")
				if end < 0 {
					p.at = len(p.src)
					return
				}
				p.line += strings.Count(p.src[p.at:p.at+end+1], "\n")
				p.at += end + 5
				for p.at < len(p.src) && p.src[p.at] != '\n' {
					p.at++
				}
			}
		case c == ' ' || c == '\t' || c == '\r' || c == '\f':
			p.at++
		case c == '#':
			for p.at < len(p.src) && p.src[p.at] != '\n' {
				p.at++
			}
		default:
			return
		}
	}
}

func plWord(c byte) bool { return isAlnum(c) || c == '_' }

func (p *plParser) rest() string { return p.src[min(p.at, len(p.src)):] }

func (p *plParser) peek() byte {
	p.space()
	return p.byte(0)
}

func (p *plParser) byte(i int) byte {
	if p.at+i < len(p.src) {
		return p.src[p.at+i]
	}
	return 0
}

// is reports whether an operator or word comes next.
func (p *plParser) is(text string) bool {
	p.space()
	if !strings.HasPrefix(p.rest(), text) {
		return false
	}
	return !plWord(text[len(text)-1]) || !plWord(p.byte(len(text)))
}

func (p *plParser) accept(text string) bool {
	if p.is(text) {
		p.at += len(text)
		return true
	}
	return false
}

func (p *plParser) expect(text string) {
	if !p.accept(text) {
		p.bad()
	}
}

// word returns the name that comes next, if one does.
func (p *plParser) word() string {
	p.space()
	i := p.at
	for i < len(p.src) && (plWord(p.src[i]) || p.src[i] == ':' && i+2 < len(p.src) && p.src[i+1] == ':' && (plWord(p.src[i+2]) || true)) {
		if p.src[i] == ':' {
			i++
		}
		i++
	}
	if i == p.at || p.src[p.at] >= '0' && p.src[p.at] <= '9' {
		return ""
	}
	return p.src[p.at:i]
}

func (p *plParser) take() string {
	w := p.word()
	p.at += len(w)
	return w
}

// Statements.

func (p *plParser) statements(end string) []*plNode {
	defer p.enter()()
	var body []*plNode
	for {
		p.space()
		if p.at >= len(p.src) {
			if end != "" {
				p.last()
				p.fail("Missing right curly or square bracket at %s line %d, at end of line\nsyntax error at %s line %d, at EOF\n", p.file, p.line, p.file, p.line)
			}
			return body
		}
		if end != "" && p.accept(end) {
			return body
		}
		if n := p.statement(); n != nil {
			body = append(body, n)
		}
	}
}

func (p *plParser) block() []*plNode {
	p.expect("{")
	if s := p.strict; s != nil {
		on := s.on
		s.scopes = append(s.scopes, map[string]bool{})
		defer func() { s.scopes, s.on = s.scopes[:len(s.scopes)-1], on }()
	}
	return p.statements("}")
}

func (p *plParser) condition() *plNode {
	p.expect("(")
	n := p.expr()
	p.expect(")")
	return n
}

func (p *plParser) statement() *plNode {
	if p.accept(";") {
		return nil
	}
	if p.peek() == '{' {
		n := p.node("block")
		n.body = p.block()
		return n
	}
	line, start := p.line, p.at
	word := p.word()
	label := ""
	if word == "__END__" || word == "__DATA__" {
		p.at += len(word)
	} else if word != "" && !strings.Contains(word, "::") {
		p.at += len(word)
		if p.peek() == ':' && p.byte(1) != ':' && word == strings.ToUpper(word) {
			p.at++
			label = word
			if p.accept(";") {
				return nil
			}
			if p.peek() == '{' {
				n := p.node("block")
				n.body, n.label = p.block(), label
				return n
			}
			start, word = p.at, p.word()
			p.at += len(word)
		}
	} else {
		p.at += len(word)
	}
	n := &plNode{op: word, line: line, label: label}
	switch word {
	case "__END__", "__DATA__":
		_, p.end, _ = strings.Cut(p.rest(), "\n")
		p.at = len(p.src)
		return nil
	case "use", "no":
		return p.use(n)
	case "package":
		n.name = p.take()
		before := p.pack
		p.pack = n.name
		if p.peek() == '{' {
			n.body = p.block()
			p.pack = before
			n.value = "block"
			return n
		}
		p.finish()
		return n
	case "BEGIN", "END", "INIT", "CHECK", "UNITCHECK":
		if p.peek() == '{' {
			n.op = "block"
			if word == "END" {
				n.op = "END"
			}
			n.body = p.block()
			return n
		}
	case "sub":
		if name := p.take(); name != "" {
			n.name = p.qualify(name)
			p.subs[name] = true
			p.signature(n)
			if p.accept(";") {
				return nil
			}
			n.body = append(n.body, p.block()...)
			return n
		}
	case "if", "unless":
		n.op = "if"
		cond := p.condition()
		if word == "unless" {
			cond = p.node("!", cond)
		}
		n.list = []*plNode{cond}
		n.body = p.block()
		at := n
		for p.accept("elsif") {
			next := p.node("if")
			next.list = []*plNode{p.condition()}
			next.body = p.block()
			at.other = []*plNode{next}
			at = next
		}
		if p.accept("else") {
			at.other = p.block()
		}
		return n
	case "while", "until":
		p.expect("(")
		cond := p.node("const")
		cond.value = int64(1)
		if p.peek() != ')' {
			cond = p.reading(p.expr())
		}
		p.expect(")")
		if word == "until" {
			cond = p.node("!", cond)
		}
		n.op, n.list = "while", []*plNode{cond}
		n.body = p.block()
		if p.accept("continue") {
			n.other = p.block()
		}
		return n
	case "for", "foreach":
		return p.loop(n)
	case "return":
		n.list = nil
		if !p.ends() {
			n.list = []*plNode{p.expr()}
		}
		return p.modified(n)
	case "do":
		if p.peek() == '{' {
			at := p.at
			body := p.block()
			if p.is("while") || p.is("until") {
				until := p.take() == "until"
				cond := p.expr()
				if until {
					cond = p.node("!", cond)
				}
				n.op, n.body, n.list = "dowhile", body, []*plNode{cond}
				p.finish()
				return n
			}
			p.at = at
		}
	}
	p.at, p.line = start, line
	n = p.expr()
	return p.modified(n)
}

// signature reads the prototype or the parameters of a function.
func (p *plParser) signature(n *plNode) {
	if p.peek() != '(' {
		return
	}
	inner := p.bracketed()
	if !strings.ContainsAny(inner, "abcdefghijklmnopqrstuvwxyz") {
		return
	}
	q := &plParser{src: "my (" + inner + ") = @_;", line: p.line, file: p.file, pack: p.pack, subs: p.subs, fixed: p.fixed, strict: p.strict}
	if strings.Contains(inner, "=") {
		panic(pyUnsupported{"signature"})
	}
	n.body = q.statements("")
}

func (p *plParser) ends() bool {
	c := p.peek()
	if c == 0 || c == ';' || c == '}' || c == ')' || c == ']' || c == ':' || c == ',' {
		return true
	}
	switch p.word() {
	case "if", "unless", "while", "until", "for", "foreach", "or", "and", "xor":
		return true
	}
	return false
}

func (p *plParser) finish() {
	if p.peek() == 0 || p.peek() == '}' {
		return
	}
	p.expect(";")
}

// reading adds the assignment to $_ that while (<FH>) implies.
func (p *plParser) reading(n *plNode) *plNode {
	switch {
	case n.op == "readline" || n.op == "glob" || n.op == "call" && (n.name == "shift" || n.name == "readdir") && n.name != "shift":
		target := p.node("scalar")
		target.name = "_"
		return p.node("defined", p.node("=", target, n))
	case n.op == "=" && len(n.list) == 2 && (n.list[1].op == "readline" || n.list[1].op == "call" && (n.list[1].name == "readdir" || n.list[1].name == "shift" && false)):
		return p.node("defined", n)
	}
	return n
}

func (p *plParser) modified(n *plNode) *plNode {
	for {
		line := p.line
		switch p.word() {
		case "if":
			p.take()
			n = &plNode{op: "if", line: line, list: []*plNode{p.expr()}, body: []*plNode{n}, value: "modifier"}
		case "unless":
			p.take()
			n = &plNode{op: "if", line: line, list: []*plNode{p.node("!", p.expr())}, body: []*plNode{n}, value: "modifier"}
		case "while":
			p.take()
			n = &plNode{op: "while", line: line, list: []*plNode{p.reading(p.expr())}, body: []*plNode{n}}
		case "until":
			p.take()
			n = &plNode{op: "while", line: line, list: []*plNode{p.node("!", p.expr())}, body: []*plNode{n}}
		case "for", "foreach":
			p.take()
			variable := p.node("scalar")
			variable.name = "_"
			n = &plNode{op: "foreach", line: line, list: []*plNode{variable, p.expr()}, body: []*plNode{n}}
		default:
			p.finish()
			return n
		}
	}
}

func (p *plParser) loop(n *plNode) *plNode {
	n.op = "foreach"
	variable := p.node("scalar")
	variable.name = "_"
	if p.accept("my") || p.accept("our") {
		p.naming = true
		variable = p.node("my", p.variable())
		p.naming = false
	} else if p.peek() == '$' {
		variable = p.variable()
	}
	p.expect("(")
	if p.peek() == ')' {
		p.at++
		n.list = []*plNode{variable, p.node("list")}
		n.body = p.block()
		return n
	}
	var first *plNode
	if p.peek() != ';' {
		first = p.expr()
	}
	if p.accept(")") {
		n.list = []*plNode{variable, first}
		n.body = p.block()
		return n
	}
	p.expect(";")
	n.op, n.list = "for", []*plNode{first, nil, nil}
	if p.peek() != ';' {
		n.list[1] = p.reading(p.expr())
	}
	p.expect(";")
	if p.peek() != ')' {
		n.list[2] = p.expr()
	}
	p.expect(")")
	n.body = p.block()
	return n
}

func (p *plParser) use(n *plNode) *plNode {
	p.space()
	if c := p.peek(); c >= '0' && c <= '9' || c == 'v' && p.byte(1) >= '0' && p.byte(1) <= '9' {
		for plWord(p.byte(0)) || p.byte(0) == '.' {
			p.at++
		}
		p.finish()
		return nil
	}
	n.name, n.label = p.take(), p.pack
	if n.name == "" {
		p.bad()
	}
	if c := p.peek(); c >= '0' && c <= '9' {
		for plWord(p.byte(0)) || p.byte(0) == '.' {
			p.at++
		}
	}
	if !p.ends() {
		n.list = []*plNode{p.expr()}
	}
	p.finish()
	p.modules = append(p.modules, n.name)
	if n.name == "strict" && p.strict != nil {
		if len(n.list) == 0 {
			p.strict.on = n.op == "use"
		} else {
			for _, item := range p.flat(n.list[0]) {
				if item.value == "vars" {
					p.strict.on = n.op == "use"
				}
			}
		}
	}
	if n.name == "vars" && p.strict != nil && len(n.list) > 0 {
		for _, item := range p.flat(n.list[0]) {
			if s, ok := item.value.(string); ok {
				p.strict.scopes[0][s] = true
			}
		}
	}
	if n.op == "use" {
		for _, name := range plExports[n.name] {
			p.subs[name] = true
		}
	}
	if n.name == "constant" && len(n.list) > 0 {
		for i, item := range p.flat(n.list[0]) {
			if item.op == "hash" {
				for j, key := range item.flat() {
					if s, ok := key.value.(string); ok && j%2 == 0 {
						p.subs[s], p.fixed[s] = true, true
					}
				}
			} else if s, ok := item.value.(string); ok && i == 0 {
				p.subs[s], p.fixed[s] = true, true
			}
		}
	}
	return n
}

func (p *plParser) flat(n *plNode) []*plNode { return (&plNode{list: []*plNode{n}}).flat() }

// flat returns the elements of nested lists.
func (n *plNode) flat() []*plNode {
	var items []*plNode
	for _, item := range n.list {
		if item.op == "list" {
			items = append(items, item.flat()...)
		} else {
			items = append(items, item)
		}
	}
	return items
}

func (p *plParser) qualify(name string) string {
	name = strings.TrimPrefix(name, "::")
	if strings.Contains(name, "::") {
		return name
	}
	return p.pack + "::" + name
}

// Expressions.

func (p *plParser) expr() *plNode {
	defer p.enter()()
	left := p.not()
	for {
		switch {
		case p.is("or") || p.is("xor") || p.is("and"):
			n := p.node(map[string]string{"or": "||", "and": "&&", "xor": "xor"}[p.take()], left)
			if n.op == "&&" {
				n.list = append(n.list, p.not())
			} else {
				right := p.not()
				for p.accept("and") {
					right = p.node("&&", right, p.not())
				}
				n.list = append(n.list, right)
			}
			left = n
		default:
			return left
		}
	}
}

func (p *plParser) not() *plNode {
	if p.accept("not") {
		return p.node("!", p.not())
	}
	return p.comma()
}

func (p *plParser) comma() *plNode {
	first := p.assign()
	if p.peek() != ',' && !p.is("=>") {
		return first
	}
	n := p.node("list", first)
	for p.accept(",") || p.accept("=>") {
		if p.ends() && p.peek() != ',' {
			break
		}
		if p.peek() == ',' {
			continue
		}
		n.list = append(n.list, p.assign())
	}
	return n
}

var plAssignments = []string{"**=", "||=", "&&=", "//=", "<<=", ">>=", "+=", "-=", "*=", "/=", ".=", "%=", "x=", "&=", "|=", "^="}

func (p *plParser) assign() *plNode {
	defer p.enter()()
	left := p.ternary()
	p.space()
	if p.byte(0) == '=' && p.byte(1) != '=' && p.byte(1) != '~' && p.byte(1) != '>' {
		p.at++
		n := p.node("=", left)
		n.list = append(n.list, p.assign())
		return n
	}
	for _, op := range plAssignments {
		if strings.HasPrefix(p.rest(), op) && (op != "x=" || p.byte(2) != '=' && p.byte(2) != '>') {
			p.at += len(op)
			n := p.node("op=", left)
			n.name = strings.TrimSuffix(op, "=")
			n.list = append(n.list, p.assign())
			return n
		}
	}
	return left
}

func (p *plParser) ternary() *plNode {
	cond := p.binary(0)
	if !p.is("?") {
		return cond
	}
	p.at++
	yes := p.assign()
	p.expect(":")
	return p.node("?", cond, yes, p.assign())
}

var plLevels = [][]string{
	{"...", ".."}, {"||", "//"}, {"&&"}, {"|", "^"}, {"&"}, {"==", "!=", "<=>", "eq", "ne", "cmp"}, {"<=", ">=", "<", ">", "lt", "gt", "le", "ge"},
	{"<<", ">>"}, {"+", "-", "."}, {"*", "/", "%", "x"}, {"=~", "!~"},
}

// operator returns the operator of a level that comes next.
func (p *plParser) operator(level int) string {
	p.space()
	rest := p.rest()
	for _, op := range plLevels[level] {
		if !strings.HasPrefix(rest, op) {
			continue
		}
		next := p.byte(len(op))
		switch {
		case plWord(op[0]):
			if plWord(next) && !(op == "x" && next >= '0' && next <= '9') || strings.HasPrefix(strings.TrimLeft(rest[len(op):], " "), "=>") || op == "x" && next == '=' && p.byte(2) != '=' {
				continue
			}
		case next == '=' && !slices.Contains([]string{"==", "!=", "<=", ">=", "<=>", "=~", "!~", "..", "..."}, op):
			continue
		case (op == "|" || op == "/" || op == "&" || op == "*" || op == "<" || op == ">") && next == op[0]:
			continue
		case op == "<=" && next == '>' || op == "." && next == '.' || op == "%" && false:
			continue
		case (op == "||" || op == "&&" || op == "//" || op == "<<" || op == ">>") && next == '=':
			continue
		}
		return op
	}
	return ""
}

func (p *plParser) binary(level int) *plNode {
	if level == len(plLevels) {
		return p.unary()
	}
	left := p.binary(level + 1)
	for i := 0; ; i++ {
		op := p.operator(level)
		if op == "" {
			return left
		}
		if i > maxPyChain {
			panic(pyUnsupported{"long expression"})
		}
		p.at += len(op)
		n := p.node(op, left, nil)
		n.list[1] = p.binary(level + 1)
		if op == "=~" || op == "!~" {
			n = p.bindMatch(n)
		} else if !slices.Contains([]string{"||", "&&", "//", "..", "...", "x"}, op) {
			n.op, n.name = "binary", op
		}
		left = n
	}
}

func (p *plParser) bindMatch(n *plNode) *plNode {
	right := n.list[1]
	if right.op != "match" && right.op != "subst" && right.op != "tr" {
		right = p.node("match")
		right.re = &plPattern{text: n.list[1]}
	}
	right.list = []*plNode{n.list[0]}
	if n.op == "!~" {
		return p.node("!", right)
	}
	return right
}

func (p *plParser) unary() *plNode {
	defer p.enter()()
	switch c := p.peek(); {
	case c == '!' && p.byte(1) != '~':
		p.at++
		return p.node("!", p.unary())
	case c == '~':
		p.at++
		return p.node("~", p.unary())
	case c == '\\':
		p.at++
		return p.node("\\", p.unary())
	case c == '-' && p.byte(1) != '-' && !(isLetter(p.byte(1)) && !plWord(p.byte(2))):
		p.at++
		if w := p.word(); w != "" && !p.subs[w] && !plNamed[w] && p.src[p.at-1] == '-' {
			p.at += len(w)
			n := p.node("const")
			n.value = "-" + w
			return n
		}
		return p.node("neg", p.power())
	case c == '+' && p.byte(1) != '+':
		p.at++
		return p.unary()
	}
	return p.power()
}

func (p *plParser) power() *plNode {
	left := p.step()
	if p.is("**") && p.byte(2) != '=' {
		p.at += 2
		n := p.node("binary", left, p.unary())
		n.name = "**"
		return n
	}
	return left
}

func (p *plParser) step() *plNode {
	for _, op := range []string{"++", "--"} {
		if p.accept(op) {
			return p.node("pre"+op, p.step())
		}
	}
	n := p.postfix(p.term())
	p.space()
	for _, op := range []string{"++", "--"} {
		if strings.HasPrefix(p.rest(), op) {
			p.at += 2
			return p.node("post"+op, n)
		}
	}
	return n
}

func isLetter(c byte) bool { return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' }

// postfix reads the subscripts and calls after a term.
func (p *plParser) postfix(n *plNode) *plNode {
	for i := 0; i < maxPyChain; i++ {
		p.space()
		if strings.HasPrefix(p.rest(), "->") {
			p.at += 2
			switch c := p.peek(); {
			case c == '[':
				p.at++
				n = p.node("elem", p.node("deref@", n), p.expr())
				p.expect("]")
			case c == '{':
				n = p.node("helem", p.node("deref%", n), p.key())
			case c == '(':
				p.at++
				n = p.node("callref", n, p.arguments())
			case c == '@' && p.byte(1) == '*':
				p.at += 2
				n = p.node("deref@", n)
			case c == '%' && p.byte(1) == '*':
				p.at += 2
				n = p.node("deref%", n)
			case c == '$' && p.byte(1) == '*':
				p.at += 2
				n = p.node("deref$", n)
			default:
				call := p.node("method", n)
				if c == '$' {
					call.list = append(call.list, p.variable())
				} else if call.name = p.take(); call.name == "" {
					p.bad()
				}
				if p.byte(0) == '(' {
					p.at++
					call.body = []*plNode{p.arguments()}
				}
				n = call
			}
			continue
		}
		subscripted := n.op == "elem" || n.op == "helem" || n.op == "callref"
		switch c := p.byte(0); {
		case c == '[' && subscripted:
			p.at++
			n = p.node("elem", p.node("deref@", n), p.expr())
			p.expect("]")
		case c == '{' && subscripted:
			n = p.node("helem", p.node("deref%", n), p.key())
		case c == '(' && subscripted:
			p.at++
			n = p.node("callref", n, p.arguments())
		default:
			return n
		}
	}
	panic(pyUnsupported{"long expression"})
}

// arguments reads a list up to the closing parenthesis.
func (p *plParser) arguments() *plNode {
	if p.accept(")") {
		return p.node("list")
	}
	n := p.expr()
	p.expect(")")
	if n.op != "list" {
		n = p.node("list", n)
	}
	return n
}

// key reads a subscript in braces, which may be a bare word.
func (p *plParser) key() *plNode {
	p.expect("{")
	p.space()
	at := p.at
	minus := ""
	if p.byte(0) == '-' && plWord(p.byte(1)) {
		minus = "-"
		p.at++
	}
	i := p.at
	for i < len(p.src) && plWord(p.src[i]) {
		i++
	}
	if word := p.src[p.at:i]; word != "" {
		p.at = i
		if p.accept("}") {
			n := p.node("const")
			n.value = minus + word
			return n
		}
	}
	p.at = at
	n := p.expr()
	p.expect("}")
	return n
}

// variable reads something that starts with a sigil.
func (p *plParser) variable() *plNode {
	defer p.enter()()
	sigil := p.peek()
	p.at++
	if sigil == '$' && p.byte(0) == '#' {
		if p.byte(1) == '{' || p.byte(1) == '$' {
			p.at++
			return p.node("$#", p.node("deref@", p.inner()))
		}
		if plWord(p.byte(1)) {
			p.at++
			array := p.node("array")
			array.name = p.name()
			p.named("@" + array.name)
			return p.node("$#", array)
		}
	}
	kind := map[byte]string{'$': "scalar", '@': "array", '%': "hash%", '&': "code", '*': "glob*"}[sigil]
	var reference *plNode
	name := ""
	switch c := p.byte(0); {
	case c == '{' && !(p.at+1 < len(p.src) && p.src[p.at+1] == '^'):
		reference = p.inner()
		if reference.op == "const" {
			name, _ = reference.value.(string)
			reference = nil
		}
	case c == '{':
		end := strings.IndexByte(p.rest(), '}')
		if end < 0 {
			p.bad()
		}
		name = p.rest()[1:end]
		p.at += end + 1
	case c == '$' && (plWord(p.byte(1)) || p.byte(1) == '$' || p.byte(1) == '{' || p.byte(1) == ':'):
		reference = p.inner()
	default:
		name = p.name()
	}
	if sigil == '%' || sigil == '&' || sigil == '*' {
		if reference != nil {
			return p.node("deref"+string(sigil), reference)
		}
		n := p.node(strings.TrimSuffix(strings.TrimSuffix(kind, "%"), "*"))
		if sigil == '%' {
			n.op = "hashvar"
		}
		n.name = name
		if sigil == '%' {
			p.named("%" + name)
		}
		return n
	}
	// Subscripts decide what the name stands for.
	array := func() *plNode {
		if reference != nil {
			return p.node("deref@", reference)
		}
		n := p.node("array")
		n.name = name
		p.named("@" + name)
		return n
	}
	hash := func() *plNode {
		if reference != nil {
			return p.node("deref%", reference)
		}
		n := p.node("hashvar")
		n.name = name
		p.named("%" + name)
		return n
	}
	switch c := p.byte(0); {
	case c == '[' && sigil == '$' && name != "$" && name != ";":
		p.at++
		n := p.node("elem", array(), p.expr())
		p.expect("]")
		return n
	case c == '{' && sigil == '$':
		return p.node("helem", hash(), p.key())
	case c == '[' && sigil == '@':
		p.at++
		n := p.node("slice", array(), p.expr())
		p.expect("]")
		return n
	case c == '{' && sigil == '@':
		return p.node("hslice", hash(), p.key())
	}
	if reference != nil {
		return p.node("deref"+string(sigil), reference)
	}
	n := p.node(kind)
	n.name = name
	p.named(string(sigil) + name)
	return n
}

// inner reads what a sigil is put in front of: a block or a scalar.
func (p *plParser) inner() *plNode {
	if p.byte(0) == '{' {
		at := p.at
		p.at++
		if w := p.word(); w != "" {
			p.at += len(w)
			if p.accept("}") {
				n := p.node("const")
				n.value = w
				return n
			}
		}
		p.at = at
		n := p.node("do")
		if n.body = p.block(); len(n.body) == 1 {
			switch n.body[0].op {
			case "scalar", "elem", "helem", "deref$", "anon[", "anon{", "callref", "method", "\\":
				return n.body[0]
			}
		}
		return n
	}
	// $$name[0] is an element of @$name.
	p.at++
	if p.byte(0) == '$' && (plWord(p.byte(1)) || p.byte(1) == '$' || p.byte(1) == '{') {
		return p.node("deref$", p.inner())
	}
	if p.byte(0) == '{' {
		return p.node("deref$", p.inner())
	}
	n := p.node("scalar")
	n.name = p.name()
	p.named("$" + n.name)
	return n
}

// name reads the name of a variable, which may be a punctuation character.
func (p *plParser) name() string {
	p.at = min(p.at, len(p.src))
	start := p.at
	defer func() { p.full = strings.Contains(p.src[start:p.at], "::") }()
	if strings.HasPrefix(p.rest(), "::") {
		p.at += 2
	}
	if c := p.byte(0); c >= '0' && c <= '9' {
		for p.byte(0) >= '0' && p.byte(0) <= '9' {
			p.at++
		}
		return p.src[start:p.at]
	}
	for plWord(p.byte(0)) || p.byte(0) == ':' && p.byte(1) == ':' && plWord(p.byte(2)) {
		if p.byte(0) == ':' {
			p.at++
		}
		p.at++
	}
	if p.at > start {
		return strings.TrimPrefix(strings.TrimPrefix(p.src[start:p.at], "::"), "main::")
	}
	if p.byte(0) == '^' && isLetter(p.byte(1)) {
		p.at += 2
		return p.src[start:p.at]
	}
	if c := p.byte(0); c > ' ' && c < 127 {
		p.at++
		return p.src[start:p.at]
	}
	p.bad()
	return ""
}

// plNamed are the functions that take one argument.
var plNamed = func() map[string]bool {
	named := map[string]bool{}
	for name := range strings.FieldsSeq(`defined undef ref scalar lc uc lcfirst ucfirst length chr ord int abs sqrt sin cos exp log hex oct rand srand quotemeta shift pop chomp chop chdir rmdir readlink stat lstat
		uc caller exit umask sleep localtime gmtime alarm require exists delete each keys values close fileno eof lock chroot readline closedir readdir rewinddir getpwnam getpwuid getgrnam getgrgid gethostbyname getprotobyname fc pos tell study local`) {
		named[name] = true
	}
	return named
}()

// plBuiltins are all functions that Perl has itself.
var plBuiltins = func() map[string]bool {
	known := map[string]bool{}
	for name := range plNamed {
		known[name] = true
	}
	for name := range strings.FieldsSeq(`print printf say die warn push unshift splice reverse sort map grep join split sprintf substr index rindex open binmode unlink rename mkdir opendir chmod chown utime system exec kill
		wait waitpid fork time times wantarray getppid getlogin select socket connect bind listen accept send recv shutdown setsockopt getsockopt getsockname getpeername socketpair pipe read sysread syswrite seek sysseek truncate atan2
		pack unpack vec bless link symlink syscall ioctl fcntl flock crypt return last next redo goto getc sysopen local glob formline write getpgrp setpgrp getpriority getservbyname lcfirst endpwent getpwent setpwent`) {
		known[name] = true
	}
	return known
}()

func (p *plParser) term() *plNode {
	defer p.enter()()
	n := p.node("const")
	switch c := p.peek(); {
	case c == '$' || c == '@' || c == '%' || c == '&':
		v := p.variable()
		if v.op == "code" || v.op == "deref&" {
			call := p.node("callref", v, p.node("array"))
			call.list[1].name = "_"
			if p.peek() == '(' {
				p.at++
				call.list[1] = p.arguments()
			} else {
				call.value = "bare"
			}
			return call
		}
		return v
	case c == '*' && (plWord(p.byte(1)) || p.byte(1) == '{'):
		return p.variable()
	case c >= '0' && c <= '9' || c == '.' && p.byte(1) >= '0' && p.byte(1) <= '9':
		n.value = p.number()
		return n
	case c == '\'' || c == '"' || c == '`':
		return p.quoted(c)
	case c == '/':
		return p.pattern("m")
	case c == '<':
		return p.angle()
	case c == '(':
		p.at++
		list := p.node("list")
		if !p.accept(")") {
			inner := p.expr()
			p.expect(")")
			if inner.op == "list" {
				list = inner
			} else {
				list = p.node("list", inner)
			}
			list = &plNode{op: "list", line: list.line, list: list.list, value: "()"}
		}
		if p.peek() == '[' {
			p.at++
			slice := p.node("lslice", list, p.expr())
			p.expect("]")
			return slice
		}
		return list
	case c == '[':
		p.at++
		array := p.node("anon[")
		if p.peek() != ']' {
			array.list = []*plNode{p.expr()}
		}
		p.expect("]")
		return array
	case c == '{':
		return p.anonymous()
	case c == '-' && isLetter(p.byte(1)) && !plWord(p.byte(2)):
		if test := p.byte(1); strings.IndexByte("erwxofdzslpSbctugkTBMAC", test) >= 0 && !strings.HasPrefix(strings.TrimLeft(p.src[p.at+2:], " "), "=>") {
			p.at += 2
			n.op, n.name = "filetest", string(test)
			if p.ends() || p.peek() == '&' || p.peek() == '|' || p.peek() == '?' {
				v := p.node("scalar")
				v.name = "_"
				n.list = []*plNode{v}
			} else {
				n.list = []*plNode{p.unary()}
			}
			return n
		}
		p.at++
		return p.node("neg", p.term())
	}
	word := p.word()
	if word == "" {
		p.bad()
	}
	return p.bareword(word)
}

func (p *plParser) number() any {
	start := p.at
	base := 10
	if p.byte(0) == '0' {
		switch p.byte(1) | 32 {
		case 'x':
			base = 16
		case 'b':
			base = 2
		default:
			if p.byte(1) >= '0' && p.byte(1) <= '7' {
				base = 8
			}
		}
	}
	if base != 10 {
		for plWord(p.byte(0)) {
			p.at++
		}
		text := strings.ReplaceAll(strings.ToLower(p.src[start:p.at]), "_", "")
		i, err := strconv.ParseUint(strings.TrimLeft(text[1:], "xb"), base, 64)
		if err != nil {
			p.fail("Illegal digit in number at %s line %d, at end of line\n", p.file, p.line)
		}
		return int64(i)
	}
	for c := p.byte(0); c >= '0' && c <= '9' || c == '_' || c == '.' && p.byte(1) != '.' && !strings.Contains(p.src[start:p.at], ".") ||
		(c == 'e' || c == 'E') && (p.byte(1) >= '0' && p.byte(1) <= '9' || (p.byte(1) == '-' || p.byte(1) == '+') && p.byte(2) >= '0' && p.byte(2) <= '9'); c = p.byte(0) {
		p.at++
		if c == 'e' || c == 'E' {
			p.at++
			for p.byte(0) >= '0' && p.byte(0) <= '9' {
				p.at++
			}
			break
		}
	}
	text := strings.ReplaceAll(p.src[start:p.at], "_", "")
	if i, err := strconv.ParseInt(text, 10, 64); err == nil {
		return i
	}
	if _, err := strconv.ParseUint(text, 10, 64); err == nil {
		return text
	}
	f, _ := strconv.ParseFloat(text, 64)
	return f
}

// delimited reads up to the delimiter that belongs to the next character.
func (p *plParser) delimited() (text string, open byte) {
	line := p.line
	open = p.byte(0)
	p.at++
	closing := open
	if i := strings.IndexByte("([{<", open); i >= 0 {
		closing = ")]}>"[i]
	}
	start, depth := p.at, 0
	for {
		if p.at >= len(p.src) {
			p.line = line
			p.fail("Can't find string terminator %s anywhere before EOF at %s line %d.\n", map[bool]string{true: `'"'`, false: `"` + string(closing) + `"`}[closing == '"'], p.file, line)
		}
		switch c := p.src[p.at]; {
		case c == '\\':
			p.at++
			if p.at < len(p.src) && p.src[p.at] == '\n' {
				p.line++
			}
		case c == '\n':
			p.line++
		case c == open && open != closing:
			depth++
		case c == closing:
			if depth == 0 {
				p.at++
				return p.src[start : p.at-1], open
			}
			depth--
		}
		p.at++
	}
}

// bracketed reads (...) without looking inside.
func (p *plParser) bracketed() string {
	text, _ := p.delimited()
	return text
}

func plSingle(text string, open byte) string {
	text = strings.ReplaceAll(text, `\\`, "\x00\x01")
	text = strings.ReplaceAll(text, `\`+string(open), string(open))
	return strings.ReplaceAll(text, "\x00\x01", `\`)
}

func (p *plParser) quoted(c byte) *plNode {
	line := p.line
	text, open := p.delimited()
	if c == '\'' {
		n := p.node("const")
		n.value = plSingle(text, open)
		return n
	}
	after := p.line
	p.line = line
	defer func() { p.line = after }()
	if c == '`' {
		return p.node("qx", p.interpolate(text, false))
	}
	if open != '"' || strings.Contains(text, `\"`) {
		text = strings.ReplaceAll(text, `\`+string(open), string(open))
	}
	return p.interpolate(text, false)
}

// angle reads <FH>, <$fh>, <> or <*.txt>, or a here-document.
func (p *plParser) angle() *plNode {
	if p.byte(1) == '<' && (p.byte(2) == '"' || p.byte(2) == '\'' || p.byte(2) == '~' || isLetter(p.byte(2)) || p.byte(2) == '_') {
		p.at += 2
		h := &plHeredoc{node: p.node("const")}
		if p.byte(0) == '~' {
			h.indent = true
			p.at++
		}
		if c := p.byte(0); c == '"' || c == '\'' {
			h.mark, _ = p.delimited()
			h.raw = c == '\''
		} else {
			h.mark = p.take()
		}
		h.node.value = ""
		p.heredoc = append(p.heredoc, h)
		return h.node
	}
	end := strings.IndexByte(p.rest(), '>')
	if end < 0 {
		p.bad()
	}
	inner := p.rest()[1:end]
	p.at += end + 1
	n := p.node("readline")
	switch {
	case inner == "" || inner == "<>":
		n.name = "ARGV"
	case strings.HasPrefix(inner, "$") && !strings.ContainsAny(inner[1:], "$*. /{["):
		v := p.node("scalar")
		v.name = inner[1:]
		n.list = []*plNode{v}
	case !strings.ContainsAny(inner, "$*. /~{?"):
		n.name = inner
	default:
		return p.node("glob", p.interpolate(inner, false))
	}
	return n
}

// anonymous decides between a hash and a block.
func (p *plParser) anonymous() *plNode {
	p.at++
	n := p.node("anon{")
	if p.accept("}") {
		return n
	}
	n.list = []*plNode{p.expr()}
	p.expect("}")
	return n
}

// blockFollows reports whether a brace starts code and not a hash.
func (p *plParser) blockFollows() bool {
	at, line := p.at, p.line
	defer func() { p.at, p.line = at, line }()
	p.at++
	c := p.peek()
	if c == '}' {
		return false
	}
	if c == '%' || c == '@' {
		return c != '%'
	}
	if w := p.word(); w != "" {
		p.at += len(w)
		return !p.is("=>") && !p.is(",")
	}
	if c == '\'' || c == '"' {
		p.delimited()
		return !p.is("=>") && !p.is(",")
	}
	if c == '$' {
		p.at++
		for plWord(p.byte(0)) {
			p.at++
		}
		return !p.is("=>") && !p.is(",")
	}
	return true
}

func (p *plParser) bareword(word string) *plNode {
	start := p.at
	p.at += len(word)
	n := p.node("const")
	p.spaces()
	if strings.HasPrefix(p.rest(), "=>") {
		n.value = word
		return n
	}
	delimiter := func() bool {
		c := p.byte(0)
		return c != 0 && c != ',' && c != ';' && c != ')' && !(c == '=' && (p.byte(1) == '>' || p.byte(1) == ' ' || p.byte(1) == '=')) && (!plWord(c) || p.at > start+len(word) && c != '#')
	}
	switch word {
	case "q", "qq", "qw", "qx", "m", "qr", "s", "tr", "y":
		if delimiter() {
			return p.quoteLike(word)
		}
	case "__PACKAGE__":
		n.value = p.pack
		return n
	case "__FILE__":
		n.value = p.file
		return n
	case "__LINE__":
		n.value = int64(p.line)
		return n
	case "my", "our", "local", "state":
		n.op = map[string]string{"state": "my"}[word]
		if n.op == "" {
			n.op = word
		}
		p.naming = word != "local"
		defer func() { p.naming = false }()
		if p.peek() == '(' {
			n.list = []*plNode{p.term()}
		} else if word == "local" {
			n.list = []*plNode{p.postfix(p.term())}
		} else {
			n.list = []*plNode{p.variable()}
		}
		return n
	case "not":
		if p.peek() == '(' {
			return p.node("!", p.postfix(p.term()))
		}
		return p.node("!", p.not())
	case "sub":
		n.op = "sub"
		p.signature(n)
		n.body = append(n.body, p.block()...)
		return n
	case "do":
		if p.peek() == '{' {
			n.op, n.body = "do", p.block()
			return n
		}
		n.op, n.list = "dofile", []*plNode{p.unary()}
		return n
	case "eval":
		n.op = "eval"
		if p.peek() == '{' {
			n.body = p.block()
			n.value = "block"
		} else if !p.ends() {
			n.list = []*plNode{p.unary()}
		}
		return n
	case "return", "last", "next", "redo":
		n.op = word
		if word == "return" {
			if !p.ends() {
				n.list = []*plNode{p.comma()}
			}
		} else if w := p.word(); w != "" && !p.ends() {
			n.label = p.take()
		}
		return n
	case "print", "printf", "say", "exec", "system":
		return p.printing(word, n)
	case "sort", "map", "grep":
		return p.mapping(word, n)
	case "STDIN", "STDOUT", "STDERR", "ARGV", "DATA":
		n.op, n.name = "handle", word
		return n
	case "time":
		if p.subs[word] {
			n.op, n.name = "user", word
			return n
		}
		fallthrough
	case "wantarray", "times", "wait", "fork", "getppid", "getlogin":
		if p.peek() == '(' {
			p.at++
			p.expect(")")
		}
		n.op, n.name = "call", word
		return n
	}
	if strings.HasPrefix(p.rest(), "->") || strings.HasSuffix(word, "::") {
		if !p.subs[word] && !plBuiltins[word] {
			n.value = strings.TrimSuffix(word, "::")
			return n
		}
	}
	n.op, n.name = "call", word
	defer func() {
		if problem := recover(); problem != nil {
			panic(problem)
		}
		if n.op == "call" && len(n.list) < plNeeded[word] {
			p.tooFew(n)
		}
	}()
	user := !plBuiltins[word] || p.subs[word]
	if user {
		n.op, n.name = "user", word
	}
	if p.byte(0) == '(' {
		p.at++
		n.list = p.arguments().flatOnce()
		return n
	}
	if _, number := plNumbers[word]; user && p.subs[word] && (number || p.fixed[word]) {
		return n
	}
	if plNamed[word] && !(user && p.subs[word]) {
		c := p.peek()
		if p.ends() || strings.IndexByte("=?|*/.+>", c) >= 0 || c == '<' && (word == "shift" || word == "pop") || c == '&' && p.byte(1) == '&' || c == '-' && (p.byte(1) == ' ' || p.byte(1) == '>') || c == '!' && p.byte(1) == '=' || p.operatorWord() {
			return n
		}
		if c == '{' && word != "ref" && word != "scalar" {
			return n
		}
		n.list = []*plNode{p.binary(8)}
		return n
	}
	if user && !p.subs[word] {
		// A class before a method: new Foo(...).
		if next := p.word(); next != "" && !p.ends() && !p.operatorWord() && (word == "new" || !plBuiltins[next] && !p.subs[next]) {
			p.at += len(next)
			class := p.node("const")
			class.value = next
			call := p.node("method", class)
			call.name = word
			if p.peek() == '(' {
				p.at++
				call.body = []*plNode{p.arguments()}
			}
			return call
		}
		n.op, n.value = "bareword", word
		return n
	}
	if user && p.peek() == '{' { // a function that takes a block
		block := p.node("sub")
		block.body = p.block()
		p.accept(",")
		if n.list = []*plNode{block}; !p.ends() {
			n.list = append(n.list, p.comma().flatOnce()...)
		}
		return n
	}
	if p.ends() || strings.IndexByte("=?|*.>", p.peek()) >= 0 || p.peek() == '&' && p.byte(1) == '&' || p.operatorWord() || user && strings.IndexByte("+-/<", p.peek()) >= 0 && p.byte(1) == ' ' {
		return n
	}
	n.list = p.comma().flatOnce()
	return n
}

// plNeeded has the number of arguments that functions need.
var plNeeded = map[string]int{
	"push": 1, "unshift": 1, "splice": 1, "exists": 1, "delete": 1, "each": 1, "keys": 1, "values": 1, "scalar": 1, "open": 1, "rename": 2, "read": 3, "sysread": 3, "syswrite": 1,
	"binmode": 1, "join": 1, "pack": 1, "sprintf": 1, "pipe": 2, "symlink": 2, "link": 2, "bless": 1, "substr": 2, "index": 2, "rindex": 2, "seek": 3, "sysseek": 3, "crypt": 2, "atan2": 2,
	"opendir": 2, "closedir": 1, "readdir": 1, "rewinddir": 1, "bind": 2, "connect": 2, "listen": 2, "accept": 2, "shutdown": 2, "socket": 4, "waitpid": 2, "vec": 3, "getservbyname": 2, "getservbyport": 2,
	"sysopen": 3, "truncate": 2, "flock": 2, "fcntl": 3, "ioctl": 3, "gethostbyname": 1, "getpwnam": 1, "getpwuid": 1, "getgrnam": 1, "getgrgid": 1, "setsockopt": 4, "formline": 1,
}

// tooFew reports a call that lacks arguments.
func (p *plParser) tooFew(n *plNode) {
	before, near := p.src[:min(p.at, len(p.src))], ""
	switch token := plTokenBefore.FindString(before); {
	case strings.HasSuffix(before, ")") && len(n.list) == 0:
		near = n.name + "()"
	case strings.HasSuffix(before, ")"):
		near = plTokenBefore.FindString(before[:len(before)-1]) + ")"
	case strings.TrimSpace(p.src[p.at:]) == "":
	default:
		near = token + plToken.FindString(p.src[p.at:])
	}
	if near == "" {
		near = "at EOF"
	} else {
		near = "near \"" + near + "\""
	}
	p.fail("Not enough arguments for %s at %s line %d, %s\n", map[string]string{"join": "join or string"}[n.name]+map[bool]string{true: n.name}[n.name != "join"], p.file, p.line, near)
}

// spaces skips blanks, but not to the next line.
func (p *plParser) spaces() {
	for p.byte(0) == ' ' || p.byte(0) == '\t' {
		p.at++
	}
}

func (p *plParser) operatorWord() bool {
	switch p.word() {
	case "x", "eq", "ne", "lt", "gt", "le", "ge", "cmp":
		return true
	}
	return false
}

// flatOnce returns the elements of a list, or the expression itself.
func (n *plNode) flatOnce() []*plNode {
	if n.op == "list" && n.value == nil {
		return n.list
	}
	return []*plNode{n}
}

// printing reads the arguments of print, with an optional file.
func (p *plParser) printing(word string, n *plNode) *plNode {
	n.op, n.name = "call", word
	paren := p.peek() == '('
	if paren {
		p.at++
	}
	p.space()
	at, line := p.at, p.line
	switch c := p.byte(0); {
	case c == '{' && (word != "exec" && word != "system"):
		p.at++
		n.body = []*plNode{p.expr()}
		p.expect("}")
	case isLetter(c):
		if w := p.take(); w == "STDERR" || w == "STDOUT" || w == "STDIN" || !p.subs[w] && !plBuiltins[w] && !strings.Contains(w, "::") && (w == strings.ToUpper(w) || p.peek() == ';') && !strings.HasPrefix(w, "__") {
			p.space()
			if next := p.byte(0); next != ',' && next != '(' && next != '.' && next != '-' && next != '=' && next != '+' {
				h := p.node("handle")
				h.name = w
				n.body = []*plNode{h}
			}
		}
	case c == '$' && plWord(p.byte(1)):
		v := p.node("scalar")
		p.at++
		v.name = p.name()
		if p.byte(0) == ' ' {
			p.space()
			if next := p.byte(0); next == '"' || next == '\'' || next == '$' || next == '@' || next == '<' && p.byte(1) == '<' || isLetter(next) && !p.ends() && !p.operatorWord() {
				n.body = []*plNode{v}
			}
		}
	}
	if n.body == nil {
		p.at, p.line = at, line
	}
	if paren {
		n.list = p.arguments().flatOnce()
		return n
	}
	if !p.ends() {
		n.list = p.comma().flatOnce()
	}
	return n
}

// mapping reads sort, map and grep.
func (p *plParser) mapping(word string, n *plNode) *plNode {
	n.op, n.name = word, word
	paren := p.peek() == '('
	if paren {
		p.at++
	}
	switch {
	case p.peek() == '{' && (word != "map" || p.blockFollows()):
		n.body = p.block()
		p.accept(",")
	case word == "sort" && p.peek() == '$' && !strings.ContainsAny(p.rest()[:min(len(p.rest()), 1)], "@("):
		at := p.at
		v := p.variable()
		if c := p.peek(); v.op == "scalar" && (c == '@' || c == '(' || isLetter(c)) {
			n.body = []*plNode{p.node("callref", v, p.node("list"))}
		} else {
			p.at = at
		}
	case word == "sort" && p.subs[p.word()] && !p.fixed[p.word()]:
		call := p.node("user")
		call.name = p.take()
		n.body = []*plNode{call}
	case word != "sort":
		n.body = []*plNode{p.assign()}
		p.expect(",")
	}
	if paren {
		n.list = []*plNode{p.arguments()}
	} else if !p.ends() {
		n.list = []*plNode{p.comma()}
	} else {
		n.list = []*plNode{p.node("list")}
	}
	return n
}

func (p *plParser) quoteLike(word string) *plNode {
	p.space()
	line := p.line
	n := p.node("const")
	switch word {
	case "q":
		text, open := p.delimited()
		n.value = plSingle(text, open)
		return n
	case "qw":
		text, _ := p.delimited()
		n = p.node("list")
		n.value = "()"
		for item := range strings.FieldsSeq(text) {
			c := p.node("const")
			c.value = item
			n.list = append(n.list, c)
		}
		if p.peek() == '[' {
			p.at++
			slice := p.node("lslice", n, p.expr())
			p.expect("]")
			return slice
		}
		return n
	case "qq", "qx":
		raw := p.byte(0) == '\''
		text, open := p.delimited()
		after := p.line
		p.line = line
		if raw {
			n.value = text
		} else {
			if open != '{' && open != '(' && open != '[' {
				text = strings.ReplaceAll(text, `\`+string(open), string(open))
			}
			n = p.interpolate(text, false)
		}
		p.line = after
		if word == "qx" {
			return p.node("qx", n)
		}
		return n
	case "tr", "y":
		from, open := p.delimited()
		if strings.IndexByte("([{<", open) >= 0 {
			p.space()
		} else {
			p.at--
		}
		to, _ := p.delimited()
		n.op, n.name = "tr", p.flags()
		n.value = [2]string{plRange(from), plRange(to)}
		return n
	}
	return p.pattern(word)
}

func (p *plParser) flags() string {
	start := p.at
	for isLetter(p.byte(0)) {
		p.at++
	}
	return p.src[start:p.at]
}

// plRange writes out the ranges of tr.
func plRange(s string) string {
	var out []rune
	r := []rune(plEscapes(s))
	for i := 0; i < len(r); i++ {
		if r[i] == '-' && i > 0 && i+1 < len(r) && r[i+1] > r[i-1] {
			for c := r[i-1] + 1; c <= r[i+1] && len(out) < 70000; c++ {
				out = append(out, c)
			}
			i++
			continue
		}
		out = append(out, r[i])
	}
	return string(out)
}

func plEscapes(s string) string {
	n := (&plParser{line: 1, pack: "main"}).interpolate(strings.NewReplacer("$", `\$`, "@", `\@`).Replace(s), false)
	text, _ := n.value.(string)
	return text
}

type plPattern struct {
	text  *plNode
	flags string
	with  *plNode // of s///
}

func (p *plParser) pattern(word string) *plNode {
	line := p.line
	n := p.node("match")
	raw := p.byte(0) == '\''
	text, open := p.delimited()
	if open != '/' && strings.IndexByte("([{<|.*+?^$", open) < 0 || open == '/' {
		text = strings.ReplaceAll(text, `\`+string(open), string(open))
	}
	n.re = &plPattern{}
	if raw {
		n.re.text = p.node("const")
		n.re.text.value = text
	} else {
		n.re.text = p.interpolate(text, true)
	}
	if word == "s" {
		if strings.IndexByte("([{<", open) >= 0 {
			p.space()
		} else {
			p.at--
		}
		with, open := p.delimited()
		n.op = "subst"
		n.re.flags = p.flags()
		switch {
		case strings.Contains(n.re.flags, "e"):
			q := &plParser{src: with, line: line, file: p.file, pack: p.pack, subs: p.subs, fixed: p.fixed, strict: p.strict, depth: p.depth}
			n.re.with = p.node("do")
			n.re.with.body = q.statements("")
			if strings.Contains(n.re.flags, "ee") {
				panic(pyUnsupported{"s///ee"})
			}
		case open == '\'':
			n.re.with = p.node("const")
			n.re.with.value = with
		default:
			n.re.with = p.interpolate(strings.ReplaceAll(with, `\`+string(open), string(open)), false)
		}
		return n
	}
	n.re.flags = p.flags()
	if word == "qr" {
		n.op = "qr"
	}
	return n
}

// interpolate parses the variables and escapes in a string. In a pattern the
// escapes are left as they are.
func (p *plParser) interpolate(s string, pattern bool) *plNode {
	defer p.enter()()
	var parts []*plNode
	var text []byte
	flush := func() {
		if len(text) > 0 {
			n := p.node("const")
			n.value = string(text)
			parts = append(parts, n)
			text = nil
		}
	}
	type change struct {
		letter byte
		from   int
	}
	var changes []change // of \U, \L and \Q
	end := func() {
		c := changes[len(changes)-1]
		changes = changes[:len(changes)-1]
		flush()
		if inner := parts[c.from:]; len(inner) > 0 {
			n := p.node("case", slices.Clone(inner)...)
			n.name = string(c.letter)
			parts = append(parts[:c.from:c.from], n)
		}
	}
	next := byte(0) // of \u and \l
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c == '\\' && i+1 < len(s) {
			i++
			switch e := s[i]; e {
			case 'U', 'L', 'Q':
				flush()
				changes = append(changes, change{e, len(parts)})
				continue
			case 'E':
				if len(changes) > 0 {
					end()
				}
				continue
			}
			if pattern {
				text = append(text, '\\', s[i])
				continue
			}
			switch e := s[i]; e {
			case 'u', 'l':
				flush()
				next = e
				if i+1 < len(s) && s[i+1] != '$' && s[i+1] != '\\' {
					i++
					text = append(text, plCase(string(e), s[i:i+1])...)
					next = 0
				}
			case 'n':
				text = append(text, '\n')
			case 't':
				text = append(text, '\t')
			case 'r':
				text = append(text, '\r')
			case 'a':
				text = append(text, 7)
			case 'e':
				text = append(text, 27)
			case 'f':
				text = append(text, 12)
			case 'b':
				text = append(text, 8)
			case 'x':
				if i+1 < len(s) && s[i+1] == '{' {
					if stop := strings.IndexByte(s[i:], '}'); stop > 0 {
						code, _ := strconv.ParseInt(strings.TrimSpace(s[i+2:i+stop]), 16, 32)
						if code < 256 {
							text = append(text, byte(code))
						} else {
							text = append(text, string(rune(code))...)
						}
						i += stop
					}
					break
				}
				code, n := 0, 0
				for n < 2 && i+1 < len(s) && strings.IndexByte("0123456789abcdefABCDEF", s[i+1]) >= 0 {
					d, _ := strconv.ParseInt(s[i+1:i+2], 16, 32)
					code = code*16 + int(d)
					i++
					n++
				}
				text = append(text, byte(code))
			case '0', '1', '2', '3', '4', '5', '6', '7':
				code, n := int(e-'0'), 1
				for n < 3 && i+1 < len(s) && s[i+1] >= '0' && s[i+1] <= '7' {
					i++
					code = code*8 + int(s[i]-'0')
					n++
				}
				text = append(text, byte(code))
			case 'c':
				if i+1 < len(s) {
					i++
					text = append(text, s[i]&^32^64)
				}
			default:
				text = append(text, e)
			}
			continue
		}
		if c != '$' && c != '@' || i+1 >= len(s) || !p.interpolates(s, i, pattern) {
			text = append(text, c)
			continue
		}
		flush()
		q := &plParser{src: s[i:], line: p.line, file: p.file, pack: p.pack, subs: p.subs, fixed: p.fixed, strict: p.strict, depth: p.depth}
		n, used := q.embedded(pattern)
		if c == '@' {
			joined := p.node("joined", n)
			n = joined
		}
		if next != 0 {
			change := p.node("case", n)
			change.name = string(next)
			n, next = change, 0
		}
		parts = append(parts, n)
		i += used - 1
	}
	for len(changes) > 0 {
		end()
	}
	flush()
	switch {
	case len(parts) == 0:
		n := p.node("const")
		n.value = ""
		return n
	case len(parts) == 1 && parts[0].op == "const":
		return parts[0]
	}
	return p.node("interpolate", parts...)
}

func (p *plParser) interpolates(s string, i int, pattern bool) bool {
	c := s[i+1]
	if s[i] == '@' {
		return isLetter(c) || c == '_' || c == '{' || c == '$'
	}
	switch {
	case plWord(c) || c == '{' || c == '$' && i+2 < len(s) && (plWord(s[i+2]) || s[i+2] == '{') || c == ':' && i+3 < len(s) && s[i+2] == ':' && plWord(s[i+3]):
		return true
	case pattern:
		return c == '&' || c == '+' && i+2 < len(s) && s[i+2] == '{'
	}
	if c == '#' {
		return i+2 < len(s) && (s[i+2] == '{' || s[i+2] == '$' || plWord(s[i+2]))
	}
	return strings.IndexByte("&@!$0,;./\\`'<>()+[]|?-\"", c) >= 0 || c == '^' && i+2 < len(s) && isLetter(s[i+2])
}

// embedded reads a variable in a string, with its subscripts.
func (p *plParser) embedded(pattern bool) (n *plNode, used int) {
	if pattern {
		// In a pattern, [ after a name is most often a class.
		m := plPlainName.FindString(p.src)
		if m != "" && p.byte(len(m)) == '[' && !plIndex.MatchString(p.src[len(m):]) || m != "" && p.byte(len(m)) == '{' && plCount.MatchString(p.src[len(m):]) {
			n = p.node(map[byte]string{'$': "scalar", '@': "array"}[p.src[0]])
			n.name = m[1:]
			p.named(m)
			return n, len(m)
		}
	}
	if m := plPlainName.FindString(p.src); m != "" && m[0] == '$' && p.byte(len(m)) == '[' && !plIndexed.MatchString(p.src[len(m):]) {
		n = p.node(map[byte]string{'$': "scalar", '@': "array"}[p.src[0]])
		n.name = m[1:]
		p.named(m)
		return n, len(m)
	}
	n = p.variable()
	for {
		rest := p.rest()
		subscripted := n.op == "elem" || n.op == "helem"
		switch {
		case strings.HasPrefix(rest, "->[") || strings.HasPrefix(rest, "->{"):
			p.at += 2
		case subscripted && (strings.HasPrefix(rest, "[") && (!pattern || plIndex.MatchString(rest)) || strings.HasPrefix(rest, "{")):
		case strings.HasPrefix(rest, "->@*"):
			p.at += 4
			return p.node("deref@", n), p.at
		default:
			return n, p.at
		}
		if p.byte(0) == '[' {
			p.at++
			n = p.node("elem", p.node("deref@", n), p.expr())
			p.expect("]")
		} else {
			n = p.node("helem", p.node("deref%", n), p.key())
		}
	}
}

var (
	plPlainName = regexp.MustCompile(`^[$@](?:\w|::\w)+`)
	plIndex     = regexp.MustCompile(`^\[(?:-?\d+|\$\w+)\]`)
	plIndexed   = regexp.MustCompile(`^\[[-$\w+ #*/(){}'">,.\[\]]+\]`)
	plCount     = regexp.MustCompile(`^\{\d*,?\d*\}`)
)

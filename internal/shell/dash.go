package shell

import (
	"errors"
	"fmt"
	"io"
	"maps"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"mvdan.cc/sh/v3/expand"
	"mvdan.cc/sh/v3/syntax"

	"honeypot/internal/vfs"
)

// Ubuntu's sh is dash, which knows less than bash and complains differently.

var dashBuiltins map[string]func(*call) int

// An error in one of these ends a script.
var dashSpecial = map[string]bool{".": true, ":": true, "break": true, "continue": true, "eval": true, "exec": true, "exit": true, "export": true, "local": true, "readonly": true, "return": true, "set": true, "shift": true, "times": true, "trap": true, "unset": true}

var dashKeywords = []string{"!", "case", "do", "done", "elif", "else", "esac", "fi", "for", "if", "in", "then", "until", "while", "{", "}"}

func init() {
	dashBuiltins = map[string]func(*call) int{
		".": dashSource, "[": testCommand, "alias": dashAlias, "bg": dashForeground, "cd": dashCd, "chdir": dashCd, "command": dashCommand, "echo": dashEcho, "exit": dashExit, "return": dashExit,
		"fg": dashForeground, "hash": dashHash, "jobs": dashJobs, "kill": dashKill, "printf": printf, "read": dashRead, "set": dashSet, "shift": dashShift, "test": testCommand, "trap": dashTrap,
		"type": dashType, "ulimit": dashUlimit, "umask": umask, "unalias": dashUnalias, "unset": dashUnset, "wait": dashWait, "getopts": dashGetopts, "local": dashDeclare, "export": dashDeclare, "readonly": dashDeclare,
		"break": dashBreak, "continue": dashBreak, ":": succeed, "true": succeed, "false": builtins["false"], "eval": eval, "exec": execCommand, "pwd": pwd, "times": times,
	}
}

// builtin returns the command that is part of the shell, if there is one.
func (sh *Shell) builtin(name string) func(*call) int {
	switch {
	case sh.dash:
		return dashBuiltins[name]
	case sh.disabled[name]:
		return nil
	}
	return builtins[name]
}

func (sh *Shell) parser() *syntax.Parser {
	if sh.dash {
		return syntax.NewParser(syntax.Variant(syntax.LangPOSIX))
	}
	return syntax.NewParser()
}

// dashSay prints an error without ending anything.
func (sh *Shell) dashSay(format string, args ...any) {
	fmt.Fprintf(sh.err, "%s: %d: %s%s\n", sh.name, max(sh.line, 1), sh.place, fmt.Sprintf(format, args...))
}

// dashStop is what happens after an error that ends a script.
func (sh *Shell) dashStop() {
	sh.status, sh.dashStatus = 2, 2
	if sh.flow = flowExit; sh.interactive {
		sh.flow = flowInterrupt
	}
}

// dashFail reports an error of a builtin.
func (c *call) dashFail(format string, args ...any) int {
	c.dashSay(c.args[0]+": "+format, args...)
	if dashSpecial[c.args[0]] {
		c.dashStop()
	}
	return 2
}

// dashWords says how dash puts what bash says.
var dashWords = []struct {
	bash   *regexp.Regexp
	dash   string
	status int // 2 ends the script
}{
	{regexp.MustCompile(`^(.*): (?:command not found|cannot execute: required file not found)$`), "$1: not found", 0},
	{regexp.MustCompile(`^unset: (.*): cannot unset: readonly variable$`), "unset: $1: is read only", 2},
	{regexp.MustCompile(`^(.*): readonly variable$`), "$1: is read only", 2},
	{regexp.MustCompile(`^(.*): unbound variable$`), "$1: parameter not set", 2},
	{regexp.MustCompile("^(\\w+): `([^=]*)(?:=.*)?': not a valid identifier$"), "$1: $2: bad variable name", 2},
	{regexp.MustCompile(`(?s)^(.*): division by 0 \(error.*$`), `arithmetic expression: division by zero: "$1"`, 2},
	{regexp.MustCompile(`(?s)^(.*): value too great for base.*$`), `arithmetic expression: expecting EOF: "$1"`, 2},
	{regexp.MustCompile(`(?s)^(.*): syntax error(?:: operand expected| in expression) .*$`), "Illegal number: $1", 2},
	{regexp.MustCompile(`^maximum nesting level exceeded.*$`), "Maximum function recursion depth (1000) reached", 2},
	{regexp.MustCompile(`^(\w+): (.*): invalid option$`), "$1: Illegal option $2", 1},
	{regexp.MustCompile(`^umask: (.*): octal number out of range$`), "umask: Illegal number: $1", 1},
	{regexp.MustCompile("^umask: `(.*)': invalid symbolic mode operator$"), "umask: Illegal mode: $1", 1},
	{regexp.MustCompile(`^fork: retry: Resource temporarily unavailable$`), "Cannot fork", 2},
	{regexp.MustCompile(`^([^:]*): $`), "$1: parameter not set or null", 2},
}

// dashError prints what errorf is given.
func (sh *Shell) dashError(text string) {
	for _, w := range dashWords {
		if m := w.bash.FindStringSubmatchIndex(text); m != nil {
			sh.dashSay("%s", w.bash.ExpandString(nil, w.dash, text, m))
			if w.status == 2 {
				sh.dashStop()
			} else if w.status == 1 {
				sh.dashStatus = 2
			}
			return
		}
	}
	sh.dashSay("%s", text)
}

// dashRedirect says why a file cannot be opened for a redirection.
func (sh *Shell) dashRedirect(target string, reading bool, err error) {
	text := err.Error()
	switch {
	case text == "Bad file descriptor":
		sh.dashSay("%s: %s", target, text)
	case reading:
		sh.dashSay("cannot open %s: %s", target, strings.TrimSuffix(text, " or directory"))
	case text == "No such file or directory" || text == "Not a directory":
		sh.dashSay("cannot create %s: Directory nonexistent", target)
	case text == "cannot overwrite existing file":
		sh.dashSay("cannot create %s: File exists", target)
	default:
		sh.dashSay("cannot create %s: %s", target, text)
	}
	sh.dashStatus = 2
}

// dashExpands reports whether dash can expand a word.
func (sh *Shell) dashExpands(node syntax.Node) bool {
	problem := ""
	syntax.Walk(node, func(n syntax.Node) bool {
		switch n := n.(type) {
		case *syntax.CmdSubst, *syntax.ProcSubst:
			return false
		case *syntax.ParamExp:
			if n.Index != nil || n.Slice != nil || n.Repl != nil || n.Names != 0 || n.Excl || n.Width || n.Exp != nil && n.Exp.Op >= syntax.UpperFirst {
				problem = cmpOr(problem, "Bad substitution")
			}
			if n.Param != nil && n.Param.Value == "LINENO" { // which the library knows
				n.Param = &syntax.Lit{ValuePos: n.Param.ValuePos, ValueEnd: n.Param.ValueEnd, Value: "_LINENO"}
			}
		case *syntax.ArithmExp:
			if n.Bracket {
				return false
			}
			text := sh.nodeText(n)
			text = strings.TrimSuffix(strings.TrimPrefix(text, "$(("), "))")
			if what := dashArithmetic(text); what != "" {
				problem = cmpOr(problem, fmt.Sprintf("arithmetic expression: %s: \"%s\"", what, text))
			}
			for _, name := range arithmeticName.FindAllString(text, -1) {
				if v := sh.vars[strings.TrimLeft(name, "$")]; v.Str != "" && name[0] != '$' {
					if _, err := strconv.ParseInt(strings.TrimSpace(v.Str), 0, 64); err != nil {
						problem = cmpOr(problem, "Illegal number: "+v.Str)
					}
				}
			}
		}
		return problem == ""
	})
	if problem != "" {
		sh.dashSay("%s", problem)
		sh.dashStop()
	}
	return problem == ""
}

// dashArithmetic returns what dash does not like about an expression.
func dashArithmetic(text string) string {
	p := arithmeticText{rest: text}
	p.assignment()
	if p.space(); p.problem == "" && p.rest != "" {
		p.problem = "expecting EOF"
	}
	return p.problem
}

type arithmeticText struct {
	rest    string
	problem string
	depth   int
}

func (p *arithmeticText) space() { p.rest = strings.TrimLeft(p.rest, " \t\n") }

func (p *arithmeticText) take(pattern *regexp.Regexp) string {
	p.space()
	m := pattern.FindString(p.rest)
	p.rest = p.rest[len(m):]
	return m
}

func (p *arithmeticText) fail(what string) {
	if p.problem == "" {
		p.problem = what
	}
}

var (
	arithmeticAssign = regexp.MustCompile(`^[A-Za-z_]\w*\s*(?:[-+*/%&|^]|<<|>>)?=`)
	arithmeticValue  = regexp.MustCompile("^(?:0[xX][0-9a-fA-F]+|0[0-7]*|[1-9][0-9]*|[A-Za-z_]\\w*|(?:\"|\\$\\{[^}]*\\}|\\$[A-Za-z_]\\w*|\\$[0-9@*#?$!-]|\\\\\n)+[0-9]*)")
	arithmeticBinary = regexp.MustCompile(`^(?:<<|>>|<=|>=|==|!=|&&|\|\||[-+*/%<>&|^])`)
	arithmeticName   = regexp.MustCompile(`\$?\b[A-Za-z_]\w*`)
	arithmeticUnary  = regexp.MustCompile(`^[-+!~]`)
)

func (p *arithmeticText) assignment() {
	if p.depth++; p.depth > 100 {
		p.rest = ""
		return
	}
	defer func() { p.depth-- }()
	p.space()
	if m := arithmeticAssign.FindString(p.rest); m != "" && !strings.HasPrefix(p.rest[len(m):], "=") {
		p.rest = p.rest[len(m):]
		p.assignment()
		return
	}
	for p.problem == "" {
		p.unary()
		if p.problem != "" || p.take(arithmeticBinary) == "" {
			break
		}
	}
	if p.space(); p.problem == "" && strings.HasPrefix(p.rest, "?") {
		p.rest = p.rest[1:]
		p.assignment()
		if p.space(); p.problem == "" && !strings.HasPrefix(p.rest, ":") {
			p.fail("expecting ':'")
			return
		}
		p.rest = strings.TrimPrefix(p.rest, ":")
		p.assignment()
	}
}

func (p *arithmeticText) unary() {
	for p.take(arithmeticUnary) != "" {
	}
	p.space()
	switch {
	case strings.HasPrefix(p.rest, "("):
		p.rest = p.rest[1:]
		p.assignment()
		if p.space(); p.problem == "" && !strings.HasPrefix(p.rest, ")") {
			p.fail("expecting ')'")
			return
		}
		p.rest = strings.TrimPrefix(p.rest, ")")
	case strings.HasPrefix(p.rest, "$(") || strings.HasPrefix(p.rest, "`"):
		p.rest = "" // whatever that prints
	case p.take(arithmeticValue) == "":
		p.fail("expecting primary")
	}
}

// Syntax.

// dashSyntax reads a script the way dash does, to find what it complains about.
// The tokens are "word", "newline", "redirection", "end of file", and otherwise
// what they look like.
type dashSyntax struct {
	src    string
	pos    int
	line   int
	start  int // of the current command
	last   string
	word   string // unless it has quotes
	pushed bool
	docs   []dashDocument
	fd     bool // the redirection wants a number
	doc    int  // 1 for "<<", 2 for "<<-"
	depth  int
}

type dashDocument struct {
	end   string
	strip bool
}

type dashProblem struct{ text string }

// dashCheck returns where the first command starts that is wrong, on which line
// that shows, and what is wrong with it.
func dashCheck(src string) (start, line int, problem string) {
	p := &dashSyntax{src: src, line: 1}
	defer func() {
		if r := recover(); r != nil {
			found, ok := r.(dashProblem)
			if !ok {
				panic(r)
			}
			start, line, problem = p.start, p.line, found.text
		}
	}()
	for {
		p.start = p.pos
		if p.list(1); p.last == "end of file" {
			return len(src), p.line, ""
		}
	}
}

func (p *dashSyntax) fail(text string) { panic(dashProblem{"Syntax error: " + text}) }

func (p *dashSyntax) unexpected(expecting string) {
	name := func(token string) string {
		switch token {
		case "word", "newline", "redirection", "end of file":
			return token
		}
		return `"` + token + `"`
	}
	text := name(p.last) + " unexpected"
	if expecting != "" {
		text += " (expecting " + name(expecting) + ")"
	}
	p.fail(text)
}

func (p *dashSyntax) expect(token string, newlines bool) {
	if p.next(newlines, true) != token {
		p.unexpected(token)
	}
}

func (p *dashSyntax) next(newlines, keywords bool) string {
	p.token()
	for newlines && p.last == "newline" {
		p.documents()
		p.token()
	}
	if keywords && p.last == "word" && slices.Contains(dashKeywords, p.word) {
		p.last = p.word
	}
	return p.last
}

func (p *dashSyntax) token() {
	if p.pushed {
		p.pushed = false
		return
	}
	for p.pos < len(p.src) {
		switch {
		case p.src[p.pos] == ' ' || p.src[p.pos] == '\t':
			p.pos++
			continue
		case strings.HasPrefix(p.src[p.pos:], "\\\n"):
			p.pos += 2
			p.line++
			continue
		case p.src[p.pos] == '#':
			end := strings.IndexByte(p.src[p.pos:], '\n')
			if end < 0 {
				end = len(p.src) - p.pos
			}
			p.pos += end
			continue
		}
		break
	}
	if p.pos >= len(p.src) {
		p.last = "end of file"
		return
	}
	rest := p.src[p.pos:]
	if rest[0] == '\n' {
		p.pos++
		p.line++
		p.last = "newline"
		return
	}
	for _, operator := range []string{"&&", "||", ";;", "&", "|", ";", "(", ")"} {
		if strings.HasPrefix(rest, operator) {
			p.pos += len(operator)
			p.last = operator
			return
		}
	}
	if len(rest) > 1 && rest[0] >= '0' && rest[0] <= '9' && (rest[1] == '<' || rest[1] == '>') {
		p.pos++
		rest = rest[1:]
	}
	for _, operator := range []string{"<<-", "<<", "<&", "<>", "<", ">>", ">&", ">|", ">"} {
		if strings.HasPrefix(rest, operator) {
			p.pos += len(operator)
			p.last, p.fd, p.doc = "redirection", operator[len(operator)-1] == '&', 0
			if operator == "<<" {
				p.doc = 1
			} else if operator == "<<-" {
				p.doc = 2
			}
			return
		}
	}
	p.readWord()
}

func (p *dashSyntax) readWord() {
	start, line, quoted := p.pos, p.line, false
	for p.pos < len(p.src) {
		switch c := p.src[p.pos]; c {
		case ' ', '\t', '\n', '&', '|', ';', '(', ')', '<', '>':
			goto done
		case '\\':
			quoted = true
			if p.pos+1 < len(p.src) && p.src[p.pos+1] == '\n' {
				p.line++
			}
			p.pos = min(p.pos+2, len(p.src))
		case '\'':
			quoted = true
			end := strings.IndexByte(p.src[p.pos+1:], '\'')
			if end < 0 {
				p.line = line
				p.fail("Unterminated quoted string")
			}
			p.line += strings.Count(p.src[p.pos+1:p.pos+1+end], "\n")
			p.pos += end + 2
		case '"':
			quoted = true
			p.pos++
			p.quotes(line)
		case '$', '`':
			p.expansion()
		default:
			p.pos++
		}
	}
done:
	p.last, p.word = "word", p.src[start:p.pos]
	if quoted {
		p.word = "'" + p.word
	}
}

// quotes skips the rest of a text in double quotes.
func (p *dashSyntax) quotes(line int) {
	for p.pos < len(p.src) {
		switch p.src[p.pos] {
		case '"':
			p.pos++
			return
		case '\\':
			if p.pos+1 < len(p.src) && p.src[p.pos+1] == '\n' {
				p.line++
			}
			p.pos = min(p.pos+2, len(p.src))
		case '$', '`':
			p.expansion()
		case '\n':
			p.line++
			p.pos++
		default:
			p.pos++
		}
	}
	p.line = line
	p.fail("Unterminated quoted string")
}

func (p *dashSyntax) expansion() {
	if p.depth++; p.depth > maxDepth {
		p.fail("Unterminated quoted string")
	}
	defer func() { p.depth-- }()
	rest := p.src[p.pos:]
	switch {
	case rest[0] == '`':
		for i := 1; i < len(rest); i++ {
			switch rest[i] {
			case '\\':
				i++
			case '\n':
				p.line++
			case '`':
				p.pos += i + 1
				return
			}
		}
		p.fail("EOF in backquote substitution")
	case strings.HasPrefix(rest, "$(("):
		p.pos += 3
		for open := 0; p.pos < len(p.src); {
			switch c := p.src[p.pos]; {
			case c == '(':
				open++
			case c == ')' && open > 0:
				open--
			case c == ')' && strings.HasPrefix(p.src[p.pos:], "))"):
				p.pos += 2
				return
			case c == '\n':
				p.line++
			case c == '$' || c == '`':
				p.expansion()
				continue
			case c == '\\':
				p.pos++
			}
			p.pos++
		}
		p.fail("Missing '))'")
	case strings.HasPrefix(rest, "$("):
		p.pos += 2
		last, word, pushed, docs, fd, doc := p.last, p.word, p.pushed, p.docs, p.fd, p.doc
		p.pushed, p.docs = false, nil
		p.list(2)
		p.expect(")", true)
		p.last, p.word, p.pushed, p.docs, p.fd, p.doc = last, word, pushed, docs, fd, doc
	case strings.HasPrefix(rest, "${"):
		p.pos += 2
		for line := p.line; p.pos < len(p.src); {
			switch p.src[p.pos] {
			case '}':
				p.pos++
				return
			case '"':
				p.pos++
				p.quotes(line)
			case '\\':
				p.pos = min(p.pos+2, len(p.src))
			case '$', '`':
				p.expansion()
			case '\n':
				p.line++
				p.pos++
			default:
				p.pos++
			}
		}
		p.fail("Missing '}'")
	default:
		p.pos++
	}
}

// documents skips the here-documents that start on the line that has ended.
func (p *dashSyntax) documents() {
	for _, d := range p.docs {
		for p.pos < len(p.src) {
			line, _, whole := strings.Cut(p.src[p.pos:], "\n")
			if p.pos += len(line); whole {
				p.pos++
				p.line++
			}
			if d.strip {
				line = strings.TrimLeft(line, "\t")
			}
			if line == d.end {
				break
			}
		}
	}
	p.docs = nil
}

// list reads commands. The kind is 0 inside of a compound command, 1 for a line
// and 2 where there may be none.
func (p *dashSyntax) list(kind int) {
	if p.depth++; p.depth > maxDepth {
		p.fail("Unterminated quoted string")
	}
	defer func() { p.depth-- }()
	for {
		switch p.next(kind&1 == 0, true) {
		case "newline":
			if kind&1 != 0 {
				p.documents()
				return
			}
		case "end of file":
			p.documents()
			p.pushed = true
			return
		}
		p.pushed = true
		if kind == 2 && slices.Contains([]string{")", ";;", "do", "done", "elif", "else", "esac", "fi", "then", "}"}, p.last) {
			return
		}
		kind |= 2
		p.andOr()
		switch p.next(false, false) {
		case "end of file", "newline":
			p.pushed = true
		case "&", ";":
		default:
			if kind&1 != 0 {
				p.unexpected("")
			}
			p.pushed = true
			return
		}
	}
}

func (p *dashSyntax) andOr() {
	for newlines := false; ; newlines = true {
		if p.next(newlines, true) != "!" {
			p.pushed = true
		}
		p.command()
		for p.next(false, false) == "|" {
			p.next(true, true)
			p.pushed = true
			p.command()
		}
		if p.last != "&&" && p.last != "||" {
			p.pushed = true
			return
		}
	}
}

func (p *dashSyntax) command() {
	end := ""
	switch p.next(false, true) {
	default:
		p.unexpected("")
	case "if":
		p.list(0)
		p.expect("then", true)
		p.list(0)
		for p.next(true, true) == "elif" {
			p.list(0)
			p.expect("then", true)
			p.list(0)
		}
		if p.last == "else" {
			p.list(0)
		} else {
			p.pushed = true
		}
		end = "fi"
	case "while", "until":
		p.list(0)
		p.expect("do", true)
		p.list(0)
		end = "done"
	case "for":
		if p.next(false, false) != "word" || !syntax.ValidName(p.word) {
			p.fail("Bad for loop variable")
		}
		if p.next(true, true) == "in" {
			for p.next(false, false) == "word" {
			}
			if p.last != "newline" && p.last != ";" {
				p.unexpected("")
			}
			if p.last == "newline" {
				p.documents()
			}
		} else if p.last != ";" {
			p.pushed = true
		}
		p.expect("do", true)
		p.list(0)
		end = "done"
	case "case":
		if p.next(false, false) != "word" {
			p.unexpected("word")
		}
		p.expect("in", true)
		for p.next(true, true) != "esac" {
			if p.last == "(" {
				p.next(false, false)
			}
			for p.next(false, false) == "|" {
				p.next(false, false)
			}
			if p.last != ")" {
				p.unexpected(")")
			}
			p.list(2)
			if p.next(true, true) == "esac" {
				break
			}
			if p.last != ";;" {
				p.unexpected(";;")
			}
		}
	case "(":
		p.list(0)
		end = ")"
	case "{":
		p.list(0)
		end = "}"
	case "word", "redirection":
		p.pushed = true
		p.simple()
		return
	}
	if end != "" {
		p.expect(end, true)
	}
	for p.next(false, true) == "redirection" {
		p.target()
	}
	p.pushed = true
}

func (p *dashSyntax) target() {
	fd, doc := p.fd, p.doc
	if p.next(false, false) != "word" {
		p.unexpected("")
	}
	if doc > 0 {
		p.docs = append(p.docs, dashDocument{strings.NewReplacer(`"`, "", "'", "", `\`, "").Replace(p.word), doc == 2})
	}
	if fd && !strings.ContainsAny(p.word, "$`'") && p.word != "-" && (len(p.word) != 1 || p.word[0] < '0' || p.word[0] > '9') {
		p.fail("Bad fd number")
	}
}

func (p *dashSyntax) simple() {
	words, others := 0, false
	name := ""
	for {
		switch p.next(false, false) {
		case "word":
			if words == 0 && bashAssignment.MatchString(p.word) && !strings.Contains(p.word[:strings.IndexByte(p.word, '=')], "+") {
				others = true
			} else {
				if words++; words == 1 {
					name = p.word
				}
			}
			continue
		case "redirection":
			others = true
			p.target()
			continue
		case "(":
			if words == 1 && !others {
				if p.next(false, false) != ")" {
					p.unexpected(")")
				}
				if !syntax.ValidName(name) || dashSpecial[name] && name != "local" {
					p.fail("Bad function name")
				}
				p.next(true, true)
				p.pushed = true
				p.command()
				return
			}
		}
		p.pushed = true
		return
	}
}

// dashLines runs a script up to what dash cannot read.
func (sh *Shell) dashLines(src string, run func(line []*syntax.Stmt, last bool)) {
	start, line, problem := dashCheck(src)
	src = keepReturns(src)
	good := src[:start]
	variant := syntax.LangPOSIX
	var unknown syntax.LangError
	for _, err := range syntax.NewParser(syntax.Variant(variant)).StmtsSeq(strings.NewReader(good)) {
		if errors.As(err, &unknown) {
			variant = syntax.LangBash // what is left are expansions
		}
	}
	var stmts []*syntax.Stmt
	end := uint(0)
	for st, err := range syntax.NewParser(syntax.Variant(variant)).StmtsSeq(strings.NewReader(good)) {
		if err != nil {
			parseErr := syntax.ParseError{}
			at := 1
			if errors.As(err, &parseErr) {
				at = int(parseErr.Pos.Line())
			}
			if len(stmts) > 0 && uint(at) > end {
				if run(stmts, false); sh.flow != flowNone {
					return
				}
			}
			if line, problem = at, "Bad substitution"; strings.Contains(good, "$((") {
				problem = dashArithmeticIn(good, int(parseErr.Pos.Offset()))
			}
			stmts = nil
			break
		}
		if len(stmts) > 0 && st.Pos().Line() > end {
			if run(stmts, false); sh.flow != flowNone {
				return
			}
			stmts = nil
		}
		restoreReturns(src, st)
		literalBraces(st)
		stmts, end = append(stmts, st), max(end, st.End().Line())
	}
	if len(stmts) > 0 {
		if run(stmts, problem == ""); sh.flow != flowNone {
			return
		}
	}
	if problem != "" {
		sh.line = line
		sh.dashSay("%s", problem)
		sh.dashStop()
	}
}

// dashArithmeticIn finds the expression that the parser has given up on.
func dashArithmeticIn(src string, at int) string {
	from := 0
	for {
		i := strings.Index(src[from:], "$((")
		if i < 0 {
			return "Bad substitution"
		}
		from += i + 3
		text, _, _ := strings.Cut(src[from:], "))")
		if what := dashArithmetic(text); what != "" && from+len(text)+2 >= at {
			return fmt.Sprintf("arithmetic expression: %s: \"%s\"", what, text)
		}
	}
}

// Commands.

func dashQuote(s string) string { return "'" + strings.ReplaceAll(s, "'", `'"'"'`) + "'" }

func dashEcho(c *call) int {
	args := c.args[1:]
	end := "\n"
	if len(args) > 0 && args[0] == "-n" {
		args, end = args[1:], ""
	}
	text, stop := unescapeText(strings.Join(args, " "), dashEscapes)
	if stop {
		end = ""
	}
	if _, err := io.WriteString(c.out, text+end); err != nil && !errors.Is(err, io.ErrClosedPipe) {
		c.dashSay("echo: echo: I/O error")
		return 1
	}
	return 0
}

func dashCd(c *call) int {
	args := c.args[1:]
	for len(args) > 0 && len(args[0]) > 1 && args[0][0] == '-' {
		if args[0] != "--" && strings.Trim(args[0][1:], "LP") != "" {
			return c.dashFail("Illegal option -%c", strings.Trim(args[0][1:], "LP")[0])
		}
		if args = args[1:]; c.args[1] == "--" {
			break
		}
	}
	dir := c.vars["HOME"].Str
	if len(args) > 0 {
		dir = args[0]
	}
	if dir == "" {
		return 0
	}
	if dir == "-" {
		dir = cmpOr(c.vars["OLDPWD"].Str, c.cwd)
	}
	complain := c.err
	c.err = io.Discard
	status := cd(&call{Shell: c.Shell, args: append(slices.Clone(c.args[:len(c.args)-len(c.args[1:])]), dir)})
	c.err = complain
	if status != 0 {
		c.dashStatus = 0
		c.args = append([]string{"cd"}, c.args[1:]...)
		return c.dashFail("can't cd to %s", dir)
	}
	if len(args) > 0 && args[0] == "-" {
		c.printf("%s\n", c.cwd)
	}
	return 0
}

func dashSource(c *call) int {
	if len(c.args) < 2 {
		return 0
	}
	name := c.args[1]
	if !strings.Contains(name, "/") {
		found := ""
		for dir := range strings.SplitSeq(c.vars["PATH"].Str, ":") {
			if info, err := c.fs.Stat(c.cred(), c.abs(dir+"/"+name), true); err == nil && info.Kind == vfs.File {
				found = dir + "/" + name
				break
			}
		}
		if found == "" {
			return c.dashFail("%s: not found", name)
		}
		name = found
	}
	src, err := c.readFile(name)
	if err != nil {
		return c.dashFail("cannot open %s: %s", name, strings.TrimSuffix(err.Error(), " or directory"))
	}
	text, line, place := c.text, c.line, c.place
	c.status, c.place = 0, name+": "
	c.sourcing++
	c.runScript(src)
	c.sourcing--
	c.text, c.line, c.place = text, line, place
	if c.flow == flowReturn {
		c.flow = flowNone
	}
	return c.status
}

func dashNumber(s string) (int, bool) {
	n, err := strconv.Atoi(s)
	return n, err == nil && n >= 0 && s[0] != '+'
}

func dashExit(c *call) int {
	status := c.status
	if len(c.args) > 1 {
		n, ok := dashNumber(c.args[1])
		if !ok {
			return c.dashFail("Illegal number: %s", c.args[1])
		}
		status = n
	}
	if c.args[0] == "return" {
		if c.flow = flowReturn; len(c.scopes) == 0 && c.sourcing == 0 {
			c.flow = flowExit
			return status & 255
		}
		return status
	}
	if !c.leave() {
		return 1
	}
	return status & 255
}

func dashBreak(c *call) int {
	levels := 1
	if len(c.args) > 1 {
		n, ok := dashNumber(c.args[1])
		if !ok || n < 1 {
			return c.dashFail("Illegal number: %s", c.args[1])
		}
		levels = n
	}
	if c.loops == 0 {
		return 0
	}
	c.flow, c.flowLevels = flowBreak, min(levels, c.loops)
	if c.args[0] == "continue" {
		c.flow = flowContinue
	}
	return 0
}

func dashShift(c *call) int {
	n := 1
	if len(c.args) > 1 {
		var ok bool
		if n, ok = dashNumber(c.args[1]); !ok {
			return c.dashFail("Illegal number: %s", c.args[1])
		}
	}
	if n > len(c.params) {
		return c.dashFail("can't shift that many")
	}
	c.params = c.params[n:]
	return 0
}

func dashAlias(c *call) int {
	if len(c.args) == 1 {
		for _, name := range slices.Sorted(maps.Keys(c.aliases)) {
			c.printf("%s=%s\n", name, dashQuote(c.aliases[name]))
		}
		return 0
	}
	status := 0
	for _, arg := range c.args[1:] {
		name, value, assigned := strings.Cut(arg, "=")
		if assigned {
			if c.setShopt("expand_aliases", true); len(c.aliases) < maxVars && len(value) < maxValue {
				c.aliases[name] = value
			}
		} else if value, ok := c.aliases[name]; ok {
			c.printf("%s=%s\n", name, dashQuote(value))
		} else {
			c.printfErr("alias: %s not found\n", name)
			status = 1
		}
	}
	return status
}

func dashUnalias(c *call) int {
	status := 0
	for _, name := range c.args[1:] {
		if name == "-a" {
			clear(c.aliases)
			return 0
		}
		if _, ok := c.aliases[name]; !ok {
			c.printfErr("unalias: %s not found\n", name)
			status = 1
		}
		delete(c.aliases, name)
	}
	return status
}

// dashDescribe says what a command is, or returns nothing.
func (c *call) dashDescribe(name string, brief bool) string {
	long := func(text string) string {
		if brief {
			return name
		}
		return name + " is " + text
	}
	switch {
	case slices.Contains(dashKeywords, name):
		return long("a shell keyword")
	case c.aliases[name] != "":
		if brief {
			return "alias " + name + "=" + dashQuote(c.aliases[name])
		}
		return long("an alias for " + c.aliases[name])
	case c.funcs[name] != nil:
		return long("a shell function")
	case dashSpecial[name] && name != "local":
		return long("a special shell builtin")
	case dashBuiltins[name] != nil:
		return long("a shell builtin")
	}
	file, status, _ := c.lookup(name)
	if status != 0 {
		return ""
	}
	if strings.Contains(name, "/") {
		file = name
	}
	_, tracked := c.hashed[name]
	if c.remember(name, 0); brief {
		return file
	}
	return long(map[bool]string{true: "a tracked alias for "}[tracked] + file)
}

func dashType(c *call) int {
	status := 0
	for _, name := range c.args[1:] {
		text := c.dashDescribe(name, false)
		if text == "" {
			text, status = name+": not found", 127
		}
		c.printf("%s\n", text)
	}
	return status
}

func dashCommand(c *call) int {
	args := c.args[1:]
	for len(args) > 0 && len(args[0]) > 1 && args[0][0] == '-' {
		flag := args[0]
		args = args[1:]
		if flag == "--" {
			break
		}
		if wrong := strings.Trim(flag[1:], "pvV"); wrong != "" {
			return c.dashFail("Illegal option -%c", wrong[0])
		}
		if strings.ContainsAny(flag, "vV") {
			status := 0
			for _, name := range args {
				text := c.dashDescribe(name, !strings.Contains(flag, "V"))
				if text == "" {
					if status = 127; strings.Contains(flag, "V") {
						c.printf("%s: not found\n", name)
					}
					continue
				}
				c.printf("%s\n", text)
				break // it looks at the first one only
			}
			return status
		}
	}
	if len(args) == 0 {
		return 0
	}
	if run := dashBuiltins[args[0]]; run != nil {
		return run(&call{Shell: c.Shell, args: args})
	}
	c.program(args)
	return c.status
}

func dashHash(c *call) int {
	if len(c.args) > 1 && c.args[1] == "-r" {
		c.hashed = nil
		return 0
	}
	if len(c.args) == 1 {
		for _, name := range hashOrder(slices.Collect(maps.Keys(c.hashed))) {
			if file, status, _ := c.lookup(name); status == 0 {
				c.printf("%s\n", file)
			}
		}
		return 0
	}
	status := 0
	for _, name := range c.args[1:] {
		if _, failed, _ := c.lookup(name); failed != 0 && dashBuiltins[name] == nil && c.funcs[name] == nil {
			c.dashSay("hash: %s: not found", name)
			status = 1
		} else if failed == 0 {
			c.remember(name, 0)
		}
	}
	return status
}

func dashRead(c *call) int {
	args := c.args[1:]
	for len(args) > 0 && len(args[0]) > 1 && args[0][0] == '-' {
		flag := args[0]
		if args = args[1:]; flag == "--" {
			break
		}
		for i := 1; i < len(flag); i++ {
			if flag[i] == 'p' {
				if i+1 == len(flag) {
					if len(args) == 0 {
						return c.dashFail("No arg for -p option")
					}
					args = args[1:]
				}
				break
			}
			if flag[i] != 'r' {
				return c.dashFail("Illegal option -%c", flag[i])
			}
		}
	}
	if len(args) == 0 {
		return c.dashFail("arg count")
	}
	for _, name := range args {
		if !syntax.ValidName(name) {
			return c.dashFail("%s: bad variable name", name)
		}
	}
	return read(c)
}

// The options of dash, in its order.
var dashOptions = []shellOption{{'e', "errexit"}, {'f', "noglob"}, {'I', "ignoreeof"}, {'i', "interactive"}, {'m', "monitor"}, {'n', "noexec"}, {'s', "stdin"}, {'x', "xtrace"}, {'v', "verbose"}, {'V', "vi"}, {'E', "emacs"},
	{'C', "noclobber"}, {'a', "allexport"}, {'b', "notify"}, {'u', "nounset"}, {'p', "privileged"}, {'q', "nolog"}, {'Q', "debug"}}

func (sh *Shell) dashFlags() string {
	text := ""
	for _, o := range dashOptions {
		if o.flag != 'q' && o.flag != 'Q' && (sh.opts[o.flag] || o.flag == 's' && sh.fromStdin) {
			text += string(o.flag)
		}
	}
	return text
}

// dashSetOptions handles the options of set and of the shell itself. It returns
// the arguments behind them, and an option that does not exist.
func (sh *Shell) dashSetOptions(args []string) (rest []string, wrong string) {
	for len(args) > 0 && len(args[0]) > 1 && (args[0][0] == '-' || args[0][0] == '+') && args[0] != "--" {
		arg := args[0]
		args = args[1:]
		for i := 1; i < len(arg); i++ {
			at := slices.IndexFunc(dashOptions, func(o shellOption) bool { return o.flag == arg[i] && o.flag != 'q' && o.flag != 'Q' })
			if arg[i] == 'o' && len(args) > 0 {
				name := args[0]
				args = args[1:]
				if at = slices.IndexFunc(dashOptions, func(o shellOption) bool { return o.name == name }); at < 0 {
					return nil, arg[:1] + "o " + name
				}
			}
			if at < 0 {
				return nil, arg[:1] + arg[i:i+1]
			}
			sh.opts = maps.Clone(sh.opts)
			sh.opts[dashOptions[at].flag] = arg[0] == '-'
		}
	}
	return args, ""
}

func dashSet(c *call) int {
	args := c.args[1:]
	if len(args) == 0 {
		names := slices.Collect(maps.Keys(c.vars))
		names = append(names, "PPID")
		slices.Sort(names)
		for _, name := range slices.Compact(names) {
			if v := (environ{c.Shell}).Get(name); v.Set {
				c.printf("%s=%s\n", name, dashQuote(v.Str))
			}
		}
		return 0
	}
	if len(args) == 1 && (args[0] == "-o" || args[0] == "+o") {
		if args[0] == "-o" {
			c.printf("Current option settings\n")
		}
		for _, o := range dashOptions {
			on := c.opts[o.flag] || o.flag == 's' && c.fromStdin
			if args[0] == "-o" {
				c.printf("%-16s%s\n", o.name, map[bool]string{true: "on", false: "off"}[on])
			} else {
				c.printf("set %so %s\n", map[bool]string{true: "-", false: "+"}[on], o.name)
			}
		}
		return 0
	}
	rest, wrong := c.dashSetOptions(args)
	if wrong != "" {
		return c.dashFail("Illegal option %s", wrong)
	}
	if len(rest) > 0 {
		if rest[0] == "--" || rest[0] == "-" {
			rest = rest[1:]
		}
		c.params = rest
	}
	return 0
}

func dashTrap(c *call) int {
	args := c.args[1:]
	if len(args) > 0 && args[0] == "--" {
		args = args[1:]
	}
	if len(args) == 0 {
		out, text := c.out, new(buffer)
		c.out = text
		trapCommand(&call{Shell: c.Shell, args: []string{"trap"}})
		c.out = out
		c.printf("%s", regexp.MustCompile(`(?m) SIG(\w+)$`).ReplaceAllString(string(text.bytes()), " $1"))
		return 0
	}
	if len(args[0]) > 1 && args[0][0] == '-' {
		return c.dashFail("Illegal option %s", args[0][:2])
	}
	for i, arg := range args {
		if i == 0 && len(args) > 1 {
			continue
		}
		if name := trapName(arg); name == "" || name == "ERR" || name == "DEBUG" || name == "RETURN" || strings.HasPrefix(arg, "SIG") {
			c.printfErr("trap: %s: bad trap\n", arg)
			return 1
		}
	}
	return trapCommand(c)
}

func dashKill(c *call) int {
	args := c.args[1:]
	if len(args) == 0 {
		return c.dashFail("Usage: kill [-s sigspec | -signum | -sigspec] [pid | job]... or\nkill -l [exitstatus]")
	}
	if args[0] == "-l" {
		if len(args) == 1 {
			c.printf("0\n")
			for _, name := range signalNames {
				c.printf("%s\n", name)
			}
			return 0
		}
		n, ok := dashNumber(args[1])
		if name := signalName(n & 127); ok && name != "" {
			c.printf("%s\n", name)
			return 0
		}
		return c.dashFail("Illegal number: %s", args[1])
	}
	if name := args[0]; len(name) > 1 && name[0] == '-' && name != "--" && name != "-s" {
		if _, ok := signalNumber(name[1:]); !ok || strings.HasPrefix(name, "-SIG") {
			return c.dashFail("Illegal option %s", name[:2])
		}
	} else if name == "-s" && len(args) > 1 {
		if _, ok := signalNumber(args[1]); !ok || strings.HasPrefix(args[1], "SIG") {
			return c.dashFail("invalid signal number or name: %s", args[1])
		}
		args = args[1:]
	} else if name != "--" {
		args = append([]string{""}, args...)
	}
	for _, pid := range args[1:] {
		if _, ok := dashNumber(strings.TrimPrefix(pid, "-")); !ok && !strings.HasPrefix(pid, "%") {
			return c.dashFail("Illegal number: %s", pid)
		}
	}
	complain, text := c.err, new(buffer)
	c.err = text
	status := killCommand(c)
	c.err = complain
	for line := range strings.Lines(string(text.bytes())) {
		if i := strings.LastIndex(line, " - "); i >= 0 {
			c.dashSay("kill: %s\n", strings.TrimSpace(line[i+3:]))
		} else {
			c.dashSay("kill: No such process\n")
		}
	}
	return status
}

func dashUnset(c *call) int {
	for _, name := range c.args[1:] {
		if name == "-f" || name == "-v" {
			continue
		}
		if len(name) > 1 && name[0] == '-' {
			return c.dashFail("Illegal option %s", name[:2])
		}
		if !syntax.ValidName(name) && !slices.Contains(c.args, "-f") {
			return c.dashFail("%s: bad variable name", name)
		}
	}
	return unset(c)
}

func dashDeclare(c *call) int {
	if c.args[0] == "local" && len(c.scopes) == 0 {
		return c.dashFail("not in a function")
	}
	if len(c.args) == 1 || len(c.args) == 2 && c.args[1] == "-p" {
		if c.args[0] == "local" {
			return 0
		}
		for _, name := range slices.Sorted(maps.Keys(c.vars)) {
			if v := c.vars[name]; c.args[0] == "export" && v.Exported || c.args[0] == "readonly" && v.ReadOnly {
				if text := c.args[0] + " " + name; v.Set {
					c.printf("%s=%s\n", text, dashQuote(v.Str))
				} else {
					c.printf("%s\n", text)
				}
			}
		}
		return 0
	}
	args := c.args[1:]
	if args[0] == "-p" || args[0] == "--" {
		args = args[1:]
	}
	for _, arg := range args {
		if len(arg) > 1 && arg[0] == '-' {
			return c.dashFail("Illegal option %s", arg[:2])
		}
		if name, _, _ := strings.Cut(arg, "="); !syntax.ValidName(name) {
			return c.dashFail("%s: bad variable name", name)
		} else if _, _, assigned := strings.Cut(arg, "="); assigned && c.vars[name].ReadOnly {
			return c.dashFail("%s: is read only", name)
		}
	}
	before := map[string]expand.Variable{}
	for _, name := range args {
		if v, ok := c.vars[name]; ok && c.args[0] == "local" {
			before[name] = v
		}
	}
	status := declareWords(&call{Shell: c.Shell, args: append([]string{c.args[0]}, args...)})
	maps.Copy(c.vars, before) // the value stays
	return status
}

func dashGetopts(c *call) int {
	if len(c.args) < 3 {
		return c.dashFail("Usage: getopts optstring var [arg]")
	}
	complain, text := c.err, new(buffer)
	c.err = text
	status := getopts(c)
	c.err = complain
	for line := range strings.Lines(string(text.bytes())) {
		option := strings.TrimSpace(line[strings.LastIndex(strings.TrimSpace(line), " ")+1:])
		if strings.Contains(line, "requires an argument") {
			c.printfErr("No arg for -%s option\n", option)
		} else {
			c.printfErr("Illegal option -%s\n", option)
		}
	}
	return status
}

func dashWait(c *call) int {
	for _, arg := range c.args[1:] {
		if strings.HasPrefix(arg, "%") {
			if c.jobs.find(arg) == nil {
				return c.dashFail("No such job: %s", arg)
			}
		} else if n, ok := dashNumber(arg); !ok {
			return c.dashFail("Illegal number: %s", arg)
		} else if c.jobs.byPID(n) == nil {
			return 127
		}
	}
	return waitCommand(c)
}

func dashForeground(c *call) int {
	name := ""
	if len(c.args) > 1 {
		name = c.args[1]
	}
	switch {
	case c.jobs.find(cmpOr(name, "%%")) == nil && name != "":
		return c.dashFail("No such job: %s", name)
	case c.jobs.find("%%") == nil:
		return c.dashFail("No current job")
	case !c.isInteractive():
		return c.dashFail("job %s not created under job control", cmpOr(name, "(null)"))
	}
	return foreground(c)
}

func dashJobs(c *call) int {
	active := c.jobs.active()
	for _, arg := range c.args[1:] {
		if strings.HasPrefix(arg, "-") {
			continue
		}
		j := c.jobs.find(arg)
		if j == nil {
			return c.dashFail("No such job: %s", arg)
		}
		active = []*job{j}
	}
	for _, j := range active {
		line := c.jobs.line(j, slices.Contains(c.args, "-l"))
		if slices.Contains(c.args, "-p") {
			line = itoa(j.pid) + "\n"
		} else if id, rest, ok := strings.Cut(line, "]"); ok {
			command := ""
			if c.isInteractive() {
				command = j.command
			}
			state := strings.TrimSpace(strings.TrimSuffix(strings.TrimSuffix(strings.TrimSpace(rest[1:]), " &"), j.command))
			line = fmt.Sprintf("%-32s %s\n", fmt.Sprintf("%s] %c %s", id, rest[0], state), command)
		}
		c.printf("%s", line)
		if j.finished() {
			c.jobs.remove(j)
		}
	}
	return 0
}

func dashUlimit(c *call) int {
	names := []struct {
		flag, own byte
		text      string
	}{{'t', 't', "time(seconds)"}, {'f', 'f', "file(blocks)"}, {'d', 'd', "data(kbytes)"}, {'s', 's', "stack(kbytes)"}, {'c', 'c', "coredump(blocks)"}, {'m', 'm', "memory(kbytes)"}, {'l', 'l', "locked memory(kbytes)"},
		{'p', 'u', "process"}, {'n', 'n', "nofiles"}, {'v', 'v', "vmemory(kbytes)"}, {'w', 'x', "locks"}, {'r', 'r', "rtprio"}}
	flag, hard, value := byte('f'), false, ""
	for _, arg := range c.args[1:] {
		if len(arg) < 2 || arg[0] != '-' {
			value = arg
			continue
		}
		for i := 1; i < len(arg); i++ {
			switch {
			case arg[i] == 'H':
				hard = true
			case arg[i] == 'S', arg[i] == 'a':
				if arg[i] == 'a' {
					flag = 'a'
				}
			case strings.IndexByte("tfdscmlpnvwr", arg[i]) < 0:
				return c.dashFail("Illegal option -%c", arg[i])
			default:
				flag = arg[i]
			}
		}
	}
	for _, n := range names {
		at := slices.IndexFunc(limits, func(l limit) bool { return l.flag == n.own })
		switch {
		case flag == 'a':
			c.printf("%-20s %s\n", n.text, c.limit(limits[at], hard))
		case flag != n.flag:
		case value == "":
			c.printf("%s\n", c.limit(limits[at], hard))
		default:
			if _, ok := dashNumber(value); !ok && value != "unlimited" {
				return c.dashFail("bad number")
			}
			complain := c.err
			c.err = io.Discard
			status := ulimit(&call{Shell: c.Shell, args: []string{"ulimit", "-" + string(n.own), value}})
			if c.err = complain; status != 0 {
				c.dashStatus = 0
				return c.dashFail("error setting limit (Operation not permitted)")
			}
		}
	}
	return 0
}

// dashTest finds what the test command of dash cannot do. It returns what it
// says about that.
func dashTest(args []string) string {
	number := func(s string) string {
		if _, err := strconv.ParseInt(strings.TrimSpace(s), 10, 64); err != nil {
			return "Illegal number: " + s
		}
		return ""
	}
	binary := func(s string) bool {
		return slices.Contains([]string{"=", "!=", "<", ">", "-eq", "-ne", "-lt", "-le", "-gt", "-ge", "-nt", "-ot", "-ef"}, s)
	}
	unary := func(s string) bool {
		return len(s) == 2 && s[0] == '-' && strings.IndexByte("bcdefghknprstuwxzGLOS", s[1]) >= 0
	}
	at, depth := 0, 0
	word := func(i int) string {
		if at+i < len(args) {
			return args[at+i]
		}
		return ""
	}
	var primary, not, list func() string
	primary = func() string {
		if at >= len(args) {
			return "argument expected"
		}
		if len(args)-at >= 3 && binary(word(1)) || at+1 < len(args) && binary(word(1)) && !unary(args[at]) {
			if at+2 >= len(args) {
				return word(1) + ": argument expected"
			}
			left, operator, right := word(0), word(1), word(2)
			at += 3
			if slices.Contains([]string{"-eq", "-ne", "-lt", "-le", "-gt", "-ge"}, operator) {
				return cmpOr(number(left), number(right))
			}
			return ""
		}
		if args[at] == "(" && at+1 < len(args) {
			at++
			if depth++; depth > 100 {
				return ""
			}
			if problem := list(); problem != "" {
				return problem
			}
			if word(0) != ")" {
				return "closing paren expected"
			}
			at++
			return ""
		}
		if unary(args[at]) && at+1 < len(args) {
			at++
			if args[at-1] == "-t" {
				at++
				return number(args[at-1])
			}
		}
		at++
		return ""
	}
	not = func() string {
		for word(0) == "!" && at+1 < len(args) {
			at++
		}
		return primary()
	}
	list = func() string {
		for {
			if problem := not(); problem != "" {
				return problem
			}
			if word(0) != "-a" && word(0) != "-o" {
				return ""
			}
			at++
		}
	}
	if len(args) == 0 {
		return ""
	}
	if problem := list(); problem != "" {
		return problem
	}
	if at < len(args) {
		return args[max(0, at-1)] + ": unexpected operator"
	}
	return ""
}

// dashShell is the shell itself.
func dashShell(c *call) int {
	args := c.args[1:]
	name := cmpOr(c.called, c.args[0])
	sub := c.becomeShell()
	sub.name, sub.dash, sub.opts, sub.place = name, true, map[byte]bool{}, ""
	if level, err := strconv.Atoi(sub.vars["SHLVL"].Str); err == nil {
		sub.export("SHLVL", itoa(level-1))
	}
	if file, status, _ := c.lookup(name); status == 0 && c.vars["SHLVL"].Set {
		sub.export("_", file)
	}
	if !c.vars["SHLVL"].Set {
		delete(sub.vars, "SHLVL")
	}
	if !sub.vars["PATH"].Set {
		sub.setString("PATH", "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin")
	}
	sub.export("PWD", c.cwd)
	for name, value := range map[string]string{"PS1": map[bool]string{true: "# ", false: "$ "}[c.user.UID == 0], "PS2": "> ", "PS4": "+ ", "OPTIND": "1"} {
		if _, ok := sub.vars[name]; !ok || name == "OPTIND" {
			sub.setString(name, value)
		}
	}
	command, login := false, false
	var options []string
	for len(args) > 0 && len(args[0]) > 1 && (args[0][0] == '-' || args[0][0] == '+') {
		flag := args[0]
		if args = args[1:]; flag == "--" {
			break
		}
		if strings.HasPrefix(flag, "--") {
			c.printfErr("%s: 0: Illegal option --\n", name)
			return 2
		}
		for i := 1; i < len(flag); i++ {
			switch flag[i] {
			case 'c':
				command = true
			case 'l':
				login = true
			case 'p':
			case 'o':
				if len(args) > 0 {
					options = append(options, flag[:1]+"o", args[0])
					args = args[1:]
				}
			default:
				options = append(options, flag[:1]+flag[i:i+1])
			}
		}
	}
	if _, wrong := sub.dashSetOptions(options); wrong != "" {
		c.printfErr("%s: 0: Illegal option %s\n", name, wrong)
		return 2
	}
	stdin, interactive := sub.opts['s'], sub.opts['i']
	delete(sub.opts, 's')
	if login {
		sub.startLogin(false)
	}
	switch {
	case command:
		if len(args) == 0 {
			c.printfErr("%s: 0: -c requires an argument\n", name)
			return 2
		}
		sub.command0 = cmpOr(args[0], " ")
		if len(args) > 1 {
			sub.name, sub.params = args[1], args[2:]
		}
		if interactive && !c.fromTTY(c.in) {
			c.printfErr("%s: 0: can't access tty; job control turned off\n", name)
		}
		sub.runMain(args[0])
	case len(args) > 0 && !stdin:
		if c.isDir(args[0]) {
			break
		}
		src, err := c.readFile(args[0])
		if err != nil {
			c.printfErr("%s: 0: cannot open %s: %s\n", name, args[0], strings.TrimSuffix(err.Error(), " or directory"))
			return 2
		}
		sub.name, sub.params = args[0], args[1:]
		if strings.HasPrefix(src, "\x7fELF") {
			c.printfErr("%s: 1: Syntax error: \"(\" unexpected\n", path.Base(args[0]))
			return 2
		}
		sub.runMain(src)
	default:
		sub.params, sub.fromStdin = args, true
		if interactive || c.fromTTY(c.in) && c.toTTY(c.err) {
			if sub.startInteractive(); !c.fromTTY(c.in) {
				sub.tty = nil
				c.printfErr("%s: 0: can't access tty; job control turned off\n", name)
				delete(sub.opts, 'm')
			}
			sub.history = new([]string)
		}
		sub.repl()
	}
	return c.endShell(sub)
}

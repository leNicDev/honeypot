package shell

import (
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"mvdan.cc/sh/v3/expand"
	"mvdan.cc/sh/v3/syntax"

	"honeypot/internal/vfs"
)

// test, [ and [[.

func testCommand(c *call) int {
	args := c.args[1:]
	name := c.args[0]
	fail := func(text string) int {
		if c.file != "" {
			c.fail("%s", text)
		} else {
			c.errorf("%s: %s", name, text)
		}
		return 2
	}
	if name == "[" {
		if len(args) == 0 || args[len(args)-1] != "]" {
			if c.file != "" {
				return fail("missing ‘]’")
			}
			if c.dash {
				return fail("missing ]")
			}
			return fail("missing `]'")
		}
		args = args[:len(args)-1]
	}
	if c.dash && c.file == "" {
		if problem := dashTest(args); problem != "" {
			c.dashSay("%s: %s", name, problem)
			return 2
		}
	}
	p := testParser{c: c, args: args}
	result := p.words(len(args))
	if p.err == nil && len(p.args) > 0 {
		p.err = errors.New("too many arguments")
	}
	if p.err != nil {
		return fail(p.err.Error())
	}
	return boolStatus(result)
}

type testParser struct {
	c     *call
	args  []string
	err   error
	depth int
}

func (p *testParser) fail(format string, args ...any) bool {
	if p.err == nil {
		p.err = fmt.Errorf(format, args...)
	}
	return false
}

var (
	unaryTests  = "abcdefghknoprstuvwxzGLNORS"
	binaryTests = map[string]bool{"=": true, "==": true, "!=": true, "<": true, ">": true, "-nt": true, "-ot": true, "-ef": true, "-eq": true, "-ne": true, "-lt": true, "-le": true, "-gt": true, "-ge": true}
)

func isUnaryTest(s string) bool {
	return len(s) == 2 && s[0] == '-' && strings.IndexByte(unaryTests, s[1]) >= 0
}

// words evaluates the next n arguments. Up to four of them have a meaning
// that depends on their number only.
func (p *testParser) words(n int) bool {
	a := p.args
	switch n {
	case 0:
		return false
	case 1:
		p.args = a[1:]
		return a[0] != ""
	case 2:
		if a[0] == "!" {
			p.args = a[1:]
			return !p.words(1)
		}
		if !isUnaryTest(a[0]) {
			return p.fail("%s: unary operator expected", a[0])
		}
		p.args = a[2:]
		return p.unary(a[0], a[1])
	case 3:
		switch {
		case binaryTests[a[1]]:
			p.args = a[3:]
			return p.binary(a[1], a[0], a[2])
		case a[1] == "-a":
			p.args = a[3:]
			return a[0] != "" && a[2] != ""
		case a[1] == "-o":
			p.args = a[3:]
			return a[0] != "" || a[2] != ""
		case a[0] == "!":
			p.args = a[1:]
			return !p.words(2)
		case a[0] == "(" && a[2] == ")":
			p.args = a[3:]
			return a[1] != ""
		}
		return p.fail("%s: binary operator expected", a[1])
	case 4:
		if a[0] == "!" {
			p.args = a[1:]
			return !p.words(3)
		}
		if a[0] == "(" && a[3] == ")" {
			p.args = a[1:]
			result := p.words(2)
			if len(p.args) > 0 {
				p.args = p.args[1:]
			}
			return result
		}
	}
	return p.or()
}

func (p *testParser) or() bool {
	result := p.and()
	for p.err == nil && len(p.args) > 0 && p.args[0] == "-o" {
		p.args = p.args[1:]
		result = p.and() || result
	}
	return result
}

func (p *testParser) and() bool {
	result := p.term()
	for p.err == nil && len(p.args) > 0 && p.args[0] == "-a" {
		p.args = p.args[1:]
		result = p.term() && result
	}
	return result
}

func (p *testParser) term() bool {
	a := p.args
	if p.depth++; p.depth > maxDepth {
		return p.fail("too many arguments")
	}
	defer func() { p.depth-- }()
	switch {
	case len(a) == 0:
		return p.fail("argument expected")
	case a[0] == "!":
		p.args = a[1:]
		return !p.term()
	case a[0] == "(" && len(a) > 1:
		p.args = a[1:]
		result := p.or()
		if len(p.args) == 0 {
			return p.fail("`)' expected")
		}
		if p.args[0] != ")" {
			return p.fail("`)' expected, found %s", p.args[0])
		}
		p.args = p.args[1:]
		return result
	case len(a) >= 3 && binaryTests[a[1]]:
		p.args = a[3:]
		return p.binary(a[1], a[0], a[2])
	case isUnaryTest(a[0]) && len(a) > 1:
		p.args = a[2:]
		return p.unary(a[0], a[1])
	}
	p.args = a[1:]
	return a[0] != ""
}

func (p *testParser) unary(op, arg string) bool {
	if op == "-t" {
		if _, err := strconv.Atoi(strings.TrimSpace(arg)); err != nil {
			return p.fail("%s: integer expression expected", arg)
		}
	}
	return p.c.testUnary(op, arg)
}

func (p *testParser) binary(op, a, b string) bool {
	if len(op) == 3 && op != "-nt" && op != "-ot" && op != "-ef" {
		x, err := strconv.ParseInt(strings.TrimSpace(a), 10, 64)
		if err != nil {
			return p.fail("%s: integer expression expected", a)
		}
		y, err := strconv.ParseInt(strings.TrimSpace(b), 10, 64)
		if err != nil {
			return p.fail("%s: integer expression expected", b)
		}
		return compareNumbers(op, x, y)
	}
	return p.c.testBinary(op, a, b)
}

func compareNumbers(op string, x, y int64) bool {
	switch op {
	case "-eq":
		return x == y
	case "-ne":
		return x != y
	case "-lt":
		return x < y
	case "-le":
		return x <= y
	case "-gt":
		return x > y
	}
	return x >= y
}

func (sh *Shell) testUnary(op, arg string) bool {
	switch op {
	case "-n":
		return arg != ""
	case "-z":
		return arg == ""
	case "-t":
		fd, _ := strconv.Atoi(strings.TrimSpace(arg))
		d, ok := sh.descriptor(fd)
		return ok && (sh.fromTTY(d.in) || sh.toTTY(d.out))
	case "-v":
		name, index, indexed := strings.Cut(strings.TrimSuffix(arg, "]"), "[")
		_, v := sh.resolve(name)
		if !indexed {
			if v.Kind == expand.Indexed {
				return element(v, 0) != "" || len(v.List) > 0
			}
			return environ{sh}.Get(arg).IsSet()
		}
		switch v.Kind {
		case expand.Associative:
			if index == "@" || index == "*" {
				return len(v.Map) > 0
			}
			_, ok := v.Map[strings.Trim(index, `'"`)]
			return ok
		case expand.Indexed:
			if index == "@" || index == "*" {
				return len(v.List) > 0
			}
			i, ok := sh.integer(index)
			return ok && hasElement(v, i)
		}
		return index == "0" && v.IsSet()
	case "-o":
		for _, o := range shellOptions {
			if o.name == arg {
				return sh.option(o)
			}
		}
		return false
	case "-R":
		return sh.vars[arg].Kind == expand.NameRef
	}
	info, err := sh.fs.Stat(sh.cred(), sh.abs(arg), op != "-L" && op != "-h")
	if _, ok := sh.endAt(arg); ok {
		err = nil
	}
	if err != nil || arg == "" {
		return false
	}
	if end, ok := sh.endAt(arg); ok && op != "-L" && op != "-h" {
		info.Kind = end.kind
	}
	is := func(kind vfs.Kind) bool { return info.Kind == kind }
	switch op {
	case "-f":
		return is(vfs.File)
	case "-d":
		return is(vfs.Dir)
	case "-L", "-h":
		return is(vfs.Symlink)
	case "-c":
		return is(vfs.Device)
	case "-b":
		return is(vfs.BlockDevice)
	case "-p":
		return is(vfs.Fifo)
	case "-S":
		return is(vfs.Socket)
	case "-s":
		return info.Size > 0
	case "-r":
		return sh.fs.Allowed(sh.cred(), sh.abs(arg), 4)
	case "-w":
		return sh.fs.Allowed(sh.cred(), sh.abs(arg), 2)
	case "-x":
		return sh.fs.Allowed(sh.cred(), sh.abs(arg), 1)
	case "-O":
		return info.UID == sh.user.UID
	case "-G":
		return info.GID == sh.user.GID
	case "-u":
		return info.Perm&0o4000 != 0
	case "-g":
		return info.Perm&0o2000 != 0
	case "-k":
		return info.Perm&0o1000 != 0
	case "-N":
		return info.ModTime.After(info.Accessed)
	}
	return true // -e and -a
}

func (sh *Shell) testBinary(op, a, b string) bool {
	switch op {
	case "=", "==":
		return a == b
	case "!=":
		return a != b
	case "<":
		return a < b
	case ">":
		return a > b
	}
	x, err1 := sh.fs.Stat(sh.cred(), sh.abs(a), true)
	y, err2 := sh.fs.Stat(sh.cred(), sh.abs(b), true)
	switch op {
	case "-ef":
		return err1 == nil && err2 == nil && x.Inode == y.Inode && x.Mount == y.Mount
	case "-ot":
		x, y, err1, err2 = y, x, err2, err1
	}
	return err1 == nil && (err2 != nil || x.ModTime.After(y.ModTime))
}

// testClause evaluates [[ ... ]].
func (sh *Shell) testClause(x syntax.TestExpr) int {
	failed := false
	word := func(x syntax.TestExpr) string {
		w, ok := x.(*syntax.Word)
		if !ok {
			return ""
		}
		s, ok := sh.literal(w)
		failed = failed || !ok
		return s
	}
	var eval func(x syntax.TestExpr, depth int) bool
	eval = func(x syntax.TestExpr, depth int) bool {
		if depth > maxDepth || failed {
			return false
		}
		switch x := x.(type) {
		case *syntax.Word:
			return word(x) != ""
		case *syntax.ParenTest:
			return eval(x.X, depth+1)
		case *syntax.UnaryTest:
			if x.Op == syntax.TsNot {
				return !eval(x.X, depth+1)
			}
			value := word(x.X)
			if sh.opts['x'] {
				sh.trace("[[ " + x.Op.String() + " " + value + " ]]")
			}
			return sh.testUnary(x.Op.String(), value)
		case *syntax.BinaryTest:
			switch x.Op {
			case syntax.AndTest:
				return eval(x.X, depth+1) && eval(x.Y, depth+1)
			case syntax.OrTest:
				return eval(x.X, depth+1) || eval(x.Y, depth+1)
			}
			a := word(x.X)
			right, ok := x.Y.(*syntax.Word)
			if !ok || failed {
				return false
			}
			if sh.opts['x'] {
				right := sh.nodeText(x.Y)
				if text, ok := x.Y.(*syntax.Word); ok && strings.Contains(right, "$") {
					right, _ = sh.literal(text)
				}
				sh.trace("[[ " + a + " " + x.Op.String() + " " + right + " ]]")
			}
			switch x.Op {
			case syntax.TsMatch, syntax.TsMatchShort, syntax.TsNoMatch:
				pat, err := expand.Pattern(sh.config(), right)
				if err != nil {
					failed = true
					sh.expandError(err, right)
					return false
				}
				return sh.match(pat, a) != (x.Op == syntax.TsNoMatch)
			case syntax.TsReMatch:
				rx, err := regexp.Compile(sh.regexpWord(right))
				if err != nil {
					failed = true
					return false
				}
				rx.Longest()
				groups := rx.FindStringSubmatch(a)
				sh.setList("BASH_REMATCH", groups)
				return groups != nil
			}
			b := word(right)
			if op := x.Op.String(); len(op) == 3 && op != "-nt" && op != "-ot" && op != "-ef" {
				m, ok1 := sh.integer(a)
				n, ok2 := sh.integer(b)
				if !ok1 || !ok2 {
					sh.flow = flowNone
					return false
				}
				return compareNumbers(op, int64(m), int64(n))
			}
			return sh.testBinary(x.Op.String(), a, b)
		}
		return false
	}
	result := eval(x, 0)
	if failed {
		return 2
	}
	return boolStatus(result)
}

// regexpWord returns the right side of =~, whose quoted parts mean themselves.
func (sh *Shell) regexpWord(word *syntax.Word) string {
	var b strings.Builder
	if sh.shopts["nocasematch"] {
		b.WriteString("(?i)")
	}
	for _, part := range word.Parts {
		switch part := part.(type) {
		case *syntax.Lit:
			b.WriteString(strings.ReplaceAll(part.Value, "\\\n", ""))
		case *syntax.SglQuoted, *syntax.DblQuoted:
			s, _ := sh.literal(&syntax.Word{Parts: []syntax.WordPart{part}})
			b.WriteString(regexp.QuoteMeta(s))
		default:
			s, _ := sh.literal(&syntax.Word{Parts: []syntax.WordPart{part}})
			b.WriteString(s)
		}
	}
	return b.String()
}

func hasElement(v expand.Variable, i int) bool {
	if v.Indexes != nil {
		if i < 0 && len(v.Indexes) > 0 {
			i += v.Indexes[len(v.Indexes)-1] + 1
		}
		return slices.Contains(v.Indexes, i)
	}
	if i < 0 {
		i += len(v.List)
	}
	return i >= 0 && i < len(v.List)
}

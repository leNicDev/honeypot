package shell

import (
	"strconv"
	"strings"
)

// Regular expressions of Perl. Those of Go have no back-references and cannot
// look around. Matching works by trying, so every step is counted.

type btExpr struct {
	run     btNode
	groups  int
	names   []string // by group
	literal string   // that a match starts with
	pinned  bool     // to the start
}

type btState struct {
	s     string
	caps  []int
	start int // where the search began, for \G
	keep  int // \K
	deep  int
	step  func() // called for each step, and may panic
}

type (
	btNext func(i int) bool
	btNode func(m *btState, i int, next btNext) bool
	btSet  [256]bool
)

type btError string

const (
	maxBtDepth  = 20_000
	maxBtNest   = 200
	maxBtRepeat = 65534
)

type btParser struct {
	src     string
	at      int
	nest    int
	groups  int
	names   []string
	fold    bool // i
	lines   bool // m
	dot     bool // s
	comment bool // x
	refs    []string
}

// btCompile translates an expression. The error is worded like that of Perl.
func btCompile(src, flags string) (e *btExpr, problem string) {
	defer func() {
		if r := recover(); r != nil {
			text, ok := r.(btError)
			if !ok {
				panic(r)
			}
			problem = string(text)
		}
	}()
	p := &btParser{src: src, names: []string{""}}
	for _, f := range flags {
		p.flag(byte(f), true)
	}
	run := p.alternatives()
	if p.at < len(p.src) {
		p.fail("Unmatched )", p.at)
	}
	e = &btExpr{run: run, groups: p.groups + 1, names: p.names}
	e.pinned = !p.lines && strings.HasPrefix(src, "^") && !strings.Contains(src, "|") || strings.HasPrefix(src, `\A`) && !strings.Contains(src, "|")
	if !p.fold && !p.comment && !strings.Contains(src, "|") {
		for i := 0; i < len(src) && (plWord(src[i]) || strings.IndexByte(" /:=<>,;@%&'\"_-", src[i]) >= 0); i++ {
			if i+1 < len(src) && strings.IndexByte("*?{+", src[i+1]) >= 0 {
				break
			}
			e.literal += src[i : i+1]
		}
	}
	return e, ""
}

func (p *btParser) fail(what string, at int) {
	at = min(at, len(p.src))
	panic(btError(what + " in regex; marked by <-- HERE in m/" + p.src[:at] + " <-- HERE " + p.src[at:] + "/"))
}

func (p *btParser) flag(c byte, on bool) {
	switch c {
	case 'i':
		p.fold = on
	case 'm':
		p.lines = on
	case 's':
		p.dot = on
	case 'x':
		p.comment = on
	}
}

// match looks for the first match from a position on.
func (e *btExpr) match(s string, from int, step func()) []int {
	m := &btState{s: s, start: from, step: step, caps: make([]int, 2*e.groups)}
	for i := from; i <= len(s); i++ {
		if e.literal != "" {
			skip := strings.Index(s[i:], e.literal)
			if skip < 0 {
				return nil
			}
			i += skip
		}
		for j := range m.caps {
			m.caps[j] = -1
		}
		m.keep, m.deep = -1, 0
		end := -1
		step()
		if e.run(m, i, func(at int) bool { end = at; return true }) {
			m.caps[0], m.caps[1] = i, end
			if m.keep >= 0 {
				m.caps[0] = m.keep
			}
			return m.caps
		}
		if e.pinned {
			return nil
		}
	}
	return nil
}

func btSequence(list []btNode) btNode {
	switch len(list) {
	case 0:
		return func(_ *btState, i int, next btNext) bool { return next(i) }
	case 1:
		return list[0]
	}
	first, rest := list[0], btSequence(list[1:])
	return func(m *btState, i int, next btNext) bool {
		return first(m, i, func(j int) bool { return rest(m, j, next) })
	}
}

func (p *btParser) alternatives() btNode {
	if p.nest++; p.nest > maxBtNest {
		p.fail("Too many nested open parens", p.at)
	}
	fold, lines, dot, comment := p.fold, p.lines, p.dot, p.comment
	defer func() {
		p.nest--
		p.fold, p.lines, p.dot, p.comment = fold, lines, dot, comment
	}()
	options := []btNode{p.sequence()}
	for p.at < len(p.src) && p.src[p.at] == '|' {
		p.at++
		options = append(options, p.sequence())
	}
	if len(options) == 1 {
		return options[0]
	}
	return func(m *btState, i int, next btNext) bool {
		for _, option := range options {
			if m.step(); option(m, i, next) {
				return true
			}
		}
		return false
	}
}

func (p *btParser) sequence() btNode {
	var list []btNode
	for p.at < len(p.src) && p.src[p.at] != '|' && p.src[p.at] != ')' {
		if c := p.src[p.at]; p.comment && (c == ' ' || c == '\n' || c == '\t' || c == '\r') {
			p.at++
			continue
		} else if p.comment && c == '#' {
			for p.at < len(p.src) && p.src[p.at] != '\n' {
				p.at++
			}
			continue
		}
		set, node := p.atom()
		for p.comment && p.at < len(p.src) && (p.src[p.at] == ' ' || p.src[p.at] == '\n') {
			p.at++
		}
		if node = p.repeated(set, node); node != nil {
			list = append(list, node)
		}
	}
	return btSequence(list)
}

func (s *btSet) node() btNode {
	return func(m *btState, i int, next btNext) bool {
		return i < len(m.s) && s[m.s[i]] && next(i+1)
	}
}

// repeated reads the quantifier after an atom, which is a set if possible.
func (p *btParser) repeated(set *btSet, node btNode) btNode {
	if node == nil && set != nil {
		node = set.node()
	}
	if p.at >= len(p.src) {
		return node
	}
	low, high := 1, 1
	switch c := p.src[p.at]; c {
	case '*':
		low, high = 0, -1
	case '+':
		low, high = 1, -1
	case '?':
		low, high = 0, 1
	case '{':
		end := strings.IndexByte(p.src[p.at:], '}')
		if end < 0 {
			return node
		}
		from, to, both := strings.Cut(p.src[p.at+1:p.at+end], ",")
		from, to = strings.TrimSpace(from), strings.TrimSpace(to)
		a, errA := strconv.Atoi(from)
		b, errB := strconv.Atoi(to)
		switch {
		case errA != nil && !(from == "" && both && errB == nil), both && to != "" && errB != nil:
			return node
		case !both:
			b = a
		case to == "":
			b = -1
		}
		if a > maxBtRepeat || b > maxBtRepeat {
			p.fail("Quantifier in {,} bigger than 65534", p.at+1)
		}
		low, high = a, b
		p.at += end
	default:
		return node
	}
	if node == nil {
		return nil
	}
	p.at++
	lazy, whole := false, false
	if p.at < len(p.src) && p.src[p.at] == '?' {
		lazy = true
		p.at++
	} else if p.at < len(p.src) && p.src[p.at] == '+' {
		whole = true
		p.at++
	}
	if p.at < len(p.src) && strings.IndexByte("*+?", p.src[p.at]) >= 0 {
		p.fail("Nested quantifiers", p.at+1)
	}
	if set != nil {
		return btRepeatSet(set, low, high, lazy, whole)
	}
	repeat := btRepeat(node, low, high, lazy)
	if whole {
		return btAtomic(repeat)
	}
	return repeat
}

func btRepeatSet(set *btSet, low, high int, lazy, whole bool) btNode {
	return func(m *btState, i int, next btNext) bool {
		limit := len(m.s)
		if high >= 0 && high < limit-i {
			limit = i + high
		}
		if lazy {
			for j := i; ; j++ {
				if m.step(); j-i >= low && next(j) {
					return true
				}
				if j >= limit || !set[m.s[j]] {
					return false
				}
			}
		}
		j := i
		for j < limit && set[m.s[j]] {
			j++
		}
		if whole {
			return j-i >= low && next(j)
		}
		for ; j-i >= low; j-- {
			if m.step(); next(j) {
				return true
			}
		}
		return false
	}
}

func btRepeat(node btNode, low, high int, lazy bool) btNode {
	return func(m *btState, i int, next btNext) bool {
		var try func(i, count int) bool
		try = func(i, count int) bool {
			m.step()
			if m.deep++; m.deep > maxBtDepth {
				return false
			}
			defer func() { m.deep-- }()
			more := func() bool {
				return (high < 0 || count < high) && node(m, i, func(j int) bool {
					if j == i && count >= low {
						return false // nothing was read
					}
					return try(j, count+1)
				})
			}
			if count < low {
				return more()
			}
			if lazy {
				return next(i) || more()
			}
			return more() || next(i)
		}
		return try(i, 0)
	}
}

func btAtomic(node btNode) btNode {
	return func(m *btState, i int, next btNext) bool {
		end := -1
		return node(m, i, func(j int) bool { end = j; return true }) && next(end)
	}
}

func (p *btParser) atom() (*btSet, btNode) {
	at := p.at
	c := p.src[p.at]
	p.at++
	switch c {
	case '(':
		return nil, p.group()
	case '[':
		return p.class(), nil
	case '.':
		set := &btSet{}
		for i := range set {
			set[i] = p.dot || i != '\n'
		}
		return set, nil
	case '^':
		if p.lines {
			return nil, func(m *btState, i int, next btNext) bool { return (i == 0 || m.s[i-1] == '\n') && next(i) }
		}
		return nil, func(_ *btState, i int, next btNext) bool { return i == 0 && next(i) }
	case '$':
		if p.lines {
			return nil, func(m *btState, i int, next btNext) bool { return (i == len(m.s) || m.s[i] == '\n') && next(i) }
		}
		return nil, btEnd
	case '*', '+', '?':
		p.fail("Quantifier follows nothing", at+1)
	case '\\':
		return p.escape()
	}
	return p.char(c), nil
}

func btEnd(m *btState, i int, next btNext) bool {
	return (i == len(m.s) || i == len(m.s)-1 && m.s[i] == '\n') && next(i)
}

func (p *btParser) char(c byte) *btSet {
	set := &btSet{}
	set[c] = true
	if p.fold {
		set.foldCase()
	}
	return set
}

func (s *btSet) foldCase() {
	for c := byte('a'); c <= 'z'; c++ {
		both := s[c] || s[c-32]
		s[c], s[c-32] = both, both
	}
}

// btClass returns the set of \d and the like.
func btClass(c byte) *btSet {
	set := &btSet{}
	for i := range set {
		b := byte(i)
		in := false
		switch c | 32 {
		case 'd':
			in = b >= '0' && b <= '9'
		case 'w':
			in = plWord(b)
		case 's':
			in = b == ' ' || b >= 9 && b <= 13
		case 'h':
			in = b == ' ' || b == '\t'
		case 'v':
			in = b >= 10 && b <= 13
		case 'n':
			in = b == '\n'
		}
		set[i] = in != (c < 'a')
	}
	return set
}

// special reads the escapes that stand for one character.
func (p *btParser) special(c byte) (byte, bool) {
	switch c {
	case 'n':
		return '\n', true
	case 't':
		return '\t', true
	case 'r':
		return '\r', true
	case 'f':
		return 12, true
	case 'e':
		return 27, true
	case 'a':
		return 7, true
	case '0':
		n := 0
		for i := 0; i < 2 && p.at < len(p.src) && p.src[p.at] >= '0' && p.src[p.at] <= '7'; i++ {
			n = n*8 + int(p.src[p.at]-'0')
			p.at++
		}
		return byte(n), true
	case 'x':
		digits := ""
		if p.at < len(p.src) && p.src[p.at] == '{' {
			digits, _, _ = strings.Cut(p.src[p.at+1:], "}")
			p.at = min(len(p.src), p.at+len(digits)+2)
		} else {
			for len(digits) < 2 && p.at < len(p.src) && strings.IndexByte("0123456789abcdefABCDEF", p.src[p.at]) >= 0 {
				digits += p.src[p.at : p.at+1]
				p.at++
			}
		}
		n, _ := strconv.ParseUint(cmpOr(digits, "0"), 16, 32)
		return byte(n), true
	}
	return c, !isAlnum(c)
}

func (p *btParser) escape() (*btSet, btNode) {
	if p.at >= len(p.src) {
		p.fail("Trailing \\", p.at)
	}
	c := p.src[p.at]
	p.at++
	switch c {
	case 'd', 'D', 'w', 'W', 's', 'S', 'h', 'H', 'v', 'V', 'N':
		return btClass(c), nil
	case 'b', 'B':
		return nil, func(m *btState, i int, next btNext) bool {
			before, after := i > 0 && plWord(m.s[i-1]), i < len(m.s) && plWord(m.s[i])
			return (before != after) == (c == 'b') && next(i)
		}
	case 'A':
		return nil, func(_ *btState, i int, next btNext) bool { return i == 0 && next(i) }
	case 'z':
		return nil, func(m *btState, i int, next btNext) bool { return i == len(m.s) && next(i) }
	case 'Z':
		return nil, btEnd
	case 'G':
		return nil, func(m *btState, i int, next btNext) bool { return i == m.start && next(i) }
	case 'K':
		return nil, func(m *btState, i int, next btNext) bool {
			before := m.keep
			m.keep = i
			if next(i) {
				return true
			}
			m.keep = before
			return false
		}
	case 'R':
		return nil, func(m *btState, i int, next btNext) bool {
			if strings.HasPrefix(m.s[i:], "\r\n") && next(i+2) {
				return true
			}
			return i < len(m.s) && m.s[i] >= 10 && m.s[i] <= 13 && next(i+1)
		}
	case 'Q':
		text, _, _ := strings.Cut(p.src[p.at:], `\E`)
		p.at = min(len(p.src), p.at+len(text)+2)
		return nil, p.text(text)
	case 'E':
		return nil, func(_ *btState, i int, next btNext) bool { return next(i) }
	case 'k', 'g':
		if p.at < len(p.src) && strings.IndexByte("{<'", p.src[p.at]) >= 0 {
			name, _, _ := strings.Cut(p.src[p.at+1:], map[byte]string{'{': "}", '<': ">", '\'': "'"}[p.src[p.at]])
			p.at = min(len(p.src), p.at+len(name)+2)
			if n, err := strconv.Atoi(name); err == nil {
				if n < 0 {
					n += p.groups + 1
				}
				return nil, p.back(n)
			}
			for i, known := range p.names {
				if known == name {
					return nil, p.back(i)
				}
			}
			p.fail("Reference to nonexistent named group", p.at-1)
		}
		start := p.at
		for p.at < len(p.src) && p.src[p.at] >= '0' && p.src[p.at] <= '9' {
			p.at++
		}
		n, _ := strconv.Atoi(p.src[start:p.at])
		return nil, p.back(n)
	}
	if c >= '1' && c <= '9' {
		start := p.at - 1
		for p.at < len(p.src) && p.src[p.at] >= '0' && p.src[p.at] <= '9' {
			p.at++
		}
		n, _ := strconv.Atoi(p.src[start:p.at])
		return nil, p.back(n)
	}
	b, _ := p.special(c)
	return p.char(b), nil
}

func (p *btParser) text(s string) btNode {
	fold := p.fold
	return func(m *btState, i int, next btNext) bool {
		if i+len(s) > len(m.s) {
			return false
		}
		found := m.s[i : i+len(s)]
		return (found == s || fold && strings.EqualFold(found, s)) && next(i+len(s))
	}
}

func (p *btParser) back(n int) btNode {
	if n < 1 || n > p.groups && n > strings.Count(p.src, "(") {
		p.fail("Reference to nonexistent group", p.at)
	}
	fold := p.fold
	return func(m *btState, i int, next btNext) bool {
		if 2*n+1 >= len(m.caps) || m.caps[2*n] < 0 {
			return false
		}
		s := m.s[m.caps[2*n]:m.caps[2*n+1]]
		if i+len(s) > len(m.s) {
			return false
		}
		found := m.s[i : i+len(s)]
		return (found == s || fold && strings.EqualFold(found, s)) && next(i+len(s))
	}
}

func (p *btParser) close(open int) {
	if p.at >= len(p.src) || p.src[p.at] != ')' {
		p.fail("Unmatched (", open)
	}
	p.at++
}

func (p *btParser) group() btNode {
	open := p.at - 1
	rest := p.src[p.at:]
	capture := func(name string) btNode {
		p.groups++
		n := p.groups
		p.names = append(p.names, name)
		inner := p.alternatives()
		p.close(open)
		return func(m *btState, i int, next btNext) bool {
			from, to := m.caps[2*n], m.caps[2*n+1]
			if inner(m, i, func(j int) bool {
				a, b := m.caps[2*n], m.caps[2*n+1]
				m.caps[2*n], m.caps[2*n+1] = i, j
				if next(j) {
					return true
				}
				m.caps[2*n], m.caps[2*n+1] = a, b
				return false
			}) {
				return true
			}
			m.caps[2*n], m.caps[2*n+1] = from, to
			return false
		}
	}
	if !strings.HasPrefix(rest, "?") {
		return capture("")
	}
	look := func(skip int, ahead, wanted bool) btNode {
		p.at += skip
		inner := p.alternatives()
		p.close(open)
		yes := func(int) bool { return true }
		return func(m *btState, i int, next btNext) bool {
			found := false
			if ahead {
				found = inner(m, i, yes)
			} else {
				for from := i; from >= 0 && !found; from-- {
					m.step()
					found = inner(m, from, func(j int) bool { return j == i })
				}
			}
			return found == wanted && next(i)
		}
	}
	switch {
	case strings.HasPrefix(rest, "?:"):
		p.at += 2
		inner := p.alternatives()
		p.close(open)
		return inner
	case strings.HasPrefix(rest, "?="):
		return look(2, true, true)
	case strings.HasPrefix(rest, "?!"):
		return look(2, true, false)
	case strings.HasPrefix(rest, "?<="):
		return look(3, false, true)
	case strings.HasPrefix(rest, "?<!"):
		return look(3, false, false)
	case strings.HasPrefix(rest, "?>"):
		p.at += 2
		inner := p.alternatives()
		p.close(open)
		return btAtomic(inner)
	case strings.HasPrefix(rest, "?#"):
		_, _, found := strings.Cut(rest, ")")
		if !found {
			p.fail("Sequence (?#... not terminated", len(p.src))
		}
		p.at += strings.IndexByte(rest, ')') + 1
		return nil
	case strings.HasPrefix(rest, "?<"), strings.HasPrefix(rest, "?P<"), strings.HasPrefix(rest, "?'"):
		start := strings.IndexAny(rest, "<'") + 1
		end := strings.IndexAny(rest[start:], ">'")
		if end < 0 {
			p.fail("Sequence (?<... not terminated", len(p.src))
		}
		p.at += start + end + 1
		return capture(rest[start : start+end])
	}
	on := true
	for p.at++; p.at < len(p.src); p.at++ {
		switch c := p.src[p.at]; c {
		case '^':
			p.fold, p.lines, p.dot, p.comment = false, false, false, false
		case '-':
			on = false
		case ')':
			p.at++
			return func(_ *btState, i int, next btNext) bool { return next(i) }
		case ':':
			p.at++
			inner := p.scoped()
			p.close(open)
			return inner
		case 'i', 'm', 's', 'x', 'a', 'u', 'l', 'n', 'p', 'd':
			p.flag(c, on)
		default:
			p.fail("Sequence (?"+string(c)+"...) not recognized", p.at+1)
		}
	}
	p.fail("Sequence (? incomplete", p.at)
	return nil
}

// scoped reads a group with its own flags, which end with it.
func (p *btParser) scoped() btNode {
	return p.alternatives()
}

var btNames = map[string]func(b byte) bool{
	"alpha": isLetter, "digit": func(b byte) bool { return b >= '0' && b <= '9' }, "alnum": isAlnum, "word": plWord,
	"space": func(b byte) bool { return b == ' ' || b >= 9 && b <= 13 }, "blank": func(b byte) bool { return b == ' ' || b == '\t' },
	"upper": func(b byte) bool { return b >= 'A' && b <= 'Z' }, "lower": func(b byte) bool { return b >= 'a' && b <= 'z' },
	"xdigit": func(b byte) bool { return strings.IndexByte("0123456789abcdefABCDEF", b) >= 0 },
	"punct":  func(b byte) bool { return b > 32 && b < 127 && !isAlnum(b) }, "cntrl": func(b byte) bool { return b < 32 || b == 127 },
	"print": func(b byte) bool { return b >= 32 && b < 127 }, "graph": func(b byte) bool { return b > 32 && b < 127 }, "ascii": func(b byte) bool { return b < 128 },
}

func (p *btParser) class() *btSet {
	open := p.at
	set := &btSet{}
	negated := false
	if p.at < len(p.src) && p.src[p.at] == '^' {
		negated = true
		p.at++
	}
	for first := true; ; first = false {
		if p.at >= len(p.src) {
			p.fail("Unmatched [", open)
		}
		c := p.src[p.at]
		p.at++
		if c == ']' && !first {
			break
		}
		single := true
		if c == '[' && p.at < len(p.src) && p.src[p.at] == ':' {
			if end := strings.Index(p.src[p.at:], ":]"); end > 0 {
				name := p.src[p.at+1 : p.at+end]
				inverse := strings.HasPrefix(name, "^")
				in := btNames[strings.TrimPrefix(name, "^")]
				if in == nil {
					p.fail("POSIX class [:"+name+":] unknown", p.at+end+2)
				}
				for i := range set {
					set[i] = set[i] || in(byte(i)) != inverse
				}
				p.at += end + 2
				continue
			}
		}
		if c == '\\' && p.at < len(p.src) {
			c = p.src[p.at]
			p.at++
			if strings.IndexByte("dDwWsShHvV", c) >= 0 {
				for i, in := range btClass(c) {
					set[i] = set[i] || in
				}
				single = false
			} else if c == 'b' {
				c = 8
			} else {
				c, _ = p.special(c)
			}
		}
		if !single {
			continue
		}
		last := c
		if p.at+1 < len(p.src) && p.src[p.at] == '-' && p.src[p.at+1] != ']' {
			start := p.at
			p.at++
			last = p.src[p.at]
			p.at++
			if last == '\\' && p.at < len(p.src) {
				last = p.src[p.at]
				p.at++
				if strings.IndexByte("dDwWsS", last) >= 0 {
					p.at, last = start, c
				} else {
					last, _ = p.special(last)
				}
			}
			if last < c {
				p.fail("Invalid [] range \""+p.src[start-1:p.at]+"\"", p.at)
			}
		}
		for i := int(c); i <= int(last); i++ {
			set[i] = true
		}
	}
	if p.fold {
		set.foldCase()
	}
	if negated {
		for i := range set {
			set[i] = !set[i]
		}
	}
	return set
}

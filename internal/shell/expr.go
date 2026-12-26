package shell

import (
	"errors"
	"math/big"
	"regexp"
	"strings"
)

// expr evaluates its arguments, one per operand and operator.
func expr(c *call) int {
	if len(c.args) == 1 {
		c.fail("missing operand\nTry 'expr --help' for more information.")
		return 2
	}
	p := &exprParser{args: c.args[1:], last: "expr"}
	if p.args[0] == "--" && len(p.args) > 1 {
		p.args = p.args[1:]
	}
	value := p.binary(0)
	if p.err == nil && len(p.args) > 0 {
		p.err = errors.New("syntax error: unexpected argument ‘" + p.args[0] + "’")
	}
	if p.err != nil {
		c.fail("%s", p.err)
		return 2
	}
	c.printf("%s\n", value)
	return boolStatus(!exprNull(value))
}

type exprParser struct {
	args  []string
	last  string
	err   error
	depth int
}

func exprNull(s string) bool {
	digits := strings.TrimPrefix(s, "-")
	return digits == "" && s == "" || digits != "" && strings.Trim(digits, "0") == ""
}

var exprLevels = [][]string{{"|"}, {"&"}, {"<", "<=", "=", "==", "!=", ">=", ">"}, {"+", "-"}, {"*", "/", "%"}, {":"}}

func (p *exprParser) fail(text string) string {
	if p.err == nil {
		p.err = errors.New(text)
	}
	return ""
}

func (p *exprParser) take(words ...string) (string, bool) {
	if len(p.args) > 0 && p.err == nil {
		for _, word := range words {
			if p.args[0] == word {
				p.next()
				return word, true
			}
		}
	}
	return "", false
}

func (p *exprParser) next() string {
	if len(p.args) == 0 {
		return p.fail("syntax error: missing argument after ‘" + p.last + "’")
	}
	p.last, p.args = p.args[0], p.args[1:]
	return p.last
}

func (p *exprParser) binary(level int) string {
	if level == len(exprLevels) {
		return p.primary()
	}
	left := p.binary(level + 1)
	for {
		op, ok := p.take(exprLevels[level]...)
		if !ok {
			return left
		}
		right := p.binary(level + 1)
		if p.err != nil {
			return ""
		}
		left = p.apply(op, left, right)
	}
}

func exprInteger(s string) (*big.Int, bool) {
	if len(s) > 1000 || strings.HasPrefix(s, "+") || strings.Contains(s, "_") {
		return nil, false
	}
	return new(big.Int).SetString(s, 10)
}

func (p *exprParser) apply(op, a, b string) string {
	truth := func(ok bool) string { return itoa(boolInt(ok)) }
	switch op {
	case "|":
		if !exprNull(a) {
			return a
		}
		if exprNull(b) {
			return "0"
		}
		return b
	case "&":
		if exprNull(a) || exprNull(b) {
			return "0"
		}
		return a
	case ":":
		return p.match(a, b)
	}
	x, ok1 := exprInteger(a)
	y, ok2 := exprInteger(b)
	if op == "+" || op == "-" || op == "*" || op == "/" || op == "%" {
		if !ok1 || !ok2 {
			return p.fail("non-integer argument")
		}
		result := new(big.Int)
		switch op {
		case "+":
			return result.Add(x, y).String()
		case "-":
			return result.Sub(x, y).String()
		case "*":
			return result.Mul(x, y).String()
		}
		if y.Sign() == 0 {
			return p.fail("division by zero")
		}
		if op == "/" {
			return result.Quo(x, y).String()
		}
		return result.Rem(x, y).String()
	}
	order := strings.Compare(a, b)
	if ok1 && ok2 {
		order = x.Cmp(y)
	}
	switch op {
	case "<":
		return truth(order < 0)
	case "<=":
		return truth(order <= 0)
	case ">":
		return truth(order > 0)
	case ">=":
		return truth(order >= 0)
	case "!=":
		return truth(order != 0)
	}
	return truth(order == 0)
}

func (p *exprParser) match(s, pattern string) string {
	rx, err := regexp.Compile("^(?:" + basicRegexp(strings.TrimPrefix(pattern, "^")) + ")")
	if err != nil {
		return p.fail("Invalid regular expression")
	}
	rx.Longest()
	groups := rx.FindStringSubmatch(s)
	switch {
	case len(groups) > 1 || groups == nil && rx.NumSubexp() > 0:
		if groups == nil {
			return ""
		}
		return groups[1]
	case groups == nil:
		return "0"
	}
	return itoa(len([]rune(groups[0])))
}

func (p *exprParser) primary() string {
	if p.depth++; p.depth > maxDepth {
		return p.fail("syntax error")
	}
	defer func() { p.depth-- }()
	if _, ok := p.take("("); ok {
		value := p.binary(0)
		if _, ok := p.take(")"); !ok {
			if len(p.args) == 0 {
				return p.fail("syntax error: expecting ')' after ‘" + p.last + "’")
			}
			return p.fail("syntax error: expecting ')' instead of ‘" + p.args[0] + "’")
		}
		return value
	}
	if _, ok := p.take(")"); ok {
		return p.fail("syntax error: unexpected ')'")
	}
	if len(p.args) > 1 {
		switch p.args[0] {
		case "+":
			p.next()
			return p.next()
		case "length":
			p.next()
			return itoa(len([]rune(p.binary(len(exprLevels)))))
		case "match":
			p.next()
			s := p.binary(len(exprLevels))
			return p.match(s, p.binary(len(exprLevels)))
		case "index":
			p.next()
			s := []rune(p.binary(len(exprLevels)))
			return itoa(strings.IndexAny(string(s), p.binary(len(exprLevels))) + 1)
		case "substr":
			p.next()
			s := []rune(p.binary(len(exprLevels)))
			from, ok1 := exprInteger(p.binary(len(exprLevels)))
			count, ok2 := exprInteger(p.binary(len(exprLevels)))
			if !ok1 || !ok2 || !from.IsInt64() || !count.IsInt64() || from.Int64() < 1 || count.Int64() < 1 || from.Int64() > int64(len(s)) {
				return ""
			}
			start := int(from.Int64()) - 1
			return string(s[start:min(int64(len(s)), int64(start)+min(count.Int64(), 1<<30))])
		}
	}
	return p.next()
}

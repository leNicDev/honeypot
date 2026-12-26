package shell

import (
	"errors"
	"fmt"
	"io"
	"math"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

// printf, echo and the format of dates.

type escapeStyle int

const (
	echoEscapes   escapeStyle = iota // octal numbers need a 0 first
	stringEscapes                    // %b: both, and \c
	formatEscapes                    // octal numbers without a 0, no \c
	dashEscapes                      // echo of dash
)

// unescapeEcho handles the backslash sequences of "echo -e". It reports true
// if the text ended with \c.
func unescapeEcho(s string) (string, bool) { return unescapeText(s, echoEscapes) }

func unescapeText(s string, style escapeStyle) (string, bool) {
	if strings.IndexByte(s, '\\') < 0 {
		return s, false
	}
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] != '\\' || i+1 == len(s) {
			b.WriteByte(s[i])
			continue
		}
		i++
		number := func(start, base, digits int) (int64, bool) {
			end := start
			for end < len(s) && end-start < digits && isDigit(s[end], base) {
				end++
			}
			n, err := strconv.ParseInt(s[start:end], base, 64)
			if err != nil {
				return 0, false
			}
			i = end - 1
			return n, true
		}
		switch ch := s[i]; ch {
		case 'n':
			b.WriteByte('\n')
		case 't':
			b.WriteByte('\t')
		case 'r':
			b.WriteByte('\r')
		case 'a':
			b.WriteByte(7)
		case 'b':
			b.WriteByte(8)
		case 'e', 'E':
			b.WriteByte(27)
		case 'f':
			b.WriteByte(12)
		case 'v':
			b.WriteByte(11)
		case '\\':
			b.WriteByte('\\')
		case '"', '\'', '?':
			if style == echoEscapes || style == stringEscapes && ch == '?' {
				b.WriteByte('\\')
			}
			b.WriteByte(ch)
		case 'c':
			if style != formatEscapes {
				return b.String(), true
			}
			b.WriteString(`\c`)
		case 'x':
			if style == dashEscapes {
				b.WriteString(`\x`)
			} else if n, ok := number(i+1, 16, 2); ok {
				b.WriteByte(byte(n))
			} else {
				b.WriteString(`\x`)
			}
		case '0', '1', '2', '3', '4', '5', '6', '7':
			switch {
			case ch == '0' && style != formatEscapes:
				n, _ := number(i+1, 8, 3)
				b.WriteByte(byte(n))
			case style != echoEscapes:
				n, _ := number(i, 8, 3)
				b.WriteByte(byte(n))
			default:
				b.WriteByte('\\')
				b.WriteByte(ch)
			}
		case 'u', 'U':
			if style == dashEscapes {
				b.WriteByte('\\')
				b.WriteByte(ch)
			} else if n, ok := number(i+1, 16, map[byte]int{'u': 4, 'U': 8}[ch]); ok {
				b.WriteRune(rune(min(n, utf8.MaxRune+1)))
			} else {
				b.WriteByte('\\')
				b.WriteByte(ch)
			}
		default:
			b.WriteByte('\\')
			b.WriteByte(ch)
		}
	}
	return b.String(), false
}

func isDigit(c byte, base int) bool {
	switch {
	case c >= '0' && c <= '9':
		return int(c-'0') < base
	case c >= 'a' && c <= 'f', c >= 'A' && c <= 'F':
		return base == 16
	}
	return false
}

// escape quotes a word with backslashes, like "printf %q".
func escape(s string) string {
	if s == "" {
		return "''"
	}
	if strings.ContainsFunc(s, func(r rune) bool { return r < ' ' || r == 127 || r == utf8.RuneError }) {
		var b strings.Builder
		b.WriteString("$'")
		for i := range len(s) {
			switch ch := s[i]; {
			case ch == '\'' || ch == '\\':
				b.WriteByte('\\')
				b.WriteByte(ch)
			case strings.IndexByte("\a\b\x1b\f\n\r\t\v", ch) >= 0:
				b.WriteByte('\\')
				b.WriteByte("abEfnrtv"[strings.IndexByte("\a\b\x1b\f\n\r\t\v", ch)])
			case ch < ' ' || ch == 127:
				fmt.Fprintf(&b, `\%03o`, ch)
			default:
				b.WriteByte(ch)
			}
		}
		return b.String() + "'"
	}
	var b strings.Builder
	for i := range len(s) {
		if ch := s[i]; strings.IndexByte(" !\"$&'()*,;<>?[\\]^`{|}", ch) >= 0 || i == 0 && (ch == '#' || ch == '~') {
			b.WriteByte('\\')
		}
		b.WriteByte(s[i])
	}
	return b.String()
}

// verb is a conversion of a printf format.
type verb struct {
	flags        string
	width, prec  int
	hasPrec      bool
	conversion   byte
	timeFormat   string
	stars        int // arguments that width and precision take
	length, text string
}

var errNoConversion = errors.New("no conversion")

// parseVerb reads what follows a percent sign.
func parseVerb(s string, star func() int) (verb, int, error) {
	v := verb{}
	i := 0
	for i < len(s) && strings.IndexByte("-+ #0'", s[i]) >= 0 {
		v.flags += s[i : i+1]
		i++
	}
	number := func() int {
		if i < len(s) && s[i] == '*' {
			i++
			return star()
		}
		n := 0
		for ; i < len(s) && isDigit(s[i], 10); i++ {
			n = min(n*10+int(s[i]-'0'), 1<<20)
		}
		return n
	}
	if v.width = number(); v.width < 0 {
		v.flags, v.width = v.flags+"-", -v.width
	}
	if i < len(s) && s[i] == '.' {
		i++
		v.prec = number()
		v.hasPrec = v.prec >= 0
	}
	if i < len(s) && s[i] == '(' {
		if end := strings.Index(s[i:], ")T"); end > 0 {
			v.timeFormat, v.conversion = s[i+1:i+end], 'T'
			return v, i + end + 2, nil
		}
	}
	for i < len(s) && strings.IndexByte("hlLjzt", s[i]) >= 0 {
		i++
	}
	if i == len(s) {
		return v, i, errNoConversion
	}
	v.conversion = s[i]
	return v, i + 1, nil
}

func (v verb) spec(flags string) string {
	spec := "%"
	for _, f := range v.flags {
		if strings.ContainsRune(flags, f) && !strings.ContainsRune(spec, f) {
			spec += string(f)
		}
	}
	if v.width > 0 {
		spec += itoa(min(v.width, maxValue))
	}
	return spec
}

func (v verb) string(s string) string {
	if v.hasPrec && v.prec < len(s) {
		s = s[:v.prec]
	}
	if pad := min(v.width, maxValue) - len(s); pad > 0 {
		if strings.Contains(v.flags, "-") {
			return s + strings.Repeat(" ", pad)
		}
		return strings.Repeat(" ", pad) + s
	}
	return s
}

func (v verb) integer(n int64) string {
	spec := v.spec("-+ #0")
	if v.hasPrec {
		spec = v.spec("-+ #") + "." + itoa(min(v.prec, maxValue))
	}
	switch v.conversion {
	case 'd', 'i':
		return fmt.Sprintf(strings.ReplaceAll(spec, "#", "")+"d", n)
	case 'u':
		return fmt.Sprintf(strings.NewReplacer("#", "", "+", "", " ", "").Replace(spec)+"d", uint64(n))
	}
	spec = strings.NewReplacer("+", "", " ", "").Replace(spec)
	if n == 0 {
		spec = strings.ReplaceAll(spec, "#", "")
	}
	return fmt.Sprintf(spec+string(v.conversion), uint64(n))
}

func (v verb) float(f float64) string {
	prec := 6
	if v.hasPrec {
		prec = min(v.prec, 1000)
	}
	conversion := v.conversion
	if math.IsInf(f, 0) || math.IsNaN(f) {
		text := strings.ToLower(strings.TrimPrefix(strconv.FormatFloat(f, 'f', -1, 64), "+"))
		return verb{flags: v.flags, width: v.width}.string(text)
	}
	switch conversion {
	case 'a', 'A':
		text := strconv.FormatFloat(f, 'x', -1, 64)
		return verb{flags: v.flags, width: v.width}.string(strings.Replace(strings.Replace(text, "p+0", "p+", 1), "p-0", "p-", 1))
	case 'F':
		conversion = 'f'
	case 'g', 'G':
		prec = max(prec, 1)
	}
	return fmt.Sprintf(v.spec("-+ #0")+"."+itoa(prec)+string(conversion), f)
}

func echo(c *call) int {
	args := c.args[1:]
	newline, escapes := true, false
	for len(args) > 0 && len(args[0]) > 1 && args[0][0] == '-' && strings.Trim(args[0][1:], "neE") == "" && !(c.posix() && c.file == "" && args[0] != "-n") {
		for _, flag := range args[0][1:] {
			switch flag {
			case 'n':
				newline = false
			case 'e':
				escapes = true
			case 'E':
				escapes = false
			}
		}
		args = args[1:]
	}
	text := strings.Join(args, " ")
	if escapes || c.shopts["xpg_echo"] || c.posix() && c.file == "" {
		var stop bool
		if text, stop = unescapeEcho(text); stop {
			newline = false
		}
	}
	if newline {
		text += "\n"
	}
	if _, err := io.WriteString(c.out, text); err != nil && !errors.Is(err, io.ErrClosedPipe) {
		if c.file == "" {
			c.errorf("echo: write error: %s", err)
		} else {
			c.fail("write error: %s", err)
		}
		return 1
	}
	return 0
}

func printf(c *call) int {
	args := c.args[1:]
	if len(args) > 1 && args[0] == "-v" && c.file == "" {
		var value buffer
		out := c.out
		c.out = &value
		status := printf(&call{Shell: c.Shell, args: append([]string{"printf"}, args[2:]...)})
		c.out = out
		c.setString(args[1], string(value.bytes()))
		return status
	}
	if len(args) > 0 && args[0] == "--" {
		args = args[1:]
	}
	if len(args) == 0 {
		if c.file != "" {
			return c.fail("missing operand\nTry '%s --help' for more information.", cmpOr(c.called, "printf"))
		}
		if c.dash {
			return c.dashFail("usage: printf format [arg ...]")
		}
		c.printfErr("printf: usage: printf [-v var] format [arguments]\n")
		return 2
	}
	return c.format(args[0], args[1:])
}

// format writes the arguments of printf, reusing the format until all are used.
func (c *call) format(format string, args []string) int {
	builtin, status := c.file == "", 0
	var b strings.Builder
	defer func() { io.WriteString(c.out, b.String()) }()
	problem := func(text, program string, a ...any) {
		status = 1
		io.WriteString(c.out, b.String()) // in the right order on a terminal
		b.Reset()
		if builtin && c.dash {
			c.dashSay("printf: %s", fmt.Sprintf(strings.NewReplacer("‘", "", "’", "", "expected a numeric value", "expected numeric value", "value not completely converted", "not completely converted", "invalid conversion specification", "invalid directive").Replace(program), a...))
		} else if builtin {
			c.errorf("printf: %s", fmt.Sprintf(text, a...))
		} else {
			c.fail("%s", fmt.Sprintf(program, a...))
		}
	}
	next := func() (string, bool) {
		if len(args) == 0 {
			return "", false
		}
		arg := args[0]
		args = args[1:]
		return arg, true
	}
	integer := func() int64 {
		arg, ok := next()
		if !ok {
			return 0
		}
		if arg != "" && (arg[0] == '\'' || arg[0] == '"') {
			r, _ := utf8.DecodeRuneInString(arg[1:])
			if len(arg) == 1 {
				r = 0
			}
			return int64(r)
		}
		text := strings.TrimLeft(arg, " \t\n")
		negative := strings.HasPrefix(text, "-")
		digits := strings.TrimLeft(text, "+-")
		base := 10
		if len(digits) > 1 && digits[0] == '0' {
			if base = 8; digits[1] == 'x' || digits[1] == 'X' {
				base, digits = 16, digits[2:]
			}
		}
		end := 0
		for end < len(digits) && isDigit(digits[end], base) {
			end++
		}
		if end < len(digits) || end == 0 {
			if end == 0 {
				problem("%s: invalid number", "‘%s’: expected a numeric value", arg)
			} else {
				problem("%s: invalid number", "‘%s’: value not completely converted", arg)
			}
		}
		n, err := strconv.ParseUint(cmpOr(digits[:end], "0"), base, 64)
		if err != nil || negative && n > 1<<63 {
			problem("warning: %s: Numerical result out of range", "‘%s’: Numerical result out of range", arg)
			if status = 0; negative {
				return math.MinInt64
			}
			return math.MaxInt64
		}
		if negative {
			return -int64(n)
		}
		return int64(n)
	}
	float := func() float64 {
		arg, ok := next()
		if !ok {
			return 0
		}
		text := strings.TrimSpace(arg)
		for end := len(text); end > 0; end-- {
			if f, err := strconv.ParseFloat(text[:end], 64); err == nil || errors.Is(err, strconv.ErrRange) {
				if end < len(text) {
					break
				}
				return f
			}
		}
		if text != "" || arg == "" {
			problem("%s: invalid number", "‘%s’: expected a numeric value", arg)
		}
		return leadingFloat(text)
	}
	for {
		before := len(args)
		for i := 0; i < len(format); {
			if b.Len() > maxValue {
				if !c.alive() {
					return status
				}
				io.WriteString(c.out, b.String())
				b.Reset()
			}
			if format[i] == '\\' {
				end := i + 2
				for end < len(format) && format[end] != '\\' && format[end] != '%' && end < i+10 {
					end++
				}
				end = min(end, len(format))
				text, _ := unescapeText(format[i:end], formatEscapes)
				if builtin && c.dash && strings.HasPrefix(format[i:], `\x`) {
					text = format[i:end]
				}
				b.WriteString(text)
				i = end
				continue
			}
			if format[i] != '%' {
				b.WriteByte(format[i])
				i++
				continue
			}
			if strings.HasPrefix(format[i:], "%%") {
				b.WriteByte('%')
				i += 2
				continue
			}
			v, n, err := parseVerb(format[i+1:], func() int { return int(max(-1<<20, min(1<<20, integer()))) })
			whole := format[i : i+1+n]
			if builtin && c.dash {
				whole = strings.TrimSuffix(whole, `\`)
			}
			i += 1 + n
			switch {
			case err != nil:
				problem("`%c': missing format character", "%s: invalid conversion specification", map[bool]any{true: rune(whole[len(whole)-1]), false: whole}[builtin && !c.dash])
				return status
			case v.conversion == 'T':
				arg, ok := next()
				at := time.Now()
				if seconds, err := strconv.ParseInt(arg, 10, 64); ok && err == nil && seconds == -2 {
					at = c.began
				} else if ok && err == nil && seconds != -1 {
					at = time.Unix(seconds, 0)
				} else if ok && err != nil {
					problem("%s: invalid number", "%s", arg)
					at = time.Unix(0, 0)
				}
				b.WriteString(v.string(strftime(cmpOr(v.timeFormat, "%X"), at.UTC())))
			case strings.IndexByte("diouxX", v.conversion) >= 0:
				b.WriteString(v.integer(integer()))
			case strings.IndexByte("fFeEgGaA", v.conversion) >= 0:
				b.WriteString(v.float(float()))
			case v.conversion == 's':
				arg, _ := next()
				b.WriteString(v.string(arg))
			case v.conversion == 'c':
				arg, _ := next()
				b.WriteString(verb{flags: v.flags, width: v.width}.string((arg + "\x00")[:1]))
			case v.conversion == 'b':
				arg, _ := next()
				text, stop := unescapeText(arg, stringEscapes)
				b.WriteString(v.string(text))
				if stop {
					return status
				}
			case v.conversion == 'q' && !(builtin && c.dash):
				arg, _ := next()
				if builtin {
					arg = escape(arg)
				} else {
					arg = quote(arg)
				}
				b.WriteString(v.string(arg))
			case v.conversion == 'Q' && builtin:
				arg, _ := next()
				if v.hasPrec {
					arg = arg[:min(len(arg), v.prec)]
				}
				b.WriteString(verb{flags: v.flags, width: v.width}.string(escape(arg)))
			case v.conversion == 'n' && builtin:
				next()
			default:
				if status = 1; c.dash && builtin {
					defer func() { c.dashStatus = 2 }()
				}
				problem("`%c': invalid format character", "%s: invalid conversion specification", map[bool]any{true: rune(v.conversion), false: whole}[builtin && !c.dash])
				return status
			}
		}
		if len(args) == 0 {
			return status
		}
		if len(args) == before {
			if !builtin {
				c.printfErr("%s: warning: ignoring excess arguments, starting with ‘%s’\n", cmpOr(c.called, c.args[0]), args[0])
			}
			return status
		}
	}
}

// strftime formats a time like the C function, with the additions of date.
func strftime(format string, t time.Time) string {
	var b strings.Builder
	year, week := t.ISOWeek()
	layouts := map[byte]string{
		'Y': "2006", 'm': "01", 'd': "02", 'H': "15", 'M': "04", 'S': "05", 'y': "06", 'b': "Jan", 'h': "Jan", 'B': "January", 'a': "Mon", 'A': "Monday",
		'F': "2006-01-02", 'T': "15:04:05", 'R': "15:04", 'D': "01/02/06", 'Z': "MST", 'z': "-0700", 'e': "_2", 'I': "03", 'p': "PM", 'j': "002",
		'c': "Mon Jan _2 15:04:05 2006", 'x': "01/02/06", 'X': "15:04:05", 'r': "03:04:05 PM", 'P': "pm",
	}
	for i := 0; i < len(format); i++ {
		if format[i] != '%' || i+1 == len(format) {
			b.WriteByte(format[i])
			continue
		}
		start := i
		i++
		flags, width := "", 0
		for i < len(format)-1 && strings.IndexByte("-_0^#", format[i]) >= 0 {
			flags += format[i : i+1]
			i++
		}
		for ; i < len(format)-1 && isDigit(format[i], 10); i++ {
			width = min(width*10+int(format[i]-'0'), 1000)
		}
		colons := 0
		for ; i < len(format)-1 && format[i] == ':'; i++ {
			colons++
		}
		if i < len(format)-1 && (format[i] == 'E' || format[i] == 'O') {
			i++
		}
		text, numeric := "", true
		switch ch := format[i]; ch {
		case '%':
			text, numeric = "%", false
		case 'n':
			text, numeric = "\n", false
		case 't':
			text, numeric = "\t", false
		case 's':
			text = strconv.FormatInt(t.Unix(), 10)
		case 'N':
			text = fmt.Sprintf("%09d", t.Nanosecond())
			if width > 0 && width < 9 {
				text = text[:width]
			}
		case 'k':
			text = fmt.Sprintf("%2d", t.Hour())
		case 'l':
			text = fmt.Sprintf("%2d", (t.Hour()+11)%12+1)
		case 'C':
			text = fmt.Sprintf("%02d", t.Year()/100)
		case 'g':
			text = fmt.Sprintf("%02d", year%100)
		case 'G':
			text = itoa(year)
		case 'V':
			text = fmt.Sprintf("%02d", week)
		case 'u':
			text = itoa((int(t.Weekday())+6)%7 + 1)
		case 'w':
			text = itoa(int(t.Weekday()))
		case 'U':
			text = fmt.Sprintf("%02d", (t.YearDay()+6-int(t.Weekday()))/7)
		case 'W':
			text = fmt.Sprintf("%02d", (t.YearDay()+6-(int(t.Weekday())+6)%7)/7)
		case 'q':
			text = itoa((int(t.Month())-1)/3 + 1)
		case 'z':
			text = t.Format([]string{"-0700", "-07:00", "-07:00:00", "-07"}[min(colons, 3)])
		default:
			layout, ok := layouts[ch]
			if !ok {
				b.WriteString(format[start : i+1])
				continue
			}
			numeric = strings.IndexByte("YmdHMSyeIj", ch) >= 0
			text = t.Format(layout)
		}
		for _, flag := range flags {
			switch flag {
			case '-':
				if text = strings.TrimLeft(text, "0 "); text == "" {
					text = "0"
				}
			case '_':
				if trimmed := strings.TrimLeft(text[:max(0, len(text)-1)], "0") + text[max(0, len(text)-1):]; numeric {
					text = strings.Repeat(" ", len(text)-len(trimmed)) + trimmed
				}
			case '0':
				text = strings.ReplaceAll(text, " ", "0")
			case '^':
				text = strings.ToUpper(text)
			case '#':
				if upper := strings.ToUpper(text); upper == text {
					text = strings.ToLower(text)
				} else {
					text = upper
				}
			}
		}
		if pad := width - len(text); pad > 0 {
			with := " "
			if numeric && !strings.Contains(flags, "_") {
				with = "0"
			}
			text = strings.Repeat(with, pad) + text
		}
		b.WriteString(text)
		if b.Len() > maxValue {
			break
		}
	}
	return b.String()
}

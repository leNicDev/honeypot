package shell

import (
	"bufio"
	"fmt"
	"io"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"honeypot/internal/vfs"
)

// patternProblem says what is wrong with a pattern in the words of grep.
func patternProblem(pat string, extended bool) string {
	depth := 0
	for i := 0; i < len(pat); i++ {
		ch := pat[i]
		special := extended
		if ch == '\\' {
			if i+1 == len(pat) {
				return "Trailing backslash"
			}
			i++
			ch, special = pat[i], !extended
		} else if ch == '[' {
			end := i + 1
			if end < len(pat) && pat[end] == '^' {
				end++
			}
			if end < len(pat) && pat[end] == ']' {
				end++
			}
			for end < len(pat) && pat[end] != ']' {
				if pat[end] == '[' && end+1 < len(pat) && strings.IndexByte(":.=", pat[end+1]) >= 0 {
					if close := strings.Index(pat[end+2:], pat[end+1:end+2]+"]"); close >= 0 {
						class := pat[end+2 : end+2+close]
						if pat[end+1] == ':' && !slices.Contains(strings.Fields("alpha digit alnum upper lower space blank punct print graph cntrl xdigit"), class) {
							return "Invalid character class name"
						}
						end += close + 3
					}
				}
				if end+2 < len(pat) && pat[end+1] == '-' && pat[end+2] != ']' && pat[end+2] < pat[end] && pat[end] != ']' {
					return "Invalid range end"
				}
				end++
			}
			if end >= len(pat) {
				return "Unmatched [, [^, [:, [., or [="
			}
			if set := pat[i+1 : end]; len(set) > 2 && set[0] == ':' && set[len(set)-1] == ':' {
				return "character class syntax is [[:space:]], not [:space:]"
			}
			i = end
			continue
		}
		if !special {
			continue
		}
		switch ch {
		case '(':
			depth++
		case ')':
			if depth--; depth < 0 {
				if extended {
					return "Unmatched ) or \\)"
				}
				return "Unmatched ) or \\)"
			}
		case '{':
			text, _, closed := strings.Cut(pat[i+1:], map[bool]string{true: "}", false: `\}`}[extended])
			if !closed {
				if extended {
					continue
				}
				return "Unmatched \\{"
			}
			low, high, ranged := strings.Cut(text, ",")
			from, err1 := strconv.Atoi(cmpOr(low, "0"))
			to, err2 := strconv.Atoi(cmpOr(high, "32767"))
			switch {
			case err1 != nil || err2 != nil:
				if !extended {
					return `Invalid content of \{\}`
				}
			case ranged && from > to:
				return `Invalid content of \{\}`
			case from > 32767 || to > 32767:
				return "Regular expression too big"
			}
		}
	}
	if depth > 0 {
		return "Unmatched ( or \\("
	}
	return ""
}

// extendedRegexp writes an extended regular expression for Go, which is
// stricter about operators without an operand. It returns those as well.
func extendedRegexp(pat string) (string, []byte) {
	var b strings.Builder
	var stray []byte
	start := true
	for i := 0; i < len(pat); i++ {
		ch := pat[i]
		switch {
		case ch == '\\' && i+1 < len(pat):
			b.WriteString(pat[i : i+2])
			i++
		case ch == '[':
			end := i + 1
			if end < len(pat) && pat[end] == '^' {
				end++
			}
			if end < len(pat) && pat[end] == ']' {
				end++
			}
			for end < len(pat) && pat[end] != ']' {
				if pat[end] == '[' && end+1 < len(pat) && pat[end+1] == ':' {
					if at := strings.Index(pat[end:], ":]"); at > 0 {
						end += at + 1
					}
				}
				end++
			}
			end = min(end+1, len(pat))
			b.WriteString(strings.ReplaceAll(pat[i:end], `\`, `\\`))
			i = end - 1
		case ch == '*' || ch == '+' || ch == '?':
			if start {
				stray = append(stray, ch)
				continue
			}
			for i+1 < len(pat) && strings.IndexByte("*+?", pat[i+1]) >= 0 {
				i++
				ch = '*'
			}
			b.WriteByte(ch)
		case ch == '{':
			bounds := repeatPattern.FindString(pat[i:])
			switch {
			case start || bounds == "":
				b.WriteString(`\{`)
			case bounds[1] == ',':
				b.WriteString("{0" + bounds[1:])
				i += len(bounds) - 1
			default:
				b.WriteString(bounds)
				i += len(bounds) - 1
			}
		default:
			b.WriteByte(ch)
			if ch == '(' || ch == '|' || ch == '^' {
				start = true
				continue
			}
		}
		start = false
	}
	return b.String(), stray
}

// strayEscape finds letters that need no backslash.
var strayEscape = regexp.MustCompile(`\\[A-Za-z\\]`)

var repeatPattern = regexp.MustCompile(`^\{([0-9]+(,[0-9]*)?|,[0-9]+)\}`)

func grep(c *call) int {
	opts, args, ok := c.options("EFGPivclLnbqosrRwxhHTZUae:f:m:A:B:C:IzyD:d:u0123456789", "extended-regexp=E fixed-strings=F basic-regexp=G perl-regexp=P ignore-case=i invert-match=v count=c files-with-matches=l files-without-match=L line-number=n byte-offset=b quiet=q silent=q only-matching=o no-messages=s recursive=r dereference-recursive=R word-regexp=w line-regexp=x no-filename=h with-filename=H initial-tab=T null=Z text=a regexp=e file=f max-count=m after-context=A before-context=B context=C color=K colour=K null-data=z include=+: exclude=-: exclude-dir=/: binary-files=& directories=d no-ignore-case=y line-buffered=u label=@:")
	if !ok {
		return 2
	}
	usage := func() int {
		c.printfErr("Usage: grep [OPTION]... PATTERNS [FILE]...\nTry 'grep --help' for more information.\n")
		return 2
	}
	var patterns []string
	repeated := map[string][]string{}
	for i, arg := range c.args[1:] { // these may come more than once
		if arg == "--" {
			break
		}
		for _, name := range []string{"--include", "--exclude", "--exclude-dir", "--regexp"} {
			if value, ok := strings.CutPrefix(arg, name+"="); ok {
				repeated[name] = append(repeated[name], value)
			}
		}
		if arg == "-e" && i+2 < len(c.args) {
			repeated["--regexp"] = append(repeated["--regexp"], c.args[i+2])
		} else if value, ok := strings.CutPrefix(arg, "-e"); ok && value != "" {
			repeated["--regexp"] = append(repeated["--regexp"], value)
		}
	}
	if opts.has('e') {
		if patterns = repeated["--regexp"]; len(patterns) == 0 {
			patterns = []string{opts['e']}
		}
	}
	if opts.has('f') {
		text, err := c.readFile(opts['f'])
		if opts['f'] == "-" {
			data, _ := io.ReadAll(io.LimitReader(c.in, maxText))
			text, err = string(data), nil
		}
		if err != nil {
			c.fail("%s: %s", opts['f'], err)
			return 2
		}
		if text != "" {
			patterns = append(patterns, strings.TrimSuffix(text, "\n"))
		}
	}
	if !opts.has('e') && !opts.has('f') {
		if len(args) == 0 {
			return usage()
		}
		patterns, args = []string{args[0]}, args[1:]
	}
	fixed, extended := opts.has('F') || c.args[0] == "fgrep", opts.has('E') || c.args[0] == "egrep"
	var alternatives []string
	if len(patterns) > 0 {
		for line := range strings.SplitSeq(strings.Join(patterns, "\n"), "\n") {
			switch {
			case fixed:
				line = regexp.QuoteMeta(line)
			case opts.has('P'):
				line, _ = perlPattern(line)
			case !extended:
				line = basicRegexp(line)
			default:
				var stray []byte
				if line, stray = extendedRegexp(line); len(stray) > 0 {
					c.printfErr("grep: warning: %c at start of expression\n", stray[0])
				}
			}
			if !fixed && !opts.has('P') {
				line = strayEscape.ReplaceAllStringFunc(line, func(s string) string {
					if strings.IndexByte(`wWsSbB\`, s[1]) >= 0 {
						return s
					}
					return s[1:]
				})
			}
			alternatives = append(alternatives, "(?:"+strings.NewReplacer(`\<`, `\b`, `\>`, `\b`).Replace(line)+")")
		}
	}
	expr := "(?:" + strings.Join(alternatives, "|") + ")"
	if opts.has('x') {
		expr = "^" + expr + "$"
	} else if opts.has('w') {
		expr = `(?:^|\W)(?P<shown>` + expr + `)(?:\W|$)`
	}
	if (opts.has('i') || opts.has('y')) && !strings.HasPrefix(expr, "(?i)") {
		expr = "(?i)" + expr
	}
	if len(alternatives) == 0 {
		expr = `[^\s\S]`
	}
	if !fixed && !opts.has('P') {
		if problem := patternProblem(strings.Join(patterns, "\n"), extended); problem != "" {
			c.fail("%s", problem)
			return 2
		}
	}
	rx, err := regexp.Compile(expr)
	if err != nil {
		message := "Unmatched ( or \\("
		switch text := err.Error(); {
		case strings.Contains(text, "missing closing ]"):
			message = "Unmatched [, [^, [:, [., or [="
			if opts.has('P') {
				message = "missing terminating ] for character class"
			}
		case strings.Contains(text, "unexpected )"):
			message = "Unmatched ) or \\)"
		case strings.Contains(text, "missing argument to repetition"):
			if message = "Invalid preceding regular expression"; opts.has('P') {
				message = "quantifier does not follow a repeatable item"
			}
		case strings.Contains(text, "invalid character class range"):
			message = "Invalid range end"
		case strings.Contains(text, "invalid repeat"):
			message = "Regular expression too big"
		case strings.Contains(text, "trailing backslash"):
			message = "Trailing backslash"
		case opts.has('P'):
			message = "missing closing parenthesis"
		}
		c.fail("%s", message)
		return 2
	}
	limit := -1
	if opts.has('m') {
		n, err := strconv.Atoi(opts['m'])
		if err != nil {
			c.fail("invalid max count")
			return 2
		}
		limit = n
	}
	number := func(flag byte) (int, bool) {
		value, given := opts[flag]
		if !given {
			value, given = opts['C']
		}
		if !given { // grep -3
			for i := byte('0'); i <= '9'; i++ {
				if opts.has(i) {
					value += string(rune(i))
				}
			}
			given = value != ""
		}
		n, err := strconv.Atoi(value)
		if given && (err != nil || n < 0) {
			c.fail("%s: invalid context length argument", value)
			return 0, false
		}
		return n, true
	}
	before, ok1 := number('B')
	after, ok2 := number('A')
	if !ok1 || !ok2 {
		return 2
	}
	colored := opts.has('K') && (opts['K'] == "always" || (opts['K'] == "auto" || opts['K'] == "") && c.toTTY(c.out) && c.vars["TERM"].Str != "dumb")
	paint := func(color, text string) string {
		if !colored {
			return text
		}
		return "\x1b[" + color + "m\x1b[K" + text + "\x1b[m\x1b[K"
	}
	recursive := opts.has('r') || opts.has('R') || opts['d'] == "recurse"
	many := (len(args) > 1 || recursive && (len(args) == 0 || c.isDir(args[0]))) && !opts.has('h') || opts.has('H')
	end, afterName := "\n", ":"
	if opts.has('z') {
		end = "\x00"
	}
	found, failed, printed := false, false, false
	out := bufio.NewWriterSize(c.out, 4096)

	search := func(name string, r io.Reader) {
		if name == "-" {
			name = cmpOr(opts['@'], "(standard input)")
		}
		in := bufio.NewReader(r)
		start, _ := in.Peek(4096)
		binary := !opts.has('a') && !opts.has('z') && opts['&'] != "text" && strings.IndexByte(string(start), 0) >= 0
		if binary && (opts.has('I') || opts['&'] == "without-match") {
			return
		}
		prefix := func(separator string, n, offset int) {
			if many {
				out.WriteString(paint("35", name))
				if opts.has('Z') {
					out.WriteByte(0)
				} else {
					out.WriteString(paint("36", separator))
				}
			}
			if opts.has('n') {
				text := itoa(n)
				if opts.has('T') {
					text = fmt.Sprintf("%2d", n)
				}
				out.WriteString(paint("32", text) + paint("36", separator))
			}
			if opts.has('b') {
				out.WriteString(paint("32", itoa(offset)) + paint("36", separator))
			}
			if opts.has('T') {
				out.WriteByte('\t')
			}
		}
		type earlier struct {
			text      string
			n, offset int
		}
		var recent []earlier
		count, trailing, last, offset := 0, 0, 0, 0
		shown := max(0, rx.SubexpIndex("shown"))
		for n := 1; n%64 != 0 || c.alive(); n++ {
			var line []byte
			for {
				part, err := in.ReadSlice(end[0])
				line = append(line, part...)
				if err != bufio.ErrBufferFull || len(line) > maxText {
					break
				}
			}
			if len(line) == 0 {
				break
			}
			text := strings.TrimSuffix(string(line), end)
			at := offset
			offset += len(line)
			if limit == 0 {
				break
			}
			if rx.MatchString(text) == opts.has('v') {
				if trailing > 0 {
					trailing--
					prefix("-", n, at)
					out.WriteString(text + end)
					last = n
				} else if before > 0 {
					recent = append(recent[max(0, len(recent)-before+1):], earlier{text, n, at})
				}
				if limit > 0 && count >= limit && trailing == 0 {
					break
				}
				continue
			}
			if limit > 0 && count >= limit {
				break
			}
			found = true
			count++
			if opts.has('q') || opts.has('l') || opts.has('L') || binary && !opts.has('c') {
				break
			}
			if opts.has('c') {
				if count == limit {
					break
				}
				continue
			}
			first := n
			if len(recent) > 0 {
				first = recent[0].n
			}
			if (before > 0 || after > 0) && printed && first > last+1 {
				out.WriteString(paint("36", "--") + "\n")
			}
			for _, e := range recent {
				prefix("-", e.n, e.offset)
				out.WriteString(e.text + end)
			}
			recent, trailing, last, printed = nil, after, n, true
			switch {
			case opts.has('o'):
				if !opts.has('v') {
					for _, m := range rx.FindAllStringSubmatchIndex(text, 10000) {
						if m[2*shown] < m[2*shown+1] {
							prefix(":", n, at+m[2*shown])
							out.WriteString(paint("01;31", text[m[2*shown]:m[2*shown+1]]) + end)
						}
					}
				}
			case colored && !opts.has('v'):
				prefix(":", n, at)
				from := 0
				for _, m := range rx.FindAllStringSubmatchIndex(text, 10000) {
					if m[2*shown] < m[2*shown+1] {
						out.WriteString(text[from:m[2*shown]] + paint("01;31", text[m[2*shown]:m[2*shown+1]]))
						from = m[2*shown+1]
					}
				}
				out.WriteString(text[from:] + end)
			default:
				prefix(":", n, at)
				if _, err := out.WriteString(text + end); err != nil {
					return
				}
			}
			if count == limit && after == 0 {
				break
			}
		}
		close := "\n"
		if opts.has('Z') {
			close = "\x00"
		}
		switch {
		case opts.has('q'):
		case opts.has('l') && count > 0, opts.has('L') && count == 0:
			out.WriteString(paint("35", name) + close)
		case opts.has('l') || opts.has('L'):
		case opts.has('c'):
			if many {
				out.WriteString(paint("35", name) + paint("36", afterName))
			}
			out.WriteString(itoa(count) + "\n")
		case binary && count > 0:
			out.Flush()
			c.printfErr("grep: %s: binary file matches\n", name)
		}
		out.Flush()
	}
	complain := func(name string, err error) {
		failed = true
		if !opts.has('s') {
			c.fail("%s: %s", name, err)
		}
	}
	wanted := func(name string) bool {
		base := path.Base(name)
		by := func(pat string) bool { return match(pat, base) }
		if slices.ContainsFunc(repeated["--exclude"], by) {
			return false
		}
		return len(repeated["--include"]) == 0 || slices.ContainsFunc(repeated["--include"], by)
	}
	if len(args) == 0 {
		args = []string{"-"}
		if recursive {
			args = []string{""}
		}
	}
	for _, name := range args {
		if !c.alive() || opts.has('q') && found {
			break
		}
		if name == "-" {
			search(name, c.in)
			continue
		}
		if name != "" && !c.isDir(name) {
			if r, err := c.open(name); err != nil {
				complain(name, err)
			} else if recursive || wanted(name) {
				search(name, r)
			}
			continue
		}
		if !recursive {
			if opts['d'] != "skip" {
				complain(name, vfs.ErrIsDir)
				failed = false // only a warning
			}
			continue
		}
		var visit func(dir string, depth int)
		visit = func(dir string, depth int) {
			entries, err := c.fs.ReadDir(c.cred(), c.abs(cmpOr(dir, ".")))
			if err != nil {
				complain(cmpOr(dir, "."), err)
				return
			}
			for _, entry := range diskOrder(entries) {
				if !c.alive() || depth > 100 || opts.has('q') && found {
					return
				}
				name := entry.Name
				if dir != "" {
					name = strings.TrimSuffix(dir, "/") + "/" + name
				}
				if entry.Kind == vfs.Symlink {
					target, err := c.fs.Stat(c.cred(), c.abs(name), true)
					if !opts.has('R') || err != nil {
						continue
					}
					entry.Kind = target.Kind
				}
				switch entry.Kind {
				case vfs.Dir:
					if !slices.ContainsFunc(repeated["--exclude-dir"], func(pat string) bool { return match(strings.TrimSuffix(pat, "/"), entry.Name) }) {
						visit(name, depth+1)
					}
				case vfs.File:
					if !wanted(name) {
						continue
					}
					if r, err := c.open(name); err != nil {
						complain(name, err)
					} else {
						search(name, r)
					}
				}
			}
		}
		visit(name, 0)
	}
	if opts.has('q') && found {
		return 0
	}
	if failed {
		return 2
	}
	return boolStatus(found)
}

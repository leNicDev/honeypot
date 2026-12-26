package shell

import (
	"bufio"
	"fmt"
	"io"
	"regexp"
	"strconv"
	"strings"
	"unicode/utf8"
)

type sedAddress struct {
	line, step int // 10~2; step is -1 for a plain number
	last       bool
	rx         *regexp.Regexp
	previous   bool // //: the last expression used
	relative   int  // addr,+N
	multiple   int  // addr,~N
}

type sedCommand struct {
	from, to *sedAddress
	negate   bool
	name     byte
	active   bool
	end      int // the line at which a range ends, if known
	target   int // where to go on: for { and labels
	label    string
	text     string
	rx       *regexp.Regexp
	with     []sedPart
	nth      int
	all      bool
	print    int
	run      bool
	file     string
	table    map[rune]rune
	code     int
}

// sedPart is a piece of a replacement.
type sedPart struct {
	text  string
	group int // -1 for text
	fold  byte
}

type sedParser struct {
	src      string
	pos      int
	extended bool
	fold     bool
}

type sedError string

func (p *sedParser) fail(message string) {
	panic(sedError(fmt.Sprintf("-e expression #1, char %d: %s", p.pos, message)))
}

func (p *sedParser) peek() byte {
	if p.pos < len(p.src) {
		return p.src[p.pos]
	}
	return 0
}

func (p *sedParser) blanks() {
	for p.peek() == ' ' || p.peek() == '\t' {
		p.pos++
	}
}

func (p *sedParser) number() int {
	n := 0
	for isDigit(p.peek(), 10) {
		n = min(n*10+int(p.peek()-'0'), 1<<30)
		p.pos++
	}
	return n
}

// until reads up to a delimiter that has no backslash before it.
func (p *sedParser) until(delimiter byte, pattern bool, message string) string {
	var b strings.Builder
	for p.pos < len(p.src) {
		ch := p.src[p.pos]
		p.pos++
		switch {
		case ch == delimiter:
			return b.String()
		case ch == '\\' && p.pos < len(p.src):
			next := p.src[p.pos]
			p.pos++
			switch {
			case next == delimiter:
				if pattern && strings.IndexByte("|(){}+?", delimiter) >= 0 {
					b.WriteByte('\\')
				}
				b.WriteByte(next)
			case next == 'n' && pattern:
				b.WriteByte('\n')
			default:
				b.WriteByte('\\')
				b.WriteByte(next)
			}
			continue
		case ch == '\n' && pattern:
			p.fail(message)
		case ch == '[' && pattern:
			if end := bracketEnd(p.src, p.pos-1); end > p.pos {
				if inside := p.src[p.pos-1 : end]; strings.HasSuffix(inside, "]") {
					b.WriteString(strings.ReplaceAll(inside, `\n`, "\n"))
					p.pos = end
					continue
				}
			}
		}
		b.WriteByte(ch)
	}
	p.fail(message)
	return ""
}

func (p *sedParser) regexp(text string, flags string) *regexp.Regexp {
	if !p.extended {
		text = basicRegexp(text)
	}
	text = strings.NewReplacer(`\<`, `\b`, `\>`, `\b`, "\\`", `\A`, `\'`, `\z`).Replace(text)
	rx, err := regexp.Compile("(?s" + flags + ")" + text)
	if err != nil {
		message := "Invalid preceding regular expression"
		switch text := err.Error(); {
		case strings.Contains(text, "missing closing )"), strings.Contains(text, "unexpected )"):
			message = `Unmatched ( or \(`
			if strings.Contains(text, "unexpected") {
				message = `Unmatched ) or \)`
			}
		case strings.Contains(text, "missing closing ]"):
			message = "unterminated address regex"
		}
		p.fail(message)
	}
	return rx
}

func (p *sedParser) address() *sedAddress {
	switch ch := p.peek(); {
	case isDigit(ch, 10):
		a := &sedAddress{line: p.number(), step: -1}
		if p.blanks(); p.peek() == '~' {
			p.pos++
			a.step = p.number()
		}
		return a
	case ch == '$':
		p.pos++
		return &sedAddress{last: true}
	case ch == '/' || ch == '\\':
		p.pos++
		if ch == '\\' {
			ch = p.peek()
			p.pos++
		}
		text := p.until(ch, true, "unterminated address regex")
		flags := ""
		for p.peek() == 'I' || p.peek() == 'M' {
			flags += map[byte]string{'I': "i", 'M': "m"}[p.peek()]
			p.pos++
		}
		if text == "" {
			return &sedAddress{previous: true}
		}
		return &sedAddress{rx: p.regexp(text, flags)}
	}
	return nil
}

func (p *sedParser) parse() (program []*sedCommand) {
	var open []int
	labels := map[string]int{}
	for {
		for p.peek() == ' ' || p.peek() == '\t' || p.peek() == '\n' || p.peek() == ';' {
			p.pos++
		}
		if p.pos >= len(p.src) {
			break
		}
		if p.peek() == '#' {
			for p.pos < len(p.src) && p.src[p.pos] != '\n' {
				p.pos++
			}
			continue
		}
		cmd := &sedCommand{from: p.address()}
		p.blanks()
		if cmd.from != nil && p.peek() == ',' {
			p.pos++
			p.blanks()
			switch p.peek() {
			case '+':
				p.pos++
				cmd.to = &sedAddress{relative: p.number()}
				cmd.to.relative++
			case '~':
				p.pos++
				cmd.to = &sedAddress{multiple: max(1, p.number())}
			default:
				if cmd.to = p.address(); cmd.to == nil {
					p.pos++
					p.fail("unexpected `,'")
				}
			}
			p.blanks()
		}
		if cmd.from != nil && cmd.from.line == 0 && cmd.from.step == -1 && (cmd.to == nil || cmd.to.rx == nil) {
			p.pos++
			p.fail("invalid usage of line address 0")
		}
		for p.peek() == '!' {
			p.pos++
			cmd.negate = true
			p.blanks()
		}
		cmd.name = p.peek()
		p.pos++
		if len(program) > 10_000 {
			p.fail("too many commands")
		}
		switch cmd.name {
		case '{':
			open = append(open, len(program))
			program = append(program, cmd)
			continue
		case '}':
			if len(open) == 0 {
				p.fail("unexpected `}'")
			}
			if cmd.from != nil {
				p.fail("} doesn't want any addresses")
			}
			program[open[len(open)-1]].target = len(program)
			open = open[:len(open)-1]
			p.ending()
			continue
		case ':':
			if cmd.from != nil {
				p.fail(": doesn't want any addresses")
			}
			p.blanks()
			end := p.pos
			for end < len(p.src) && p.src[end] != '\n' && p.src[end] != ';' {
				end++
			}
			label := strings.TrimSpace(p.src[p.pos:end])
			if label == "" {
				p.fail("\":\" lacks a label")
			}
			labels[label] = len(program)
			p.pos = end
			continue
		case 'b', 't', 'T':
			p.blanks()
			end := p.pos
			for end < len(p.src) && p.src[end] != '\n' && p.src[end] != ';' && p.src[end] != '}' {
				end++
			}
			cmd.label = strings.TrimSpace(p.src[p.pos:end])
			p.pos = end
		case 'a', 'i', 'c':
			p.blanks()
			if p.peek() == 0 {
				p.fail("expected \\ after `a', `c' or `i'")
			}
			if p.peek() == '\\' {
				p.pos++
				p.blanks()
				if p.peek() == '\n' {
					p.pos++
				}
			}
			var b strings.Builder
			for p.pos < len(p.src) && p.src[p.pos] != '\n' {
				if p.src[p.pos] == '\\' && p.pos+1 < len(p.src) {
					p.pos++
					if p.src[p.pos] == 't' {
						b.WriteByte('\t')
						p.pos++
						continue
					}
				}
				b.WriteByte(p.src[p.pos])
				p.pos++
			}
			cmd.text = b.String() + "\n"
			program = append(program, cmd)
			continue
		case 'r', 'w', 'R', 'W':
			p.blanks()
			end := p.pos
			for end < len(p.src) && p.src[end] != '\n' {
				end++
			}
			if cmd.file = p.src[p.pos:end]; cmd.file == "" {
				p.fail("missing filename in r/R/w/W commands")
			}
			p.pos = end
		case 'q', 'Q', 'l', 'L':
			p.blanks()
			cmd.code = p.number()
		case 's':
			p.substitute(cmd)
		case 'y':
			delimiter := p.peek()
			p.pos++
			clean := func(s string) []rune {
				return []rune(strings.NewReplacer(`\\`, `\`, `\n`, "\n", `\t`, "\t").Replace(s))
			}
			from := clean(p.until(delimiter, false, "unterminated `y' command"))
			to := clean(p.until(delimiter, false, "unterminated `y' command"))
			if len(from) != len(to) {
				p.fail("strings for `y' command are different lengths")
			}
			cmd.table = map[rune]rune{}
			for i, r := range from {
				cmd.table[r] = to[i]
			}
		case 'd', 'D', 'e', 'F', 'g', 'G', 'h', 'H', 'n', 'N', 'p', 'P', 'x', 'z', '=':
		case 0, '\n', ';':
			p.pos = min(p.pos, len(p.src))
			p.fail("missing command")
		default:
			p.fail("unknown command: `" + string(rune(cmd.name)) + "'")
		}
		p.ending()
		program = append(program, cmd)
	}
	if len(open) > 0 {
		p.pos = 0
		p.fail("unmatched `{'")
	}
	for _, cmd := range program {
		if strings.IndexByte("btT", cmd.name) < 0 || cmd.name == 0 {
			continue
		}
		if cmd.target = len(program); cmd.label != "" {
			at, ok := labels[cmd.label]
			if !ok {
				panic(sedError("can't find label for jump to `" + cmd.label + "'"))
			}
			cmd.target = at
		}
	}
	return program
}

// ending checks that a command is complete.
func (p *sedParser) ending() {
	p.blanks()
	switch p.peek() {
	case 0, ';', '\n', '}', '#':
	default:
		p.pos++
		p.fail("extra characters after command")
	}
}

func (p *sedParser) substitute(cmd *sedCommand) {
	delimiter := p.peek()
	p.pos++
	if delimiter == 0 || delimiter == '\n' || delimiter == '\\' {
		p.pos = min(p.pos, len(p.src))
		p.fail("unterminated `s' command")
	}
	pattern := p.until(delimiter, true, "unterminated `s' command")
	with := p.until(delimiter, false, "unterminated `s' command")
	flags := ""
	for {
		ch := p.peek()
		switch {
		case ch == 'g':
			cmd.all = true
		case ch == 'p':
			cmd.print++
		case ch == 'e':
			cmd.run = true
		case ch == 'i' || ch == 'I':
			flags += "i"
		case ch == 'm' || ch == 'M':
			flags += "m"
		case isDigit(ch, 10):
			if cmd.nth > 0 {
				p.pos++
				p.fail("multiple number options to `s' command")
			}
			if cmd.nth = p.number(); cmd.nth == 0 {
				p.fail("number option to `s' command may not be zero")
			}
			continue
		case ch == 'w':
			p.pos++
			p.blanks()
			end := p.pos
			for end < len(p.src) && p.src[end] != '\n' {
				end++
			}
			cmd.file = p.src[p.pos:end]
			p.pos = end
			goto done
		case ch == 0 || ch == ';' || ch == '\n' || ch == '}' || ch == '#' || ch == ' ' || ch == '\t':
			goto done
		default:
			p.pos++
			p.fail("unknown option to `s'")
		}
		p.pos++
	}
done:
	if pattern != "" {
		cmd.rx = p.regexp(pattern, flags)
	}
	groups := 0
	if cmd.rx != nil {
		groups = cmd.rx.NumSubexp()
	}
	text := ""
	add := func(part sedPart) {
		if text != "" {
			cmd.with = append(cmd.with, sedPart{text: text, group: -1})
			text = ""
		}
		cmd.with = append(cmd.with, part)
	}
	for i := 0; i < len(with); i++ {
		switch {
		case with[i] == '&' && delimiter != '&':
			add(sedPart{})
		case with[i] == '\\' && i+1 < len(with):
			i++
			switch ch := with[i]; {
			case isDigit(ch, 10):
				if int(ch-'0') > groups && cmd.rx != nil {
					p.fail(fmt.Sprintf("invalid reference \\%c on `s' command's RHS", ch))
				}
				add(sedPart{group: int(ch - '0')})
			case strings.IndexByte("ULEul", ch) >= 0:
				add(sedPart{group: -1, fold: ch})
			case ch == 'n':
				text += "\n"
			case ch == 't':
				text += "\t"
			case ch == 'r':
				text += "\r"
			case ch == 'x' && i+2 < len(with):
				if n, err := strconv.ParseUint(with[i+1:i+3], 16, 8); err == nil {
					text += string([]byte{byte(n)})
					i += 2
				}
			default:
				text += string([]byte{ch})
			}
		default:
			text += with[i : i+1]
		}
	}
	if text != "" {
		add(sedPart{group: -1})
	}
}

func (cmd *sedCommand) replace(rx *regexp.Regexp, line string) (string, bool) {
	limit := maxText / 32
	if !cmd.all {
		limit = max(1, cmd.nth)
	}
	found := rx.FindAllStringSubmatchIndex(line, limit)
	if len(found) == maxText/32 {
		return strings.Repeat(" ", maxText+1), true // it does not fit
	}
	if len(found) < max(1, cmd.nth) {
		return line, false
	}
	var b strings.Builder
	last := 0
	for i, m := range found {
		if i+1 < cmd.nth {
			continue
		}
		b.WriteString(line[last:m[0]])
		all, once := byte(0), byte(0)
		for _, part := range cmd.with {
			text := part.text
			switch {
			case part.fold == 'u' || part.fold == 'l':
				once = part.fold
				continue
			case part.fold != 0:
				all = part.fold
				continue
			case part.group >= 0:
				if text = ""; 2*part.group+1 < len(m) && m[2*part.group] >= 0 {
					text = line[m[2*part.group]:m[2*part.group+1]]
				}
			}
			switch all {
			case 'U':
				text = strings.ToUpper(text)
			case 'L':
				text = strings.ToLower(text)
			}
			if once != 0 && text != "" {
				_, size := utf8.DecodeRuneInString(text)
				if once == 'u' {
					text = strings.ToUpper(text[:size]) + text[size:]
				} else {
					text = strings.ToLower(text[:size]) + text[size:]
				}
				once = 0
			}
			b.WriteString(text)
		}
		last = m[1]
	}
	b.WriteString(line[last:])
	return b.String(), true
}

type sedRun struct {
	c        *call
	program  []*sedCommand
	quiet    bool
	separate bool
	end      string
	files    []string
	reader   *bufio.Reader
	next     string // the line after the current one
	more     bool
	missing  bool // the last line has no newline
	line     int
	previous *regexp.Regexp
	out      io.Writer
	writers  map[string]io.Writer
	inputs   map[string]*bufio.Reader
	status   int
	current  string
	inPlace  bool
	suffix   string
	finish   func()
}

func sed(c *call) int {
	in := &sedRun{c: c, end: "\n", out: c.out, writers: map[string]io.Writer{}, inputs: map[string]*bufio.Reader{}}
	script, given, extended := "", false, false
	args := c.args[1:]
	var files []string
	add := func(text string) {
		if given {
			script += "\n"
		}
		script, given = script+text, true
	}
	usage := func(status int) int {
		if r, ok := recordings()["sed"]; ok {
			c.printfErr("%s", r.err+r.out)
		}
		return status
	}
	readScript := func(name string) bool {
		r, err := c.input(name)
		if err != nil {
			c.printfErr("sed: couldn't open file %s: %s\n", name, err)
			return false
		}
		data, _ := io.ReadAll(io.LimitReader(r, maxScript))
		add(strings.TrimSuffix(string(data), "\n"))
		return true
	}
	for i := 0; i < len(args); i++ {
		arg := args[i]
		if arg == "--" {
			files = append(files, args[i+1:]...)
			break
		}
		if strings.HasPrefix(arg, "--") {
			name, value, hasValue := strings.Cut(arg, "=")
			if (name == "--expression" || name == "--file") && !hasValue && i+1 < len(args) {
				i++
				value = args[i]
			}
			switch name {
			case "--quiet", "--silent":
				in.quiet = true
			case "--expression":
				add(value)
			case "--file":
				if !readScript(value) {
					return 1
				}
			case "--regexp-extended":
				extended = true
			case "--in-place":
				in.inPlace, in.separate, in.suffix = true, true, value
			case "--separate":
				in.separate = true
			case "--null-data":
				in.end = "\x00"
			case "--posix", "--unbuffered", "--follow-symlinks", "--sandbox", "--debug":
			default:
				c.printfErr("sed: unrecognized option '%s'\n", arg)
				return usage(1)
			}
			continue
		}
		if len(arg) < 2 || arg[0] != '-' {
			files = append(files, arg)
			continue
		}
	flags:
		for j := 1; j < len(arg); j++ {
			switch arg[j] {
			case 'n':
				in.quiet = true
			case 'E', 'r':
				extended = true
			case 's':
				in.separate = true
			case 'z':
				in.end = "\x00"
			case 'u':
			case 'i':
				in.inPlace, in.separate, in.suffix = true, true, arg[j+1:]
				break flags
			case 'e', 'f', 'l':
				value := arg[j+1:]
				if value == "" {
					if i++; i >= len(args) {
						c.printfErr("sed: option requires an argument -- '%c'\n", arg[j])
						return usage(1)
					}
					value = args[i]
				}
				if arg[j] == 'e' {
					add(value)
				} else if arg[j] == 'f' && !readScript(value) {
					return 1
				}
				break flags
			default:
				c.printfErr("sed: invalid option -- '%c'\n", arg[j])
				return usage(1)
			}
		}
	}
	if !given {
		if len(files) == 0 {
			return usage(1)
		}
		script, files = files[0], files[1:]
	}
	if err := in.parse(script, extended); err != "" {
		c.printfErr("sed: %s\n", err)
		return 1
	}
	if strings.HasPrefix(script, "#n\n") || script == "#n" {
		in.quiet = true
	}
	if len(files) == 0 {
		if in.inPlace {
			c.printfErr("sed: no input files\n")
			return 1
		}
		files = []string{"-"}
	}
	in.files = files
	in.run()
	return in.status
}

func (in *sedRun) parse(script string, extended bool) (message string) {
	defer func() {
		if e := recover(); e != nil {
			err, ok := e.(sedError)
			if !ok {
				panic(e)
			}
			message = string(err)
		}
	}()
	in.program = (&sedParser{src: script, extended: extended}).parse()
	return ""
}

// open goes on to the next file that can be read.
func (in *sedRun) open() bool {
	for len(in.files) > 0 {
		name := in.files[0]
		in.files = in.files[1:]
		r, err := in.c.input(name)
		if name != "-" && in.c.isDir(name) {
			if in.inPlace {
				in.c.printfErr("sed: couldn't edit %s: not a regular file\n", name)
				in.status = 4
			} else {
				in.c.printfErr("sed: couldn't read %s: Is a directory\n", name)
				in.status = 2
			}
			continue
		}
		if err != nil {
			in.c.printfErr("sed: can't read %s: %s\n", name, err)
			in.status = 2
			continue
		}
		in.reader, in.current = bufio.NewReader(r), name
		if in.inPlace {
			b := &buffer{}
			in.out = b
			in.finish = func() {
				in.finish = nil
				if in.suffix != "" {
					backup := name + in.suffix
					if strings.Contains(in.suffix, "*") {
						backup = strings.ReplaceAll(in.suffix, "*", name)
					}
					if old, err := in.c.fs.Open(in.c.cred(), in.c.abs(name)); err == nil {
						if w, err := in.c.create(backup, false); err == nil {
							in.c.copy(w, old)
						}
					}
				}
				err := in.c.fs.Create(in.c.cred(), in.c.abs(name), 0o644, true)
				if err == nil {
					err = in.c.fs.Append(in.c.cred(), in.c.abs(name), b.bytes(), 0)
				}
				if err != nil {
					in.c.printfErr("sed: couldn't open file %s: %s\n", name, err)
					in.status = 4
				}
			}
		}
		return true
	}
	return false
}

func (in *sedRun) fetch() (string, bool, bool) {
	if in.reader == nil {
		return "", false, false
	}
	var b []byte
	for {
		part, err := in.reader.ReadSlice(in.end[0])
		b = append(b, part...)
		if err == bufio.ErrBufferFull && len(b) < maxText {
			continue
		}
		if len(b) == 0 {
			return "", false, false
		}
		text, complete := strings.CutSuffix(string(b), in.end)
		return text, true, !complete
	}
}

// advance makes the next line the current one.
func (in *sedRun) advance() (string, bool) {
	if !in.more {
		if in.separate && in.finish != nil {
			in.finish()
		}
		for !in.more {
			if !in.open() {
				return "", false
			}
			if in.separate {
				in.line = 0
			}
			if in.next, in.more, in.missing = in.fetch(); !in.more && in.finish != nil {
				in.finish()
			}
		}
	}
	line := in.next
	missing := in.missing
	in.next, in.more, in.missing = in.fetch()
	for !in.more && !in.separate && in.open() {
		in.next, in.more, in.missing = in.fetch()
	}
	if !in.more {
		in.missing = missing
	}
	in.line++
	return line, true
}

func (in *sedRun) emit(text string) {
	if in.missing && !in.more {
		io.WriteString(in.out, text)
		return
	}
	io.WriteString(in.out, text+in.end)
}

func (in *sedRun) expression(rx *regexp.Regexp) *regexp.Regexp {
	if rx != nil {
		in.previous = rx
	}
	if in.previous == nil {
		panic(sedError("no previous regular expression"))
	}
	return in.previous
}

func (in *sedRun) matches(a *sedAddress, space string) bool {
	switch {
	case a.last:
		return !in.more
	case a.rx != nil || a.previous:
		return in.expression(a.rx).MatchString(space)
	case a.step >= 0:
		if a.step == 0 {
			return in.line == a.line
		}
		return in.line >= a.line && (in.line-a.line)%a.step == 0
	}
	return in.line == a.line
}

func (in *sedRun) applies(cmd *sedCommand, space string) bool {
	if cmd.from == nil {
		return true
	}
	if cmd.to == nil {
		return in.matches(cmd.from, space)
	}
	to := cmd.to
	if !cmd.active {
		start := cmd.from.line == 0 && cmd.from.step == -1 && cmd.from.rx == nil && !cmd.from.last && !cmd.from.previous && in.line == 1
		if !start && !in.matches(cmd.from, space) {
			return false
		}
		cmd.active, cmd.end = true, 0
		switch {
		case to.relative > 0:
			cmd.end = in.line + to.relative - 1
		case to.multiple > 0:
			cmd.end = (in.line + to.multiple - 1) / to.multiple * to.multiple
		case to.rx == nil && !to.last && !to.previous:
			cmd.end = max(to.line, in.line)
		}
		if cmd.end > 0 {
			cmd.active = in.line < cmd.end
			return true
		}
		if to.last {
			cmd.active = in.more
			return true
		}
		if !start {
			return true
		}
	}
	switch {
	case cmd.end > 0:
		if in.line >= cmd.end {
			cmd.active = false
		}
		return in.line <= cmd.end
	case in.matches(to, space):
		cmd.active = false
	}
	return true
}

func (in *sedRun) run() {
	defer func() {
		if e := recover(); e != nil {
			err, ok := e.(sedError)
			if !ok {
				panic(e)
			}
			in.c.printfErr("sed: -e expression #1, char 0: %s\n", err)
			in.status = 1
		}
	}()
	hold := ""
	restart, space := false, ""
	for steps := 0; ; {
		if !restart {
			var ok bool
			if space, ok = in.advance(); !ok {
				break
			}
		}
		restart = false
		var after []string
		kept := 0
		quit, drop, replaced := false, false, false
		flush := func() {
			for _, text := range after {
				io.WriteString(in.out, text)
			}
			after, kept = nil, 0
		}
		later := func(text string) {
			after = append(after, text)
			if kept += len(text) + 16; kept > maxText {
				flush()
			}
		}
		at := 0
	commands:
		for at < len(in.program) {
			if steps += 1 + len(space)/256; steps >= 256 {
				if steps = 0; !in.c.alive() {
					return
				}
			}
			cmd := in.program[at]
			at++
			if in.applies(cmd, space) == cmd.negate {
				if cmd.name == '{' {
					at = cmd.target
				}
				continue
			}
			switch cmd.name {
			case 's':
				text, ok := cmd.replace(in.expression(cmd.rx), space)
				if !ok {
					break
				}
				space, replaced = text, true
				if len(space) > maxText {
					in.c.printfErr("sed: memory exhausted\n")
					in.status = 4
					return
				}
				if cmd.run {
					space = in.shell(space)
				}
				for range cmd.print {
					in.emit(space)
				}
				if cmd.file != "" {
					in.write(cmd.file, space+in.end)
				}
			case 'y':
				space = strings.Map(func(r rune) rune {
					if to, ok := cmd.table[r]; ok {
						return to
					}
					return r
				}, space)
			case 'p':
				in.emit(space)
			case 'P':
				first, _, _ := strings.Cut(space, "\n")
				in.emit(first)
			case 'd':
				drop = true
				break commands
			case 'D':
				_, rest, ok := strings.Cut(space, "\n")
				if drop = true; ok {
					space, restart = rest, true
				}
				break commands
			case 'n':
				if !in.quiet {
					in.emit(space)
				}
				flush()
				if !in.more && !(in.separate && len(in.files) > 0) {
					drop, quit = true, true
					break commands
				}
				space, _ = in.advance()
			case 'N':
				if !in.more && !(in.separate && len(in.files) > 0) {
					quit = true
					break commands
				}
				flush()
				line, _ := in.advance()
				if space += "\n" + line; len(space) > maxText {
					in.c.printfErr("sed: memory exhausted\n")
					in.status = 4
					return
				}
			case 'g':
				space = hold
			case 'G':
				if space += "\n" + hold; len(space) > maxText {
					in.c.printfErr("sed: memory exhausted\n")
					in.status = 4
					return
				}
			case 'h':
				hold = space
			case 'H':
				if hold += "\n" + space; len(hold) > maxText {
					in.c.printfErr("sed: memory exhausted\n")
					in.status = 4
					return
				}
			case 'x':
				space, hold = hold, space
			case 'z':
				space = ""
			case 'a':
				later(cmd.text)
			case 'i':
				io.WriteString(in.out, cmd.text)
			case 'c':
				if cmd.to == nil || !cmd.active || cmd.negate {
					io.WriteString(in.out, cmd.text)
				}
				drop = true
				break commands
			case '=':
				fmt.Fprintf(in.out, "%d\n", in.line)
			case 'F':
				fmt.Fprintf(in.out, "%s\n", in.current)
			case 'l':
				io.WriteString(in.out, sedVisible(space))
			case 'e':
				in.shell("")
			case 'r':
				if text, err := in.c.readFile(cmd.file); err == nil {
					later(text)
				}
			case 'R':
				r := in.inputs[cmd.file]
				if r == nil {
					if f, err := in.c.open(cmd.file); err == nil {
						r = bufio.NewReader(f)
						in.inputs[cmd.file] = r
					}
				}
				if r != nil {
					if line, err := readLine(r); err == nil {
						later(line + "\n")
					}
				}
			case 'w':
				in.write(cmd.file, space+in.end)
			case 'W':
				first, _, _ := strings.Cut(space, "\n")
				in.write(cmd.file, first+in.end)
			case 'q':
				in.status, quit = cmd.code, true
				break commands
			case 'Q':
				in.status, quit, drop = cmd.code, true, true
				break commands
			case 'b':
				at = cmd.target
			case 't':
				if replaced {
					replaced, at = false, cmd.target
				}
			case 'T':
				if !replaced {
					at = cmd.target
				}
				replaced = false
			}
		}
		if !drop && !in.quiet {
			if quit {
				in.missing = in.missing && !in.more
			}
			in.emit(space)
		}
		flush()
		if quit || !in.c.alive() {
			if in.inPlace && quit { // the rest stays as it is
				for in.more {
					line, _ := in.advance()
					in.emit(line)
				}
			}
			break
		}
	}
	if in.finish != nil {
		in.finish()
	}
}

func (in *sedRun) shell(command string) string {
	out := &buffer{}
	sub := in.c.subshell()
	sub.out = out
	(&call{Shell: sub, args: []string{"sed"}, called: "sed"}).runProgram([]string{"sh", "-c", command}, nil, 0, 0)
	return strings.TrimSuffix(string(out.bytes()), "\n")
}

func (in *sedRun) write(name, text string) {
	w := in.writers[name]
	if w == nil {
		switch name {
		case "/dev/stdout":
			w = in.out
		case "/dev/stderr":
			w = in.c.err
		default:
			var err error
			if w, err = in.c.create(name, false); err != nil {
				in.c.printfErr("sed: couldn't open file %s: %s\n", name, err)
				in.status = 4
				w = io.Discard
			}
		}
		in.writers[name] = w
	}
	io.WriteString(w, text)
}

func sedVisible(s string) string {
	var b strings.Builder
	width := 0
	put := func(text string) {
		if width+len(text) > 69 {
			b.WriteString("\\\n")
			width = 0
		}
		b.WriteString(text)
		width += len(text)
	}
	for i := range len(s) {
		switch ch := s[i]; {
		case ch == '\\':
			put(`\\`)
		case strings.IndexByte("\a\b\f\n\r\t\v", ch) >= 0:
			put(`\` + string("abfnrtv"[strings.IndexByte("\a\b\f\n\r\t\v", ch)]))
		case ch < ' ' || ch > '~':
			put(fmt.Sprintf(`\%03o`, ch))
		default:
			put(string(rune(ch)))
		}
	}
	return b.String() + "$\n"
}

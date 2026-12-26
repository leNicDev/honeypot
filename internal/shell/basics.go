package shell

import (
	"bufio"
	"encoding/hex"
	"fmt"
	"io"
	"math"
	"path"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"honeypot/internal/vfs"
)

// The plain text and file tools, with the messages of coreutils 9.4.

func init() {
	register(map[string]func(*call) int{
		"cut": cut, "seq": seq, "xargs": xargs, "rm": rm, "cp": copyMove, "mv": copyMove, "ln": ln, "chown": chown, "chgrp": chown,
		"du": du, "mktemp": mktemp, "file": fileCommand, "head": headTail, "tail": headTail, "tr": tr, "uniq": uniq, "wc": wc, "whoami": whoami,
	})
}

func (c *call) missingOperand(args []string) int {
	if len(args) > 0 {
		return c.misuse("missing operand after ‘%s’", args[len(args)-1])
	}
	return c.misuse("missing operand")
}

type span struct{ from, to int }

func (c *call) spans(list, what string) ([]span, bool) {
	var spans []span
	for part := range strings.FieldsFuncSeq(list, func(r rune) bool { return r == ',' || r == ' ' }) {
		from, to, isRange := strings.Cut(part, "-")
		s := span{1, 1 << 30}
		number := func(text string) (int, bool) {
			n, err := strconv.Atoi(text)
			if err != nil {
				if what == "field" {
					c.misuse("invalid field value ‘%s’", text)
				} else {
					c.misuse("invalid byte/character position ‘%s’", text)
				}
				return 0, false
			}
			if n == 0 {
				if what == "field" {
					c.misuse("fields are numbered from 1")
				} else {
					c.misuse("byte/character positions are numbered from 1")
				}
				return 0, false
			}
			return n, true
		}
		ok := true
		if from != "" {
			if s.from, ok = number(from); !ok {
				return nil, false
			}
		} else if to == "" {
			c.misuse("invalid range with no endpoint: -")
			return nil, false
		}
		if !isRange {
			s.to = s.from
		} else if to != "" {
			if s.to, ok = number(to); !ok {
				return nil, false
			}
		}
		if s.to < s.from {
			c.misuse("invalid decreasing range")
			return nil, false
		}
		spans = append(spans, s)
	}
	return spans, true
}

func cut(c *call) int {
	opts, files, ok := c.options("d:f:c:b:snz", "delimiter=d fields=f characters=c bytes=b only-delimited=s complement=C output-delimiter=O: zero-terminated=z")
	if !ok {
		return 1
	}
	kinds := boolInt(opts.has('f')) + boolInt(opts.has('c')) + boolInt(opts.has('b'))
	byField := opts.has('f')
	switch {
	case kinds == 0:
		return c.misuse("you must specify a list of bytes, characters, or fields")
	case kinds > 1:
		return c.misuse("only one list may be specified")
	case opts.has('d') && utf8.RuneCountInString(opts['d']) > 1:
		return c.misuse("the delimiter must be a single character")
	case opts.has('d') && !byField:
		return c.misuse("an input delimiter may be specified only when operating on fields")
	case opts.has('s') && !byField:
		return c.misuse("suppressing non-delimited lines makes sense\n\tonly when operating on fields")
	}
	spans, ok := c.spans(opts['f']+opts['c']+opts['b'], map[bool]string{true: "field", false: "byte"}[byField])
	if !ok {
		return 1
	}
	selected := func(i int) bool {
		return slices.ContainsFunc(spans, func(s span) bool { return i >= s.from && i <= s.to }) != opts.has('C')
	}
	delimiter := "\t"
	if opts.has('d') {
		delimiter = cmpOr(opts['d'], "\x00")
	}
	join := delimiter
	if opts.has('O') {
		join = opts['O']
	} else if !byField {
		join = ""
	}
	return c.each(files, func(_ string, r io.Reader) {
		for line := range c.lines(r) {
			if !byField {
				var b strings.Builder
				for i := range len(line) {
					if !selected(i + 1) {
						continue
					}
					if join != "" && b.Len() > 0 && !selected(i) {
						b.WriteString(join)
					}
					b.WriteByte(line[i])
				}
				c.printf("%s\n", b.String())
				continue
			}
			parts := strings.Split(line, delimiter)
			if len(parts) == 1 {
				if !opts.has('s') {
					c.printf("%s\n", line)
				}
				continue
			}
			var kept []string
			for i, part := range parts {
				if selected(i + 1) {
					kept = append(kept, part)
				}
			}
			c.printf("%s\n", strings.Join(kept, join))
		}
	})
}

func seq(c *call) int {
	separator, format, wide := "\n", "", false
	args := c.args[1:]
	for len(args) > 0 && len(args[0]) > 1 && args[0][0] == '-' && (args[0][1] < '0' || args[0][1] > '9') && args[0][1] != '.' {
		flag := args[0]
		if args = args[1:]; flag == "--" {
			break
		}
		name, value, assigned := strings.Cut(flag, "=")
		take := func() bool {
			if !strings.HasPrefix(flag, "--") && len(flag) > 2 {
				value, assigned = flag[2:], true
			}
			if !assigned {
				if len(args) == 0 {
					c.misuse("option requires an argument -- '%s'", strings.TrimLeft(flag, "-"))
					return false
				}
				value, args = args[0], args[1:]
			}
			return true
		}
		switch {
		case name == "--equal-width" || flag == "-w":
			wide = true
		case name == "--separator" || strings.HasPrefix(flag, "-s"):
			if !take() {
				return 1
			}
			separator = value
		case name == "--format" || strings.HasPrefix(flag, "-f"):
			if !take() {
				return 1
			}
			format = value
		case strings.HasPrefix(flag, "--"):
			return c.misuse("unrecognized option '%s'", flag)
		default:
			return c.misuse("invalid option -- '%c'", flag[1])
		}
	}
	var numbers []float64
	places, width := 0, 0
	for i, arg := range args {
		n, err := strconv.ParseFloat(strings.TrimSpace(arg), 64)
		if err != nil || math.IsNaN(n) {
			return c.misuse("invalid floating point argument: ‘%s’", arg)
		}
		if i == 1 && len(args) == 3 && n == 0 {
			return c.misuse("invalid Zero increment value: ‘%s’", arg)
		}
		numbers = append(numbers, n)
		if _, after, ok := strings.Cut(arg, "."); ok && (i < len(args)-1 || len(args) == 1) {
			places = min(max(places, len(after)), 40)
		}
	}
	first, step, last := 1.0, 1.0, 0.0
	switch len(numbers) {
	case 0:
		return c.misuse("missing operand")
	case 1:
		last, places = numbers[0], 0
	case 2:
		first, last = numbers[0], numbers[1]
	case 3:
		first, step, last = numbers[0], numbers[1], numbers[2]
	default:
		return c.misuse("extra operand ‘%s’", args[3])
	}
	var shape verb
	before, after := "", ""
	if format != "" {
		at := strings.IndexByte(strings.ReplaceAll(format, "%%", "  "), '%')
		if at < 0 {
			return c.misuse("format ‘%s’ has no %% directive", format)
		}
		v, size, err := parseVerb(format[at+1:], func() int { return 0 })
		if err != nil || strings.IndexByte("aefgAEFG", v.conversion) < 0 {
			return c.misuse("format ‘%s’ has unknown %%%c directive", format, format[min(at+1, len(format)-1)])
		}
		shape, before, after = v, strings.ReplaceAll(format[:at], "%%", "%"), strings.ReplaceAll(format[at+1+size:], "%%", "%")
	}
	write := func(n float64) string {
		if format != "" {
			return before + shape.float(n) + after
		}
		text := strconv.FormatFloat(n, 'f', places, 64)
		if len(text) < width {
			sign := ""
			if text[0] == '-' {
				sign, text = "-", text[1:]
			}
			text = sign + strings.Repeat("0", width-len(sign)-len(text)) + text
		}
		return text
	}
	if wide {
		a, b := len(strconv.FormatFloat(first, 'f', places, 64)), len(strconv.FormatFloat(last, 'f', places, 64))
		width = max(a, b)
	}
	out := bufio.NewWriterSize(c.out, 4096)
	i := 0
	for ; ; i++ {
		n := first + float64(i)*step
		if step > 0 && n > last+math.Abs(step)*1e-9 || step < 0 && n < last-math.Abs(step)*1e-9 {
			break
		}
		if i > 0 {
			out.WriteString(separator)
		}
		if _, err := out.WriteString(write(n)); err != nil || i%64 == 0 && !c.alive() {
			return 0
		}
	}
	if i > 0 {
		out.WriteByte('\n')
	}
	out.Flush()
	return 0
}

// xargsWords splits input as xargs does: at blanks, with quotes and backslashes.
func xargsWords(data string) (words []string, lineEnds []int, message string) {
	var word []byte
	in := false
	for i := 0; i < len(data); i++ {
		switch ch := data[i]; ch {
		case ' ', '\t', '\n':
			if in {
				words, word, in = append(words, string(word)), nil, false
			}
			if ch == '\n' && len(words) > 0 && (len(lineEnds) == 0 || lineEnds[len(lineEnds)-1] < len(words)) && (i == 0 || data[i-1] != ' ' && data[i-1] != '\t') {
				lineEnds = append(lineEnds, len(words))
			}
		case '\'', '"':
			end := strings.IndexByte(data[i+1:], ch)
			if line := strings.IndexByte(data[i+1:], '\n'); end < 0 || line >= 0 && line < end {
				return words, lineEnds, fmt.Sprintf("unmatched %s quote; by default quotes are special to xargs unless you use the -0 option", map[byte]string{'\'': "single", '"': "double"}[ch])
			}
			word, in = append(word, data[i+1:i+1+end]...), true
			i += end + 1
		case '\\':
			if i++; i < len(data) {
				word, in = append(word, data[i]), true
			}
		default:
			word, in = append(word, ch), true
		}
	}
	if in {
		words = append(words, string(word))
	}
	if len(words) > 0 && (len(lineEnds) == 0 || lineEnds[len(lineEnds)-1] < len(words)) {
		lineEnds = append(lineEnds, len(words))
	}
	return words, lineEnds, ""
}

func xargs(c *call) int {
	args := c.args[1:]
	replace, delimiter, file, eof := "", "", "", ""
	perCall, perLine, size := 0, 0, 128<<10
	noRun, trace, null := false, false, false
	for len(args) > 0 && len(args[0]) > 1 && args[0][0] == '-' {
		flag := args[0]
		if args = args[1:]; flag == "--" {
			break
		}
		if strings.HasPrefix(flag, "--") {
			name, value, assigned := strings.Cut(flag[2:], "=")
			letter, ok := map[string]string{"null": "0", "arg-file": "a", "delimiter": "d", "replace": "i", "max-lines": "l", "max-args": "n", "max-procs": "P", "no-run-if-empty": "r", "max-chars": "s", "verbose": "t", "interactive": "p", "exit": "x", "open-tty": "o", "eof": "e"}[name]
			if !ok {
				if !c.replay("xargs " + flag) {
					c.misuse("unrecognized option '%s'", flag)
				}
				return 1
			}
			if flag = "-" + letter + value; strings.Contains("adnPs", letter) && !assigned && len(args) > 0 {
				flag, args = flag+args[0], args[1:]
			}
		}
	flags:
		for i := 1; i < len(flag); i++ {
			letter := flag[i]
			value := flag[i+1:]
			if strings.IndexByte("InLPsadE", letter) >= 0 {
				if value == "" {
					if len(args) == 0 {
						c.misuse("option requires an argument -- '%c'", letter)
						return 1
					}
					value, args = args[0], args[1:]
				}
			}
			number := func() (int, bool) {
				n, err := strconv.Atoi(value)
				if err != nil {
					c.printfErr("%s: invalid number \"%s\" for -%c option\n", c.called, value, letter)
				} else if n < 1 && letter != 'P' {
					c.printfErr("%s: value %d for -%c option should be >= 1\n", c.called, n, letter)
				}
				return n, err == nil && (n >= 1 || letter == 'P')
			}
			ok := true
			switch letter {
			case 'I':
				replace = value
				break flags
			case 'i':
				replace = cmpOr(value, "{}")
				break flags
			case 'n':
				perCall, ok = number()
			case 'L':
				perLine, ok = number()
			case 'l':
				if perLine = 1; value != "" {
					perLine, ok = number()
				}
			case 's':
				size, ok = number()
			case 'P':
				_, ok = number()
			case 'a':
				file = value
			case 'd':
				delimiter, _ = unescapeText(value, formatEscapes)
			case 'E', 'e':
				eof = value
			case 'r':
				noRun = true
				continue
			case '0':
				null = true
				continue
			case 't':
				trace = true
				continue
			case 'p', 'x', 'o':
				continue
			default:
				c.misuse("invalid option -- '%c'", letter)
				return 1
			}
			if !ok {
				c.printfErr("Try 'xargs --help' for more information.\n")
				return 1
			}
			break
		}
	}
	if len(args) == 0 {
		args = []string{"echo"}
	}
	input := c.in
	if file != "" {
		r, err := c.input(file)
		if err != nil {
			c.fail("Cannot open input file ‘%s’: %s", file, err)
			return 1
		}
		input = r
	}
	raw, _ := io.ReadAll(io.LimitReader(input, 4<<20))
	data := string(raw)
	stdin := c.in
	if input == stdin {
		c.in = strings.NewReader("")
		defer func() { c.in = stdin }()
	}
	var words []string
	var lineEnds []int
	message := ""
	switch {
	case null || delimiter != "":
		if null {
			delimiter = "\x00"
		}
		if data != "" {
			words = strings.Split(strings.TrimSuffix(data, delimiter[:1]), delimiter[:1])
		}
	case replace != "":
		for line := range strings.Lines(data) {
			line = strings.TrimLeft(strings.TrimSuffix(line, "\n"), " \t")
			if line == "" {
				continue
			}
			var parts []string
			// Only quotes and backslashes count within a line.
			hidden := strings.NewReplacer(" ", "\x01", "\t", "\x02").Replace(line)
			if parts, _, message = xargsWords(hidden); message != "" {
				break
			}
			words = append(words, strings.NewReplacer("\x01", " ", "\x02", "\t").Replace(strings.Join(parts, "")))
		}
	default:
		words, lineEnds, message = xargsWords(data)
	}
	if eof != "" {
		if at := slices.Index(words, eof); at >= 0 {
			words = words[:at]
		}
	}
	status := 0
	run := func(words []string) bool {
		if trace {
			c.printfErr("%s\n", strings.Join(words, " "))
		}
		got := c.runProgram(words, nil, 0, 0)
		switch {
		case got == 126 || got == 127:
			status = got
			return false
		case got == 255:
			c.fail("%s: exited with status 255; aborting", words[0])
			status = 124
			return false
		case got > 128:
			c.fail("%s: terminated by signal %d", words[0], got-128)
			status = 125
			return false
		case got != 0:
			status = 123
		}
		return c.alive()
	}
	defer func() {
		if message != "" {
			c.fail("%s", message)
		}
	}()
	finish := func() int {
		if message != "" {
			return 1
		}
		return status
	}
	if replace != "" {
		for _, item := range words {
			command := make([]string, len(args))
			for i, arg := range args {
				command[i] = strings.ReplaceAll(arg, replace, item)
			}
			if !run(command) {
				break
			}
		}
		return finish()
	}
	if len(words) == 0 {
		if !noRun && message == "" {
			run(args)
		}
		return finish()
	}
	for at := 0; at < len(words); {
		end := len(words)
		if perCall > 0 {
			end = min(end, at+perCall)
		} else if perLine > 0 && lineEnds != nil {
			i, _ := slices.BinarySearch(lineEnds, at+1)
			end = lineEnds[min(i+perLine-1, len(lineEnds)-1)]
		}
		length := 0
		for i := at; i < end; i++ {
			if length += len(words[i]) + 1; length > size && i > at {
				end = i
			}
		}
		if !run(append(slices.Clone(args), words[at:end]...)) {
			break
		}
		at = end
	}
	return finish()
}

func headTail(c *call) int {
	name := c.args[0]
	head := name == "head"
	args := slices.Clone(c.args)
	// The old form: head -5, and tail +5 as well.
	if len(args) > 1 && len(args[1]) > 1 && args[1][0] == '-' && args[1][1] >= '0' && args[1][1] <= '9' {
		digits := len(args[1]) - len(strings.TrimLeft(args[1][1:], "0123456789"))
		number, rest := args[1][1:digits], args[1][digits:]
		if unit := strings.TrimLeft(rest, "ckmblqvfz"); unit == "" {
			flag := "-n"
			if strings.ContainsAny(rest, "c") {
				flag = "-c"
			}
			args[1] = flag + number
			if rest = strings.Trim(rest, "cl"); rest != "" {
				args = slices.Insert(args, 2, "-"+rest)
			}
		} else {
			return c.misuse("invalid trailing option -- %c", rest[0])
		}
	}
	// + in front of the number counts from the start.
	d := &call{Shell: c.Shell, args: args, called: c.called}
	short, long := "n:c:qvz", "lines=n bytes=c quiet=q silent=q verbose=v zero-terminated=z"
	if !head {
		short, long = "n:c:qvfFs:z", long+" follow=f retry=R sleep-interval=s pid=p"
	}
	opts, files, ok := d.options(short, long)
	if !ok {
		return 1
	}
	count, bytes := opts['n'], opts.has('c')
	if bytes {
		count = opts['c']
	}
	if count == "" && !bytes && !opts.has('n') {
		count = "10"
	}
	fromStart := strings.HasPrefix(count, "+") && !head
	fromEnd := strings.HasPrefix(count, "-") && head
	n, err := parseSize(strings.TrimLeft(count, "+-"))
	if err != nil {
		what := "lines"
		if bytes {
			what = "bytes"
		}
		c.fail("invalid number of %s: ‘%s’", what, strings.TrimPrefix(count, "-"))
		return 1
	}
	end := "\n"
	if opts.has('z') {
		end = "\x00"
	}
	show := files
	if len(files) == 0 {
		files = []string{"-"}
	}
	status, shown := 0, 0
	for _, name := range files {
		title := name
		if name == "-" {
			title = "standard input"
		}
		r, err := c.input(name)
		if err != nil {
			status = c.fail("cannot open '%s' for reading: %s", name, err)
			continue
		}
		if len(show) > 1 && !opts.has('q') || opts.has('v') {
			if shown > 0 {
				c.printf("\n")
			}
			c.printf("==> %s <==\n", title)
		}
		shown++
		if name != "-" && c.isDir(name) {
			status = c.fail("error reading '%s': %s", name, vfs.ErrIsDir)
			continue
		}
		in := bufio.NewReader(r)
		next := func() ([]byte, error) { // a line with its end
			line, err := in.ReadBytes(end[0])
			if len(line) > 0 {
				err = nil
			}
			return line, err
		}
		switch {
		case head && bytes && !fromEnd:
			c.copy(c.out, io.LimitReader(in, n))
		case head && !fromEnd:
			for i := int64(0); i < n && (i%64 != 0 || c.alive()); i++ {
				line, err := next()
				if err != nil {
					break
				}
				if _, err := c.out.Write(line); err != nil {
					break
				}
			}
		case bytes:
			if fromStart {
				io.CopyN(io.Discard, in, max(0, n-1))
				c.copy(c.out, in)
				break
			}
			data, _ := io.ReadAll(io.LimitReader(in, 4<<20))
			at := max(0, int64(len(data))-n)
			if head {
				c.out.Write(data[:at])
			} else {
				c.out.Write(data[at:])
			}
		case fromStart:
			for i := int64(1); i < n && c.alive(); i++ {
				if _, err := next(); err != nil {
					break
				}
			}
			c.copy(c.out, in)
		default:
			var last [][]byte
			size := 0
			for i := 0; i%64 != 0 || c.alive(); i++ {
				line, err := next()
				if err != nil {
					break
				}
				if last = append(last, line); int64(len(last)) > n {
					if head {
						if _, err := c.out.Write(last[0]); err != nil {
							break
						}
					}
					size -= len(last[0])
					last = last[1:]
				}
				if size += len(line); size > maxText {
					break
				}
			}
			if !head {
				c.out.Write(slices.Concat(last...))
			}
		}
	}
	if (opts.has('f') || opts.has('F')) && !head && status == 0 {
		c.follow(files)
	}
	return status
}

// follow shows what is added to files, as tail -f does.
func (c *call) follow(files []string) {
	size := make([]int64, len(files))
	at := func(name string) int64 {
		info, err := c.fs.Stat(c.cred(), c.abs(name), true)
		if err != nil {
			return 0
		}
		return info.Size
	}
	for i, name := range files {
		size[i] = at(name)
	}
	last := 0
	for c.alive() {
		c.wait(time.Second)
		for i, name := range files {
			now := at(name)
			if name == "-" || now <= size[i] {
				continue
			}
			r, err := c.open(name)
			if err != nil {
				continue
			}
			if len(files) > 1 && last != i {
				c.printf("\n==> %s <==\n", name)
				last = i
			}
			io.CopyN(io.Discard, r, size[i])
			c.copy(c.out, io.LimitReader(r, now-size[i]))
			size[i] = now
		}
	}
}

func tr(c *call) int {
	opts, sets, ok := c.options("dsctC", "delete=d squeeze-repeats=s complement=c truncate-set1=t")
	if !ok {
		return 1
	}
	complement := opts.has('c') || opts.has('C')
	least, most := 2, 2
	if opts.has('d') != opts.has('s') { // -d or -s alone need only one
		least = 1
		if opts.has('d') {
			most = 1
		}
	}
	switch {
	case len(sets) == 0:
		return c.misuse("missing operand")
	case len(sets) < least:
		reason := "Two strings must be given when translating."
		if opts.has('d') {
			reason = "Two strings must be given when both deleting and squeezing repeats."
		}
		c.printfErr("tr: missing operand after ‘%s’\n%s\nTry 'tr --help' for more information.\n", sets[len(sets)-1], reason)
		return 1
	case len(sets) > most:
		c.printfErr("tr: extra operand ‘%s’\n", sets[most])
		if most == 1 && len(sets) == 2 {
			c.printfErr("Only one string may be given when deleting without squeezing repeats.\n")
		}
		c.printfErr("Try 'tr --help' for more information.\n")
		return 1
	}
	from, message := trSet(sets[0], 0)
	var to []byte
	if message == "" && len(sets) > 1 {
		if to, message = trSet(sets[1], len(from)); message == "" && len(to) == 0 && !opts.has('d') && len(from) > 0 {
			message = "when not truncating set1, string2 must be non-empty"
		}
	}
	if message != "" {
		return c.fail("%s", message)
	}
	var member [256]bool
	for _, b := range from {
		member[b] = true
	}
	if complement {
		from = nil
		for i := range member {
			member[i] = !member[i]
			if member[i] {
				from = append(from, byte(i))
			}
		}
	}
	var replace [256]byte
	for i := range replace {
		replace[i] = byte(i)
	}
	if !opts.has('d') && len(to) > 0 {
		for i, b := range from {
			if i >= len(to) && opts.has('t') {
				break
			}
			replace[b] = to[min(i, len(to)-1)]
		}
	}
	squeeze := member
	if len(to) > 0 {
		squeeze = [256]bool{}
		for _, b := range to {
			squeeze[b] = true
		}
	}
	last := -1
	c.copy(filterWriter{c.out, func(p []byte) []byte {
		var kept []byte
		for _, b := range p {
			if opts.has('d') && member[b] {
				continue
			}
			b = replace[b]
			if opts.has('s') && squeeze[b] && int(b) == last {
				continue
			}
			last = int(b)
			kept = append(kept, b)
		}
		return kept
	}}, c.in)
	return 0
}

var trClasses = map[string]string{
	"lower": "a-z", "upper": "A-Z", "digit": "0-9", "alpha": "A-Za-z", "alnum": "0-9A-Za-z", "space": "\t-\r ", "blank": "\t ",
	"punct": "!-/:-@[-`{-~", "print": " -~", "graph": "!-~", "cntrl": "\x00-\x1f\x7f", "xdigit": "0-9A-Fa-f",
}

// trSet lists the characters of a set. fill is how long [x*] makes it.
func trSet(s string, fill int) (set []byte, message string) {
	type unit struct {
		ch      byte
		escaped bool
	}
	var units []unit
	for i := 0; i < len(s); i++ {
		if s[i] != '\\' || i+1 == len(s) {
			units = append(units, unit{s[i], false})
			continue
		}
		i++
		switch at := strings.IndexByte("abfnrtv", s[i]); {
		case at >= 0:
			units = append(units, unit{"\a\b\f\n\r\t\v"[at], true})
		case s[i] >= '0' && s[i] <= '7':
			n, end := 0, i
			for ; end < len(s) && end < i+3 && s[end] >= '0' && s[end] <= '7' && n*8+int(s[end]-'0') < 256; end++ {
				n = n*8 + int(s[end]-'0')
			}
			units = append(units, unit{byte(n), true})
			i = end - 1
		default:
			units = append(units, unit{s[i], true})
		}
	}
	plain := func(i int, ch byte) bool { return i < len(units) && units[i].ch == ch && !units[i].escaped }
	span := func(from, to byte) {
		for b := int(from); b <= int(to); b++ {
			set = append(set, byte(b))
		}
	}
	for i := 0; i < len(units); i++ {
		if plain(i, '[') && (plain(i+1, ':') || plain(i+1, '=')) {
			end := i + 2
			for end < len(units) && !(plain(end, units[i+1].ch) && plain(end+1, ']')) {
				end++
			}
			if end < len(units) {
				var name []byte
				for _, u := range units[i+2 : end] {
					name = append(name, u.ch)
				}
				if units[i+1].ch == '=' && len(name) == 1 {
					set = append(set, name[0])
				} else {
					class, ok := trClasses[string(name)]
					if !ok {
						return nil, "invalid character class ‘" + string(name) + "’"
					}
					for at := 0; at < len(class); at++ {
						if at+2 < len(class) && class[at+1] == '-' {
							span(class[at], class[at+2])
							at += 2
						} else {
							set = append(set, class[at])
						}
					}
				}
				i = end + 1
				continue
			}
		}
		if plain(i, '[') && plain(i+2, '*') { // [x*5]
			end := i + 3
			for end < len(units) && isDigit(units[end].ch, 10) {
				end++
			}
			if plain(end, ']') {
				n := 0
				for _, u := range units[i+3 : end] {
					n = min(n*10+int(u.ch-'0'), 256)
				}
				if n == 0 {
					n = max(0, fill-len(set))
				}
				for range n {
					set = append(set, units[i+1].ch)
				}
				i = end
				continue
			}
		}
		if i+2 < len(units) && plain(i+1, '-') {
			if units[i+2].ch < units[i].ch {
				return nil, fmt.Sprintf("range-endpoints of '%c-%c' are in reverse collating sequence order", units[i].ch, units[i+2].ch)
			}
			span(units[i].ch, units[i+2].ch)
			i += 2
			continue
		}
		set = append(set, units[i].ch)
	}
	return set, ""
}

func uniq(c *call) int {
	opts, files, ok := c.options("cdDuif:s:w:z", "count=c repeated=d all-repeated=D unique=u ignore-case=i skip-fields=f skip-chars=s check-chars=w zero-terminated=z")
	if !ok {
		return 1
	}
	if len(files) > 2 {
		return c.misuse("extra operand ‘%s’", files[2])
	}
	number := func(flag byte, what string) (int, bool) {
		n, err := strconv.Atoi(cmpOr(opts[flag], "0"))
		if err != nil {
			c.fail("%s: invalid number of %s", opts[flag], what)
		}
		return n, err == nil
	}
	fields, ok1 := number('f', "fields to skip")
	skip, ok2 := number('s', "bytes to skip")
	width, ok3 := number('w', "bytes to compare")
	if !ok1 || !ok2 || !ok3 {
		return 1
	}
	key := func(line string) string {
		for range fields {
			line = strings.TrimLeft(line, " \t")
			line = line[len(line)-len(strings.TrimLeftFunc(line, func(r rune) bool { return r != ' ' && r != '\t' })):]
		}
		line = line[min(skip, len(line)):]
		if opts.has('w') {
			line = line[:min(width, len(line))]
		}
		if opts.has('i') {
			line = strings.ToLower(line)
		}
		return line
	}
	if len(files) == 2 {
		out, err := c.create(files[1], false)
		if err != nil {
			return c.fail("%s: %s", files[1], err)
		}
		c.out = out
	}
	return c.each(files[:min(len(files), 1)], func(_ string, r io.Reader) {
		previous, last, count := "", "", 0
		flush := func() {
			if count == 0 || opts.has('d') && count < 2 || opts.has('u') && count > 1 {
				return
			}
			if opts.has('c') {
				c.printf("%7d ", count)
			}
			c.printf("%s\n", previous)
		}
		for line := range c.lines(r) {
			k := key(line)
			if count > 0 && k == last {
				count++
				if opts.has('D') {
					if count == 2 {
						c.printf("%s\n", previous)
					}
					c.printf("%s\n", line)
				}
				continue
			}
			if !opts.has('D') {
				flush()
			}
			previous, last, count = line, k, 1
		}
		if !opts.has('D') {
			flush()
		}
	})
}

func wc(c *call) int {
	opts, files, ok := c.options("lwcmL", "lines=l words=w bytes=c chars=m max-line-length=L total=T: files0-from=F:")
	if !ok {
		return 1
	}
	if !opts.has('l') && !opts.has('w') && !opts.has('c') && !opts.has('m') && !opts.has('L') {
		opts['l'], opts['w'], opts['c'] = "", "", ""
	}
	type counts struct{ lines, words, chars, bytes, longest int }
	var total counts
	columns := 0
	for _, flag := range []byte("lwcmL") {
		columns += boolInt(opts.has(flag))
	}
	// The width comes from the size of the files, before anything is read.
	width := 1
	if columns > 1 || len(files) > 1 {
		size := int64(0)
		for _, name := range files {
			if info, err := c.fs.Stat(c.cred(), c.abs(name), true); name == "-" || err == nil && info.Kind != vfs.File {
				width = 7
			} else if err == nil {
				size += info.Size
			}
		}
		if len(files) == 0 {
			width = 7
		}
		width = max(width, len(strconv.FormatInt(size, 10)))
	}
	row := func(n counts, name string) {
		var cells []string
		for i, v := range []int{n.lines, n.words, n.chars, n.bytes, n.longest} {
			if opts.has("lwmcL"[i]) {
				cells = append(cells, fmt.Sprintf("%*d", width, v))
			}
		}
		if name != "" {
			cells = append(cells, name)
		}
		c.printf("%s\n", strings.Join(cells, " "))
	}
	names := files
	if len(files) == 0 {
		names = []string{"-"}
	}
	status := 0
	for _, name := range names {
		r, err := c.input(name)
		if err != nil {
			status = c.fail("%s: %s", name, err)
			continue
		}
		var n counts
		if name != "-" && c.isDir(name) {
			status = c.fail("%s: %s", name, vfs.ErrIsDir)
		} else {
			word, line := false, 0
			c.copy(writerFunc(func(p []byte) (int, error) {
				n.bytes += len(p)
				for _, ch := range p {
					switch {
					case ch == '\n':
						n.lines++
						n.longest, line = max(n.longest, line), 0
					case ch == '\t':
						line += 8 - line%8
					case ch >= ' ' && ch != 0x7f && ch&0xc0 != 0x80:
						line++
					}
					if ch&0xc0 != 0x80 {
						n.chars++
					}
					if ch == ' ' || ch >= '\t' && ch <= '\r' {
						word = false
					} else if !word && (ch > ' ' && ch != 0x7f) {
						n.words++
						word = true
					}
				}
				return len(p), nil
			}), r)
			n.longest = max(n.longest, line)
		}
		total = counts{total.lines + n.lines, total.words + n.words, total.chars + n.chars, total.bytes + n.bytes, max(total.longest, n.longest)}
		if len(files) == 0 {
			name = ""
		}
		row(n, name)
	}
	if len(files) > 1 {
		row(total, "total")
	}
	return status
}

type writerFunc func(p []byte) (int, error)

func (f writerFunc) Write(p []byte) (int, error) { return f(p) }

func whoami(c *call) int {
	_, args, ok := c.options("", "")
	if !ok {
		return 1
	}
	if len(args) > 0 {
		return c.misuse("extra operand ‘%s’", args[0])
	}
	c.printf("%s\n", c.user.Name)
	return 0
}

// ask prints a question and reads the answer.
func (c *call) ask(format string, args ...any) bool {
	fmt.Fprintf(c.err, c.called+": "+format+" ", args...)
	line, _ := readLine(bufio.NewReaderSize(oneByOne{c.in}, 16))
	return line != "" && line[0]|0x20 == 'y'
}

// oneByOne leaves everything after the answer to others.
type oneByOne struct{ io.Reader }

func (r oneByOne) Read(p []byte) (int, error) { return r.Reader.Read(p[:min(1, len(p))]) }

func rm(c *call) int {
	opts, files, ok := c.options("rRfivdI", "recursive=r force=f verbose=v dir=d interactive=i preserve-root=P no-preserve-root=N one-file-system=o")
	if !ok {
		return 1
	}
	recursive := opts.has('r') || opts.has('R')
	if len(files) == 0 {
		if opts.has('f') {
			return 0
		}
		return c.misuse("missing operand")
	}
	status := 0
	if opts.has('I') && (len(files) > 3 || recursive) {
		what := fmt.Sprintf("remove %d arguments", len(files))
		if len(files) == 1 {
			what = "remove 1 argument"
		}
		if recursive {
			what += " recursively"
		}
		if !c.ask("%s?", what) {
			return 0
		}
	}
	kind := func(info vfs.Info) string {
		switch info.Kind {
		case vfs.Dir:
			return "directory"
		case vfs.Symlink:
			return "symbolic link"
		case vfs.Fifo:
			return "fifo"
		case vfs.Socket:
			return "socket"
		case vfs.Device:
			return "character special file"
		case vfs.BlockDevice:
			return "block special file"
		}
		if info.Size == 0 {
			return "regular empty file"
		}
		return "regular file"
	}
	allowed := func(name string, info vfs.Info) bool {
		if opts.has('i') {
			return c.ask("remove %s '%s'?", kind(info), name)
		}
		if opts.has('f') || !c.fromTTY(c.in) || info.Kind == vfs.Symlink || c.fs.Allowed(c.cred(), c.abs(name), 2) {
			return true
		}
		return c.ask("remove write-protected %s '%s'?", kind(info), name)
	}
	var remove func(name string, info vfs.Info, depth int) bool
	remove = func(name string, info vfs.Info, depth int) bool {
		if !c.alive() || depth > 200 {
			return false
		}
		if info.Kind == vfs.Dir {
			if !recursive && !opts.has('d') {
				status = c.fail("cannot remove '%s': %s", name, vfs.ErrIsDir)
				return false
			}
			entries, err := c.fs.ReadDir(c.cred(), c.abs(name))
			if err != nil {
				status = c.fail("cannot remove '%s': %s", name, err)
				return false
			}
			if recursive && len(entries) > 0 {
				if opts.has('i') && !c.ask("descend into directory '%s'?", name) {
					return false
				}
				all := true
				for _, entry := range entries {
					all = remove(strings.TrimSuffix(name, "/")+"/"+entry.Name, entry, depth+1) && all
				}
				if !all {
					return false
				}
			}
		}
		if !allowed(name, info) {
			return false
		}
		if err := c.fs.Remove(c.cred(), c.abs(name), false, info.Kind == vfs.Dir); err != nil {
			if err == vfs.ErrNotExist && opts.has('f') {
				return true // another process was faster
			}
			status = c.fail("cannot remove '%s': %s", name, err)
			return false
		}
		if opts.has('v') {
			if info.Kind == vfs.Dir {
				c.printf("removed directory '%s'\n", name)
			} else {
				c.printf("removed '%s'\n", name)
			}
		}
		return true
	}
	for _, name := range files {
		base := path.Base(name)
		info, err := c.fs.Stat(c.cred(), c.abs(name), false)
		if name == "" && err == nil {
			err = vfs.ErrNotExist
		}
		if err != nil {
			if err != vfs.ErrNotExist && err != vfs.ErrNotDir || !opts.has('f') {
				status = c.fail("cannot remove '%s': %s", name, err)
			}
			continue
		}
		if recursive && (base == "." || base == "..") {
			status = c.fail("refusing to remove '.' or '..' directory: skipping '%s'", name)
			continue
		}
		if recursive && path.Clean(c.abs(name)) == "/" && !opts.has('N') {
			same := ""
			if name != "/" {
				same = " (same as '/')"
			}
			status = c.fail("it is dangerous to operate recursively on '%s'%s\n%s: use --no-preserve-root to override this failsafe", name, same, c.called)
			continue
		}
		plain := !opts.has('v') && !opts.has('i') && (opts.has('f') || !c.fromTTY(c.in) || c.user.UID == 0)
		if plain && recursive && c.fs.Remove(c.cred(), c.abs(name), true, false) == nil { // at once
			continue
		}
		remove(name, info, 0)
	}
	return status
}

func copyMove(c *call) int {
	opts, files, ok := c.options("rRafpvinuTt:dLPHlsbxS:", "recursive=r archive=a force=f verbose=v target-directory=t: no-target-directory=T no-clobber=n update=u interactive=i preserve=p no-preserve=Y no-dereference=P dereference=L link=l symbolic-link=s backup=b suffix=S one-file-system=x parents=A reflink=E sparse=B attributes-only=O remove-destination=D strip-trailing-slashes=Z context=C no-copy=N debug=G")
	if !ok {
		return 1
	}
	move := c.args[0] == "mv"
	target, has := opts['t']
	if len(files) == 0 {
		return c.misuse("missing file operand")
	}
	if !has {
		if len(files) == 1 {
			return c.misuse("missing destination file operand after '%s'", files[0])
		}
		target, files = files[len(files)-1], files[:len(files)-1]
	}
	into := c.isDir(target) && !opts.has('T')
	if opts.has('T') && len(files) > 1 {
		return c.misuse("extra operand '%s'", files[1])
	}
	if (len(files) > 1 || has) && !into {
		if _, err := c.fs.Stat(c.cred(), c.abs(target), true); err != nil {
			return c.fail("target '%s': %s", target, err)
		}
		return c.fail("target '%s': %s", target, vfs.ErrNotDir)
	}
	recursive := opts.has('r') || opts.has('R') || opts.has('a')
	keepLinks := opts.has('d') || opts.has('P') || opts.has('a') || recursive && !opts.has('L') && !opts.has('H') || move
	keep := opts.has('p') || opts.has('a')
	status := 0
	for _, name := range files {
		dest := target
		if into {
			dest = strings.TrimSuffix(target, "/") + "/" + path.Base(name)
			if opts.has('A') {
				dest = strings.TrimSuffix(target, "/") + "/" + strings.Trim(name, "/")
				c.fs.Mkdir(c.cred(), c.abs(path.Dir(dest)), 0o755)
			}
		}
		info, err := c.fs.Stat(c.cred(), c.abs(name), !keepLinks)
		if err != nil {
			status = c.fail("cannot stat '%s': %s", name, err)
			continue
		}
		if info.Kind == vfs.Dir && !recursive && !move {
			status = c.fail("-r not specified; omitting directory '%s'", name)
			continue
		}
		old, missing := c.fs.Stat(c.cred(), c.abs(dest), !move)
		if missing == nil {
			switch {
			case old.Inode == info.Inode && old.Mount == info.Mount && info.Inode != 0:
				status = c.fail("'%s' and '%s' are the same file", name, dest)
				continue
			case old.Kind == vfs.Dir && info.Kind != vfs.Dir:
				status = c.fail("cannot overwrite directory '%s' with non-directory '%s'", dest, name)
				if !move {
					status = c.fail("cannot overwrite directory '%s' with non-directory", dest)
				}
				continue
			case old.Kind != vfs.Dir && info.Kind == vfs.Dir:
				status = c.fail("cannot overwrite non-directory '%s' with directory '%s'", dest, name)
				continue
			case opts.has('n'):
				continue
			case opts.has('u') && !info.ModTime.After(old.ModTime) && opts['u'] != "all":
				continue
			case opts.has('i') || move && !opts.has('f') && c.fromTTY(c.in) && old.Kind != vfs.Symlink && !c.fs.Allowed(c.cred(), c.abs(dest), 2):
				question := fmt.Sprintf("overwrite '%s'?", dest)
				if !c.fs.Allowed(c.cred(), c.abs(dest), 2) && old.Kind != vfs.Symlink {
					question = fmt.Sprintf("replace '%s', overriding mode %04o (%s)?", dest, old.Perm, modeString(old)[1:])
				}
				if !c.ask("%s", question) {
					status = 1
					continue
				}
			}
			if opts.has('b') && old.Kind != vfs.Dir {
				c.fs.Rename(c.cred(), c.abs(dest), c.abs(dest+cmpOr(opts['S'], "~")))
			}
		}
		if info.Kind == vfs.Dir && strings.HasPrefix(path.Clean(c.abs(dest))+"/", path.Clean(c.abs(name))+"/") {
			if move {
				status = c.fail("cannot move '%s' to a subdirectory of itself, '%s'", name, dest)
			} else {
				c.fs.Mkdir(c.cred(), c.abs(dest), info.Perm)
				status = c.fail("cannot copy a directory, '%s', into itself, '%s'", name, dest)
			}
			continue
		}
		if move {
			if err := c.fs.Rename(c.cred(), c.abs(name), c.abs(dest)); err != nil {
				status = c.fail("cannot move '%s' to '%s': %s", name, dest, err)
			} else if opts.has('v') {
				c.printf("renamed '%s' -> '%s'\n", name, dest)
			}
			continue
		}
		switch {
		case opts.has('s'):
			err = c.fs.Symlink(c.cred(), name, c.abs(dest))
		case opts.has('l'):
			err = c.fs.Link(c.cred(), c.abs(name), c.abs(dest))
		default:
			copier := &copying{c: c, keepLinks: keepLinks, keep: keep, force: opts.has('f') || opts.has('D'), verbose: opts.has('v')}
			copier.copy(name, dest, info, 0)
			status = max(status, copier.status)
			continue
		}
		if err != nil {
			status = c.fail("cannot create link '%s' to '%s': %s", dest, name, err)
		} else if opts.has('v') {
			c.printf("'%s' -> '%s'\n", name, dest)
		}
	}
	return status
}

type copying struct {
	c                               *call
	keepLinks, keep, force, verbose bool
	status                          int
}

func (o *copying) copy(from, to string, info vfs.Info, depth int) {
	c := o.c
	if !c.alive() || depth > 100 {
		return
	}
	source, dest := c.abs(from), c.abs(to)
	old, missing := c.fs.Stat(c.cred(), dest, true)
	perm := info.Perm
	if !o.keep {
		perm &^= c.umask
	}
	say := func() {
		if o.verbose {
			c.printf("'%s' -> '%s'\n", from, to)
		}
	}
	switch info.Kind {
	case vfs.Dir:
		entries, err := c.fs.ReadDir(c.cred(), source)
		if err != nil {
			o.status = c.fail("cannot access '%s': %s", from, err)
			return
		}
		if missing != nil {
			if err := c.fs.Mkdir(c.cred(), dest, perm|0o700); err != nil {
				o.status = c.fail("cannot create directory '%s': %s", to, err)
				return
			}
			say()
		}
		for _, entry := range entries {
			if !o.keepLinks && entry.Kind == vfs.Symlink {
				followed, err := c.fs.Stat(c.cred(), source+"/"+entry.Name, true)
				if err != nil {
					o.status = c.fail("cannot stat '%s/%s': %s", from, entry.Name, err)
					continue
				}
				entry.Kind, entry.Perm = followed.Kind, followed.Perm
			}
			o.copy(strings.TrimSuffix(from, "/")+"/"+entry.Name, strings.TrimSuffix(to, "/")+"/"+entry.Name, entry, depth+1)
		}
		if missing != nil {
			c.fs.Chmod(c.cred(), dest, perm)
		}
	case vfs.Symlink:
		c.fs.Remove(c.cred(), dest, false, false)
		if err := c.fs.Symlink(c.cred(), info.Target, dest); err != nil {
			o.status = c.fail("cannot create symbolic link '%s': %s", to, err)
			return
		}
		say()
		return
	default:
		r, err := c.fs.Open(c.cred(), source)
		if err != nil {
			o.status = c.fail("cannot open '%s' for reading: %s", from, err)
			return
		}
		if missing == nil && old.Kind == vfs.Dir {
			o.status = c.fail("cannot overwrite directory '%s' with non-directory", to)
			return
		}
		if missing != nil {
			if strings.HasSuffix(to, "/") {
				o.status = c.fail("cannot create regular file '%s': %s", to, vfs.ErrNotDir)
				return
			}
		} else if o.force && !c.fs.Allowed(c.cred(), dest, 2) {
			c.fs.Remove(c.cred(), dest, false, false)
		}
		if err := c.fs.Create(c.cred(), dest, perm, true); err != nil {
			o.status = c.fail("cannot create regular file '%s': %s", to, err)
			return
		}
		say()
		if _, err := c.copy(&fileWriter{fs: c.fs, cred: c.cred(), path: dest}, r); err != nil {
			o.status = c.fail("error writing '%s': %s", to, err)
			return
		}
	}
	if o.keep {
		c.fs.Chown(c.cred(), dest, info.UID, info.GID, false)
		c.fs.Chmod(c.cred(), dest, info.Perm)
		c.fs.SetTimes(c.cred(), dest, info.Accessed, info.ModTime)
	}
}

func ln(c *call) int {
	opts, files, ok := c.options("sfnvrTibPLdFt:S:", "symbolic=s force=f verbose=v no-dereference=n relative=r no-target-directory=T interactive=i backup=b physical=P logical=L target-directory=t: suffix=S:")
	if !ok {
		return 1
	}
	if len(files) == 0 {
		return c.misuse("missing file operand")
	}
	target, has := opts['t']
	if !has {
		if len(files) == 1 {
			target = "."
		} else {
			target, files = files[len(files)-1], files[:len(files)-1]
		}
	}
	into := c.isDir(target) && !opts.has('T')
	if info, err := c.fs.Stat(c.cred(), c.abs(target), false); opts.has('n') && err == nil && info.Kind == vfs.Symlink {
		into = false
	}
	if (len(files) > 1 || has) && !into {
		return c.fail("target '%s': %s", target, vfs.ErrNotDir)
	}
	status := 0
	for _, source := range files {
		dest := target
		if into {
			if dest = strings.TrimSuffix(target, "/") + "/" + path.Base(source); target == "." {
				dest = "./" + path.Base(source)
			}
		}
		if !opts.has('s') {
			info, err := c.fs.Stat(c.cred(), c.abs(source), opts.has('L'))
			if err != nil {
				status = c.fail("failed to access '%s': %s", source, err)
				continue
			}
			if info.Kind == vfs.Dir {
				status = c.fail("%s: hard link not allowed for directory", source)
				continue
			}
		}
		if old, err := c.fs.Stat(c.cred(), c.abs(dest), false); err == nil && (opts.has('f') || opts.has('i')) {
			if old.Kind == vfs.Dir {
				status = c.fail("%s: cannot overwrite directory", dest)
				continue
			}
			if opts.has('i') && !opts.has('f') && !c.ask("replace '%s'?", dest) {
				status = 1
				continue
			}
			c.fs.Remove(c.cred(), c.abs(dest), false, false)
		}
		link, kind, arrow := source, "symbolic", "->"
		var err error
		if opts.has('s') {
			if opts.has('r') {
				link = relativePath(path.Dir(path.Clean(c.abs(dest))), path.Clean(c.abs(source)))
			}
			err = c.fs.Symlink(c.cred(), link, c.abs(dest))
		} else {
			kind, arrow = "hard", "=>"
			err = c.fs.Link(c.cred(), c.abs(source), c.abs(dest))
		}
		if err != nil {
			if text := fmt.Sprintf("failed to create %s link '%s'", kind, dest); kind == "symbolic" || err == vfs.ErrExist {
				status = c.fail("%s: %s", text, err)
			} else {
				status = c.fail("%s => '%s': %s", text, source, err)
			}
			continue
		}
		if opts.has('v') {
			c.printf("'%s' %s '%s'\n", dest, arrow, link)
		}
	}
	return status
}

func relativePath(from, to string) string {
	a, b := strings.Split(strings.Trim(from, "/"), "/"), strings.Split(strings.Trim(to, "/"), "/")
	if from == "/" {
		a = nil
	}
	for len(a) > 0 && len(b) > 1 && a[0] == b[0] {
		a, b = a[1:], b[1:]
	}
	return strings.Repeat("../", len(a)) + strings.Join(b, "/")
}

func chown(c *call) int {
	opts, files, ok := c.options("RfvchHLP", "recursive=R silent=f quiet=f verbose=v changes=c no-dereference=h dereference=D reference=e: from=F: preserve-root=p no-preserve-root=N")
	if !ok {
		return 1
	}
	group := c.args[0] == "chgrp"
	uid, gid := -1, -1
	spec := ""
	if name, ok := opts['e']; ok {
		info, err := c.fs.Stat(c.cred(), c.abs(name), true)
		if err != nil {
			return c.fail("failed to get attributes of '%s': %s", name, err)
		}
		if gid = info.GID; !group {
			uid = info.UID
		}
	} else {
		if len(files) == 0 {
			return c.misuse("missing operand")
		}
		spec, files = files[0], files[1:]
	}
	if len(files) == 0 {
		return c.misuse("missing operand after ‘%s’", spec)
	}
	if spec != "" {
		owner, groupName, both := strings.Cut(spec, ":")
		if group {
			owner, groupName, both = "", spec, true
		} else if !both && strings.Contains(spec, ".") {
			if _, known := c.findUser(spec); !known {
				owner, groupName, both = strings.Cut(spec, ".")
			}
		}
		if owner != "" {
			if u, ok := c.findUser(owner); ok {
				if uid = u.UID; both && groupName == "" {
					gid = u.GID
				}
			} else if n, err := strconv.Atoi(owner); err == nil && n >= 0 {
				if uid = n; both && groupName == "" {
					return c.fail("invalid spec: ‘%s’", spec)
				}
			} else {
				return c.fail("invalid user: ‘%s’", spec)
			}
		}
		if groupName != "" {
			_, groups := c.accountFiles()
			for _, g := range groups {
				if g.name == groupName {
					gid = g.gid
				}
			}
			if n, err := strconv.Atoi(groupName); gid < 0 && err == nil && n >= 0 {
				gid = n
			}
			if gid < 0 {
				return c.fail("invalid group: ‘%s’", spec)
			}
		}
	}
	status := 0
	change := func(name string, info vfs.Info) {
		err := c.fs.Chown(c.cred(), c.abs(name), uid, gid, !opts.has('h') && !opts.has('R'))
		what := "ownership"
		if group {
			what = "group"
		}
		if err != nil {
			if status = 1; !opts.has('f') {
				c.fail("changing %s of '%s': %s", what, name, err)
			}
			return
		}
		if !opts.has('v') && !opts.has('c') {
			return
		}
		before, after := c.groupName(info.GID), c.groupName(max(gid, 0))
		if !group {
			before, after = c.userName(info.UID), c.userName(uid)
			if uid < 0 {
				after = ""
			}
			if gid >= 0 {
				before, after = before+":"+c.groupName(info.GID), after+":"+c.groupName(gid)
			}
		}
		if (uid < 0 || uid == info.UID) && (gid < 0 || gid == info.GID) {
			if opts.has('v') {
				c.printf("%s of '%s' retained as %s\n", what, name, after)
			}
			return
		}
		c.printf("changed %s of '%s' from %s to %s\n", what, name, before, after)
	}
	for _, file := range files {
		info, err := c.fs.Stat(c.cred(), c.abs(file), !opts.has('h'))
		if err != nil {
			if status = 1; !opts.has('f') {
				c.fail("cannot access '%s': %s", file, err)
			}
			continue
		}
		if opts.has('R') && info.Kind == vfs.Dir {
			c.walk(file, func(name string, info vfs.Info, _ int) bool { change(name, info); return true })
		} else {
			change(file, info)
		}
	}
	return status
}

func du(c *call) int {
	opts, files, ok := c.options("shakmcxd:bB:0lSLPHDt:X:", "summarize=s human-readable=h all=a max-depth=d bytes=b total=c one-file-system=x apparent-size=A block-size=B null=0 count-links=l separate-dirs=S dereference=L threshold=t: exclude=e: time=T si=I inodes=i")
	if !ok {
		return 1
	}
	depth := 1 << 30
	if opts.has('d') {
		n, err := strconv.Atoi(opts['d'])
		if err != nil || n < 0 {
			return c.misuse("invalid maximum depth ‘%s’", opts['d'])
		}
		depth = n
	}
	if opts.has('s') {
		if opts.has('a') {
			return c.misuse("cannot both summarize and show all entries")
		}
		if opts.has('d') && depth > 0 {
			c.fail("warning: summarizing conflicts with --max-depth=%d", depth)
			c.printfErr("Try 'du --help' for more information.\n")
			return 1
		}
		depth = 0
	}
	if len(files) == 0 {
		files = []string{"."}
	}
	apparent := opts.has('b') || opts.has('A')
	unit := int64(1024)
	switch {
	case opts.has('b'):
		unit = 1
	case opts.has('m'):
		unit = 1 << 20
	case opts.has('B'):
		n, err := parseSize(opts['B'])
		if err != nil || n <= 0 {
			return c.fail("invalid --block-size argument '%s'", opts['B'])
		}
		unit = n
	}
	end := "\n"
	if opts.has('0') {
		end = "\x00"
	}
	row := func(size int64, name string) {
		text := strconv.FormatInt((size+unit-1)/unit, 10)
		if opts.has('h') {
			text = humanSize(size)
		}
		c.printf("%s\t%s%s", text, name, end)
	}
	seen := map[uint64]bool{}
	status := 0
	var total int64
	var measure func(name string, info vfs.Info, level int, mount vfs.Mount) int64
	measure = func(name string, info vfs.Info, level int, mount vfs.Mount) int64 {
		if !c.alive() || opts.has('e') && match(opts['e'], path.Base(name)) || opts.has('x') && info.Mount != mount {
			return 0
		}
		if info.Links > 1 && info.Kind != vfs.Dir && !opts.has('l') {
			if seen[info.Inode] {
				return 0
			}
			seen[info.Inode] = true
		}
		size := blocks(info) * 1024
		if apparent {
			if size = info.Size; info.Kind == vfs.Dir && opts.has('A') && !opts.has('b') {
				size = 0
			}
		}
		if info.Kind == vfs.Dir && level < 200 {
			entries, err := c.fs.ReadDir(c.cred(), c.abs(name))
			if err != nil {
				status = c.fail("cannot read directory '%s': %s", name, err)
			}
			if info.Mount.Kind == vfs.Disk {
				entries = diskOrder(entries)
			}
			for _, entry := range entries {
				inside := measure(strings.TrimSuffix(name, "/")+"/"+entry.Name, entry, level+1, mount)
				if !opts.has('S') || entry.Kind != vfs.Dir {
					size += inside
				}
			}
		}
		if level <= depth && (level == 0 || info.Kind == vfs.Dir || opts.has('a')) {
			row(size, name)
		}
		return size
	}
	for _, name := range files {
		info, err := c.fs.Stat(c.cred(), c.abs(name), opts.has('L') || opts.has('H') || opts.has('D'))
		if err != nil {
			status = c.fail("cannot access '%s': %s", name, err)
			continue
		}
		total += measure(name, info, 0, info.Mount)
	}
	if opts.has('c') {
		row(total, "total")
	}
	return status
}

func mktemp(c *call) int {
	opts, args, ok := c.options("dqtup:V", "directory=d quiet=q dry-run=u tmpdir=p suffix=s:")
	if !ok {
		return 1
	}
	if len(args) > 1 {
		return c.misuse("too many templates")
	}
	directory := cmpOr(opts['p'], c.vars["TMPDIR"].String(), "/tmp")
	name := "tmp.XXXXXXXXXX"
	if len(args) > 0 {
		name = args[0]
	}
	suffix := opts['s']
	if at := strings.LastIndexByte(name, 'X'); at >= 0 && !opts.has('s') {
		name, suffix = name[:at+1], name[at+1:]
	}
	if len(name)-len(strings.TrimRight(name, "X")) < 3 {
		return c.fail("too few X's in template ‘%s’", name+suffix)
	}
	if len(args) == 0 || opts.has('t') || opts.has('p') {
		if opts.has('t') && strings.Contains(name, "/") {
			return c.fail("invalid template, ‘%s’, contains directory separator", name)
		}
		name = strings.TrimSuffix(directory, "/") + "/" + name
	}
	template := name + suffix
	const letters = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
	b := []byte(name)
	for i := len(b) - 1; i >= 0 && b[i] == 'X'; i-- {
		b[i] = letters[randomInt(len(letters))]
	}
	name = string(b) + suffix
	var err error
	what := "file"
	switch {
	case opts.has('u'):
	case opts.has('d'):
		what = "directory"
		err = c.fs.Mkdir(c.cred(), c.abs(name), 0o700)
	default:
		err = c.fs.Create(c.cred(), c.abs(name), 0o600, false)
	}
	if err != nil {
		if !opts.has('q') {
			c.fail("failed to create %s via template ‘%s’: %s", what, template, err)
		}
		return 1
	}
	c.printf("%s\n", name)
	return 0
}

func fileCommand(c *call) int {
	opts, files, ok := c.options("bikLszhNrvpnf:m:F:e:", "brief=b mime=i mime-type=t mime-encoding=E dereference=L no-dereference=h files-from=f separator=F uncompress=z no-pad=N keep-going=k special-files=s raw=r")
	if !ok {
		return 1
	}
	if name, ok := opts['f']; ok {
		r, err := c.input(name)
		if err != nil {
			return c.fail("Cannot open `%s' (%s)", name, err)
		}
		files = append(c.slurp(r), files...)
	}
	if len(files) == 0 {
		c.replay("file")
		return 1
	}
	width := 0
	for _, name := range files {
		width = max(width, utf8.RuneCountInString(name))
	}
	for _, name := range files {
		kind, mime := c.identifyFile(name, opts.has('L'))
		switch {
		case opts.has('i'):
			kind = mime
		case opts.has('t'):
			kind, _, _ = strings.Cut(mime, ";")
		case opts.has('E'):
			_, kind, _ = strings.Cut(mime, "charset=")
		}
		if opts.has('b') {
			c.printf("%s\n", kind)
			continue
		}
		pad := width - utf8.RuneCountInString(name) + 1
		if opts.has('N') {
			pad = 1
		}
		if name == "-" {
			name = "/dev/stdin"
		}
		c.printf("%s%s%s%s\n", name, cmpOr(opts['F'], ":"), strings.Repeat(" ", max(1, pad)), kind)
	}
	return 0
}

// identifyFile says what a file contains, in words and as a MIME type.
func (c *call) identifyFile(name string, follow bool) (kind, mime string) {
	var data string
	if name == "-" {
		b, _ := io.ReadAll(io.LimitReader(c.in, 1<<20))
		data = string(b)
	} else {
		info, err := c.fs.Stat(c.cred(), c.abs(name), follow)
		if err != nil {
			text := "cannot open `" + name + "' (" + err.Error() + ")"
			return text, text
		}
		switch info.Kind {
		case vfs.Dir:
			kind := "directory"
			switch {
			case info.Perm&0o1000 != 0:
				kind = "sticky, directory"
			case info.Perm&0o2000 != 0:
				kind = "setgid, directory"
			}
			return kind, "inode/directory; charset=binary"
		case vfs.Symlink:
			if _, err := c.fs.Stat(c.cred(), c.abs(name), true); err != nil {
				return "broken symbolic link to " + info.Target, "inode/symlink; charset=binary"
			}
			return "symbolic link to " + info.Target, "inode/symlink; charset=binary"
		case vfs.Device:
			return fmt.Sprintf("character special (%d/%d)", info.Rdev[0], info.Rdev[1]), "inode/chardevice; charset=binary"
		case vfs.BlockDevice:
			return fmt.Sprintf("block special (%d/%d)", info.Rdev[0], info.Rdev[1]), "inode/blockdevice; charset=binary"
		case vfs.Fifo:
			return "fifo (named pipe)", "inode/fifo; charset=binary"
		case vfs.Socket:
			return "socket", "inode/socket; charset=binary"
		}
		if !c.fs.Allowed(c.cred(), c.abs(name), 4) {
			text := "regular file, no read permission"
			if info.Size == 0 {
				text = "empty"
			}
			return text, "application/octet-stream; charset=binary"
		}
		if info.Size == 0 {
			if strings.HasPrefix(c.abs(name), "/proc/") {
				return "empty", "inode/x-empty; charset=binary"
			}
			return "empty", "inode/x-empty; charset=binary"
		}
		data, _ = c.readFile(name)
		prefix := ""
		if info.Perm&0o4000 != 0 {
			prefix = "setuid "
		}
		if info.Perm&0o2000 != 0 {
			prefix += "setgid "
		}
		defer func() { kind = prefix + kind }()
	}
	switch {
	case data == "":
		return "empty", "inode/x-empty; charset=binary"
	case strings.HasPrefix(data, "\x7fELF"):
		kind := elfKind(data)
		_, isCompiled := compiled([]byte(data))
		if isCompiled || c.Host.identify([]byte(data)) != "" {
			kind = "ELF 64-bit LSB pie executable, x86-64, version 1 (SYSV), dynamically linked, interpreter /lib64/ld-linux-x86-64.so.2, BuildID[sha1]=" + hex.EncodeToString([]byte(identity([]byte(data)))) + ", for GNU/Linux 3.2.0, " + map[bool]string{true: "not "}[isCompiled] + "stripped"
		}
		mime := "application/x-executable; charset=binary"
		if strings.Contains(kind, "pie") {
			mime = "application/x-pie-executable; charset=binary"
		} else if strings.Contains(kind, "shared") {
			mime = "application/x-sharedlib; charset=binary"
		}
		return kind, mime
	case strings.HasPrefix(data, "\x1f\x8b"):
		kind := "gzip compressed data"
		if len(data) > 10 && data[3]&8 != 0 {
			if end := strings.IndexByte(data[10:], 0); end > 0 {
				kind += ", was \"" + data[10:10+end] + "\""
			}
		}
		if len(data) >= 18 {
			b := []byte(data)
			if when := little(b[4:]); when != 0 {
				kind += ", last modified: " + time.Unix(int64(when), 0).UTC().Format("Mon Jan _2 15:04:05 2006")
			}
			switch b[8] {
			case 2:
				kind += ", max compression"
			case 4:
				kind += ", max speed"
			}
			kind += map[bool]string{true: ", from Unix", false: ", original size modulo 2^32 "}[b[9] == 3]
			if b[9] == 3 {
				kind += ", original size modulo 2^32 "
			}
			kind += strconv.FormatUint(uint64(little(b[len(b)-4:])), 10)
		}
		return kind, "application/gzip; charset=binary"
	case len(data) > 262 && data[257:262] == "ustar":
		if data[262] == ' ' {
			return "POSIX tar archive (GNU)", "application/x-tar; charset=binary"
		}
		return "POSIX tar archive", "application/x-tar; charset=binary"
	}
	for _, magic := range [][3]string{
		{"\xfd7zXZ\x00", "XZ compressed data, checksum CRC64", "application/x-xz"}, {"BZh", "bzip2 compressed data, block size = 900k", "application/x-bzip2"},
		{"\x28\xb5\x2f\xfd", "Zstandard compressed data (v0.8+), Dictionary ID: None", "application/zstd"},
		{"PK\x03\x04", "Zip archive data, at least v2.0 to extract, compression method=deflate", "application/zip"}, {"\x89PNG\r\n", "PNG image data", "image/png"},
		{"\xff\xd8\xff", "JPEG image data", "image/jpeg"}, {"GIF8", "GIF image data", "image/gif"}, {"%PDF-", "PDF document, version " + data[min(5, len(data)):min(8, len(data))], "application/pdf"},
		{"SQLite format 3\x00", "SQLite 3.x database", "application/vnd.sqlite3"}, {"!<arch>\ndebian", "Debian binary package (format 2.0)", "application/vnd.debian.binary-package"},
		{"MZ", "MS-DOS executable", "application/x-dosexec"}, {"UPX!", "data", "application/octet-stream"},
		{"-----BEGIN OPENSSH PRIVATE KEY-----", "OpenSSH private key", "text/plain"}, {"-----BEGIN CERTIFICATE-----", "PEM certificate", "text/plain"},
		{"ssh-rsa ", "OpenSSH RSA public key", "text/plain"}, {"ssh-ed25519 ", "OpenSSH ED25519 public key", "text/plain"}, {"ecdsa-sha2-", "OpenSSH ECDSA public key", "text/plain"},
	} {
		if strings.HasPrefix(data, magic[0]) {
			charset := "binary"
			if magic[2] == "text/plain" {
				charset = "us-ascii"
			}
			return magic[1], magic[2] + "; charset=" + charset
		}
	}
	return textKind(data)
}

func little(b []byte) uint32 {
	return uint32(b[0]) | uint32(b[1])<<8 | uint32(b[2])<<16 | uint32(b[3])<<24
}

// textKind describes data that has no known header.
func textKind(data string) (kind, mime string) {
	if len(data) == 1 {
		return "very short file (no magic)", "application/octet-stream; charset=binary"
	}
	text, charset := "ASCII text", "us-ascii"
	for i := range len(data) {
		if ch := data[i]; ch >= 0x80 {
			if text, charset = "Unicode text, UTF-8 text", "utf-8"; !utf8.ValidString(data) {
				if text, charset = "ISO-8859 text", "iso-8859-1"; ch < 0xa0 {
					text, charset = "Non-ISO extended-ASCII text", "unknown-8bit"
				}
			}
		} else if ch < ' ' && strings.IndexByte("\a\b\t\n\f\r\x1b", ch) < 0 || ch == 0x7f {
			return "data", "application/octet-stream; charset=binary"
		}
	}
	mime = "text/plain"
	first, _, _ := strings.Cut(data, "\n")
	name := ""
	if strings.HasPrefix(first, "#!") {
		fields := strings.Fields(first[2:])
		interpreter := ""
		if len(fields) > 0 {
			if interpreter = path.Base(fields[0]); interpreter == "env" && len(fields) > 1 {
				interpreter = fields[1]
			}
		}
		switch {
		case interpreter == "sh" || interpreter == "dash":
			name, mime = "POSIX shell script", "text/x-shellscript"
		case interpreter == "bash":
			name, mime = "Bourne-Again shell script", "text/x-shellscript"
		case strings.HasPrefix(interpreter, "python"):
			name, mime = "Python script", "text/x-script.python"
		case interpreter == "perl":
			name, mime = "Perl script", "text/x-perl"
		default:
			name = "a " + strings.Join(fields, " ") + " script"
		}
		text += " executable"
	} else if trimmed := strings.TrimSpace(data); strings.HasPrefix(trimmed, "{\"") && strings.HasSuffix(trimmed, "}") || strings.HasPrefix(trimmed, "[{") && strings.HasSuffix(trimmed, "]") {
		return "JSON text data", "application/json; charset=" + charset
	} else if strings.HasPrefix(strings.ToLower(trimmed), "<!doctype html") || strings.HasPrefix(strings.ToLower(trimmed), "<html") {
		name, mime = "HTML document", "text/html"
	} else if strings.HasPrefix(trimmed, "<?php") {
		name, mime = "PHP script", "text/x-php"
	} else if strings.HasPrefix(trimmed, "import ") || strings.HasPrefix(trimmed, "def ") {
		if strings.Contains(trimmed, "\nimport ") || strings.Contains(trimmed, "print(") || strings.HasPrefix(trimmed, "def ") {
			name, mime = "Python script", "text/x-script.python"
			text += " executable"
		}
	}
	longest := 0
	for line := range strings.SplitSeq(data, "\n") {
		longest = max(longest, len(line))
	}
	if longest > 300 {
		text += fmt.Sprintf(", with very long lines (%d)", longest)
	}
	switch returns := strings.Count(data, "\r\n"); {
	case returns > 0 && returns == strings.Count(data, "\n"):
		text += ", with CRLF line terminators"
	case returns > 0:
		text += ", with CRLF, LF line terminators"
	case !strings.Contains(data, "\n"):
		text += ", with no line terminators"
	}
	if strings.Contains(data, "\x1b") {
		text += ", with escape sequences"
	}
	if name != "" {
		text = name + ", " + text
	}
	return text, mime + "; charset=" + charset
}

func env(c *call) int {
	args := c.args[1:]
	if c.args[0] == "printenv" {
		end := "\n"
		for len(args) > 0 && (args[0] == "-0" || args[0] == "--null") {
			end, args = "\x00", args[1:]
		}
		status := 0
		for _, name := range args {
			if v, ok := c.vars[name]; ok && v.Exported {
				c.printf("%s%s", v.String(), end)
			} else {
				status = 1
			}
		}
		if len(args) == 0 {
			for _, name := range c.exported() {
				c.printf("%s=%s%s", name, c.vars[name].String(), end)
			}
		}
		return status
	}
	sub := c.subshell()
	end := "\n"
	forget := func(name string) { delete(sub.vars, name) }
	for len(args) > 0 && strings.HasPrefix(args[0], "-") {
		flag := args[0]
		args = args[1:]
		if flag == "--" {
			break
		}
		name, value, assigned := strings.Cut(flag, "=")
		take := func() bool {
			if !strings.HasPrefix(flag, "--") && len(flag) > 2 {
				value, assigned = flag[2:], true
			}
			if !assigned && len(args) == 0 {
				c.printfErr("env: option requires an argument -- '%s'\nTry 'env --help' for more information.\n", strings.TrimLeft(flag, "-"))
				return false
			}
			if !assigned {
				value, args = args[0], args[1:]
			}
			return true
		}
		switch {
		case flag == "-" || flag == "-i" || flag == "--ignore-environment":
			for name, v := range c.vars {
				if v.Exported {
					forget(name)
				}
			}
		case flag == "-0" || flag == "--null":
			end = "\x00"
		case flag == "-v" || flag == "--debug":
		case strings.HasPrefix(flag, "-u") || name == "--unset":
			if !take() {
				return 125
			}
			forget(value)
		case strings.HasPrefix(flag, "-C") || name == "--chdir":
			if !take() {
				return 125
			}
			if !c.isDir(value) {
				c.fail("cannot change directory to '%s': %s", value, vfs.ErrNotExist)
				return 125
			}
			sub.cwd = c.abs(value)
		case strings.HasPrefix(flag, "-S") || name == "--split-string":
			if !take() {
				return 125
			}
			args = append(strings.Fields(value), args...)
		default:
			if strings.HasPrefix(flag, "--") {
				c.printfErr("env: unrecognized option '%s'\n", flag)
			} else {
				c.printfErr("env: invalid option -- '%c'\n", flag[1])
			}
			c.printfErr("Try 'env --help' for more information.\n")
			return 125
		}
	}
	for len(args) > 0 && strings.Contains(args[0], "=") {
		name, value, _ := strings.Cut(args[0], "=")
		sub.export(name, value)
		args = args[1:]
	}
	run := &call{Shell: sub, args: []string{"env"}, called: "env"}
	if len(args) > 0 {
		return run.runProgram(args, nil, 0, 0)
	}
	for _, name := range sub.exported() {
		c.printf("%s=%s%s", name, sub.vars[name].String(), end)
	}
	return 0
}

func nice(c *call) int {
	args := c.args[1:]
	by := 10
	given := false
	for len(args) > 0 && len(args[0]) > 1 && args[0][0] == '-' {
		flag := args[0]
		if args = args[1:]; flag == "--" {
			break
		}
		value, ok := strings.CutPrefix(flag, "--adjustment=")
		if !ok {
			value = flag[1:]
			if flag[1] == 'n' || flag == "--adjustment" {
				if value = flag[2:]; flag == "--adjustment" {
					value = ""
				}
				if value == "" {
					if len(args) == 0 {
						c.misuse("option requires an argument -- 'n'")
						return 125
					}
					value, args = args[0], args[1:]
				}
			} else if strings.Trim(value, "-+0123456789") != "" {
				c.misuse("invalid option -- '%c'", flag[1])
				return 125
			}
		}
		n, err := strconv.Atoi(value)
		if err != nil {
			c.fail("invalid adjustment ‘%s’", value)
			return 125
		}
		by, given = n, true
	}
	if len(args) == 0 {
		if given {
			c.misuse("a command must be given with an adjustment")
			return 125
		}
		c.printf("%d\n", c.niceness)
		return 0
	}
	if by < 0 && c.user.UID != 0 {
		c.fail("cannot set niceness: Permission denied")
		by = 0
	}
	sub := c.subshell()
	sub.niceness = max(-20, min(19, c.niceness+by))
	return (&call{Shell: sub, args: c.args, called: c.called}).runProgram(args, nil, 0, 0)
}

func ionice(c *call) int {
	args := c.args[1:]
	class, level := "none", "0"
	var pids []string
	for len(args) > 0 && len(args[0]) > 1 && args[0][0] == '-' {
		flag := args[0]
		args = args[1:]
		if flag == "-t" || flag == "--ignore" {
			continue
		}
		value := flag[2:]
		if strings.HasPrefix(flag, "--") {
			_, value, _ = strings.Cut(flag, "=")
		}
		if value == "" && len(args) > 0 {
			value, args = args[0], args[1:]
		}
		switch {
		case flag[1] == 'p' || strings.HasPrefix(flag, "--pid"):
			pids = append(append(pids, value), args...)
			args = nil
		case flag[1] == 'c' || strings.HasPrefix(flag, "--class="):
			if class = value; len(value) == 1 && value >= "0" && value <= "3" {
				class = []string{"none", "realtime", "best-effort", "idle"}[value[0]-'0']
			} else if strings.Trim(value, "0123456789") == "" {
				return c.fail("unknown prio class %s", value)
			} else if !slices.Contains([]string{"none", "realtime", "best-effort", "idle"}, value) {
				return c.fail("unknown scheduling class: '%s'", value)
			}
		case flag[1] == 'n' || strings.HasPrefix(flag, "--classdata"):
			level = value
		default:
			return c.misuse("invalid option -- '%c'", flag[1])
		}
	}
	for _, pid := range pids {
		n, err := strconv.Atoi(pid)
		if err != nil {
			return c.fail("invalid PID argument: '%s'", pid)
		}
		if !slices.ContainsFunc(c.processes(), func(p process) bool { return p.pid == n }) {
			return c.fail("ioprio_get failed: No such process")
		}
		if class == "none" {
			c.printf("%s\n", c.ioClass())
		}
	}
	if len(pids) > 0 {
		return 0
	}
	if len(args) == 0 {
		c.printf("%s\n", c.ioClass())
		return 0
	}
	sub := c.subshell()
	sub.ioclass = class + ": prio " + level
	if class == "idle" {
		sub.ioclass = class
	}
	return (&call{Shell: sub, args: c.args, called: c.called}).runProgram(args, nil, 0, 0)
}

func (c *call) ioClass() string { return cmpOr(c.ioclass, "none: prio 0") }

func readlink(c *call) int {
	real := c.args[0] == "realpath"
	opts, files, ok := c.options("fenmqsvLPz", "canonicalize=f canonicalize-existing=e canonicalize-missing=m no-newline=n quiet=q silent=q zero=z strip=S no-symlinks=S logical=L physical=P relative-to=r: relative-base=b: verbose=v")
	if !ok {
		return 1
	}
	if len(files) == 0 {
		return c.misuse("missing operand")
	}
	status := 0
	end := "\n"
	if opts.has('z') {
		end = "\x00"
	}
	if opts.has('n') && !real {
		if len(files) > 1 {
			c.fail("ignoring --no-newline with multiple arguments")
		} else {
			end = ""
		}
	}
	canonical := func(name string) (string, error) {
		if real && (opts.has('s') || opts.has('S')) {
			return path.Clean(c.abs(name)), nil
		}
		where, err := c.fs.RealPath(c.cred(), c.abs(name))
		_, missing := c.fs.Stat(c.cred(), c.abs(name), true)
		switch {
		case err == nil && missing == nil:
			return where, nil
		case opts.has('m'):
			// Resolve as much as there is.
			full := path.Clean(c.abs(name))
			for dir := path.Dir(full); ; dir = path.Dir(dir) {
				if found, err := c.fs.RealPath(c.cred(), dir); err == nil {
					return path.Join(found, strings.TrimPrefix(full, dir)), nil
				}
				if dir == "/" {
					return full, nil
				}
			}
		case opts.has('e') || missing != vfs.ErrNotExist:
			return "", missing
		}
		// The last part may be missing.
		full := path.Clean(c.abs(name))
		for range 40 {
			info, err := c.fs.Stat(c.cred(), full, false)
			if err != nil || info.Kind != vfs.Symlink {
				break
			}
			target := info.Target
			if !strings.HasPrefix(target, "/") {
				target = path.Dir(full) + "/" + target
			}
			full = path.Clean(target)
		}
		dir, err := c.fs.RealPath(c.cred(), path.Dir(full))
		if err != nil || !c.isDir(dir) {
			return "", vfs.ErrNotExist
		}
		return path.Join(dir, path.Base(full)), nil
	}
	for _, name := range files {
		if real || opts.has('f') || opts.has('e') || opts.has('m') {
			where, err := canonical(name)
			if err != nil {
				if status = 1; real && !opts.has('q') || opts.has('v') {
					c.fail("%s: %s", name, err)
				}
				continue
			}
			if opts.has('r') {
				base, _ := canonical(opts['r'])
				if where = relativePath(base, where); where == "" {
					where = "."
				}
			}
			c.printf("%s%s", where, end)
			continue
		}
		info, err := c.fs.Stat(c.cred(), c.abs(name), false)
		if err != nil || info.Kind != vfs.Symlink {
			if status = 1; opts.has('v') {
				if err == nil {
					err = vfs.Error("Invalid argument")
				}
				c.fail("%s: %s", name, err)
			}
			continue
		}
		c.printf("%s%s", info.Target, end)
	}
	return status
}

func pathPart(c *call) int { // basename and dirname
	opts, args, ok := c.options("as:z", "multiple=a suffix=s zero=z")
	if !ok {
		return 1
	}
	if len(args) == 0 {
		return c.misuse("missing operand")
	}
	end := "\n"
	if opts.has('z') {
		end = "\x00"
	}
	if c.args[0] == "dirname" {
		for _, name := range args {
			trimmed := strings.TrimRight(name, "/")
			at := strings.LastIndexByte(trimmed, '/')
			switch {
			case trimmed == "" && name != "":
				name = "/"
			case at < 0:
				name = "."
			default:
				name = cmpOr(strings.TrimRight(trimmed[:at], "/"), "/")
			}
			c.printf("%s%s", name, end)
		}
		return 0
	}
	suffix := opts['s']
	if !opts.has('a') && !opts.has('s') {
		if len(args) > 2 {
			return c.misuse("extra operand ‘%s’", args[2])
		}
		if len(args) == 2 {
			suffix, args = args[1], args[:1]
		}
	}
	for _, name := range args {
		if name != "" {
			name = path.Base(name)
		}
		if name != suffix {
			name = strings.TrimSuffix(name, suffix)
		}
		c.printf("%s%s", name, end)
	}
	return 0
}

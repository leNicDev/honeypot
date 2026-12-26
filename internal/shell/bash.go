package shell

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"path"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"mvdan.cc/sh/v3/expand"
	"mvdan.cc/sh/v3/syntax"

	"honeypot/internal/vfs"
)

// More of bash's builtins.

// helpTexts has the short and the long help of every builtin, and the list of
// them all under "".
var helpTexts = sync.OnceValue(func() map[string][2]string {
	var texts map[string][2]string
	if err := json.Unmarshal(readImage("help"), &texts); err != nil {
		panic(err)
	}
	return texts
})

// builtinUsage returns a line such as "cd [-L|[-P [-e]] [-@]] [dir]".
func builtinUsage(name string) string {
	_, usage, _ := strings.Cut(strings.TrimSpace(helpTexts()[name][0]), ": ")
	return usage
}

func help(c *call) int {
	short := false
	var names []string
	for _, arg := range c.args[1:] {
		if strings.HasPrefix(arg, "-") && len(arg) > 1 {
			short = short || strings.Contains(arg, "s")
			continue
		}
		names = append(names, arg)
	}
	if len(names) == 0 {
		io.WriteString(c.out, helpTexts()[""][1])
		return 0
	}
	status := 1
	for _, pat := range names {
		for _, name := range slices.Sorted(maps.Keys(helpTexts())) {
			if name != "" && (name == pat || match(pat, name) || len(names) == 1 && strings.HasPrefix(name, pat) && helpTexts()[pat][0] == "") {
				texts := helpTexts()[name]
				io.WriteString(c.out, map[bool]string{true: texts[0], false: texts[1]}[short])
				status = 0
			}
		}
	}
	if status != 0 {
		c.errorf("help: no help topics match `%s'.  Try `help help' or `man -k %s' or `info %s'.", names[0], names[0], names[0])
	}
	return status
}

func read(c *call) int {
	var names []string
	raw, silent, exact, edit := false, false, false, false
	prompt, array, delimiter := "", "", "\n"
	limit, fd := -1, 0
	timeout := time.Duration(-1)
	args := c.args[1:]
	for len(args) > 0 {
		arg := args[0]
		args = args[1:]
		if arg == "--" {
			names = args
			break
		}
		if len(arg) < 2 || arg[0] != '-' {
			names = append([]string{arg}, args...)
			break
		}
	flags:
		for i := 1; i < len(arg); i++ {
			switch arg[i] {
			case 'r':
				raw = true
			case 's':
				silent = true
			case 'e':
				edit = true
			case 'a', 'd', 'i', 'n', 'N', 'p', 't', 'u':
				value := arg[i+1:]
				if value == "" {
					if len(args) == 0 {
						c.errorf("read: -%c: option requires an argument", arg[i])
						c.printfErr("read: usage: %s\n", builtinUsage("read"))
						return 2
					}
					value, args = args[0], args[1:]
				}
				number, err := strconv.ParseFloat(value, 64)
				switch arg[i] {
				case 'a':
					array = value
				case 'd':
					delimiter = value[:min(len(value), 1)]
					if value == "" {
						delimiter = "\x00"
					}
				case 'n', 'N':
					if err != nil || number < 0 {
						c.errorf("read: %s: invalid number", value)
						return 1
					}
					limit, exact = int(number), arg[i] == 'N'
				case 'p':
					prompt = value
				case 't':
					if err != nil || number < 0 {
						c.errorf("read: %s: invalid timeout specification", value)
						return 1
					}
					timeout = time.Duration(min(number, 1e6) * float64(time.Second))
				case 'u':
					if err != nil {
						c.errorf("read: %s: invalid file descriptor specification", value)
						return 1
					}
					fd = int(number)
				}
				break flags
			default:
				c.errorf("read: -%c: invalid option", arg[i])
				c.printfErr("read: usage: %s\n", builtinUsage("read"))
				return 2
			}
		}
	}
	_ = edit
	for _, name := range names {
		plain, _, _ := strings.Cut(name, "[")
		if !syntax.ValidName(plain) {
			c.errorf("read: `%s': not a valid identifier", name)
			return 1
		}
	}
	if fd != 0 {
		d, ok := c.descriptor(fd)
		if !ok || d.in == nil {
			c.errorf("read: %d: invalid file descriptor: Bad file descriptor", fd)
			return 1
		}
		in := c.in
		c.in = d.in
		defer func() { c.in = in }()
	}
	if timeout == 0 {
		return 0
	}

	var line string
	var err error
	if c.fromTTY(c.in) && delimiter == "\n" {
		if timeout > 0 {
			defer c.limitTime(timeout)()
		}
		if limit > 0 {
			io.WriteString(c.err, prompt)
			line, err = c.tty.readKeys(limit, silent)
			c.work.resume()
		} else {
			line, err = c.askLine(prompt, silent)
		}
		if err != nil && c.ctx.Err() != nil && timeout > 0 {
			return 142
		}
	} else {
		var stop func()
		if timeout > 0 {
			stop = c.limitTime(timeout)
			defer stop()
		}
		line, err = c.readUntil(delimiter[0], limit, exact, raw)
		if err != nil && timeout > 0 && c.ctx.Err() != nil {
			return 142
		}
	}
	status := boolStatus(err == nil)
	if exact {
		if len(names) == 0 {
			names = []string{"REPLY"}
		}
		c.setString(names[0], line)
		for _, name := range names[1:] {
			c.setString(name, "")
		}
		return status
	}
	if array != "" {
		if _, v := c.resolve(array); v.Kind == expand.Associative {
			c.errorf("read: %s: cannot convert associative to indexed array", array)
			return 1
		}
		c.setList(array, expand.ReadFields(c.config(), line, -1, raw))
		return status
	}
	if len(names) == 0 {
		if !raw {
			line = unescape(line)
		}
		c.setString("REPLY", line)
		return status
	}
	fields := expand.ReadFields(c.config(), line, len(names), raw)
	for i, name := range names {
		value := ""
		if i < len(fields) {
			value = fields[i]
		}
		if !c.setString(name, value) {
			status = 1
		}
	}
	return status
}

// limitTime makes reads of standard input stop after a while.
func (sh *Shell) limitTime(d time.Duration) (stop func()) {
	outer, in := sh.ctx, sh.in
	ctx, cancel := context.WithTimeout(outer, d)
	sh.ctx = ctx
	restore := func() {}
	if sh.fromTTY(in) {
		restore = sh.tty.running(ctx, cancel)
	} else {
		sh.in = &timedReader{in, ctx.Done()}
	}
	return func() {
		restore()
		cancel()
		sh.ctx, sh.in = outer, in
	}
}

// timedReader gives up when its time is over. The read that is still waiting
// then is lost.
type timedReader struct {
	io.Reader
	done <-chan struct{}
}

func (r *timedReader) Read(p []byte) (int, error) {
	type result struct {
		data []byte
		err  error
	}
	results := make(chan result, 1)
	go func() {
		buf := make([]byte, len(p))
		n, err := r.Reader.Read(buf)
		results <- result{buf[:n], err}
	}()
	select {
	case got := <-results:
		return copy(p, got.data), got.err
	case <-r.done:
		return 0, errInterrupt
	}
}

// readUntil reads standard input up to a delimiter, byte by byte, as the rest
// belongs to the next command.
func (sh *Shell) readUntil(delimiter byte, limit int, exact, raw bool) (string, error) {
	var line []byte
	var b [1]byte
	escaped := false
	for count, total := 0, 0; len(line) < maxValue && (limit < 0 || count < limit); {
		n, err := sh.in.Read(b[:])
		if total++; total%4096 == 0 && !sh.alive() {
			return string(line), io.EOF
		}
		if n != 1 {
			if err != nil {
				return string(line), err
			}
			continue
		}
		if b[0] == 0 && delimiter != 0 {
			continue
		}
		if escaped {
			escaped = false
			if b[0] == '\n' { // continued on the next line
				line = line[:len(line)-1]
				continue
			}
		} else if !exact && b[0] == delimiter {
			return string(line), nil
		} else if !raw && b[0] == '\\' && !exact {
			escaped = true
			line = append(line, b[0])
			continue
		}
		line = append(line, b[0])
		count++
	}
	return string(line), nil
}

func mapfile(c *call) int {
	name, delimiter, trim := "MAPFILE", byte('\n'), false
	limit, skip, origin, fd := 0, 0, -1, 0
	args := c.args[1:]
	for len(args) > 0 {
		arg := args[0]
		args = args[1:]
		if len(arg) < 2 || arg[0] != '-' {
			name = arg
			break
		}
		if arg == "-t" {
			trim = true
			continue
		}
		value := arg[2:]
		if value == "" && len(args) > 0 {
			value, args = args[0], args[1:]
		}
		n, _ := strconv.Atoi(value)
		switch arg[1] {
		case 'd':
			delimiter = 0
			if value != "" {
				delimiter = value[0]
			}
		case 'n':
			limit = n
		case 's':
			skip = n
		case 'O':
			origin = n
		case 'u':
			fd = n
		case 'C', 'c':
		default:
			c.errorf("%s: %s: invalid option", c.args[0], arg)
			c.printfErr("%s: usage: %s\n", c.args[0], builtinUsage(c.args[0]))
			return 2
		}
	}
	in := c.in
	if fd != 0 {
		d, ok := c.descriptor(fd)
		if !ok || d.in == nil {
			c.errorf("%s: %d: invalid file descriptor: Bad file descriptor", c.args[0], fd)
			return 1
		}
		in = d.in
	}
	data, _ := io.ReadAll(io.LimitReader(&aliveReader{c, in}, maxValue))
	var list []string
	for item := range strings.SplitAfterSeq(string(data), string(delimiter)) {
		if item == "" {
			continue
		}
		if skip > 0 {
			skip--
			continue
		}
		if limit > 0 && len(list) == limit {
			break
		}
		if trim || delimiter == 0 {
			item = strings.TrimSuffix(item, string(delimiter))
		}
		list = append(list, item)
	}
	if origin >= 0 {
		_, v := c.resolve(name)
		for i, item := range list {
			v, _ = setElement(v, origin+i, item)
		}
		return boolStatus(c.store(name, v))
	}
	return boolStatus(c.setList(name, list))
}

func getopts(c *call) int {
	if len(c.args) < 3 {
		c.printfErr("getopts: usage: getopts optstring name [arg ...]\n")
		return 2
	}
	options, name := c.args[1], c.args[2]
	args := c.params
	if len(c.args) > 3 {
		args = c.args[3:]
	}
	quiet := strings.HasPrefix(options, ":")
	options = strings.TrimPrefix(options, ":")
	index, _ := strconv.Atoi((environ{c.Shell}).Get("OPTIND").Str)
	if index < 1 {
		index = 1
	}
	if index != c.optIndex {
		c.optIndex, c.optAt = index, 0
	}
	stop := func() int {
		c.setString("OPTIND", itoa(c.optIndex))
		c.setString(name, "?")
		delete(c.vars, "OPTARG")
		return 1
	}
	if c.optAt == 0 {
		if index > len(args) || len(args[index-1]) < 2 || args[index-1][0] != '-' {
			return stop()
		}
		if args[index-1] == "--" {
			c.optIndex++
			return stop()
		}
		c.optAt = 1
	}
	arg := args[index-1]
	flag := arg[c.optAt]
	c.optAt++
	next := func() {
		if c.optAt >= len(arg) {
			c.optIndex, c.optAt = c.optIndex+1, 0
		}
	}
	at := strings.IndexByte(options, flag)
	if at < 0 || flag == ':' {
		next()
		c.setString("OPTIND", itoa(c.optIndex))
		c.setString(name, "?")
		if quiet {
			c.setString("OPTARG", string(flag))
		} else {
			delete(c.vars, "OPTARG")
			c.printfErr("%s: illegal option -- %c\n", c.name, flag)
		}
		return 0
	}
	value, takes := "", at+1 < len(options) && options[at+1] == ':'
	if takes {
		if c.optAt < len(arg) {
			value = arg[c.optAt:]
			c.optIndex++
		} else if index < len(args) {
			value = args[index]
			c.optIndex += 2
		} else {
			c.optIndex, c.optAt = c.optIndex+1, 0
			c.setString("OPTIND", itoa(c.optIndex))
			if quiet {
				c.setString(name, ":")
				c.setString("OPTARG", string(flag))
			} else {
				c.setString(name, "?")
				delete(c.vars, "OPTARG")
				c.printfErr("%s: option requires an argument -- %c\n", c.name, flag)
			}
			return 0
		}
		c.optAt = 0
		c.setString("OPTARG", value)
	} else {
		next()
		delete(c.vars, "OPTARG")
	}
	c.setString("OPTIND", itoa(c.optIndex))
	c.setString(name, string(flag))
	return 0
}

func typeCommand(c *call) int {
	args := c.args[1:]
	kind, all, paths, force, noFunctions := false, false, false, false, false
	for len(args) > 0 && len(args[0]) > 1 && args[0][0] == '-' {
		for _, flag := range args[0][1:] {
			switch flag {
			case 't':
				kind = true
			case 'a':
				all = true
			case 'p':
				paths = true
			case 'P':
				paths, force = true, true
			case 'f':
				noFunctions = true
			}
		}
		args = args[1:]
	}
	status := 0
	for _, name := range args {
		if !c.describe(name, kind, all, paths, force, noFunctions) {
			if !kind && !paths {
				c.errorf("type: %s: not found", name)
			}
			status = 1
		}
	}
	return status
}

// describe tells what a command name stands for. It reports whether it is
// anything.
func (c *call) describe(name string, kind, all, paths, force, noFunctions bool) bool {
	found := false
	show := func(short, long string) bool {
		found = true
		switch {
		case kind:
			c.printf("%s\n", short)
		case !paths:
			c.printf("%s\n", long)
		}
		return !all
	}
	if !force {
		if value, ok := c.aliases[name]; ok && c.shopts["expand_aliases"] && show("alias", name+" is aliased to `"+value+"'") {
			return true
		}
		if syntax.IsKeyword(name) && name != "let" || name == "{" || name == "}" || name == "[[" || name == "!" || name == "time" {
			if show("keyword", name+" is a shell keyword") {
				return true
			}
		}
		if c.funcs[name] != nil && !noFunctions && show("function", name+" is a function\n"+strings.TrimSuffix(c.functionText(name), "\n")) {
			return true
		}
		if builtins[name] != nil && !c.disabled[name] && show("builtin", name+" is a shell builtin") {
			return true
		}
	}
	var files []string
	if strings.Contains(name, "/") {
		if file, status, _ := c.lookup(name); status == 0 {
			files = []string{file}
			if !strings.HasPrefix(name, "/") {
				files[0] = name
			}
		}
	} else {
		files = c.search(name, all)
	}
	for _, file := range files {
		found = true
		switch {
		case kind:
			c.printf("file\n")
		case paths:
			c.printf("%s\n", file)
		case c.hashed[name] != 0 && !all:
			c.printf("%s is hashed (%s)\n", name, file)
		default:
			c.printf("%s is %s\n", name, file)
		}
	}
	return found
}

func commandCommand(c *call) int {
	args := c.args[1:]
	brief, long, standard := false, false, false
	for len(args) > 0 && len(args[0]) > 1 && args[0][0] == '-' {
		if args[0] == "--" {
			args = args[1:]
			break
		}
		if strings.Trim(args[0][1:], "pvV") != "" {
			c.errorf("command: %s: invalid option", args[0][:2])
			c.printfErr("command: usage: %s\n", builtinUsage("command"))
			return 2
		}
		brief = brief || strings.Contains(args[0], "v")
		long = long || strings.Contains(args[0], "V")
		standard = standard || strings.Contains(args[0], "p")
		args = args[1:]
	}
	if len(args) == 0 {
		return 0
	}
	if long {
		status := 0
		for _, name := range args {
			if !c.describe(name, false, false, false, false, false) {
				c.errorf("command: %s: not found", name)
				status = 1
			}
		}
		return status
	}
	if brief {
		status := 1
		for _, name := range args {
			value, isAlias := c.aliases[name]
			switch file, failed, _ := c.lookup(name); {
			case isAlias && c.shopts["expand_aliases"]:
				c.printf("alias %s=%s\n", name, quoteAlways(value))
			case builtins[name] != nil || c.funcs[name] != nil || syntax.IsKeyword(name):
				c.printf("%s\n", name)
			case failed != 0:
				continue
			case strings.Contains(name, "/"):
				c.printf("%s\n", name)
			default:
				c.printf("%s\n", file)
			}
			status = 0
		}
		return status
	}
	if builtins[args[0]] != nil {
		c.runBuiltin(args)
	} else {
		c.program(args)
	}
	return c.status
}

func builtinCommand(c *call) int {
	args := c.args[1:]
	if len(args) > 0 && args[0] == "--" {
		args = args[1:]
	}
	if len(args) == 0 {
		return 0
	}
	if builtins[args[0]] == nil {
		c.errorf("builtin: %s: not a shell builtin", args[0])
		return 1
	}
	c.runBuiltin(args)
	return c.status
}

// declareWords runs declare and the like from "command declare x=1".
func declareWords(c *call) int {
	clause := &syntax.DeclClause{Variant: &syntax.Lit{Value: c.args[0]}}
	for _, arg := range c.args[1:] {
		clause.Args = append(clause.Args, &syntax.Assign{Naked: true, Value: &syntax.Word{Parts: []syntax.WordPart{&syntax.SglQuoted{Value: arg}}}})
	}
	c.declare(clause)
	return c.status
}

func letCommand(c *call) int {
	value := 0
	for _, text := range c.args[1:] {
		n, ok := c.integer(text)
		if !ok {
			return 1
		}
		value = n
	}
	return boolStatus(value != 0)
}

func alias(c *call) int {
	args := c.args[1:]
	if len(args) > 0 && args[0] == "-p" {
		args = args[1:]
	}
	if len(args) == 0 {
		for _, name := range slices.Sorted(maps.Keys(c.aliases)) {
			c.printf("alias %s=%s\n", name, quoteAlways(c.aliases[name]))
		}
		return 0
	}
	status := 0
	for _, arg := range args {
		name, value, assigned := strings.Cut(arg, "=")
		if assigned {
			if len(c.aliases) < maxVars && len(value) < maxValue {
				c.aliases[name] = value
			}
		} else if value, ok := c.aliases[name]; ok {
			c.printf("alias %s=%s\n", name, quoteAlways(value))
		} else {
			c.errorf("alias: %s: not found", name)
			status = 1
		}
	}
	return status
}

func unalias(c *call) int {
	if len(c.args) == 1 {
		c.printfErr("unalias: usage: unalias [-a] name [name ...]\n")
		return 2
	}
	status := 0
	for _, name := range c.args[1:] {
		if name == "-a" {
			clear(c.aliases)
			return 0
		}
		if _, ok := c.aliases[name]; !ok {
			c.errorf("unalias: %s: not found", name)
			status = 1
		}
		delete(c.aliases, name)
	}
	return status
}

func showHistory(c *call) int {
	args := c.args[1:]
	lines := *c.history
	if len(args) > 0 && strings.HasPrefix(args[0], "-") {
		switch flag := args[0]; {
		case strings.Contains(flag, "c"):
			*c.history, c.saved = nil, 0
			if c.tty != nil {
				c.tty.history.lines = nil
			}
			if strings.Contains(flag, "w") {
				c.fs.Create(c.cred(), c.abs(cmpOr(c.vars["HISTFILE"].Str, c.user.Home+"/.bash_history")), 0o600, true)
			}
		case strings.Contains(flag, "w") || strings.Contains(flag, "a"):
			c.saveHistory()
			c.saved = len(lines)
		case strings.Contains(flag, "d"):
			value := strings.TrimPrefix(flag, "-d")
			if value == "" && len(args) > 1 {
				value = args[1]
			}
			n, err := strconv.Atoi(value)
			if n < 0 {
				n += len(lines) + 1
			}
			if err != nil || n < 1 || n > len(lines) {
				c.errorf("history: %s: history position out of range", value)
				return 1
			}
			*c.history = slices.Delete(slices.Clone(lines), n-1, n)
			if n <= c.saved {
				c.saved--
			}
		case strings.Contains(flag, "r") || strings.Contains(flag, "n"):
			for line := range strings.Lines(c.read(c.user.Home + "/.bash_history")) {
				if len(*c.history) < 2000 {
					*c.history = append(*c.history, strings.TrimSuffix(line, "\n"))
				}
			}
		case strings.Contains(flag, "s"):
		default:
			c.errorf("history: %s: invalid option", flag)
			c.printfErr("history: usage: %s\n", builtinUsage("history"))
			return 2
		}
		return 0
	}
	first := 0
	if len(args) > 0 {
		n, err := strconv.Atoi(args[0])
		if err != nil {
			c.errorf("history: %s: numeric argument required", args[0])
			return 1
		}
		first = max(0, len(lines)-n)
	}
	stamp := ""
	if format := c.vars["HISTTIMEFORMAT"].Str; format != "" {
		stamp = strftime(format, time.Now().UTC())
	}
	for i := first; i < len(lines); i++ {
		c.printf("%5d  %s%s\n", i+1, stamp, lines[i])
	}
	return 0
}

func fcCommand(c *call) int {
	if !slices.ContainsFunc(c.args[1:], func(a string) bool { return strings.HasPrefix(a, "-") && strings.Contains(a, "l") }) {
		if c.interactive {
			c.errorf("fc: no command found")
			return 1
		}
		return 0
	}
	lines := *c.history
	for i := max(0, len(lines)-16); i < len(lines); i++ {
		c.printf("%d\t %s\n", i+1, lines[i])
	}
	return 0
}

type limit struct {
	flag  byte
	text  string
	value string
}

// limits are those of a login on a server with 8 GiB.
var limits = []limit{
	{'R', "real-time non-blocking time  (microseconds, -R)", "unlimited"}, {'c', "core file size              (blocks, -c)", "0"}, {'d', "data seg size               (kbytes, -d)", "unlimited"},
	{'e', "scheduling priority                 (-e)", "0"}, {'f', "file size                   (blocks, -f)", "unlimited"}, {'i', "pending signals                     (-i)", "31680"},
	{'l', "max locked memory           (kbytes, -l)", "1016432"}, {'m', "max memory size             (kbytes, -m)", "unlimited"}, {'n', "open files                          (-n)", "1024"},
	{'p', "pipe size                (512 bytes, -p)", "8"}, {'q', "POSIX message queues         (bytes, -q)", "819200"}, {'r', "real-time priority                  (-r)", "0"},
	{'s', "stack size                  (kbytes, -s)", "8192"}, {'t', "cpu time                   (seconds, -t)", "unlimited"}, {'u', "max user processes                  (-u)", "31680"},
	{'v', "virtual memory              (kbytes, -v)", "unlimited"}, {'x', "file locks                          (-x)", "unlimited"},
}

func (sh *Shell) limit(l limit, hard bool) string {
	if v, ok := sh.limits[l.flag]; ok {
		return v
	}
	if hard {
		switch l.flag {
		case 'n':
			return "1048576"
		case 'c', 's':
			return "unlimited"
		}
	}
	return l.value
}

func ulimit(c *call) int {
	flags, value := "", ""
	for _, arg := range c.args[1:] {
		if strings.HasPrefix(arg, "-") {
			flags += arg[1:]
		} else {
			value = arg
		}
	}
	hard := strings.Contains(flags, "H")
	kinds := strings.NewReplacer("H", "", "S", "").Replace(flags)
	if strings.Contains(kinds, "a") {
		for _, l := range limits {
			c.printf("%s %s\n", l.text, c.limit(l, hard))
		}
		return 0
	}
	if kinds == "" {
		kinds = "f"
	}
	for _, flag := range []byte(kinds) {
		at := slices.IndexFunc(limits, func(l limit) bool { return l.flag == flag })
		if at < 0 {
			c.errorf("ulimit: -%c: invalid option", flag)
			c.printfErr("ulimit: usage: %s\n", builtinUsage("ulimit"))
			return 2
		}
		l := limits[at]
		if value == "" {
			if len(kinds) > 1 {
				c.printf("%s ", l.text)
			}
			c.printf("%s\n", c.limit(l, hard))
			continue
		}
		n, err := strconv.Atoi(value)
		if value == "hard" {
			value = c.limit(l, true)
		} else if err != nil && value != "unlimited" && value != "soft" {
			c.errorf("ulimit: %s: invalid number", value)
			return 1
		}
		most, bounded := strconv.Atoi(c.limit(l, true))
		if bounded == nil && (value == "unlimited" || n > most) && (c.user.UID != 0 || flag == 'n') {
			c.errorf("ulimit: %s: cannot modify limit: Operation not permitted", map[byte]string{'n': "open files", 'u': "max user processes", 'l': "max locked memory"}[flag])
			return 1
		}
		c.limits = maps.Clone(c.limits)
		if c.limits == nil {
			c.limits = map[byte]string{}
		}
		c.limits[flag] = value
	}
	return 0
}

func umask(c *call) int {
	args := c.args[1:]
	symbolic, reusable := false, false
	for len(args) > 0 && strings.HasPrefix(args[0], "-") && len(args[0]) > 1 {
		symbolic = symbolic || strings.Contains(args[0], "S")
		reusable = reusable || strings.Contains(args[0], "p")
		args = args[1:]
	}
	if len(args) == 0 {
		text := fmt.Sprintf("%04o", c.umask)
		if symbolic {
			var parts []string
			for i, who := range []string{"u", "g", "o"} {
				bits := ^c.umask >> (6 - 3*i) & 7
				perms := ""
				for j, letter := range "rwx" {
					if bits&(4>>j) != 0 {
						perms += string(letter)
					}
				}
				parts = append(parts, who+"="+perms)
			}
			text = strings.Join(parts, ",")
		}
		if reusable {
			text = "umask " + map[bool]string{true: "-S "}[symbolic] + text
		}
		c.printf("%s\n", text)
		return 0
	}
	if n, err := strconv.ParseUint(args[0], 8, 16); err == nil && n <= 0o777 {
		c.umask = uint16(n)
		return 0
	}
	if args[0] != "" && args[0][0] >= '0' && args[0][0] <= '9' {
		c.errorf("umask: %s: octal number out of range", args[0])
		return 1
	}
	mode, ok := applyMode(args[0], vfs.Info{Perm: ^c.umask & 0o777})
	if !ok {
		c.errorf("umask: `%c': invalid symbolic mode operator", args[0][0])
		return 1
	}
	c.umask = ^mode & 0o777
	return 0
}

func enable(c *call) int {
	args := c.args[1:]
	off, all := false, false
	for len(args) > 0 && strings.HasPrefix(args[0], "-") {
		off = off || strings.Contains(args[0], "n")
		all = all || strings.Contains(args[0], "a")
		args = args[1:]
	}
	if len(args) == 0 {
		names := []string{}
		for name := range helpTexts() {
			if builtins[name] != nil {
				names = append(names, name)
			}
		}
		slices.Sort(names)
		for _, name := range names {
			disabled := c.disabled[name]
			if all || disabled == off {
				c.printf("enable %s%s\n", map[bool]string{true: "-n "}[disabled], name)
			}
		}
		return 0
	}
	c.disabled = maps.Clone(c.disabled)
	if c.disabled == nil {
		c.disabled = map[string]bool{}
	}
	for _, name := range args {
		if builtins[name] == nil {
			c.errorf("enable: %s: not a shell builtin", name)
			return 1
		}
		if delete(c.disabled, name); off {
			c.disabled[name] = true
		}
	}
	return 0
}

func hashCommand(c *call) int {
	args := c.args[1:]
	if len(args) > 0 && args[0] == "-r" {
		c.hashed = nil
		return 0
	}
	if len(args) == 0 {
		if len(c.hashed) == 0 {
			c.printf("hash: hash table empty\n")
			return 0
		}
		c.printf("hits\tcommand\n")
		for _, name := range hashOrder(slices.Collect(maps.Keys(c.hashed))) {
			file, _, _ := c.lookup(name)
			c.printf("%4d\t%s\n", c.hashed[name], file)
		}
		return 0
	}
	status := 0
	for _, name := range args {
		if strings.HasPrefix(name, "-") {
			continue
		}
		if _, failed, _ := c.lookup(name); failed != 0 {
			c.errorf("hash: %s: not found", name)
			status = 1
		} else {
			c.remember(name, 0)
		}
	}
	return status
}

// remember notes where a command has been found, for "hash".
func (sh *Shell) remember(name string, uses int) {
	if strings.Contains(name, "/") || len(sh.hashed) > 500 {
		return
	}
	if sh.hashed == nil {
		sh.hashed = map[string]int{}
	}
	sh.hashed[name] += uses
}

func times(c *call) int {
	spent := time.Duration(c.usage.spent.Load())
	c.printf("0m%.3fs 0m%.3fs\n0m%.3fs 0m%.3fs\n", 0.002, 0.001, min(spent.Seconds()*0.7, 59), min(spent.Seconds()*0.3, 59))
	return 0
}

func caller(c *call) int {
	depth := 0
	if len(c.args) > 1 {
		n, err := strconv.Atoi(c.args[1])
		if err != nil {
			c.errorf("caller: %s: invalid number", c.args[1])
			c.printfErr("caller: usage: caller [expr]\n")
			return 2
		}
		depth = n
	}
	at := len(c.frames) - 1 - depth
	isFile := c.scriptFile() != ""
	if at < 0 || at == 0 && len(c.args) > 1 && !isFile {
		return 1
	}
	file, name := "NULL", "main"
	if at > 0 {
		file, name = c.frames[at-1].file, c.frames[at-1].name
	} else if isFile {
		file = c.scriptFile()
	}
	if len(c.args) == 1 {
		c.printf("%d %s\n", c.frames[at].line, file)
	} else {
		c.printf("%d %s %s\n", c.frames[at].line, name, file)
	}
	return 0
}

func suspend(c *call) int {
	if c.name == "-bash" {
		c.errorf("suspend: cannot suspend a login shell")
	} else {
		c.errorf("suspend: cannot suspend: no job control")
	}
	return 1
}

// Completion.

func compgen(c *call) int {
	flags, words, prefix := "", "", ""
	args := c.args[1:]
	for len(args) > 0 {
		arg := args[0]
		args = args[1:]
		if len(arg) < 2 || arg[0] != '-' {
			prefix = arg
			continue
		}
		if arg == "--" {
			continue
		}
		if strings.Contains("WAoFCGPSX", arg[1:2]) && len(args) > 0 {
			value := args[0]
			args = args[1:]
			switch arg[1] {
			case 'W':
				words = value
				flags += "W"
			case 'A':
				flags += map[string]string{"alias": "a", "builtin": "b", "command": "c", "directory": "d", "export": "e", "file": "f", "group": "g", "job": "j", "keyword": "k", "service": "s", "user": "u",
					"variable": "v", "function": "F", "hostname": "h", "signal": "S", "shopt": "O", "setopt": "o"}[value]
			}
			continue
		}
		flags += arg[1:]
	}
	var found []string
	add := func(names ...string) {
		for _, name := range names {
			if strings.HasPrefix(name, prefix) {
				found = append(found, name)
			}
		}
	}
	builtin := func() {
		names := []string{}
		for name := range helpTexts() {
			if builtins[name] != nil {
				names = append(names, name)
			}
		}
		slices.Sort(names)
		add(names...)
	}
	keywords := []string{"if", "then", "else", "elif", "fi", "case", "esac", "for", "select", "while", "until", "do", "done", "in", "function", "time", "{", "}", "!", "[[", "]]", "coproc"}
	for _, flag := range flags {
		switch flag {
		case 'W':
			for _, word := range strings.Fields(words) {
				if strings.HasPrefix(word, "$") {
					if v := (environ{c.Shell}).Get(strings.Trim(word, "${}")); v.IsSet() {
						word = v.Str
					}
				}
				add(strings.Fields(word)...)
			}
		case 'a':
			add(slices.Sorted(maps.Keys(c.aliases))...)
		case 'b':
			builtin()
		case 'k':
			add(keywords...)
		case 'c':
			add(slices.Sorted(maps.Keys(c.aliases))...)
			add(keywords...)
			add(slices.Sorted(maps.Keys(c.funcs))...)
			builtin()
			for dir := range strings.SplitSeq(c.vars["PATH"].Str, ":") {
				files, _ := c.fs.ReadDir(c.cred(), dir)
				for _, f := range files {
					add(f.Name)
				}
			}
		case 'F':
			add(slices.Sorted(maps.Keys(c.funcs))...)
		case 'd', 'f':
			dir := prefix[:strings.LastIndexByte(prefix, '/')+1]
			files, _ := c.fs.ReadDir(c.cred(), c.abs(dir))
			for _, f := range files {
				if flag == 'f' || f.Kind == vfs.Dir {
					add(dir + f.Name)
				}
			}
		case 'e', 'v':
			for _, name := range slices.Sorted(maps.Keys(c.vars)) {
				if flag == 'v' || c.vars[name].Exported {
					add(name)
				}
			}
		case 'u':
			for _, u := range c.users() {
				add(u.Name)
			}
		case 'g':
			_, groups := c.accountFiles()
			for _, g := range groups {
				add(g.name)
			}
		case 'O':
			for _, o := range shoptDefaults {
				add(o.name)
			}
		case 'o':
			for _, o := range shellOptions {
				add(o.name)
			}
		case 'S':
			for _, name := range signalNames {
				add("SIG" + name)
			}
		}
	}
	for _, name := range found {
		c.printf("%s\n", name)
	}
	return boolStatus(len(found) > 0)
}

func complete(c *call) int {
	if len(c.args) > 1 && c.args[1] == "-p" && len(c.args) > 2 {
		c.errorf("complete: %s: no completion specification", c.args[2])
		return 1
	}
	return 0
}

// completions returns what the word before the cursor can become, with what
// follows it, and where the word starts.
func (sh *Shell) completions(line string, pos int) (names []string, start int, word string) {
	start = strings.LastIndexAny(line[:pos], " \t|&;<>=(`") + 1
	word = line[start:pos]
	before := strings.TrimSpace(line[:start])
	first := before == "" || strings.HasSuffix(before, "|") || strings.HasSuffix(before, ";") || strings.HasSuffix(before, "&") || strings.HasSuffix(before, "sudo")
	seen := map[string]bool{}
	add := func(name string) {
		if strings.HasPrefix(name, word) && !seen[name] {
			seen[name] = true
			names = append(names, name)
		}
	}
	switch {
	case strings.HasPrefix(word, "$"):
		for name := range sh.vars {
			add("$" + name + " ")
		}
	case strings.HasPrefix(word, "~") && !strings.Contains(word, "/"):
		for _, u := range sh.users() {
			add("~" + u.Name + "/")
		}
	case first && !strings.Contains(word, "/"):
		for name := range builtins {
			add(name + " ")
		}
		for name := range sh.funcs {
			add(name + " ")
		}
		for name := range sh.aliases {
			add(name + " ")
		}
		for dir := range strings.SplitSeq(sh.vars["PATH"].Str, ":") {
			files, _ := sh.fs.ReadDir(sh.cred(), dir)
			for _, f := range files {
				add(f.Name + " ")
			}
		}
	default:
		dir := word[:strings.LastIndexByte(word, '/')+1]
		target := dir
		if rest, found := strings.CutPrefix(dir, "~/"); found {
			target = sh.user.Home + "/" + rest
		}
		entries, _ := sh.fs.ReadDir(sh.cred(), sh.abs(target))
		command, _, _ := strings.Cut(before, " ")
		for _, entry := range entries {
			if strings.HasPrefix(entry.Name, ".") && !strings.HasPrefix(word[len(dir):], ".") {
				continue
			}
			end := " "
			if entry.Kind == vfs.Symlink {
				if info, err := sh.fs.Stat(sh.cred(), sh.abs(target)+"/"+entry.Name, true); err == nil {
					entry.Kind = info.Kind
				}
			}
			if entry.Kind == vfs.Dir {
				end = "/"
			} else if command == "cd" || command == "rmdir" {
				continue
			} else if first && entry.Perm&0o111 == 0 {
				continue
			}
			add(dir + strings.NewReplacer(" ", `\ `, "(", `\(`, ")", `\)`, "&", `\&`).Replace(entry.Name) + end)
		}
	}
	slices.Sort(names)
	return names, start, word
}

// complete finishes the command or file name before the cursor. If there are
// several, it returns the list of them.
func (sh *Shell) complete(line string, pos int) (newLine string, newPos int, choices []string) {
	names, start, word := sh.completions(line, pos)
	if len(names) == 0 {
		return line, pos, nil
	}
	common := names[0]
	for _, name := range names[1:] {
		n := 0
		for n < len(common) && n < len(name) && common[n] == name[n] {
			n++
		}
		common = common[:n]
	}
	if len(names) > 1 && len(common) <= len(word) {
		for _, name := range names {
			name = strings.TrimSuffix(name, " ")
			if dir := strings.TrimSuffix(name, "/"); dir != name {
				choices = append(choices, path.Base(dir)+"/")
			} else {
				choices = append(choices, path.Base(name))
			}
		}
		return line, pos, choices
	}
	return line[:start] + common + line[pos:], start + len(common), nil
}

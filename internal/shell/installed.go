package shell

import (
	"crypto/sha256"
	"fmt"
	"io"
	"net/netip"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"honeypot/internal/vfs"
)

// Programs that are not there before an attacker installs them. The others
// from the archive only have their recorded usage and version.

func init() {
	register(map[string]func(*call) int{
		"gcc": gcc, "cc": gcc, "g++": gcc, "c++": gcc, "clang": gcc, "tcc": gcc, "gcc-13": gcc, "g++-13": gcc, "x86_64-linux-gnu-gcc": gcc,
		"make": makeCommand, "nmap": nmap, "masscan": masscan, "docker": docker,
	})
}

// compiledProgram is what the attacker made with gcc. Small programs that
// calculate and print are translated for awk, whose syntax is that of C.
type compiledProgram struct {
	source string // for awk, or empty
	stays  bool   // it goes on in the background
}

var compiledPrograms sync.Map // by build ID

const maxSource = 1 << 20

var (
	cComment   = regexp.MustCompile(`(?s)/\*.*?\*/|//[^\n]*`)
	cInclude   = regexp.MustCompile(`(?m)^[ \t]*#[ \t]*include[ \t]*([<"])([^>"]+)[>"]`)
	cDefine    = regexp.MustCompile(`(?m)^[ \t]*#[ \t]*define[ \t]+(\w+)[ \t]+(.+)$`)
	cDirective = regexp.MustCompile(`(?m)^[ \t]*#.*$`)
	cType      = `(?:(?:const|static|unsigned|signed|register|volatile|inline|extern)\s+)*(?:void|int|char|long|short|float|double|unsigned|size_t|ssize_t|pid_t|uid_t|u?int\d+_t|bool|auto|std::string|string)(?:\s+(?:long|int|double|char|unsigned))*`
	cFunction  = regexp.MustCompile(`(?s)` + cType + `[\s*]+(\w+)\s*\(([^(){};]*)\)\s*\{`)
	cPrototype = regexp.MustCompile(cType + `[\s*]+\w+\s*\([^(){};]*\)\s*;`)
	cDeclare   = regexp.MustCompile(`([;{}(]|^)\s*` + cType + `(?:\s+|\s*\*+\s*)(\w[^;]*);`)
	cLength    = regexp.MustCompile(`%([-+ 0#]*[0-9]*(?:\.[0-9]+)?)(?:hh|h|ll|l|z|j|t)([diuxXofgeEcs])`)
)

// headers that come without any package for development.
var cxxHeaders = strings.Fields("iostream string vector map set algorithm cstdio cstdlib cstring cmath fstream sstream thread chrono memory functional iomanip unordered_map queue stack list deque utility random mutex atomic array tuple numeric limits stdexcept exception new ctime cstdint")

// translateC turns a program in C into one for awk, or returns "".
func translateC(src string) string {
	src = cInclude.ReplaceAllString(src, "")
	for _, d := range cDefine.FindAllStringSubmatch(src, 50) {
		src = regexp.MustCompile(`\b`+d[1]+`\b`).ReplaceAllLiteralString(cDirective.ReplaceAllString(src, ""), strings.TrimSpace(d[2]))
	}
	src = cDirective.ReplaceAllString(src, "")
	// Strings must not be changed.
	var kept []string
	src = regexp.MustCompile(`"(?:\\.|[^"\\\n])*"|'(?:\\.|[^'\\\n])'`).ReplaceAllStringFunc(src, func(s string) string {
		if s[0] == '\'' {
			text, _ := unescapeText(s[1:len(s)-1], formatEscapes)
			if len(text) != 1 {
				return s
			}
			return itoa(int(text[0]))
		}
		kept = append(kept, cLength.ReplaceAllString(s, "%$1$2"))
		return "\x01" + itoa(len(kept)-1) + "\x01"
	})
	src = regexp.MustCompile("(\x01[0-9]+\x01)\\s+(\x01[0-9]+\x01)").ReplaceAllString(src, "$1 $2")
	if strings.ContainsAny(src, "&~^\\") && regexp.MustCompile(`[^&]&[^&]|[~^\\]`).MatchString(src) || strings.Contains(src, "->") || strings.Contains(src, "struct") || strings.Contains(src, "asm") {
		return ""
	}
	src = cPrototype.ReplaceAllString(src, "")
	hasMain := false
	src = cFunction.ReplaceAllStringFunc(src, func(s string) string {
		m := cFunction.FindStringSubmatch(s)
		if m[1] == "main" {
			hasMain = true
			return "function main() {"
		}
		var names []string
		for param := range strings.SplitSeq(m[2], ",") {
			if words := strings.FieldsFunc(param, func(r rune) bool { return strings.ContainsRune(" \t\n*[]", r) }); len(words) > 1 {
				names = append(names, words[len(words)-1])
			}
		}
		return "function " + m[1] + "(" + strings.Join(names, ", ") + ") {"
	})
	if !hasMain {
		return ""
	}
	declaration := func(s string) string {
		// int a, b = f(1, 2); only the ones with a value are left.
		m := cDeclare.FindStringSubmatch(s)
		var kept []string
		depth, start := 0, 0
		for i, ch := range m[2] + "," {
			switch ch {
			case '(', '[', '{':
				depth++
			case ')', ']', '}':
				depth--
			case ',':
				if depth == 0 {
					if part := strings.TrimLeft(m[2][start:i], " \t\n*"); strings.Contains(part, "=") {
						kept = append(kept, part)
					}
					start = i + 1
				}
			}
		}
		return m[1] + " " + strings.Join(kept, "; ") + ";"
	}
	for range 3 { // the end of one is the start of the next
		src = cDeclare.ReplaceAllStringFunc(src, declaration)
	}
	for _, r := range [][2]string{
		{`\bputs\s*\(([^;]*)\)\s*;`, `print ($1);`}, {`\bputchar\s*\(([^;]*)\)\s*;`, `printf("%c", $1);`}, {`\bfprintf\s*\(\s*stdout\s*,`, `printf(`},
		{`\bwrite\s*\(\s*1\s*,\s*(` + "\x01[0-9]+\x01" + `)\s*,[^;]*\)\s*;`, `printf("%s", $1);`}, {`\bfflush\s*\([^;]*\)\s*;`, ``}, {`\bset(?:re)?[ug]id\s*\([^;]*\)\s*;`, ``},
		{`\b(?:u?sleep|nanosleep)\s*\(([^;]*)\)\s*;`, `system("sleep " ($1));`}, {`\bget(e?)uid\s*\(\s*\)`, `ENVIRON["\x02uid"]`}, {`\bgetpid\s*\(\s*\)`, `ENVIRON["\x02pid"]`},
		{`\bstd::`, ``}, {`\busing\s+namespace\s+\w+\s*;`, ``}, {`\bcout\s*<<\s*([^;]*);`, "\x03$1;"},
	} {
		src = regexp.MustCompile(r[0]).ReplaceAllString(src, r[1])
	}
	// cout << "a" << b << endl
	src = regexp.MustCompile("\x03([^;]*);").ReplaceAllStringFunc(src, func(s string) string {
		out := ""
		for part := range strings.SplitSeq(s[1:len(s)-1], "<<") {
			if part = strings.TrimSpace(part); part == "endl" {
				part = `"\n"`
			}
			out += `printf("%s", ` + part + `);`
		}
		return "{" + out + "}"
	})
	src = regexp.MustCompile("\x01([0-9]+)\x01").ReplaceAllStringFunc(src, func(s string) string {
		n, _ := strconv.Atoi(strings.Trim(s, "\x01"))
		return kept[n]
	})
	src = "BEGIN { exit main() }\n" + src
	p := &awkParser{functions: map[string]*awkFunction{}}
	if p.parse(src) != nil {
		return ""
	}
	for call := range strings.SplitSeq(regexp.MustCompile(`"(?:\\.|[^"\\\n])*"`).ReplaceAllString(src, `""`), "(") {
		words := regexp.MustCompile(`\w+$`).FindString(call)
		if words != "" && p.functions[words] == nil && !slices.Contains(strings.Fields("main if while for printf print system exit return int sqrt sin cos exp log length substr"), words) {
			return "" // a function that awk does not have
		}
	}
	return src
}

func gcc(c *call) int {
	name := path.Base(c.called)
	output := ""
	var files []string
	compile, assemble, preprocess, language, static := false, false, false, "", false
	args := c.args[1:]
	for i := 0; i < len(args); i++ {
		arg := args[i]
		value := func() string {
			if len(arg) > 2 {
				return arg[2:]
			}
			if i++; i < len(args) {
				return args[i]
			}
			return ""
		}
		switch {
		case arg == "-" || !strings.HasPrefix(arg, "-"):
			files = append(files, arg)
		case strings.HasPrefix(arg, "-o"):
			if output = value(); output == "" {
				c.printfErr("%s: error: missing filename after '-o'\n", name)
				if len(files) == 0 {
					c.printfErr("%s: fatal error: no input files\n", name)
				}
				c.printfErr("compilation terminated.\n")
				return 1
			}
		case arg == "-c":
			compile = true
		case arg == "-S":
			assemble = true
		case arg == "-E":
			preprocess = true
		case arg == "-static":
			static = true
		case strings.HasPrefix(arg, "-x"):
			language = value()
		case arg == "-dumpversion":
			c.printf("13\n")
			return 0
		case arg == "-dumpmachine":
			c.printf("x86_64-linux-gnu\n")
			return 0
		case arg == "-I" || arg == "-L" || arg == "-D" || arg == "-include" || arg == "-l":
			i++
		}
	}
	if len(files) == 0 {
		if len(args) > 0 && c.replay("gcc "+strings.Join(args, " ")) {
			return c.status
		}
		c.printfErr("%s: fatal error: no input files\ncompilation terminated.\n", name)
		return 1
	}
	c.wait(120 * time.Millisecond)
	var sources []string
	var sizes int64
	for _, file := range files {
		if strings.HasSuffix(file, ".o") || strings.HasSuffix(file, ".a") || strings.Contains(file, ".so") {
			if _, err := c.open(file); err != nil {
				c.printfErr("/usr/bin/ld: cannot find %s: %s\ncollect2: error: ld returned 1 exit status\n", file, err)
				return 1
			}
			sources = append(sources, cObjects(c, file))
			continue
		}
		var src string
		var err error
		if file == "-" {
			if language == "" {
				c.printfErr("%s: error: -E or -x required when input is from standard input\n", name)
				return 1
			}
			data, _ := io.ReadAll(io.LimitReader(c.in, maxSource))
			src, file = string(data), "<stdin>"
		} else {
			src, err = c.readFile(file)
		}
		if err != nil {
			cc1 := map[bool]string{true: "cc1plus", false: "cc1"}[strings.HasSuffix(file, "pp") || strings.HasSuffix(file, ".cc")]
			c.printfErr("%s: fatal error: %s: %s\ncompilation terminated.\n", cc1, file, err)
			return 1
		}
		if !c.checkC(file, src) {
			return 1
		}
		if preprocess {
			c.printf("# 0 \"%s\"\n# 0 \"<built-in>\"\n# 0 \"<command-line>\"\n# 1 \"/usr/include/stdc-predef.h\" 1 3 4\n# 0 \"<command-line>\" 2\n# 1 \"%s\"\n%s", file, file, src)
			return 0
		}
		sources, sizes = append(sources, src), sizes+int64(len(src))
		c.wait(time.Duration(len(src)) * time.Microsecond * 10)
	}
	source := strings.Join(sources, "\n")
	clean := cComment.ReplaceAllString(source, " ")
	base := strings.TrimSuffix(path.Base(files[0]), path.Ext(files[0]))
	switch {
	case compile || assemble:
		output = cmpOr(output, base+map[bool]string{true: ".s", false: ".o"}[assemble])
	case !regexp.MustCompile(`\bmain\s*\(`).MatchString(clean):
		if !slices.Contains(args, "-shared") {
			c.printfErr("/usr/bin/ld: /usr/lib/gcc/x86_64-linux-gnu/13/../../../x86_64-linux-gnu/Scrt1.o: in function `_start':\n(.text+0x1b): undefined reference to `main'\ncollect2: error: ld returned 1 exit status\n")
			return 1
		}
	}
	output = cmpOr(output, "a.out")
	id := sha256.Sum256([]byte("compiled " + source))
	program := compiledProgram{source: translateC(clean)}
	if program.source == "" {
		program.stays = regexp.MustCompile(`\b(socket|fork|daemon|pthread_create)\s*\(`).MatchString(clean)
	}
	compiledPrograms.Store(string(id[:20]), program)
	cSources.Store(string(id[:20]), source)
	size := 15776 + sizes/16*8 + 176*int64(min(20, strings.Count(clean, "#include")))
	perm := uint16(0o777)
	switch {
	case static:
		size = 785208 + sizes/16*8
	case compile:
		size, perm = 1224+sizes/4*4, 0o666
	case assemble:
		size, perm = 700+sizes*3, 0o666
	}
	w, err := c.create(output, false)
	if err != nil {
		c.printfErr("/usr/bin/ld: cannot open output file %s: %s\ncollect2: error: ld returned 1 exit status\n", output, err)
		return 1
	}
	f := elfFiller("a.out", id[:20], size, uint64(len(source)))
	if _, err := io.Copy(w, io.NewSectionReader(f, 0, size)); err != nil {
		return 1
	}
	c.fs.Chmod(c.cred(), c.abs(output), perm&^c.umask)
	return 0
}

var cSources sync.Map // the source of what gcc wrote, by build ID

// cObjects returns the source that an object file was made of.
func cObjects(c *call, file string) string {
	r, err := c.open(file)
	if err != nil {
		return ""
	}
	head := make([]byte, programHeader)
	if _, err := io.ReadFull(r, head); err != nil {
		return ""
	}
	source, _ := cSources.Load(identity(head))
	text, _ := source.(string)
	return text
}

// checkC finds the mistakes that can be found without a compiler.
func (c *call) checkC(file, src string) bool {
	point := func(at int, length int, format string, a ...any) {
		line := strings.Count(src[:at], "\n") + 1
		start := strings.LastIndexByte(src[:at], '\n') + 1
		text, _, _ := strings.Cut(src[start:], "\n")
		c.printfErr("%s:%d:%d: %s\n%5d | %s\n      | %*s%s\n", file, line, at-start+1, fmt.Sprintf(format, a...), line, text, at-start, "", "^"+strings.Repeat("~", max(0, length-1)))
	}
	for _, m := range cInclude.FindAllStringSubmatchIndex(src, 200) {
		name := src[m[4]:m[5]]
		found := false
		for _, dir := range []string{"/usr/include/", "/usr/include/x86_64-linux-gnu/", "/usr/lib/gcc/x86_64-linux-gnu/13/include/"} {
			_, err := c.fs.Stat(vfs.Cred{}, dir+name, true)
			found = found || err == nil
		}
		if src[m[2]:m[3]] == `"` {
			_, err := c.fs.Stat(c.cred(), path.Join(path.Dir(c.abs(file)), name), true)
			found = found || err == nil
		}
		found = found || slices.Contains(cxxHeaders, name) || strings.Contains(standardHeaders, " "+name+" ") || strings.HasPrefix(name, "linux/") || strings.HasPrefix(name, "asm/")
		if !found {
			point(m[2], m[5]-m[4]+2, "fatal error: %s: No such file or directory", name)
			c.printfErr("compilation terminated.\n")
			return false
		}
	}
	depth := 0
	quote := byte(0)
	clean := cComment.ReplaceAllStringFunc(src, func(s string) string {
		return regexp.MustCompile(`[^\n]`).ReplaceAllString(s, " ")
	})
	for i := 0; i < len(clean); i++ {
		switch ch := clean[i]; {
		case quote != 0:
			if ch == '\\' {
				i++
			} else if ch == quote || ch == '\n' {
				quote = 0
			}
		case ch == '"' || ch == '\'':
			quote = ch
		case ch == '{':
			depth++
		case ch == '}':
			depth--
		}
	}
	if depth > 0 {
		at := max(0, len(strings.TrimRight(clean, " \t\r\n"))-1)
		point(at, 1, "error: expected declaration or statement at end of input")
		return false
	}
	return true
}

const standardHeaders = " aio.h alloca.h ar.h argp.h arpa/inet.h arpa/ftp.h arpa/telnet.h assert.h byteswap.h complex.h crypt.h ctype.h dirent.h dlfcn.h elf.h endian.h err.h errno.h error.h execinfo.h fcntl.h features.h fenv.h float.h fnmatch.h fts.h ftw.h getopt.h glob.h grp.h iconv.h ifaddrs.h inttypes.h langinfo.h libgen.h limits.h link.h locale.h malloc.h math.h memory.h mntent.h mqueue.h net/ethernet.h net/if.h net/if_arp.h net/if_packet.h net/route.h netdb.h netinet/if_ether.h netinet/in.h netinet/in_systm.h netinet/ip.h netinet/ip6.h netinet/ip_icmp.h netinet/tcp.h netinet/udp.h netpacket/packet.h nl_types.h paths.h poll.h pthread.h pty.h pwd.h regex.h resolv.h sched.h search.h semaphore.h setjmp.h shadow.h signal.h spawn.h stdarg.h stdatomic.h stdbool.h stddef.h stdint.h stdio.h stdlib.h stdnoreturn.h string.h strings.h sys/auxv.h sys/epoll.h sys/eventfd.h sys/file.h sys/inotify.h sys/ioctl.h sys/ipc.h sys/mman.h sys/mount.h sys/msg.h sys/param.h sys/personality.h sys/poll.h sys/prctl.h sys/ptrace.h sys/random.h sys/reboot.h sys/resource.h sys/select.h sys/sem.h sys/sendfile.h sys/shm.h sys/signal.h sys/socket.h sys/stat.h sys/statfs.h sys/statvfs.h sys/syscall.h sys/sysinfo.h sys/sysmacros.h sys/time.h sys/timerfd.h sys/times.h sys/types.h sys/ucontext.h sys/uio.h sys/un.h sys/user.h sys/utsname.h sys/vfs.h sys/wait.h sys/xattr.h syscall.h sysexits.h syslog.h termio.h termios.h threads.h time.h ucontext.h ulimit.h unistd.h utime.h utmp.h utmpx.h wait.h wchar.h wctype.h wordexp.h x86intrin.h immintrin.h emmintrin.h cpuid.h "

// compiled finds what the attacker compiled by the start of the file.
func compiled(data []byte) (compiledProgram, bool) {
	p, ok := compiledPrograms.Load(identity(data))
	program, _ := p.(compiledProgram)
	return program, ok
}

func (p compiledProgram) run(c *call) int {
	if p.source == "" {
		return 0
	}
	source := strings.NewReplacer(`ENVIRON["\x02uid"]`, itoa(c.user.UID), `ENVIRON["\x02pid"]`, itoa(c.self)).Replace(p.source)
	c.args = []string{"awk", source}
	c.err = io.Discard
	return awk(c) & 255
}

func makeCommand(c *call) int {
	file, dir := "", ""
	var targets []string
	dry, silent := false, false
	vars := map[string]string{"CC": "cc", "RM": "rm -f", "MAKE": "make", "CXX": "g++"}
	for args := c.args[1:]; len(args) > 0; args = args[1:] {
		arg := args[0]
		switch {
		case (arg == "-f" || arg == "-C" || arg == "-j") && len(args) > 1:
			if arg == "-f" {
				file = args[1]
			} else if arg == "-C" {
				dir = args[1]
			} else if _, err := strconv.Atoi(args[1]); err != nil {
				continue
			}
			args = args[1:]
		case arg == "-n":
			dry = true
		case arg == "-s":
			silent = true
		case strings.HasPrefix(arg, "-"):
		case strings.Contains(arg, "="):
			name, value, _ := strings.Cut(arg, "=")
			vars[name] = value
		default:
			targets = append(targets, arg)
		}
	}
	sub := c.subshell()
	in := &call{Shell: sub, args: c.args, called: c.called}
	if dir != "" {
		if !c.isDir(dir) {
			c.printfErr("make: *** %s: No such file or directory.  Stop.\n", dir)
			return 2
		}
		sub.cwd = c.abs(dir)
		c.printf("make: Entering directory '%s'\n", sub.cwd)
		defer c.printf("make: Leaving directory '%s'\n", sub.cwd)
	}
	text, err := "", error(vfs.ErrNotExist)
	if file != "" {
		if text, err = in.readFile(file); err != nil {
			c.printfErr("make: %s: %s\nmake: *** No rule to make target '%s'.  Stop.\n", file, err, file)
			return 2
		}
	} else {
		for _, name := range []string{"GNUmakefile", "makefile", "Makefile"} {
			if text, err = in.readFile(name); err == nil {
				file = name
				break
			}
		}
	}
	type rule struct{ needs, commands []string }
	rules := map[string]*rule{}
	first := ""
	var current []*rule
	expand := func(s string, local map[string]string) string {
		for range 10 {
			next := regexp.MustCompile(`\$(\$|[@<^]|\((\w+)\)|\{(\w+)\})`).ReplaceAllStringFunc(s, func(m string) string {
				name := strings.Trim(m[1:], "(){}")
				if name == "$" {
					return "\x01"
				}
				if v, ok := local[name]; ok {
					return v
				}
				if v, ok := vars[name]; ok {
					return v
				}
				return c.vars[name].Str
			})
			if next == s {
				break
			}
			s = next
		}
		return strings.ReplaceAll(s, "\x01", "$")
	}
	for n, line := range strings.Split(strings.ReplaceAll(text, "\\\n", " "), "\n") {
		switch {
		case strings.HasPrefix(line, "\t"):
			for _, r := range current {
				r.commands = append(r.commands, line[1:])
			}
			continue
		case strings.TrimSpace(line) == "" || line[0] == '#':
			continue
		}
		if m := regexp.MustCompile(`^\s*(?:export\s+)?(\w+)\s*([:?+]?)=\s*(.*)$`).FindStringSubmatch(line); m != nil {
			if m[2] == "+" {
				m[3] = vars[m[1]] + " " + m[3]
			}
			if _, given := vars[m[1]]; m[2] != "?" || !given {
				vars[m[1]] = m[3]
			}
			continue
		}
		left, right, ok := strings.Cut(line, ":")
		if !ok {
			c.printfErr("%s:%d: *** missing separator.  Stop.\n", file, n+1)
			return 2
		}
		current = nil
		for _, name := range strings.Fields(expand(left, nil)) {
			if rules[name] == nil {
				rules[name] = &rule{}
			}
			rules[name].needs = append(rules[name].needs, strings.Fields(expand(right, nil))...)
			if current = append(current, rules[name]); first == "" && name[0] != '.' {
				first = name
			}
		}
	}
	if len(targets) == 0 {
		if first == "" {
			if err != nil {
				c.printfErr("make: *** No targets specified and no makefile found.  Stop.\n")
			} else {
				c.printfErr("make: *** No targets.  Stop.\n")
			}
			return 2
		}
		targets = []string{first}
	}
	modified := func(name string) (time.Time, bool) {
		info, err := sub.fs.Stat(sub.cred(), sub.abs(name), true)
		return info.ModTime, err == nil
	}
	done := map[string]bool{}
	ran := false
	var build func(name, parent string, depth int) int
	build = func(name, parent string, depth int) int {
		if done[name] || depth > 50 || !c.alive() {
			return 0
		}
		done[name] = true
		made, exists := modified(name)
		r := rules[name]
		if r == nil {
			r = &rule{}
		}
		if len(r.commands) == 0 {
			for _, ext := range []string{".c", ".cpp", ".cc"} {
				from := strings.TrimSuffix(name, ".o") + ext
				if _, ok := modified(from); ok && from != name {
					compiler := map[bool]string{true: "$(CC) $(CFLAGS)", false: "$(CXX) $(CXXFLAGS)"}[ext == ".c"]
					command := compiler + "    " + from + "   -o " + name
					if strings.HasSuffix(name, ".o") {
						command = compiler + "   -c -o " + name + " " + from
					}
					r = &rule{append(slices.Clone(r.needs), from), []string{command}}
					break
				}
			}
		}
		if rules[name] == nil && len(r.commands) == 0 {
			if exists {
				if parent == "" {
					c.printf("make: Nothing to be done for '%s'.\n", name)
				}
				return 0
			}
			needed := ""
			if parent != "" {
				needed = ", needed by '" + parent + "'"
			}
			c.printfErr("make: *** No rule to make target '%s'%s.  Stop.\n", name, needed)
			return 2
		}
		stale := !exists
		for _, need := range r.needs {
			if status := build(need, name, depth+1); status != 0 {
				return status
			}
			if at, ok := modified(need); !ok || at.After(made) {
				stale = true
			}
		}
		if !stale {
			if parent == "" {
				c.printf("make: '%s' is up to date.\n", name)
			}
			return 0
		}
		if len(r.commands) == 0 && parent == "" && !ran {
			c.printf("make: Nothing to be done for '%s'.\n", name)
		}
		local := map[string]string{"@": name, "^": strings.Join(r.needs, " "), "<": ""}
		if len(r.needs) > 0 {
			local["<"] = r.needs[0]
		}
		for _, line := range r.commands {
			ran = true
			line = strings.TrimSpace(expand(line, local))
			quiet, ignore := silent, false
			for line != "" && (line[0] == '@' || line[0] == '-') {
				quiet, ignore = quiet || line[0] == '@', ignore || line[0] == '-'
				line = strings.TrimSpace(line[1:])
			}
			if line == "" {
				continue
			}
			if !quiet || dry {
				c.printf("%s\n", line)
			}
			if dry {
				continue
			}
			if status := in.runProgram([]string{"sh", "-c", line}, nil, 0, 0); status != 0 {
				if ignore {
					c.printfErr("make: [%s: %s] Error %d (ignored)\n", file, name, status)
					continue
				}
				c.printfErr("make: *** [%s: %s] Error %d\n", cmpOr(file, "<builtin>"), name, status)
				return 2
			}
		}
		return 0
	}
	for _, target := range targets {
		if status := build(target, "", 0); status != 0 {
			return status
		}
	}
	return 0
}

// ports that nmap looks at first, with the names it has for them.
var knownPorts = map[int]string{21: "ftp", 22: "ssh", 23: "telnet", 25: "smtp", 53: "domain", 80: "http", 110: "pop3", 111: "rpcbind", 135: "msrpc", 139: "netbios-ssn", 143: "imap", 443: "https", 445: "microsoft-ds", 993: "imaps", 995: "pop3s", 1433: "ms-sql-s", 1723: "pptp", 2222: "EtherNetIP-1", 2375: "docker", 3306: "mysql", 3389: "ms-wbt-server", 5432: "postgresql", 5900: "vnc", 6379: "redis", 8000: "http-alt", 8080: "http-proxy", 8443: "https-alt", 8888: "sun-answerbook", 9200: "wap-wsp", 27017: "mongod"}

func portList(text string) (list []int) {
	for part := range strings.SplitSeq(text, ",") {
		from, to, ranged := strings.Cut(part, "-")
		a, _ := strconv.Atoi(cmpOr(from, "1"))
		b, _ := strconv.Atoi(cmpOr(to, "65535"))
		if !ranged {
			b = a
		}
		for p := max(a, 0); p <= min(b, 65535); p++ {
			list = append(list, p)
		}
	}
	return list
}

func nmap(c *call) int {
	var targets []string
	ports, total := []int(nil), 1000
	ping, list, quick, versions := false, false, false, false
	args := c.args[1:]
	for i := 0; i < len(args); i++ {
		arg := args[i]
		switch {
		case !strings.HasPrefix(arg, "-"):
			targets = append(targets, arg)
		case strings.HasPrefix(arg, "-p"):
			text := arg[2:]
			if text == "" && i+1 < len(args) {
				i++
				text = args[i]
			}
			if text == "-" {
				text = "1-65535"
			}
			ports = portList(text)
			total = len(ports)
		case arg == "-sn" || arg == "-sP":
			ping = true
		case arg == "-sL":
			list = true
		case arg == "-F":
			total = 100
		case arg == "-Pn" || arg == "-P0":
			quick = true
		case arg == "-sV" || arg == "-A":
			versions = true
		case slices.Contains([]string{"-iL", "-oN", "-oX", "-oG", "-oA", "-oS", "-e", "-S", "-D", "-g", "--script", "--max-rate", "--min-rate", "--exclude", "--top-ports", "--host-timeout", "--max-retries"}, arg):
			i++
		}
	}
	if len(targets) == 0 {
		c.replay("nmap")
		return 255
	}
	begin := time.Now()
	c.printf("Starting Nmap 7.94SVN ( https://nmap.org ) at %s UTC\n", begin.UTC().Format("2006-01-02 15:04"))
	count, up := 0, 0
	for _, target := range targets {
		var addresses []netip.Addr
		if prefix, err := netip.ParsePrefix(target); err == nil && prefix.Bits() >= 16 && prefix.Addr().Is4() {
			for a := prefix.Masked().Addr(); prefix.Contains(a); a = a.Next() {
				addresses = append(addresses, a)
			}
		} else if ip, ok := c.lookupHost(target); ok {
			addresses = []netip.Addr{ip}
		} else {
			c.printfErr("Failed to resolve \"%s\".\n", target)
			continue
		}
		count += len(addresses)
		own := c.Server.Addr().Unmap()
		for _, ip := range addresses {
			local := ip.IsLoopback() || ip == own
			if !local && len(addresses) > 1 {
				continue
			}
			name := ip.String()
			if ip.IsLoopback() {
				name = "localhost (" + name + ")"
			} else if _, err := netip.ParseAddr(target); err != nil && len(addresses) == 1 {
				name = target + " (" + name + ")"
			}
			if list {
				c.printf("Nmap scan report for %s\n", name)
				continue
			}
			if !local && !reachable(ip) {
				if !quick {
					continue
				}
			}
			up++
			c.printf("Nmap scan report for %s\n", name)
			if ping {
				c.printf("Host is up.\n")
				continue
			}
			state, reason := "filtered", "no-response"
			latency := "0.00014"
			if local {
				state, reason = "closed", "reset"
			} else {
				latency = fmt.Sprintf("0.%03d", 11+int(ip.As16()[15])%90)
				c.wait(4 * time.Second)
			}
			c.printf("Host is up (%ss latency).\n", latency)
			scanned := ports
			if ports == nil || len(ports) > 25 {
				if state == "closed" && slices.Contains(append(scanned, 22), 22) {
					c.printf("Not shown: %d closed tcp ports (reset)\n", total-1)
					scanned = []int{22}
				} else {
					c.printf("All %d scanned ports on %s are in ignored states.\nNot shown: %d %s tcp ports (%s)\n\n", total, name, total, state, reason)
					continue
				}
			}
			rows := [][3]string{{"PORT", "STATE", "SERVICE"}}
			for _, p := range scanned {
				row := [3]string{itoa(p) + "/tcp", state, cmpOr(knownPorts[p], "unknown")}
				if local && p == 22 {
					row[1] = "open"
				}
				rows = append(rows, row)
			}
			width, middle := 0, 0
			for _, row := range rows {
				width, middle = max(width, len(row[0])), max(middle, len(row[1]))
			}
			c.printf("\n")
			for i, row := range rows {
				line := fmt.Sprintf("%-*s %-*s %s", width, row[0], middle, row[1], row[2])
				if versions && i == 0 {
					line += " VERSION"
				} else if versions && row[1] == "open" {
					line += "     OpenSSH " + strings.Replace(strings.TrimPrefix(sshBanner, "SSH-2.0-OpenSSH_"), " ", " ", 1) + " (Ubuntu Linux; protocol 2.0)"
				}
				c.printf("%s\n", line)
			}
			c.printf("\n")
		}
	}
	if count == 0 {
		c.printfErr("WARNING: No targets were specified, so 0 hosts scanned.\n")
	} else if up == 0 && !list {
		c.wait(2 * time.Second)
		if count == 1 {
			c.printf("Note: Host seems down. If it is really up, but blocking our ping probes, try -Pn\n")
		}
	}
	c.printf("Nmap done: %d IP address%s (%d host%s up) scanned in %.2f seconds\n", count, map[bool]string{true: "es"}[count != 1], up, map[bool]string{true: "s"}[up != 1], time.Since(begin).Seconds()+0.05)
	return 0
}

func masscan(c *call) int {
	ports, target := "", ""
	rate := 100.0
	for i := 1; i < len(c.args); i++ {
		arg := c.args[i]
		next := func() string {
			if i++; i < len(c.args) {
				return c.args[i]
			}
			return ""
		}
		switch {
		case strings.HasPrefix(arg, "-p") && len(arg) > 2:
			ports = arg[2:]
		case arg == "-p" || arg == "--ports":
			ports = next()
		case arg == "--rate" || arg == "--max-rate":
			rate, _ = strconv.ParseFloat(next(), 64)
		case strings.HasPrefix(arg, "--rate="):
			rate, _ = strconv.ParseFloat(arg[7:], 64)
		case strings.HasPrefix(arg, "-"):
			if !strings.Contains(arg, "=") && len(arg) < 5 || arg == "--wait" || arg == "--range" || arg == "--interface" {
				if value := next(); arg == "--range" {
					target = value
				}
			}
		default:
			target = arg
		}
	}
	if len(c.args) == 1 {
		c.replay("masscan")
		return 1
	}
	if c.user.UID != 0 {
		c.printfErr("[-] FAIL: permission denied\n [hint] need to sudo or run as root or something\n")
		return 1
	}
	if target == "" {
		c.printfErr("FAIL: target IP address list empty\n [hint] try something like \"--range 10.0.0.0/8\"\n [hint] try something like \"--range 192.168.0.100-192.168.0.200\"\n")
		return 1
	}
	if ports == "" {
		c.printfErr("FAIL: no ports were specified\n [hint] try something like \"-p80,8000-9000\"\n [hint] try something like \"--ports 0-65535\"\n")
		return 1
	}
	hosts := 1.0
	if prefix, err := netip.ParsePrefix(target); err == nil {
		hosts = float64(uint64(1) << max(0, min(32, prefix.Addr().BitLen()-prefix.Bits())))
	}
	each := len(portList(ports))
	c.printfErr("Starting masscan 1.3.2 (http://bit.ly/14GZzcT) at %s GMT\nInitiating SYN Stealth Scan\nScanning %.0f hosts [%d port%s/host]\n", time.Now().UTC().Format("2006-01-02 15:04:05"), hosts, each, map[bool]string{true: "s"}[each != 1])
	seconds := hosts*float64(each)/max(rate, 1) + 10
	for begin := time.Now(); c.alive() && time.Since(begin).Seconds() < seconds; c.wait(time.Second) {
		at := time.Since(begin).Seconds()
		if at < seconds-10 {
			c.printfErr("rate: %6.2f-kpps, %5.2f%% done, %3d:%02d:%02d remaining, found=0       \r", rate/1000, 100*at/(seconds-10), int(seconds-10-at)/3600, int(seconds-10-at)/60%60, int(seconds-10-at)%60)
		} else {
			c.printfErr("rate:  0.00-kpps, 100.00%% done, waiting %d-secs, found=0       \r", int(seconds-at))
		}
	}
	c.printfErr("%s\r", strings.Repeat(" ", 78))
	return 0
}

func docker(c *call) int {
	args := c.args[1:]
	if len(args) == 0 {
		c.replay("docker")
		return 0
	}
	if c.user.UID != 0 && args[0] != "version" {
		c.printfErr("permission denied while trying to connect to the Docker daemon socket at unix:///var/run/docker.sock: Get \"http://%%2Fvar%%2Frun%%2Fdocker.sock/v1.47/containers/json\": dial unix /var/run/docker.sock: connect: permission denied\n")
		return 1
	}
	last := args[len(args)-1]
	switch args[0] {
	case "ps":
		if !slices.Contains(args, "-q") && !slices.Contains(args, "-aq") {
			c.printf("CONTAINER ID   IMAGE     COMMAND   CREATED   STATUS    PORTS     NAMES\n")
		}
	case "images":
		if !slices.Contains(args, "-q") && !slices.Contains(args, "-aq") {
			c.printf("REPOSITORY   TAG       IMAGE ID   CREATED   SIZE\n")
		}
	case "run", "pull", "create":
		image := last
		if args[0] != "pull" {
			for i := 1; i < len(args); i++ {
				if arg := args[i]; !strings.HasPrefix(arg, "-") {
					image = arg
					break
				} else if slices.Contains([]string{"-v", "-p", "-e", "--name", "-w", "-u", "--network", "--net", "--entrypoint", "--restart", "-m", "--pid"}, arg) {
					i++
				}
			}
		}
		if !strings.Contains(path.Base(image), ":") {
			if image += ":latest"; args[0] == "pull" {
				c.printf("Using default tag: latest\n")
			}
		}
		if args[0] != "pull" {
			c.printfErr("Unable to find image '%s' locally\n", image)
		}
		c.wait(15 * time.Second)
		prefix := map[bool]string{true: "docker: "}[args[0] != "pull"]
		c.printfErr("%sError response from daemon: Get \"https://registry-1.docker.io/v2/\": net/http: request canceled while waiting for connection (Client.Timeout exceeded while awaiting headers)\n", prefix)
		if args[0] == "pull" {
			return 1
		}
		c.printfErr("See 'docker run --help'.\n")
		return 125
	case "stop", "start", "rm", "kill", "exec", "logs", "inspect", "restart":
		if len(args) < 2 {
			c.printfErr("\"docker %s\" requires at least 1 argument.\nSee 'docker %s --help'.\n\nUsage:  docker %s [OPTIONS] CONTAINER [CONTAINER...]\n", args[0], args[0], args[0])
			return 1
		}
		c.printfErr("Error response from daemon: No such container: %s\n", args[1])
		return 1
	case "volume", "network":
		if len(args) > 1 && args[1] == "ls" {
			if args[0] == "volume" {
				c.printf("DRIVER    VOLUME NAME\n")
			} else {
				c.printf("NETWORK ID     NAME      DRIVER    SCOPE\n4c1f8a90b2de   bridge    bridge    local\n9d03e6f1a7c4   host      host      local\nf2b85c7d013e   none      null      local\n")
			}
		}
	default:
		if c.replay("docker " + strings.Join(args, " ")) {
			return c.status
		}
		c.printfErr("docker: '%s' is not a docker command.\nSee 'docker --help'\n", args[0])
		return 1
	}
	return 0
}

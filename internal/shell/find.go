package shell

import (
	"fmt"
	"io"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"honeypot/internal/vfs"
)

type findFile struct {
	name, root string
	info       vfs.Info
	depth      int
}

type findTest func(f *findFile) bool

type finder struct {
	c          *call
	args       []string
	acts       bool // something else than printing at the end
	minDepth   int
	maxDepth   int
	depthFirst bool
	sameDisk   bool
	follow     bool
	prune      bool
	quit       bool
	status     int
	batches    []*findBatch
	now        time.Time
}

type findBatch struct {
	words []string
	names []string
}

type findError string

func (f *finder) fail(format string, args ...any) { panic(findError(fmt.Sprintf(format, args...))) }

func find(c *call) (status int) {
	f := &finder{c: c, maxDepth: 1 << 30, now: time.Now()}
	args := c.args[1:]
	for len(args) > 0 && (args[0] == "-H" || args[0] == "-L" || args[0] == "-P" || strings.HasPrefix(args[0], "-O")) {
		f.follow = args[0] == "-L"
		args = args[1:]
	}
	var roots []string
	for len(args) > 0 && !strings.HasPrefix(args[0], "-") && args[0] != "(" && args[0] != "!" && args[0] != ")" && args[0] != "," {
		roots, args = append(roots, args[0]), args[1:]
	}
	if len(roots) == 0 {
		roots = []string{"."}
	}
	defer func() {
		if e := recover(); e != nil {
			err, ok := e.(findError)
			if !ok {
				panic(e)
			}
			status = c.fail("%s", string(err))
		}
	}()
	f.args = args
	test := findTest(func(*findFile) bool { return true })
	if len(args) > 0 {
		test = f.list()
		if len(f.args) > 0 {
			if f.args[0] == ")" {
				f.fail("invalid expression; you have too many ')'")
			}
			f.fail("paths must precede expression: `%s'", f.args[0])
		}
	}
	if !f.acts {
		inner := test
		test = func(file *findFile) bool {
			if inner(file) {
				c.printf("%s\n", file.name)
			}
			return true
		}
	}
	for _, root := range roots {
		info, err := c.fs.Stat(c.cred(), c.abs(root), f.follow)
		if err != nil {
			f.status = c.fail("‘%s’: %s", root, err)
			continue
		}
		f.visit(&findFile{name: root, root: root, info: info}, test, info.Mount)
	}
	for _, b := range f.batches {
		f.flush(b)
	}
	return f.status
}

func (f *finder) visit(file *findFile, test findTest, mount vfs.Mount) {
	if f.quit || !f.c.alive() || file.depth > 200 {
		return
	}
	f.prune = false
	apply := func() {
		if file.depth >= f.minDepth && file.depth <= f.maxDepth {
			test(file)
		}
	}
	if !f.depthFirst {
		apply()
	}
	if file.info.Kind == vfs.Dir && !f.prune && file.depth < f.maxDepth && !(f.sameDisk && file.info.Mount != mount) && !f.quit {
		entries, err := f.c.fs.ReadDir(f.c.cred(), f.c.abs(file.name))
		if err != nil {
			f.status = f.c.fail("‘%s’: %s", file.name, err)
		}
		if file.info.Mount.Kind == vfs.Disk {
			entries = diskOrder(entries)
		}
		for _, entry := range entries {
			name := strings.TrimSuffix(file.name, "/") + "/" + entry.Name
			if f.follow && entry.Kind == vfs.Symlink {
				if info, err := f.c.fs.Stat(f.c.cred(), f.c.abs(name), true); err == nil && info.Kind != vfs.Dir {
					entry = info
				}
			}
			f.visit(&findFile{name, file.root, entry, file.depth + 1}, test, mount)
		}
	}
	if f.depthFirst {
		apply()
	}
}

func (f *finder) list() findTest { // a , b
	left := f.or()
	for len(f.args) > 0 && f.args[0] == "," {
		f.args = f.args[1:]
		a, b := left, f.or()
		left = func(file *findFile) bool { a(file); return b(file) }
	}
	return left
}

func (f *finder) or() findTest {
	left := f.and()
	for len(f.args) > 0 && (f.args[0] == "-o" || f.args[0] == "-or") {
		word := f.args[0]
		if f.args = f.args[1:]; len(f.args) == 0 || f.args[0] == ")" {
			f.fail("invalid expression; you have used a binary operator '%s' with nothing before it.", word)
		}
		a, b := left, f.and()
		left = func(file *findFile) bool { return a(file) || b(file) }
	}
	return left
}

func (f *finder) and() findTest {
	left := f.not()
	for len(f.args) > 0 && !slices.Contains([]string{"-o", "-or", ")", ","}, f.args[0]) {
		if f.args[0] == "-a" || f.args[0] == "-and" {
			f.args = f.args[1:]
		}
		a, b := left, f.not()
		left = func(file *findFile) bool { return a(file) && b(file) }
	}
	return left
}

func (f *finder) not() findTest {
	if len(f.args) == 0 {
		f.fail("invalid expression")
	}
	if len(f.args) > 100_000 {
		f.fail("argument list too long")
	}
	negate := false
	for len(f.args) > 0 && (f.args[0] == "!" || f.args[0] == "-not") {
		f.args, negate = f.args[1:], !negate
	}
	if len(f.args) == 0 {
		f.fail("expected an expression after ‘!’")
	}
	test := f.primary()
	if negate {
		return func(file *findFile) bool { return !test(file) }
	}
	return test
}

func (f *finder) value(option string) string {
	if len(f.args) == 0 {
		f.fail("missing argument to `%s'", option)
	}
	v := f.args[0]
	f.args = f.args[1:]
	return v
}

// number reads n, +n or -n.
func (f *finder) number(option, text string) func(n int64) bool {
	n, err := strconv.ParseInt(strings.TrimLeft(text, "+-"), 10, 64)
	if err != nil || text == "" {
		f.fail("invalid argument `%s' to `%s'", text, option)
	}
	switch text[0] {
	case '+':
		return func(v int64) bool { return v > n }
	case '-':
		return func(v int64) bool { return v < n }
	}
	return func(v int64) bool { return v == n }
}

func (f *finder) primary() findTest {
	c := f.c
	arg := f.args[0]
	f.args = f.args[1:]
	yes := func(*findFile) bool { return true }
	switch arg {
	case "(":
		if len(f.args) > 0 && f.args[0] == ")" {
			f.fail("invalid expression; empty parentheses are not allowed.")
		}
		test := f.list()
		if len(f.args) == 0 {
			f.fail("invalid expression; I was expecting to find a ')' somewhere but did not see one.")
		}
		f.args = f.args[1:]
		return test
	case "-name", "-iname", "-path", "-wholename", "-ipath", "-iwholename", "-lname", "-ilname":
		pat := f.value(arg)
		fold := strings.HasPrefix(arg, "-i")
		if fold {
			pat = strings.ToLower(pat)
		}
		return func(file *findFile) bool {
			text := file.name
			switch strings.Replace(arg, "-i", "-", 1) {
			case "-name":
				text = path.Base(file.name)
			case "-lname":
				text = file.info.Target
			}
			if fold {
				text = strings.ToLower(text)
			}
			return match(pat, text)
		}
	case "-regex", "-iregex":
		text := basicRegexp(strings.NewReplacer("+", `\+`, "?", `\?`).Replace(f.value(arg)))
		if arg == "-iregex" {
			text = "(?i)" + text
		}
		rx, err := regexp.Compile("^(?:" + text + ")$")
		if err != nil {
			f.fail("Invalid regular expression")
		}
		return func(file *findFile) bool { return rx.MatchString(file.name) }
	case "-regextype":
		f.value(arg)
		return yes
	case "-type", "-xtype":
		var kinds []vfs.Kind
		for part := range strings.SplitSeq(f.value(arg), ",") {
			kind, ok := map[string]vfs.Kind{"f": vfs.File, "d": vfs.Dir, "l": vfs.Symlink, "c": vfs.Device, "b": vfs.BlockDevice, "p": vfs.Fifo, "s": vfs.Socket}[part]
			if !ok {
				f.fail("Unknown argument to %s: %s", arg, part)
			}
			kinds = append(kinds, kind)
		}
		return func(file *findFile) bool { return slices.Contains(kinds, file.info.Kind) }
	case "-perm":
		text := f.value(arg)
		mode, ok := applyMode(strings.TrimLeft(text, "-/"), vfs.Info{})
		if !ok {
			f.fail("invalid mode ‘%s’", text)
		}
		return func(file *findFile) bool {
			switch text[0] {
			case '-':
				return file.info.Perm&mode == mode
			case '/':
				return mode == 0 || file.info.Perm&mode != 0
			}
			return file.info.Perm == mode
		}
	case "-user", "-group", "-uid", "-gid":
		text := f.value(arg)
		if strings.HasSuffix(arg, "id") {
			test := f.number(arg, text)
			return func(file *findFile) bool {
				if arg == "-uid" {
					return test(int64(file.info.UID))
				}
				return test(int64(file.info.GID))
			}
		}
		id, err := strconv.Atoi(text)
		if arg == "-user" {
			if u, ok := c.findUser(text); ok {
				id, err = u.UID, nil
			} else if err != nil {
				f.fail("‘%s’ is not the name of a known user", text)
			}
			return func(file *findFile) bool { return file.info.UID == id }
		}
		_, groups := c.accountFiles()
		for _, g := range groups {
			if g.name == text {
				id, err = g.gid, nil
			}
		}
		if err != nil {
			f.fail("‘%s’ is not the name of an existing group", text)
		}
		return func(file *findFile) bool { return file.info.GID == id }
	case "-nouser":
		return func(file *findFile) bool { return c.userName(file.info.UID) == itoa(file.info.UID) }
	case "-nogroup":
		return func(file *findFile) bool { return c.groupName(file.info.GID) == itoa(file.info.GID) }
	case "-readable", "-writable", "-executable":
		bit := map[string]uint16{"-readable": 4, "-writable": 2, "-executable": 1}[arg]
		return func(file *findFile) bool { return c.fs.Allowed(c.cred(), c.abs(file.name), bit) }
	case "-empty":
		return func(file *findFile) bool {
			if file.info.Kind == vfs.Dir {
				entries, err := c.fs.ReadDir(c.cred(), c.abs(file.name))
				return err == nil && len(entries) == 0
			}
			return file.info.Kind == vfs.File && file.info.Size == 0
		}
	case "-size":
		text := f.value(arg)
		unit := int64(512)
		digits := text
		if text != "" {
			if at := strings.IndexByte("cwbkMG", text[len(text)-1]); at >= 0 {
				unit, digits = []int64{1, 2, 512, 1 << 10, 1 << 20, 1 << 30}[at], text[:len(text)-1]
			}
		}
		if _, err := strconv.ParseInt(strings.TrimLeft(digits, "+-"), 10, 64); err != nil {
			f.fail("Invalid argument `%s' to -size", text)
		}
		test := f.number(arg, digits)
		return func(file *findFile) bool { return test((file.info.Size + unit - 1) / unit) }
	case "-mtime", "-atime", "-ctime", "-mmin", "-amin", "-cmin":
		test := f.number(arg, f.value(arg))
		unit := 24 * time.Hour
		if strings.HasSuffix(arg, "min") {
			unit = time.Minute
		}
		return func(file *findFile) bool { return test(int64(f.now.Sub(findTime(file.info, arg[1])) / unit)) }
	case "-newer", "-anewer", "-cnewer", "-newermt", "-newerct", "-newerat", "-samefile":
		text := f.value(arg)
		var when time.Time
		if strings.HasSuffix(arg, "t") {
			var ok bool
			if when, ok = parseDate(text, f.now); !ok {
				f.fail("I cannot figure out how to interpret ‘%s’ as a date or time", text)
			}
		} else {
			info, err := c.fs.Stat(c.cred(), c.abs(text), true)
			if err != nil {
				f.fail("‘%s’: %s", text, err)
			}
			if arg == "-samefile" {
				return func(file *findFile) bool { return file.info.Inode == info.Inode && file.info.Mount == info.Mount }
			}
			when = info.ModTime
		}
		which := byte('m')
		if arg == "-anewer" || arg == "-newerat" {
			which = 'a'
		} else if arg == "-cnewer" || arg == "-newerct" {
			which = 'c'
		}
		return func(file *findFile) bool { return findTime(file.info, which).After(when) }
	case "-links":
		test := f.number(arg, f.value(arg))
		return func(file *findFile) bool { return test(int64(file.info.Links)) }
	case "-inum":
		test := f.number(arg, f.value(arg))
		return func(file *findFile) bool { return test(int64(file.info.Inode)) }
	case "-fstype":
		kind := f.value(arg)
		return func(file *findFile) bool {
			return kind == map[vfs.MountKind]string{vfs.Disk: "ext4", vfs.Memory: "tmpfs", vfs.Proc: "proc", vfs.Sys: "sysfs"}[file.info.Mount.Kind]
		}
	case "-maxdepth", "-mindepth":
		text := f.value(arg)
		n, err := strconv.Atoi(text)
		if err != nil || n < 0 {
			f.fail("Expected a positive decimal integer argument to %s, but got ‘%s’", arg, text)
		}
		if arg == "-maxdepth" {
			f.maxDepth = n
		} else {
			f.minDepth = n
		}
		return yes
	case "-depth", "-d":
		f.depthFirst = true
		return yes
	case "-xdev", "-mount":
		f.sameDisk = true
		return yes
	case "-follow":
		f.follow = true
		return yes
	case "-noleaf", "-warn", "-nowarn", "-ignore_readdir_race", "-noignore_readdir_race", "-daystart", "-true":
		return yes
	case "-false":
		return func(*findFile) bool { return false }
	case "-prune":
		return func(*findFile) bool { f.prune = true; return true }
	case "-quit":
		f.acts = true
		return func(*findFile) bool { f.quit = true; return true }
	case "-print", "-print0":
		f.acts = true
		end := map[string]string{"-print": "\n", "-print0": "\x00"}[arg]
		return func(file *findFile) bool { c.printf("%s%s", file.name, end); return true }
	case "-ls":
		f.acts = true
		return func(file *findFile) bool { c.printf("%s\n", f.long(file)); return true }
	case "-printf", "-fprintf":
		f.acts = true
		out := c.out
		if arg == "-fprintf" {
			out = f.create(f.value(arg))
		}
		format, _ := unescapeText(f.value(arg), formatEscapes)
		return func(file *findFile) bool { io.WriteString(out, f.format(format, file)); return true }
	case "-fprint", "-fls", "-fprint0":
		f.acts = true
		out := f.create(f.value(arg))
		return func(file *findFile) bool {
			switch arg {
			case "-fls":
				fmt.Fprintf(out, "%s\n", f.long(file))
			case "-fprint0":
				fmt.Fprintf(out, "%s\x00", file.name)
			default:
				fmt.Fprintf(out, "%s\n", file.name)
			}
			return true
		}
	case "-delete":
		f.acts, f.depthFirst = true, true
		return func(file *findFile) bool {
			if file.name == "." {
				return true
			}
			if err := c.fs.Remove(c.cred(), c.abs(file.name), false, file.info.Kind == vfs.Dir); err != nil {
				f.status = c.fail("cannot delete ‘%s’: %s", file.name, err)
				return false
			}
			return true
		}
	case "-exec", "-execdir", "-ok", "-okdir":
		f.acts = true
		var words []string
		for {
			if len(f.args) == 0 {
				f.fail("missing argument to `%s'", arg)
			}
			word := f.value(arg)
			if word == ";" {
				break
			}
			if word == "+" && len(words) > 0 && words[len(words)-1] == "{}" {
				b := &findBatch{words: words[:len(words)-1]}
				f.batches = append(f.batches, b)
				return func(file *findFile) bool {
					if b.names = append(b.names, file.name); len(b.names) >= 2000 {
						f.flush(b)
					}
					return true
				}
			}
			words = append(words, word)
		}
		if len(words) == 0 {
			f.fail("invalid argument `;' to `%s'", arg)
		}
		return func(file *findFile) bool {
			name, dir := file.name, ""
			if strings.HasSuffix(arg, "dir") {
				name, dir = "./"+path.Base(file.name), path.Dir(c.abs(file.name))
			}
			run := make([]string, len(words))
			for i, word := range words {
				run[i] = strings.ReplaceAll(word, "{}", name)
			}
			if strings.HasPrefix(arg, "-ok") {
				c.printfErr("< %s ... %s > ? ", words[0], name)
				if c.tty == nil {
					return false
				}
				buf := make([]byte, 64)
				if n, _ := c.in.Read(buf); n == 0 || buf[0]|0x20 != 'y' {
					return false
				}
			}
			return f.execute(run, dir) == 0
		}
	case ")":
		f.fail("invalid expression; you have too many ')'")
	case "-help", "--help":
		c.replay("find --help")
		f.quit = true
		return yes
	case "-version", "--version":
		c.replay("find --version")
		f.quit = true
		return yes
	}
	if !strings.HasPrefix(arg, "-") {
		f.fail("paths must precede expression: `%s'", arg)
	}
	f.fail("unknown predicate `%s'", arg)
	return nil
}

func (f *finder) create(name string) io.Writer {
	w, err := f.c.create(name, false)
	if err != nil {
		f.fail("‘%s’: %s", name, err)
	}
	return w
}

func (f *finder) execute(words []string, dir string) int {
	sub := f.c.subshell()
	if dir != "" {
		sub.cwd = dir
	}
	if !f.c.fromTTY(f.c.in) {
		sub.in = strings.NewReader("")
	}
	return (&call{Shell: sub, args: []string{"find"}, called: f.c.called}).runProgram(words, nil, 0, 0)
}

func (f *finder) flush(b *findBatch) {
	if len(b.names) > 0 {
		if f.execute(append(slices.Clone(b.words), b.names...), "") != 0 {
			f.status = 1
		}
		b.names = nil
	}
}

func findTime(info vfs.Info, which byte) time.Time {
	switch which {
	case 'a':
		return info.Accessed
	case 'c':
		return info.Changed
	}
	return info.ModTime
}

func (f *finder) long(file *findFile) string {
	info := file.info
	size := strconv.FormatInt(info.Size, 10)
	if info.Kind == vfs.Device || info.Kind == vfs.BlockDevice {
		size = fmt.Sprintf("%3d, %3d", info.Rdev[0], info.Rdev[1])
	}
	when := info.ModTime.UTC().Format("Jan _2 15:04")
	if age := f.now.Sub(info.ModTime); age > 182*24*time.Hour || age < 0 {
		when = info.ModTime.UTC().Format("Jan _2  2006")
	}
	text := fmt.Sprintf("%9d %6d %s %3d %-8s %-8s %8s %s %s", info.Inode, blocks(info), modeString(info), info.Links, f.c.userName(info.UID), f.c.groupName(info.GID), size, when, file.name)
	if info.Kind == vfs.Symlink {
		text += " -> " + info.Target
	}
	return text
}

func (f *finder) format(format string, file *findFile) string {
	var b strings.Builder
	info := file.info
	kind := string("fdlcbps"[info.Kind])
	for {
		at := strings.IndexByte(format, '%')
		if at < 0 || at+1 == len(format) {
			b.WriteString(format)
			return b.String()
		}
		b.WriteString(format[:at])
		format = format[at+1:]
		end := 0
		for end < len(format)-1 && strings.IndexByte("-0123456789.", format[end]) >= 0 {
			end++
		}
		flags, letter := format[:end], format[end]
		format = format[end+1:]
		text := ""
		switch letter {
		case '%':
			text = "%"
		case 'p':
			text = file.name
		case 'P':
			text = strings.TrimPrefix(strings.TrimPrefix(file.name, file.root), "/")
		case 'f':
			text = path.Base(file.name)
		case 'h':
			if text = path.Dir(file.name); !strings.Contains(file.name, "/") {
				text = "."
			}
		case 'H':
			text = file.root
		case 's':
			text = strconv.FormatInt(info.Size, 10)
		case 'b':
			text = strconv.FormatInt(blocks(info)*2, 10)
		case 'k':
			text = strconv.FormatInt(blocks(info), 10)
		case 'm':
			text = fmt.Sprintf("%o", info.Perm)
		case 'M':
			text = modeString(info)
		case 'u':
			text = f.c.userName(info.UID)
		case 'g':
			text = f.c.groupName(info.GID)
		case 'U':
			text = itoa(info.UID)
		case 'G':
			text = itoa(info.GID)
		case 'y', 'Y':
			text = kind
			if letter == 'Y' && info.Kind == vfs.Symlink {
				if target, err := f.c.fs.Stat(f.c.cred(), f.c.abs(file.name), true); err == nil {
					text = string("fdlcbps"[target.Kind])
				} else {
					text = "N"
				}
			}
		case 'l':
			text = info.Target
		case 'd':
			text = itoa(file.depth)
		case 'n':
			text = itoa(info.Links)
		case 'i':
			text = strconv.FormatUint(info.Inode, 10)
		case 'D':
			text = itoa(info.Mount.Dev[0]<<8 | info.Mount.Dev[1])
		case 'F':
			text = map[vfs.MountKind]string{vfs.Disk: "ext4", vfs.Memory: "tmpfs", vfs.Proc: "proc", vfs.Sys: "sysfs"}[info.Mount.Kind]
		case 't', 'a', 'c':
			when := findTime(info, letter).UTC()
			text = when.Format("Mon Jan _2 15:04:05.0000000000 2006")
		case 'T', 'A', 'C':
			if format == "" {
				break
			}
			when := findTime(info, letter|0x20).UTC()
			switch format[0] {
			case '@':
				text = fmt.Sprintf("%d.%010d", when.Unix(), when.Nanosecond()*10)
			case '+':
				text = when.Format("2006-01-02+15:04:05.0000000000")
			case 'S':
				text = when.Format("05.0000000000")
			case 'T':
				text = when.Format("15:04:05.0000000000")
			default:
				text = strftime("%"+format[:1], when)
			}
			format = format[1:]
		default:
			f.c.fail("warning: unrecognized format directive `%%%c'", letter)
			text = "%" + string(rune(letter))
		}
		left := strings.HasPrefix(flags, "-")
		width, _ := strconv.Atoi(strings.TrimLeft(strings.SplitN(flags, ".", 2)[0], "-"))
		width = min(width, 4096)
		switch {
		case left:
			text = fmt.Sprintf("%-*s", width, text)
		case strings.HasPrefix(flags, "0") && len(text) < width:
			text = strings.Repeat("0", width-len(text)) + text
		default:
			text = fmt.Sprintf("%*s", width, text)
		}
		b.WriteString(text)
	}
}

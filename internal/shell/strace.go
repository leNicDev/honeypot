package shell

import (
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"path"
	"slices"
	"strconv"
	"strings"
	"time"

	"honeypot/internal/vfs"
)

// tracer writes the system calls that a program seems to make.
type tracer struct {
	c        *call
	out      io.Writer
	filter   func(name string) bool
	count    bool // only a summary
	size     int  // how much of strings to show
	clock    string
	took     bool
	quiet    bool
	last     time.Time
	calls    map[string][2]int // how many, and how many of them failed
	order    []string
	pid      int
	lines    int
	prefixed bool
}

func (t *tracer) stamp() string {
	now := time.Now()
	before := t.last
	t.last = now
	switch t.clock {
	case "t":
		return now.UTC().Format("15:04:05 ")
	case "tt":
		return now.UTC().Format("15:04:05.000000 ")
	case "ttt":
		return fmt.Sprintf("%.6f ", float64(now.UnixMicro())/1e6)
	case "r":
		if before.IsZero() {
			before = now
		}
		return fmt.Sprintf("%13.6f ", now.Sub(before).Seconds())
	}
	return ""
}

// call records one, with the text of its arguments.
func (t *tracer) call(name, args, result string) {
	if !t.wants(name, result) {
		return
	}
	text := t.stamp() + name + "(" + args + ")"
	if t.took {
		result += fmt.Sprintf(" <%.6f>", float64(18+randomInt(60))/1e6)
	}
	fmt.Fprintf(t.out, "%-39s = %s\n", text, result)
}

func (t *tracer) wants(name, result string) bool {
	if !t.filter(name) {
		return false
	}
	if t.count {
		if _, ok := t.calls[name]; !ok {
			t.order = append(t.order, name)
		}
		n := t.calls[name]
		t.calls[name] = [2]int{n[0] + 1, n[1] + boolInt(strings.HasPrefix(result, "-1 "))}
		return false
	}
	return true
}

// text is a string the way strace shows it.
func (t *tracer) text(data []byte) string {
	more := ""
	if len(data) > t.size {
		data, more = data[:t.size], "..."
	}
	binaryData := false
	for _, b := range data {
		binaryData = binaryData || b < 32 && !strings.ContainsRune("\t\n\v\f\r", rune(b)) || b > 126
	}
	var s strings.Builder
	s.WriteByte('"')
	for i, b := range data {
		switch {
		case b == '"' || b == '\\':
			s.WriteString("\\" + string(rune(b)))
		case b >= 9 && b <= 13:
			s.WriteString("\\" + string("tnvfr"[b-9]))
		case b >= 32 && b < 127:
			s.WriteByte(b)
		case i+1 < len(data) && data[i+1] >= '0' && data[i+1] <= '7':
			fmt.Fprintf(&s, "\\%03o", b)
		default:
			fmt.Fprintf(&s, "\\%o", b)
		}
	}
	return s.String() + `"` + more
}

// tracedOutput is a descriptor of a traced program.
type tracedOutput struct {
	t  *tracer
	fd int
	w  io.Writer
}

func (o *tracedOutput) Write(p []byte) (int, error) {
	const name = "write"
	if !o.t.wants(name, "") {
		return o.w.Write(p)
	}
	start := fmt.Sprintf("%swrite(%d, %s, %d", o.t.stamp(), o.fd, o.t.text(p), len(p))
	fmt.Fprint(o.t.out, start)
	n, err := o.w.Write(p)
	result := itoa(n)
	if err != nil {
		result = "-1 EPIPE (Broken pipe)"
		if errors.Is(err, vfs.ErrNoSpace) {
			result = "-1 ENOSPC (No space left on device)"
		}
	}
	if o.t.took {
		result += fmt.Sprintf(" <%.6f>", float64(18+randomInt(60))/1e6)
	}
	fmt.Fprintf(o.t.out, ")%s = %s\n", strings.Repeat(" ", max(0, 38-len(start))), result)
	return n, err
}

var callClasses = map[string]string{
	"network": "socket connect bind listen accept accept4 sendto recvfrom getsockname getpeername setsockopt getsockopt shutdown socketpair sendmsg recvmsg",
	"file":    "execve access openat newfstatat statx readlink unlink mkdir rename chdir getcwd statfs chmod chown",
	"process": "execve arch_prctl exit_group clone fork vfork wait4 kill exit clone3",
	"memory":  "brk mmap munmap mprotect madvise mremap",
	"desc":    "openat close fstat read write pread64 lseek mmap ioctl fadvise64 getdents64 socket connect newfstatat dup2 fcntl pipe2 epoll_wait poll select",
	"signal":  "rt_sigaction rt_sigprocmask rt_sigreturn kill sigaltstack",
	"ipc":     "",
	"creds":   "geteuid getuid getgid getegid setuid setgid",
	"clock":   "clock_gettime clock_nanosleep",
}

const knownCalls = " execve brk mmap access openat open fstat stat lstat close read write pread64 pwrite64 mprotect munmap arch_prctl set_tid_address set_robust_list rseq prlimit64 getrandom exit_group exit lseek ioctl socket connect bind listen accept accept4 sendto recvfrom sendmsg recvmsg getsockname getpeername setsockopt getsockopt shutdown socketpair newfstatat statx statfs readlink unlink unlinkat mkdir rmdir rename chdir fchdir getcwd chmod chown fchmod fchown clone clone3 fork vfork wait4 waitid kill tkill tgkill getpid getppid getuid geteuid getgid getegid setuid setgid setsid uname dup dup2 dup3 pipe pipe2 fcntl poll ppoll select pselect6 epoll_create1 epoll_ctl epoll_wait epoll_pwait futex nanosleep clock_nanosleep clock_gettime gettimeofday time getdents64 fadvise64 madvise mremap rt_sigaction rt_sigprocmask rt_sigreturn sigaltstack prctl ptrace mount umount2 chroot unshare setns init_module finit_module delete_module bpf perf_event_open memfd_create execveat sendfile splice fsync sync truncate ftruncate symlink link utimensat faccessat faccessat2 sysinfo times umask getrlimit setrlimit getrusage sched_yield sched_getaffinity "

func strace(c *call) int {
	options, args := c.leadingOptions("eopsSIbaXOPuEU")
	if has(options, "h") {
		c.replay("strace --help")
		return 0
	}
	if has(options, "V") {
		c.replay("strace -V")
		return 0
	}
	fail := func(format string, args ...any) int {
		c.printfErr("strace: %s\n", fmt.Sprintf(format, args...))
		return 1
	}
	t := &tracer{c: c, out: c.err, size: 32, count: has(options, "c"), took: has(options, "T"), quiet: has(options, "q"), calls: map[string][2]int{}, filter: func(string) bool { return true }}
	for _, arg := range c.args[1:] { // how often t was given
		if strings.HasPrefix(arg, "-") && !strings.HasPrefix(arg, "--") && !strings.HasPrefix(arg, "-e") && !strings.HasPrefix(arg, "-o") {
			t.clock += strings.Repeat("t", strings.Count(arg, "t"))
		}
		if len(args) > 0 && arg == args[0] {
			break
		}
	}
	if has(options, "r") {
		t.clock = "r"
	}
	if n, err := strconv.Atoi(options["s"]); err == nil && n >= 0 {
		t.size = n
	}
	if e := options["e"]; e != "" {
		if kind, value, ok := strings.Cut(e, "="); ok && kind != "trace" && kind != "t" {
			e = ""
		} else if ok {
			e = value
		}
		list, not := strings.CutPrefix(e, "!")
		names := map[string]bool{}
		for name := range strings.SplitSeq(list, ",") {
			class, ok := callClasses[strings.TrimPrefix(name, "%")]
			switch {
			case ok:
				for one := range strings.FieldsSeq(class) {
					names[one] = true
				}
			case name == "all", name == "", name == "none", strings.HasPrefix(name, "/"), strings.HasPrefix(name, "?"), strings.HasPrefix(name, "%"):
			case !strings.Contains(knownCalls, " "+name+" "):
				return fail("invalid system call '%s'", name)
			}
			names[name] = true
		}
		if e != "" && !names["all"] {
			t.filter = func(name string) bool { return names[name] != not }
		}
	}
	if file := options["o"]; file != "" {
		if err := c.save(file, nil); err != nil {
			return fail("Can't fopen '%s': %s", file, err)
		}
		t.out = &fileWriter{fs: c.fs, cred: c.cred(), path: c.abs(file)}
	}
	if pids := options["p"]; pids != "" {
		return c.straceProcess(t, pids, fail)
	}
	if len(args) == 0 {
		c.replay("strace")
		return 1
	}
	file, status, message := c.lookup(args[0])
	switch {
	case message == "command not found", status == 127 && !strings.Contains(args[0], "/"):
		return fail("Cannot find executable '%s'", args[0])
	case status == 127:
		return fail("Can't stat '%s': %s", args[0], message)
	case status != 0:
		return fail("exec: %s", message)
	}
	t.pid = c.self
	file = "/usr" + strings.TrimPrefix(file, "/usr")
	if !strings.HasPrefix(file, "/usr/bin") && !strings.HasPrefix(file, "/usr/sbin") {
		file = c.abs(args[0])
		if strings.Contains(args[0], "/") {
			file = args[0]
		}
	}
	for i, arg := range args {
		if i == 0 && len(args) == 1 {
			options["argv"] = t.text([]byte(arg))
		} else {
			options["argv"] += map[bool]string{true: ", "}[i > 0] + t.text([]byte(arg))
		}
	}
	saved := t.size
	t.size = 4096
	t.call("execve", fmt.Sprintf("%s, [%s], %s /* %d vars */", t.text([]byte(file)), options["argv"], address(0x7ffc), len(c.exported())), "0")
	t.size = saved
	real, _ := c.fs.RealPath(c.cred(), c.abs(file))
	info, _ := c.fs.Stat(c.cred(), real, true)
	if real != "" && !info.Original {
		real = ""
	}
	t.load(path.Base(real), real != "")
	var out, errs io.Writer = &tracedOutput{t, 1, c.out}, &tracedOutput{t, 2, c.err}
	t.opens(args)
	status = c.runProgram(args, func(sub *Shell) func() bool {
		sub.out, sub.err = out, errs
		return func() bool { return true }
	}, 0, 0)
	if status > 128 && signalTexts[status-128] != "" {
		if !t.count {
			fmt.Fprintf(t.out, "+++ killed by SIG%s +++\n", signalName(status-128))
		}
		return status
	}
	t.call("close", "1", "0")
	t.call("close", "2", "0")
	t.call("exit_group", itoa(status), "?")
	if t.count {
		t.summary()
	} else if !t.quiet {
		fmt.Fprintf(t.out, "+++ exited with %d +++\n", status)
	}
	return status
}

// address returns one in a part of the memory.
func address(high int64) string {
	return fmt.Sprintf("%#x", high<<32|int64(randomInt(1<<28))<<4)
}

// load shows how the dynamic linker starts a program.
func (t *tracer) load(name string, dynamic bool) {
	random := func(n int) int64 { return int64(randomInt(n)) << 12 }
	code := int64(0x55)<<40 + random(1<<28)
	heap := code + 0x2000000 + random(1<<12)
	t.call("brk", "NULL", fmt.Sprintf("%#x", heap))
	at := int64(0x7)<<44 + random(1<<27)<<3&^0xfff + 0x2000000
	if !dynamic {
		t.call("brk", fmt.Sprintf("%#x", heap+0xdc0), fmt.Sprintf("%#x", heap+0xdc0))
		t.call("arch_prctl", fmt.Sprintf("ARCH_SET_FS, %#x", heap+0x3c0), "0")
		t.call("set_tid_address", fmt.Sprintf("%#x", heap+0x690), itoa(t.pid))
		t.call("readlink", `"/proc/self/exe", "", 4096`, "0")
		return
	}
	const cache = 21659
	private := "PROT_READ|PROT_WRITE, MAP_PRIVATE|MAP_ANONYMOUS, -1, 0"
	hex := func(n int64) string { return fmt.Sprintf("%#x", n) }
	t.call("mmap", "NULL, 8192, "+private, hex(at))
	t.call("access", `"/etc/ld.so.preload", R_OK`, "-1 ENOENT (No such file or directory)")
	t.call("openat", `AT_FDCWD, "/etc/ld.so.cache", O_RDONLY|O_CLOEXEC`, "3")
	t.call("fstat", fmt.Sprintf("3, {st_mode=S_IFREG|0644, st_size=%d, ...}", cache), "0")
	at -= 0x6000
	mapped := at
	t.call("mmap", fmt.Sprintf("NULL, %d, PROT_READ, MAP_PRIVATE, 3, 0", cache), hex(at))
	t.call("close", "3", "0")
	header := `"\177ELF\2\1\1\0\0\0\0\0\0\0\0\0\3\0>\0\1\0\0\0\0\0\0\0\0\0\0\0"..., 832`
	var protect []int64
	for lib := range strings.FieldsSeq(cmpOr(libraries[name], "libc.so.6")) {
		t.call("openat", fmt.Sprintf(`AT_FDCWD, "/lib/x86_64-linux-gnu/%s", O_RDONLY|O_CLOEXEC`, lib), "3")
		if lib == "libc.so.6" {
			table := `3, "\6\0\0\0\4\0\0\0@\0\0\0\0\0\0\0@\0\0\0\0\0\0\0@\0\0\0\0\0\0\0"..., 784, 64`
			t.call("read", `3, "\177ELF\2\1\1\3\0\0\0\0\0\0\0\0\3\0>\0\1\0\0\0\220\243\2\0\0\0\0\0"..., 832`, "832")
			t.call("pread64", table, "784")
			t.call("fstat", "3, {st_mode=S_IFREG|0755, st_size=2125328, ...}", "0")
			t.call("pread64", table, "784")
			at -= 0x212000
			t.call("mmap", "NULL, 2170256, PROT_READ, MAP_PRIVATE|MAP_DENYWRITE, 3, 0", hex(at))
			for _, m := range [][3]int64{{0x28000, 1605632, 0x28000}, {0x1b0000, 323584, 0x1b0000}, {0x1ff000, 24576, 0x1fe000}} {
				mode := map[int64]string{1605632: "PROT_READ|PROT_EXEC", 323584: "PROT_READ", 24576: "PROT_READ|PROT_WRITE"}[m[1]]
				t.call("mmap", fmt.Sprintf("%s, %d, %s, MAP_PRIVATE|MAP_FIXED|MAP_DENYWRITE, 3, %#x", hex(at+m[0]), m[1], mode, m[2]), hex(at+m[0]))
			}
			t.call("mmap", hex(at+0x205000)+", 52624, PROT_READ|PROT_WRITE, MAP_PRIVATE|MAP_FIXED|MAP_ANONYMOUS, -1, 0", hex(at+0x205000))
			t.call("close", "3", "0")
			protect = append(protect, at+0x1ff000)
			continue
		}
		size := int64(0)
		if real, err := t.c.fs.RealPath(vfs.Cred{}, "/usr/lib/x86_64-linux-gnu/"+lib); err == nil {
			info, _ := t.c.fs.Stat(vfs.Cred{}, real, true)
			size = info.Size
		}
		size = max(size, 14480)
		pages := (size+4095)/4096 + 1
		t.call("read", "3, "+header, "832")
		t.call("fstat", fmt.Sprintf("3, {st_mode=S_IFREG|0644, st_size=%d, ...}", size), "0")
		at -= pages << 12
		text, data := pages/8+1, pages*2/3
		t.call("mmap", fmt.Sprintf("NULL, %d, PROT_READ, MAP_PRIVATE|MAP_DENYWRITE, 3, 0", pages<<12-int64(len(lib))*24), hex(at))
		t.call("mmap", fmt.Sprintf("%s, %d, PROT_READ|PROT_EXEC, MAP_PRIVATE|MAP_FIXED|MAP_DENYWRITE, 3, %#x", hex(at+text<<12), max(1, data-text)<<12, text<<12), hex(at+text<<12))
		t.call("mmap", fmt.Sprintf("%s, %d, PROT_READ, MAP_PRIVATE|MAP_FIXED|MAP_DENYWRITE, 3, %#x", hex(at+data<<12), max(1, pages-data-2)<<12, data<<12), hex(at+data<<12))
		t.call("mmap", fmt.Sprintf("%s, 8192, PROT_READ|PROT_WRITE, MAP_PRIVATE|MAP_FIXED|MAP_DENYWRITE, 3, %#x", hex(at+(pages-2)<<12), (pages-3)<<12), hex(at+(pages-2)<<12))
		t.call("close", "3", "0")
		protect = append(protect, at+(pages-2)<<12)
	}
	at -= 0x3000
	t.call("mmap", "NULL, 12288, "+private, hex(at))
	t.call("arch_prctl", "ARCH_SET_FS, "+hex(at+0x740), "0")
	t.call("set_tid_address", hex(at+0xa10), itoa(t.pid))
	t.call("set_robust_list", hex(at+0xa20)+", 24", "0")
	t.call("rseq", hex(at+0x1060)+", 0x20, 0, 0x53053053", "0")
	for _, p := range protect {
		t.call("mprotect", hex(p)+map[bool]string{true: ", 16384, PROT_READ", false: ", 4096, PROT_READ"}[len(protect) == 1 || p == protect[0]], "0")
	}
	t.call("mprotect", hex(code+0x8000)+", 4096, PROT_READ", "0")
	t.call("mprotect", hex(mapped+0x3d000)+", 8192, PROT_READ", "0")
	t.call("prlimit64", "0, RLIMIT_STACK, NULL, {rlim_cur=8192*1024, rlim_max=RLIM64_INFINITY}", "0")
	t.call("munmap", hex(mapped)+", "+itoa(cache), "0")
	if name == "true" || name == "false" {
		return
	}
	var seed [8]byte
	_, _ = rand.Read(seed[:])
	escaped := ""
	for _, b := range seed {
		escaped += fmt.Sprintf(`\x%02x`, b)
	}
	t.call("getrandom", `"`+escaped+`", 8, GRND_NONBLOCK`, "8")
	t.call("brk", "NULL", hex(heap))
	t.call("brk", hex(heap+0x21000), hex(heap+0x21000))
}

// opens shows how a program reads the files among its arguments, and those
// that some are known for.
func (t *tracer) opens(args []string) {
	c := t.c
	name := path.Base(args[0])
	t.describe(1, c.out)
	files := slices.Clone(args[1:])
	switch name {
	case "echo", "printf", "test", "sleep", "kill", "touch", "mkdir", "rm", "bash", "sh", "dash", "env", "sudo":
		return
	case "whoami", "id", "groups", "who", "w", "last":
		files = []string{"/etc/nsswitch.conf", "/etc/passwd"}
		t.call("geteuid", "", itoa(c.user.UID))
	case "ls", "dir":
		files = slices.DeleteFunc(files, func(a string) bool { return strings.HasPrefix(a, "-") })
		if len(files) == 0 {
			files = []string{"."}
		}
	case "ps", "top":
		files = []string{"/proc/self/stat", "/proc/uptime", "/proc/sys/kernel/pid_max", "/proc"}
	case "uname", "hostname":
		t.call("uname", fmt.Sprintf(`{sysname="Linux", nodename="%s", ...}`, c.hostname()), "0")
		return
	case "date":
		files = []string{"/etc/localtime"}
	case "free", "uptime":
		files = []string{map[bool]string{true: "/proc/meminfo", false: "/proc/uptime"}[name == "free"]}
	}
	for _, file := range files {
		if strings.HasPrefix(file, "-") {
			continue
		}
		info, err := c.fs.Stat(c.cred(), c.abs(file), true)
		shown := t.text([]byte(file))
		switch {
		case err != nil && !strings.Contains(file, "/") && name != "cat" && name != "ls":
		case err == vfs.ErrPermission:
			t.call("openat", "AT_FDCWD, "+shown+", O_RDONLY", "-1 EACCES (Permission denied)")
		case err != nil:
			t.call("openat", "AT_FDCWD, "+shown+", O_RDONLY", "-1 ENOENT (No such file or directory)")
		case info.Kind == vfs.Dir:
			list, _ := c.fs.ReadDir(c.cred(), c.abs(file))
			t.call("openat", "AT_FDCWD, "+shown+", O_RDONLY|O_NONBLOCK|O_CLOEXEC|O_DIRECTORY", "3")
			t.call("fstat", fmt.Sprintf("3, {st_mode=S_IFDIR|%#04o, st_size=%d, ...}", info.Perm, info.Size), "0")
			bytes := 48
			for _, entry := range list {
				bytes += (19 + len(entry.Name) + 1 + 7) &^ 7
			}
			buffer := address(0x55d2)
			t.call("getdents64", fmt.Sprintf("3, %s /* %d entries */, 32768", buffer, len(list)+2), itoa(bytes))
			t.call("getdents64", fmt.Sprintf("3, %s /* 0 entries */, 32768", buffer), "0")
			t.call("close", "3", "0")
		case info.Kind == vfs.File:
			start := make([]byte, 4096)
			n := 0
			if r, err := c.fs.Open(c.cred(), c.abs(file)); err != nil {
				t.call("openat", "AT_FDCWD, "+shown+", O_RDONLY", "-1 EACCES (Permission denied)")
				continue
			} else {
				n, _ = io.ReadFull(r, start)
			}
			t.call("openat", "AT_FDCWD, "+shown+", O_RDONLY", "3")
			t.call("fstat", fmt.Sprintf("3, {st_mode=S_IFREG|%#04o, st_size=%d, ...}", info.Perm, info.Size), "0")
			size := int64(4096)
			if name == "cat" || name == "head" || name == "cp" {
				t.call("fadvise64", "3, 0, 0, POSIX_FADV_SEQUENTIAL", "0")
				size = 131072
			}
			for left := max(info.Size, int64(n)); left > 0; left -= size {
				got := min(left, size)
				t.call("read", fmt.Sprintf("3, %s, %d", t.text(start[:min(n, int(got))]), size), strconv.FormatInt(got, 10))
				if t.lines++; t.lines > 1000 {
					break
				}
			}
			t.call("read", fmt.Sprintf(`3, "", %d`, size), "0")
			t.call("close", "3", "0")
		}
	}
}

func (t *tracer) describe(fd int, w io.Writer) {
	kind := "S_IFIFO|0600, st_size=0"
	switch out := w.(type) {
	case *fileWriter:
		kind = "S_IFREG|0644, st_size=0"
		if out.path == "/dev/null" {
			kind = "S_IFCHR|0666, st_rdev=makedev(0x1, 0x3)"
		}
	default:
		if t.c.toTTY(w) {
			kind = "S_IFCHR|0620, st_rdev=makedev(0x88, " + "0" + ")"
		}
	}
	t.call("fstat", fmt.Sprintf("%d, {st_mode=%s, ...}", fd, kind), "0")
}

// summary is the table of strace -c.
func (t *tracer) summary() {
	line := "------ ----------- ----------- --------- --------- ----------------\n"
	fmt.Fprint(t.out, "% time     seconds  usecs/call     calls    errors syscall\n"+line)
	all, failed, micros := 0, 0, 0
	spent := map[string]int{}
	for _, name := range t.order {
		n := t.calls[name]
		all, failed = all+n[0], failed+n[1]
		spent[name] = n[0] * int(3+binary.BigEndian.Uint16([]byte(name+"  "))%11)
		micros += spent[name]
	}
	slices.SortStableFunc(t.order, func(a, b string) int { return spent[b] - spent[a] })
	errors := func(n int) string {
		if n == 0 {
			return ""
		}
		return itoa(n)
	}
	for _, name := range t.order {
		n := t.calls[name]
		fmt.Fprintf(t.out, "%6.2f %11.6f %11d %9d %9s %s\n", 100*float64(spent[name])/float64(max(micros, 1)), float64(spent[name])/1e6, spent[name]/n[0], n[0], errors(n[1]), name)
	}
	fmt.Fprintf(t.out, line+"%6.2f %11.6f %11d %9d %9s total\n", 100.0, float64(micros)/1e6, micros/max(all, 1), all, errors(failed))
}

// straceProcess watches processes that run already. None of them does
// anything.
func (c *call) straceProcess(t *tracer, pids string, fail func(string, ...any) int) int {
	var attached []process
	for text := range strings.FieldsFuncSeq(pids, func(r rune) bool { return r == ',' || r == ' ' || r == '\n' }) {
		pid, err := strconv.Atoi(text)
		if err != nil {
			return fail("Invalid process id: '%s'", text)
		}
		list := c.processes()
		at := slices.IndexFunc(list, func(p process) bool { return p.pid == pid })
		switch {
		case at < 0:
			fail("attach: ptrace(PTRACE_SEIZE, %d): No such process", pid)
		case c.user.UID != 0 || list[at].kernel():
			fail("attach: ptrace(PTRACE_SEIZE, %d): Operation not permitted", pid)
		default:
			attached = append(attached, list[at])
		}
	}
	if len(attached) == 0 {
		return 1
	}
	for _, p := range attached {
		if !t.quiet {
			c.printfErr("strace: Process %d attached\n", p.pid)
		}
		waiting := map[string]string{"sleep": "restart_syscall(<... resuming interrupted read ...>", "bash": "wait4(-1, ", "sh": "wait4(-1, ", "cron": "restart_syscall(<... resuming interrupted read ...>",
			"sshd": "ppoll([{fd=3, events=POLLIN}, {fd=4, events=POLLIN}], 2, NULL, NULL, 8"}[path.Base(p.file)]
		name, _, _ := strings.Cut(waiting, "(")
		if waiting == "" {
			name, waiting = "epoll_wait", "epoll_wait(4, "
		}
		if t.filter(name) && !t.count {
			if len(attached) > 1 {
				fmt.Fprintf(t.out, "[pid %5d] ", p.pid)
			}
			fmt.Fprint(t.out, t.stamp()+waiting)
		}
	}
	c.wait(24 * time.Hour)
	for _, p := range attached {
		if !t.quiet {
			c.printfErr("strace: Process %d detached\n", p.pid)
		}
	}
	return 0
}

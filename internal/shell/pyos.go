package shell

import (
	"bytes"
	"fmt"
	"io"
	"math/big"
	"math/rand/v2"
	"net/netip"
	"path"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"honeypot/internal/vfs"
)

// Files, sockets and processes of the Python interpreter.

// pyFD is something that a script has opened.
type pyFD struct {
	name      string // of a file, or empty
	pos       int64
	appending bool
	r         vfs.Reader // the contents when they were read last
	in        io.Reader
	out       io.Writer
	conn      *connection
	socket    *pyObject
	keep      func() bool // whether others still use the connection
	end       func()      // closes a named pipe
}

const maxPyFiles = 1000

func (p *python) addFD(fd *pyFD) int {
	if p.fds == nil {
		p.fds = map[int]*pyFD{}
	}
	if len(p.fds) >= maxPyFiles {
		p.osError(vfs.Error("Too many open files"), fd.name)
	}
	n := 3
	for p.fds[n] != nil {
		n++
	}
	p.fds[n] = fd
	return n
}

func (p *python) fd(v any) *pyFD {
	n := p.fileno(v)
	if fd := p.fds[n]; fd != nil {
		return fd
	}
	switch n {
	case 0:
		return &pyFD{in: p.c.in}
	case 1:
		return &pyFD{out: writerFunc(func(b []byte) (int, error) { p.flush(); p.emit(string(b)); p.flush(); return len(b), nil })}
	case 2:
		return &pyFD{out: writerFunc(func(b []byte) (int, error) { p.complain(string(b)); return len(b), nil })}
	}
	p.osError(vfs.Error("Bad file descriptor"), "")
	return nil
}

func (p *python) fileno(v any) int {
	if _, ok := pyInteger(v); !ok && v != nil {
		return p.int(p.call(p.attr(v, "fileno"), nil, nil))
	}
	return p.int(v)
}

// emit writes to the standard output, complain to that for errors.
func (p *python) emit(s string) { p.write(s) }

func (p *python) complain(s string) {
	if p.fork.replaying() {
		return
	}
	if fd := p.fds[2]; fd != nil && fd.out != nil {
		_, _ = io.WriteString(fd.out, s)
		return
	}
	_, _ = io.WriteString(p.c.err, s)
}

func (fd *pyFD) read(p *python, n int) []byte {
	switch {
	case fd.conn != nil:
		conn := fd.conn
		ready := func() bool {
			conn.mu.Lock()
			defer conn.mu.Unlock()
			return len(conn.received) > 0 || conn.over()
		}
		p.pause(ready, time.Time{})
		conn.mu.Lock()
		defer conn.mu.Unlock()
		n = min(n, len(conn.received))
		data := bytes.Clone(conn.received[:n])
		conn.received = conn.received[n:]
		return data
	case fd.name != "":
		if fd.r == nil {
			r, err := p.c.fs.Open(p.c.cred(), fd.name)
			if err != nil {
				p.osError(err, "")
			}
			fd.r = r
		}
		data := make([]byte, min(n, 1<<20))
		got, _ := fd.r.ReadAt(data, fd.pos)
		fd.pos += int64(got)
		return data[:got]
	case fd.in != nil:
		data := make([]byte, min(n, 1<<16))
		return p.fork.recorded(func() any {
			got, _ := fd.in.Read(data)
			return data[:got]
		}).([]byte)
	}
	p.osError(vfs.Error("Bad file descriptor"), "")
	return nil
}

func (fd *pyFD) write(p *python, data []byte) {
	if p.fork.replaying() {
		return
	}
	var err error
	switch {
	case fd.conn != nil:
		_, err = fd.conn.Write(data)
	case fd.name != "" && fd.appending:
		err = p.c.fs.Append(p.c.cred(), fd.name, data, 0)
	case fd.name != "":
		err = p.c.fs.WriteAt(p.c.cred(), fd.name, data, fd.pos)
		fd.pos += int64(len(data))
	case fd.out != nil:
		_, err = fd.out.Write(data)
	default:
		err = vfs.Error("Bad file descriptor")
	}
	fd.r = nil
	if err != nil {
		p.osError(err, "")
	}
}

func (fd *pyFD) close() {
	if fd.end != nil {
		fd.end()
	}
	if fd.conn != nil && (fd.keep == nil || !fd.keep()) {
		_ = fd.conn.Close()
	}
}

// openFile opens a file the way its mode says.
func (p *python) openFile(name, mode string) *pyFD {
	writes := strings.ContainsAny(mode, "wax+")
	file := path.Clean(p.c.abs(name))
	info, err := p.c.fs.Stat(p.c.cred(), file, true)
	exists := err == nil
	if exists && info.Kind == vfs.Dir {
		p.osError(vfs.Error("Is a directory"), name)
	}
	if strings.Contains(mode, "x") && exists {
		p.osError(vfs.ErrExist, name)
	}
	if strings.HasPrefix(file, "/dev/") && (!exists || info.Kind != vfs.File) || exists && info.Kind == vfs.Fifo && !p.fork.replaying() {
		fd := &pyFD{}
		p.c.opened = nil
		defer func() { fd.end = p.c.opened }()
		if !writes || strings.Contains(mode, "+") {
			if fd.in, err = p.c.open(name); err != nil {
				p.osError(err, name)
			}
		}
		if writes {
			if fd.out, err = p.c.create(name, true); err != nil {
				p.osError(err, name)
			}
		}
		return fd
	}
	fd := &pyFD{name: file, appending: strings.Contains(mode, "a")}
	if writes && !p.fork.replaying() {
		if strings.HasPrefix(mode, "r") && !exists {
			p.osError(vfs.ErrNotExist, name)
		}
		if !strings.HasPrefix(mode, "r") || !p.c.fs.Allowed(p.c.cred(), file, 2) {
			if _, err := p.c.create(name, !strings.ContainsAny(mode, "wx")); err != nil {
				p.osError(err, name)
			}
		}
	}
	if !writes || strings.Contains(mode, "+") {
		r, err := p.c.fs.Open(p.c.cred(), file)
		if err != nil && !p.fork.replaying() {
			p.osError(err, name)
		}
		fd.r = r
	}
	if fd.appending && exists {
		fd.pos = info.Size
	}
	return fd
}

func (p *python) open(name, mode string) *pyObject {
	return p.fileObject(name, mode, p.addFD(p.openFile(name, mode)))
}

// fileObject returns what the function open does.
func (p *python) fileObject(name, mode string, number int) *pyObject {
	fd := p.fd(pyInt(number))
	binary := strings.Contains(mode, "b")
	convert := func(s string) any {
		if binary {
			return pyBytes(s)
		}
		return s
	}
	var write func(string) error
	var r io.Reader
	if strings.ContainsAny(mode, "wax+") {
		write = func(s string) error { fd.write(p, []byte(s)); return nil }
	}
	var o *pyObject
	var forget func()
	if mode == "" || strings.ContainsAny(mode, "r+") {
		r = readerFunc(func(b []byte) (int, error) {
			data := fd.read(p, len(b))
			if len(data) == 0 {
				return 0, io.EOF
			}
			return copy(b, data), nil
		})
	}
	o, forget = p.stream(name, convert, write, r)
	class := map[bool]string{true: "_io.BufferedReader", false: "_io.TextIOWrapper"}[binary]
	if binary && write != nil {
		class = "_io.BufferedWriter"
	}
	if binary && strings.Contains(mode, "+") {
		class = "_io.BufferedRandom"
	}
	o.class = &pyClass{name: class, native: true}
	named := p.repr(name)
	if name == "" {
		o.attrs["name"], named = pyInt(number), itoa(number)
	}
	o.attrs["mode"] = mode
	if binary {
		o.attrs["  repr"] = fmt.Sprintf("<%s name=%s>", class, named)
	} else {
		o.attrs["encoding"] = "utf-8"
		o.attrs["  repr"] = fmt.Sprintf("<%s name=%s mode='%s' encoding='utf-8'>", class, named, mode)
		o.attrs["buffer"] = o
	}
	o.attrs["fileno"] = pyFn(func([]any, pyKwargs) any { return pyInt(number) })
	o.attrs["seek"] = pyFn(func(args []any, kw pyKwargs) any {
		p.need(args, 1)
		pos := int64(p.int(args[0]))
		switch p.int(arg(args, kw, 1, "whence", pyInt(0))) {
		case 1:
			pos += forgetful(o)
		case 2:
			if info, err := p.c.fs.Stat(p.c.cred(), fd.name, true); err == nil {
				pos += info.Size
			}
		}
		forget()
		fd.pos, fd.r = max(pos, 0), nil
		return big.NewInt(fd.pos)
	})
	o.attrs["  left"] = o.attrs["  left"]
	o.attrs["tell"] = pyFn(func([]any, pyKwargs) any { return big.NewInt(fd.pos - forgetful(o)) })
	o.attrs["truncate"] = pyFn(func(args []any, _ pyKwargs) any {
		size := fd.pos
		if len(args) > 0 {
			size = int64(p.int(args[0]))
		}
		if err := p.c.fs.Truncate(p.c.cred(), fd.name, size); err != nil {
			p.osError(err, "")
		}
		return big.NewInt(size)
	})
	done := func([]any, pyKwargs) any {
		if p.fds[number] == fd {
			fd.close()
			delete(p.fds, number)
		}
		o.attrs["closed"] = true
		return nil
	}
	o.attrs["close"], o.attrs["__exit__"] = pyFn(done), pyFn(done)
	return o
}

// forgetful returns how much of a file object's input was read ahead.
func forgetful(o *pyObject) int64 {
	left, _ := o.attrs["  left"].(func() int)
	if left == nil {
		return 0
	}
	return int64(left())
}

type readerFunc func([]byte) (int, error)

func (f readerFunc) Read(b []byte) (int, error) { return f(b) }

func (p *python) stat(info vfs.Info) any {
	kind := map[vfs.Kind]int{vfs.File: 0o100000, vfs.Dir: 0o40000, vfs.Symlink: 0o120000}[info.Kind]
	if kind == 0 {
		kind = 0o20000
	}
	seconds := pyInt(int(info.ModTime.Unix()))
	o := p.record("os.stat_result", []string{"st_mode", "st_ino", "st_dev", "st_nlink", "st_uid", "st_gid", "st_size", "st_atime", "st_mtime", "st_ctime"},
		pyInt(kind|int(info.Perm)), new(big.Int).SetUint64(info.Inode), pyInt(64769), pyInt(max(1, info.Links)), pyInt(info.UID), pyInt(info.GID), big.NewInt(info.Size), seconds, seconds, seconds)
	o.attrs["st_blocks"], o.attrs["st_blksize"] = big.NewInt((info.Size+4095)/4096*8), pyInt(4096)
	return o
}

func pyMoreOS(p *python, m map[string]any) {
	pyConst(m, map[string]int{"O_TRUNC": 512, "O_APPEND": 1024, "O_EXCL": 128, "O_NONBLOCK": 2048, "O_CLOEXEC": 524288, "WUNTRACED": 2, "SEEK_SET": 0, "SEEK_CUR": 1, "SEEK_END": 2, "EX_OK": 0,
		"P_WAIT": 0, "P_NOWAIT": 1, "RTLD_NOW": 2, "RTLD_LAZY": 1})
	m["error"], m["extsep"], m["pardir"], m["altsep"], m["defpath"] = pyExceptions["OSError"], ".", "..", nil, "/bin:/usr/bin"
	cred := p.c.cred()
	fn := func(name string, need int, f func(args []any, kw pyKwargs) any) {
		m[name] = pyFn(func(args []any, kw pyKwargs) any { p.need(args, need); return f(args, kw) })
	}
	try := func(err error, file any) {
		if err != nil && !p.fork.replaying() {
			name, _ := file.(string)
			p.osError(err, name)
		}
	}
	abs := func(v any) string { return p.c.abs(p.text(v)) }

	fn("open", 2, func(args []any, _ pyKwargs) any {
		flags := p.int(args[1])
		mode := []string{"r", "r+", "r+", "r+"}[flags&3]
		_, err := p.c.fs.Stat(cred, abs(args[0]), true)
		if err != nil && flags&64 != 0 {
			mode = "w"
		} else if flags&64 != 0 && flags&128 != 0 {
			mode = "x"
		} else if flags&512 != 0 {
			mode = "w"
		}
		if flags&1024 != 0 {
			mode = "a"
		}
		fd := p.openFile(p.text(args[0]), mode)
		if err != nil && len(args) > 2 && !p.fork.replaying() {
			_ = p.c.fs.Chmod(cred, abs(args[0]), uint16(p.int(args[2]))&^uint16(p.c.umask)&0o7777)
		}
		return pyInt(p.addFD(fd))
	})
	fn("read", 2, func(args []any, _ pyKwargs) any {
		data := p.fd(args[0]).read(p, max(0, p.int(args[1])))
		p.alloc(len(data))
		return pyBytes(data)
	})
	fn("write", 2, func(args []any, _ pyKwargs) any {
		if _, ok := args[1].(string); ok {
			p.raise("TypeError", "a bytes-like object is required, not 'str'")
		}
		data := p.text(args[1])
		p.fd(args[0]).write(p, []byte(data))
		return pyInt(len(data))
	})
	fn("close", 1, func(args []any, _ pyKwargs) any {
		n := p.int(args[0])
		if fd := p.fds[n]; fd != nil {
			fd.close()
			delete(p.fds, n)
		} else if n > 2 {
			p.osError(vfs.Error("Bad file descriptor"), "")
		}
		return nil
	})
	fn("lseek", 3, func(args []any, _ pyKwargs) any {
		fd := p.fd(args[0])
		pos := int64(p.int(args[1]))
		switch p.int(args[2]) {
		case 1:
			pos += fd.pos
		case 2:
			if info, err := p.c.fs.Stat(cred, fd.name, true); err == nil {
				pos += info.Size
			}
		}
		fd.pos = max(pos, 0)
		return big.NewInt(fd.pos)
	})
	fn("pipe", 0, func([]any, pyKwargs) any {
		f := &p.fork
		if f.piped == len(f.pipes) {
			pipe := &connection{ctx: p.c.ctx, changed: make(chan struct{})}
			pipe.answer = func(sent []byte) ([]byte, []byte, bool) { return sent, nil, false }
			f.pipes = append(slices.Clone(f.pipes), pipe)
		}
		pipe := f.pipes[f.piped]
		f.piped++
		in := p.addFD(&pyFD{conn: pipe, keep: func() bool { return true }})
		return pyTuple{pyInt(in), pyInt(p.addFD(&pyFD{conn: pipe, keep: p.fork.child}))}
	})
	fn("dup", 1, func(args []any, _ pyKwargs) any { return pyInt(p.addFD(p.fd(args[0]))) })
	fn("dup2", 2, func(args []any, _ pyKwargs) any {
		fd, to := p.fd(args[0]), p.int(args[1])
		if to < 0 || to > maxPyFiles {
			p.osError(vfs.Error("Bad file descriptor"), "")
		}
		if p.flush(); p.fds == nil {
			p.fds = map[int]*pyFD{}
		}
		p.fds[to] = fd
		return pyInt(to)
	})
	fn("fdopen", 1, func(args []any, kw pyKwargs) any {
		return p.fileObject("", p.string(arg(args, kw, 1, "mode", "r")), p.int(args[0]))
	})
	fn("isatty", 1, func(args []any, _ pyKwargs) any {
		n := p.fileno(args[0])
		return p.fds[n] == nil && (n == 0 && p.c.fromTTY(p.c.in) || n == 1 && p.c.toTTY(p.c.out) || n == 2 && p.c.toTTY(p.c.err))
	})
	fn("ttyname", 1, func(args []any, _ pyKwargs) any {
		if !p.truth(p.call(m["isatty"], args, nil)) {
			p.osError(vfs.Error("Inappropriate ioctl for device"), "")
		}
		return "/dev/" + p.c.terminal
	})
	fn("get_terminal_size", 0, func([]any, pyKwargs) any {
		if p.c.tty == nil {
			p.osError(vfs.Error("Inappropriate ioctl for device"), "")
		}
		width, height := p.c.tty.size()
		return p.record("os.terminal_size", []string{"columns", "lines"}, pyInt(width), pyInt(height))
	})
	for name, follow := range map[string]bool{"stat": true, "lstat": false} {
		fn(name, 1, func(args []any, kw pyKwargs) any {
			if n, ok := pyInteger(args[0]); ok {
				fd := p.fd(n)
				if fd.name == "" {
					return p.stat(vfs.Info{Kind: vfs.Device, Perm: 0o620, ModTime: time.Now()})
				}
				args = []any{fd.name}
			}
			if v, ok := kw["follow_symlinks"]; ok {
				follow = follow && p.truth(v)
			}
			info, err := p.c.fs.Stat(cred, abs(args[0]), follow)
			try(err, args[0])
			return p.stat(info)
		})
	}
	m["fstat"] = m["stat"]
	fn("readlink", 1, func(args []any, _ pyKwargs) any {
		info, err := p.c.fs.Stat(cred, abs(args[0]), false)
		if err == nil && info.Kind != vfs.Symlink {
			err = vfs.Error("Invalid argument")
		}
		try(err, args[0])
		return info.Target
	})
	fn("symlink", 2, func(args []any, _ pyKwargs) any {
		try(p.c.fs.Symlink(cred, p.text(args[0]), abs(args[1])), args[0])
		return nil
	})
	fn("link", 2, func(args []any, _ pyKwargs) any {
		try(p.c.fs.Link(cred, abs(args[0]), abs(args[1])), args[0])
		return nil
	})
	fn("truncate", 2, func(args []any, _ pyKwargs) any {
		try(p.c.fs.Truncate(cred, abs(args[0]), int64(p.int(args[1]))), args[0])
		return nil
	})
	fn("chown", 3, func(args []any, _ pyKwargs) any {
		try(p.c.fs.Chown(cred, abs(args[0]), p.int(args[1]), p.int(args[2]), true), args[0])
		return nil
	})
	m["lchown"] = m["chown"]
	fn("utime", 1, func(args []any, kw pyKwargs) any {
		at := time.Now()
		if times := arg(args, kw, 1, "times", nil); times != nil {
			if f, ok := pyFloat(p.index(times, pyInt(1))); ok {
				at = time.Unix(0, int64(f*1e9))
			}
		}
		try(p.c.fs.SetModTime(cred, abs(args[0]), at), args[0])
		return nil
	})
	fn("scandir", 0, func(args []any, kw pyKwargs) any {
		dir := p.string(arg(args, kw, 0, "path", "."))
		infos, err := p.c.fs.ReadDir(cred, p.c.abs(dir))
		try(err, dir)
		p.alloc(len(infos) * 200)
		result := &pyList{}
		for _, info := range diskOrder(infos) {
			file := strings.TrimSuffix(dir, "/") + "/" + info.Name
			answer := func(kind vfs.Kind) *pyBuiltin {
				return pyFn(func([]any, pyKwargs) any {
					full, err := p.c.fs.Stat(cred, p.c.abs(file), kind != vfs.Symlink)
					return err == nil && full.Kind == kind
				})
			}
			result.items = append(result.items, p.native("posix.DirEntry", map[string]any{"name": info.Name, "path": file, "  repr": "<DirEntry " + pyQuote(info.Name, false) + ">",
				"is_dir": answer(vfs.Dir), "is_file": answer(vfs.File), "is_symlink": answer(vfs.Symlink),
				"stat": pyFn(func([]any, pyKwargs) any { return p.call(m["lstat"], []any{file}, nil) })}))
		}
		return p.native("posix.ScandirIterator", map[string]any{"  value": result, "__enter__": pyFn(func([]any, pyKwargs) any { return result }), "__exit__": pyFn(func([]any, pyKwargs) any { return nil }),
			"close": pyFn(func([]any, pyKwargs) any { return nil })})
	})
	fn("statvfs", 1, func(args []any, _ pyKwargs) any {
		_, err := p.c.fs.Stat(cred, abs(args[0]), true)
		try(err, args[0])
		return p.record("os.statvfs_result", []string{"f_bsize", "f_frsize", "f_blocks", "f_bfree", "f_bavail", "f_files", "f_ffree", "f_favail", "f_flag", "f_namemax"},
			pyInt(4096), pyInt(4096), pyInt(10063616), pyInt(8741230), pyInt(8737134), pyInt(5160960), pyInt(5061023), pyInt(5061023), pyInt(4096), pyInt(255))
	})
	fn("sysconf", 1, func(args []any, _ pyKwargs) any {
		switch args[0] {
		case "SC_NPROCESSORS_ONLN", "SC_NPROCESSORS_CONF":
			return pyInt(cpus)
		case "SC_PAGE_SIZE", "SC_PAGESIZE":
			return pyInt(4096)
		case "SC_PHYS_PAGES":
			return pyInt(memTotal / 4)
		case "SC_CLK_TCK":
			return pyInt(100)
		case "SC_OPEN_MAX":
			return pyInt(1024)
		}
		p.raise("ValueError", "unrecognized configuration name")
		return nil
	})
	fn("strerror", 1, func(args []any, _ pyKwargs) any { return pyErrorText(p.int(args[0])) })
	fn("fspath", 1, func(args []any, _ pyKwargs) any { return p.string(args[0]) })
	m["fsencode"] = pyFn(func(args []any, _ pyKwargs) any { p.need(args, 1); return pyBytes(p.text(args[0])) })
	m["fsdecode"] = m["fspath"]
	m["get_exec_path"] = pyFn(func([]any, pyKwargs) any { return pyStrings(strings.Split(p.c.vars["PATH"].String(), ":")) })
	number := func(names string, f func() int) {
		for name := range strings.FieldsSeq(names) {
			m[name] = pyFn(func([]any, pyKwargs) any { return pyInt(f()) })
		}
	}
	number("getpid getpgid getpgrp getsid", func() int { return p.pid() })
	number("getppid", func() int {
		if len(p.fork.answers) > 0 && p.fork.answers[p.fork.used-1] == 0 && p.fork.used > 0 {
			return p.c.self
		}
		return p.c.proc.pid
	})
	number("sched_getparam getpriority", func() int { return 0 })
	m["getgroups"] = pyFn(func([]any, pyKwargs) any { return &pyList{[]any{pyInt(p.c.user.GID)}} })
	m["getresuid"] = pyFn(func([]any, pyKwargs) any { id := pyInt(p.c.user.UID); return pyTuple{id, id, id} })
	m["sched_getaffinity"] = pyFn(func([]any, pyKwargs) any {
		d := &pyDict{set: true}
		for i := range cpus {
			p.put(d, pyInt(i), nil)
		}
		return d
	})
	m["getrandom"] = m["urandom"]
	for _, name := range []string{"fsync", "setpgid", "setpgrp", "unsetenv", "mkfifo", "setgroups", "seteuid", "setegid", "setreuid", "setresuid", "setregid", "setresgid", "closerange", "set_inheritable", "set_blocking", "fchmod", "fchown", "initgroups", "setpriority", "sched_setaffinity", "chroot"} {
		if m[name] == nil {
			m[name] = pyFn(func([]any, pyKwargs) any { return nil })
		}
	}
	m["killpg"] = m["kill"]
	fn("_exit", 1, func(args []any, _ pyKwargs) any {
		if p.fork.replaying() {
			return nil
		}
		p.stdout = nil
		panic(pyExit{p.int(args[0]) & 255})
	})
	m["abort"] = pyFn(func([]any, pyKwargs) any { p.stdout = nil; p.c.signal.Store(6); panic(pyExit{134}) })

	m["fork"] = pyFn(func([]any, pyKwargs) any {
		last := p.fork.replaying() && p.fork.used == len(p.fork.answers)-1
		pid := p.fork.fork(p.c.Host.nextPID(), p.stdout)
		if pid < 0 {
			p.osError(vfs.Error("Resource temporarily unavailable"), "")
		}
		if last {
			p.stdout = slices.Clone(p.fork.buffer)
		}
		return pyInt(pid)
	})
	m["forkpty"] = pyFn(func([]any, pyKwargs) any { return pyTuple{p.call(m["fork"], nil, nil), pyInt(3)} })
	wait := func(pid int, keep bool) any {
		children := p.fork.children
		for i := len(children) - 1; i >= 0; i-- {
			if child := children[i]; pid <= 0 || child.pid == pid {
				if keep {
					return nil
				}
				p.fork.children = slices.Delete(slices.Clone(children), i, i+1)
				return pyTuple{pyInt(child.pid), pyInt(child.status << 8)}
			}
		}
		p.throw(&pyObject{class: pyExceptions["ChildProcessError"], attrs: map[string]any{"args": pyTuple{pyInt(10), "No child processes"}, "errno": pyInt(10), "filename": nil}})
		return nil
	}
	m["wait"] = pyFn(func([]any, pyKwargs) any { return wait(-1, false) })
	fn("waitpid", 2, func(args []any, _ pyKwargs) any { return wait(p.int(args[0]), false) })
	fn("WEXITSTATUS", 1, func(args []any, _ pyKwargs) any { return pyInt(p.int(args[0]) >> 8 & 255) })
	m["waitstatus_to_exitcode"] = m["WEXITSTATUS"]
	fn("WIFEXITED", 1, func(args []any, _ pyKwargs) any { return p.int(args[0])&127 == 0 })
	fn("WIFSIGNALED", 1, func(args []any, _ pyKwargs) any { return p.int(args[0])&127 != 0 })
	fn("WTERMSIG", 1, func(args []any, _ pyKwargs) any { return pyInt(p.int(args[0]) & 127) })
	for _, name := range []string{"spawnl", "spawnlp", "spawnv", "spawnvp", "spawnle", "spawnve"} {
		fn(name, 3, func(args []any, _ pyKwargs) any {
			words := []string{p.text(args[1])}
			rest := args[2:]
			if name[5] == 'v' {
				rest = p.items(args[2])
			}
			for _, a := range rest[min(1, len(rest)):] {
				if s, ok := a.(string); ok {
					words = append(words, s)
				}
			}
			return pyInt(p.system(words, nil, nil, ""))
		})
	}
	m["supports_follow_symlinks"], m["supports_fd"] = &pyDict{set: true}, &pyDict{set: true}
}

func (p *python) pid() int {
	if p.fork.used > 0 && p.fork.answers[p.fork.used-1] == 0 {
		return p.c.self + p.fork.used + 1
	}
	return p.c.self
}

func pyErrorText(n int) string {
	if n >= 0 && n < len(pyErrors) {
		return pyErrors[n].text
	}
	return "Unknown error " + itoa(n)
}

var pyErrors = func() []struct{ name, text string } {
	list := make([]struct{ name, text string }, 134)
	for n := range list {
		list[n].text = "Unknown error " + itoa(n)
	}
	list[0].text = "Success"
	for line := range strings.Lines(string(readFile("pyerrno.txt"))) {
		var n int
		fields := strings.SplitN(strings.TrimSpace(line), " ", 3)
		if len(fields) == 3 {
			_, _ = fmt.Sscan(fields[0], &n)
			list[n] = struct{ name, text string }{fields[1], fields[2]}
		}
	}
	return list
}()

func readFile(name string) []byte {
	data, err := imageFiles.ReadFile("image/" + name)
	if err != nil {
		panic(err)
	}
	return data
}

// Sockets.

type pyListener struct {
	mu      sync.Mutex
	stop    func() // frees the port
	waiting []*connection
	peers   []pyTuple
}

// socketPair connects two sockets of the script with each other.
func (p *python) socketPair() (a, b *connection) {
	make := func() *connection { return &connection{ctx: p.c.ctx, changed: make(chan struct{})} }
	a, b = make(), make()
	connectionPair(a, b)
	return a, b
}

func (p *python) socketError(class string, number int, text string) {
	args := pyTuple{pyInt(number), text}
	if number == 0 {
		args = pyTuple{text}
	}
	p.throw(&pyObject{class: pyExceptions[class], attrs: map[string]any{"args": args, "errno": args[0], "strerror": text, "filename": nil}})
}

func (p *python) newSocket(family, kind, proto int) *pyObject {
	var (
		conn      *connection
		listener  *pyListener
		timeout   = p.socketTimeout
		local     = pyTuple{"0.0.0.0", pyInt(0)}
		peer      pyTuple
		closed    bool
		o         *pyObject
		number    int
		datagram  = kind&15 != 1
		replies   []any // to datagrams
		responder netip.AddrPort
	)
	if family == 10 {
		local = pyTuple{"::", pyInt(0), pyInt(0), pyInt(0)}
	}
	if kind&15 == 3 && p.c.user.UID != 0 {
		p.socketError("PermissionError", 1, "Operation not permitted")
	}
	number = p.addFD(&pyFD{})
	until := func() time.Time {
		if timeout < 0 {
			return time.Time{}
		}
		return time.Now().Add(timeout)
	}
	late := func() {
		if timeout == 0 {
			p.socketError("BlockingIOError", 11, "Resource temporarily unavailable")
		}
		p.socketError("TimeoutError", 0, "timed out")
	}
	open := func() {
		if closed {
			p.socketError("OSError", 9, "Bad file descriptor")
		}
	}
	ready := func() bool {
		if listener != nil {
			listener.mu.Lock()
			defer listener.mu.Unlock()
			return len(listener.waiting) > 0
		}
		if conn == nil {
			return len(replies) > 0
		}
		conn.mu.Lock()
		defer conn.mu.Unlock()
		return len(conn.received) > 0 || conn.over()
	}
	attach := func(c *connection) {
		c.mu.Lock()
		c.notify = p.poke
		c.mu.Unlock()
		conn = c
		p.fds[number] = &pyFD{conn: c, socket: o}
	}
	address := func(v any) (netip.Addr, string, int) {
		if family == 1 {
			p.osError(vfs.ErrNotExist, "")
		}
		pair, ok := plain(v).(pyTuple)
		if !ok {
			p.raise("TypeError", "%s(): AF_INET address must be tuple, not %s", "connect", pyTypeName(v))
		}
		if len(pair) < 2 {
			p.raise("TypeError", "AF_INET address must be a pair (host, port)")
		}
		port := p.int(pair[1])
		if port < 0 || port > 65535 {
			p.raise("OverflowError", "connect(): port must be 0-65535.")
		}
		host := p.string(pair[0])
		if host == "" {
			return netip.AddrFrom4([4]byte{}), host, port
		}
		return p.resolve(host), host, port
	}
	var failed error
	connect := func(v any) error {
		open()
		ip, host, port := address(v)
		peer = pyTuple{ip.String(), pyInt(port)}
		if ip.IsLoopback() || !datagram {
			own := p.c.Server.Addr().Unmap().String()
			if ip.IsLoopback() {
				own = ip.String()
			}
			local = pyTuple{own, pyInt(32768 + rand.IntN(28000))}
		}
		if datagram || p.fork.replaying() {
			responder = netip.AddrPortFrom(ip, uint16(port))
			return nil
		}
		if l := p.listeners[port]; l != nil && ip.IsLoopback() {
			mine, theirs := p.socketPair()
			l.mu.Lock()
			l.waiting, l.peers = append(l.waiting, theirs), append(l.peers, local)
			l.mu.Unlock()
			attach(mine)
			return nil
		}
		if timeout >= 0 && timeout < 10*time.Second && (!ip.IsLoopback() && blocked(itoa(port))) {
			if timeout == 0 {
				return vfs.Error("Operation now in progress")
			}
			p.wait(timeout)
			return vfs.Error("timed out")
		}
		var c *connection
		var err error
		p.fork.recorded(func() any { c, err = p.c.dial(ip, host, itoa(port)); return nil })
		p.steps = 64
		if p.tick(); err != nil {
			return err
		}
		if c == nil {
			c, _ = p.socketPair()
		}
		attach(c)
		return nil
	}
	send := func(args []any) int {
		if open(); len(args) == 0 {
			p.need(args, 1)
		}
		if _, ok := args[0].(string); ok {
			p.raise("TypeError", "a bytes-like object is required, not 'str'")
		}
		data := p.text(args[0])
		if conn == nil {
			if !datagram {
				p.socketError("BrokenPipeError", 32, "Broken pipe")
			}
			return len(data)
		}
		if _, err := conn.Write([]byte(data)); err != nil && !p.fork.replaying() {
			p.osError(err, "")
		}
		return len(data)
	}
	receive := func(args []any) any {
		if open(); conn == nil && !datagram {
			p.socketError("OSError", 107, "Transport endpoint is not connected")
		}
		size := 65536
		if len(args) > 0 {
			size = p.int(args[0])
		}
		if !p.pause(ready, until()) {
			late()
		}
		if conn == nil {
			v := replies[0]
			replies = replies[1:]
			return v
		}
		conn.mu.Lock()
		defer conn.mu.Unlock()
		n := min(max(size, 0), len(conn.received))
		data := pyBytes(conn.received[:n])
		conn.received = conn.received[n:]
		p.alloc(n)
		return data
	}
	fn := func(need int, f func(args []any, kw pyKwargs) any) *pyBuiltin {
		return pyFn(func(args []any, kw pyKwargs) any { p.need(args, need); return f(args, kw) })
	}
	nothing := fn(0, func([]any, pyKwargs) any { return nil })
	finish := fn(0, func([]any, pyKwargs) any {
		if !closed {
			closed = true
			if conn != nil {
				_ = conn.Close()
			}
			if listener != nil {
				delete(p.listeners, p.int(local[1]))
				if listener.stop != nil {
					listener.stop()
				}
			}
			delete(p.fds, number)
		}
		return nil
	})
	accept := func() (*connection, pyTuple) {
		if open(); listener == nil {
			p.socketError("OSError", 22, "Invalid argument")
		}
		if !p.pause(ready, until()) {
			late()
		}
		listener.mu.Lock()
		defer listener.mu.Unlock()
		c, from := listener.waiting[0], listener.peers[0]
		listener.waiting, listener.peers = listener.waiting[1:], listener.peers[1:]
		return c, from
	}
	o = p.native("socket.socket", map[string]any{
		"family": p.socketConst(family, "AddressFamily"), "type": p.socketConst(kind, "SocketKind"), "proto": pyInt(proto),
		"connect": fn(1, func(args []any, _ pyKwargs) any {
			if err := connect(args[0]); err != nil {
				if failed = err; err.Error() == "timed out" {
					p.socketError("TimeoutError", 0, "timed out")
				}
				p.osError(err, "")
			}
			return nil
		}),
		"connect_ex": fn(1, func(args []any, _ pyKwargs) any {
			err := connect(args[0])
			if err == nil {
				return pyInt(0)
			}
			if err.Error() == "timed out" {
				return pyInt(11)
			}
			return pyInt(errnos[err.Error()].number)
		}),
		"settimeout": fn(1, func(args []any, _ pyKwargs) any {
			if args[0] == nil {
				timeout = -1
				return nil
			}
			f, _ := pyFloat(args[0])
			if f < 0 {
				p.raise("ValueError", "Timeout value out of range")
			}
			timeout = time.Duration(min(f, 1e6) * float64(time.Second))
			return nil
		}),
		"gettimeout": fn(0, func([]any, pyKwargs) any {
			if timeout < 0 {
				return nil
			}
			return timeout.Seconds()
		}),
		"setblocking": fn(1, func(args []any, _ pyKwargs) any {
			if timeout = 0; p.truth(args[0]) {
				timeout = -1
			}
			return nil
		}),
		"setsockopt": nothing, "getsockopt": fn(2, func(args []any, _ pyKwargs) any {
			if p.int(args[1]) == 4 && failed != nil {
				return pyInt(errnos[failed.Error()].number)
			}
			return pyInt(0)
		}),
		"bind": fn(1, func(args []any, _ pyKwargs) any {
			if family == 1 {
				return nil
			}
			ip, _, port := address(args[0])
			open()
			switch {
			case !datagram && (p.listeners[port] != nil || p.c.listens(port) || p.c.listener(ip, itoa(port)) != nil):
				p.socketError("OSError", 98, "Address already in use")
			case !ip.IsUnspecified() && !ip.IsLoopback() && ip != p.c.Server.Addr().Unmap():
				p.socketError("OSError", 99, "Cannot assign requested address")
			case port > 0 && port < 1024 && p.c.user.UID != 0:
				p.socketError("PermissionError", 13, "Permission denied")
			}
			if port == 0 {
				port = 32768 + rand.IntN(28000)
			}
			local[0], local[1] = ip.String(), pyInt(port)
			return nil
		}),
		"listen": fn(0, func([]any, pyKwargs) any {
			open()
			if p.int(local[1]) == 0 {
				local[1] = pyInt(32768 + rand.IntN(28000))
			}
			if p.listeners == nil {
				p.listeners = map[int]*pyListener{}
			}
			l := &pyListener{}
			listener = l
			p.listeners[p.int(local[1])] = listener
			ip, _ := netip.ParseAddr(p.string(local[0]))
			l.stop = p.c.machine.listen(&netSocket{ip: ip, port: p.int(local[1]), backlog: 5, pid: p.c.self, fd: number, program: path.Base(p.c.args[0]), command: p.c.args[0], uid: p.c.user.UID,
				accept: func(conn *connection, from netip.AddrPort) {
					l.mu.Lock()
					l.waiting, l.peers = append(l.waiting, conn), append(l.peers, pyTuple{from.Addr().String(), pyInt(int(from.Port()))})
					l.mu.Unlock()
					p.poke()
				}})
			if l.stop != nil {
				p.closers = append(p.closers, l.stop)
			}
			return nil
		}),
		"accept": fn(0, func([]any, pyKwargs) any {
			c, from := accept()
			return pyTuple{p.accepted(c, family, kind, local, from), from}
		}),
		"send": fn(1, func(args []any, _ pyKwargs) any { return pyInt(send(args)) }), "sendall": fn(1, func(args []any, _ pyKwargs) any { send(args); return nil }),
		"sendto": fn(2, func(args []any, _ pyKwargs) any {
			ip, _, port := address(args[len(args)-1])
			responder = netip.AddrPortFrom(ip, uint16(port))
			if ip.IsLoopback() && conn == nil && !blockedLocally(port) {
				return pyInt(len(p.text(args[0])))
			}
			return pyInt(len(p.text(args[0])))
		}),
		"recv": fn(1, func(args []any, _ pyKwargs) any { return receive(args) }),
		"recvfrom": fn(1, func(args []any, _ pyKwargs) any {
			return pyTuple{receive(args), pyTuple{responder.Addr().String(), pyInt(int(responder.Port()))}}
		}),
		"recv_into": fn(1, func(args []any, _ pyKwargs) any {
			a, ok := args[0].(*pyArray)
			if !ok {
				panic(pyUnsupported{"recv_into"})
			}
			data := string(receive([]any{pyInt(len(a.data))}).(pyBytes))
			copy(a.data, data)
			return pyInt(len(data))
		}),
		"shutdown": fn(0, func(args []any, _ pyKwargs) any {
			if open(); conn == nil {
				p.socketError("OSError", 107, "Transport endpoint is not connected")
			}
			if how := 2; len(args) > 0 {
				if how = p.int(args[0]); how == 1 {
					conn.CloseWrite()
				}
				if how != 2 {
					return nil
				}
			}
			_ = conn.Close()
			return nil
		}),
		"close": finish, "__exit__": finish, "__enter__": fn(0, func([]any, pyKwargs) any { return o }),
		"detach": fn(0, func([]any, pyKwargs) any { return pyInt(number) }), "set_inheritable": nothing,
		"fileno": fn(0, func([]any, pyKwargs) any {
			if closed {
				return pyInt(-1)
			}
			return pyInt(number)
		}),
		"getsockname": fn(0, func([]any, pyKwargs) any { open(); return local }),
		"getpeername": fn(0, func([]any, pyKwargs) any {
			if peer == nil {
				p.socketError("OSError", 107, "Transport endpoint is not connected")
			}
			return peer
		}),
		"makefile": fn(0, func(args []any, kw pyKwargs) any {
			f := p.fileObject("", p.string(arg(args, kw, 0, "mode", "r")), number)
			f.attrs["close"] = nothing
			return f
		}),
		"_ready":   fn(0, func([]any, pyKwargs) any { return closed || ready() }),
		"_connect": func(c *connection, at, from pyTuple) { local, peer = at, from; attach(c) },
		"  repr":   nil,
	})
	o.attrs["  repr"] = func() string {
		if closed {
			return fmt.Sprintf("<socket.socket [closed] fd=-1, family=%d, type=%d, proto=%d>", family, kind, proto)
		}
		text := fmt.Sprintf("<socket.socket fd=%d, family=%d, type=%d, proto=%d, laddr=%s", number, family, kind, proto, p.repr(local))
		if peer != nil {
			text += ", raddr=" + p.repr(peer)
		}
		return text + ">"
	}
	return o
}

func blockedLocally(port int) bool { return port != 53 }

func (p *python) accepted(c *connection, family, kind int, local, from pyTuple) *pyObject {
	o := p.newSocket(family, kind, 0)
	o.attrs["_connect"].(func(*connection, pyTuple, pyTuple))(c, local, from)
	return o
}

// listens reports whether a server of the fake host has a port.
func (c *call) listens(port int) bool {
	return port == 22 || port == 53 || port == int(c.Server.Port())
}

// socketConst is one of the enumerations' members, an integer.
func (p *python) socketConst(n int, _ string) any { return pyInt(n) }

func pyMoreSocket(p *python, m map[string]any) {
	pyConst(m, map[string]int{"AF_UNSPEC": 0, "AF_NETLINK": 16, "SOCK_CLOEXEC": 524288, "SOCK_NONBLOCK": 2048, "SO_KEEPALIVE": 9, "SO_REUSEPORT": 15, "SO_BROADCAST": 6, "SO_ERROR": 4, "SO_RCVBUF": 8, "SO_SNDBUF": 7,
		"SO_LINGER": 13, "SO_BINDTODEVICE": 25, "IPPROTO_IP": 0, "IPPROTO_RAW": 255, "IPPROTO_IPV6": 41, "TCP_NODELAY": 1, "TCP_KEEPIDLE": 4, "TCP_KEEPINTVL": 5, "TCP_KEEPCNT": 6, "SOL_TCP": 6, "SOL_UDP": 17, "SOL_IP": 0,
		"IP_HDRINCL": 3, "IP_TTL": 2, "IP_MULTICAST_TTL": 33, "IP_ADD_MEMBERSHIP": 35, "IPV6_V6ONLY": 26, "SHUT_RD": 0, "SHUT_WR": 1, "SOMAXCONN": 4096, "INADDR_ANY": 0, "AI_PASSIVE": 1, "NI_NUMERICHOST": 1, "MSG_PEEK": 2, "MSG_DONTWAIT": 64, "MSG_WAITALL": 256})
	m["has_ipv6"], m["herror"] = true, pyExceptions["OSError"]
	fn := func(name string, need int, f func(args []any, kw pyKwargs) any) {
		m[name] = pyFn(func(args []any, kw pyKwargs) any { p.need(args, need); return f(args, kw) })
	}
	p.socketTimeout = -1
	fn("setdefaulttimeout", 1, func(args []any, _ pyKwargs) any {
		p.socketTimeout = -1
		if f, ok := pyFloat(args[0]); ok {
			p.socketTimeout = time.Duration(min(max(f, 0), 1e6) * float64(time.Second))
		}
		return nil
	})
	fn("getdefaulttimeout", 0, func([]any, pyKwargs) any {
		if p.socketTimeout < 0 {
			return nil
		}
		return p.socketTimeout.Seconds()
	})
	m["socket"] = &pyClass{name: "socket", module: "socket", native: true, attrs: map[string]any{}, make: func(args []any, kw pyKwargs) any {
		return p.newSocket(p.int(arg(args, kw, 0, "family", pyInt(2))), p.int(arg(args, kw, 1, "type", pyInt(1))), p.int(arg(args, kw, 2, "proto", pyInt(0))))
	}}
	m["SocketType"] = m["socket"]
	fn("create_connection", 1, func(args []any, kw pyKwargs) any {
		o := p.newSocket(2, 1, 6)
		if t := arg(args, kw, 1, "timeout", nil); t != nil {
			p.call(o.attrs["settimeout"], []any{t}, nil)
		}
		p.call(o.attrs["connect"], []any{pyTuple(p.items(args[0]))}, nil)
		return o
	})
	fn("create_server", 1, func(args []any, _ pyKwargs) any {
		o := p.newSocket(2, 1, 0)
		p.call(o.attrs["bind"], args[:1], nil)
		p.call(o.attrs["listen"], nil, nil)
		return o
	})
	fn("socketpair", 0, func([]any, pyKwargs) any {
		a, b := p.socketPair()
		none := pyTuple{"", pyInt(0)}
		return pyTuple{p.accepted(a, 1, 1, none, none), p.accepted(b, 1, 1, none, none)}
	})
	fn("inet_ntoa", 1, func(args []any, _ pyKwargs) any {
		b := p.text(args[0])
		if len(b) != 4 {
			p.socketError("OSError", 0, "packed IP wrong length")
		}
		return netip.AddrFrom4([4]byte([]byte(b))).String()
	})
	fn("inet_pton", 2, func(args []any, _ pyKwargs) any {
		ip, err := netip.ParseAddr(p.string(args[1]))
		if err != nil || ip.Is4() != (p.int(args[0]) == 2) {
			p.socketError("OSError", 0, "illegal IP address string passed to inet_pton")
		}
		return pyBytes(ip.AsSlice())
	})
	fn("inet_ntop", 2, func(args []any, _ pyKwargs) any {
		ip, ok := netip.AddrFromSlice([]byte(p.text(args[1])))
		if !ok {
			p.raise("ValueError", "invalid length of packed IP address string")
		}
		return ip.String()
	})
	swap := func(size int) func(args []any, kw pyKwargs) any {
		return func(args []any, _ pyKwargs) any {
			n := p.int(args[0])
			if n < 0 || n >= 1<<(8*size) {
				p.raise("OverflowError", "int larger than %d bits", 8*size)
			}
			v := 0
			for range size {
				v = v<<8 | n&255
				n >>= 8
			}
			return pyInt(v)
		}
	}
	fn("htons", 1, swap(2))
	fn("ntohs", 1, swap(2))
	fn("htonl", 1, swap(4))
	fn("ntohl", 1, swap(4))
	fn("getaddrinfo", 2, func(args []any, kw pyKwargs) any {
		port := 0
		if n, ok := pyInteger(args[1]); ok {
			port = int(n.Int64())
		} else if args[1] != nil {
			port = map[string]int{"http": 80, "https": 443, "ssh": 22, "domain": 53}[p.string(args[1])]
		}
		ip := netip.IPv4Unspecified()
		if args[0] != nil {
			ip = p.resolve(p.string(args[0]))
		}
		result := &pyList{}
		wanted := p.int(arg(args, kw, 3, "type", pyInt(0)))
		for _, kind := range [][2]int{{1, 6}, {2, 17}, {3, 0}} {
			if wanted == 0 || wanted == kind[0] {
				result.items = append(result.items, pyTuple{pyInt(2), pyInt(kind[0]), pyInt(kind[1]), "", pyTuple{ip.String(), pyInt(port)}})
			}
		}
		return result
	})
	fn("gethostbyname_ex", 1, func(args []any, _ pyKwargs) any {
		return pyTuple{args[0], &pyList{}, pyStrings([]string{p.resolve(p.string(args[0])).String()})}
	})
	fn("gethostbyaddr", 1, func(args []any, _ pyKwargs) any {
		ip := p.resolve(p.string(args[0]))
		if ip.IsLoopback() {
			return pyTuple{"localhost", &pyList{}, pyStrings([]string{ip.String()})}
		}
		p.socketError("OSError", 1, "Unknown host")
		return nil
	})
	fn("getservbyname", 1, func(args []any, _ pyKwargs) any {
		if port := map[string]int{"http": 80, "https": 443, "ssh": 22, "domain": 53, "ftp": 21, "telnet": 23, "smtp": 25}[p.string(args[0])]; port != 0 {
			return pyInt(port)
		}
		p.socketError("OSError", 0, "service/proto not found")
		return nil
	})
	fn("getservbyport", 1, func(args []any, _ pyKwargs) any {
		if name := map[int]string{80: "http", 443: "https", 22: "ssh", 53: "domain", 21: "ftp", 23: "telnet", 25: "smtp"}[p.int(args[0])]; name != "" {
			return name
		}
		p.socketError("OSError", 0, "port/proto not found")
		return nil
	})
	fn("if_nameindex", 0, func([]any, pyKwargs) any {
		return &pyList{[]any{pyTuple{pyInt(1), "lo"}, pyTuple{pyInt(2), "eth0"}}}
	})
}

// popen is subprocess.Popen: the program runs to its end once all of its
// input is known.
func (p *python) popen(args []any, kw pyKwargs) *pyObject {
	p.need(args, 1)
	words := p.command(args[0], kw)
	wantsInput := false
	if i, ok := kw["stdin"].(*big.Int); ok && i.Int64() == pyPipe {
		wantsInput = true
	}
	if _, status, message := p.c.lookup(cmpOr(append(words, "")[0], "")); status != 0 {
		class := vfs.ErrNotExist
		if message == "Permission denied" {
			class = vfs.ErrPermission
		}
		p.osError(class, words[0])
	}
	var input []byte
	var status int
	var out, errOut any
	var once sync.Once
	text := p.truth(kw["text"]) || p.truth(kw["universal_newlines"]) || kw["encoding"] != nil
	convert := func(s string) any {
		if text {
			return s
		}
		return pyBytes(s)
	}
	o := p.native("Popen", nil)
	run := func() {
		once.Do(func() {
			with := pyKwargs{}
			for name, v := range kw {
				with[name] = v
			}
			if delete(with, "stdin"); wantsInput {
				with["input"] = pyBytes(input)
			} else if kw["stdin"] != nil {
				with["stdin"] = kw["stdin"]
			}
			_, status, out, errOut = p.process(args, with)
			o.attrs["returncode"] = pyInt(status)
		})
	}
	stream := func(name string, result *any) any {
		if i, ok := kw[name].(*big.Int); !ok || i.Int64() != pyPipe {
			return nil
		}
		var r io.Reader
		f, _ := p.stream("<fdopen>", convert, nil, readerFunc(func(b []byte) (int, error) {
			if r == nil {
				run()
				r = strings.NewReader("")
				if *result != nil {
					r = strings.NewReader(p.text(*result))
				}
			}
			return r.Read(b)
		}))
		return f
	}
	fn := func(f func(args []any, kw pyKwargs) any) *pyBuiltin { return pyFn(f) }
	nothing := fn(func([]any, pyKwargs) any { return nil })
	finish := fn(func([]any, pyKwargs) any { run(); return pyInt(status) })
	attrs := map[string]any{"returncode": nil, "args": args[0], "pid": pyInt(p.c.Host.nextPID()), "stdin": nil, "wait": finish, "poll": finish, "kill": nothing, "terminate": nothing, "send_signal": nothing,
		"communicate": fn(func(args []any, kw pyKwargs) any {
			if v := arg(args, kw, 0, "input", nil); v != nil {
				if _, isText := v.(string); isText != text && !text {
					p.raise("TypeError", "a bytes-like object is required, not 'str'")
				}
				input = append(input, p.text(v)...)
			}
			run()
			return pyTuple{out, errOut}
		}),
		"__enter__": fn(func([]any, pyKwargs) any { return o }), "__exit__": fn(func([]any, pyKwargs) any { run(); return nil })}
	if wantsInput {
		in, _ := p.stream("<fdopen>", convert, func(s string) error {
			p.alloc(len(s))
			input = append(input, s...)
			return nil
		}, nil)
		attrs["stdin"] = in
	}
	attrs["  repr"] = func() string {
		return fmt.Sprintf("<Popen: returncode: %s args: %s>", p.repr(o.attrs["returncode"]), p.repr(args[0]))
	}
	o.attrs = attrs
	attrs["stdout"], attrs["stderr"] = stream("stdout", &out), stream("stderr", &errOut)
	if !wantsInput && attrs["stdout"] == nil && attrs["stderr"] == nil {
		run()
		o.attrs["returncode"] = nil
	}
	return o
}

// The operating system's constants, for the modules errno and signal.

func init() {
	for n, e := range pyErrors { // for os.strerror and exceptions
		if _, known := errnos[e.text]; !known && e.name != "" {
			errnos[e.text] = struct {
				number int
				class  string
			}{n, "OSError"}
		}
	}
}

func runeCount(s string) int { return utf8.RuneCountInString(s) }

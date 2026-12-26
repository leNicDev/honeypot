package shell

import (
	"context"
	"fmt"
	"io"
	"path"
	"reflect"
	"strconv"
	"strings"
	"sync"
	"time"

	"honeypot/internal/vfs"
)

// fifo is a named pipe that somebody has open.
type fifo struct {
	pipe             *pipe
	readers, writers int
	// How often it was opened. Whoever waits for the other side may not see it
	// come and go.
	reads, writes int
	held          int // by those who are about to open it
}

// fifos are the open named pipes of a machine by inode.
type fifos struct {
	mu   sync.Mutex
	open map[uint64]*fifo
}

func (t *fifos) get(inode uint64) *fifo {
	t.mu.Lock()
	defer t.mu.Unlock()
	f := t.open[inode]
	if f == nil {
		f = &fifo{pipe: newPipe()}
		if t.open == nil {
			t.open = map[uint64]*fifo{}
		}
		t.open[inode] = f
	}
	f.pipe.mu.Lock()
	f.held++
	f.pipe.mu.Unlock()
	return f
}

func (t *fifos) release(inode uint64, f *fifo) {
	t.mu.Lock()
	defer t.mu.Unlock()
	f.pipe.mu.Lock()
	defer f.pipe.mu.Unlock()
	if f.readers+f.writers+f.held == 0 && t.open[inode] == f {
		delete(t.open, inode)
	}
}

// openFifo opens a named pipe. For only one direction, that waits until
// somebody opens the other one.
func (sh *Shell) openFifo(info vfs.Info, reading, writing bool) (d descriptor, err error) {
	t := &sh.fifos
	f := t.get(info.Inode)
	p := f.pipe
	p.mu.Lock()
	f.held--
	reads, writes := f.reads, f.writes
	if reading {
		f.readers++
		f.reads++
		p.broken, p.refused = false, false
	}
	if writing {
		f.writers++
		f.writes++
		p.finished = false
	}
	p.changed.Broadcast()
	p.mu.Unlock()

	stop := context.AfterFunc(sh.ctx, p.wake)
	closed := false
	end := func() {
		p.mu.Lock()
		if closed {
			p.mu.Unlock()
			return
		}
		closed = true
		if reading {
			if f.readers--; f.readers == 0 {
				p.broken = true
			}
		}
		if writing {
			if f.writers--; f.writers == 0 {
				p.finished = true
			}
		}
		p.changed.Broadcast()
		p.mu.Unlock()
		stop()
		t.release(info.Inode, f)
	}
	p.mu.Lock()
	for sh.ctx.Err() == nil && (reading != writing) && (reading && f.writers == 0 && f.writes == writes || writing && f.readers == 0 && f.reads == reads) {
		sh.work.waiting(p.changed.Wait)
	}
	if reading && f.writers == 0 {
		p.finished = true
	}
	p.mu.Unlock()
	if sh.ctx.Err() != nil {
		end()
		return d, vfs.Error("Interrupted system call")
	}
	sh.ends, d.end = append(sh.ends, end), end
	if reading {
		d.in = &pipeReader{p, sh.work, sh.ctx}
	}
	if writing {
		d.out = &pipeWriter{p, sh.work, sh.ctx}
	}
	return d, nil
}

// fifoAt returns the named pipe at a path, if there is one.
func (sh *Shell) fifoAt(name string) (vfs.Info, bool) {
	info, err := sh.fs.Stat(sh.cred(), sh.abs(name), true)
	return info, err == nil && info.Kind == vfs.Fifo
}

// interruptible makes a program that is stopped give up reading from a pipe.
func (sh *Shell) interruptible() (restore func()) {
	r, ok := sh.in.(*pipeReader)
	if !ok {
		return func() {}
	}
	stop := context.AfterFunc(sh.ctx, r.wake)
	in := &pipeReader{r.pipe, r.work, sh.ctx}
	sh.in = in
	return func() {
		stop()
		if sh.in == io.Reader(in) {
			sh.in = r
		}
	}
}

// inputFile remembers which file it is.
type inputFile struct {
	vfs.Reader
	path string
}

// nullDevice is /dev/null.
type nullDevice struct{}

func (nullDevice) Read([]byte) (int, error) { return 0, io.EOF }

// openEnd is where a descriptor leads to.
type openEnd struct {
	target string
	perm   uint16
	kind   vfs.Kind
	pos    int64
	flags  string
}

// describe tells where one end of a descriptor leads to, the way the links in
// /proc/PID/fd do. standard is the descriptor of the login that is used for
// what nobody has redirected.
func (sh *Shell) describe(x any, writing bool, standard int) openEnd {
	end := openEnd{perm: 0o500, kind: vfs.Fifo, flags: "0100000"}
	if writing {
		end.perm, end.flags = 0o300, "0100001"
	}
	inode := func(kind string, id uint64) string { return fmt.Sprintf("%s:[%d]", kind, id) }
	pointer := func(x any) uint64 {
		if v := reflect.ValueOf(x); v.Kind() == reflect.Pointer {
			return 60000 + uint64(v.Pointer())>>4%900_000
		}
		return 60000
	}
	switch x := x.(type) {
	case *syncWriter:
		return sh.describe(x.w, writing, standard)
	case *waitReader:
		return sh.describe(x.Reader, writing, standard)
	case *inputFile:
		end.target, end.kind, end.flags = x.path, vfs.File, "0100000"
	case *fileWriter:
		end.target, end.kind = x.path, vfs.File
		if info, err := sh.fs.Stat(vfs.Cred{}, x.path, true); err == nil {
			end.kind, end.pos = info.Kind, info.Size
		}
	case *openFile:
		end.target, end.kind, end.perm, end.flags, end.pos = x.path, vfs.File, 0o700, "0100002", x.pos
	case nullDevice:
		end.target, end.kind = "/dev/null", vfs.Device
	case zeros:
		end.target, end.kind = "/dev/zero", vfs.Device
	case random:
		end.target, end.kind = "/dev/urandom", vfs.Device
	case fullDevice:
		end.target, end.kind = "/dev/full", vfs.Device
	case *connection:
		end.target, end.kind, end.perm, end.flags = inode("socket", pointer(x)), vfs.Socket, 0o700, "02"
	case *pipeReader:
		end.target, end.flags = inode("pipe", pointer(x.pipe)), "00"
	case *pipeWriter:
		end.target, end.flags = inode("pipe", pointer(x.pipe)), "01"
	case *strings.Reader: // a here document
		end.target, end.flags = inode("pipe", pointer(x)), "00"
	default:
		if tty := sh.tty; tty != nil && (x == any(tty) || standard == 2) {
			return openEnd{target: "/dev/" + sh.terminal, perm: 0o700, kind: vfs.Device, flags: "0100002"}
		}
		if standard > 0 && x == any(sh.root.out) {
			standard = 1
		}
		end.target, end.flags = inode("pipe", 48000+uint64(sh.number)*8+uint64(standard)), map[bool]string{true: "01", false: "00"}[writing]
	}
	return end
}

// openEnds lists the descriptors of the shell, which its programs inherit.
func (sh *Shell) openEnds() map[int]openEnd {
	ends := map[int]openEnd{}
	if sh.in != nil {
		ends[0] = sh.describe(sh.in, false, 0)
	}
	for fd, w := range map[int]io.Writer{1: sh.out, 2: sh.err} {
		if _, closed := w.(closedFile); w != nil && !closed {
			ends[fd] = sh.describe(w, true, fd)
		}
	}
	for fd, d := range sh.fds {
		if d.in != nil {
			end := sh.describe(d.in, false, fd)
			if d.out != nil && end.perm == 0o500 {
				end.perm, end.flags = 0o700, "02"
			}
			ends[fd] = end
		} else {
			ends[fd] = sh.describe(d.out, true, fd)
		}
	}
	if sh.interactive && sh.tty != nil {
		ends[255] = openEnd{target: "/dev/" + sh.terminal, perm: 0o700, kind: vfs.Device, flags: "0100002"}
	}
	return ends
}

// putOpenEnds shows the descriptors of a process in /proc.
func putOpenEnds(fs *vfs.FS, p process) {
	base := "/proc/" + itoa(p.pid)
	for _, dir := range []string{"/fd", "/fdinfo"} {
		fs.Delete(base + dir)
		fs.Put(base+dir, vfs.Info{Kind: vfs.Dir, Perm: map[string]uint16{"/fd": 0o500, "/fdinfo": 0o555}[dir], UID: p.uid, GID: p.uid, ModTime: p.started}, "")
	}
	for fd, end := range p.fds {
		fs.Put(base+"/fd/"+itoa(fd), vfs.Info{Kind: vfs.Symlink, Perm: end.perm, UID: p.uid, GID: p.uid, ModTime: p.started, Target: end.target}, "")
		fs.Put(base+"/fdinfo/"+itoa(fd), vfs.Info{Kind: vfs.File, Perm: 0o400, UID: p.uid, GID: p.uid, ModTime: p.started},
			fmt.Sprintf("pos:\t%d\nflags:\t%s\nmnt_id:\t%d\nino:\t%d\n", end.pos, end.flags, map[bool]int{true: 14, false: 28}[end.kind == vfs.Fifo], 1000+fd*317+p.pid%997))
	}
}

// showOpenEnds updates /proc after the shell has changed its descriptors.
func (sh *Shell) showOpenEnds() {
	putOpenEnds(sh.fs, process{pid: sh.proc.pid, uid: sh.user.UID, fds: sh.openEnds()})
}

// endAt returns the descriptor that a path such as /dev/stdin stands for.
func (sh *Shell) endAt(file string) (openEnd, bool) {
	fd, ok := map[string]string{"/dev/stdin": "0", "/dev/stdout": "1", "/dev/stderr": "2"}[file]
	for _, prefix := range []string{"/dev/fd/", "/proc/self/fd/", "/proc/" + itoa(sh.self) + "/fd/"} {
		if !ok {
			fd, ok = strings.CutPrefix(path.Clean(file), prefix)
		}
	}
	n, err := strconv.Atoi(fd)
	if !ok || err != nil {
		return openEnd{}, false
	}
	end, ok := sh.openEnds()[n]
	return end, ok
}

// opensDir shows the descriptors of a program that reads a directory, if that
// is the one with its own descriptors.
func (c *call) opensDir(dir string, fds ...int) {
	if own := "/proc/" + itoa(c.self) + "/fd"; strings.HasSuffix(dir, "/fd") {
		if real, err := c.fs.RealPath(c.cred(), dir); err == nil && real == own {
			for _, fd := range fds {
				c.fs.Put(own+"/"+itoa(fd), vfs.Info{Kind: vfs.Symlink, Perm: 0o500, UID: c.user.UID, GID: c.user.UID, ModTime: time.Now(), Target: own}, "")
			}
		}
	}
}

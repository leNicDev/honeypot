package shell

import (
	"context"
	"io"
	"strconv"
	"strings"
	"time"

	"honeypot/internal/vfs"
)

// Pseudoterminals that programs open, such as script or Python's pty module.

// takeTerminal returns the first free name, such as "pts/1".
func (m *machine) takeTerminal() string {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.takeTerminalLocked()
}

func (m *machine) takeTerminalLocked() string {
	if m.terminals == nil {
		m.terminals = map[string]bool{}
	}
	for n := 0; ; n++ {
		if name := "pts/" + itoa(n); !m.terminals[name] {
			m.terminals[name] = true
			return name
		}
	}
}

func (m *machine) freeTerminal(name string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.terminals, name)
}

func (s *Session) putTerminal(name string, uid int) {
	n, _ := strconv.Atoi(strings.TrimPrefix(name, "pts/"))
	s.fs.Put("/dev/"+name, vfs.Info{Kind: vfs.Device, Perm: 0o620, UID: uid, GID: 5, ModTime: time.Now(), Rdev: [2]int{136, n}, Inode: uint64(3 + n)}, "")
}

// onTerminal runs a program on a new terminal, whose keys and output are the
// input and output of this command. A log gets the output as well. Before it
// starts, prepare may change its shell.
func (c *call) onTerminal(args []string, log io.Writer, prepare func(sub *Shell)) int {
	name := c.takeTerminal()
	defer c.freeTerminal(name)
	c.putTerminal(name, c.user.UID)
	defer c.fs.Delete("/dev/" + name)
	ctx, cancel := context.WithCancel(c.ctx)
	defer cancel()

	in, out := c.in, c.out
	if r, ok := in.(*waitReader); ok {
		in = r.Reader
	}
	var outer *TTY
	if c.fromTTY(c.in) && c.toTTY(c.out) {
		outer = c.tty
		signals := outer.mode("isig")
		outer.setMode("isig", false)
		restore, done, work := outer.setRaw(true), outer.running(ctx, func() {}), outer.work
		outer.work = nil
		in, out = outer, outer.conn
		defer func() {
			outer.work = work
			done()
			restore()
			outer.setMode("isig", signals)
		}()
	}
	if log != nil {
		out = io.MultiWriter(out, log)
	}
	inner := NewTTY(ctx, struct {
		io.Reader
		io.Writer
	}{in, out}, 0, 0)
	if inner.unsized = outer == nil; outer != nil {
		inner.SetSize(outer.size())
		inner.history.lines = append(inner.history.lines, outer.history.lines...)
	}
	inner.work = c.work
	pumped := make(chan struct{})
	go func() {
		defer close(pumped)
		inner.Pump()
	}()
	sub := c.subshell()
	sub.tty, sub.in, sub.out, sub.err, sub.terminal = inner, inner, inner, inner, name
	if prepare != nil {
		prepare(sub)
	}
	status := (&call{Shell: sub, args: c.args, called: c.called}).runProgram(args, func(program *Shell) func() bool {
		var interrupt context.CancelFunc
		interrupt = func() { // the terminal's lock is held
			program.deliver(inner.signal)
			inner.signal, inner.cancel = 0, interrupt
		}
		done := inner.running(program.ctx, interrupt)
		return func() bool { done(); return true }
	}, 0, 0)
	if cancel(); outer != nil {
		<-pumped
	}
	return status
}

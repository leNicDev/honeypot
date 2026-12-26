package shell

import (
	"context"
	"errors"
	"fmt"
	"io"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"honeypot/internal/vfs"
)

// screen and tmux, whose sessions go on after a login has ended.

const (
	maxMuxes   = 8 // sessions on one machine
	maxWindows = 8
	muxTail    = 32 << 10 // output that a window remembers
)

type mux struct {
	tool, name string
	pid, uid   int
	number     int // of tmux sessions
	created    time.Time
	stop       context.CancelFunc
	daemon     *Shell
	done       chan struct{} // closed when the last window is

	mu      sync.Mutex
	windows []*muxWindow
	current *muxWindow
	last    *muxWindow
	next    int // number of the next window
	client  *muxClient
	width   int
	height  int
}

type muxWindow struct {
	mux    *mux
	number int
	name   string
	tty    *TTY
	in     *io.PipeWriter
	at     string // the terminal, such as "pts/1"
	tail   []byte
}

// muxClient is a terminal that shows a session.
type muxClient struct {
	out  io.Writer
	tty  string
	kick chan string // tells it to leave
}

func (w *muxWindow) Write(p []byte) (int, error) {
	m := w.mux
	m.mu.Lock()
	defer m.mu.Unlock()
	if w.tail = append(w.tail, p...); len(w.tail) > 2*muxTail {
		w.tail = slices.Clone(w.tail[len(w.tail)-muxTail:])
	}
	if m.client != nil && m.current == w {
		_, _ = m.client.out.Write(p)
	}
	return len(p), nil
}

// lastLines returns what the window shows, at most n lines.
func (w *muxWindow) lastLines(n int) string {
	text := string(w.tail)
	for _, clear := range []string{"\x1b[2J", "\x1b[3J"} {
		if at := strings.LastIndex(text, clear); at >= 0 {
			text = text[at+len(clear):]
		}
	}
	lines := strings.Split(text, "\r\n")
	return strings.Join(lines[max(0, len(lines)-n):], "\r\n")
}

// muxes returns the sessions of the user. The machine's lock must not be held.
func (sh *Shell) muxes(tool string) []*mux {
	sh.machine.mu.Lock()
	defer sh.machine.mu.Unlock()
	var list []*mux
	for _, m := range sh.sessions {
		if m.tool == tool && m.uid == sh.user.UID {
			list = append(list, m)
		}
	}
	return list
}

// startMux starts a session with one window, which runs a program.
func (c *call) startMux(tool, name string, title, program []string, width, height int) *mux {
	c.machine.mu.Lock()
	full := len(c.sessions) >= maxMuxes
	c.machine.mu.Unlock()
	if full {
		return nil
	}
	m := &mux{tool: tool, name: name, pid: c.Host.nextPID(), uid: c.user.UID, created: time.Now(), done: make(chan struct{}), width: width, height: height}
	ready := make(chan bool, 1)
	socket := "/run/screen/S-" + c.user.Name + "/" + itoa(m.pid) + "." + name
	if tool == "tmux" {
		socket = "/tmp/tmux-" + itoa(c.user.UID) + "/default"
	}
	server := c.newProcess(m.pid, "/usr/bin/"+tool, title)
	server.ppid, server.tty, server.stat = 1, "", "Ss"
	number := 0
	for _, other := range c.muxes(tool) {
		number = max(number, other.number+1)
		if tool == "tmux" {
			server.pid = 0 // all share one
			m.pid = other.pid
		}
	}
	if m.number = number; name == "" {
		m.name = itoa(number)
	}
	ok := c.detached(func(daemon *Shell) {
		ctx, cancel := context.WithCancel(daemon.ctx)
		defer cancel()
		m.stop, m.daemon = cancel, daemon
		daemon.ctx, daemon.pid, daemon.self, daemon.proc.pid = ctx, m.pid, m.pid, m.pid
		dir := socket[:strings.LastIndexByte(socket, '/')]
		if tool == "screen" {
			daemon.fs.Put("/run/screen", vfs.Info{Kind: vfs.Dir, Perm: 0o1777, GID: 43, ModTime: daemon.start}, "")
		}
		if _, err := daemon.fs.Stat(vfs.Cred{}, dir, true); err != nil {
			daemon.fs.Put(dir, vfs.Info{Kind: vfs.Dir, Perm: 0o700, UID: daemon.user.UID, GID: daemon.user.GID, ModTime: time.Now()}, "")
		}
		daemon.fs.Put(socket, vfs.Info{Kind: vfs.Socket, Perm: 0o700, UID: daemon.user.UID, GID: daemon.user.GID, ModTime: time.Now()}, "")
		if server.pid != 0 {
			daemon.add(server)
		}
		previous, shared := daemon.stoppers.Load(m.pid)
		daemon.stoppers.Store(m.pid, func(signal int) {
			if !harmless(signal) {
				cancel()
				if shared {
					previous.(func(int))(signal)
				}
			}
		})
		m.open(program, "")
		daemon.machine.mu.Lock()
		daemon.sessions = append(daemon.sessions, m)
		daemon.machine.mu.Unlock()
		ready <- true
		select {
		case <-m.done:
		case <-ctx.Done():
			m.mu.Lock()
			windows := slices.Clone(m.windows)
			m.mu.Unlock()
			for _, w := range windows {
				m.kill(w)
			}
			m.leave(map[string]string{"screen": "[screen is terminating]", "tmux": "[exited]"}[tool])
		}
		daemon.machine.mu.Lock()
		daemon.sessions = slices.DeleteFunc(daemon.sessions, func(o *mux) bool { return o == m })
		daemon.machine.mu.Unlock()
		if tool == "screen" || len(daemon.muxes(tool)) == 0 {
			daemon.stoppers.Delete(m.pid)
			daemon.remove(m.pid)
			daemon.fs.Delete(socket)
		}
	})
	if !ok {
		return nil
	}
	<-ready
	return m
}

// open adds a window and shows it.
func (m *mux) open(program []string, title string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if len(m.windows) >= maxWindows {
		return
	}
	daemon := m.daemon
	login := len(program) == 0
	if login {
		program = []string{cmpOr(daemon.user.Shell, "/bin/bash")}
	}
	keys, in := io.Pipe()
	w := &muxWindow{mux: m, number: m.next, name: cmpOr(title, strings.TrimPrefix(program[0][strings.LastIndexByte(program[0], '/')+1:], "-")), in: in}
	m.next++
	w.tty = NewTTY(daemon.ctx, struct {
		io.Reader
		io.Writer
	}{keys, w}, m.width, m.height)
	m.windows = append(m.windows, w)
	m.last, m.current = m.current, w
	terminal := daemon.takeTerminal()
	daemon.putTerminal(terminal, daemon.user.UID)
	w.at = terminal
	sub := daemon.subshell()
	w.tty.work = newThrottle(&daemon.usage)
	sub.work = w.tty.work
	sub.tty, sub.in, sub.out, sub.err, sub.terminal = w.tty, w.tty, w.tty, w.tty, terminal
	sub.export("TERM", "screen"+map[bool]string{true: ".xterm-256color"}[m.tool == "screen" && strings.HasPrefix(sub.vars["TERM"].Str, "xterm")])
	if m.tool == "tmux" {
		sub.export("TMUX", fmt.Sprintf("/tmp/tmux-%d/default,%d,%d", m.uid, m.pid, m.number))
		sub.export("TMUX_PANE", "%"+itoa(w.number))
		sub.export("TERM_PROGRAM", "tmux")
		sub.export("TERM_PROGRAM_VERSION", "3.4")
	} else {
		sub.export("STY", itoa(m.pid)+"."+m.name)
		sub.export("WINDOW", itoa(w.number))
	}
	go w.tty.Pump()
	daemon.root.running.Go(func() {
		defer func() {
			if crash := recover(); crash != nil { // must not stop the sensor
				daemon.root.crash.CompareAndSwap(nil, &crash)
			}
			in.Close()
			keys.Close()
			daemon.fs.Delete("/dev/" + terminal)
			daemon.freeTerminal(terminal)
			m.closed(w)
		}()
		(&call{Shell: sub, args: []string{m.tool}, called: m.tool}).runProgram(program, func(started *Shell) func() bool {
			var interrupt context.CancelFunc
			interrupt = func() { // the terminal's lock is held
				started.deliver(w.tty.signal)
				w.tty.signal, w.tty.cancel = 0, interrupt
			}
			done := w.tty.running(started.ctx, interrupt)
			return func() bool { done(); return true }
		}, 0, 0)
	})
}

// closed removes a window whose program has ended.
func (m *mux) closed(w *muxWindow) {
	m.mu.Lock()
	m.windows = slices.DeleteFunc(m.windows, func(o *muxWindow) bool { return o == w })
	if len(m.windows) == 0 {
		m.mu.Unlock()
		m.leave(map[string]string{"screen": "[screen is terminating]", "tmux": "[exited]"}[m.tool])
		select {
		case <-m.done:
		default:
			close(m.done)
		}
		return
	}
	if m.current == w {
		if m.current = m.last; m.last == w || !slices.Contains(m.windows, m.current) {
			m.current = m.windows[len(m.windows)-1]
		}
	}
	m.draw()
	m.mu.Unlock()
}

// leave makes the terminal that shows the session stop that.
func (m *mux) leave(why string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.client != nil {
		select {
		case m.client.kick <- why:
		default:
		}
	}
}

func (m *mux) names() string {
	var list []string
	for _, w := range m.windows {
		mark := ""
		if w == m.current {
			mark = "*"
		} else if w == m.last {
			mark = "-"
		}
		list = append(list, itoa(w.number)+":"+w.name+mark)
	}
	return strings.Join(list, " ")
}

// draw shows the current window anew. m.mu must be held.
func (m *mux) draw() {
	if m.client == nil || m.current == nil {
		return
	}
	out := "\x1b[H\x1b[2J"
	if m.tool == "tmux" {
		left := fmt.Sprintf("[%s] %s", m.name, m.names())
		right := fmt.Sprintf("%q %s", m.daemon.hostname(), time.Now().UTC().Format("15:04 02-Jan-06"))
		gap := max(1, m.width-len(left)-len(right))
		bar := left + strings.Repeat(" ", gap) + right
		out = fmt.Sprintf("\x1b[?25l\x1b[H\x1b[2J\x1b[1;%dr\x1b[%d;1H\x1b[30m\x1b[42m%s\x1b(B\x1b[m\x1b[?12l\x1b[?25h\x1b[1;1H", m.height, m.height+1, bar[:min(len(bar), m.width)])
	}
	_, _ = io.WriteString(m.client.out, out+m.current.lastLines(m.height))
}

// resize gives all windows a size.
func (m *mux) resize(width, height int) {
	if m.tool == "tmux" {
		height--
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.width, m.height = width, max(height, 1)
	for _, w := range m.windows {
		w.tty.SetSize(m.width, m.height)
	}
}

// selectWindow shows another window. m.mu must be held.
func (m *mux) selectWindow(w *muxWindow) {
	if w != nil && w != m.current {
		m.last, m.current = m.current, w
	}
	m.draw()
}

// attach shows a session on the terminal of the command until it ends or the
// user detaches.
func (c *call) attach(m *mux) int {
	outer := c.tty
	const begin, end = "\x1b[?1049h\x1b[22;0;0t", "\x1b[?1049l\x1b[23;0;0t"
	restore := outer.setRaw(true)
	defer restore()
	signals, post := outer.mode("isig"), outer.mode("opost")
	outer.setMode("isig", false)
	outer.setMode("opost", false)
	defer func() { outer.setMode("isig", signals); outer.setMode("opost", post) }()
	work := outer.work
	outer.work = nil
	defer func() { outer.work = work; work.resume() }()
	client := &muxClient{out: outer.conn, tty: "/dev/" + c.terminal, kick: make(chan string, 1)}
	m.leave("[detached (from session " + m.name + ")]") // whoever was there
	m.resize(outer.size())
	io.WriteString(outer.conn, begin+map[string]string{
		"screen": "\x1b[4l\x1b[?1h\x1b=\x1b[0m\x1b(B\x1b[1;24r",
		"tmux":   "\x1b[?1h\x1b=\x1b[H\x1b[2J\x1b[?12l\x1b[?25h\x1b[?1000l\x1b[?1002l\x1b[?1003l\x1b[?1006l\x1b[?1005l\x1b[?2004h\x1b(B\x1b[m",
	}[m.tool])
	m.mu.Lock()
	m.client = client
	m.draw()
	m.mu.Unlock()
	select {
	case <-m.done:
		m.leave(map[string]string{"screen": "[screen is terminating]", "tmux": "[exited]"}[m.tool])
	default:
	}

	prefix := byte(1)
	if m.tool == "tmux" {
		prefix = 2
	}
	detached := fmt.Sprintf("[detached from %d.%s]", m.pid, m.name)
	if m.tool == "tmux" {
		detached = "[detached (from session " + m.name + ")]"
	}
	why := ""
	typed := make(chan byte)
	ctx, cancel := context.WithCancel(c.ctx)
	defer cancel()
	reading := make(chan struct{})
	go func() {
		defer close(reading)
		for {
			b, err := outer.keyOrResize()
			if errors.Is(err, errResized) {
				if ctx.Err() != nil {
					return
				}
				m.resize(outer.size())
				m.mu.Lock()
				m.draw()
				m.mu.Unlock()
				continue
			}
			if err != nil {
				cancel()
				return
			}
			select {
			case typed <- b:
			case <-ctx.Done():
				outer.unread(b) // it is for whoever reads next
				return
			}
		}
	}()
	command := false
	for why == "" {
		var b byte
		select {
		case why = <-client.kick:
			continue
		case <-ctx.Done():
			why = "lost"
			continue
		case b = <-typed:
		}
		m.mu.Lock()
		w := m.current
		at := slices.Index(m.windows, w)
		count := len(m.windows)
		m.mu.Unlock()
		if w == nil || count == 0 {
			continue
		}
		if !command {
			if command = b == prefix; !command {
				_, _ = w.in.Write([]byte{b})
			}
			continue
		}
		command = false
		switch {
		case b == 'd' || b == 4 && m.tool == "screen":
			why = detached
		case b == 'c' || b == 3:
			m.open(nil, "")
			m.mu.Lock()
			m.draw()
			m.mu.Unlock()
		case b == 'n' || b == ' ' || b == 14 || b == 'p' || b == 16 || b == 'l' || b == prefix && m.tool == "screen" || b >= '0' && b <= '9':
			m.mu.Lock()
			to := m.last
			switch {
			case b == 'n' || b == ' ' || b == 14:
				to = m.windows[(at+1)%len(m.windows)]
			case b == 'p' || b == 16:
				to = m.windows[(at+len(m.windows)-1)%len(m.windows)]
			case b >= '0' && b <= '9':
				if i := slices.IndexFunc(m.windows, func(o *muxWindow) bool { return o.number == int(b-'0') }); i >= 0 {
					to = m.windows[i]
				} else {
					to = w
				}
			}
			if slices.Contains(m.windows, to) {
				m.selectWindow(to)
			}
			m.mu.Unlock()
		case b == 'a' && m.tool == "screen", b == prefix:
			_, _ = w.in.Write([]byte{prefix})
		}
	}
	m.mu.Lock()
	if m.client == client {
		m.client = nil
	}
	m.mu.Unlock()
	if why == "lost" {
		return 1
	}
	_, height := outer.size()
	io.WriteString(outer.conn, map[string]string{
		"screen": fmt.Sprintf("\x1b[?1l\x1b>\x1b[%d;1H\r\n", height),
		"tmux":   fmt.Sprintf("\x1b[1;%dr\x1b(B\x1b[m\x1b[?1l\x1b>\x1b[H\x1b[2J\x1b[?12l\x1b[?25h\x1b[?1000l\x1b[?1002l\x1b[?1003l\x1b[?1006l\x1b[?1005l\x1b[?2004l\x1b[?7727l\x1b[?1004l", height),
	}[m.tool]+end+why+"\r\n")
	cancel()
	outer.nudge()
	<-reading
	return 0
}

// screenCommand is screen.
func screenCommand(c *call) int {
	args := c.args[1:]
	title := append([]string{"SCREEN"}, args...)
	name, detach, force, attach, list, wipe, ask, version := "", false, false, false, false, false, false, false
	window, target := "", ""
	var command []string
	for len(args) > 0 && strings.HasPrefix(args[0], "-") && command == nil {
		flag := args[0]
		args = args[1:]
		value := func(rest string) string {
			if rest != "" {
				return rest
			}
			if len(args) == 0 {
				return ""
			}
			v := args[0]
			args = args[1:]
			return v
		}
		switch flag {
		case "-ls", "-list":
			list = true
			continue
		case "-wipe":
			wipe = true
			continue
		case "-v", "--version":
			version = true
			continue
		case "-help", "--help", "-h":
			if flag != "-h" || len(args) == 0 {
				c.replay("screen --help")
				return 0
			}
		case "-X":
			command = args
			if command == nil {
				command = []string{}
			}
			args = nil
			continue
		case "-Q":
			ask = true
			command = args
			continue
		}
		for i := 1; i < len(flag); i++ {
			switch rest := flag[i+1:]; flag[i] {
			case 'd', 'D':
				detach = true
			case 'm':
				force = true
			case 'r', 'x', 'R':
				attach = true
				if len(args) > 0 && !strings.HasPrefix(args[0], "-") && rest == "" {
					target = value("")
				}
				if flag[i] == 'R' {
					list = false
				}
			case 'S':
				name = value(rest)
				i = len(flag)
			case 't':
				window = value(rest)
				i = len(flag)
			case 'c', 'e', 'h', 'p', 's', 'T':
				value(rest)
				i = len(flag)
			case 'L':
				if rest == "ogfile" {
					value("")
					i = len(flag)
				}
			case 'A', 'a', 'f', 'i', 'l', 'n', 'O', 'q', 'U', 'v', '4', '6':
			default:
				c.replay("screen --help")
				c.printf("\nError: Unknown option %s\n", flag[1:])
				return 1
			}
		}
	}
	sessions := c.muxes("screen")
	matching := func(name string) []*mux {
		var found []*mux
		for _, m := range sessions {
			if full := itoa(m.pid) + "." + m.name; name == "" || m.name == name || full == name || itoa(m.pid) == name {
				return []*mux{m}
			} else if strings.HasPrefix(m.name, name) || strings.HasPrefix(full, name) {
				found = append(found, m)
			}
		}
		return found
	}
	show := func(list []*mux) {
		c.printf("%s\r\n", map[bool]string{true: "There is a screen on:", false: "There are screens on:"}[len(list) == 1])
		for _, m := range list {
			m.mu.Lock()
			state := map[bool]string{true: "Attached", false: "Detached"}[m.client != nil]
			m.mu.Unlock()
			c.printf("\t%d.%s\t(%s)\t(%s)\n", m.pid, m.name, m.created.UTC().Format("01/02/06 15:04:05"), state)
		}
	}
	dir := "/run/screen/S-" + c.user.Name
	switch {
	case version:
		c.printf("Screen version 4.09.01 (GNU) 20-Aug-23\n")
		return 0
	case list, wipe:
		if len(args) > 0 {
			sessions = matching(args[0])
		}
		if len(sessions) == 0 {
			c.printf("No Sockets found in %s.\n\r\n", dir)
			return 1
		}
		show(sessions)
		c.printf("%d Socket%s in %s.\r\n", len(sessions), map[bool]string{true: "s"}[len(sessions) > 1], dir)
		return 0
	case ask && len(command) == 0:
		c.printf("Please specify a command.\n")
		return 1
	case command != nil:
		found := matching(name)
		if len(found) != 1 {
			c.printf("No screen session found.\n")
			return 1
		}
		if len(command) > 0 {
			found[0].screenDo(command)
		}
		return 0
	case detach && !force && !attach:
		target = cmpOr(strings.Join(args, ""), name)
		for _, m := range matching(target) {
			if m.client != nil {
				m.leave(fmt.Sprintf("[remote detached from %d.%s]", m.pid, m.name))
				c.printf("[%d.%s detached.]\r\n\n", m.pid, m.name)
				return 0
			}
		}
		if len(sessions) > 0 {
			show(sessions)
		}
		c.printf("There is no screen to be detached%s.\r\n", map[bool]string{true: " matching " + target}[target != ""])
		return 1
	case c.tty == nil && !(detach && force):
		c.printf("Must be connected to a terminal.\n")
		return 1
	case attach:
		found := matching(cmpOr(target, name))
		switch {
		case len(found) == 0:
			if slices.ContainsFunc(c.args, func(a string) bool { return strings.Contains(a, "R") && strings.HasPrefix(a, "-") }) {
				break // a new one instead
			}
			c.printf("There is no screen to be resumed%s.\r\n", map[bool]string{true: " matching " + cmpOr(target, name)}[cmpOr(target, name) != ""])
			return 1
		case len(sessions) > 1 && cmpOr(target, name) == "", len(found) > 1:
			c.printf("There are several suitable screens on:\r\n")
			for _, m := range sessions {
				c.printf("\t%d.%s\t(%s)\t(Detached)\n", m.pid, m.name, m.created.UTC().Format("01/02/06 15:04:05"))
			}
			c.printf("Type \"screen [-d] -r [pid.]tty.host\" to resume one of them.\r\n")
			return 1
		default:
			if m := found[0]; m.client != nil && !detach && !strings.Contains(strings.Join(c.args[1:], " "), "x") {
				show(found)
				c.printf("There is no screen to be resumed%s.\r\n", map[bool]string{true: " matching " + target}[target != ""])
				return 1
			}
			return c.attach(found[0])
		}
	}
	host, _, _ := strings.Cut(c.hostname(), ".")
	if name == "" {
		terminal := ""
		if c.tty != nil {
			terminal = strings.ReplaceAll(c.terminal, "/", "-")
		}
		name = terminal + "." + host
	}
	if inside := c.vars["STY"].Str; inside != "" && !force { // another window
		for _, m := range sessions {
			if itoa(m.pid)+"."+m.name == inside {
				m.open(args, window)
				m.mu.Lock()
				m.draw()
				m.mu.Unlock()
				return 0
			}
		}
	}
	width, height := 80, 24
	if c.tty != nil {
		width, height = c.tty.size()
	}
	if !detach && len(args) == 0 {
		restore := c.tty.setRaw(true)
		io.WriteString(c.tty.conn, "\x1b[?1049h\x1b[22;0;0t\x1b[H\x1b[2J"+strings.ReplaceAll(screenLicense, "\n", "\r\n"))
		_, err := c.tty.key()
		io.WriteString(c.tty.conn, "\x1b[?1049l\x1b[23;0;0t")
		if restore(); err != nil {
			return 1
		}
	}
	m := c.startMux("screen", name, title, args, width, height)
	if m == nil {
		c.printf("Sorry, could not find a PTY.\n")
		return 1
	}
	if window != "" {
		m.mu.Lock()
		if m.current != nil {
			m.current.name = window
		}
		m.mu.Unlock()
	}
	if detach && force {
		return 0
	}
	return c.attach(m)
}

const screenLicense = `
GNU Screen version 4.09.01 (GNU) 20-Aug-23

Copyright (c) 2018-2023 Alexander Naumov, Amadeusz Slawinski
Copyright (c) 2015-2017 Juergen Weigert, Alexander Naumov, Amadeusz Slawinski
Copyright (c) 2010-2014 Juergen Weigert, Sadrul Habib Chowdhury
Copyright (c) 2008-2009 Juergen Weigert, Michael Schroeder, Micah Cowan,
Sadrul Habib Chowdhury
Copyright (c) 1993-2007 Juergen Weigert, Michael Schroeder
Copyright (c) 1987 Oliver Laumann

This program is free software; you can redistribute it and/or modify it under
the terms of the GNU General Public License as published by the Free Software
Foundation; either version 3, or (at your option) any later version.

This program is distributed in the hope that it will be useful, but WITHOUT
ANY WARRANTY; without even the implied warranty of MERCHANTABILITY or FITNESS
FOR A PARTICULAR PURPOSE. See the GNU General Public License for more details.

You should have received a copy of the GNU General Public License along with
this program (see the file COPYING); if not, see

[Press Space for next page; Return to end.]
`

// screenDo runs a command of screen, as with -X.
func (m *mux) screenDo(command []string) {
	rest := command[1:]
	switch command[0] {
	case "quit":
		m.stop()
		m.ended()
	case "kill":
		m.mu.Lock()
		w := m.current
		m.mu.Unlock()
		m.kill(w)
	case "stuff":
		if len(rest) > 0 {
			text := rest[0]
			for from, to := range map[string]string{"^M": "\r", "^C": "\x03", "^D": "\x04", "^Z": "\x1a", `\n`: "\n", `\r`: "\r", `\015`: "\r", `\012`: "\n", "\\\\": "\\"} {
				text = strings.ReplaceAll(text, from, to)
			}
			m.send(text)
		}
	case "screen":
		m.open(slices.DeleteFunc(slices.Clone(rest), func(a string) bool { return strings.HasPrefix(a, "-") }), "")
	case "sessionname":
		if len(rest) > 0 {
			m.rename(rest[0])
		}
	case "title":
		if len(rest) > 0 {
			m.mu.Lock()
			if m.current != nil {
				m.current.name = rest[0]
			}
			m.mu.Unlock()
		}
	case "detach":
		m.leave(fmt.Sprintf("[remote detached from %d.%s]", m.pid, m.name))
	case "hardcopy":
		m.mu.Lock()
		text := ""
		if m.current != nil {
			text = strings.ReplaceAll(plainText(m.current.lastLines(m.height)), "\r", "")
		}
		m.mu.Unlock()
		name := "hardcopy.0"
		if at := len(rest); at > 0 {
			name = rest[at-1]
		}
		_ = (&call{Shell: m.daemon, args: []string{"screen"}}).save(name, []byte(text+"\n"))
	}
}

func (m *mux) rename(name string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.tool == "screen" {
		dir := "/run/screen/S-" + m.daemon.user.Name + "/" + itoa(m.pid) + "."
		_ = m.daemon.fs.Rename(vfs.Cred{}, dir+m.name, dir+name)
	}
	m.name = name
	m.draw()
}

// send types into the current window.
func (m *mux) send(text string) {
	m.mu.Lock()
	w := m.current
	m.mu.Unlock()
	if w != nil {
		_, _ = io.WriteString(w.in, text)
	}
}

func (m *mux) kill(w *muxWindow) {
	if w == nil {
		return
	}
	terminal := w.tty
	terminal.mu.Lock()
	defer terminal.mu.Unlock()
	if terminal.cancel != nil {
		terminal.signal = 1
		terminal.cancel()
	}
	w.in.Close()
}

// plainText removes what moves the cursor and sets colors.
func plainText(text string) string {
	var b strings.Builder
	for i := 0; i < len(text); i++ {
		if text[i] != 0x1b || i+1 == len(text) {
			if text[i] >= 32 || text[i] == '\n' || text[i] == '\t' {
				b.WriteByte(text[i])
			}
			continue
		}
		i++
		if text[i] == '[' {
			for i++; i < len(text) && (text[i] < 0x40 || text[i] > 0x7e); i++ {
			}
		} else if text[i] == ']' {
			for i++; i < len(text) && text[i] != 7 && text[i] != 0x1b; i++ {
			}
		}
	}
	return b.String()
}

// tmuxCommands are the names and aliases. Those without a meaning here do
// nothing.
var tmuxCommands = map[string]string{"new-session": "new-session", "new": "new-session", "attach-session": "attach-session", "attach": "attach-session", "list-sessions": "list-sessions", "ls": "list-sessions", "kill-session": "kill-session", "kill-server": "kill-server",
	"has-session": "has-session", "has": "has-session", "send-keys": "send-keys", "send": "send-keys", "list-windows": "list-windows", "lsw": "list-windows", "list-panes": "list-panes", "lsp": "list-panes", "list-clients": "list-clients", "lsc": "list-clients",
	"capture-pane": "capture-pane", "capturep": "capture-pane", "new-window": "new-window", "neww": "new-window", "kill-window": "kill-window", "killw": "kill-window", "kill-pane": "kill-window", "killp": "kill-window", "detach-client": "detach-client", "detach": "detach-client",
	"rename-session": "rename-session", "rename": "rename-session", "rename-window": "rename-window", "renamew": "rename-window", "display-message": "display-message", "display": "display-message", "select-window": "select-window", "selectw": "select-window",
	"set-option": "", "set": "", "set-window-option": "", "setw": "", "source-file": "", "source": "", "bind-key": "", "bind": "", "unbind-key": "", "show-options": "", "show": "", "split-window": "", "splitw": "", "select-pane": "", "selectp": "", "resize-pane": "", "resizep": "", "start-server": "", "start": "", "run-shell": "", "run": "", "set-environment": "", "setenv": "", "set-hook": "", "refresh-client": "", "clear-history": "", "pipe-pane": "", "list-keys": "", "list-commands": "", "wait-for": "", "respawn-pane": "", "set-buffer": "", "paste-buffer": "", "switch-client": "", "choose-tree": ""}

func tmux(c *call) int {
	global, args := c.leadingOptions("cfLST")
	if has(global, "V") {
		c.printf("tmux 3.4\n")
		return 0
	}
	for _, arg := range c.args[1:] {
		if !strings.HasPrefix(arg, "-") {
			break
		}
		if at := strings.IndexFunc(arg[1:], func(r rune) bool { return !strings.ContainsRune("2CDlNuVvcfLST", r) }); at >= 0 && !strings.HasPrefix(arg, "--") && !strings.ContainsAny(arg[1:1+at], "cfLST") {
			c.printfErr("tmux: unknown option -- %c\nusage: tmux [-2CDlNuVv] [-c shell-command] [-f file] [-L socket-name]\n            [-S socket-path] [-T features] [command [flags]]\n", arg[1+at])
			return 1
		}
	}
	var commands [][]string
	one := []string{}
	for _, arg := range args {
		if arg == ";" || arg == `\;` {
			commands, one = append(commands, one), []string{}
			continue
		}
		one = append(one, arg)
	}
	status := 0
	for _, command := range append(commands, one) {
		if status = c.tmuxDo(command); status != 0 {
			break
		}
	}
	return status
}

func (c *call) tmuxDo(command []string) int {
	if len(command) == 0 {
		command = []string{"new-session"}
	}
	name, known := tmuxCommands[command[0]]
	if !known {
		found := map[string]bool{}
		for short, full := range tmuxCommands {
			if strings.HasPrefix(short, command[0]) && short != "" {
				found[cmpOr(full, short)] = true
				name = full
			}
		}
		if command[0] == "a" || command[0] == "at" {
			found, name = map[string]bool{"attach-session": true}, "attach-session"
		}
		switch {
		case len(found) > 1:
			c.printfErr("ambiguous command: %s\n", command[0])
			return 1
		case len(found) == 0:
			c.printfErr("unknown command: %s\n", command[0])
			return 1
		}
	}
	sessions := c.muxes("tmux")
	socket := "/tmp/tmux-" + itoa(c.user.UID) + "/default"
	if len(sessions) == 0 && name != "new-session" {
		if command[0] == "start-server" || command[0] == "start" {
			return 0
		}
		if !c.exists(socket[:strings.LastIndexByte(socket, '/')]) {
			c.printfErr("error connecting to %s (No such file or directory)\n", socket)
		} else if name == "attach-session" {
			c.printfErr("no sessions\n")
		} else {
			c.printfErr("no server running on %s\n", socket)
		}
		return 1
	}
	sub := &call{Shell: c.Shell, args: append([]string{"tmux"}, command[1:]...), called: "tmux"}
	values, rest := sub.leadingOptions(map[string]string{"new-session": "ceFfnstxy", "attach-session": "cfte", "send-keys": "Nct", "capture-pane": "bESt", "new-window": "cenFt", "list-panes": "Fft", "list-windows": "Fft", "list-sessions": "Ff", "display-message": "cdt"}[name] + "t")
	find := func(target string) *mux {
		target, _, _ = strings.Cut(strings.TrimPrefix(target, "="), ":")
		if target == "" {
			target, _, _ = strings.Cut(c.vars["TMUX"].Str, "/default,")
			var best *mux
			for _, m := range sessions {
				if inside := strings.Split(c.vars["TMUX"].Str, ","); len(inside) == 3 && inside[2] == itoa(m.number) {
					return m
				}
				if best == nil || m.created.After(best.created) {
					best = m
				}
			}
			return best
		}
		for _, exact := range []bool{true, false} {
			for _, m := range sessions {
				if m.name == target || !exact && strings.HasPrefix(m.name, target) {
					return m
				}
			}
		}
		if number, err := strconv.Atoi(strings.TrimPrefix(target, "%")); err == nil && strings.HasPrefix(target, "%") && number < len(sessions) {
			return sessions[number]
		}
		return nil
	}
	var m *mux
	if name != "new-session" && name != "list-sessions" && name != "kill-server" && name != "" {
		if m = find(values["t"]); m == nil {
			target, _, _ := strings.Cut(values["t"], ":")
			if name == "send-keys" || name == "capture-pane" {
				c.printfErr("can't find pane: %s\n", target)
			} else {
				c.printfErr("can't find session: %s\n", target)
			}
			return 1
		}
	}
	expand := func(m *mux, format string) string {
		pid := 0
		for _, p := range c.processes() {
			if p.ppid == m.pid && m.current != nil && p.tty == m.current.at {
				pid = p.pid
			}
		}
		m.mu.Lock()
		defer m.mu.Unlock()
		w := m.current
		if w == nil {
			w = &muxWindow{}
		}
		return strings.NewReplacer("#{session_name}", m.name, "#S", m.name, "#{session_windows}", itoa(len(m.windows)), "#{window_name}", w.name, "#W", w.name, "#{window_index}", itoa(w.number), "#I", itoa(w.number), "#{pane_index}", "0", "#P", "0", "#{pane_id}", "%"+itoa(w.number),
			"#{session_id}", "$"+itoa(m.number), "#{session_attached}", itoa(boolInt(m.client != nil)), "#{session_created}", strconv.FormatInt(m.created.Unix(), 10), "#H", c.hostname(), "#{host}", c.hostname(), "#{pid}", itoa(m.pid), "#{pane_width}", itoa(m.width), "#{pane_height}", itoa(m.height),
			"#{pane_current_command}", w.name, "#{pane_pid}", itoa(pid), "#{socket_path}", socket).Replace(format)
	}
	switch name {
	case "new-session":
		wanted := values["s"]
		if m := find(wanted); wanted != "" && m != nil && m.name == wanted {
			if has(values, "A") && c.tty != nil {
				return c.attach(m)
			}
			c.printfErr("duplicate session: %s\n", wanted)
			return 1
		}
		if !has(values, "d") {
			if c.vars["TMUX"].Str != "" {
				c.printfErr("sessions should be nested with care, unset $TMUX to force\n")
				return 1
			}
			if c.tty == nil || !c.fromTTY(c.in) {
				c.printfErr("open terminal failed: not a terminal\n")
				return 1
			}
		}
		width, height := 80, 24
		if c.tty != nil && !has(values, "d") {
			width, height = c.tty.size()
			height--
		}
		if n, err := strconv.Atoi(values["x"]); err == nil && n > 0 && n < 1000 {
			width = n
		}
		if n, err := strconv.Atoi(values["y"]); err == nil && n > 0 && n < 1000 {
			height = n
		}
		if len(rest) == 1 {
			rest = []string{"bash", "-c", rest[0]}
		}
		sh := *c.Shell
		started := &call{Shell: &sh, args: c.args, called: c.called}
		if dir := values["c"]; dir != "" && c.isDir(c.abs(dir)) {
			sh.cwd = c.abs(dir)
		}
		m := started.startMux("tmux", strings.NewReplacer(":", "_", ".", "_").Replace(wanted), c.args, rest, width, height)
		if m == nil {
			c.printfErr("create session failed: %s: Resource temporarily unavailable\n", wanted)
			return 1
		}
		if values["n"] != "" {
			m.mu.Lock()
			if m.current != nil {
				m.current.name = values["n"]
			}
			m.mu.Unlock()
		}
		if has(values, "P") {
			c.printf("%s\n", expand(m, cmpOr(values["F"], "#{session_name}:")))
		}
		if has(values, "d") {
			return 0
		}
		return c.attach(m)
	case "attach-session":
		if c.tty == nil || !c.fromTTY(c.in) {
			c.printfErr("open terminal failed: not a terminal\n")
			return 1
		}
		return c.attach(m)
	case "list-sessions":
		slices.SortFunc(sessions, func(a, b *mux) int { return strings.Compare(a.name, b.name) })
		for _, m := range sessions {
			if values["F"] != "" {
				c.printf("%s\n", expand(m, values["F"]))
				continue
			}
			m.mu.Lock()
			c.printf("%s: %d windows (created %s)%s\n", m.name, len(m.windows), m.created.UTC().Format("Mon Jan _2 15:04:05 2006"), map[bool]string{true: " (attached)"}[m.client != nil])
			m.mu.Unlock()
		}
	case "list-windows":
		for _, w := range m.windows {
			mark := map[bool]string{true: "*", false: "-"}[w == m.current]
			c.printf("%d: %s%s (1 panes) [%dx%d] [layout b25e,%dx%d,0,0,%d] @%d%s\n", w.number, w.name, mark, m.width, m.height, m.width, m.height, w.number, w.number, map[bool]string{true: " (active)"}[w == m.current])
		}
	case "list-panes":
		if values["F"] != "" {
			c.printf("%s\n", expand(m, values["F"]))
			return 0
		}
		c.printf("0: [%dx%d] [history 0/2000, 0 bytes] %%%d (active)\n", m.width, m.height, m.current.number)
	case "list-clients":
		if m.client != nil {
			c.printf("%s: %s [%dx%d xterm-256color] (attached,focused,UTF-8)\n", m.client.tty, m.name, m.width, m.height+1)
		}
	case "kill-session":
		m.stop()
		m.ended()
	case "kill-server":
		for _, m := range sessions {
			m.stop()
		}
		for _, m := range sessions {
			m.ended()
		}
	case "send-keys":
		names := map[string]string{"Enter": "\r", "C-m": "\r", "Space": " ", "Tab": "\t", "Escape": "\x1b", "BSpace": "\x7f", "Up": "\x1b[A", "Down": "\x1b[B", "Right": "\x1b[C", "Left": "\x1b[D"}
		for _, key := range rest {
			if text, ok := names[key]; ok && !has(values, "l") {
				key = text
			} else if len(key) == 3 && strings.HasPrefix(key, "C-") && !has(values, "l") {
				key = string(rune(key[2] & 31))
			}
			m.send(key)
		}
	case "capture-pane":
		m.mu.Lock()
		text := ""
		if m.current != nil {
			text = strings.TrimRight(plainText(m.current.lastLines(m.height)), "\n")
		}
		rows := m.height
		m.mu.Unlock()
		if has(values, "p") {
			lines := strings.Split(text, "\n")
			for i := range lines {
				lines[i] = strings.TrimRight(lines[i], " ")
			}
			c.printf("%s\n%s", strings.Join(lines, "\n"), strings.Repeat("\n", max(0, rows-len(lines))))
		}
	case "new-window":
		if len(rest) == 1 {
			rest = []string{"bash", "-c", rest[0]}
		}
		m.open(rest, values["n"])
		m.mu.Lock()
		m.draw()
		m.mu.Unlock()
	case "kill-window":
		m.mu.Lock()
		w := m.current
		m.mu.Unlock()
		m.kill(w)
	case "detach-client":
		m.leave("[detached (from session " + m.name + ")]")
	case "rename-session":
		if len(rest) > 0 {
			m.rename(rest[0])
		}
	case "rename-window":
		if len(rest) > 0 {
			m.mu.Lock()
			if m.current != nil {
				m.current.name = rest[0]
			}
			m.draw()
			m.mu.Unlock()
		}
	case "display-message":
		if has(values, "p") {
			c.printf("%s\n", expand(m, cmpOr(strings.Join(rest, " "), "[#S] #I:#W, current pane 0")))
		}
	case "select-window":
		_, window, _ := strings.Cut(values["t"], ":")
		n, err := strconv.Atoi(window)
		m.mu.Lock()
		defer m.mu.Unlock()
		if i := slices.IndexFunc(m.windows, func(w *muxWindow) bool { return w.number == n }); err == nil && i >= 0 {
			m.selectWindow(m.windows[i])
		}
	}
	return 0
}

// ended waits for a session that was told to stop.
func (m *mux) ended() {
	for range 100 {
		m.daemon.machine.mu.Lock()
		there := slices.Contains(m.daemon.sessions, m)
		m.daemon.machine.mu.Unlock()
		if !there {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
}

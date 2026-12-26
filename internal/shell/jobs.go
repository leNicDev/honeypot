package shell

import (
	"context"
	"fmt"
	"io"
	"maps"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"mvdan.cc/sh/v3/expand"
	"mvdan.cc/sh/v3/syntax"
)

const (
	maxJobs    = 40 // running at once in a session
	maxPending = 20 // signals
)

// proc is the process of a shell or subshell. Signals reach it from other
// goroutines.
type proc struct {
	pid         int
	signal      atomic.Int32 // what killed it
	cancel      context.CancelFunc
	base        context.Context
	interactive atomic.Bool
	kept        []func() // closes what exec has opened

	mu      sync.Mutex
	traps   map[string]string // by signal name, or EXIT, ERR and so on
	pending []string
	wake    chan struct{} // closed when a trap is due
}

func (p *proc) begin(ctx context.Context) context.Context {
	p.base, p.cancel = context.WithCancel(ctx)
	return p.base
}

func (p *proc) trap(name string) (command string, ok bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	command, ok = p.traps[name]
	return command, ok
}

func (p *proc) hasTraps() bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	return len(p.traps) > 0
}

func (p *proc) setTrap(name, command string, on bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if !on {
		delete(p.traps, name)
		return
	}
	if p.traps == nil {
		p.traps = map[string]string{}
	}
	if len(command) < maxValue {
		p.traps[name] = command
	}
}

// ignored returns the traps that child processes inherit.
func (p *proc) ignored() map[string]string {
	p.mu.Lock()
	defer p.mu.Unlock()
	traps := maps.Clone(p.traps)
	maps.DeleteFunc(traps, func(_, command string) bool { return command != "" })
	return traps
}

// woken returns a channel that is closed once a trap is due.
func (p *proc) woken() <-chan struct{} {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.wake == nil {
		p.wake = make(chan struct{})
		if len(p.pending) > 0 {
			close(p.wake)
		}
	}
	return p.wake
}

func (p *proc) next() (string, bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if len(p.pending) == 0 {
		return "", false
	}
	name := p.pending[0]
	if p.pending = p.pending[1:]; len(p.pending) == 0 {
		p.wake = nil
	}
	return p.traps[name], true
}

// deliver sends a signal to a shell.
func (sh *Shell) deliver(signal int) {
	p := sh.proc
	p.mu.Lock()
	defer p.mu.Unlock()
	name := signalName(signal)
	if command, ok := p.traps[name]; ok && signal != 9 && signal != 19 {
		if command != "" && len(p.pending) < maxPending {
			if p.pending = append(p.pending, name); p.wake != nil && len(p.pending) == 1 {
				close(p.wake)
			}
		}
		return
	}
	switch {
	case harmless(signal):
	case p.interactive.Load() && (signal == 15 || signal == 2 || signal == 3):
	default:
		p.signal.CompareAndSwap(0, int32(signal))
		p.cancel()
	}
}

// harmless reports whether a signal does nothing by default, or only stops a
// process.
func harmless(signal int) bool {
	switch signal {
	case 0, 17, 18, 19, 20, 21, 22, 23, 28:
		return true
	}
	return false
}

// killable makes a signal end the program that runs with the returned context.
func (sh *Shell) killable(pid int, signal *atomic.Int32) (context.Context, func()) {
	ctx, cancel := context.WithCancel(sh.ctx)
	previous, replaced := sh.stoppers.Load(pid)
	sh.stoppers.Store(pid, func(n int) {
		if !harmless(n) && !sh.proc.ignores(n) {
			signal.CompareAndSwap(0, int32(n))
			cancel()
		}
	})
	return ctx, func() {
		cancel()
		if replaced {
			sh.stoppers.Store(pid, previous)
		} else {
			sh.stoppers.Delete(pid)
		}
	}
}

// runTraps runs the commands for signals that have arrived.
func (sh *Shell) runTraps() {
	for {
		command, ok := sh.proc.next()
		if !ok {
			return
		}
		status := sh.status
		sh.runTrap(command, false, "")
		if sh.flow != flowNone {
			return
		}
		sh.status = status
	}
}

// runTrap runs the commands of a trap. Those for DEBUG and the like count lines
// from the command during which they run.
func (sh *Shell) runTrap(command string, during bool, running string) {
	if command == "" || sh.trapping > 3 {
		return
	}
	if sh.trapping++; sh.trapping == 1 {
		if running == "" && sh.statement != nil {
			running = sh.commandText(sh.statement)
		}
		sh.trapped = running
	}
	statement := sh.statement
	defer func() { sh.trapping, sh.statement = sh.trapping-1, statement }()
	line, text, command0, base := sh.line, sh.text, sh.command0, sh.lineBase
	sh.lineBase = 0
	if during {
		sh.lineBase = max(line, 1) - 1
	}
	sh.runScript(command)
	sh.line, sh.text, sh.command0, sh.lineBase = line, text, command0, base
}

// finish runs the trap for the end of a shell process.
func (sh *Shell) finish() {
	command, ok := sh.proc.trap("EXIT")
	if !ok || sh.proc.signal.Load() != 0 && sh.ctx.Err() != nil {
		return
	}
	sh.proc.setTrap("EXIT", "", false)
	flow, status := sh.flow, sh.status
	sh.flow = flowNone
	if sh.runTrap(command, false, ""); sh.flow == flowExit {
		return // with the status of the trap
	}
	sh.flow, sh.status = flow, status
}

// fork starts a subshell: a process that continues like this one.
func (sh *Shell) fork(ctx context.Context) (sub *Shell, done func()) {
	sub = sh.subshell()
	pid := sh.Host.nextPID()
	sub.proc = &proc{pid: pid, traps: sh.proc.ignored()}
	sub.ctx = sub.proc.begin(ctx)
	sub.self, sub.jobs, sub.interactive = pid, &jobTable{}, false
	sub.subshells++
	p := sh.newProcess(pid, "/usr/bin/bash", sh.args0)
	p.vsz, p.rss = 8648, 2176
	sh.add(p)
	sh.stoppers.Store(pid, sub.deliver)
	return sub, func() {
		sub.finish()
		sub.proc.closeKept()
		sub.proc.cancel()
		sh.stoppers.Delete(pid)
		sh.remove(pid)
	}
}

// root is what all shells of one command line or login have in common.
type root struct {
	out, err io.Writer
	ctx      context.Context // until everything it runs has to end
	lost     <-chan struct{} // closed with the connection
	stop     context.CancelFunc
	running  sync.WaitGroup
	closers  []func() // of the input of coprocesses
	count    atomic.Int32
	crash    atomic.Pointer[any]

	mu      sync.Mutex
	holding []*job // which have the output open
}

type job struct {
	id, pid int
	command string
	depth   int
	done    chan struct{}
	free    chan struct{} // closed when it no longer needs the output
	once    sync.Once
	status  int // valid when done, like signal
	signal  int
	stopped atomic.Bool // with Ctrl-Z
	halted  atomic.Bool // with a signal
	resume  *syntax.Stmt
	told    bool
	in, out *pipe // of a coprocess
}

func (j *job) release() { j.once.Do(func() { close(j.free) }) }

func (j *job) finished() bool {
	select {
	case <-j.done:
		return true
	default:
		return false
	}
}

// jobTable lists the background jobs of one shell.
type jobTable struct {
	mu   sync.Mutex
	list []*job
}

func (t *jobTable) add(j *job) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.list = slices.DeleteFunc(t.list, func(old *job) bool { return old.told && old.finished() && len(t.list) > maxJobs })
	j.id = 1
	for _, old := range t.list {
		if !(old.told && old.finished()) {
			j.id = max(j.id, old.id+1)
		}
	}
	t.list = append(t.list, j)
}

// active returns the jobs that have not been reported as done.
func (t *jobTable) active() []*job {
	t.mu.Lock()
	defer t.mu.Unlock()
	var list []*job
	for _, j := range t.list {
		if !j.told {
			list = append(list, j)
		}
	}
	return list
}

func (t *jobTable) byPID(pid int) *job {
	t.mu.Lock()
	defer t.mu.Unlock()
	for _, j := range t.list {
		if j.pid == pid {
			return j
		}
	}
	return nil
}

func (t *jobTable) remove(j *job) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.list = slices.DeleteFunc(t.list, func(old *job) bool { return old == j })
}

// find looks up a job such as %1, %+ or %name.
func (t *jobTable) find(spec string) *job {
	active := t.active()
	if len(active) == 0 {
		return nil
	}
	name := strings.TrimPrefix(spec, "%")
	switch name {
	case "", "+", "%":
		return active[len(active)-1]
	case "-":
		return active[max(0, len(active)-2)]
	}
	n, err := strconv.Atoi(name)
	for _, j := range active {
		if err == nil && j.id == n || err != nil && (strings.HasPrefix(j.command, name) || strings.HasPrefix(name, "?") && strings.Contains(j.command, name[1:])) {
			return j
		}
	}
	return nil
}

// wait waits for all jobs.
func (t *jobTable) wait(sh *Shell) {
	for _, j := range t.active() {
		sh.work.waiting(func() {
			select {
			case <-j.done:
			case <-j.free:
			case <-sh.ctx.Done():
			}
		})
	}
}

func coprocName(cmd *syntax.CoprocClause) string {
	if cmd.Name != nil {
		return cmd.Name.Lit()
	}
	return "COPROC"
}

// startJob runs a statement in the background.
func (sh *Shell) startJob(st *syntax.Stmt) {
	foreground := *st
	foreground.Background = false
	command := sh.commandText(&foreground)
	if j := sh.launchJob(&foreground, command, nullDevice{}, nil); j != nil {
		sh.lastJob = j.pid
		sh.letStart(&foreground, j)
		if sh.interactive {
			fmt.Fprintf(sh.err, "[%d] %d\n", j.id, j.pid)
		}
		sh.status = 0
	}
	sh.tolerated = true
}

// letStart gives a program in the background the moment it needs to replace
// the shell that starts it, as ps right after it would show that.
func (sh *Shell) letStart(st *syntax.Stmt, j *job) {
	call, ok := st.Cmd.(*syntax.CallExpr)
	if !ok || len(call.Args) == 0 {
		return
	}
	name := call.Args[0].Lit()
	if sh.funcs[name] != nil || builtins[name] != nil || name == "" {
		return
	}
	if file, _, _ := sh.lookup(name); file == "" {
		return
	}
	command := func() string {
		sh.state.mu.Lock()
		defer sh.state.mu.Unlock()
		for _, p := range slices.Backward(sh.state.running) {
			if p.pid == j.pid {
				return p.command
			}
		}
		return ""
	}
	shell := command()
	for range 100 {
		select {
		case <-j.done:
			return
		case <-time.After(200 * time.Microsecond):
		}
		if command() != shell {
			return
		}
	}
}

// stopJob notes a command that Ctrl-Z has stopped. Continuing it starts it
// again.
func (sh *Shell) stopJob(st *syntax.Stmt) {
	j := &job{pid: sh.Host.nextPID(), command: sh.commandText(st), done: make(chan struct{}), free: make(chan struct{}), resume: st}
	close(j.done)
	j.release()
	j.stopped.Store(true)
	sh.jobs.add(j)
	p := sh.newProcess(j.pid, "", strings.Fields(j.command))
	if len(p.args) > 0 {
		if file, status, _ := sh.lookup(p.args[0]); status == 0 {
			p.file = file
		}
	}
	p.stat = "T"
	sh.add(p)
	sh.stoppers.Store(j.pid, func(signal int) {
		if !harmless(signal) && sh.remove(j.pid) {
			j.signal = signal
			j.stopped.Store(false)
		}
	})
	fmt.Fprintf(sh.err, "\n%s", sh.jobs.line(j, false))
}

func (sh *Shell) forgetJob(j *job) {
	sh.jobs.remove(j)
	sh.stoppers.Delete(j.pid)
	sh.remove(j.pid)
}

func (sh *Shell) launchJob(st *syntax.Stmt, command string, in io.Reader, prepare func(sub *Shell, j *job)) *job {
	if sh.root.count.Add(1) > maxJobs {
		sh.root.count.Add(-1)
		sh.errorf("fork: retry: Resource temporarily unavailable")
		sh.wait(time.Second)
		sh.status, sh.flow = 254, flowExit
		return nil
	}
	sub, done := sh.fork(sh.root.ctx)
	j := &job{pid: sub.proc.pid, command: command, done: make(chan struct{}), free: make(chan struct{}), depth: sub.depth + 1}
	sub.job, sub.in, sub.work = j, in, newThrottle(&sh.usage)
	if prepare != nil {
		prepare(sub, j)
	}
	if sub.subst > 0 || sub.out != sh.root.out && sub.err != sh.root.err {
		// Someone else waits for the output.
		if sub.out != sh.root.out && sub.err != sh.root.err && sub.err != sh.root.out {
			j.release()
		}
	}
	sh.jobs.add(j)
	sh.root.mu.Lock()
	sh.root.holding = append(sh.root.holding, j)
	sh.root.mu.Unlock()
	sh.usage.running.Add(1)
	sh.root.running.Go(func() {
		defer sh.root.count.Add(-1)
		defer sh.usage.running.Add(-1)
		defer close(j.done)
		defer j.release()
		defer func() {
			if crash := recover(); crash != nil { // must not stop the sensor
				sh.root.crash.CompareAndSwap(nil, &crash)
			}
		}()
		defer done()
		sub.lastStmts([]*syntax.Stmt{st})
		j.status, j.signal = sub.status, int(sub.proc.signal.Load())
		sub.alive() // pays for what it did
	})
	return j
}

// close ends a command line or login: it waits for jobs that still have the
// output open, as sshd does, and leaves the others running as far as anyone
// can tell.
func (sh *Shell) close() {
	sh.finish()
	r := sh.root
	for _, f := range r.closers {
		f()
	}
	sh.proc.closeKept()
	if sh.tty == nil {
		for {
			r.mu.Lock()
			var j *job
			if len(r.holding) > 0 {
				j, r.holding = r.holding[0], r.holding[1:]
			}
			r.mu.Unlock()
			if j == nil {
				break
			}
			sh.work.waiting(func() {
				select {
				case <-j.done:
				case <-j.free:
				case <-r.lost:
				}
			})
		}
	}
	if sh.linger() {
		return
	}
	left := sh.descendants(sh.pid)
	r.stop()
	r.running.Wait()
	for _, p := range left {
		sh.orphan(p)
	}
	if crash := r.crash.Load(); crash != nil {
		panic(*crash)
	}
}

// descendants returns the processes that a shell has started.
func (sh *Shell) descendants(pid int) []process {
	family := map[int]bool{pid: true}
	var found []process
	sh.state.mu.Lock()
	defer sh.state.mu.Unlock()
	for changed := true; changed; {
		changed = false
		for _, p := range sh.state.running {
			if family[p.ppid] && !family[p.pid] {
				family[p.pid] = true
				found = append(found, p)
				changed = true
			}
		}
	}
	return found
}

// orphan keeps showing a process whose shell has ended.
func (sh *Shell) orphan(p process) {
	if len(p.args) > 1 && p.args[0] == "sleep" {
		n, err := strconv.ParseFloat(strings.TrimSuffix(p.args[1], "s"), 64)
		if err == nil {
			p.until = p.started.Add(time.Duration(min(n, 1e8) * float64(time.Second)))
		}
	}
	if !slices.ContainsFunc(sh.processes(), func(q process) bool { return q.pid == p.ppid }) {
		p.ppid = 1
	}
	p.tty, p.stat = "", strings.TrimSuffix(strings.Replace(p.stat, "R", "S", 1), "+")
	sh.add(p)
}

// coprocess runs a command whose input and output are pipes to the shell.
func (sh *Shell) coprocess(cmd *syntax.CoprocClause) {
	name := "COPROC"
	if cmd.Name != nil {
		name, _ = sh.literal(cmd.Name)
	}
	in, out := newPipe(), newPipe()
	work := newThrottle(&sh.usage)
	j := sh.launchJob(cmd.Stmt, "coproc "+coprocName(cmd)+" "+sh.commandText(cmd.Stmt), &pipeReader{in, work, nil}, func(sub *Shell, _ *job) {
		sub.out, sub.fds, sub.work = &pipeWriter{out, work, nil}, nil, work
	})
	if j == nil {
		return
	}
	go func() {
		<-j.done
		in.close(&in.broken)
		out.close(&out.finished)
	}()
	end := func() { in.close(&in.finished) } // with the shell
	context.AfterFunc(sh.proc.base, end)
	if sh.subshells == 0 {
		sh.root.closers = append(sh.root.closers, end)
	}
	reading, writing := 63, 60
	for {
		if _, used := sh.fds[reading]; !used {
			break
		}
		reading, writing = reading-1, writing-1
	}
	sh.setFD(reading, descriptor{in: &pipeReader{out, sh.work, nil}})
	sh.setFD(writing, descriptor{out: &pipeWriter{in, sh.work, nil}})
	sh.keepRedirs = true
	sh.setList(name, []string{itoa(reading), itoa(writing)})
	sh.setString(name+"_PID", itoa(j.pid))
	sh.lastJob, sh.status = j.pid, 0
}

// procSubst runs the command of <(...) or >(...) and returns a name for the
// other end.
func (sh *Shell) procSubst(ps *syntax.ProcSubst) (string, error) {
	p := newPipe()
	work := newThrottle(&sh.usage)
	st := &syntax.Stmt{Cmd: &syntax.Block{Stmts: ps.Stmts}}
	if len(ps.Stmts) == 1 {
		st = ps.Stmts[0]
	}
	var in io.Reader = strings.NewReader("")
	reading := ps.Op == syntax.CmdOut
	if reading {
		in = &pipeReader{p, work, nil}
	}
	jobs := sh.jobs
	sh.jobs = &jobTable{} // not one that "jobs" shows
	j := sh.launchJob(st, "", in, func(sub *Shell, _ *job) {
		if !reading {
			sub.out = &pipeWriter{p, work, nil}
		}
		sub.work = work
	})
	sh.jobs = jobs
	if j == nil {
		return "", fmt.Errorf("fork: Resource temporarily unavailable")
	}
	fd := 63
	for {
		if _, used := sh.fds[fd]; !used {
			break
		}
		fd--
	}
	if reading {
		go func() {
			<-j.done
			p.close(&p.broken)
		}()
		sh.setFD(fd, descriptor{out: &pipeWriter{p, sh.work, nil}})
		sh.ends = append(sh.ends, func() {
			p.close(&p.finished)
			sh.work.waiting(func() {
				select {
				case <-j.done:
				case <-sh.ctx.Done():
				}
			})
		})
	} else {
		go func() {
			<-j.done
			p.close(&p.finished)
		}()
		sh.setFD(fd, descriptor{in: &pipeReader{p, sh.work, nil}})
		sh.ends = append(sh.ends, func() { p.close(&p.broken) })
	}
	return "/dev/fd/" + itoa(fd), nil
}

// endSubsts closes the pipes of <(...) once the command that uses them ends.
func (sh *Shell) endSubsts(ends []func()) {
	for _, end := range sh.ends[len(ends):] {
		end()
	}
	sh.ends = ends
}

// Builtins for jobs and signals.

var signalNames = strings.Fields("HUP INT QUIT ILL TRAP ABRT BUS FPE KILL USR1 SEGV USR2 PIPE ALRM TERM STKFLT CHLD CONT STOP TSTP TTIN TTOU URG XCPU XFSZ VTALRM PROF WINCH IO PWR SYS")

var signalTexts = map[int]string{1: "Hangup", 2: "Interrupt", 3: "Quit", 4: "Illegal instruction", 5: "Trace/breakpoint trap", 6: "Aborted", 7: "Bus error", 8: "Floating point exception", 9: "Killed",
	10: "User defined signal 1", 11: "Segmentation fault", 12: "User defined signal 2", 14: "Alarm clock", 15: "Terminated", 16: "Stack fault", 24: "CPU time limit exceeded", 25: "File size limit exceeded",
	26: "Virtual timer expired", 27: "Profiling timer expired", 29: "I/O possible", 30: "Power failure", 31: "Bad system call"}

func signalName(n int) string {
	if n >= 1 && n <= len(signalNames) {
		return signalNames[n-1]
	}
	if n >= 34 && n <= 64 {
		if n <= 49 {
			return "RTMIN" + map[bool]string{true: "+" + itoa(n-34)}[n > 34]
		}
		return "RTMAX" + map[bool]string{true: "-" + itoa(64-n)}[n < 64]
	}
	return itoa(n)
}

// signalNumber understands 9, KILL and SIGKILL.
// SignalName returns the name of a signal without "SIG".
func SignalName(n int) string { return strings.TrimPrefix(signalName(n), "SIG") }

// AgentSocket makes up where the server listens for a forwarded SSH agent.
func AgentSocket() string {
	const letters = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
	name := make([]byte, 10)
	for i := range name {
		name[i] = letters[randomInt(len(letters))]
	}
	return "/tmp/ssh-" + string(name) + "/agent." + itoa(1000+randomInt(30000))
}

func signalNumber(s string) (int, bool) {
	if n, err := strconv.Atoi(s); err == nil {
		return n, n >= 0 && n <= 64
	}
	name := strings.TrimPrefix(strings.ToUpper(s), "SIG")
	if name == "EXIT" {
		return 0, true
	}
	for n := 1; n <= 64; n++ {
		if signalName(n) == name {
			return n, true
		}
	}
	return 0, false
}

func signalTable() string {
	var b strings.Builder
	column := 0
	for n := 1; n <= 64; n++ {
		if n == 32 || n == 33 {
			continue
		}
		column++
		fmt.Fprintf(&b, "%2d) SIG%s", n, signalName(n))
		if column%5 == 0 || n == 64 {
			b.WriteByte('\n')
		} else {
			b.WriteByte('\t')
		}
	}
	return b.String()
}

func trapCommand(c *call) int {
	args := c.args[1:]
	show := func(names []string) {
		for _, name := range names {
			if command, ok := c.proc.trap(name); ok {
				full := name
				if _, isSignal := signalNumber(name); isSignal && name != "EXIT" {
					full = "SIG" + name
				}
				c.printf("trap -- %s %s\n", quoteAlways(command), full)
			}
		}
	}
	all := append(append([]string{"EXIT"}, signalNames...), "DEBUG", "ERR", "RETURN")
	if len(args) > 0 && args[0] == "-l" {
		c.printf("%s", signalTable())
		return 0
	}
	if len(args) == 0 {
		show(all)
		return 0
	}
	if args[0] == "-p" {
		names := all
		if len(args) > 1 {
			names = nil
			for _, name := range args[1:] {
				names = append(names, trapName(name))
			}
		}
		show(names)
		return 0
	}
	if args[0] == "--" {
		args = args[1:]
	}
	if len(args) == 0 {
		return 0
	}
	command := args[0]
	names := args[1:]
	if len(names) == 0 {
		if _, ok := signalNumber(command); !ok {
			c.errorf("trap: usage: trap [-lp] [[arg] signal_spec ...]")
			return 2
		}
		names, command = args, "-"
	} else if n, err := strconv.Atoi(command); err == nil && n >= 0 && n <= 64 {
		names, command = args, "-"
	}
	status := 0
	for _, arg := range names {
		name := trapName(arg)
		if name == "" {
			c.errorf("trap: %s: invalid signal specification", arg)
			status = 1
			continue
		}
		c.proc.setTrap(name, command, command != "-")
		if name == "ERR" || name == "DEBUG" || name == "RETURN" {
			scopes := map[string]int{name: len(c.scopes)}
			for other, depth := range c.trapScopes { // a subshell has the same map
				if other != name {
					scopes[other] = depth
				}
			}
			c.trapScopes = scopes
		}
	}
	return status
}

// trapName normalises what trap accepts, or returns nothing.
func trapName(s string) string {
	switch name := strings.ToUpper(s); name {
	case "EXIT", "ERR", "DEBUG", "RETURN":
		return name
	}
	n, ok := signalNumber(s)
	switch {
	case !ok:
		return ""
	case n == 0:
		return "EXIT"
	}
	return signalName(n)
}

func killCommand(c *call) int {
	builtin := c.file == ""
	complain := func(format string, args ...any) {
		if builtin {
			c.errorf("kill: "+format, args...)
		} else {
			fmt.Fprintf(c.err, "kill: "+format+"\n", args...)
		}
	}
	usage := func() int {
		if builtin {
			c.printfErr("kill: usage: kill [-s sigspec | -n signum | -sigspec] pid | jobspec ... or kill -l [sigspec]\n")
			return 2
		}
		c.printfErr("\nUsage:\n kill [options] <pid> [...]\n\nOptions:\n <pid> [...]            send signal to every <pid> listed\n -<signal>, -s, --signal <signal>\n                        specify the <signal> to be sent\n -q, --queue <value>    integer value to be sent with the signal\n -l, --list=[<signal>]  list all signal names, or convert one to a name\n -L, --table            list all signal names in a nice table\n\n -h, --help     display this help and exit\n -V, --version  output version information and exit\n\nFor more details see kill(1).\n")
		return 1
	}
	args := c.args[1:]
	signal, given := 15, false
	for len(args) > 0 && len(args[0]) > 1 && args[0][0] == '-' && !given {
		arg := args[0]
		args = args[1:]
		value := arg[1:]
		switch {
		case arg == "--":
			given = true
			continue
		case arg == "-l" || arg == "-L" || arg == "--list" || arg == "--table":
			if len(args) == 0 {
				if builtin {
					c.printf("%s", signalTable())
				} else {
					c.printf("%s\n", strings.Join(signalNames, " "))
				}
				return 0
			}
			status := 0
			for _, arg := range args {
				n, ok := signalNumber(arg)
				if number, err := strconv.Atoi(arg); err == nil {
					n, ok = number%128, true
					if n < 1 || n > 64 {
						ok = false
					}
					if ok {
						c.printf("%s\n", signalName(n))
						continue
					}
				}
				if !ok {
					complain("%s: invalid signal specification", arg)
					status = 1
					continue
				}
				c.printf("%d\n", n)
			}
			return status
		case arg == "-s" || arg == "-n" || arg == "--signal":
			if len(args) == 0 {
				complain("%s: option requires an argument", arg)
				return 1
			}
			value, args = args[0], args[1:]
		}
		n, ok := signalNumber(value)
		if !ok {
			complain("%s: invalid signal specification", value)
			return 1
		}
		signal, given = n, true
	}
	if len(args) > 0 && args[0] == "--" {
		args = args[1:]
	}
	if len(args) == 0 {
		return usage()
	}
	status := 1
	for _, arg := range args {
		var targets []int
		if strings.HasPrefix(arg, "%") {
			j := c.jobs.find(arg)
			if j == nil {
				complain("%s: no such job", arg)
				continue
			}
			targets = []int{j.pid}
			for _, p := range c.descendants(j.pid) {
				targets = append(targets, p.pid)
			}
		} else {
			pid, err := strconv.Atoi(arg)
			if err != nil {
				if builtin {
					complain("%s: arguments must be process or job IDs", arg)
				} else {
					complain("failed to parse argument: '%s'", arg)
				}
				continue
			}
			targets = []int{pid}
			if pid < 0 {
				targets = c.group(-pid)
			}
			if len(targets) == 0 {
				targets = []int{pid}
			}
		}
		if c.sendSignal(targets, signal, func(pid int, err error) {
			if builtin {
				complain("(%d) - %s", pid, err)
			} else {
				complain("(%d): %s", pid, err)
			}
		}) {
			status = 0
		}
	}
	if status == 0 {
		c.runTraps()
	}
	return status
}

func (c *call) printfErr(format string, args ...any) { fmt.Fprintf(c.err, format, args...) }

// group returns the members of a process group, for a negative PID.
func (c *call) group(leader int) []int {
	var pids []int
	if leader == 1 { // everything
		for _, p := range c.processes() {
			if p.pid != 1 && !p.kernel() && p.pid != c.self && c.mayKill(p) {
				pids = append(pids, p.pid)
			}
		}
		return pids
	}
	for _, p := range c.processes() {
		if p.pid == leader {
			pids = append(pids, p.pid)
		}
	}
	for _, p := range c.descendants(leader) {
		pids = append(pids, p.pid)
	}
	return pids
}

func waitCommand(c *call) int {
	args := c.args[1:]
	next := false
	variable := ""
	for len(args) > 0 && strings.HasPrefix(args[0], "-") {
		next = next || strings.Contains(args[0], "n")
		if strings.HasSuffix(args[0], "p") && len(args) > 1 {
			variable, args = args[1], args[1:]
		}
		args = args[1:]
	}
	waitFor := func(j *job) (int, bool) {
		woken := c.proc.woken()
		interrupted := false
		c.work.waiting(func() {
			select {
			case <-j.done:
			case <-c.ctx.Done():
				interrupted = true
			case <-woken:
				interrupted = true
			}
		})
		if interrupted {
			return 130, false
		}
		j.told = !c.interactive || j.told
		if j.signal != 0 {
			if j.signal != 15 && j.signal != 2 && !c.interactive {
				c.errorf("%5d %-23s %s", j.pid, signalTexts[j.signal], j.command)
			}
			return 128 + j.signal, true
		}
		return j.status, true
	}
	if next {
		active := c.jobs.active()
		if len(active) == 0 {
			return 127
		}
		for {
			for _, j := range active {
				if j.finished() {
					status, _ := waitFor(j)
					j.told = true
					if variable != "" {
						c.setString(variable, itoa(j.pid))
					}
					return status
				}
			}
			if c.wait(10 * time.Millisecond); c.ctx.Err() != nil {
				return 130
			}
		}
	}
	if len(args) == 0 {
		for _, j := range c.jobs.active() {
			if j.stopped.Load() {
				continue
			}
			if status, ok := waitFor(j); !ok {
				if c.ctx.Err() == nil {
					name := c.proc.first()
					c.runTraps()
					n, _ := signalNumber(name)
					return 128 + n
				}
				return status
			}
		}
		return 0
	}
	status := 0
	for _, arg := range args {
		var j *job
		if strings.HasPrefix(arg, "%") {
			if j = c.jobs.find(arg); j == nil {
				c.errorf("wait: %s: no such job", arg)
				status = 127
				continue
			}
		} else {
			pid, err := strconv.Atoi(arg)
			if err != nil {
				c.errorf("wait: `%s': not a pid or valid job spec", arg)
				status = 1
				continue
			}
			if j = c.jobs.byPID(pid); j == nil {
				c.errorf("wait: pid %d is not a child of this shell", pid)
				status = 127
				continue
			}
		}
		status, _ = waitFor(j)
	}
	return status
}

func (p *proc) first() string {
	p.mu.Lock()
	defer p.mu.Unlock()
	if len(p.pending) == 0 {
		return ""
	}
	return p.pending[0]
}

// line describes a job the way jobs does.
func (t *jobTable) line(j *job, pids bool) string {
	active := t.active()
	mark := " "
	if n := len(active); n > 0 && active[n-1] == j {
		mark = "+"
	} else if n > 1 && active[n-2] == j {
		mark = "-"
	}
	state, end := "Running", " &"
	switch {
	case j.stopped.Load():
		state, end = "Stopped", ""
	case j.halted.Load() && !j.finished():
		state, end = "Stopped", ""
	case !j.finished():
	case j.signal != 0:
		state, end = signalTexts[j.signal], ""
	case j.status != 0:
		state, end = "Exit "+itoa(j.status), ""
	default:
		state, end = "Done", ""
	}
	pid := ""
	if pids {
		pid = itoa(j.pid) + " "
	}
	return fmt.Sprintf("[%d]%s  %s%-23s %s%s\n", j.id, mark, pid, state, j.command, end)
}

// report prints the jobs that have ended, before a prompt or by "jobs".
func (sh *Shell) report(w io.Writer) {
	for _, j := range sh.jobs.active() {
		if j.finished() && !j.stopped.Load() {
			io.WriteString(w, sh.jobs.line(j, false))
			j.told = true
		}
	}
}

func jobsCommand(c *call) int {
	pids, only, specs := false, false, []string{}
	for _, arg := range c.args[1:] {
		if strings.HasPrefix(arg, "-") {
			pids = pids || strings.Contains(arg, "l")
			only = only || strings.Contains(arg, "p")
			continue
		}
		specs = append(specs, arg)
	}
	list := c.jobs.active()
	if len(specs) > 0 {
		list = nil
		for _, spec := range specs {
			j := c.jobs.find(spec)
			if j == nil {
				c.errorf("jobs: %s: no such job", spec)
				return 1
			}
			list = append(list, j)
		}
	}
	for _, j := range list {
		j.told = j.told || !only && !c.interactive && j.finished() && !j.stopped.Load()
	}
	for _, j := range list {
		if only {
			c.printf("%d\n", j.pid)
			continue
		}
		if j.told {
			continue
		}
		io.WriteString(c.out, c.jobs.line(j, pids))
		if j.finished() && !j.stopped.Load() {
			j.told = true
		}
	}
	return 0
}

func disown(c *call) int {
	if len(c.args) > 1 && strings.HasPrefix(c.args[1], "-") {
		if strings.Contains(c.args[1], "a") {
			for _, j := range c.jobs.active() {
				c.jobs.remove(j)
			}
			return 0
		}
		c.args = slices.Delete(slices.Clone(c.args), 1, 2)
	}
	specs := c.args[1:]
	if len(specs) == 0 {
		specs = []string{"%+"}
	}
	for _, spec := range specs {
		j := c.jobs.find(spec)
		if pid, err := strconv.Atoi(spec); err == nil {
			j = c.jobs.byPID(pid)
		}
		if j == nil {
			name := spec
			if spec == "%+" {
				name = "current"
			}
			c.errorf("disown: %s: no such job", name)
			return 1
		}
		c.jobs.remove(j)
	}
	return 0
}

// foreground is fg and bg.
func foreground(c *call) int {
	if !c.interactive {
		c.errorf("%s: no job control", c.args[0])
		return 1
	}
	spec, name := "%+", "current"
	if len(c.args) > 1 {
		spec, name = c.args[1], c.args[1]
	}
	j := c.jobs.find(spec)
	if j == nil {
		c.errorf("%s: %s: no such job", c.args[0], name)
		return 1
	}
	if c.args[0] == "bg" {
		if j.halted.Load() {
			c.printf("[%d]+ %s &\n", j.id, j.command)
			c.sendSignal([]int{j.pid}, 18, func(int, error) {})
			return 0
		}
		if !j.stopped.Load() {
			c.errorf("bg: job %d already in background", j.id)
			return 0
		}
		c.printf("[%d]+ %s &\n", j.id, j.command)
		c.forgetJob(j)
		if started := c.launchJob(j.resume, j.command, nullDevice{}, nil); started != nil {
			c.lastJob = started.pid
		}
		return 0
	}
	c.printf("%s\n", j.command)
	if j.stopped.Load() {
		c.forgetJob(j)
		c.stmt(j.resume)
		return c.status
	}
	if j.halted.Load() {
		c.sendSignal([]int{j.pid}, 18, func(int, error) {})
	}
	j.told = true
	interrupted := false
	c.work.waiting(func() {
		select {
		case <-j.done:
		case <-c.ctx.Done():
			interrupted = true
		}
	})
	if interrupted {
		c.sendSignal(append(c.group(j.pid), j.pid), 2, func(int, error) {})
		return 130
	}
	return j.status
}

// Options of the shell.

type shellOption struct {
	flag byte
	name string
}

var shellOptions = []shellOption{
	{'a', "allexport"}, {'B', "braceexpand"}, {0, "emacs"}, {'e', "errexit"}, {'E', "errtrace"}, {'T', "functrace"}, {'h', "hashall"}, {'H', "histexpand"}, {0, "history"}, {0, "ignoreeof"},
	{0, "interactive-comments"}, {'k', "keyword"}, {'m', "monitor"}, {'C', "noclobber"}, {'n', "noexec"}, {'f', "noglob"}, {0, "nolog"}, {'b', "notify"}, {'u', "nounset"}, {'t', "onecmd"},
	{'P', "physical"}, {0, "pipefail"}, {0, "posix"}, {'p', "privileged"}, {'v', "verbose"}, {0, "vi"}, {'x', "xtrace"},
}

func (sh *Shell) option(o shellOption) bool {
	if o.flag != 0 {
		return sh.opts[o.flag]
	}
	switch o.name {
	case "interactive-comments":
		_, changed := sh.shopts["interactive-comments"]
		return !changed || sh.shopts["interactive-comments"]
	case "emacs", "history":
		if on, changed := sh.shopts["-o "+o.name]; changed {
			return on
		}
		return sh.isInteractive()
	}
	return sh.shopts["-o "+o.name]
}

// isInteractive also holds in the subshells of an interactive shell.
func (sh *Shell) isInteractive() bool { return sh.interactive || sh.opts['i'] }

func (sh *Shell) posix() bool { return sh.shopts["-o posix"] }

func (sh *Shell) setOption(o shellOption, on bool) {
	if o.flag != 0 {
		sh.opts = maps.Clone(sh.opts)
		sh.opts[o.flag] = on
		return
	}
	sh.setShopt("-o "+o.name, on)
}

func (sh *Shell) setShopt(name string, on bool) {
	sh.shopts = maps.Clone(sh.shopts)
	if sh.shopts == nil {
		sh.shopts = map[string]bool{}
	}
	sh.shopts[name] = on
}

func (sh *Shell) flagText() string {
	if sh.dash {
		return sh.dashFlags()
	}
	text := ""
	for _, flag := range "abefhkmnptuvxBCEHPT" {
		if sh.opts[byte(flag)] {
			text += string(flag)
		}
		if flag == 'h' && sh.interactive {
			text += "i"
		}
	}
	if sh.command0 != "" {
		text += "c"
	} else if sh.fromStdin {
		text += "s"
	}
	return text
}

func (sh *Shell) optionList() string {
	var names []string
	for _, o := range shellOptions {
		if sh.option(o) {
			names = append(names, o.name)
		}
	}
	return strings.Join(names, ":")
}

// shoptDefaults is what "shopt" shows in a new shell.
var shoptDefaults = []struct {
	name string
	on   bool
}{
	{"autocd", false}, {"assoc_expand_once", false}, {"cdable_vars", false}, {"cdspell", false}, {"checkhash", false}, {"checkjobs", false}, {"checkwinsize", true}, {"cmdhist", true},
	{"compat31", false}, {"compat32", false}, {"compat40", false}, {"compat41", false}, {"compat42", false}, {"compat43", false}, {"compat44", false}, {"complete_fullquote", true},
	{"direxpand", false}, {"dirspell", false}, {"dotglob", false}, {"execfail", false}, {"expand_aliases", false}, {"extdebug", false}, {"extglob", false}, {"extquote", true}, {"failglob", false},
	{"force_fignore", true}, {"globasciiranges", true}, {"globskipdots", true}, {"globstar", false}, {"gnu_errfmt", false}, {"histappend", false}, {"histreedit", false}, {"histverify", false},
	{"hostcomplete", true}, {"huponexit", false}, {"inherit_errexit", false}, {"interactive_comments", true}, {"lastpipe", false}, {"lithist", false}, {"localvar_inherit", false},
	{"localvar_unset", false}, {"login_shell", false}, {"mailwarn", false}, {"no_empty_cmd_completion", false}, {"nocaseglob", false}, {"nocasematch", false}, {"noexpand_translation", false},
	{"nullglob", false}, {"patsub_replacement", true}, {"progcomp", true}, {"progcomp_alias", false}, {"promptvars", true}, {"restricted_shell", false}, {"shift_verbose", false},
	{"sourcepath", true}, {"varredir_close", false}, {"xpg_echo", false},
}

func (sh *Shell) shopt(name string, otherwise bool) bool {
	if on, changed := sh.shopts[name]; changed {
		return on
	}
	return otherwise
}

func (sh *Shell) shoptList() string {
	var names []string
	for _, o := range shoptDefaults {
		if sh.shopt(o.name, o.on) {
			names = append(names, o.name)
		}
	}
	return strings.Join(names, ":")
}

func shoptCommand(c *call) int {
	args := c.args[1:]
	flags := ""
	for len(args) > 0 && strings.HasPrefix(args[0], "-") {
		flags += args[0][1:]
		args = args[1:]
	}
	on := func(name string) (state, known bool) {
		if strings.Contains(flags, "o") {
			for _, o := range shellOptions {
				if o.name == name {
					return c.option(o), true
				}
			}
			return false, false
		}
		for _, o := range shoptDefaults {
			if o.name == name {
				return c.shopt(name, o.on), true
			}
		}
		return false, false
	}
	names := args
	if len(args) == 0 {
		if strings.Contains(flags, "o") {
			for _, o := range shellOptions {
				names = append(names, o.name)
			}
		} else {
			for _, o := range shoptDefaults {
				names = append(names, o.name)
			}
		}
	}
	changing := strings.ContainsAny(flags, "su")
	status := 0
	for _, name := range names {
		state, known := on(name)
		if !known {
			c.errorf("shopt: %s: invalid shell option name", name)
			status = 1
			continue
		}
		if changing && len(args) > 0 {
			want := strings.Contains(flags, "s")
			if strings.Contains(flags, "o") {
				for _, o := range shellOptions {
					if o.name == name {
						c.setOption(o, want)
					}
				}
			} else {
				c.setShopt(name, want)
			}
			continue
		}
		if changing && state != strings.Contains(flags, "s") {
			continue
		}
		if len(args) > 0 && !state {
			status = 1
		}
		switch {
		case strings.Contains(flags, "q"):
		case strings.Contains(flags, "p"):
			if strings.Contains(flags, "o") {
				c.printf("set %so %s\n", map[bool]string{true: "-", false: "+"}[state], name)
			} else {
				c.printf("shopt -%s %s\n", map[bool]string{true: "s", false: "u"}[state], name)
			}
		default:
			c.printf("%-15s\t%s\n", name, map[bool]string{true: "on", false: "off"}[state])
		}
	}
	return status
}

func set(c *call) int {
	args := c.args[1:]
	if len(args) == 0 {
		names := slices.Collect(maps.Keys(c.vars))
		for _, name := range specialVars {
			if _, ok := c.vars[name]; !ok {
				names = append(names, name)
			}
		}
		if _, ok := c.vars["_"]; !ok {
			names = append(names, "_")
		}
		slices.Sort(names)
		for _, name := range names {
			v := environ{c.Shell}.Get(name)
			if !v.Set {
				continue
			}
			switch v.Kind {
			case expand.Indexed, expand.Associative:
				c.printf("%s=%s\n", name, arrayText(v))
			default:
				value := quote(v.Str)
				if v.Str == "" {
					value = ""
				}
				c.printf("%s=%s\n", name, value)
			}
		}
		for _, name := range slices.Sorted(maps.Keys(c.funcs)) {
			c.printf("%s", c.functionText(name))
		}
		return 0
	}
	for i := 0; i < len(args); i++ {
		arg := args[i]
		if arg == "--" || arg == "-" {
			if arg == "--" || i+1 < len(args) {
				c.params = args[i+1:]
			}
			return 0
		}
		if len(arg) < 2 || arg[0] != '-' && arg[0] != '+' {
			c.params = args[i:]
			return 0
		}
		on := arg[0] == '-'
		for _, flag := range []byte(arg[1:]) {
			if flag == 'o' {
				if i+1 >= len(args) {
					for _, o := range shellOptions {
						if on {
							c.printf("%-15s\t%s\n", o.name, map[bool]string{true: "on", false: "off"}[c.option(o)])
						} else {
							c.printf("set %so %s\n", map[bool]string{true: "-", false: "+"}[c.option(o)], o.name)
						}
					}
					return 0
				}
				i++
				at := slices.IndexFunc(shellOptions, func(o shellOption) bool { return o.name == args[i] })
				if at < 0 {
					c.errorf("set: %s: invalid option name", args[i])
					return 2
				}
				c.setOption(shellOptions[at], on)
				continue
			}
			at := slices.IndexFunc(shellOptions, func(o shellOption) bool { return o.flag == flag })
			if at < 0 {
				c.errorf("set: %c%c: invalid option\nset: usage: set [-abefhkmnptuvxBCEHPT] [-o option-name] [--] [-] [arg ...]", arg[0], flag)
				return 2
			}
			c.setOption(shellOptions[at], on)
		}
	}
	return 0
}

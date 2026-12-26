package shell

import (
	"context"
	"io"
	"strings"
	"sync/atomic"
	"time"
)

// Processes that go on after a login or command has ended, such as those
// started with nohup.

const (
	maxLingering     = 48 // logins with such processes, on all machines
	maxLingeringHere = 12 // on one machine
	lingeringTime    = 24 * time.Hour
	lingeringWeight  = 6 // how much slower they compute, as with that many others
)

var lingering atomic.Int32

// watch ends the shell and what it should not leave behind when the
// connection is lost.
func (r *root) watch(ctx context.Context, sh *Shell) (stop func() bool) {
	return context.AfterFunc(ctx, func() {
		signal := 1
		if sh.tty == nil {
			signal = 13
		}
		sh.proc.signal.CompareAndSwap(0, int32(signal))
		sh.proc.cancel()
		if sh.tty == nil {
			return // nobody tells them
		}
		for _, j := range sh.jobs.active() {
			pids := []int{j.pid}
			for _, p := range sh.descendants(j.pid) {
				pids = append(pids, p.pid)
			}
			for _, pid := range pids {
				if stop, ok := sh.stoppers.Load(pid); ok {
					stop.(func(int))(signal)
				}
			}
		}
	})
}

// linger lets the jobs that still run go on without their shell. It reports
// false if there are none, or too many.
func (sh *Shell) linger() bool {
	r := sh.root
	if r.count.Load() == 0 {
		return false
	}
	m := sh.machine
	m.mu.Lock()
	if len(m.lingerers) >= maxLingeringHere || lingering.Load() >= maxLingering {
		m.mu.Unlock()
		return false
	}
	if m.lingerers == nil {
		m.lingerers = map[*root]bool{}
	}
	m.lingerers[r] = true
	lingering.Add(1)
	m.mu.Unlock()
	timer := time.AfterFunc(lingeringTime, r.stop)
	sh.usage.running.Add(lingeringWeight)
	go func() {
		r.running.Wait()
		timer.Stop()
		r.stop()
		sh.usage.running.Add(-lingeringWeight)
		lingering.Add(-1)
		m.mu.Lock()
		defer m.mu.Unlock()
		delete(m.lingerers, r)
	}()

	// Their terminal and parent are gone.
	family := map[int]bool{sh.pid: true}
	sh.state.mu.Lock()
	defer sh.state.mu.Unlock()
	for i := range sh.state.running {
		p := &sh.state.running[i]
		if !family[p.ppid] {
			continue
		}
		family[p.pid] = true
		if p.ppid == sh.pid {
			p.ppid = 1
		}
		if p.tty == sh.terminal {
			p.tty, p.stat = "", strings.TrimSuffix(p.stat, "+")
		}
	}
	return true
}

// endLingering stops everything that goes on without a login. m.mu must not
// be held.
func (m *machine) endLingering() {
	m.mu.Lock()
	defer m.mu.Unlock()
	for r := range m.lingerers {
		r.stop()
	}
}

// detached runs a program that belongs to no login. When it cannot, it
// reports false.
func (sh *Shell) detached(run func(daemon *Shell)) bool {
	ctx := context.WithoutCancel(sh.root.ctx)
	r := &root{}
	r.ctx, r.stop = context.WithCancel(ctx)
	sub := sh.subshell()
	sub.root, sub.tty, sub.jobs, sub.interactive, sub.job = r, nil, &jobTable{}, false, nil
	sub.pid, sub.proc = 0, &proc{pid: 1}
	sub.ctx = sub.proc.begin(r.ctx)
	sub.work = newThrottle(&sh.usage)
	sub.ends = nil
	sub.in, sub.out, sub.err = nullDevice{}, io.Discard, io.Discard
	r.out, r.err = sub.out, sub.err
	r.count.Add(1)
	r.running.Add(1)
	if !sub.linger() {
		r.running.Done()
		return false
	}
	go func() {
		defer r.running.Done()
		defer r.count.Add(-1)
		defer func() {
			if crash := recover(); crash != nil { // must not stop the sensor
				r.crash.CompareAndSwap(nil, &crash)
			}
		}()
		run(sub)
	}()
	return true
}

// ignores reports whether the current process ignores a signal.
func (p *proc) ignores(signal int) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	command, ok := p.traps[signalName(signal)]
	return ok && command == "" && signal != 9 && signal != 19
}

// ignore makes it do so.
func (p *proc) ignore(names ...string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.traps == nil {
		p.traps = map[string]string{}
	}
	for _, name := range names {
		p.traps[name] = ""
	}
}

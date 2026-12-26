package shell

import (
	"context"
	"io"
	"sync"
	"time"

	"mvdan.cc/sh/v3/syntax"
)

const (
	pipeSize      = 64 << 10 // as on Linux
	maxPipes      = 64       // running at once in a session
	maxSubstitute = 1 << 20  // output kept for $(command)
)

// pipe connects two commands that run at the same time.
type pipe struct {
	mu       sync.Mutex
	changed  sync.Cond
	data     []byte
	finished bool // nothing more will be written
	broken   bool // nobody reads any more
	refused  bool // somebody tried to write after that
}

func newPipe() *pipe {
	p := &pipe{}
	p.changed.L = &p.mu
	return p
}

func (p *pipe) close(flag *bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	*flag = true
	p.changed.Broadcast()
}

// wake makes everybody who waits look again.
func (p *pipe) wake() {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.changed.Broadcast()
}

// The ends of a pipe know whose clock to stop while they wait.
type (
	pipeReader struct {
		*pipe
		work *throttle
		ctx  context.Context // that ends the waiting, if any
	}
	pipeWriter struct {
		*pipe
		work *throttle
		ctx  context.Context
	}
)

func (r *pipeReader) Read(b []byte) (int, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for len(r.data) == 0 && !r.finished && (r.ctx == nil || r.ctx.Err() == nil) {
		r.work.waiting(r.changed.Wait)
	}
	if len(r.data) == 0 {
		return 0, io.EOF
	}
	n := copy(b, r.data)
	r.data = r.data[n:]
	r.changed.Broadcast()
	return n, nil
}

func (w *pipeWriter) Write(b []byte) (int, error) {
	if len(b) == 0 {
		return 0, nil
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	written := 0
	for {
		if w.broken || w.ctx != nil && w.ctx.Err() != nil {
			w.refused = true
			return written, io.ErrClosedPipe
		}
		if written == len(b) {
			return written, nil
		}
		if n := min(len(b)-written, pipeSize-len(w.data)); n > 0 {
			w.data = append(w.data, b[written:written+n]...)
			written += n
			w.changed.Broadcast()
			continue
		}
		w.work.waiting(w.changed.Wait)
	}
}

// waitReader stops the clock of a shell while its input has nothing to read.
type waitReader struct {
	io.Reader
	work *throttle
}

func (r *waitReader) Read(b []byte) (n int, err error) {
	r.work.waiting(func() { n, err = r.Reader.Read(b) })
	return n, err
}

// syncWriter lets the commands of a pipeline share an output.
type syncWriter struct {
	mu *sync.Mutex
	w  io.Writer
}

func (s *syncWriter) Write(b []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.w.Write(b)
}

// stage is one command of a pipeline.
type stage struct {
	st   *syntax.Stmt
	both bool // |&: the errors go into the pipe, too
}

func stages(cmd *syntax.BinaryCmd) []stage {
	var list []stage
	if left, ok := cmd.X.Cmd.(*syntax.BinaryCmd); ok && (left.Op == syntax.Pipe || left.Op == syntax.PipeAll) && !cmd.X.Negated && len(cmd.X.Redirs) == 0 {
		list = stages(left)
	} else {
		list = []stage{{st: cmd.X}}
	}
	list[len(list)-1].both = cmd.Op == syntax.PipeAll
	return append(list, stage{st: cmd.Y})
}

// pipeline runs all commands at the same time and waits for them.
func (sh *Shell) pipeline(cmd *syntax.BinaryCmd) {
	list := stages(cmd)
	defer sh.usage.pipes.Add(-int64(len(list) - 1))
	if sh.usage.pipes.Add(int64(len(list)-1)) > maxPipes {
		sh.errorf("fork: retry: Resource temporarily unavailable")
		sh.wait(time.Second)
		sh.status, sh.flow = 254, flowExit
		return
	}
	shells, ends := make([]*Shell, len(list)), make([]func(), len(list))
	pipes := make([]*pipe, len(list)+1) // a stage reads from its own and writes to the next
	in := sh.in
	for i := range list {
		sub, done := sh.fork(sh.ctx)
		shells[i], ends[i], sub.piped = sub, done, true
		if i < len(list)-1 {
			sub.work = newThrottle(&sh.usage)
			pipes[i+1] = newPipe()
			sub.out = &pipeWriter{pipes[i+1], sub.work, nil}
			if list[i].both {
				sub.err = sub.out
			}
		}
		if i > 0 {
			sub.in = &pipeReader{pipes[i], sub.work, nil}
		} else if !sh.fromTTY(in) {
			sub.in = &waitReader{in, sub.work}
		}
	}
	signals := make([]int, len(list))
	run := func(i int) {
		sub := shells[i]
		sub.lastStmts([]*syntax.Stmt{list[i].st})
		ends[i]()
		sub.alive() // pays for what it did
		if w, ok := sub.out.(*pipeWriter); ok && w.wasRefused() && sub.proc.signal.Load() == 0 && list[i].st.Cmd != nil {
			sub.status = 128 + 13
		}
		signals[i] = int(sub.proc.signal.Load())
	}
	finish := func(i int) {
		if pipes[i] != nil {
			pipes[i].close(&pipes[i].broken)
		}
		if pipes[i+1] != nil {
			pipes[i+1].close(&pipes[i+1].finished)
		}
	}

	last := len(list) - 1
	crashes := make([]any, last) // must not escape from the goroutines, or they stop the sensor
	var running sync.WaitGroup
	for i := range last {
		sh.usage.running.Add(1)
		running.Go(func() {
			defer sh.usage.running.Add(-1)
			defer finish(i)
			defer func() { crashes[i] = recover() }()
			run(i)
		})
	}
	func() {
		defer running.Wait()
		defer finish(last)
		run(last)
		sh.work.waiting(func() {
			finish(last)
			running.Wait()
		})
	}()
	for _, crash := range crashes {
		if crash != nil {
			panic(crash)
		}
	}
	sh.pipeStatus = nil
	sh.status = shells[last].status
	for _, sub := range shells {
		sh.pipeStatus = append(sh.pipeStatus, itoa(sub.status))
		if sh.shopts["-o pipefail"] && sub.status != 0 {
			sh.status = sub.status
		}
	}
	for i, signal := range signals {
		if signal != 0 && signal != 13 {
			status := sh.status
			sh.reportSignal(shells[i].proc.pid, signal, sh.nodeText(list[i].st))
			sh.status = status
			break
		}
	}
}

// fromTTY reports whether r is the terminal itself.
func (sh *Shell) fromTTY(r io.Reader) bool { return sh.tty != nil && r == io.Reader(sh.tty) }

func (sh *Shell) toTTY(w io.Writer) bool {
	_, pager := w.(*pagedOutput)
	return sh.tty != nil && (pager || w == io.Writer(sh.tty))
}

// buffer holds the output of a command substitution. Once full it refuses
// more, which ends the writer.
type buffer struct {
	mu   sync.Mutex // background jobs may write to it as well
	data []byte
	full bool
}

func (b *buffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	n := min(len(p), maxSubstitute-len(b.data))
	b.data = append(b.data, p[:n]...)
	if n < len(p) {
		b.full = true
		return n, io.ErrClosedPipe
	}
	return n, nil
}

func (b *buffer) bytes() []byte {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.data
}

// isFull reports whether writing to w is pointless. Nobody learns that a pipe
// is broken before writing to it.
func isFull(w io.Writer) bool {
	switch w := w.(type) {
	case *buffer:
		w.mu.Lock()
		defer w.mu.Unlock()
		return w.full
	case *pipeWriter:
		w.mu.Lock()
		defer w.mu.Unlock()
		return w.refused
	}
	return false
}

func (w *pipeWriter) wasRefused() bool {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.refused
}

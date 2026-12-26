package shell

import (
	"runtime"
	"runtime/metrics"
	"sync"
	"sync/atomic"
	"time"
)

// Every session has limits on what its variables and scripts may keep in
// memory. These are for all sessions together, besides their files.
const (
	shortMemory = 512 << 20 // from then on scripts and variables get no more
	noMemory    = 1 << 30   // and from then on no programs start
	fairMemory  = 1 << 20   // that scripts of a session may always use
)

// memoryGuard watches how much memory sessions use.
type memoryGuard struct {
	next      atomic.Int64 // when to look again, as time since zero
	taken     atomic.Int64
	mu        sync.Mutex
	collected time.Time
}

// memoryTaken returns about how many bytes are in use, besides files.
func (h *Host) memoryTaken() int64 {
	g := &h.guard
	now := int64(time.Since(zero))
	if next := g.next.Load(); now < next || !g.next.CompareAndSwap(next, now+int64(20*time.Millisecond)) {
		return g.taken.Load()
	}
	sample := []metrics.Sample{{Name: "/gc/heap/live:bytes"}}
	metrics.Read(sample)
	taken := int64(sample[0].Value.Uint64()) - h.files.Used()
	if taken > shortMemory { // perhaps no longer
		g.mu.Lock()
		if time.Since(g.collected) > 2*time.Second {
			g.collected = time.Now()
			go runtime.GC()
		}
		g.mu.Unlock()
	}
	g.taken.Store(taken)
	return taken
}

// scriptsFull reports whether the scripts of this session may use no more.
func (sh *Shell) scriptsFull() bool {
	used := sh.usage.python.Load()
	return used > maxPyMemory || used > fairMemory && sh.Host.memoryTaken() > shortMemory
}

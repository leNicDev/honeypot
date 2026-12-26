package vfs

import (
	"runtime"
	"sync/atomic"
)

// Everything here is kept in memory, which is much smaller than the disk that
// attackers see. Each FS may take up its quota, and all in a Pool together its
// limit. When there is no more room, files still grow, but only their size is
// kept: what is read there repeats what came before.

const (
	nodeCost  = 512      // counted for a file, besides its name and contents
	dirCost   = 256      // more for a directory
	entryCost = 32       // for an entry of a directory that was copied
	headSize  = 4096     // of a file, which is kept for longer than the rest
	maxPeriod = 64 << 10 // of the repetition
)

// Pool is the memory that several FS share.
type Pool struct {
	limit, share int64
	used         atomic.Int64
}

// NewPool returns a pool of so many bytes. A quarter of them is kept for those
// who take up little, so that a few cannot use up what the others need. Half of
// that is only for the first bytes of each sharer.
func NewPool(limit int64, sharers int) *Pool {
	return &Pool{limit: limit, share: limit / 8 / int64(sharers)}
}

// Used returns how many bytes are taken.
func (p *Pool) Used() int64 { return p.used.Load() }

// Used returns how much memory the changes since the fork take.
func (f *FS) Used() int64 {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.used + f.house + f.held
}

// Discard gives the memory back to the pool. Nobody should use f afterwards.
func (f *FS) Discard() {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.Pool != nil {
		f.Pool.used.Add(-f.used - f.house - f.held)
		f.Pool = nil
	}
	f.quota = 0
}

// count notes that bytes are taken, or given back if negative. house tells
// that this is not the attacker's: copies of files of the image, and what the
// fake host itself writes.
func (f *FS) count(bytes int64, house bool) {
	if house {
		f.house += bytes
	} else {
		f.used += bytes
	}
	if f.Pool != nil {
		f.Pool.used.Add(bytes)
	}
}

// poolRoom returns what the others leave for someone who has taken so many
// bytes.
func (f *FS) poolRoom(taken int64) int64 {
	p := f.Pool
	if p == nil {
		return 1 << 62
	}
	used := p.used.Load()
	return max(0, p.limit/4*3-used, min(p.limit/256-taken, p.limit/8*7-used), p.share-taken)
}

// space returns how much more memory may be taken. A quarter of the quota is
// for names and the first bytes of files only, so that those still work when
// something big has filled the rest.
func (f *FS) space(small bool) int64 {
	limit := f.quota
	if !small {
		limit -= limit / 4
	}
	return max(0, min(limit-f.used-f.held, f.poolRoom(f.used+f.held)))
}

// fits returns how many of the next bytes of a file can be kept.
func (f *FS) fits(n *node, bytes int64) int64 {
	room := f.space(false)
	if head := headSize - int64(len(n.data)); room < head {
		room = max(room, min(head, f.space(true)))
	}
	return min(bytes, room)
}

// copyable reports whether a node of the image may be copied to change it.
func (f *FS) copyable(n *node) error {
	if n.owner != f && f.poolRoom(f.house/4) < nodeCost { // a new session has some already
		return ErrNoSpace
	}
	return nil
}

func (n *node) weight(name string) int64 {
	cost := int64(nodeCost + len(name) + len(n.target))
	if n.kind == Dir {
		cost += dirCost
	}
	return cost
}

// charge counts a new node, if there is room for it.
func (f *FS) charge(n *node, cost int64) error {
	if cost > f.space(true) {
		return ErrNoSpace
	}
	n.cost += cost
	f.count(cost, n.house)
	return nil
}

// store changes the contents that are kept of a file.
func (f *FS) store(n *node, data []byte) {
	if n.lease != nil && (len(data) == 0 || len(n.data) == 0 || &data[0] != &n.data[0]) {
		f.hold(n)
	}
	f.count(int64(cap(data))-n.stored, n.house)
	n.data, n.stored = data, int64(cap(data))
}

// release returns what a removed tree has taken. Its last name was name.
func (f *FS) release(n *node, name string) {
	if n.links > 0 { // it still has another name
		n.links--
		if n.owner == f {
			cost := min(n.cost, int64(nodeCost+len(name)))
			n.cost -= cost
			f.count(-cost, n.house)
		}
		return
	}
	if n.owner != f {
		return
	}
	if n.lease != nil {
		f.hold(n)
	}
	f.count(-n.cost-n.stored, n.house)
	n.cost, n.stored = 0, 0 // it can be mounted elsewhere, too
	for name, child := range n.children {
		f.release(child, name)
	}
}

// lease is held by those who read the contents of a file. They keep them when
// the file is changed or deleted.
type lease struct{ _ *byte }

// hold counts the contents of a file until the last reader is gone.
func (f *FS) hold(n *node) {
	size := int64(cap(n.data))
	f.held += size
	if f.Pool != nil {
		f.Pool.used.Add(size)
	}
	runtime.AddCleanup(n.lease, func(size int64) {
		f.mu.Lock()
		defer f.mu.Unlock()
		f.held -= size
		if f.Pool != nil {
			f.Pool.used.Add(-size)
		}
	}, size)
	n.lease = nil
}

// last returns from where on the kept contents are repeated.
func last(data []byte) int64 {
	return int64(len(data) - min(len(data), maxPeriod))
}

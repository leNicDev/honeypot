package service

import (
	"context"
	"net/netip"
	"sync"
	"time"

	"honeypot/internal/event"
)

const (
	rejectionInterval = 10 * time.Second
	maxRejectionKeys  = 1024
)

// rejections counts refused connections, so that a flood turns into a few
// summary events and cannot fill the disk.
type rejections struct {
	mu     sync.Mutex
	counts map[rejection]int
}

type rejection struct {
	source netip.Addr
	reason string
}

func (r *rejections) add(source netip.Addr, reason string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.counts == nil {
		r.counts = make(map[rejection]int)
	}
	key := rejection{source, reason}
	if _, known := r.counts[key]; !known && len(r.counts) >= maxRejectionKeys {
		key.source = netip.Addr{} // too many sources: count the rest together
	}
	r.counts[key]++
}

func (r *rejections) take() map[rejection]int {
	r.mu.Lock()
	defer r.mu.Unlock()
	counts := r.counts
	r.counts = nil
	return counts
}

// reportRejections writes the summaries periodically until ctx ends.
func (s *Server) reportRejections(ctx context.Context) {
	ticker := time.NewTicker(rejectionInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ticker.C:
			s.flushRejections()
		case <-ctx.Done():
			return
		}
	}
}

func (s *Server) flushRejections() {
	for key, count := range s.rejected.take() {
		s.Sink.Write(event.Event{
			Meta:     event.Meta{Action: event.ConnectionRejected, Reason: key.reason},
			Service:  event.Service{Type: s.Handler.Name()},
			Source:   event.Endpoint{IP: key.source},
			Honeypot: event.Honeypot{Count: count},
		})
	}
}

package service

import (
	"net/netip"
	"sync"
	"time"
)

// Reasons a connection is refused, recorded in event.reason.
const (
	reasonTotal  = "max_connections"
	reasonSource = "max_connections_per_source"
	reasonRate   = "rate_limited"
)

const sweepInterval = time.Minute

// Limits bounds how much of the host attackers can occupy.
type Limits struct {
	MaxConns          int
	MaxConnsPerSource int
	RatePerMinute     int // new connections per source; also the burst size
}

// Limiter admits or refuses connections. One Limiter is shared by all
// services, so its limits apply to the whole sensor.
//
// A source is a single IPv4 address or an IPv6 /64, since one IPv6 host
// usually controls its entire /64.
type Limiter struct {
	limits     Limits
	maxSources int

	mu        sync.Mutex
	total     int
	sources   map[netip.Prefix]*source
	lastSweep time.Time
}

type source struct {
	active int
	tokens float64
	seen   time.Time
}

func NewLimiter(limits Limits) *Limiter {
	return &Limiter{
		limits: limits,
		// Always above MaxConns, so there is an idle source to evict.
		maxSources: limits.MaxConns + 65536,
		sources:    make(map[netip.Prefix]*source),
	}
}

// Acquire admits a connection from addr, or returns the reason it is refused.
// An admitted connection must be given back with Release.
func (l *Limiter) Acquire(addr netip.Addr, now time.Time) (refused string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.sweep(now)

	key := sourceKey(addr)
	src := l.sources[key]
	if src == nil {
		if len(l.sources) >= l.maxSources {
			l.evictOne()
		}
		src = &source{tokens: float64(l.limits.RatePerMinute), seen: now}
		l.sources[key] = src
	}
	l.refill(src, now)

	switch {
	case src.active >= l.limits.MaxConnsPerSource:
		return reasonSource
	case src.tokens < 1:
		return reasonRate
	case l.total >= l.limits.MaxConns:
		return reasonTotal
	}
	src.tokens--
	src.active++
	l.total++
	return ""
}

// Release gives back a connection admitted by Acquire.
func (l *Limiter) Release(addr netip.Addr) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.sources[sourceKey(addr)].active--
	l.total--
}

func (l *Limiter) refill(src *source, now time.Time) {
	rate := float64(l.limits.RatePerMinute)
	if elapsed := now.Sub(src.seen); elapsed > 0 {
		src.tokens = min(rate, src.tokens+rate*elapsed.Minutes())
	}
	src.seen = now
}

// sweep forgets sources that have no connections and a full allowance, which
// makes them indistinguishable from ones never seen.
func (l *Limiter) sweep(now time.Time) {
	if now.Sub(l.lastSweep) < sweepInterval {
		return
	}
	l.lastSweep = now
	for key, src := range l.sources {
		if src.active == 0 && now.Sub(src.seen) >= time.Minute {
			delete(l.sources, key)
		}
	}
}

func (l *Limiter) evictOne() {
	for key, src := range l.sources {
		if src.active == 0 {
			delete(l.sources, key)
			return
		}
	}
}

func sourceKey(addr netip.Addr) netip.Prefix {
	addr = addr.Unmap().WithZone("")
	bits := 32
	if addr.Is6() {
		bits = 64
	}
	prefix, _ := addr.Prefix(bits) // fails only for an invalid address
	return prefix
}

package service

import (
	"net/netip"
	"testing"
	"time"
)

var (
	alice = netip.MustParseAddr("192.0.2.1")
	bob   = netip.MustParseAddr("192.0.2.2")
	start = time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
)

func expect(t *testing.T, l *Limiter, addr netip.Addr, now time.Time, want string) {
	t.Helper()
	if got := l.Acquire(addr, now); got != want {
		t.Fatalf("Acquire(%s) = %q, want %q", addr, got, want)
	}
}

func TestLimiterConnections(t *testing.T) {
	l := NewLimiter(Limits{MaxConns: 3, MaxConnsPerSource: 2, RatePerMinute: 100})
	expect(t, l, alice, start, "")
	expect(t, l, alice, start, "")
	expect(t, l, alice, start, reasonSource)
	expect(t, l, bob, start, "")
	expect(t, l, bob, start, reasonTotal)
	l.Release(alice)
	expect(t, l, bob, start, "")
}

func TestLimiterRate(t *testing.T) {
	l := NewLimiter(Limits{MaxConns: 10, MaxConnsPerSource: 10, RatePerMinute: 2})
	for range 2 {
		expect(t, l, alice, start, "")
		l.Release(alice)
	}
	expect(t, l, alice, start, reasonRate)
	expect(t, l, bob, start, "")
	expect(t, l, alice, start.Add(29*time.Second), reasonRate)
	expect(t, l, alice, start.Add(31*time.Second), "")
	expect(t, l, alice, start.Add(32*time.Second), reasonRate)
}

func TestLimiterGroupsSources(t *testing.T) {
	l := NewLimiter(Limits{MaxConns: 10, MaxConnsPerSource: 1, RatePerMinute: 10})
	expect(t, l, netip.MustParseAddr("2001:db8::1"), start, "")
	expect(t, l, netip.MustParseAddr("2001:db8::2"), start, reasonSource)
	expect(t, l, netip.MustParseAddr("2001:db8:0:1::1"), start, "")
	expect(t, l, alice, start, "")
	expect(t, l, netip.MustParseAddr("::ffff:192.0.2.1"), start, reasonSource)
}

func TestLimiterMemoryIsBounded(t *testing.T) {
	l := NewLimiter(Limits{MaxConns: 10, MaxConnsPerSource: 1, RatePerMinute: 10})
	l.maxSources = 20
	expect(t, l, alice, start, "") // stays connected, must not be evicted
	addr := netip.MustParseAddr("198.51.100.0")
	for range 100 {
		addr = addr.Next()
		expect(t, l, addr, start, "")
		l.Release(addr)
	}
	if len(l.sources) > 20 {
		t.Errorf("tracking %d sources, want at most 20", len(l.sources))
	}
	expect(t, l, alice, start, reasonSource)
	l.Release(alice)
	expect(t, l, bob, start.Add(2*time.Minute), "")
	if len(l.sources) != 1 {
		t.Errorf("tracking %d sources after the sweep, want 1", len(l.sources))
	}
}

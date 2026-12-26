package service

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"honeypot/internal/event"
)

type recorder struct {
	mu     sync.Mutex
	events []event.Event
}

func (r *recorder) Write(e event.Event) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.events = append(r.events, e)
}

func (r *recorder) with(action string) []event.Event {
	r.mu.Lock()
	defer r.mu.Unlock()
	var found []event.Event
	for _, e := range r.events {
		if e.Meta.Action == action {
			found = append(found, e)
		}
	}
	return found
}

type handlerFunc func(context.Context, *Session)

func (handlerFunc) Name() string                             { return "test" }
func (h handlerFunc) Handle(ctx context.Context, s *Session) { h(ctx, s) }

func echo(_ context.Context, s *Session) { io.Copy(s.Conn, s.Conn) }

// startServer runs a server and returns its address, its events and a function that
// shuts it down.
func startServer(t *testing.T, h handlerFunc, limits Limits, idle, session time.Duration) (string, *recorder, func()) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	rec := &recorder{}
	srv := &Server{
		Handler: h, Limiter: NewLimiter(limits), Sink: rec, Log: slog.New(slog.DiscardHandler),
		IdleTimeout: idle, SessionTimeout: session,
	}
	ctx, cancel := context.WithCancel(context.Background())
	served := make(chan error, 1)
	go func() { served <- srv.Serve(ctx, ln) }()
	stop := sync.OnceFunc(func() {
		cancel()
		if err := <-served; err != nil {
			t.Errorf("Serve: %v", err)
		}
	})
	t.Cleanup(stop)
	return ln.Addr().String(), rec, stop
}

func dial(t *testing.T, addr string) net.Conn {
	t.Helper()
	conn, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	conn.SetDeadline(time.Now().Add(5 * time.Second))
	return conn
}

var generous = Limits{MaxConns: 1000, MaxConnsPerSource: 1000, RatePerMinute: 100000}

func closeReason(t *testing.T, rec *recorder) string {
	t.Helper()
	for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline); time.Sleep(5 * time.Millisecond) {
		if closed := rec.with(event.ConnectionClose); len(closed) > 0 {
			return closed[0].Meta.Reason
		}
	}
	t.Fatal("connection was never closed")
	return ""
}

func TestSessionEvents(t *testing.T) {
	addr, rec, stop := startServer(t, echo, generous, time.Minute, time.Minute)
	conn := dial(t, addr)
	io.WriteString(conn, "hello")
	io.ReadFull(conn, make([]byte, 5))
	time.Sleep(20 * time.Millisecond) // longer than a tick of the Windows clock
	conn.Close()
	if reason := closeReason(t, rec); reason != reasonFinished {
		t.Errorf("reason = %s", reason)
	}
	stop()

	opened, closed := rec.with(event.ConnectionOpen), rec.with(event.ConnectionClose)
	if len(opened) != 1 || len(closed) != 1 {
		t.Fatalf("got %d open and %d close events, want 1 each", len(opened), len(closed))
	}
	o, c := opened[0], closed[0]
	if o.Honeypot.SessionID == "" || o.Honeypot.SessionID != c.Honeypot.SessionID {
		t.Errorf("session IDs differ: %q, %q", o.Honeypot.SessionID, c.Honeypot.SessionID)
	}
	if local := conn.LocalAddr().(*net.TCPAddr); o.Source.IP.String() != "127.0.0.1" || int(o.Source.Port) != local.Port {
		t.Errorf("source = %+v, want %s", o.Source, local)
	}
	if c.Source.Bytes != 5 || c.Destination.Bytes != 5 || c.Meta.Duration <= 0 {
		t.Errorf("close event has wrong totals: %+v", c)
	}
}

func TestTimeouts(t *testing.T) {
	t.Run("idle", func(t *testing.T) {
		addr, rec, _ := startServer(t, echo, generous, 50*time.Millisecond, time.Minute)
		dial(t, addr)
		if reason := closeReason(t, rec); reason != reasonIdleTimeout {
			t.Errorf("reason = %s", reason)
		}
	})
	t.Run("busy client hits session limit", func(t *testing.T) {
		addr, rec, _ := startServer(t, echo, generous, 200*time.Millisecond, 500*time.Millisecond)
		conn := dial(t, addr)
		go func() {
			for {
				if _, err := conn.Write([]byte("x")); err != nil {
					return
				}
				time.Sleep(10 * time.Millisecond)
			}
		}()
		if reason := closeReason(t, rec); reason != reasonSessionTimeout {
			t.Errorf("reason = %s", reason)
		}
	})
}

func TestShutdownClosesSessions(t *testing.T) {
	addr, rec, stop := startServer(t, echo, generous, time.Minute, time.Minute)
	conn := dial(t, addr)
	io.WriteString(conn, "x")
	io.ReadFull(conn, make([]byte, 1))
	begin := time.Now()
	stop()
	if took := time.Since(begin); took > 2*time.Second {
		t.Errorf("shutdown took %s", took)
	}
	if reason := closeReason(t, rec); reason != reasonShutdown {
		t.Errorf("reason = %s", reason)
	}
}

func TestPanicIsContained(t *testing.T) {
	var calls atomic.Int32
	addr, rec, _ := startServer(t, func(ctx context.Context, s *Session) {
		if calls.Add(1) == 1 {
			panic("boom")
		}
		echo(ctx, s)
	}, generous, time.Minute, time.Minute)
	dial(t, addr)
	if reason := closeReason(t, rec); reason != reasonPanic {
		t.Errorf("reason = %s", reason)
	}
	conn := dial(t, addr)
	io.WriteString(conn, "x")
	if _, err := io.ReadFull(conn, make([]byte, 1)); err != nil {
		t.Errorf("server is down after a panic: %v", err)
	}
}

func TestFlood(t *testing.T) {
	const attempts, perSource = 300, 5
	var active, peak atomic.Int32
	addr, rec, stop := startServer(t, func(ctx context.Context, s *Session) {
		n := active.Add(1)
		defer active.Add(-1)
		for old := peak.Load(); n > old && !peak.CompareAndSwap(old, n); old = peak.Load() {
		}
		echo(ctx, s)
	}, Limits{MaxConns: 1000, MaxConnsPerSource: perSource, RatePerMinute: 100000}, time.Minute, time.Minute)

	// connected leaves out dials the kernel refuses because its accept queue is
	// full: those never reach the server.
	var connected, refused atomic.Int32
	var wg sync.WaitGroup
	release := make(chan struct{})
	for range attempts {
		wg.Go(func() {
			conn, err := net.Dial("tcp", addr)
			if errors.Is(err, syscall.ECONNRESET) {
				connected.Add(1) // rejected so fast that Linux reports it here
			}
			if err != nil {
				refused.Add(1)
				return
			}
			connected.Add(1)
			defer conn.Close()
			conn.SetDeadline(time.Now().Add(10 * time.Second))
			conn.Write([]byte("x"))
			if _, err := io.ReadFull(conn, make([]byte, 1)); err != nil {
				refused.Add(1)
				return
			}
			<-release
		})
	}
	for deadline := time.Now().Add(10 * time.Second); refused.Load() < attempts-perSource && time.Now().Before(deadline); {
		time.Sleep(5 * time.Millisecond)
	}
	close(release)
	wg.Wait()
	stop()

	if got := peak.Load(); got != perSource {
		t.Errorf("peak of %d sessions, want %d", got, perSource)
	}
	if got := len(rec.with(event.ConnectionOpen)); got != perSource {
		t.Errorf("%d connection.open events, want %d", got, perSource)
	}
	want := int(connected.Load()) - perSource
	summaries := rec.with(event.ConnectionRejected)
	if want < 1 || len(summaries) != 1 || summaries[0].Honeypot.Count != want || summaries[0].Meta.Reason != reasonSource {
		t.Errorf("rejection summaries = %+v, want one counting %d", summaries, want)
	}
}

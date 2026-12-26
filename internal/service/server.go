// Package service runs honeypot services: it accepts connections, enforces
// limits and timeouts, and records when connections open and close. What
// happens on a connection is up to the Handler of each service.
package service

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"runtime/debug"
	"sync"
	"sync/atomic"
	"time"

	"honeypot/internal/event"
)

const shutdownGrace = 10 * time.Second

// Handler implements the protocol of one service.
type Handler interface {
	// Name identifies the service in events, such as "ssh".
	Name() string
	// Handle talks to one client and returns when the session is over. The
	// connection is closed afterwards, and also when ctx is cancelled.
	Handle(ctx context.Context, s *Session)
}

// Session is one client connection.
type Session struct {
	ID   string
	Conn net.Conn

	service string
	source  netip.AddrPort
	dest    netip.AddrPort
	sink    event.Sink
	log     *slog.Logger
	crashed atomic.Bool
}

// SetNoDelay sets whether small packets are sent at once. It is on in Go, but
// off in most servers, which clients can notice.
func (s *Session) SetNoDelay(on bool) {
	if limited, ok := s.Conn.(*limitedConn); ok {
		if tcp, ok := limited.Conn.(*net.TCPConn); ok {
			_ = tcp.SetNoDelay(on)
		}
	}
}

// Source returns the client's address.
func (s *Session) Source() netip.AddrPort { return s.source }

// Destination returns the address the client connected to.
func (s *Session) Destination() netip.AddrPort { return s.dest }

// Protect runs f and keeps a panic in it from taking down the sensor: the
// panic is logged and the connection closed. The handler itself is protected;
// goroutines it starts must use Protect.
func (s *Session) Protect(f func()) {
	defer func() {
		if r := recover(); r != nil {
			s.crashed.Store(true)
			s.log.Error("session panicked", "service", s.service, "session", s.ID,
				"panic", r, "stack", string(debug.Stack()))
			s.Conn.Close()
		}
	}()
	f()
}

// Emit records an event and fills in the fields that identify the session.
func (s *Session) Emit(e event.Event) {
	e.Service.Type = s.service
	e.Source.IP, e.Source.Port = s.source.Addr(), s.source.Port()
	e.Destination.IP, e.Destination.Port = s.dest.Addr(), s.dest.Port()
	e.Honeypot.SessionID = s.ID
	s.sink.Write(e)
}

// Server accepts connections for one Handler.
type Server struct {
	Handler        Handler
	Limiter        *Limiter
	Sink           event.Sink
	Log            *slog.Logger
	IdleTimeout    time.Duration
	SessionTimeout time.Duration

	rejected rejections
}

// Serve accepts connections on ln until ctx is cancelled, then closes the
// remaining ones and waits for their handlers. It returns nil after a normal
// shutdown.
func (s *Server) Serve(ctx context.Context, ln net.Listener) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	defer context.AfterFunc(ctx, func() { ln.Close() })()

	var reporter sync.WaitGroup
	reporter.Go(func() { s.reportRejections(ctx) })

	var sessions sync.WaitGroup
	err := s.accept(ctx, ln, &sessions)
	ln.Close()
	cancel()
	reporter.Wait()
	s.flushRejections()

	done := make(chan struct{})
	go func() {
		sessions.Wait()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(shutdownGrace):
		s.Log.Warn("some sessions did not stop in time", "service", s.Handler.Name())
	}
	return err
}

func (s *Server) accept(ctx context.Context, ln net.Listener, sessions *sync.WaitGroup) error {
	var backoff time.Duration
	for {
		conn, err := ln.Accept()
		if ctx.Err() != nil {
			if err == nil {
				conn.Close()
			}
			return nil
		}
		if errors.Is(err, net.ErrClosed) {
			return fmt.Errorf("%s listener: %w", s.Handler.Name(), err)
		}
		if err != nil {
			// Usually out of file descriptors: wait for sessions to end.
			backoff = min(max(2*backoff, 5*time.Millisecond), time.Second)
			s.Log.Error("cannot accept connection", "service", s.Handler.Name(), "err", err, "retry_in", backoff)
			select {
			case <-time.After(backoff):
			case <-ctx.Done():
			}
			continue
		}
		backoff = 0

		source := addrPort(conn.RemoteAddr())
		if refused := s.Limiter.Acquire(source.Addr(), time.Now()); refused != "" {
			s.rejected.add(source.Addr(), refused)
			if tcp, ok := conn.(*net.TCPConn); ok {
				tcp.SetLinger(0) // no TIME_WAIT entries piling up in a flood
			}
			conn.Close()
			continue
		}
		sessions.Go(func() {
			defer s.Limiter.Release(source.Addr())
			s.run(ctx, conn, source)
		})
	}
}

// run handles one admitted connection from open to close.
func (s *Server) run(ctx context.Context, raw net.Conn, source netip.AddrPort) {
	start := time.Now()
	conn := newLimitedConn(raw, s.IdleTimeout, s.SessionTimeout)
	defer conn.Close()
	defer context.AfterFunc(ctx, func() { conn.Close() })()

	session := &Session{
		ID:      newID(),
		Conn:    conn,
		service: s.Handler.Name(),
		source:  source,
		dest:    addrPort(raw.LocalAddr()),
		sink:    s.Sink,
		log:     s.Log,
	}
	session.Emit(event.Event{Meta: event.Meta{Action: event.ConnectionOpen}})

	session.Protect(func() { s.Handler.Handle(ctx, session) })

	reason := reasonFinished
	switch timedOut := conn.timedOut.Load(); {
	case session.crashed.Load():
		reason = reasonPanic
	case timedOut != nil:
		reason = *timedOut
	case ctx.Err() != nil:
		reason = reasonShutdown
	}
	session.Emit(event.Event{
		Meta: event.Meta{
			Action:   event.ConnectionClose,
			Reason:   reason,
			Duration: time.Since(start),
		},
		Source:      event.Endpoint{Bytes: conn.received.Load()},
		Destination: event.Endpoint{Bytes: conn.sent.Load()},
	})
}

func addrPort(addr net.Addr) netip.AddrPort {
	tcp, ok := addr.(*net.TCPAddr)
	if !ok {
		return netip.AddrPort{}
	}
	ap := tcp.AddrPort()
	return netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port())
}

func newID() string {
	var b [8]byte
	rand.Read(b[:]) // never returns an error
	return hex.EncodeToString(b[:])
}

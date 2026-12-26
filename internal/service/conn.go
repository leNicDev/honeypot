package service

import (
	"errors"
	"net"
	"os"
	"sync/atomic"
	"time"
)

// Why a connection ended, recorded in event.reason.
const (
	reasonFinished       = "finished"
	reasonIdleTimeout    = "idle_timeout"
	reasonSessionTimeout = "session_timeout"
	reasonShutdown       = "shutdown"
	reasonPanic          = "panic"
)

// limitedConn ends a connection that goes quiet or outlives its session, and
// counts the traffic. Deadlines are its own business: handlers cannot extend
// them, because every read and write sets them again.
type limitedConn struct {
	net.Conn
	idle     time.Duration
	end      time.Time
	received atomic.Int64
	sent     atomic.Int64
	timedOut atomic.Pointer[string]
}

func newLimitedConn(conn net.Conn, idle, session time.Duration) *limitedConn {
	return &limitedConn{Conn: conn, idle: idle, end: time.Now().Add(session)}
}

func (c *limitedConn) Read(p []byte) (int, error) {
	c.extend()
	n, err := c.Conn.Read(p)
	c.received.Add(int64(n))
	c.note(err)
	return n, err
}

func (c *limitedConn) Write(p []byte) (int, error) {
	c.extend()
	n, err := c.Conn.Write(p)
	c.sent.Add(int64(n))
	c.note(err)
	return n, err
}

// extend moves both deadlines, so output keeps a pending read alive and vice
// versa. An error here means the connection is closed, which the read or write
// that follows will report.
func (c *limitedConn) extend() {
	deadline := time.Now().Add(c.idle)
	if deadline.After(c.end) {
		deadline = c.end
	}
	_ = c.Conn.SetDeadline(deadline)
}

func (c *limitedConn) note(err error) {
	if !errors.Is(err, os.ErrDeadlineExceeded) {
		return
	}
	reason := reasonIdleTimeout
	if !time.Now().Before(c.end) {
		reason = reasonSessionTimeout
	}
	c.timedOut.CompareAndSwap(nil, &reason)
}

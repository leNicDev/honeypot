package ssh

import (
	"context"
	"io"
	"math/rand/v2"
	"net/netip"
	"sync"
	"time"

	gossh "golang.org/x/crypto/ssh"

	"honeypot/internal/event"
	"honeypot/internal/shell"
)

// Port forwarding, which attackers use to send spam or to attack others.
// Clients are told that it works, but the connections end in the fake network
// of the shell and never leave the honeypot.

const (
	maxForwards    = 100
	maxForwardData = 1024 // bytes recorded of what a client sends
	reasonFailed   = gossh.ConnectionFailed
)

// visit is what one client does after logging in.
type visit struct {
	*shell.Session
	client  *gossh.ServerConn
	emit    func(e event.Event, size int)
	protect func(func())

	mu         sync.Mutex
	listening  map[uint32]func() // closes the ports of remote forwards
	noSessions time.Time         // when the client said that it wants no more
}

// serveRequests answers requests that are not about a channel.
func (h *Handler) serveRequests(v *visit, requests <-chan *gossh.Request) {
	proofs := 0
	for request := range requests {
		ok := false
		var answer []byte
		switch request.Type {
		case "hostkeys-prove-00@openssh.com":
			if proofs++; proofs <= 3 {
				var err error
				answer, err = gossh.ProveHostKeys(h.hostKeys, v.client.SessionID(), request.Payload)
				ok = err == nil
			}
		case "no-more-sessions@openssh.com":
			v.mu.Lock()
			v.noSessions = time.Now()
			v.mu.Unlock()
			ok = true
		case "tcpip-forward", "cancel-tcpip-forward":
			var msg struct {
				Address string
				Port    uint32
			}
			if gossh.Unmarshal(request.Payload, &msg) != nil {
				v.client.Close()
				return
			}
			if request.Type == "cancel-tcpip-forward" {
				ok = v.stopListening(msg.Port)
				break
			}
			port := msg.Port
			if port != 0 {
				port &= 0xffff // what is left of it in a socket address
			}
			if port, ok = v.listen(msg.Address, port); ok && msg.Port == 0 {
				answer = gossh.Marshal(struct{ Port uint32 }{port})
			}
			v.forwarded(event.Forward{Host: truncate(msg.Address, 256), Port: int(port), Listen: true}, ok)
		case "streamlocal-forward@openssh.com":
			ok = true
		}
		if request.WantReply {
			_ = request.Reply(ok, answer)
		}
	}
}

func (v *visit) listen(address string, port uint32) (uint32, bool) {
	v.mu.Lock()
	defer v.mu.Unlock()
	if port == 0 {
		port = 32768 + rand.Uint32N(28232)
	}
	if port == 22 || port == 53 || port > 65535 || port < 1024 && v.User.UID != 0 || v.listening[port] != nil || len(v.listening) >= maxForwards {
		return 0, false
	}
	stop, ok := v.Listen(int(port), func(conn io.ReadWriteCloser, from netip.AddrPort) { v.reverse(conn, address, port, from) })
	if !ok {
		return 0, false
	}
	v.listening[port] = stop
	return port, true
}

func (v *visit) stopListening(port uint32) bool {
	v.mu.Lock()
	defer v.mu.Unlock()
	stop := v.listening[port]
	delete(v.listening, port)
	if stop != nil {
		stop()
	}
	return stop != nil
}

// stopAll closes the ports when the client leaves.
func (v *visit) stopAll() {
	v.mu.Lock()
	defer v.mu.Unlock()
	for _, stop := range v.listening {
		stop()
	}
	clear(v.listening)
}

// reverse gives the client a connection that a command of the fake shell made
// to the port of a remote forward.
func (v *visit) reverse(conn io.ReadWriteCloser, address string, port uint32, from netip.AddrPort) {
	defer conn.Close()
	channel, requests, err := v.client.OpenChannel("forwarded-tcpip", gossh.Marshal(struct {
		Address    string
		Port       uint32
		Origin     string
		OriginPort uint32
	}{address, port, from.Addr().String(), uint32(from.Port())}))
	if err != nil {
		return
	}
	defer channel.Close()
	go gossh.DiscardRequests(requests)
	go func() {
		_, _ = io.Copy(channel, conn)
		_ = channel.CloseWrite()
	}()
	_, _ = io.Copy(conn, channel)
}

func (v *visit) forwarded(f event.Forward, ok bool) {
	outcome := event.Success
	if !ok {
		outcome = event.Failure
	}
	v.emit(event.Event{Meta: event.Meta{Action: event.PortForward, Outcome: outcome}, Honeypot: event.Honeypot{Forward: &f}}, len(f.Host)+len(f.Data))
}

// forward connects a channel to a host that the client names.
func (v *visit) forward(ctx context.Context, newChannel gossh.NewChannel) {
	var msg struct {
		Host       string
		Port       uint32
		Origin     string
		OriginPort uint32
	}
	if gossh.Unmarshal(newChannel.ExtraData(), &msg) != nil {
		v.client.Close()
		return
	}
	f := event.Forward{Host: truncate(msg.Host, 256), Port: int(msg.Port)}
	conn, err := v.Dial(ctx, msg.Host, int(msg.Port))
	if err != nil {
		v.forwarded(f, false)
		_ = newChannel.Reject(reasonFailed, err.Error())
		return
	}
	channel, requests, err := newChannel.Accept()
	if err != nil {
		conn.Close()
		return
	}
	go gossh.DiscardRequests(requests)
	defer channel.Close()
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { channel.Close() })
	defer stop()

	recorder := &firstBytes{}
	record := sync.OnceFunc(func() {
		f.Data = recorder.text()
		v.forwarded(f, true)
	})
	defer record()
	go v.protect(func() {
		buf := make([]byte, 32<<10)
		for {
			n, err := channel.Read(buf)
			recorder.add(buf[:n])
			if n > 0 {
				time.AfterFunc(time.Second, record) // with what follows at once
				if _, err := conn.Write(buf[:n]); err != nil {
					break
				}
			}
			if err != nil {
				break
			}
		}
		conn.Close()
	})
	_, _ = io.Copy(channel, conn)
	_ = channel.CloseWrite()
}

// firstBytes keeps the beginning of what a client sends.
type firstBytes struct {
	mu   sync.Mutex
	data []byte
}

func (f *firstBytes) add(p []byte) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.data = append(f.data, p[:min(len(p), maxForwardData-len(f.data))]...)
}

func (f *firstBytes) text() string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return string(f.data)
}

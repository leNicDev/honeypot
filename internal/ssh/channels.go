package ssh

import (
	"context"
	"io"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	gossh "golang.org/x/crypto/ssh"

	"honeypot/internal/event"
	"honeypot/internal/service"
	"honeypot/internal/shell"
)

// Limits for one connection.
const (
	maxSessions   = 10       // open at once; OpenSSH's MaxSessions
	maxOutput     = 32 << 20 // bytes sent per session
	maxCommandLog = 64 << 10 // bytes recorded per command line
	maxRecorded   = 4 << 20  // bytes of command lines and URLs before hanging up
)

func (h *Handler) serve(ctx context.Context, s *service.Session, client *gossh.ServerConn, method string, channels <-chan gossh.NewChannel, requests <-chan *gossh.Request) {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()

	user := client.User()
	var mu sync.Mutex
	recorded := 0
	emit := func(e event.Event, size int) {
		e.User.Name = user
		s.Emit(e)
		mu.Lock()
		defer mu.Unlock()
		if recorded += size + 100; recorded > maxRecorded {
			cancel()
			s.Conn.Close()
		}
	}
	record := func(line string, interactive bool) {
		emit(event.Event{
			Meta:    event.Meta{Action: event.CommandInput},
			Process: event.Process{CommandLine: truncate(line, maxCommandLog), Interactive: interactive},
		}, len(line))
	}
	visit := &visit{Session: h.host.NewSession(user, method, s.Source(), s.Destination(), record), client: client, emit: emit, protect: s.Protect, listening: map[uint32]func(){}}
	defer visit.Close()
	defer visit.stopAll()
	visit.Hangup = func() { s.Conn.Close() }
	visit.Uploaded = func(name string, size int64, sum string) {
		file := event.File{Path: truncate(name, maxCommandLog), Size: size}
		file.Hash.SHA256 = sum
		emit(event.Event{Meta: event.Meta{Action: event.FileUpload}, File: file}, len(name))
	}
	visit.Downloaded = func(url string) {
		emit(event.Event{Meta: event.Meta{Action: event.FileDownload}, URL: event.URL{Original: truncate(url, maxCommandLog)}}, len(url))
	}

	go s.Protect(func() { h.serveRequests(visit, requests) })
	var running sync.WaitGroup
	defer running.Wait()
	defer cancel()
	slots, forwards := make(chan struct{}, maxSessions), make(chan struct{}, maxForwards)
	for newChannel := range channels {
		if newChannel.ChannelType() == "direct-tcpip" {
			select {
			case forwards <- struct{}{}:
				running.Go(func() {
					defer func() { <-forwards }()
					s.Protect(func() { visit.forward(ctx, newChannel) })
				})
				continue
			default:
			}
		}
		if newChannel.ChannelType() == "tun@openssh.com" {
			gossh.SendDebug(client, "Server has rejected tunnel device forwarding")
		}
		if newChannel.ChannelType() != "session" {
			_ = newChannel.Reject(reasonFailed, "open failed")
			continue
		}
		visit.mu.Lock()
		// A session that was opened just before may get here after the request.
		refused := !visit.noSessions.IsZero() && time.Since(visit.noSessions) > time.Second
		visit.mu.Unlock()
		if refused {
			gossh.Disconnect(client, "Possible attack: attempt to open a session after additional sessions disabled")
			return
		}
		select {
		case slots <- struct{}{}:
		default:
			_ = newChannel.Reject(reasonFailed, "open failed")
			continue
		}
		channel, requests, err := newChannel.Accept()
		if err != nil {
			return
		}
		running.Go(func() {
			defer func() { <-slots }()
			s.Protect(func() { serveSession(ctx, s, visit, channel, requests) })
		})
	}
}

// serveSession handles one session channel: some setup requests, then a shell
// or a command.
func serveSession(ctx context.Context, s *service.Session, visit *visit, channel gossh.Channel, requests <-chan *gossh.Request) {
	ctx, cancel := context.WithCancel(ctx)
	defer channel.Close()
	var running sync.WaitGroup
	defer running.Wait()
	defer cancel()

	var tty *shell.TTY
	started := false
	env := map[string]string{}
	sent := new(atomic.Int64)
	stdout := &limitedWriter{w: channel, sent: sent, stop: cancel}
	stderr := &limitedWriter{w: channel.Stderr(), sent: sent, stop: cancel}

	for request := range requests {
		ok := false
		command := ""
		switch request.Type {
		case "pty-req":
			var msg struct {
				Term                         string
				Columns, Rows, Width, Height uint32
				Modes                        string
			}
			if tty != nil {
				gossh.Disconnect(visit.client, "Protocol error: you already have a pty.")
				return
			}
			if started || gossh.Unmarshal(request.Payload, &msg) != nil {
				break
			}
			tty = shell.NewTTY(ctx, struct {
				io.Reader
				io.Writer
			}{channel, stdout}, int(msg.Columns), int(msg.Rows))
			tty.SetModes(msg.Modes)
			env["TERM"] = truncate(msg.Term, 64)
			ok = true
		case "window-change":
			var msg struct{ Columns, Rows, Width, Height uint32 }
			if ok = gossh.Unmarshal(request.Payload, &msg) == nil; ok && tty != nil {
				tty.SetSize(int(msg.Columns), int(msg.Rows))
			}
		case "x11-req":
			if !started && env["DISPLAY"] == "" {
				env["DISPLAY"], ok = "localhost:10.0", true
			}
		case "auth-agent-req@openssh.com":
			if env["SSH_AUTH_SOCK"] == "" {
				env["SSH_AUTH_SOCK"], ok = shell.AgentSocket(), true
			}
		case "subsystem":
			var msg struct{ Name string }
			ok = !started && gossh.Unmarshal(request.Payload, &msg) == nil && msg.Name == "sftp"
			command = "/usr/lib/openssh/sftp-server"
		case "env":
			var msg struct{ Name, Value string }
			if gossh.Unmarshal(request.Payload, &msg) == nil && len(env) < 20 && len(msg.Value) < 256 &&
				(msg.Name == "LANG" || strings.HasPrefix(msg.Name, "LC_")) && len(msg.Name) < 32 { // OpenSSH's AcceptEnv on Ubuntu
				env[msg.Name] = msg.Value
				ok = true
			}
		case "shell":
			ok = !started
		case "exec":
			var msg struct{ Command string }
			ok = !started && gossh.Unmarshal(request.Payload, &msg) == nil
			command = msg.Command
		}
		runs := ok && (request.Type == "shell" || request.Type == "exec" || request.Type == "subsystem")
		if window, isOurs := channel.(interface{ OpenWindow() error }); isOurs && runs {
			_ = window.OpenWindow()
		}
		if request.WantReply {
			_ = request.Reply(ok, nil)
		}
		if !runs {
			continue
		}

		started = true
		s.SetNoDelay(true)
		run := visit.Login
		if request.Type != "shell" {
			run = func(ctx context.Context, in io.Reader, out, err io.Writer, tty *shell.TTY, env map[string]string) (status, signal int) {
				return visit.Exec(ctx, command, in, out, err, tty, env)
			}
		}
		if tty != nil {
			running.Go(func() { s.Protect(tty.Pump) })
		}
		running.Go(func() {
			s.Protect(func() {
				var status, signal int
				if tty != nil {
					status, signal = run(ctx, tty, tty, tty, tty, env)
				} else {
					status, signal = run(ctx, channel, stdout, stderr, nil, env)
					_ = channel.CloseWrite()
				}
				if signal != 0 {
					_, _ = channel.SendRequest("exit-signal", false, gossh.Marshal(struct {
						Signal         string
						Core           bool
						Text, Language string
					}{Signal: shell.SignalName(signal)}))
				} else {
					_, _ = channel.SendRequest("exit-status", false, gossh.Marshal(struct{ Status uint32 }{uint32(status)}))
				}
				if tty != nil {
					_ = channel.CloseWrite()
				}
				channel.Close() // ends the loop over requests
			})
		})
	}
}

// limitedWriter ends a session that produces endless output, so that nobody
// can use the sensor to waste its bandwidth.
type limitedWriter struct {
	w    io.Writer
	sent *atomic.Int64
	stop func()
}

func (l *limitedWriter) Write(p []byte) (int, error) {
	if l.sent.Add(int64(len(p))) > maxOutput {
		l.stop()
		return 0, io.ErrClosedPipe
	}
	return l.w.Write(p)
}

package ssh

import (
	"context"
	"crypto/ed25519"
	"crypto/md5"
	"encoding/hex"
	"io"
	"log/slog"
	"net"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	gossh "golang.org/x/crypto/ssh"

	"honeypot/internal/event"
	"honeypot/internal/service"
)

const testVersion = "SSH-2.0-OpenSSH_test"

var keyDir string // shared, because creating RSA keys is slow

func TestMain(m *testing.M) {
	dir, err := os.MkdirTemp("", "hostkeys")
	if err != nil {
		panic(err)
	}
	keyDir = dir
	code := m.Run()
	os.RemoveAll(dir)
	os.Exit(code)
}

type recorder struct {
	mu     sync.Mutex
	events []event.Event
}

func (r *recorder) Write(e event.Event) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.events = append(r.events, e)
}

// wait returns the events with this action once there are at least n.
func (r *recorder) wait(t *testing.T, action string, n int) []event.Event {
	t.Helper()
	for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline); time.Sleep(5 * time.Millisecond) {
		r.mu.Lock()
		var found []event.Event
		for _, e := range r.events {
			if e.Meta.Action == action {
				found = append(found, e)
			}
		}
		r.mu.Unlock()
		if len(found) >= n {
			return found
		}
	}
	t.Fatalf("fewer than %d %s events", n, action)
	return nil
}

func start(t *testing.T) (string, *recorder) {
	t.Helper()
	h, err := New(Options{HostKeyDir: keyDir, ServerVersion: testVersion, Hostname: "testhost", Accounts: map[string]string{"root": "123456"}})
	if err != nil {
		t.Fatal(err)
	}
	h.failDelay = func() time.Duration { return 0 }
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	rec := &recorder{}
	srv := &service.Server{
		Handler: h, Sink: rec, Log: slog.New(slog.DiscardHandler),
		Limiter:     service.NewLimiter(service.Limits{MaxConns: 100, MaxConnsPerSource: 100, RatePerMinute: 1000}),
		IdleTimeout: 5 * time.Second, SessionTimeout: 10 * time.Second,
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		if err := srv.Serve(ctx, ln); err != nil {
			t.Errorf("Serve: %v", err)
		}
	}()
	t.Cleanup(func() { cancel(); <-done })
	return ln.Addr().String(), rec
}

func login(addr, user string, auth ...gossh.AuthMethod) (*gossh.Client, error) {
	return gossh.Dial("tcp", addr, &gossh.ClientConfig{
		User: user, Auth: auth, HostKeyCallback: gossh.InsecureIgnoreHostKey(),
		ClientVersion: "SSH-2.0-testclient", Timeout: 5 * time.Second,
	})
}

func TestLogin(t *testing.T) {
	addr, rec := start(t)
	client, err := login(addr, "root", gossh.Password("123456"))
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	if got := string(client.ServerVersion()); got != testVersion {
		t.Errorf("server version = %s", got)
	}

	e := rec.wait(t, event.AuthAttempt, 1)[0]
	if e.Meta.Outcome != event.Success || e.User.Name != "root" || *e.Honeypot.Auth.Password != "123456" || e.Honeypot.SessionID == "" {
		t.Errorf("wrong event: %+v, %+v", e, e.Honeypot.Auth)
	}

	session, err := client.NewSession()
	if err != nil {
		t.Fatal(err)
	}
	if out, err := session.CombinedOutput("whoami; hostname"); err != nil || string(out) != "root\ntesthost\n" {
		t.Errorf("command gave %q, %v", out, err)
	}
	if e := rec.wait(t, event.CommandInput, 1)[0]; e.Process.CommandLine != "whoami; hostname" || e.Process.Interactive || e.User.Name != "root" {
		t.Errorf("wrong command event: %+v", e)
	}
	if conn, err := client.Dial("tcp", "192.0.2.1:80"); err == nil {
		conn.Close()
		t.Error("port forwarding was accepted")
	}
}

func session(t *testing.T) (*gossh.Session, *recorder) {
	t.Helper()
	addr, rec := start(t)
	client, err := login(addr, "root", gossh.Password("123456"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { client.Close() })
	session, err := client.NewSession()
	if err != nil {
		t.Fatal(err)
	}
	return session, rec
}

func TestExitStatusAndStreams(t *testing.T) {
	session, _ := session(t)
	var stdout, stderr strings.Builder
	session.Stdin, session.Stdout, session.Stderr = strings.NewReader("in"), &stdout, &stderr
	err := session.Run("cat; echo problem >&2; exit 42")
	if exit, ok := err.(*gossh.ExitError); !ok || exit.ExitStatus() != 42 {
		t.Errorf("error = %v", err)
	}
	if stdout.String() != "in" || stderr.String() != "problem\n" {
		t.Errorf("stdout %q, stderr %q", stdout.String(), stderr.String())
	}
}

func TestInteractiveShell(t *testing.T) {
	session, rec := session(t)
	if err := session.RequestPty("xterm", 24, 80, nil); err != nil {
		t.Fatal(err)
	}
	var out strings.Builder
	session.Stdin, session.Stdout = strings.NewReader("cd /tmp\rtty; pwd\rexit 3\r"), &out
	if err := session.Shell(); err != nil {
		t.Fatal(err)
	}
	if exit, ok := session.Wait().(*gossh.ExitError); !ok || exit.ExitStatus() != 3 {
		t.Error("wrong exit status")
	}
	for _, want := range []string{"Welcome to Ubuntu", "root@testhost:~# cd /tmp\r\n", "root@testhost:/tmp# tty; pwd\r\n", "/dev/pts/0\r\n/tmp\r\n", "logout\r\n"} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("output lacks %q:\n%q", want, out.String())
		}
	}
	events := rec.wait(t, event.CommandInput, 3)
	if len(events) != 3 || events[1].Process.CommandLine != "tty; pwd" || !events[1].Process.Interactive {
		t.Errorf("wrong command events: %+v", events)
	}
}

func TestScriptOnStandardInput(t *testing.T) {
	session, rec := session(t)
	var out strings.Builder
	session.Stdin, session.Stdout = strings.NewReader("x=5\nif true; then\necho $x\nfi\nread y\nvalue\necho $y\n"), &out
	if err := session.Shell(); err != nil {
		t.Fatal(err)
	}
	if err := session.Wait(); err != nil || out.String() != "5\nvalue\n" {
		t.Errorf("got %q, %v", out.String(), err)
	}
	if got := len(rec.wait(t, event.CommandInput, 6)); got != 6 {
		t.Errorf("%d command events, want 6", got) // all lines but the one read consumed
	}
}

func TestPasswordsAreRejectedAndRecorded(t *testing.T) {
	addr, rec := start(t)
	long := strings.Repeat("x", 5000)
	sent := []string{"", "1234567", "pass\nword", long}
	for _, password := range sent {
		if client, err := login(addr, "root", gossh.Password(password)); err == nil {
			client.Close()
			t.Errorf("password %.20q was accepted", password)
		}
	}
	if client, err := login(addr, "nobody", gossh.Password("123456")); err == nil {
		client.Close()
		t.Error("unknown user was accepted")
	}
	events := rec.wait(t, event.AuthAttempt, len(sent)+1)
	for i, password := range sent {
		if got := *events[i].Honeypot.Auth.Password; got != truncate(password, maxPasswordLog) {
			t.Errorf("recorded %.20q for %.20q", got, password)
		}
		if events[i].Meta.Outcome != event.Failure {
			t.Errorf("outcome = %s", events[i].Meta.Outcome)
		}
	}
}

func TestAttemptsPerConnectionAreLimited(t *testing.T) {
	addr, rec := start(t)
	tries := 0
	_, err := login(addr, "root", gossh.RetryableAuthMethod(gossh.PasswordCallback(func() (string, error) {
		tries++
		return "wrong", nil
	}), 50))
	if err == nil {
		t.Fatal("login succeeded")
	}
	if got := len(rec.wait(t, event.AuthAttempt, maxAuthTries)); got != maxAuthTries {
		t.Errorf("%d attempts recorded, want %d (client tried %d)", got, maxAuthTries, tries)
	}
}

func TestPublicKeyIsRejectedAndRecorded(t *testing.T) {
	addr, rec := start(t)
	_, key, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := gossh.NewSignerFromKey(key)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := login(addr, "git", gossh.PublicKeys(signer)); err == nil {
		t.Error("key was accepted")
	}
	e := rec.wait(t, event.AuthAttempt, 1)[0]
	auth := e.Honeypot.Auth
	if e.User.Name != "git" || auth.Method != "publickey" || auth.Password != nil ||
		auth.KeyType != "ssh-ed25519" || auth.KeyFingerprint != gossh.FingerprintSHA256(signer.PublicKey()) {
		t.Errorf("wrong event: %+v, %+v", e, auth)
	}
}

func TestClientFingerprint(t *testing.T) {
	addr, rec := start(t)
	_, err := gossh.Dial("tcp", addr, &gossh.ClientConfig{
		Config: gossh.Config{
			KeyExchanges: []string{"ecdh-sha2-nistp256"},
			Ciphers:      []string{"aes128-ctr", "aes256-ctr"},
			MACs:         []string{"hmac-sha2-256"},
		},
		User: "root", HostKeyCallback: gossh.InsecureIgnoreHostKey(), ClientVersion: "SSH-2.0-testclient",
	})
	if err == nil {
		t.Fatal("login without credentials succeeded")
	}
	const want = "ecdh-sha2-nistp256,ext-info-c,kex-strict-c-v00@openssh.com;aes128-ctr,aes256-ctr;hmac-sha2-256;none"
	sum := md5.Sum([]byte(want))
	info := rec.wait(t, event.SSHClient, 1)[0].Honeypot.SSH
	if info.ClientVersion != "SSH-2.0-testclient" || info.HasshAlgorithms != want || info.Hassh != hex.EncodeToString(sum[:]) {
		t.Errorf("wrong fingerprint: %+v", info)
	}
}

// The rejected inputs end where the server stops reading. Closing a connection
// with unread data resets it, and the client may then lose the answer. OpenSSH
// behaves the same way.
const invalidBanner = "Invalid SSH identification string.\r\n"

func TestClientsThatDoNotFinishTheHandshake(t *testing.T) {
	tests := map[string]struct {
		send   string
		answer string // after the server's version
		want   event.SSH
	}{
		"HTTP":              {"GET / HTTP/1.1\r\n", invalidBanner, event.SSH{InvalidBanner: "GET / HTTP/1.1"}},
		"empty line":        {"\r\n", invalidBanner, event.SSH{InvalidBanner: `\n`}},
		"binary, no line":   {"\x16\x03\x01\xff", "", event.SSH{InvalidBanner: `\x16\x03\x01\xff`}},
		"endless line":      {strings.Repeat("a", 8193), invalidBanner, event.SSH{InvalidBanner: strings.Repeat("a", 255)}},
		"old version":       {"SSH-1.5-x\n", "Protocol major versions differ.\r\n", event.SSH{ClientVersion: "SSH-1.5-x"}},
		"no software":       {"SSH-2.0\r\n", invalidBanner, event.SSH{ClientVersion: "SSH-2.0"}},
		"banner grab":       {"SSH-2.0-Go\r\n", "", event.SSH{ClientVersion: "SSH-2.0-Go"}},
		"partial version":   {"SSH-2.0-x", "", event.SSH{ClientVersion: "SSH-2.0-x"}},
		"oversized packet":  {"SSH-2.0-x\r\n\xff\xff\xff\xff\x04", "", event.SSH{ClientVersion: "SSH-2.0-x"}},
		"malformed kexinit": {"SSH-2.0-x\r\n\x00\x00\x00\x0c\x04\x14aaaaaa0000", "", event.SSH{ClientVersion: "SSH-2.0-x"}},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			addr, rec := start(t)
			conn, err := net.Dial("tcp", addr)
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()
			conn.SetDeadline(time.Now().Add(3 * time.Second))
			io.WriteString(conn, tt.send)
			conn.(*net.TCPConn).CloseWrite()
			got, readErr := io.ReadAll(conn)
			if !strings.HasPrefix(string(got), testVersion+"\r\n"+tt.answer) {
				t.Errorf("server answered %q, %v", got, readErr)
			}
			rec.wait(t, event.ConnectionClose, 1)
			if found := rec.wait(t, event.SSHClient, 1); len(found) != 1 || *found[0].Honeypot.SSH != tt.want {
				t.Errorf("got %+v, want %+v", found[0].Honeypot.SSH, tt.want)
			}
		})
	}
}

func TestSilentClientLeavesNoClientEvent(t *testing.T) {
	addr, rec := start(t)
	conn, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	conn.Close()
	rec.wait(t, event.ConnectionClose, 1)
	if found := rec.wait(t, event.SSHClient, 0); len(found) != 0 {
		t.Errorf("unexpected event %+v", found[0].Honeypot.SSH)
	}
}

func TestHostKeysPersist(t *testing.T) {
	first, err := loadHostKeys(keyDir)
	if err != nil {
		t.Fatal(err)
	}
	second, err := loadHostKeys(keyDir)
	if err != nil {
		t.Fatal(err)
	}
	for i := range first {
		if a, b := gossh.FingerprintSHA256(first[i].PublicKey()), gossh.FingerprintSHA256(second[i].PublicKey()); a != b {
			t.Errorf("key %d changed from %s to %s", i, a, b)
		}
	}
}

// The parser runs in a goroutine of the SSH library, where a panic would stop
// the whole sensor.
func FuzzSniffer(f *testing.F) {
	kex := gossh.Marshal(kexInit{KexAlgos: []string{"a", "b"}, CiphersClientServer: []string{"c"}})
	packet := append([]byte("SSH-2.0-x\r\n\x00\x00\x00"), byte(len(kex)+5), 4)
	f.Add(append(append(packet, kex...), 0, 0, 0, 0), 3)
	f.Add([]byte("GET / HTTP/1.1\r\n"), 100)
	f.Fuzz(func(t *testing.T, data []byte, chunk int) {
		reports := 0
		s := &sniffer{report: func(event.SSH) { reports++ }}
		for chunk = max(chunk, 1); len(data) > 0 && !s.done; {
			n := min(chunk, len(data))
			s.buf = append(s.buf, data[:n]...)
			data = data[n:]
			if s.parse() {
				s.finishLocked()
			}
		}
		s.finish()
		if reports > 1 {
			t.Errorf("reported %d times", reports)
		}
	})
}

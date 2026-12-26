package shell

import (
	"context"
	"io"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"
)

// screen collects what a terminal shows.
type screen struct {
	mu   sync.Mutex
	text strings.Builder
	seen int
}

func (s *screen) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.text.Write(p)
}

// expect waits for text to appear after whatever was expected before.
func (s *screen) expect(t *testing.T, want string) {
	t.Helper()
	var text string
	for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline); time.Sleep(2 * time.Millisecond) {
		s.mu.Lock()
		text = s.text.String()[s.seen:]
		if i := strings.Index(text, want); i >= 0 {
			s.seen += i + len(want)
			s.mu.Unlock()
			return
		}
		s.mu.Unlock()
	}
	t.Fatalf("no %q in %q", want, text)
}

func openTTY(t *testing.T) (keys func(string), show *screen, exited chan int, recorded *[]string) {
	t.Helper()
	in, out := io.Pipe()
	show, exited, recorded = &screen{}, make(chan int, 1), new([]string)
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(func() { cancel(); out.Close() })
	tty := NewTTY(ctx, struct {
		io.Reader
		io.Writer
	}{in, show}, 80, 24)
	s := newSession("root")
	s.Record = func(line string, _ bool) { *recorded = append(*recorded, line) }
	go tty.Pump()
	go func() {
		status, _ := s.Login(ctx, tty, tty, tty, tty, nil)
		exited <- status
	}()
	show.expect(t, "root@web01:~# ")
	return func(s string) { io.WriteString(out, s) }, show, exited, recorded
}

func TestTerminal(t *testing.T) {
	keys, show, exited, recorded := openTTY(t)
	const prompt = "root@web01:~# "

	keys("echo hi\r")
	show.expect(t, "echo hi\r\nhi\r\n"+prompt)
	keys("nosuch\r")
	show.expect(t, "nosuch: command not found\r\n"+prompt)

	keys("sleep 1000\r")
	show.expect(t, "sleep 1000\r\n")
	time.Sleep(50 * time.Millisecond)
	keys("\x03")
	show.expect(t, "^C\r\n"+prompt)
	keys("echo $?\r")
	show.expect(t, "130\r\n"+prompt)

	keys("half a line\x03")
	show.expect(t, "^C\r\n"+prompt)
	keys("echo clean\r")
	show.expect(t, "\r\nclean\r\n"+prompt)

	keys("cat\r")
	show.expect(t, "cat\r\n")
	keys("abc\r")
	show.expect(t, "abc\r\nabc\r\n")
	keys("\x04")
	show.expect(t, prompt)
	keys("cat > /tmp/f\r")
	time.Sleep(50 * time.Millisecond)
	keys("data\r")
	show.expect(t, "data\r\n")
	time.Sleep(50 * time.Millisecond)
	keys("\x03")
	show.expect(t, "^C\r\n"+prompt)
	keys("cat /tmp/f\r")
	show.expect(t, "\r\ndata\r\n"+prompt)

	keys("cat\rpasted\r\x04echo after\r") // all at once: bash has turned off the echo
	show.expect(t, "cat\r\npasted\r\n"+prompt+"echo after\r\nafter\r\n"+prompt)

	keys("for i in 1 2; do\r")
	show.expect(t, "> ")
	keys("echo n$i\rdone\r")
	show.expect(t, "n1\r\nn2\r\n"+prompt)

	keys("cat /etc/hostn\t\r")
	show.expect(t, "web01\r\n"+prompt)
	keys("\x1b[A\r") // up arrow
	show.expect(t, "web01\r\n"+prompt)
	keys("ll -d /tmp\r")
	show.expect(t, "drwxrwxrwt")
	show.expect(t, prompt)

	keys("passwd\r")
	show.expect(t, "New password: ")
	keys("s3cret\r")
	show.expect(t, "Retype new password: ")
	keys("s3cret\r")
	show.expect(t, "updated successfully\r\n"+prompt)
	if strings.Contains(show.text.String(), "s3cret") {
		t.Error("the password was shown")
	}

	keys("sh\r")
	show.expect(t, "\r\n# ")
	keys("cd /\r")
	show.expect(t, "# ")
	keys("while :; do :; done\r")
	time.Sleep(50 * time.Millisecond)
	keys("\x03")
	show.expect(t, "^C\r\n# ")
	keys("\x03")
	show.expect(t, "^C\r\n# ")
	keys("exit\r")
	show.expect(t, prompt)

	keys("sudo su ubuntu\r")
	show.expect(t, "ubuntu@web01:/root$ ")
	keys("exit\r")
	show.expect(t, prompt)
	keys("sudo su - ubuntu\r")
	show.expect(t, "ubuntu@web01:~$ ")
	keys("exit\r")
	show.expect(t, prompt)

	keys("if )\r")
	show.expect(t, "-bash: syntax error near unexpected token")
	show.expect(t, prompt)
	keys("\x04")
	select {
	case <-exited:
	case <-time.After(5 * time.Second):
		t.Fatal("Ctrl-D did not log out")
	}
	for _, line := range *recorded {
		if line == "abc" || line == "s3cret" {
			t.Errorf("input of a command was recorded as a command: %q", line)
		}
	}
	if (*recorded)[0] != "echo hi" {
		t.Errorf("recorded %q", *recorded)
	}
}

func TestPythonPrompt(t *testing.T) {
	t.Parallel()
	keys, show, _, recorded := openTTY(t)
	keys("python3\r")
	show.expect(t, ">>> ")
	keys("x = 20\r")
	show.expect(t, "x = 20\r\n>>> ")
	keys("x * 2 + 2\r")
	show.expect(t, "\r\n42\r\n>>> ")
	keys("for i in range(2):\r")
	show.expect(t, "\r\n... ")
	keys("    print(i, 'a')\r")
	show.expect(t, "\r\n... ")
	keys("\r")
	show.expect(t, "0 a\r\n1 a\r\n>>> ")
	keys("nope\r")
	show.expect(t, "File \"<stdin>\", line 1, in <module>\r\nNameError: name 'nope' is not defined. Did you mean: 'None'?\r\n>>> ")
	keys("import pty; pty.spawn('/bin/bash')\r")
	show.expect(t, "root@web01:~# ")
	keys("exit\r")
	show.expect(t, ">>> ")
	keys("exit()\r")
	show.expect(t, "root@web01:~# ")
	if len(*recorded) < 9 {
		t.Errorf("recorded only %q", *recorded)
	}
}

// visitWithTerminal opens a terminal, types a command and leaves.
func visitWithTerminal(t *testing.T, s *Session, typed, want string) {
	t.Helper()
	in, out := io.Pipe()
	defer out.Close()
	show := &screen{}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	tty := NewTTY(ctx, struct {
		io.Reader
		io.Writer
	}{in, show}, 80, 24)
	go tty.Pump()
	done := make(chan struct{})
	go func() { defer close(done); s.Login(ctx, tty, tty, tty, tty, nil) }()
	show.expect(t, "# ")
	io.WriteString(out, typed)
	show.expect(t, want)
	io.WriteString(out, "exit\r")
	<-done
	s.Close()
}

func TestHistoryIsKept(t *testing.T) {
	t.Parallel()
	client, host := nextClient(), NewHost("web01", Installation{}, nil)
	open := func() *Session {
		return host.NewSession("root", "password", client, netip.MustParseAddrPort("198.51.100.7:22"), func(string, bool) {})
	}
	visitWithTerminal(t, open(), "echo first visit\r", "\r\nfirst visit\r\n")
	visitWithTerminal(t, open(), "cat .bash_history; unset HISTFILE; echo hidden\r", "echo first visit\r\nexit\r\nhidden")
	visitWithTerminal(t, open(), "tail -n 2 .bash_history\r", "\r\necho first visit\r\nexit\r\nroot@")
}

// Keys that send signals reach a command that was given with the connection.
func TestSignalsWithoutPrompt(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct{ command, keys, want string }{
		{"echo go; sleep 100; echo never", "\x03", "go\r\n^C"},
		{"echo go; sleep 100; echo never", "\x1a\x1c", "go\r\n^Z^\\"},
		{"trap 'echo trapped' INT; echo go; sleep 1; read x; echo $x", "\x03", "trapped"},
		{"cat", "\x03", "^C"},
	} {
		if shown := typed(t, newSession("root"), tt.command, 80, 24, tt.keys); !strings.Contains(shown, tt.want) || strings.Contains(shown, "never") {
			t.Errorf("%s: %q", tt.command, shown)
		}
	}
}

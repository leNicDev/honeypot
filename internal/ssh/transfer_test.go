package ssh

import (
	"bufio"
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/pem"
	"io"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	gossh "golang.org/x/crypto/ssh"

	"honeypot/internal/event"
)

// TestFileTransfer copies files with the programs of the machine.
func TestFileTransfer(t *testing.T) {
	addr, rec := start(t)
	_, port, _ := net.SplitHostPort(addr)
	dir := t.TempDir()
	public, private, _ := ed25519.GenerateKey(rand.Reader)
	key, _ := gossh.NewPublicKey(public)
	block, err := gossh.MarshalPrivateKey(private, "")
	if err != nil {
		t.Fatal(err)
	}
	data := make([]byte, 200_000)
	rand.Read(data)
	for name, content := range map[string][]byte{"key": pem.EncodeToMemory(block), "up": data, "batch": []byte("put up /tmp/one\nchmod 755 /tmp/one\nrename /tmp/one /tmp/two\nget /tmp/two down\nmkdir /tmp/d\nls -l /tmp/two\n-rm /nope\nget /etc/hostname\n")} {
		if err := os.WriteFile(filepath.Join(dir, name), content, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	client, err := login(addr, "root", gossh.Password("123456"))
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	remote := func(command string) string {
		session, err := client.NewSession()
		if err != nil {
			t.Fatal(err)
		}
		out, _ := session.CombinedOutput(command)
		return string(out)
	}
	remote("echo '" + strings.TrimSpace(string(gossh.MarshalAuthorizedKey(key))) + "' >> .ssh/authorized_keys")
	run := func(t *testing.T, program string, args ...string) string {
		path, err := exec.LookPath(program)
		if err != nil {
			t.Skip("no " + program + " program")
		}
		options := []string{"-F", "none", "-P", port, "-i", "key", "-o", "BatchMode=yes", "-o", "IdentitiesOnly=yes", "-o", "IdentityAgent=none", "-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=known"}
		cmd := exec.CommandContext(t.Context(), path, append(options, args...)...)
		cmd.Dir = dir
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("%s %v: %v\n%s", program, args, err, out)
		}
		return string(out)
	}
	local := func(t *testing.T, name string, want []byte) {
		if got, err := os.ReadFile(filepath.Join(dir, name)); err != nil || !bytes.Equal(got, want) {
			t.Errorf("%s: %d bytes, %v", name, len(got), err)
		}
	}
	t.Run("sftp", func(t *testing.T) {
		out := run(t, "sftp", "-b", "batch", "root@127.0.0.1")
		if !strings.Contains(out, "-rwxr-xr-x") || !strings.Contains(out, "/nope") {
			t.Errorf("sftp printed %s", out)
		}
		local(t, "down", data)
		local(t, "hostname", []byte("testhost\n"))
		if got := remote("stat -c %a%s%F /tmp/two /tmp/d; sha256sum < /tmp/two"); got != "755200000regular file\n7554096directory\n"+sum(data)+"  -\n" {
			t.Errorf("the server has %s", got)
		}
	})
	for name, option := range map[string]string{"old scp": "-O", "scp": "-p"} {
		t.Run(name, func(t *testing.T) {
			run(t, "scp", option, "up", "root@127.0.0.1:/tmp/three")
			run(t, "scp", option, "root@127.0.0.1:/tmp/three", "back")
			local(t, "back", data)
			run(t, "scp", option, "-r", "root@127.0.0.1:/etc/cron.d", "tree")
			if _, err := os.Stat(filepath.Join(dir, "tree", "e2scrub_all")); err != nil {
				t.Error(err)
			}
		})
	}
	if _, err := exec.LookPath("sftp"); err != nil {
		return
	}
	for _, e := range rec.wait(t, event.FileUpload, 1) {
		if e.File.Size != int64(len(data)) || e.File.Hash.SHA256 != sum(data) || !strings.HasPrefix(e.File.Path, "/tmp/") {
			t.Errorf("wrong event: %+v", e.File)
		}
	}
}

func sum(data []byte) string {
	h := sha256.Sum256(data)
	return hex.EncodeToString(h[:])
}

func TestPortForwarding(t *testing.T) {
	addr, rec := start(t)
	client, err := login(addr, "root", gossh.Password("123456"))
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	conn, err := client.Dial("tcp", "127.0.0.1:22")
	if err != nil {
		t.Fatal(err)
	}
	if line, err := bufio.NewReader(conn).ReadString('\n'); !strings.HasPrefix(line, "SSH-2.0-") {
		t.Errorf("the SSH port answers %q, %v", line, err)
	}
	conn.Close()
	if _, err := client.Dial("tcp", "127.0.0.1:1"); err == nil || !strings.Contains(err.Error(), "Connection refused") {
		t.Errorf("a closed port: %v", err)
	}
	if conn, err := client.Dial("tcp", "example.com:80"); err != nil {
		t.Error(err)
	} else {
		io.WriteString(conn, "GET / HTTP/1.0\r\nHost: example.com\r\n\r\n")
		conn.SetDeadline(time.Now().Add(5 * time.Second))
		if answer, _ := io.ReadAll(io.LimitReader(conn, 1<<20)); len(answer) > 0 && !bytes.HasPrefix(answer, []byte("HTTP/1.")) {
			t.Errorf("the web server answers %.100q", answer)
		}
		conn.Close()
	}
	ln, err := client.Listen("tcp", "0.0.0.0:0")
	if err != nil {
		t.Fatal(err)
	}
	if err := ln.Close(); err != nil {
		t.Error(err)
	}
	if _, err := client.Listen("tcp", "0.0.0.0:22"); err == nil {
		t.Error("the port of the server itself can be used")
	}
	var web, listened bool
	for _, e := range rec.wait(t, event.PortForward, 5) {
		f := e.Honeypot.Forward
		web = web || f.Host == "example.com" && f.Port == 80 && strings.HasPrefix(f.Data, "GET / ")
		listened = listened || f.Listen && f.Host == "0.0.0.0"
	}
	if !web || !listened {
		t.Errorf("events are missing: web %v, listen %v", web, listened)
	}
}

// A command of the fake shell reaches the client through the port of ssh -R.
func TestRemoteForwarding(t *testing.T) {
	addr, _ := start(t)
	client, err := login(addr, "root", gossh.Password("123456"))
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	ln, err := client.Listen("tcp", "127.0.0.1:8765")
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			t.Error(err)
			return
		}
		defer conn.Close()
		line, _ := bufio.NewReader(conn).ReadString('\n')
		io.WriteString(conn, "got "+line)
	}()
	session, err := client.NewSession()
	if err != nil {
		t.Fatal(err)
	}
	defer session.Close()
	out, err := session.Output("ss -ltn | grep -c 127.0.0.1:8765; echo hello | nc -q 1 127.0.0.1 8765")
	if string(out) != "1\ngot hello\n" {
		t.Errorf("%q, %v", out, err)
	}
	if err := ln.Close(); err != nil {
		t.Error(err)
	}
}

// Sessions of screen can be left and taken up by another login.
func TestScreenAcrossLogins(t *testing.T) {
	addr, _ := start(t)
	enter := func(commands ...string) string {
		client, err := login(addr, "root", gossh.Password("123456"))
		if err != nil {
			t.Fatal(err)
		}
		defer client.Close()
		session, err := client.NewSession()
		if err != nil {
			t.Fatal(err)
		}
		defer session.Close()
		if err := session.RequestPty("xterm", 24, 80, gossh.TerminalModes{}); err != nil {
			t.Fatal(err)
		}
		in, _ := session.StdinPipe()
		out, _ := session.StdoutPipe()
		if err := session.Shell(); err != nil {
			t.Fatal(err)
		}
		go func() {
			for _, command := range commands {
				time.Sleep(200 * time.Millisecond)
				io.WriteString(in, command)
			}
		}()
		text, _ := io.ReadAll(out)
		return string(text)
	}
	if got := enter("screen -S keep bash\r", "echo $((6*7)) kept\r", "\x01d", "exit\r"); !strings.Contains(got, "[detached from ") {
		t.Fatalf("%q", got)
	}
	if got := enter("screen -r keep\r", "exit\r", "exit\r"); !strings.Contains(got, "42 kept") || !strings.Contains(got, "[screen is terminating]") {
		t.Fatalf("%q", got)
	}
}

// FuzzSFTP sends packets of any kind to the file transfer server.
func FuzzSFTP(f *testing.F) {
	join := func(packets ...[]byte) []byte { return bytes.Join(packets, nil) }
	text := func(s string) []byte { return append(binary.BigEndian.AppendUint32(nil, uint32(len(s))), s...) }
	packet := func(kind byte, parts ...[]byte) []byte {
		body := append([]byte{kind, 0, 0, 0, 1}, join(parts...)...)
		return append(binary.BigEndian.AppendUint32(nil, uint32(len(body))), body...)
	}
	number := func(n uint32) []byte { return binary.BigEndian.AppendUint32(nil, n) }
	handle := text("\x00\x00\x00\x00")
	f.Add(join(packet(3, text("/tmp/x"), number(0x1a), number(0)), packet(6, handle, number(0), number(5), text("data")), packet(5, handle, number(0), number(0), number(100)), packet(4, handle)))
	f.Add(join(packet(11, text("/etc")), packet(12, handle), packet(12, handle), packet(4, handle)))
	f.Add(join(packet(16, text("../..")), packet(17, text("/etc/passwd")), packet(9, text("/tmp"), number(4), number(0o777)), packet(14, text("/a"), number(0)), packet(18, text("/a"), text("/b")), packet(15, text("/b"))))
	f.Add(join(packet(200, text("statvfs@openssh.com"), text("/")), packet(200, text("limits@openssh.com")), packet(20, text("/a"), text("/b")), packet(19, text("/b"))))
	f.Add([]byte("\xff\xff\xff\xff\x03"))
	from := netip.MustParseAddrPort("192.0.2.1:22")
	h, err := New(Options{HostKeyDir: f.TempDir(), ServerVersion: testVersion, Hostname: "testhost", Accounts: map[string]string{"root": "x"}})
	if err != nil {
		f.Fatal(err)
	}
	f.Fuzz(func(t *testing.T, packets []byte) {
		s := h.host.NewSession("root", "password", from, from, func(string, bool) {})
		defer s.Close()
		in := append([]byte{0, 0, 0, 5, 1, 0, 0, 0, 3}, packets...)
		begin := time.Now()
		s.Exec(t.Context(), "/usr/lib/openssh/sftp-server", bytes.NewReader(in), io.Discard, io.Discard, nil, nil)
		if took := time.Since(begin); took > 3*time.Second {
			t.Errorf("took %s", took)
		}
	})
}

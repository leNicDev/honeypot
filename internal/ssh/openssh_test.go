package ssh

import (
	"bufio"
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/binary"
	"encoding/pem"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	gossh "golang.org/x/crypto/ssh"

	"honeypot/internal/event"
)

// The lists of OpenSSH 9.6p1, from its myproposal.h and kex.c.
const (
	opensshKex     = "sntrup761x25519-sha512@openssh.com,curve25519-sha256,curve25519-sha256@libssh.org,ecdh-sha2-nistp256,ecdh-sha2-nistp384,ecdh-sha2-nistp521,diffie-hellman-group-exchange-sha256,diffie-hellman-group16-sha512,diffie-hellman-group18-sha512,diffie-hellman-group14-sha256"
	opensshKeys    = "rsa-sha2-512,rsa-sha2-256,ecdsa-sha2-nistp256,ssh-ed25519"
	opensshCiphers = "chacha20-poly1305@openssh.com,aes128-ctr,aes192-ctr,aes256-ctr,aes128-gcm@openssh.com,aes256-gcm@openssh.com"
	opensshMACs    = "umac-64-etm@openssh.com,umac-128-etm@openssh.com,hmac-sha2-256-etm@openssh.com,hmac-sha2-512-etm@openssh.com,hmac-sha1-etm@openssh.com,umac-64@openssh.com,umac-128@openssh.com,hmac-sha2-256,hmac-sha2-512,hmac-sha1"
)

func readPlainPacket(r io.Reader) ([]byte, error) {
	head := make([]byte, 5)
	if _, err := io.ReadFull(r, head); err != nil {
		return nil, err
	}
	rest := make([]byte, binary.BigEndian.Uint32(head)-1)
	_, err := io.ReadFull(r, rest)
	return rest[:len(rest)-int(head[4])], err
}

func TestHandshakeMatchesOpenSSH(t *testing.T) {
	addr, _ := start(t)
	conn, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(5 * time.Second))
	io.WriteString(conn, "SSH-2.0-x\r\n")
	r := bufio.NewReader(conn)
	r.ReadString('\n')
	packet, err := readPlainPacket(r)
	if err != nil {
		t.Fatal(err)
	}
	var init kexInit
	if err := gossh.Unmarshal(packet, &init); err != nil {
		t.Fatal(err)
	}
	for _, tt := range []struct {
		got  []string
		want string
	}{
		{init.KexAlgos, opensshKex + ",ext-info-s,kex-strict-s-v00@openssh.com"},
		{init.ServerHostKeyAlgos, opensshKeys},
		{init.CiphersClientServer, opensshCiphers},
		{init.CiphersServerClient, opensshCiphers},
		{init.MACsClientServer, opensshMACs},
		{init.MACsServerClient, opensshMACs},
		{init.CompressionClientServer, "none,zlib@openssh.com"},
		{init.CompressionServerClient, "none,zlib@openssh.com"},
	} {
		if got := strings.Join(tt.got, ","); got != tt.want {
			t.Errorf("got  %s\nwant %s", got, tt.want)
		}
	}

	conn.Write([]byte("\xff\xff\xff\xff\x04aaaaaaaaaaaaaaaa"))
	if packet, err = readPlainPacket(r); err == nil {
		t.Errorf("bad packet length was answered with %q", packet)
	}
}

// TestOpenSSHClient connects with the ssh program of this machine, if there is
// one, using every algorithm it shares with the server. It logs in with a key
// that an earlier visit has added.
func TestOpenSSHClient(t *testing.T) {
	ssh, err := exec.LookPath("ssh")
	if err != nil {
		t.Skip("no ssh program")
	}
	addr, rec := start(t)
	_, port, _ := net.SplitHostPort(addr)
	public, private, _ := ed25519.GenerateKey(rand.Reader)
	key, err := gossh.NewPublicKey(public)
	if err != nil {
		t.Fatal(err)
	}
	client, err := login(addr, "root", gossh.Password("123456"))
	if err != nil {
		t.Fatal(err)
	}
	session, err := client.NewSession()
	if err != nil {
		t.Fatal(err)
	}
	if out, err := session.CombinedOutput("echo '" + strings.TrimSpace(string(gossh.MarshalAuthorizedKey(key))) + " bot' >> .ssh/authorized_keys"); err != nil || len(out) > 0 {
		t.Fatalf("%s, %v", out, err)
	}
	client.Close()

	dir := t.TempDir()
	block, err := gossh.MarshalPrivateKey(private, "")
	if err != nil {
		t.Fatal(err)
	}
	identity := filepath.Join(dir, "key")
	if err := os.WriteFile(identity, pem.EncodeToMemory(block), 0o600); err != nil {
		t.Fatal(err)
	}
	run := func(t *testing.T, stdin []byte, command string, options ...string) (string, string) {
		args := append([]string{"-F", "none", "-p", port, "-i", identity, "-o", "BatchMode=yes", "-o", "IdentitiesOnly=yes", "-o", "IdentityAgent=none",
			"-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=" + filepath.Join(dir, "known")}, options...)
		cmd := exec.CommandContext(t.Context(), ssh, append(args, "root@127.0.0.1", command)...)
		var stdout, stderr bytes.Buffer
		cmd.Stdin, cmd.Stdout, cmd.Stderr = bytes.NewReader(stdin), &stdout, &stderr
		if err := cmd.Run(); err != nil {
			t.Errorf("%v: %v\n%s", options, err, stderr.String())
		}
		return stdout.String(), stderr.String()
	}
	supported := func(kind string) string {
		out, _ := exec.Command(ssh, "-Q", kind).Output()
		return "\n" + strings.ReplaceAll(string(out), "\r", "") + "\n"
	}

	data := make([]byte, 300_000)
	rand.Read(data[:100_000]) // and the rest compresses well
	for _, tt := range []struct{ query, option, names string }{
		{"kex", "KexAlgorithms", opensshKex},
		{"mac", "Ciphers=aes128-ctr -o MACs", opensshMACs},
		{"cipher", "Ciphers", opensshCiphers},
		{"cipher", "Compression=yes -o Ciphers", opensshCiphers},
		{"key", "HostKeyAlgorithms", opensshKeys},
	} {
		known := supported(tt.query)
		for name := range strings.SplitSeq(tt.names, ",") {
			if tt.query != "key" && !strings.Contains(known, "\n"+name+"\n") {
				continue
			}
			t.Run(name, func(t *testing.T) {
				options := append([]string{"-o"}, strings.Fields(tt.option+"="+name)...)
				if got, _ := run(t, data, "cat", options...); got != string(data) {
					t.Errorf("%v: %d bytes came back of %d", options, len(got), len(data))
				}
			})
		}
	}

	// Changing keys in the middle.
	if got, _ := run(t, data, "cat", "-o", "RekeyLimit=64K", "-C"); got != string(data) {
		t.Errorf("rekeying: %d bytes came back of %d", len(got), len(data))
	}

	_, log := run(t, nil, "sleep 1", "-vvv", "-o", "UpdateHostKeys=yes")
	for _, want := range []string{
		"server-sig-algs=<ssh-ed25519,ecdsa-sha2-nistp256,ecdsa-sha2-nistp384,ecdsa-sha2-nistp521,sk-ssh-ed25519@openssh.com,sk-ecdsa-sha2-nistp256@openssh.com,rsa-sha2-512,rsa-sha2-256>",
		"publickey-hostbound@openssh.com=<0>", "ping@openssh.com=<0>",
		"Authentications that can continue: publickey,password",
		"open confirm rwindow 0 rmax 32768", "rcvd adjust 2097152",
	} {
		if !strings.Contains(log, want) {
			t.Errorf("client log lacks %q", want)
		}
	}
	for _, name := range []string{"ssh-rsa ", "ecdsa-sha2-nistp256 ", "ssh-ed25519 "} { // learned with proof
		if known, _ := os.ReadFile(filepath.Join(dir, "known")); !strings.Contains(string(known), name) {
			t.Errorf("client did not learn the %skey", name)
		}
	}
	if t.Failed() {
		t.Log(log)
	}

	events := rec.wait(t, event.AuthAttempt, 2)
	if e := events[len(events)-1]; e.Meta.Outcome != event.Success || e.Honeypot.Auth.KeyFingerprint != gossh.FingerprintSHA256(key) {
		t.Errorf("wrong event: %+v, %+v", e, e.Honeypot.Auth)
	}
	if out, _ := run(t, nil, "tail -4 /var/log/auth.log"); !strings.Contains(out, "Accepted publickey for root from 127.0.0.1 port ") ||
		!strings.Contains(out, "ssh2: ED25519 "+gossh.FingerprintSHA256(key)) {
		t.Errorf("auth.log: %s", out)
	}
}

func TestChangedPassword(t *testing.T) {
	addr, _ := start(t)
	runCommand := func(password, command string) string {
		t.Helper()
		client, err := login(addr, "root", gossh.Password(password))
		if err != nil {
			t.Fatalf("password %s: %v", password, err)
		}
		defer client.Close()
		session, err := client.NewSession()
		if err != nil {
			t.Fatal(err)
		}
		out, err := session.CombinedOutput(command)
		if err != nil {
			t.Errorf("%s: %v", command, err)
		}
		return string(out)
	}
	runCommand("123456", "echo mine > /root/note; echo root:changed1 | chpasswd")
	if client, err := login(addr, "root", gossh.Password("123456")); err == nil {
		client.Close()
		t.Error("the old password still works")
	}
	if got := runCommand("changed1", `cat note; usermod -p "$(openssl passwd -6 -salt ab changed2)" root`); got != "mine\n" {
		t.Errorf("the file is gone: %q", got)
	}
	runCommand("changed2", "true")
}

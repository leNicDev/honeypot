package shell

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"io"
	"net/netip"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"honeypot/internal/vfs"
)

// sshBanner is what the SSH server of the fake host says first.
const sshBanner = "SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13.20"

// connection is a made-up network connection. What the other side answers is
// computed here; nothing leaves the honeypot.
type connection struct {
	ctx    context.Context
	answer func(sent []byte) (reply []byte, rest []byte, end bool)

	mu       sync.Mutex
	sent     []byte
	received []byte
	ended    bool
	eof      bool          // whether the other side sends nothing more, but still reads
	peer     *connection   // the other end, if that is a program
	changed  chan struct{} // closed when there is something to read
	notify   func()        // called then, if set
	closed   func()        // tells the other side, if that is not nil
}

func (c *connection) wake() {
	close(c.changed)
	c.changed = make(chan struct{})
	if c.notify != nil {
		c.notify()
	}
}

func (c *connection) Read(p []byte) (int, error) {
	for {
		c.mu.Lock()
		if len(c.received) > 0 {
			n := copy(p, c.received)
			c.received = c.received[n:]
			c.mu.Unlock()
			return n, nil
		}
		ended, changed := c.over(), c.changed
		c.mu.Unlock()
		if ended {
			return 0, io.EOF
		}
		select {
		case <-c.ctx.Done():
			return 0, c.ctx.Err()
		case <-changed:
		}
	}
}

func (c *connection) Write(p []byte) (int, error) {
	c.mu.Lock()
	if c.ended {
		c.mu.Unlock()
		return 0, vfs.Error("Broken pipe")
	}
	c.sent = append(c.sent, p...)
	sent := c.sent
	if len(sent) > maxValue { // nobody listens to that much
		c.sent = nil
	}
	c.mu.Unlock()
	reply, rest, end := c.answer(sent)
	c.mu.Lock()
	defer c.mu.Unlock()
	c.sent = rest
	c.received = append(c.received, reply...)
	c.ended = c.ended || end
	c.wake()
	return len(p), nil
}

// over reports whether nothing more will arrive. c.mu must be held.
func (c *connection) over() bool { return c.ended || c.eof }

// CloseWrite tells the other side that nothing more will be sent.
func (c *connection) CloseWrite() {
	if c.peer == nil {
		_ = c.Close()
		return
	}
	c.peer.mu.Lock()
	defer c.peer.mu.Unlock()
	c.peer.eof = true
	c.peer.wake()
}

func (c *connection) Close() error {
	c.mu.Lock()
	ended, closed := c.ended, c.closed
	c.closed = nil
	if !ended {
		c.ended = true
		c.wake()
	}
	c.mu.Unlock()
	if closed != nil {
		closed()
	}
	return nil
}

// dial imitates a TCP connection to an address that has been looked up.
func (c *call) dial(ip netip.Addr, host, port string) (*connection, error) {
	conn := &connection{ctx: c.ctx, changed: make(chan struct{}), answer: func(sent []byte) ([]byte, []byte, bool) { return nil, nil, false }}
	if ip.IsLoopback() || ip == c.Server.Addr().Unmap() {
		if port == "22" || port == itoa(int(c.Server.Port())) {
			conn.received = []byte(sshBanner + "\r\n")
			conn.answer = func(sent []byte) ([]byte, []byte, bool) {
				line, _, whole := strings.Cut(string(sent), "\n")
				if whole && !strings.HasPrefix(line, "SSH-") {
					return []byte("Invalid SSH identification string.\r\n"), nil, true
				}
				return nil, sent, false
			}
			return conn, nil
		}
		if s := c.listener(ip, port); s != nil {
			if s.accept == nil {
				return conn, nil
			}
			return c.dialLocal(s, ip), nil
		}
		return nil, errRefused
	}
	if err := c.connect(ip, port); err != nil {
		return nil, err
	}
	conn.answer = func(sent []byte) ([]byte, []byte, bool) { return c.serve(sent, host, port) }
	return conn, nil
}

// serve answers a request to a web server.
func (c *call) serve(sent []byte, host, port string) (reply, rest []byte, end bool) {
	text := strings.ReplaceAll(string(sent), "\r\n", "\n")
	head, body, whole := strings.Cut(text, "\n\n")
	method, _, _ := strings.Cut(text, " ")
	switch {
	case len(sent) > 0 && sent[0] == 0x16 && port == "443": // TLS: handshake failure
		return []byte{0x15, 3, 1, 0, 2, 2, 40}, nil, true
	case strings.Trim(method, "ABCDEFGHIJKLMNOPQRSTUVWXYZ") != "" || len(method) > 10:
		return nil, nil, false // not a web client
	case !whole:
		return nil, sent, false
	}
	lines := strings.Split(head, "\n")
	words := strings.Fields(lines[0])
	if len(words) < 2 {
		return []byte("HTTP/1.1 400 Bad Request\r\nServer: nginx/1.24.0 (Ubuntu)\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"), nil, true
	}
	keep := len(words) > 2 && words[2] == "HTTP/1.1"
	agent := ""
	var headers [][2]string
	for _, line := range lines[1:] {
		name, value, _ := strings.Cut(line, ":")
		switch value = strings.TrimSpace(value); strings.ToLower(name) {
		case "host":
			host, _, _ = strings.Cut(value, ":")
		case "connection":
			keep = keep && !strings.EqualFold(value, "close")
		case "user-agent":
			agent = value
		case "content-length":
			if n, err := strconv.Atoi(value); err == nil && len(body) < min(n, maxValue) {
				return nil, sent, false
			}
			fallthrough
		default:
			headers = append(headers, [2]string{name, value})
		}
	}
	u := &url.URL{Scheme: "http", Host: host}
	if port != "80" {
		u.Host += ":" + port
	}
	if target, err := url.Parse(words[1]); err == nil {
		u.Path, u.RawQuery = target.Path, target.RawQuery
	}
	r := c.request(&webRequest{url: u, method: words[0], agent: agent, headers: headers, data: body, toFile: true})
	return r.raw(words[0]), nil, !keep
}

// Dial imitates a connection that an SSH client wants to have forwarded. It
// waits for as long as connecting takes.
func (s *Session) Dial(ctx context.Context, host string, port int) (io.ReadWriteCloser, error) {
	c := &call{Shell: &Shell{Session: s, ctx: ctx, work: &throttle{}, err: io.Discard, out: io.Discard}, args: []string{"sshd"}}
	ip, ok := c.lookupHost(host)
	if !ok {
		return nil, vfs.Error("Name or service not known")
	}
	conn, err := c.dial(ip, host, itoa(port))
	if err != nil {
		return nil, err
	}
	return conn, nil
}

const errRefused vfs.Error = "Connection refused"

// remoteLogin is ssh and scp.
func remoteLogin(c *call) int {
	name := c.args[0]
	if name == "scp" && slices.ContainsFunc(c.args, func(arg string) bool { return regexp.MustCompile("^-[rpdvq]*[tf]").MatchString(arg) }) {
		return scpServer(c)
	}
	if len(c.args) == 1 {
		c.replay(name)
		return max(c.status, 1)
	}
	if name == "ssh" && c.args[1] == "-V" {
		c.printfErr("%s\n", opensshVersion)
		return 0
	}
	values, rest := c.getopt("BbcDEeFIiJLlmOoPpQRSWwX")
	if name == "ssh" {
		values, rest = c.sshOptions()
	}
	if len(rest) == 0 {
		return 255
	}
	target, user := rest[0], values["l"]
	if name != "ssh" {
		remote := false
		for _, arg := range rest {
			if host, _, ok := strings.Cut(arg, ":"); ok && !strings.Contains(host, "/") {
				target, remote = host, true
			}
		}
		if !remote { // scp of local files is cp
			return c.runProgram(append([]string{"cp", "-r"}, rest...), nil, 0, 0)
		}
	}
	target = strings.TrimPrefix(target, "ssh://")
	if at := strings.LastIndexByte(target, '@'); at >= 0 {
		user, target = target[:at], target[at+1:]
	}
	user = cmpOr(user, c.user.Name)
	port := cmpOr(values["p"], values["P"], "22")
	if name != "ssh" {
		port = cmpOr(values["P"], "22")
	}
	closed := func() int {
		if name != "ssh" {
			c.printfErr("scp: Connection closed\n")
		}
		return 255
	}
	ip, ok := c.lookupHost(target)
	if !ok {
		c.printfErr("ssh: Could not resolve hostname %s: Name or service not known\n", target)
		return closed()
	}
	_, err := c.dial(ip, target, port)
	if err == nil && port != "22" {
		c.wait(10 * time.Second)
		err = errTimedOut
	}
	if err != nil {
		c.printfErr("ssh: connect to host %s port %s: %s\n", target, port, err)
		return closed()
	}

	// The host itself.
	options := strings.ToLower(strings.Join(c.args[1:], " "))
	trusting := strings.Contains(options, "stricthostkeychecking=no") || strings.Contains(options, "stricthostkeychecking no") || strings.Contains(options, "accept-new")
	known := c.user.Home + "/.ssh/known_hosts"
	text, _ := c.readFile(known)
	shown := target
	if ip.String() != target {
		shown = fmt.Sprintf("%s (%s)", target, ip)
	}
	key, _ := c.fs.Open(vfs.Cred{}, "/etc/ssh/ssh_host_ed25519_key.pub")
	var line []byte
	if key != nil {
		line, _ = io.ReadAll(key)
	}
	fields := strings.Fields(string(line))
	if len(fields) < 2 {
		fields = []string{"ssh-ed25519", ""}
	}
	if !strings.Contains(text, target+" ") {
		if !trusting {
			if c.tty == nil {
				c.printfErr("Host key verification failed.\r\n")
				return closed()
			}
			blob, _ := base64.StdEncoding.DecodeString(fields[1])
			sum := sha256.Sum256(blob)
			c.printfErr("The authenticity of host '%s' can't be established.\nED25519 key fingerprint is SHA256:%s.\nThis key is not known by any other names.\n", shown, base64.RawStdEncoding.EncodeToString(sum[:]))
			prompt := "Are you sure you want to continue connecting (yes/no/[fingerprint])? "
			for {
				c.printfErr("%s", prompt)
				answer, err := c.tty.readTyped()
				if err != nil || strings.TrimSpace(answer) == "no" {
					c.printfErr("Host key verification failed.\n")
					return closed()
				}
				if strings.TrimSpace(answer) == "yes" {
					break
				}
				prompt = "Please type 'yes', 'no' or the fingerprint: "
			}
		}
		c.printfErr("Warning: Permanently added '%s' (ED25519) to the list of known hosts.\r\n", target)
		if c.fs.Mkdir(c.cred(), c.user.Home+"/.ssh", 0o700); !strings.Contains(options, "/dev/null") {
			if out, err := c.create(known, true); err == nil {
				fmt.Fprintf(out, "%s %s %s\n", target, fields[0], fields[1])
			}
		}
	}
	tries := 3
	if c.tty == nil || strings.Contains(options, "batchmode=yes") || strings.Contains(options, "batchmode yes") {
		tries = 0
	}
	account, exists := c.findUser(user)
	for i := range tries {
		if i > 0 {
			c.printfErr("Permission denied, please try again.\n")
		}
		password, err := c.tty.ReadPassword(fmt.Sprintf("%s@%s's password: ", user, target))
		if err != nil {
			return closed()
		}
		c.printfErr("\n")
		if _, ok := c.checkPassword(c.Host, user, password); ok && exists && name == "ssh" {
			var command []string
			if len(rest) > 1 {
				command = []string{"bash", "-c", strings.Join(rest[1:], " ")}
			}
			status := c.as(account.Name, true, command, nil)
			if command == nil {
				c.printfErr("Connection to %s closed.\n", target)
			}
			return status
		}
		c.wait(2 * time.Second)
	}
	c.printfErr("%s@%s: Permission denied (publickey,password).\n", user, target)
	return closed()
}

// sshOptions splits the arguments of ssh: what follows the host belongs to
// the command.
func (c *call) sshOptions() (map[string]string, []string) {
	return c.leadingOptions("BbcDEeFIiJLlmOoPpQRSWw")
}

// leadingOptions is getopt for options that end at the first argument.
func (c *call) leadingOptions(withValue string) (map[string]string, []string) {
	args := c.args[1:]
	for i := 0; i < len(args); i++ {
		arg := args[i]
		if !strings.HasPrefix(arg, "-") || arg == "-" {
			options, _ := (&call{Shell: c.Shell, args: c.args[:1+i]}).getopt(withValue)
			return options, args[i:]
		}
		for j := 1; j < len(arg); j++ {
			if strings.IndexByte(withValue, arg[j]) >= 0 {
				if j == len(arg)-1 {
					i++
				}
				break
			}
		}
	}
	options, _ := c.getopt(withValue)
	return options, nil
}

// netcat is nc and telnet.
func netcat(c *call) int {
	telnet := c.args[0] == "telnet"
	values, rest := c.getopt("eIiMmOPpqsTVwXxc")
	if has(values, "h") {
		c.replay("nc -h")
		return 0
	}
	if has(values, "l") {
		ip := netip.IPv4Unspecified()
		port := values["p"]
		switch {
		case port != "" && len(rest) > 0 || len(rest) > 2:
			c.replay("nc")
			return 1
		case port == "" && len(rest) == 0:
			return c.fail("missing port number")
		case len(rest) == 2:
			var ok bool
			if ip, ok = c.lookupHost(rest[0]); !ok {
				if ip, ok = c.lookupHost("0.0.0." + rest[0]); !ok {
					return c.fail("getaddrinfo: Name or service not known")
				}
			}
			if !ip.IsUnspecified() && !ip.IsLoopback() && ip != c.ownPrefix().Addr() {
				return c.fail("Cannot assign requested address")
			}
			port = rest[1]
		case port == "":
			port = rest[0]
		}
		n, err := strconv.Atoi(port)
		if n &= 0xffff; err != nil {
			return c.fail("getaddrinfo: Servname not supported for ai_socktype")
		} else if n < 1024 && c.user.UID != 0 {
			return c.fail("Permission denied")
		} else if n == 22 {
			return c.fail("Address already in use")
		}
		return c.netcatListen(values, ip, n)
	}
	if len(rest) == 0 || !telnet && len(rest) < 2 {
		c.replay(c.args[0])
		return 1
	}
	host := rest[0]
	first, last := 23, 23
	if len(rest) > 1 {
		from, to, ranged := strings.Cut(rest[1], "-")
		first, _ = strconv.Atoi(from)
		if last = first; ranged {
			last, _ = strconv.Atoi(to)
		}
	}
	if first < 1 || first > 65535 || last > 65535 {
		return c.fail("port number invalid: %s", rest[1])
	}
	ip, ok := c.lookupHost(host)
	if !ok {
		if telnet {
			c.printfErr("telnet: could not resolve %s/%d: Name or service not known\n", host, first)
			return 1
		}
		return c.fail("getaddrinfo for host \"%s\" port %d: Name or service not known", host, first)
	}
	if telnet {
		c.printf("Trying %s...\n", ip)
	}
	seconds, limited := values["w"]
	limit, _ := parseDuration(seconds)
	status := 1
	for port := first; port <= last && c.alive(); port++ {
		start := time.Now()
		sub := c.Shell
		if limited {
			copied := *c.Shell
			ctx, cancel := context.WithTimeout(c.ctx, limit)
			defer cancel()
			copied.ctx = ctx
			sub = &copied
		}
		conn, err := (&call{Shell: sub, args: c.args}).dial(ip, host, itoa(port))
		if err == nil && limited && time.Since(start) > limit {
			err = errTimedOut
		}
		if limited && err == errTimedOut {
			err = vfs.Error("Connection timed out")
		}
		service := map[int]string{21: "ftp", 22: "ssh", 23: "telnet", 25: "smtp", 53: "domain", 80: "http", 443: "https", 3306: "mysql", 8080: "http-alt"}[port]
		if err != nil {
			if telnet {
				c.printfErr("telnet: Unable to connect to remote host: %s\n", err)
				return 1
			}
			if has(values, "v") || err == errTimedOut && !has(values, "z") {
				operation := "failed"
				if err == errTimedOut && limited {
					operation = "timed out: Operation now in progress"
					c.printfErr("nc: connect to %s port %d (tcp) %s\n", withAddress(host, ip), port, operation)
					continue
				}
				c.printfErr("nc: connect to %s port %d (tcp) %s: %s\n", withAddress(host, ip), port, operation, err)
			}
			continue
		}
		status = 0
		if has(values, "v") {
			c.printfErr("Connection to %s %d port [tcp/%s] succeeded!\n", withAddress(host, ip), port, cmpOr(service, "*"))
		}
		if has(values, "z") {
			conn.Close()
			continue
		}
		if telnet {
			c.printf("Connected to %s.\nEscape character is '^]'.\n", host)
		}
		conn.ctx = c.ctx
		if q, ok := values["q"]; ok {
			if n, _ := strconv.Atoi(q); n >= 0 {
				limit = max(time.Duration(n)*time.Second, 20*time.Millisecond)
			}
		}
		c.exchange(conn, limit, has(values, "N"))
		if telnet {
			c.printf("Connection closed by foreign host.\n")
			return 1
		}
	}
	return status
}

// netcatListen waits for programs on the same machine to connect.
func (c *call) netcatListen(values map[string]string, ip netip.Addr, port int) int {
	type visitor struct {
		conn *connection
		from netip.AddrPort
	}
	queue := make(chan visitor, 8)
	stop := c.machine.listen(&netSocket{ip: ip, port: port, reuse: true, udp: has(values, "u"), backlog: 1, pid: c.self, fd: 3, program: c.args[0], command: c.args[0], uid: c.user.UID,
		accept: func(conn *connection, from netip.AddrPort) {
			select {
			case queue <- visitor{conn, from}:
			default:
				_ = conn.Close()
			}
		}})
	if stop == nil {
		return c.fail("Address already in use")
	}
	defer stop()
	if has(values, "v") {
		c.printfErr("Listening on %s %d\n", ip, port)
	}
	for {
		var v visitor
		c.work.waiting(func() {
			select {
			case v = <-queue:
			case <-c.ctx.Done():
			}
		})
		if v.conn == nil {
			return 130
		}
		if has(values, "v") {
			c.printfErr("Connection received on localhost %d\n", v.from.Port())
		}
		v.conn.ctx = c.ctx
		c.exchange(v.conn, 0, has(values, "N"))
		_ = v.conn.Close()
		if !has(values, "k") {
			return 0
		}
	}
}

func withAddress(host string, ip netip.Addr) string {
	if host == ip.String() {
		return host
	}
	return fmt.Sprintf("%s (%s)", host, ip)
}

// exchange copies between a connection and the standard input and output.
func (c *call) exchange(conn *connection, limit time.Duration, closes bool) {
	in := c.in
	go func() {
		buf := make([]byte, 4096)
		for {
			n, err := in.Read(buf)
			if n > 0 {
				if _, err := conn.Write(buf[:n]); err != nil {
					return
				}
			}
			if err != nil {
				if closes {
					conn.CloseWrite()
				}
				if limit > 0 {
					time.AfterFunc(limit, func() { conn.Close() })
				}
				return
			}
		}
	}()
	c.work.waiting(func() { io.Copy(c.out, conn) })
}

// curlTelnet is curl with a telnet address: it passes on what is typed.
func (c *call) curlTelnet(host, port string, limit time.Duration) int {
	ip, ok := c.lookupHost(host)
	if !ok {
		return 6
	}
	conn, err := c.dial(ip, host, port)
	if err != nil {
		return 7
	}
	defer conn.Close()
	go func() {
		_, _ = io.Copy(conn, c.in)
	}()
	over := make(chan struct{})
	stop := context.AfterFunc(c.ctx, func() { _ = conn.Close() })
	defer stop()
	if limit > 0 {
		timer := time.AfterFunc(limit, func() { close(over); _ = conn.Close() })
		defer timer.Stop()
	}
	_, _ = c.copy(c.out, conn)
	select {
	case <-over:
		return 28
	default:
		return 0
	}
}

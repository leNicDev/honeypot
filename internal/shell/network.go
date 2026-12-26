package shell

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"encoding/binary"
	"fmt"
	"io"
	"math/rand/v2"
	"net/netip"
	"net/url"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"honeypot/internal/vfs"
)

// The fake network. The host seems to reach web servers and DNS, while a
// firewall drops everything else. Nothing here opens a connection: names
// resolve to made-up addresses, and files are made up from their URL.

var knownHosts = map[string]string{
	"example.com": "172.66.147.243", "httpbin.org": "44.209.237.184", "google.com": "142.250.185.78", "www.google.com": "142.250.185.68", "github.com": "140.82.121.4", "raw.githubusercontent.com": "185.199.108.133",
	"one.one.one.one": "1.1.1.1", "dns.google": "8.8.8.8", "archive.ubuntu.com": "185.125.190.81", "security.ubuntu.com": "185.125.190.82",
}

var (
	hostPattern = regexp.MustCompile(`^([a-z0-9_]([a-z0-9_-]*[a-z0-9])?\.)+[a-z][a-z0-9-]*[a-z0-9]$`)
	// Networks of large hosting companies, for made-up addresses.
	hostingNets = [][2]byte{{104, 21}, {172, 67}, {51, 15}, {167, 99}, {159, 65}, {138, 68}, {139, 59}, {45, 33}, {146, 190}, {161, 35}}
	privateNets = []netip.Prefix{
		netip.MustParsePrefix("0.0.0.0/8"), netip.MustParsePrefix("100.64.0.0/10"), netip.MustParsePrefix("192.0.0.0/24"),
		netip.MustParsePrefix("192.0.2.0/24"), netip.MustParsePrefix("198.18.0.0/15"), netip.MustParsePrefix("198.51.100.0/24"),
		netip.MustParsePrefix("203.0.113.0/24"), netip.MustParsePrefix("224.0.0.0/3"),
	}
)

// resolve looks up a name.
func (c *call) lookupHost(host string) (netip.Addr, bool) {
	if ip, err := netip.ParseAddr(host); err == nil {
		return ip, true
	}
	host = strings.TrimSuffix(strings.ToLower(host), ".")
	if c.isLocal(host) {
		return netip.MustParseAddr("127.0.0.1"), true
	}
	if known, ok := knownHosts[host]; ok {
		return netip.MustParseAddr(known), true
	}
	c.wait(time.Duration(20+randomInt(60)) * time.Millisecond)
	if len(host) > 253 || !hostPattern.MatchString(host) ||
		slices.Contains([]string{"test", "example", "invalid", "localhost", "local", "internal", "lan", "home", "corp", "onion", "arpa"}, host[strings.LastIndexByte(host, '.')+1:]) {
		return netip.Addr{}, false
	}
	sum := c.Host.keyed("dns " + host)
	n := hostingNets[int(sum[0])%len(hostingNets)]
	return netip.AddrFrom4([4]byte{n[0], n[1], sum[1], sum[2]%253 + 1}), true
}

func reachable(ip netip.Addr) bool {
	ip = ip.Unmap()
	return ip.IsGlobalUnicast() && ip.Is4() && !ip.IsPrivate() && !slices.ContainsFunc(privateNets, func(p netip.Prefix) bool { return p.Contains(ip) })
}

// latency is how far away a server seems to be.
func (h *Host) latency(ip netip.Addr) time.Duration {
	sum := h.keyed("latency " + ip.Unmap().String())
	return time.Duration(4000+int(binary.BigEndian.Uint16(sum[:]))%90_000) * time.Microsecond
}

// connect imitates a TCP connection. The error is worded like the C library's.
func (c *call) connect(ip netip.Addr, port string) error {
	return c.connectWithin(ip, port, 0)
}

// giveUp waits as long as Linux does for an answer that never comes, or for
// limit if that is set.
func (c *call) giveUp(limit time.Duration) error {
	if limit <= 0 {
		limit = 133 * time.Second
	}
	c.wait(limit)
	return errTimedOut
}

// sourceAddress is the address that a connection to ip comes from.
func (c *call) sourceAddress(ip netip.Addr) (netip.Addr, bool) {
	if ip.IsLoopback() {
		return ip, true
	}
	own := c.Server.Addr().Unmap()
	return own, own.IsValid()
}

func (c *call) connectWithin(ip netip.Addr, port string, limit time.Duration) error {
	switch {
	case ip.IsLoopback() || ip == c.Server.Addr().Unmap():
		if c.listener(ip, port) != nil {
			return nil
		}
		return errRefused
	case !reachable(ip):
		if limit > 0 && limit < 3*time.Second {
			return c.giveUp(limit)
		}
		c.wait(3 * time.Second)
		return errNoRoute
	case blocked(port):
		return c.giveUp(limit)
	}
	c.wait(c.Host.latency(ip))
	return nil
}

// blocked reports whether the firewall drops connections to a port.
func blocked(port string) bool {
	n, _ := strconv.Atoi(port)
	return n < 1024 && !slices.Contains([]int{21, 53, 69, 80, 81, 88, 443, 853}, n)
}

const errTimedOut vfs.Error = "Connection timed out"

// addressServices tell a client its own address.
var addressServices = []string{"ifconfig.me", "icanhazip.com", "ipv4.icanhazip.com", "api.ipify.org", "api4.ipify.org", "ipinfo.io", "checkip.amazonaws.com",
	"ident.me", "v4.ident.me", "ifconfig.co", "ip.sb", "api.ip.sb", "ipecho.net", "myexternalip.com", "whatismyip.akamai.com", "ip.me", "ipapi.co", "ip-api.com", "ifconfig.io", "wtfismyip.com"}

// ownAddress returns the public address of the sensor, if known.
func (c *call) ownAddress() (netip.Addr, bool) {
	if c.Host.PublicIP.IsValid() {
		return c.Host.PublicIP, true
	}
	ip := c.Server.Addr().Unmap()
	return ip, reachable(ip)
}

func noise(random *rand.Rand, n int) []byte {
	b := make([]byte, n)
	for i := range b {
		b[i] = byte(random.Uint32())
	}
	return b
}

// elfMachines finds the CPU that a program is built for in its name, the way
// malware is usually called.
var elfMachines = []struct {
	names     []string
	machine   byte
	wide, big bool
}{
	{[]string{"x86_64", "x86-64", "amd64", "x64"}, 62, true, false},
	{[]string{"aarch64", "arm64", "armv8"}, 183, true, false},
	{[]string{"arm"}, 40, false, false},
	{[]string{"mipsel", "mpsl", "mipsle"}, 8, false, false},
	{[]string{"mips"}, 8, false, true},
	{[]string{"i386", "i486", "i586", "i686", "x86", "x32"}, 3, false, false},
	{[]string{"ppc", "powerpc"}, 20, false, true},
	{[]string{"sparc", ".spc"}, 2, false, true},
	{[]string{"m68k"}, 4, false, true},
	{[]string{"sh4"}, 42, false, false},
}

func elfName(name string) bool {
	return slices.ContainsFunc(elfMachines, func(m struct {
		names     []string
		machine   byte
		wide, big bool
	}) bool {
		return slices.ContainsFunc(m.names, func(s string) bool { return strings.Contains(name, s) })
	})
}

// makeProgram returns something that looks like an executable.
func makeProgram(name string, random *rand.Rand) []byte {
	kind := elfMachines[0]
found:
	for _, m := range elfMachines {
		for _, s := range m.names {
			if strings.Contains(name, s) {
				kind = m
				break found
			}
		}
	}
	size := 40_000 + random.IntN(120_000)
	var order binary.ByteOrder = binary.LittleEndian
	if kind.big {
		order = binary.BigEndian
	}
	header := make([]byte, 120)
	copy(header, "\x7fELF\x01\x01\x01")
	if kind.big {
		header[5] = 2
	}
	order.PutUint16(header[16:], 2)
	order.PutUint16(header[18:], uint16(kind.machine))
	order.PutUint32(header[20:], 1)
	if kind.wide {
		header[4] = 2
		order.PutUint64(header[24:], 0x401000)
		order.PutUint64(header[32:], 64)
		order.PutUint16(header[52:], 64)
		order.PutUint16(header[54:], 56)
		order.PutUint16(header[56:], 1)
		order.PutUint32(header[64:], 1)
		order.PutUint32(header[68:], 5)
		order.PutUint64(header[80:], 0x400000)
		order.PutUint64(header[88:], 0x400000)
		order.PutUint64(header[96:], uint64(size))
		order.PutUint64(header[104:], uint64(size))
		order.PutUint64(header[112:], 0x1000)
	} else {
		order.PutUint32(header[24:], 0x8001000)
		order.PutUint32(header[28:], 52)
		order.PutUint16(header[40:], 52)
		order.PutUint16(header[42:], 32)
		order.PutUint16(header[44:], 1)
		order.PutUint32(header[52:], 1)
		order.PutUint32(header[60:], 0x8000000)
		order.PutUint32(header[64:], 0x8000000)
		order.PutUint32(header[68:], uint32(size))
		order.PutUint32(header[72:], uint32(size))
		order.PutUint32(header[76:], 5)
		order.PutUint32(header[80:], 0x1000)
	}
	return append(header, noise(random, size-len(header))...)
}

func makeArchive(name string, date time.Time, random *rand.Rand) []byte {
	base := strings.TrimSuffix(strings.TrimSuffix(strings.TrimSuffix(strings.TrimSuffix(name, ".gz"), ".tgz"), ".tar"), ".zip")
	program := regexp.MustCompile(`[-_.]?v?\d.*$|[-_](linux|x64|x86|amd64).*$`).ReplaceAllString(base, "")
	if program == "" {
		program = base
	}
	files := []struct {
		name string
		mode int64
		data []byte
	}{
		{base + "/" + program, 0o755, makeProgram(name, random)},
		{base + "/config.json", 0o644, []byte("{}\n")},
	}
	var out bytes.Buffer
	if strings.HasSuffix(name, ".zip") {
		w := zip.NewWriter(&out)
		for _, f := range files {
			header := &zip.FileHeader{Name: f.name, Modified: date, Method: zip.Deflate}
			if part, err := w.CreateHeader(header); err == nil {
				part.Write(f.data)
			}
		}
		w.Close()
		return out.Bytes()
	}
	var target io.Writer = &out
	if !strings.HasSuffix(name, ".tar") {
		compressed := gzip.NewWriter(&out)
		target = compressed
	}
	w := tar.NewWriter(target)
	w.WriteHeader(&tar.Header{Typeflag: tar.TypeDir, Name: base + "/", Mode: 0o755, ModTime: date})
	for _, f := range files {
		w.WriteHeader(&tar.Header{Typeflag: tar.TypeReg, Name: f.name, Mode: f.mode, Size: int64(len(f.data)), ModTime: date})
		w.Write(f.data)
	}
	w.Close()
	if closer, ok := target.(io.Closer); ok {
		closer.Close()
	}
	return out.Bytes()
}

// parseURL accepts what wget and curl do: a URL that may lack the scheme.
func parseURL(s string) (*url.URL, string) {
	if !strings.Contains(s, "://") {
		s = "http://" + s
	}
	u, err := url.Parse(s)
	if err != nil || u.Hostname() == "" {
		return nil, ""
	}
	port := u.Port()
	if port == "" {
		port = map[string]string{"https": "443", "ftp": "21"}[u.Scheme]
		if port == "" {
			port = "80"
		}
	}
	return u, port
}

// isLocal reports whether a name or address is that of the fake host itself.
func (c *call) isLocal(host string) bool {
	return host == "localhost" || host == c.Host.Hostname || strings.HasPrefix(host, "127.") || host == "::1" || host == c.Server.Addr().Unmap().String()
}

// getopt splits arguments like getopt: withValue lists the short options and
// long names that take a value.
func (c *call) getopt(withValue string, long ...string) (values map[string]string, rest []string) {
	values = map[string]string{}
	for i := 1; i < len(c.args); i++ {
		arg := c.args[i]
		switch {
		case arg == "--":
			return values, append(rest, c.args[i+1:]...)
		case strings.HasPrefix(arg, "--"):
			name, value, found := strings.Cut(arg[2:], "=")
			if !found && slices.Contains(long, name) && i+1 < len(c.args) {
				i++
				value = c.args[i]
			}
			values[name] = value
		case len(arg) > 1 && arg[0] == '-':
			for j := 1; j < len(arg); j++ {
				flag := arg[j : j+1]
				if !strings.Contains(withValue, flag) {
					values[flag] = ""
					continue
				}
				value := arg[j+1:]
				if value == "" && i+1 < len(c.args) {
					i++
					value = c.args[i]
				}
				values[flag] = value
				break
			}
		default:
			rest = append(rest, arg)
		}
	}
	return values, rest
}

func has(values map[string]string, names ...string) bool {
	return slices.ContainsFunc(names, func(n string) bool { _, ok := values[n]; return ok })
}

func first(values map[string]string, names ...string) string {
	for _, n := range names {
		if v, ok := values[n]; ok {
			return v
		}
	}
	return ""
}

func (c *call) save(name string, data []byte) error {
	out, err := c.create(name, false)
	if err != nil {
		return err
	}
	_, err = out.Write(data)
	return err
}

// getFile is tftp and busybox's ftpget.
func getFile(c *call) int {
	options, rest := c.getopt("lrbuPp", "")
	if len(rest) == 0 {
		fmt.Fprintf(c.err, "Usage: %s [OPTIONS] HOST [PORT]\n", c.args[0])
		return 1
	}
	host, remote, local := rest[0], first(options, "r"), first(options, "l")
	if _, get := options["c"]; get && len(rest) > 2 && rest[1] == "get" { // tftp host -c get file
		remote = rest[2]
	} else if remote == "" && len(rest) > 1 {
		local, remote = rest[1], rest[len(rest)-1]
	}
	if remote == "" {
		return 1
	}
	local = cmpOr(local, path.Base(remote))
	ip, ok := c.lookupHost(host)
	if !ok {
		return c.fail("bad address '%s'", host)
	}
	if err := c.connect(ip, "21"); err != nil {
		return c.fail("can't connect to remote host (%s): %s", ip, err)
	}
	r := c.fetch(&url.URL{Scheme: strings.TrimSuffix(c.args[0], "get"), Host: host, Path: "/" + strings.TrimPrefix(remote, "/")}, true)
	if err := c.save(local, r.body); err != nil {
		return c.fail("can't open '%s': %s", local, err)
	}
	return 0
}

func ping(c *call) int {
	options, rest := c.getopt("cWwistIlMmQpSTt")
	if len(rest) == 0 {
		fmt.Fprintf(c.err, "ping: usage error: Destination address required\n")
		return 1
	}
	host := rest[len(rest)-1]
	count, _ := strconv.Atoi(options["c"])
	ip, ok := c.lookupHost(host)
	if !ok {
		return 1 + c.fail("%s: Name or service not known", host)
	}
	ttl, base := 64, 0.02
	local := ip.IsLoopback() || c.isLocal(host)
	if !local {
		base = float64(c.Host.latency(ip).Microseconds()) / 1000
		ttl = 45 + int(ip.As16()[15])%14
	}
	answers := local || reachable(ip)
	from := ip.String()
	if ip.String() != host && !local {
		from = fmt.Sprintf("%s (%s)", host, ip)
	}
	c.printf("PING %s (%s) 56(84) bytes of data.\n", host, ip)
	sent := 0
	low, high, total := 1e9, 0.0, 0.0
	for c.alive() && (count <= 0 || sent < count) {
		if sent > 0 {
			if c.wait(time.Second); !c.alive() {
				break
			}
		}
		if sent++; answers {
			ms := base + float64(randomInt(30))/1000*(1+base/4)
			c.wait(time.Duration(ms * float64(time.Millisecond)))
			low, high, total = min(low, ms), max(high, ms), total+ms
			text := strconv.FormatFloat(ms, 'g', 3, 64)
			if ms < 1 {
				text = fmt.Sprintf("%.3f", ms)
			}
			c.printf("64 bytes from %s: icmp_seq=%d ttl=%d time=%s ms\n", from, sent, ttl, text)
		}
	}
	received, loss := sent, 0
	if !answers {
		received, loss = 0, 100
		c.wait(2 * time.Second)
	}
	c.printf("\n--- %s ping statistics ---\n%d packets transmitted, %d received, %d%% packet loss, time %dms\n", host, sent, received, loss, max(0, sent-1)*1002)
	if received > 0 {
		c.printf("rtt min/avg/max/mdev = %.3f/%.3f/%.3f/%.3f ms\n", low, total/float64(sent), high, (high-low)/3)
	}
	return boolStatus(received > 0)
}

func dnsLookup(c *call) int {
	_, rest := c.getopt("tcpqxbyk")
	short := slices.Contains(rest, "+short")
	rest = slices.DeleteFunc(rest, func(a string) bool {
		return strings.ContainsAny(a, "@+") || slices.Contains([]string{"A", "a", "ANY", "any", "IN"}, a)
	})
	if len(rest) == 0 && c.args[0] == "dig" && !short { // it asks for the root servers
		var servers strings.Builder
		left := 3600 + randomInt(80000)
		for i := range 13 {
			fmt.Fprintf(&servers, ".\t\t\t%d\tIN\tNS\t%c.root-servers.net.\n", left, 'a'+i)
		}
		c.printf("\n; <<>> DiG 9.18.39-0ubuntu0.24.04.1-Ubuntu <<>>%s\n;; global options: +cmd\n;; Got answer:\n;; ->>HEADER<<- opcode: QUERY, status: NOERROR, id: %d\n;; flags: qr rd ra; QUERY: 1, ANSWER: 13, AUTHORITY: 0, ADDITIONAL: 1\n\n;; OPT PSEUDOSECTION:\n; EDNS: version: 0, flags:; udp: 65494\n;; QUESTION SECTION:\n;.\t\t\t\tIN\tNS\n\n;; ANSWER SECTION:\n%s\n;; Query time: %d msec\n;; SERVER: 127.0.0.53#53(127.0.0.53) (UDP)\n;; WHEN: %s\n;; MSG SIZE  rcvd: 239\n\n",
			strings.TrimRight(" "+strings.Join(c.args[1:], " "), " "), 1000+randomInt(60000), servers.String(), randomInt(12), time.Now().UTC().Format("Mon Jan 02 15:04:05 UTC 2006"))
		return 0
	}
	if len(rest) == 0 {
		c.replay(c.args[0])
		return 1
	}
	name := rest[0]
	ip, ok := c.lookupHost(name)
	switch c.args[0] {
	case "dig":
		if short {
			if ok {
				c.printf("%s\n", ip)
			}
			return 0
		}
		result, count, answer := "NOERROR", 1, fmt.Sprintf(";; ANSWER SECTION:\n%s.\t\t%d\tIN\tA\t%s\n\n", name, 60+randomInt(240), ip)
		if !ok {
			result, count, answer = "NXDOMAIN", 0, ""
		}
		c.printf("\n; <<>> DiG 9.18.39-0ubuntu0.24.04.1-Ubuntu <<>> %s\n;; global options: +cmd\n;; Got answer:\n;; ->>HEADER<<- opcode: QUERY, status: %s, id: %d\n;; flags: qr rd ra; QUERY: 1, ANSWER: %d, AUTHORITY: 0, ADDITIONAL: 1\n\n;; OPT PSEUDOSECTION:\n; EDNS: version: 0, flags:; udp: 65494\n;; QUESTION SECTION:\n;%s.\t\t\tIN\tA\n\n%s;; Query time: %d msec\n;; SERVER: 127.0.0.53#53(127.0.0.53) (UDP)\n;; WHEN: %s\n;; MSG SIZE  rcvd: %d\n\n",
			strings.Join(c.args[1:], " "), result, 1000+randomInt(60000), count, name, answer, 1+randomInt(20), time.Now().UTC().Format("Mon Jan 02 15:04:05 UTC 2006"), len(name)+45)
		return 0
	case "host":
		if !ok {
			c.printf("Host %s not found: 3(NXDOMAIN)\n", name)
			return 1
		}
		c.printf("%s has address %s\n", name, ip)
		return 0
	}
	c.printf("Server:\t\t127.0.0.53\nAddress:\t127.0.0.53#53\n\n")
	if !ok {
		c.printf("** server can't find %s: NXDOMAIN\n\n", name)
		return 1
	}
	c.printf("Non-authoritative answer:\nName:\t%s\nAddress: %s\n\n", name, ip)
	return 0
}

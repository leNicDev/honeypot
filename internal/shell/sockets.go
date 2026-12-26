package shell

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"honeypot/internal/vfs"
)

// Sockets of the fake machine, which only programs on it can connect to.

type network struct {
	mu      sync.Mutex
	sockets []*netSocket
	clients []*Session // logged in now
	links   []*netLink
	routes  []netRoute
	next    int // number of the next interface
}

type netSocket struct {
	ip       netip.Addr
	port     int
	udp      bool
	backlog  int
	pid, fd  int
	program  string // short name
	command  string
	uid      int
	reuse    bool // whether others that want this too may have the port as well
	inode    int
	peer     netip.AddrPort // of a connection
	hold     string         // such as "%lo"
	accept   func(conn *connection, from netip.AddrPort)
	sharedBy []int // more PIDs that have it open
}

// listen makes a port known. It returns nil if somebody else has it.
func (m *machine) listen(s *netSocket) (closeSocket func()) {
	m.net.mu.Lock()
	defer m.net.mu.Unlock()
	if s.port == 22 && !s.udp || len(m.net.sockets) > 200 || slices.ContainsFunc(m.net.sockets, func(o *netSocket) bool {
		return !(o.reuse && s.reuse) && !o.peer.IsValid() && o.port == s.port && o.udp == s.udp && o.ip.Is4() == s.ip.Is4() && (o.ip == s.ip || o.ip.IsUnspecified() || s.ip.IsUnspecified())
	}) {
		return nil
	}
	s.inode = 60000 + randomInt(40000)
	m.net.sockets = append(m.net.sockets, s)
	m.linkSocket(s)
	return func() { m.forget(s) }
}

func (m *machine) forget(s *netSocket) {
	m.net.mu.Lock()
	defer m.net.mu.Unlock()
	before := len(m.net.sockets)
	if m.net.sockets = slices.DeleteFunc(m.net.sockets, func(o *netSocket) bool { return o == s }); len(m.net.sockets) < before {
		m.fs.Delete("/proc/" + itoa(s.pid) + "/fd/" + itoa(s.fd))
	}
}

// linkSocket shows a socket among the descriptors of its processes.
func (m *machine) linkSocket(s *netSocket) {
	for _, pid := range append([]int{s.pid}, s.sharedBy...) {
		dir := "/proc/" + itoa(pid)
		if info, err := m.fs.Stat(vfs.Cred{}, dir, true); err == nil {
			m.fs.Put(dir+"/fd/"+itoa(s.fd), vfs.Info{Kind: vfs.Symlink, Perm: 0o700, UID: info.UID, GID: info.GID, ModTime: time.Now(), Target: "socket:[" + itoa(s.inode) + "]"}, "")
		}
	}
}

func (m *machine) listener(ip netip.Addr, port string) *netSocket {
	n, _ := strconv.Atoi(port)
	m.net.mu.Lock()
	defer m.net.mu.Unlock()
	for _, s := range m.net.sockets {
		if s.port == n && !s.udp && !s.peer.IsValid() && (s.ip.IsUnspecified() || s.ip == ip) {
			return s
		}
	}
	return nil
}

// Listen opens a port for the client, who gets what programs of the fake
// machine send there. Nobody else can reach it.
func (s *Session) Listen(port int, accept func(conn io.ReadWriteCloser, from netip.AddrPort)) (closePort func(), ok bool) {
	pid := s.child()
	var closers []func()
	closePort = func() {
		for _, stop := range closers {
			stop()
		}
	}
	for i, ip := range []netip.Addr{netip.IPv6Loopback(), netip.AddrFrom4([4]byte{127, 0, 0, 1})} {
		stop := s.machine.listen(&netSocket{ip: ip, port: port, backlog: 128, pid: pid, fd: 7 + i, program: "sshd", command: "sshd: " + s.User.Name, uid: s.User.UID,
			accept: func(conn *connection, from netip.AddrPort) { go accept(conn, from) }})
		if stop == nil {
			closePort()
			return nil, false
		}
		closers = append(closers, stop)
	}
	return closePort, true
}

// connectionPair connects two ends with each other.
func connectionPair(a, b *connection) {
	link := func(from, to *connection) {
		from.peer = to
		from.answer = func(sent []byte) ([]byte, []byte, bool) {
			to.mu.Lock()
			defer to.mu.Unlock()
			if len(to.received) < 8<<20 {
				to.received = append(to.received, sent...)
			}
			to.wake()
			return nil, nil, false
		}
		from.closed = func() { _ = to.Close() }
	}
	link(a, b)
	link(b, a)
}

// dialLocal connects to a program on the same machine.
func (c *call) dialLocal(s *netSocket, ip netip.Addr) *connection {
	mine := &connection{ctx: c.ctx, changed: make(chan struct{})}
	theirs := &connection{ctx: c.ctx, changed: make(chan struct{})}
	connectionPair(mine, theirs)
	from, to := netip.AddrPortFrom(ip, uint16(32768+randomInt(28000))), netip.AddrPortFrom(ip, uint16(s.port))
	client := &netSocket{ip: ip, port: int(from.Port()), peer: to, pid: c.self, fd: 3, program: c.args[0], command: c.args[0], uid: c.user.UID}
	server := &netSocket{ip: ip, port: s.port, peer: from, pid: s.pid, fd: s.fd + 1, program: s.program, command: s.command, uid: s.uid}
	m := c.machine
	m.net.mu.Lock()
	for _, o := range []*netSocket{client, server} {
		o.inode = 60000 + randomInt(40000)
		m.net.sockets = append(m.net.sockets, o)
		m.linkSocket(o)
	}
	m.net.mu.Unlock()
	for conn, socket := range map[*connection]*netSocket{mine: client, theirs: server} {
		end, remove := conn.closed, func() { m.forget(socket) }
		conn.closed = func() { remove(); end() }
		context.AfterFunc(c.ctx, remove)
	}
	s.accept(theirs, from)
	return mine
}

// requestLocal sends a request to a web server on the same machine.
func (c *call) requestLocal(q *webRequest) *response {
	ip, ok := c.lookupHost(q.url.Hostname())
	if !ok || !ip.IsLoopback() && ip != c.Server.Addr().Unmap() {
		return nil
	}
	port := cmpOr(q.url.Port(), map[string]string{"https": "443"}[q.url.Scheme], "80")
	s := c.listener(ip, port)
	if s == nil || s.accept == nil {
		return nil
	}
	conn := c.dialLocal(s, ip)
	defer conn.Close()
	method := cmpOr(q.method, "GET")
	var b strings.Builder
	fmt.Fprintf(&b, "%s %s HTTP/1.1\r\nHost: %s\r\nUser-Agent: %s\r\nAccept: */*\r\n", method, q.url.RequestURI(), q.url.Host, q.agent)
	for _, h := range q.headers {
		b.WriteString(h[0] + ": " + h[1] + "\r\n")
	}
	if q.data != "" {
		fmt.Fprintf(&b, "Content-Length: %d\r\n", len(q.data))
	}
	b.WriteString("\r\n" + q.data)
	if _, err := conn.Write([]byte(b.String())); err != nil {
		return nil
	}
	var lines []string
	var body []byte
	c.work.waiting(func() {
		in := bufio.NewReader(io.LimitReader(conn, 8<<20))
		length := -1
		for {
			line, err := in.ReadString('\n')
			line = strings.TrimRight(line, "\r\n")
			if name, value, _ := strings.Cut(line, ":"); strings.EqualFold(name, "Content-Length") {
				length, _ = strconv.Atoi(strings.TrimSpace(value))
			}
			if err != nil || line == "" {
				break
			}
			lines = append(lines, line)
		}
		switch {
		case method == "HEAD" || len(lines) == 0:
		case length >= 0:
			body, _ = io.ReadAll(io.LimitReader(in, int64(length)))
		default:
			body, _ = io.ReadAll(in)
		}
	})
	lines = append(lines, "")
	words := strings.SplitN(lines[0], " ", 3)
	r := &response{name: "index.html", head: method == "HEAD", body: body, version: words[0], date: time.Now(), exact: [][2]string{}}
	if len(words) < 2 || !strings.HasPrefix(words[0], "HTTP/") {
		r.empty = true
		return r
	}
	r.status, _ = strconv.Atoi(words[1])
	if len(words) > 2 {
		r.reason = words[2]
	}
	for _, line := range lines[1 : len(lines)-1] {
		name, value, _ := strings.Cut(line, ":")
		value = strings.TrimSpace(value)
		r.exact = append(r.exact, [2]string{name, value})
		switch strings.ToLower(name) {
		case "content-type":
			r.kind = value
		case "location":
			r.location = value
		case "server":
			r.server = value
		case "last-modified":
			if at, err := time.Parse(webDate, value); err == nil {
				r.date = at
			}
		}
	}
	if at := strings.TrimSuffix(q.url.Path, "/"); at == q.url.Path && at != "" {
		r.name = at[strings.LastIndexByte(at, '/')+1:]
	}
	return r
}

// allSockets lists what the machine has open: ports first, then connections.
func (s *Session) allSockets() []*netSocket {
	pids := map[string]int{}
	for _, p := range s.processes() {
		if p.unit != "" && pids[p.unit] == 0 {
			pids[p.unit] = p.pid
		}
	}
	at := func(a, b, c, d byte) netip.Addr { return netip.AddrFrom4([4]byte{a, b, c, d}) }
	own := s.Server.Addr().Unmap()
	list := []*netSocket{
		{ip: at(127, 0, 0, 54), port: 53, udp: true, pid: pids["systemd-resolved.service"], fd: 16, program: "systemd-resolve", command: "systemd-resolve", uid: 991, inode: 6714},
		{ip: at(127, 0, 0, 53), port: 53, udp: true, pid: pids["systemd-resolved.service"], fd: 14, program: "systemd-resolve", command: "systemd-resolve", uid: 991, inode: 6712, hold: "%lo"},
		{ip: own, port: 68, udp: true, pid: pids["systemd-networkd.service"], fd: 18, program: "systemd-network", command: "systemd-network", uid: 998, inode: 6233, hold: "%eth0"},
		{ip: at(127, 0, 0, 53), port: 53, backlog: 4096, pid: pids["systemd-resolved.service"], fd: 15, program: "systemd-resolve", command: "systemd-resolve", uid: 991, inode: 6713, hold: "%lo"},
		{ip: at(127, 0, 0, 54), port: 53, backlog: 4096, pid: pids["systemd-resolved.service"], fd: 17, program: "systemd-resolve", command: "systemd-resolve", uid: 991, inode: 6715},
		{ip: at(0, 0, 0, 0), port: 22, backlog: 128, pid: pids["ssh.service"], fd: 3, program: "sshd", command: "sshd: /usr/sbin/sshd", inode: 7038},
	}
	s.net.mu.Lock()
	defer s.net.mu.Unlock()
	for _, o := range s.net.sockets {
		if o.ip.Is4() {
			list = append(list, o)
		}
	}
	list = append(list, &netSocket{ip: netip.IPv6Unspecified(), port: 22, backlog: 128, pid: pids["ssh.service"], fd: 4, program: "sshd", command: "sshd: /usr/sbin/sshd", inode: 7040})
	for _, o := range s.net.sockets {
		if o.ip.Is6() {
			list = append(list, o)
		}
	}
	for i, client := range s.net.clients {
		c := &netSocket{ip: client.Server.Addr().Unmap(), port: 22, peer: client.Client, pid: client.pid, fd: 4, program: "sshd", command: "sshd: " + client.User.Name + " [priv]", inode: 58213 + client.number*7 + i}
		if client.User.UID != 0 {
			c.sharedBy = []int{client.pid + 1}
		} else {
			c.command = "sshd: " + client.User.Name
		}
		list = append(list, c)
	}
	return slices.DeleteFunc(list, func(o *netSocket) bool { return o.pid == 0 })
}

// putNetwork makes the files in /proc/net show the sockets and interfaces.
func (s *Session) putNetwork() {
	for _, o := range s.allSockets() {
		s.linkSocket(o)
	}
	hexIP := func(ip netip.Addr) string {
		b := ip.AsSlice()
		var out strings.Builder
		for i := 0; i < len(b); i += 4 {
			fmt.Fprintf(&out, "%02X%02X%02X%02X", b[i+3], b[i+2], b[i+1], b[i])
		}
		return out.String()
	}
	put := func(name string, text func() string) {
		s.fs.PutGenerated("/proc/1/net/"+name, vfs.Info{Perm: 0o444, ModTime: s.start}, func() []byte { return []byte(text()) })
	}
	table := func(udp, v6 bool) func() string {
		return func() string {
			var b strings.Builder
			switch {
			case v6 && !udp:
				b.WriteString("  sl  local_address                         remote_address                        st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n")
			case udp:
				b.WriteString("   sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode ref pointer drops            \n")
			default:
				b.WriteString(tcpHead)
			}
			i := 0
			for _, o := range s.allSockets() {
				if o.udp != udp || o.ip.Is6() != v6 {
					continue
				}
				peer, state := "00000000:0000", "0A"
				if v6 {
					peer = strings.Repeat("0", 32) + ":0000"
				}
				timer, rest := "00:00000000", "100 0 0 10 0"
				if o.port == 53 {
					rest = "100 0 0 10 5"
				}
				if o.peer.IsValid() {
					peer, state = fmt.Sprintf("%s:%04X", hexIP(o.peer.Addr().Unmap()), o.peer.Port()), "01"
					timer, rest = "02:000A6D3C", "20 4 30 10 -1"
				}
				references := 1
				if state == "01" {
					references = 2
				}
				line := ""
				if udp {
					line = fmt.Sprintf("%5d: %s:%04X %s 07 00000000:00000000 00:00000000 00000000 %5d        0 %d 2 0000000000000000 0", 365+o.port, hexIP(o.ip), o.port, peer, o.uid, o.inode)
					line = fmt.Sprintf("%-127s", line)
				} else {
					line = fmt.Sprintf("%4d: %s:%04X %s %s 00000000:00000000 %s 00000000 %5d        0 %d %d 0000000000000000 %s", i, hexIP(o.ip), o.port, peer, state, timer, o.uid, o.inode, references, rest)
					if !v6 {
						line = fmt.Sprintf("%-149s", line)
					}
				}
				b.WriteString(line + "\n")
				i++
			}
			return b.String()
		}
	}
	put("tcp", table(false, false))
	put("tcp6", table(false, true))
	put("udp", table(true, false))
	put("route", func() string {
		var b strings.Builder
		fmt.Fprintf(&b, "%-127s\n", "Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT")
		for _, r := range s.allRoutes() {
			flags := 1
			gateway := netip.AddrFrom4([4]byte{})
			if r.via.IsValid() {
				gateway, flags = r.via, 3
			}
			if r.to.Bits() == 32 {
				flags |= 4
			}
			mask := netip.AddrFrom4([4]byte(maskOf(r.to.Bits())))
			fmt.Fprintf(&b, "%-127s\n", fmt.Sprintf("%s\t%s\t%s\t%04X\t0\t0\t%d\t%s\t0\t0\t0", r.dev, hexIP(r.to.Addr()), hexIP(gateway), flags, r.metric, hexIP(mask)))
		}
		return b.String()
	})
	put("dev", func() string {
		var b strings.Builder
		b.WriteString("Inter-|   Receive                                                |  Transmit\n face |bytes    packets errs drop fifo frame compressed multicast|bytes    packets errs drop fifo colls carrier compressed\n")
		for _, l := range s.allLinks() {
			t := s.counters(l)
			fmt.Fprintf(&b, "%6s: %7d %7d    0    0    0     0          0         0 %8d %7d    0    0    0     0       0          0\n", l.name, t[0], t[1], t[2], t[3])
		}
		return b.String()
	})
	put("if_inet6", func() string {
		var b strings.Builder
		for _, l := range s.allLinks() {
			for _, a := range l.addrs {
				if a.ip.Addr().Is4() {
					continue
				}
				scope := map[string]int{"host": 0x10, "link": 0x20}[a.scope]
				fmt.Fprintf(&b, "%x %02x %02x %02x %02x %8s\n", a.ip.Addr().AsSlice(), l.index, a.ip.Bits(), scope, 0x80, l.name)
			}
		}
		return b.String()
	})
	gateway := s.gatewayAddr()
	put("arp", func() string {
		return "IP address       HW type     Flags       HW address            Mask     Device\n" + fmt.Sprintf("%-16s 0x1         0x2         %s     *        eth0\n", gateway, s.Host.gatewayMAC())
	})
}

var portNames = map[int]string{21: "ftp", 22: "ssh", 23: "telnet", 25: "smtp", 53: "domain", 67: "bootps", 68: "bootpc", 69: "tftp", 80: "http", 110: "pop3", 123: "ntp", 143: "imap2", 179: "bgp", 389: "ldap", 443: "https",
	445: "microsoft-ds", 465: "submissions", 514: "syslog", 587: "submission", 631: "ipp", 636: "ldaps", 853: "domain-s", 993: "imaps", 995: "pop3s", 1080: "socks", 1194: "openvpn", 1433: "ms-sql-s", 1723: "", 2049: "nfs",
	3128: "", 3306: "mysql", 3389: "ms-wbt-server", 5000: "", 5060: "sip", 5222: "xmpp-client", 5432: "postgresql", 5672: "amqp", 5900: "", 6379: "redis", 6667: "ircd", 8080: "http-alt", 8443: "", 9418: "git", 10000: "webmin", 27017: "mongodb"}

func portName(port int, numeric bool) string {
	if name := portNames[port]; name != "" && !numeric {
		return name
	}
	return itoa(port)
}

type column struct {
	name, left string
	right      bool
	width      int
	cells      []string
}

// showColumns lays out a table like ss does: tight, or over the whole width of
// a terminal.
func (c *call) showColumns(columns []*column, header bool) {
	total, content := 0, []*column{}
	for i, col := range columns {
		if header {
			col.width = len(col.name)
		}
		for row, cell := range col.cells {
			if i == len(columns)-1 && row == len(col.cells)-1 {
				break // ss does not measure what it prints last
			}
			col.width = max(col.width, len(cell))
		}
		if col.width > 0 {
			if len(content) > 0 {
				col.width += len(col.left)
			}
			content = append(content, col)
		}
	}
	if len(content) == 0 {
		return
	}
	if c.toTTY(c.out) {
		screen := c.screenWidth()
		stretch := func(line []*column, spare int) {
			for i, col := range slices.Backward(line) {
				_ = i
				if col.width += spare / len(line); spare%len(line) > len(line)-1-i {
					col.width++
				}
			}
		}
		var line []*column
		for _, col := range content {
			if total+col.width > screen && len(line) > 0 {
				stretch(line, screen-total)
				line, total = nil, 0
			}
			line = append(line, col)
			total += col.width
		}
		if total < screen {
			stretch(line, screen-total)
		}
	}
	show := func(cell func(col *column) string) {
		var b strings.Builder
		for i, col := range content {
			left := ""
			if i > 0 {
				left = col.left
			}
			text := cell(col)
			pad := strings.Repeat(" ", max(0, col.width-len(left)-len(text)))
			if col.right {
				b.WriteString(left + pad + text)
			} else {
				b.WriteString(left + text + pad)
			}
		}
		c.printf("%s\n", b.String())
	}
	if header {
		show(func(col *column) string { return col.name })
	}
	for i := range content[0].cells {
		show(func(col *column) string { return col.cells[i] })
	}
}

func ss(c *call) int {
	opts, rest, _ := splitOptions(c.args[1:], false, []string{"-f", "--family", "-A", "--query", "--socket", "-D", "-F", "-N", "--net"})
	for name := range opts {
		long := strings.HasPrefix(name, "--")
		if long && !strings.Contains(ssUsage, name) || !long && !strings.Contains("hVnralomepTisbEZzN460tMSudwxfKHOADFB", name[1:]) {
			if long {
				c.printfErr("ss: unrecognized option '%s'\n", name)
			} else {
				c.printfErr("ss: invalid option -- '%s'\n", name[1:])
			}
			c.printfErr("%s", ssUsage)
			return 255
		}
	}
	switch {
	case given(opts, "-h", "--help"):
		c.printf("%s", ssUsage)
		return 0
	case given(opts, "-V", "--version"):
		c.printf("ss utility, iproute2-6.1.0\n")
		return 0
	}
	numeric := given(opts, "-n", "--numeric")
	tcp, udp, unix := given(opts, "-t", "--tcp"), given(opts, "-u", "--udp"), given(opts, "-x", "--unix")
	raw := given(opts, "-w", "--raw")
	only4, only6 := given(opts, "-4", "--ipv4") || opts["-f"] == "inet", given(opts, "-6", "--ipv6") || opts["-f"] == "inet6"
	for kind := range strings.SplitSeq(cmpOr(opts["-A"], opts["--query"], opts["--socket"]), ",") {
		tcp, udp, unix = tcp || kind == "tcp" || kind == "inet", udp || kind == "udp" || kind == "inet", unix || strings.HasPrefix(kind, "unix")
	}
	if opts["-f"] == "unix" {
		unix = true
	}
	everything := !tcp && !udp && !unix && !raw && !given(opts, "-M", "-S", "-d", "-0", "--sctp", "--dccp", "--packet")
	if everything {
		tcp, udp, unix = true, true, !only4 && !only6
	}
	all := c.allSockets()
	if given(opts, "-s", "--summary") {
		return c.socketSummary(all)
	}
	state, matches, problem := ssFilter(rest)
	if problem != "" {
		c.printfErr("%s", problem)
		if strings.HasPrefix(problem, "ss:") {
			return 255
		}
		return 1
	}
	listening, connected := given(opts, "-l", "--listening"), !given(opts, "-l", "--listening")
	if given(opts, "-a", "--all") {
		listening, connected = true, true
	}
	if state != "" {
		listening = state == "listening" || state == "all" || state == "unconnected"
		connected = state == "established" || state == "all" || state == "connected"
	}
	netid := &column{name: "Netid"}
	status := &column{name: "State", left: " "}
	received, sent := &column{name: "Recv-Q", left: " "}, &column{name: "Send-Q", left: " "}
	local, localPort := &column{name: "Local Address:", left: " ", right: true}, &column{name: "Port"}
	peer, peerPort := &column{name: "Peer Address:", left: " ", right: true}, &column{name: "Port"}
	process := &column{name: "Process"}
	columns := []*column{status, received, sent, local, localPort, peer, peerPort, process}
	if state != "" && state != "all" && state != "connected" {
		columns = columns[1:]
	}
	kinds := 0
	for _, kind := range []bool{tcp, udp, unix, raw} {
		if kind {
			kinds++
		}
	}
	if kinds > 1 || unix {
		columns = slices.Insert(columns, 0, netid)
	}
	add := func(cells ...string) {
		for i, col := range []*column{netid, status, received, sent, local, localPort, peer, peerPort, process} {
			col.cells = append(col.cells, cells[i])
		}
	}
	users := func(o *netSocket) string {
		if !given(opts, "-p", "--processes") || c.user.UID != 0 && (c.user.UID != o.uid || o.program == "sshd") {
			return ""
		}
		text := fmt.Sprintf("(\"%s\",pid=%d,fd=%d)", o.program, o.pid, o.fd)
		for _, pid := range o.sharedBy {
			text = fmt.Sprintf("(\"%s\",pid=%d,fd=%d),", o.program, pid, o.fd) + text
		}
		return " users:(" + text + ")"
	}
	extended := func(o *netSocket) string {
		text := ""
		if given(opts, "-o", "--options") && o.peer.IsValid() {
			text += " timer:(keepalive,118min,0)"
		}
		if given(opts, "-e", "--extended") {
			if o.uid != 0 {
				text += fmt.Sprintf(" uid:%d", o.uid)
			}
			text += fmt.Sprintf(" ino:%d sk:%x", o.inode, o.inode&0xfff)
			if unit := map[string]string{"systemd-resolve": "systemd-resolved", "systemd-network": "systemd-networkd", "sshd": "ssh"}[o.program]; unit != "" && !o.peer.IsValid() {
				text += " cgroup:/system.slice/" + unit + ".service"
			}
			if o.ip.Is6() {
				text += " v6only:1"
			}
			text += " <->"
		}
		return text
	}
	if unix {
		for _, u := range unixSockets {
			if u.peer == 0 && !listening || u.peer != 0 && !connected || matches != nil {
				continue
			}
			state, queue, owner, other := "LISTEN", "4096", "", "0"
			switch {
			case u.kind == "u_dgr" && u.peer == 0:
				state, queue = "UNCONN", "0"
			case u.peer != 0:
				state, queue, other = "ESTAB", "0", itoa(u.peer)
			}
			if given(opts, "-p", "--processes") && c.user.UID == 0 {
				pid := 1
				for _, p := range c.processes() {
					if p.name() == u.owner {
						pid = p.pid
					}
				}
				owner = fmt.Sprintf(" users:((\"%s\",pid=%d,fd=%d))", u.owner, pid, 8+u.inode%90)
			}
			add(u.kind, state, "0     ", fmt.Sprintf("%-6s", queue), cmpOr(u.path, "*")+" ", itoa(u.inode), "* ", other, owner)
		}
	}
	for _, udpNow := range []bool{true, false} {
		for _, o := range all {
			if o.udp != udpNow || o.udp && !udp || !o.udp && !tcp || o.ip.Is6() && only4 || o.ip.Is4() && only6 {
				continue
			}
			if o.peer.IsValid() && !connected || !o.peer.IsValid() && !listening || matches != nil && !matches(o) {
				continue
			}
			kind, state, queue := "tcp", "LISTEN", itoa(o.backlog)
			if o.udp {
				kind, state, queue = "udp", "UNCONN", "0"
			}
			host := func(ip netip.Addr) string {
				if ip.Is6() {
					return "[" + ip.String() + "]"
				}
				return ip.String()
			}
			at, port := host(netip.IPv4Unspecified()), "*"
			if o.ip.Is6() {
				at = "[::]"
			}
			if o.peer.IsValid() {
				state, queue = "ESTAB", "0"
				at, port = host(o.peer.Addr().Unmap()), portName(int(o.peer.Port()), numeric)
			}
			add(kind, state, "0     ", fmt.Sprintf("%-6s", queue), host(o.ip)+o.hold+":", portName(o.port, numeric), at+":", port, users(o)+extended(o))
		}
	}
	c.showColumns(columns, !given(opts, "-H", "--no-header"))
	return 0
}

// ssFilter understands filters like "state established '( sport = :22 )'".
func ssFilter(words []string) (state string, matches func(o *netSocket) bool, problem string) {
	text := strings.NewReplacer("(", " ", ")", " ", "==", " = ", "=", " = ").Replace(strings.Join(words, " "))
	words = strings.Fields(text)
	if len(words) > 1 && words[0] == "state" {
		state, words = words[1], words[2:]
		if !slices.Contains(strings.Fields("established syn-sent syn-recv fin-wait-1 fin-wait-2 time-wait unconnected closed close-wait last-ack listening closing all connected synchronized bucket big"), state) {
			return "", nil, "ss: wrong state name: " + state + "\n"
		}
	}
	type test struct {
		local bool
		port  string
		or    bool
		host  string
	}
	var tests []test
	or := false
	for i := 0; i < len(words); i++ {
		switch word := words[i]; word {
		case "or", "||":
			or = true
		case "and", "&&":
			or = false
		case "sport", "dport", "src", "dst":
			if i++; i < len(words) && slices.Contains([]string{"=", "eq"}, words[i]) {
				i++
			}
			if i < len(words) {
				t := test{local: word == "sport" || word == "src", or: or}
				value := words[i]
				if word == "src" || word == "dst" {
					t.host, t.port, _ = strings.Cut(value, ":")
				} else {
					t.port = value[strings.LastIndexByte(value, ':')+1:]
				}
				for n, name := range portNames {
					if name != "" && name == t.port {
						t.port = itoa(n)
					}
				}
				tests = append(tests, t)
			}
		case "not", "!":
		default:
			return "", nil, "Error: an inet prefix is expected rather than \"" + word + "\".\nCannot parse dst/src address.\n"
		}
	}
	if len(tests) == 0 {
		return state, nil, ""
	}
	return state, func(o *netSocket) bool {
		result := true
		for _, t := range tests {
			host, port := o.ip.String(), itoa(o.port)
			if !t.local {
				if host, port = "", ""; o.peer.IsValid() {
					host, port = o.peer.Addr().Unmap().String(), itoa(int(o.peer.Port()))
				}
			}
			one := (t.port == "" || t.port == port) && (t.host == "" || t.host == host)
			if t.or {
				result = result || one
			} else {
				result = result && one
			}
		}
		return result
	}, ""
}

func (c *call) socketSummary(all []*netSocket) int {
	var tcp, udp, established, v6 int
	for _, o := range all {
		switch {
		case o.udp:
			udp++
		case o.peer.IsValid():
			tcp, established = tcp+1, established+1
		default:
			tcp++
		}
		if o.ip.Is6() {
			v6++
		}
	}
	c.printf("Total: %d\nTCP:   %d (estab %d, closed 0, orphaned 0, timewait 0)\n\nTransport Total     IP        IPv6\n", 148+tcp+udp, tcp, established)
	for _, row := range []struct {
		name     string
		all, six int
	}{{"RAW", 1, 1}, {"UDP", udp, 0}, {"TCP", tcp, v6}, {"INET", udp + tcp + 1, v6 + 1}, {"FRAG", 0, 0}} {
		c.printf("%s\t  %-9d %-9d %-9d\n", row.name, row.all, row.all-row.six, row.six)
	}
	c.printf("\n")
	return 0
}

// unixSockets are some of those of the system's services.
var unixSockets = []struct {
	kind, path  string
	inode, peer int
	owner       string
}{
	{"u_str", "/run/systemd/private", 5213, 0, "systemd"}, {"u_str", "/run/systemd/io.systemd.DynamicUser", 5215, 0, "systemd"}, {"u_dgr", "/run/systemd/notify", 5233, 0, "systemd"}, {"u_dgr", "/run/systemd/journal/dev-log", 5247, 0, "systemd"},
	{"u_dgr", "/run/systemd/journal/socket", 5249, 0, "systemd"}, {"u_str", "/run/systemd/journal/stdout", 5251, 0, "systemd"}, {"u_seq", "/run/udev/control", 5254, 0, "systemd"}, {"u_str", "/run/lvm/lvmpolld.socket", 5236, 0, "systemd"},
	{"u_str", "/run/systemd/resolve/io.systemd.Resolve", 6717, 0, "systemd-resolve"}, {"u_str", "/run/dbus/system_bus_socket", 7033, 0, "systemd"}, {"u_str", "/run/snapd.socket", 7041, 0, "systemd"}, {"u_str", "/run/uuidd/request", 7045, 0, "systemd"},
	{"u_str", "", 6602, 6603, "systemd-network"}, {"u_str", "/run/systemd/journal/stdout", 6603, 6602, "systemd-journal"}, {"u_str", "", 6711, 6716, "systemd-resolve"}, {"u_str", "/run/systemd/journal/stdout", 6716, 6711, "systemd-journal"},
	{"u_str", "", 7101, 7102, "dbus-daemon"}, {"u_str", "/run/dbus/system_bus_socket", 7102, 7101, "dbus-daemon"}, {"u_str", "", 7160, 7161, "systemd-logind"}, {"u_str", "/run/dbus/system_bus_socket", 7161, 7160, "dbus-daemon"},
	{"u_str", "", 7204, 7205, "sshd"}, {"u_str", "/run/systemd/journal/stdout", 7205, 7204, "systemd-journal"},
}

func netstat(c *call) int {
	opts, _, _ := splitOptions(c.args[1:], false, []string{"-A", "--protocol"})
	for name := range opts {
		if len(name) == 2 && !strings.Contains("rigsMvWnNepoclaFCZtuUSwx46AhV", name[1:]) {
			c.printfErr("netstat: invalid option -- '%s'\n%s", name[1:], netstatUsage)
			return 4
		}
		if strings.HasPrefix(name, "--") && !slices.Contains(strings.Fields("--route --interfaces --groups --statistics --masquerade --verbose --wide --numeric --numeric-hosts --numeric-ports --numeric-users --symbolic --extend --programs --program --timers --continuous --listening --all --fib --cache --context --tcp --udp --udplite --sctp --raw --unix --inet --inet6 --protocol --help --version"), name) {
			c.printfErr("netstat: unrecognized option '%s'\n%s", name, netstatUsage)
			return 4
		}
	}
	switch {
	case given(opts, "-h", "--help"):
		c.printfErr("%s", netstatUsage)
		return 4
	case given(opts, "-V", "--version"):
		c.printf("net-tools 2.10\n")
		return 5
	case given(opts, "-r", "--route"):
		return c.routingTable(given(opts, "-n", "--numeric"), true)
	case given(opts, "-i", "--interfaces"):
		c.printf("Kernel Interface table\n")
		if given(opts, "-e", "--extend") {
			c.showInterfaces(func(l *netLink) bool { return l.up || given(opts, "-a", "--all") })
			return 0
		}
		c.printf("Iface             MTU    RX-OK RX-ERR RX-DRP RX-OVR    TX-OK TX-ERR TX-DRP TX-OVR Flg\n")
		c.interfaceRows()
		return 0
	case given(opts, "-s", "--statistics"):
		t := c.Host.traffic()
		c.printf("Ip:\n    Forwarding: 2\n    %d total packets received\n    0 forwarded\n    0 incoming packets discarded\n    %d incoming packets delivered\n    %d requests sent out\nIcmp:\n    %d ICMP messages received\n    %d input ICMP message failed\nTcp:\n    %d active connection openings\n    %d passive connection openings\n    %d failed connection attempts\n    %d connections established\n",
			t.received/811, t.received/813, t.sent/343, t.received/220000, t.received/900000, t.sent/90000, t.received/40000, t.received/310000, len(c.net.clients))
		return 0
	}
	numeric := given(opts, "-n", "--numeric")
	tcp, udp, unix := given(opts, "-t", "--tcp"), given(opts, "-u", "--udp"), given(opts, "-x", "--unix")
	if !tcp && !udp && !unix && !given(opts, "-w", "--raw", "-S", "-U") {
		tcp, udp, unix = true, true, !given(opts, "-4", "-6", "--inet", "--inet6")
	}
	listening, connected := false, true
	what := "w/o servers"
	if given(opts, "-l", "--listening") {
		what, listening, connected = "only servers", true, false
	}
	if given(opts, "-a", "--all") {
		what, listening, connected = "servers and established", true, true
	}
	programs, extend := given(opts, "-p", "--programs", "--program"), given(opts, "-e", "--extend")
	if programs && c.user.UID != 0 {
		c.printfErr("(Not all processes could be identified, non-owned process info\n will not be shown, you would have to be root to see it all.)\n")
	}
	program := func(o *netSocket) string {
		if !programs {
			return ""
		}
		text := "-"
		if c.user.UID == 0 || c.user.UID == o.uid && o.program != "sshd" {
			text = itoa(o.pid) + "/" + o.command
		}
		return fmt.Sprintf(" %-19s ", text[:min(len(text), 19)])
	}
	if tcp || udp {
		c.printf("Active Internet connections (%s)\nProto Recv-Q Send-Q Local Address           Foreign Address         State      ", what)
		if extend {
			c.printf(" User       Inode     ")
		}
		if programs {
			c.printf(" PID/Program name    ")
		}
		c.printf("\n")
		for _, udpNow := range []bool{false, true} {
			for _, o := range c.allSockets() {
				if o.udp != udpNow || o.udp && !udp || !o.udp && !tcp || o.peer.IsValid() && !connected || !o.peer.IsValid() && !listening ||
					o.ip.Is6() && given(opts, "-4", "--inet") || o.ip.Is4() && given(opts, "-6", "--inet6") {
					continue
				}
				kind, state, peer := "tcp", "LISTEN", "0.0.0.0:*"
				if o.udp {
					kind, state = "udp", ""
				}
				if o.ip.Is6() {
					kind, peer = kind+"6", ":::*"
				}
				address := func(ip netip.Addr, port int) string {
					host, end := ip.String(), ":"+portName(port, numeric)
					if !numeric && ip == c.Server.Addr().Unmap() {
						host = c.hostname()
					}
					if !given(opts, "-W", "--wide") && len(host)+len(end) > 23 {
						host = host[:23-len(end)]
					}
					return host + end
				}
				if o.peer.IsValid() {
					state, peer = "ESTABLISHED", address(o.peer.Addr().Unmap(), int(o.peer.Port()))
				}
				c.printf("%-5s %6d %6d %-23s %-23s %-11s", kind, 0, 0, address(o.ip, o.port), peer, state)
				if extend {
					user := c.userName(o.uid)
					if numeric {
						user = itoa(o.uid)
					}
					c.printf(" %-10s %-10d", user, o.inode)
				}
				c.printf("%s\n", program(o))
			}
		}
	}
	if unix {
		c.printf("Active UNIX domain sockets (%s)\nProto RefCnt Flags       Type       State         I-Node  ", what)
		if programs {
			c.printf(" PID/Program name    ")
		}
		c.printf(" Path\n")
		for _, u := range unixSockets {
			if u.peer == 0 && !listening || u.peer != 0 && !connected {
				continue
			}
			kind := map[string]string{"u_str": "STREAM", "u_dgr": "DGRAM", "u_seq": "SEQPACKET"}[u.kind]
			state, flags := "LISTENING", "[ ACC ]"
			if u.kind == "u_dgr" {
				state, flags = "", "[ ]"
			}
			if u.peer != 0 {
				state, flags = "CONNECTED", "[ ]"
			}
			owner := ""
			if programs {
				pid := 1
				for _, p := range c.processes() {
					if p.name() == u.owner {
						pid = p.pid
					}
				}
				owner = program(&netSocket{pid: pid, command: u.owner, program: "sshd"})
			}
			c.printf("unix  %-6d %-11s %-10s %-13s %-8d%s %s\n", 2+u.peer%2, flags, kind, state, u.inode, owner, u.path)
		}
	}
	return 0
}

const netstatUsage = `usage: netstat [-vWeenNcCF] [<Af>] -r         netstat {-V|--version|-h|--help}
       netstat [-vWnNcaeol] [<Socket> ...]
       netstat { [-vWeenNac] -i | [-cnNe] -M | -s [-6tuw] }

        -r, --route              display routing table
        -i, --interfaces         display interface table
        -g, --groups             display multicast group memberships
        -s, --statistics         display networking statistics (like SNMP)
        -M, --masquerade         display masqueraded connections

        -v, --verbose            be verbose
        -W, --wide               don't truncate IP addresses
        -n, --numeric            don't resolve names
        --numeric-hosts          don't resolve host names
        --numeric-ports          don't resolve port names
        --numeric-users          don't resolve user names
        -N, --symbolic           resolve hardware names
        -e, --extend             display other/more information
        -p, --programs           display PID/Program name for sockets
        -o, --timers             display timers
        -c, --continuous         continuous listing

        -l, --listening          display listening server sockets
        -a, --all                display all sockets (default: connected)
        -F, --fib                display Forwarding Information Base (default)
        -C, --cache              display routing cache instead of FIB
        -Z, --context            display SELinux security context for sockets

  <Socket>={-t|--tcp} {-u|--udp} {-U|--udplite} {-S|--sctp} {-w|--raw}
           {-x|--unix} --ax25 --ipx --netrom
  <AF>=Use '-6|-4' or '-A <af>' or '--<af>'; default: inet
  List of possible address families (which support routing):
    inet (DARPA Internet) inet6 (IPv6) ax25 (AMPR AX.25) 
    netrom (AMPR NET/ROM) rose (AMPR ROSE) ipx (Novell IPX) 
    ddp (Appletalk DDP) x25 (CCITT X.25) 
`

const ssUsage = `Usage: ss [ OPTIONS ]
       ss [ OPTIONS ] [ FILTER ]
   -h, --help          this message
   -V, --version       output version information
   -n, --numeric       don't resolve service names
   -r, --resolve       resolve host names
   -a, --all           display all sockets
   -l, --listening     display listening sockets
   -o, --options       show timer information
   -e, --extended      show detailed socket information
   -m, --memory        show socket memory usage
   -p, --processes     show process using socket
   -T, --threads       show thread using socket
   -i, --info          show internal TCP information
       --tipcinfo      show internal tipc socket information
   -s, --summary       show socket usage summary
       --tos           show tos and priority information
       --cgroup        show cgroup information
   -b, --bpf           show bpf filter socket information
   -E, --events        continually display sockets as they are destroyed
   -Z, --context       display task SELinux security contexts
   -z, --contexts      display task and socket SELinux security contexts
   -N, --net           switch to the specified network namespace name

   -4, --ipv4          display only IP version 4 sockets
   -6, --ipv6          display only IP version 6 sockets
   -0, --packet        display PACKET sockets
   -t, --tcp           display only TCP sockets
   -M, --mptcp         display only MPTCP sockets
   -S, --sctp          display only SCTP sockets
   -u, --udp           display only UDP sockets
   -d, --dccp          display only DCCP sockets
   -w, --raw           display only RAW sockets
   -x, --unix          display only Unix domain sockets
       --tipc          display only TIPC sockets
       --vsock         display only vsock sockets
       --xdp           display only XDP sockets
   -f, --family=FAMILY display sockets of type FAMILY
       FAMILY := {inet|inet6|link|unix|netlink|vsock|tipc|xdp|help}

   -K, --kill          forcibly close sockets, display what was closed
   -H, --no-header     Suppress header line
   -O, --oneline       socket's data printed on a single line
       --inet-sockopt  show various inet socket options

   -A, --query=QUERY, --socket=QUERY
       QUERY := {all|inet|tcp|mptcp|udp|raw|unix|unix_dgram|unix_stream|unix_seqpacket|packet|packet_raw|packet_dgram|netlink|dccp|sctp|vsock_stream|vsock_dgram|tipc|xdp}[,QUERY]

   -D, --diag=FILE     Dump raw information about TCP sockets to FILE
   -F, --filter=FILE   read filter information from FILE
       FILTER := [ state STATE-FILTER ] [ EXPRESSION ]
       STATE-FILTER := {all|connected|synchronized|bucket|big|TCP-STATES}
         TCP-STATES := {established|syn-sent|syn-recv|fin-wait-{1,2}|time-wait|closed|close-wait|last-ack|listening|closing}
          connected := {established|syn-sent|syn-recv|fin-wait-{1,2}|time-wait|close-wait|last-ack|closing}
       synchronized := {established|syn-recv|fin-wait-{1,2}|time-wait|close-wait|last-ack|closing}
             bucket := {syn-recv|time-wait}
                big := {established|syn-sent|fin-wait-{1,2}|closed|close-wait|last-ack|listening|closing}
`

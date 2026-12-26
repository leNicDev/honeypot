package shell

import (
	"encoding/binary"
	"fmt"
	"net/netip"
	"slices"
	"strconv"
	"strings"

	"honeypot/internal/vfs"
)

// Network interfaces, their addresses and routes, which root can change.

type netLink struct {
	index          int
	name, kind     string // kind is "" for those that were always there
	mac, peer      string
	mtu            int
	up             bool
	addrs          []netAddr
	master, parent string
}

type netAddr struct {
	ip           netip.Prefix
	scope, label string
	brd          netip.Addr
	dynamic      bool
}

type netRoute struct {
	to     netip.Prefix
	via    netip.Addr
	dev    string
	proto  string
	src    netip.Addr
	link   bool // scope link
	metric int
}

func maskOf(bits int) []byte { return binary.BigEndian.AppendUint32(nil, ^uint32(0)<<(32-bits)) }

func lastOf(p netip.Prefix) netip.Addr {
	b := p.Masked().Addr().As4()
	n := binary.BigEndian.Uint32(b[:]) | ^binary.BigEndian.Uint32(maskOf(p.Bits()))
	return netip.AddrFrom4([4]byte(binary.BigEndian.AppendUint32(nil, n)))
}

func (s *Session) ownPrefix() netip.Prefix {
	ip := s.Server.Addr().Unmap()
	if !ip.Is4() || ip.IsLoopback() {
		ip = netip.AddrFrom4([4]byte{10, 0, 0, 15})
	}
	return netip.PrefixFrom(ip, 24)
}

func (s *Session) gatewayAddr() netip.Addr {
	b := s.ownPrefix().Masked().Addr().As4()
	b[3] = 1
	if ip := netip.AddrFrom4(b); ip != s.ownPrefix().Addr() {
		return ip
	}
	b[3] = 254
	return netip.AddrFrom4(b)
}

// allLinks returns copies of the interfaces.
func (s *Session) allLinks() []netLink {
	s.net.mu.Lock()
	defer s.net.mu.Unlock()
	s.setUpNetwork()
	links := make([]netLink, 0, len(s.net.links))
	for _, l := range s.net.links {
		c := *l
		c.addrs = slices.Clone(l.addrs)
		links = append(links, c)
	}
	return links
}

func (s *Session) allRoutes() []netRoute {
	s.net.mu.Lock()
	defer s.net.mu.Unlock()
	s.setUpNetwork()
	return slices.Clone(s.net.routes)
}

// setUpNetwork makes what DHCP configured. s.net.mu must be held.
func (s *Session) setUpNetwork() {
	if s.net.links != nil {
		return
	}
	own, gateway := s.ownPrefix(), s.gatewayAddr()
	s.net.next = 3
	s.net.links = []*netLink{
		{index: 1, name: "lo", mac: "00:00:00:00:00:00", mtu: 65536, up: true, addrs: []netAddr{
			{ip: netip.MustParsePrefix("127.0.0.1/8"), scope: "host", label: "lo"}, {ip: netip.MustParsePrefix("::1/128"), scope: "host"}}},
		{index: 2, name: "eth0", mac: s.Host.macAddress(), mtu: 1500, up: true, addrs: []netAddr{
			{ip: own, scope: "global", label: "eth0", brd: lastOf(own), dynamic: true}, {ip: netip.PrefixFrom(localAddress(s.Host.macAddress()), 64), scope: "link"}}},
	}
	s.net.routes = []netRoute{
		{to: netip.PrefixFrom(netip.IPv4Unspecified(), 0), via: gateway, dev: "eth0", proto: "dhcp", src: own.Addr(), metric: 100},
		{to: own.Masked(), dev: "eth0", proto: "kernel", src: own.Addr(), link: true, metric: 100},
		{to: netip.PrefixFrom(gateway, 32), dev: "eth0", proto: "dhcp", src: own.Addr(), link: true, metric: 100},
	}
}

// localAddress derives the IPv6 address that an interface gives itself.
func localAddress(mac string) netip.Addr {
	var m [6]byte
	for i, part := range strings.SplitN(mac, ":", 6) {
		n, _ := strconv.ParseUint(part, 16, 8)
		m[i] = byte(n)
	}
	return netip.AddrFrom16([16]byte{0xfe, 0x80, 0, 0, 0, 0, 0, 0, m[0] ^ 2, m[1], m[2], 0xff, 0xfe, m[3], m[4], m[5]})
}

// counters returns bytes and packets received and sent.
func (s *Session) counters(l netLink) [4]int64 {
	t := s.Host.traffic()
	switch {
	case l.name == "lo":
		return [4]int64{t.lo, t.lo / 95, t.lo, t.lo / 95}
	case l.name == "eth0":
		return [4]int64{t.received, t.received / 811, t.sent, t.sent / 343}
	case l.up:
		return [4]int64{0, 0, 70, 1}
	}
	return [4]int64{}
}

func (l *netLink) state() string {
	switch {
	case !l.up:
		return "DOWN"
	case l.name == "eth0":
		return "UP"
	case l.kind == "bridge" && l.name != "":
		return "DOWN"
	}
	return "UNKNOWN"
}

func (l *netLink) flags() []string {
	var flags []string
	switch {
	case l.name == "lo":
		flags = []string{"LOOPBACK"}
	case l.kind == "dummy":
		flags = []string{"BROADCAST", "NOARP"}
	case l.kind == "tun" || l.kind == "wireguard":
		flags = []string{"POINTOPOINT", "NOARP"}
	default:
		flags = []string{"BROADCAST", "MULTICAST"}
	}
	if l.up && l.kind == "bridge" {
		flags = append([]string{"NO-CARRIER"}, flags...)
	}
	if l.up {
		if flags = append(flags, "UP"); l.kind != "bridge" {
			flags = append(flags, "LOWER_UP")
		}
	}
	return flags
}

func (l *netLink) queue() string {
	switch {
	case !l.up:
		return "noop"
	case l.name == "eth0":
		return "fq_codel"
	}
	return "noqueue"
}

const ipUsage = `Usage: ip [ OPTIONS ] OBJECT { COMMAND | help }
       ip [ -force ] -batch filename
where  OBJECT := { address | addrlabel | amt | fou | help | ila | ioam | l2tp |
                   link | macsec | maddress | monitor | mptcp | mroute | mrule |
                   neighbor | neighbour | netconf | netns | nexthop | ntable |
                   ntbl | route | rule | sr | tap | tcpmetrics |
                   token | tunnel | tuntap | vrf | xfrm }
       OPTIONS := { -V[ersion] | -s[tatistics] | -d[etails] | -r[esolve] |
                    -h[uman-readable] | -iec | -j[son] | -p[retty] |
                    -f[amily] { inet | inet6 | mpls | bridge | link } |
                    -4 | -6 | -M | -B | -0 |
                    -l[oops] { maximum-addr-flush-attempts } | -br[ief] |
                    -o[neline] | -t[imestamp] | -ts[hort] | -b[atch] [filename] |
                    -rc[vbuf] [size] | -n[etns] name | -N[umeric] | -a[ll] |
                    -c[olor]}
`

type ipCommand struct {
	*call
	family                      int // 4, 6 or 0 for both
	brief, oneline, stats, json bool
	human                       bool
	status                      int
}

func ip(c *call) int {
	p := &ipCommand{call: c}
	args := c.args[1:]
	for len(args) > 0 && strings.HasPrefix(args[0], "-") {
		option := strings.TrimPrefix(strings.TrimPrefix(args[0], "-"), "-")
		args = args[1:]
		is := func(name string, least int) bool { return len(option) >= least && strings.HasPrefix(name, option) }
		switch {
		case option == "4":
			p.family = 4
		case option == "6":
			p.family = 6
		case is("Version", 1):
			c.printf("ip utility, iproute2-6.1.0, libbpf 1.3.0\n")
			return 0
		case is("statistics", 1) || option == "stats":
			p.stats = true
		case is("brief", 2):
			p.brief = true
		case is("oneline", 1):
			p.oneline = true
		case is("json", 1):
			p.json = true
		case is("family", 1) && len(args) > 0:
			p.family = map[string]int{"inet": 4, "inet6": 6}[args[0]]
			args = args[1:]
		case is("netns", 1) && len(args) > 0:
			c.printfErr("Cannot open network namespace \"%s\": No such file or directory\n", args[0])
			return 1
		case is("help", 1) && option != "h":
			c.printfErr("%s", ipUsage)
			return 255
		case is("human-readable", 1):
			p.human = true
		case is("color", 1) || strings.HasPrefix(option, "c=") || strings.HasPrefix(option, "color=") || is("details", 1) || is("resolve", 1) || is("pretty", 1) || option == "iec" || option == "0" || option == "a" || option == "all" || is("Numeric", 1) || is("timestamp", 1) || is("force", 5):
		default:
			c.printfErr("Option \"-%s\" is unknown, try \"ip -help\".\n", option)
			return 255
		}
	}
	if len(args) == 0 {
		c.printfErr("%s", ipUsage)
		return 255
	}
	object := args[0]
	args = args[1:]
	for _, o := range []struct {
		name string
		run  func([]string) int
	}{{"address", p.address}, {"addrlabel", nil}, {"route", p.route}, {"rule", p.rule}, {"link", p.link}, {"l2tp", nil}, {"neighbor", p.neighbor}, {"neighbour", p.neighbor}, {"maddress", p.multicast}, {"monitor", p.monitor},
		{"netns", nil}, {"netconf", nil}, {"nexthop", nil}, {"ntable", nil}, {"tunnel", nil}, {"tuntap", nil}, {"tcpmetrics", nil}, {"token", nil}, {"vrf", nil}, {"xfrm", nil}, {"mroute", nil}, {"mptcp", nil}, {"macsec", nil}, {"sr", nil},
		{"help", func([]string) int { c.printfErr("%s", ipUsage); return 255 }}} {
		if strings.HasPrefix(o.name, object) {
			if len(args) > 0 && strings.HasPrefix("help", args[0]) && c.replay("ip "+map[string]string{"neighbor": "neighbour"}[o.name]+map[bool]string{true: o.name}[o.name != "neighbor"]+" help") {
				return 255
			}
			if o.run == nil {
				return 0
			}
			return o.run(args)
		}
	}
	c.printfErr("Object \"%s\" is unknown, try \"ip help\".\n", object)
	return 1
}

func (p *ipCommand) refused() bool {
	if p.user.UID != 0 {
		p.printfErr("RTNETLINK answers: Operation not permitted\n")
		return true
	}
	return false
}

// ipVerb matches a verb by its start, as ip does.
func ipVerb(args []string, names ...string) string {
	if len(args) == 0 {
		return "show"
	}
	for _, name := range names {
		if strings.HasPrefix(name, args[0]) {
			return name
		}
	}
	return ""
}

func (p *ipCommand) find(name string) *netLink {
	p.net.mu.Lock()
	defer p.net.mu.Unlock()
	p.setUpNetwork()
	for _, l := range p.net.links {
		if l.name == name || l.name == "eth0" && name == "enp0s3" {
			return l
		}
	}
	return nil
}

func (l *netLink) shown() string {
	if l.parent != "" {
		return l.name + "@" + l.parent
	}
	return l.name
}

func (l *netLink) head(mode string) string {
	text := fmt.Sprintf("%d: %s: <%s> mtu %d qdisc %s ", l.index, l.shown(), strings.Join(l.flags(), ","), l.mtu, l.queue())
	if l.master != "" {
		text += "master " + l.master + " "
	}
	return text + "state " + l.state() + " " + mode + "group default qlen 1000"
}

func (p *ipCommand) print(lines []string) {
	if p.oneline {
		for i := range lines[1:] {
			lines[i+1] = `\` + lines[i+1]
		}
		p.printf("%s\n", strings.Join(lines, ""))
		return
	}
	p.printf("%s\n", strings.Join(lines, "\n"))
}

func (p *ipCommand) statistics(l netLink) []string {
	if !p.stats {
		return nil
	}
	t := p.counters(l)
	row := func(bytes, packets int64) string {
		if p.human {
			return fmt.Sprintf("    %10s %7s %6d %7d %7d %7d ", thousands(bytes), thousands(packets), 0, 0, 0, 0)
		}
		return fmt.Sprintf("    %10d %7d %6d %7d %7d %7d ", bytes, packets, 0, 0, 0, 0)
	}
	return []string{"    RX:  bytes packets errors dropped  missed   mcast           ", row(t[0], t[1]), "    TX:  bytes packets errors dropped carrier collsns           ", row(t[2], t[3])}
}

// selected returns the interfaces that arguments like "dev eth0 up" mean.
func (p *ipCommand) selected(args []string) ([]netLink, bool) {
	links := p.allLinks()
	for i := 0; i < len(args); i++ {
		name := args[i]
		switch name {
		case "up":
			links = slices.DeleteFunc(links, func(l netLink) bool { return !l.up })
			continue
		case "scope", "to", "label":
			i++
			continue
		case "permanent", "dynamic", "primary", "secondary", "help":
			continue
		case "type", "master":
			if i++; i < len(args) {
				links = slices.DeleteFunc(links, func(l netLink) bool { return l.kind != args[i] && l.master != args[i] })
			}
			continue
		case "dev":
			if i++; i >= len(args) {
				p.printfErr("Command line is not complete. Try option \"help\"\n")
				p.status = 255
				return nil, false
			}
			name = args[i]
		}
		l := p.find(name)
		if l == nil {
			p.printfErr("Device \"%s\" does not exist.\n", name)
			return nil, false
		}
		links = slices.DeleteFunc(links, func(o netLink) bool { return o.index != l.index })
	}
	return links, true
}

func (p *ipCommand) address(args []string) int {
	command := ipVerb(args, "add", "change", "replace", "delete", "show", "list", "lst", "flush", "help", "save")
	if len(args) > 0 && command == "" {
		if p.find(args[0]) == nil {
			p.printfErr("Command \"%s\" is unknown, try \"ip address help\".\n", args[0])
			return 255
		}
	}
	if len(args) > 0 {
		args = args[1:]
	}
	switch command {
	case "add", "change", "replace", "delete", "flush":
		return p.changeAddress(command, args)
	case "help":
		p.replay("ip address help")
		return 255
	}
	links, ok := p.selected(args)
	if !ok {
		return max(p.status, 1)
	}
	if p.json {
		return p.jsonLinks(links, true)
	}
	scope := ""
	if i := slices.Index(args, "scope"); i >= 0 && i+1 < len(args) {
		scope = args[i+1]
	}
	for _, l := range links {
		var shown []netAddr
		for _, v4 := range []bool{true, false} {
			for _, a := range l.addrs {
				if a.ip.Addr().Is4() == v4 && (p.family == 0 || (p.family == 4) == v4) && (l.up || v4) && (scope == "" || scope == a.scope) {
					shown = append(shown, a)
				}
			}
		}
		if (p.family != 0 || scope != "") && len(shown) == 0 {
			continue
		}
		if p.brief {
			p.printf("%-16s %-14s ", l.shown(), l.state())
			for _, a := range shown {
				p.printf("%s ", a.ip)
				if a.dynamic {
					p.printf("metric 100 ")
				}
			}
			p.printf("\n")
			continue
		}
		lines := []string{l.head("")}
		if p.family == 0 {
			lines = append(lines, l.hardware())
			if l.name == "eth0" {
				lines = append(lines, "    altname enp0s3")
			}
		}
		if p.oneline {
			lines = nil
		}
		for _, a := range shown {
			line := "    inet " + a.ip.String()
			if !a.ip.Addr().Is4() {
				line = "    inet6 " + a.ip.String()
			}
			if a.dynamic {
				line += " metric 100"
			}
			if a.brd.IsValid() {
				line += " brd " + a.brd.String()
			}
			line += " scope " + a.scope + " "
			valid := "forever"
			if a.dynamic {
				valid = itoa(86400-int(p.Host.uptime().Seconds())%43200) + "sec"
				line += "dynamic "
			}
			if a.scope == "host" && !a.ip.Addr().Is4() {
				line += "noprefixroute "
			}
			line += a.label
			life := "       valid_lft " + valid + " preferred_lft " + valid
			if p.oneline {
				p.printf("%d: %s%s\\%s\n", l.index, l.name, line, life)
				continue
			}
			lines = append(lines, line, life)
		}
		if !p.oneline {
			p.print(append(lines, p.statistics(l)...))
		}
	}
	return 0
}

func (l *netLink) hardware() string {
	kind, brd := "ether", "ff:ff:ff:ff:ff:ff"
	if l.name == "lo" {
		kind, brd = "loopback", "00:00:00:00:00:00"
	}
	if l.mac == "" {
		return "    link/none "
	}
	return "    link/" + kind + " " + l.mac + " brd " + brd
}

func (p *ipCommand) jsonLinks(links []netLink, addresses bool) int {
	var items []string
	for _, l := range links {
		text := fmt.Sprintf(`{"ifindex":%d,"ifname":"%s","flags":["%s"],"mtu":%d,"qdisc":"%s","operstate":"%s",`, l.index, l.name, strings.Join(l.flags(), `","`), l.mtu, l.queue(), l.state())
		if !addresses {
			text += `"linkmode":"DEFAULT",`
		}
		kind, brd := "ether", "ff:ff:ff:ff:ff:ff"
		if l.name == "lo" {
			kind, brd = "loopback", "00:00:00:00:00:00"
		}
		text += fmt.Sprintf(`"group":"default","txqlen":1000,"link_type":"%s","address":"%s","broadcast":"%s"`, kind, l.mac, brd)
		if l.name == "eth0" {
			text += `,"altnames":["enp0s3"]`
		}
		if addresses {
			var list []string
			for _, a := range l.addrs {
				if p.family != 0 && (p.family == 4) != a.ip.Addr().Is4() {
					continue
				}
				family, valid := "inet6", 4294967295
				if a.ip.Addr().Is4() {
					family = "inet"
				}
				item := fmt.Sprintf(`{"family":"%s","local":"%s","prefixlen":%d,`, family, a.ip.Addr(), a.ip.Bits())
				if a.dynamic {
					item += `"metric":100,`
					valid = 86400 - int(p.Host.uptime().Seconds())%43200
				}
				if a.brd.IsValid() {
					item += `"broadcast":"` + a.brd.String() + `",`
				}
				item += `"scope":"` + a.scope + `",`
				if a.dynamic {
					item += `"dynamic":true,`
				}
				if a.label != "" {
					item += `"label":"` + a.label + `",`
				}
				list = append(list, item+fmt.Sprintf(`"valid_life_time":%d,"preferred_life_time":%d}`, valid, valid))
			}
			text += `,"addr_info":[` + strings.Join(list, ",") + `]`
		}
		items = append(items, text+"}")
	}
	p.printf("[%s]\n", strings.Join(items, ","))
	return 0
}

func (p *ipCommand) changeAddress(command string, args []string) int {
	var prefix netip.Prefix
	device, label, scope := "", "", "global"
	var brd netip.Addr
	for i := 0; i < len(args); i++ {
		next := func() string {
			if i++; i < len(args) {
				return args[i]
			}
			return ""
		}
		switch args[i] {
		case "dev":
			device = next()
		case "label":
			label = next()
		case "scope":
			scope = next()
		case "brd", "broadcast":
			brd, _ = netip.ParseAddr(next())
			if !brd.IsValid() && prefix.IsValid() && prefix.Addr().Is4() {
				brd = lastOf(prefix)
			}
		case "peer", "metric", "valid_lft", "preferred_lft":
			next()
		case "local", "noprefixroute", "nodad", "home", "mngtmpaddr", "autojoin":
		default:
			var ok bool
			if prefix, ok = parsePrefix(args[i]); !ok {
				p.printfErr("Error: any valid prefix is expected rather than \"%s\".\n", args[i])
				return 1
			}
		}
	}
	if command == "flush" && device == "" {
		p.printfErr("Flush requires arguments.\n")
		return 1
	}
	if device == "" {
		p.printfErr("Not enough information: \"dev\" argument is required.\n")
		return 1
	}
	l := p.find(device)
	if l == nil {
		p.printfErr("Cannot find device \"%s\"\n", device)
		return 1
	}
	if p.refused() {
		return 2
	}
	p.net.mu.Lock()
	defer p.net.mu.Unlock()
	if command == "flush" {
		if l.name != "eth0" {
			l.addrs = nil
			p.dropRoutes(func(r netRoute) bool { return r.dev == l.name })
		}
		return 0
	}
	at := slices.IndexFunc(l.addrs, func(a netAddr) bool { return a.ip == prefix })
	switch {
	case command == "delete" && at < 0:
		p.printfErr("Error: ipv4: Address not found.\n")
		return 2
	case command == "delete":
		if !l.addrs[at].dynamic { // the connection would break
			l.addrs = slices.Delete(l.addrs, at, at+1)
			p.dropRoutes(func(r netRoute) bool { return r.dev == l.name && r.src == prefix.Addr() })
		}
	case at >= 0 && command == "add":
		p.printfErr("Error: ipv4: Address already assigned.\n")
		return 2
	case at < 0 && len(l.addrs) < 100:
		if label == "" && prefix.Addr().Is4() {
			label = l.name
		}
		l.addrs = append(l.addrs, netAddr{ip: prefix, scope: scope, label: label, brd: brd})
		if l.up {
			p.connected(l, prefix)
		}
	}
	return 0
}

// connected adds the route for the network of an address.
func (s *Session) connected(l *netLink, prefix netip.Prefix) {
	if l.name != "lo" && prefix.Addr().Is4() && prefix.Bits() < 32 && !slices.ContainsFunc(s.net.routes, func(r netRoute) bool { return r.to == prefix.Masked() }) {
		s.addRoute(netRoute{to: prefix.Masked(), dev: l.name, proto: "kernel", src: prefix.Addr(), link: true})
	}
}

// addRoute keeps the routes in the order of the kernel. s.net.mu must be held.
func (s *Session) addRoute(r netRoute) {
	s.net.routes = append(s.net.routes, r)
	slices.SortStableFunc(s.net.routes, func(a, b netRoute) int {
		if (a.to.Bits() == 0) != (b.to.Bits() == 0) {
			return a.to.Bits() - b.to.Bits()
		}
		return a.to.Addr().Compare(b.to.Addr())
	})
}

func (s *Session) dropRoutes(f func(r netRoute) bool) {
	s.net.routes = slices.DeleteFunc(s.net.routes, f)
}

// parsePrefix reads an address with or without a length.
func parsePrefix(s string) (netip.Prefix, bool) {
	if s == "default" || s == "any" || s == "all" {
		return netip.PrefixFrom(netip.IPv4Unspecified(), 0), true
	}
	if p, err := netip.ParsePrefix(s); err == nil {
		return p, true
	}
	ip, err := netip.ParseAddr(s)
	if err != nil {
		return netip.Prefix{}, false
	}
	return netip.PrefixFrom(ip, ip.BitLen()), true
}

func (p *ipCommand) link(args []string) int {
	command := ipVerb(args, "add", "delete", "set", "show", "list", "lst", "help", "change", "replace", "property", "xstats", "afstats")
	if len(args) > 0 && command == "" {
		p.printfErr("Command \"%s\" is unknown, try \"ip link help\".\n", args[0])
		return 255
	}
	if len(args) > 0 {
		args = args[1:]
	}
	switch command {
	case "add", "replace":
		return p.addLink(args)
	case "delete":
		return p.deleteLink(args)
	case "set", "change":
		return p.setLink(args)
	case "help":
		p.replay("ip link help")
		return 255
	}
	links, ok := p.selected(args)
	if !ok {
		return max(p.status, 1)
	}
	if p.json {
		return p.jsonLinks(links, false)
	}
	for _, l := range links {
		if p.brief {
			p.printf("%-16s %-14s %s <%s> \n", l.shown(), l.state(), l.mac, strings.Join(l.flags(), ","))
			continue
		}
		lines := []string{l.head("mode DEFAULT "), l.hardware()}
		if l.name == "eth0" {
			lines = append(lines, "    altname enp0s3")
		}
		p.print(append(lines, p.statistics(l)...))
	}
	return 0
}

func randomMAC() string {
	b := make([]string, 6)
	for i := range b {
		n := randomInt(256)
		if i == 0 {
			n = n&^1 | 2
		}
		b[i] = fmt.Sprintf("%02x", n)
	}
	return strings.Join(b, ":")
}

func (p *ipCommand) addLink(args []string) int {
	name, kind, parent, peer, mac := "", "", "", "", ""
	for i := 0; i < len(args); i++ {
		next := func() string {
			if i++; i < len(args) {
				return args[i]
			}
			return ""
		}
		switch args[i] {
		case "name", "dev":
			name = next()
		case "type":
			if kind = next(); kind == "veth" && i+3 < len(args) && args[i+1] == "peer" {
				i += 2
				if args[i] == "name" {
					i++
				}
				peer = args[min(i, len(args)-1)]
			} else {
				i = len(args)
			}
		case "link":
			parent = next()
		case "address":
			mac = next()
		case "mtu", "txqueuelen", "numtxqueues", "numrxqueues", "index":
			next()
		default:
			if name == "" {
				name = args[i]
			}
		}
	}
	if kind == "" {
		if slices.Contains(args, "type") {
			p.printfErr("Command line is not complete. Try option \"help\"\n")
		} else {
			p.printfErr("Not enough information: \"type\" argument is required\n")
			return 1
		}
		return 255
	}
	if p.refused() {
		return 2
	}
	if !slices.Contains(strings.Fields("dummy bridge veth vlan macvlan macvtap ipvlan vxlan bond tun tap wireguard ifb gre gretap ipip sit vti vcan geneve team nlmon"), kind) {
		p.printfErr("Error: Unknown device type.\n")
		return 2
	}
	if parent != "" && p.find(parent) == nil {
		p.printfErr("Cannot find device \"%s\"\n", parent)
		return 1
	}
	if name != "" && p.find(name) != nil {
		p.printfErr("RTNETLINK answers: File exists\n")
		return 2
	}
	if len(name) > 15 {
		p.printfErr("Error: argument \"%s\" is wrong: \"name\" not a valid ifname\n", name)
		return 255
	}
	p.net.mu.Lock()
	defer p.net.mu.Unlock()
	if len(p.net.links) > 100 {
		p.printfErr("RTNETLINK answers: Cannot allocate memory\n")
		return 2
	}
	for i := 0; name == ""; i++ {
		name = kind + itoa(i)
		if slices.ContainsFunc(p.net.links, func(l *netLink) bool { return l.name == name }) {
			name = ""
		}
	}
	add := func(l *netLink) {
		l.index = p.net.next
		p.net.next++
		if l.mac == "" && l.kind != "wireguard" && l.kind != "tun" {
			l.mac = randomMAC()
		}
		p.net.links = append(p.net.links, l)
		p.putLink(l)
	}
	if kind == "veth" {
		peer = cmpOr(peer, name+"p")
		add(&netLink{name: peer, kind: kind, mtu: 1500, parent: name, peer: name})
		parent = peer
	}
	add(&netLink{name: name, kind: kind, mac: mac, mtu: 1500, parent: parent, peer: peer})
	return 0
}

// putLink adds the files of an interface to /sys.
func (s *Session) putLink(l *netLink) {
	dir := "/sys/devices/virtual/net/" + l.name
	for file, value := range map[string]string{"address": l.mac, "mtu": itoa(l.mtu), "ifindex": itoa(l.index), "operstate": strings.ToLower(l.state()), "type": "1", "tx_queue_len": "1000"} {
		s.fs.PutGenerated(dir+"/"+file, vfs.Info{Perm: 0o444}, func() []byte { return []byte(value + "\n") })
	}
	s.fs.Put("/sys/class/net/"+l.name, vfs.Info{Kind: vfs.Symlink, Target: "../../devices/virtual/net/" + l.name}, "")
}

func (p *ipCommand) deleteLink(args []string) int {
	if len(args) > 1 && args[0] == "dev" {
		args = args[1:]
	}
	if len(args) == 0 {
		p.printfErr("Not enough information: \"dev\" argument is required.\n")
		return 255
	}
	l := p.find(args[0])
	switch {
	case l == nil:
		p.printfErr("Cannot find device \"%s\"\n", args[0])
		return 1
	case p.refused():
		return 2
	case l.kind == "":
		p.printfErr("RTNETLINK answers: Operation not supported\n")
		return 2
	}
	p.net.mu.Lock()
	defer p.net.mu.Unlock()
	p.net.links = slices.DeleteFunc(p.net.links, func(o *netLink) bool {
		gone := o == l || l.peer != "" && o.name == l.peer
		if gone {
			p.fs.Delete("/sys/class/net/" + o.name)
			p.fs.Delete("/sys/devices/virtual/net/" + o.name)
			p.dropRoutes(func(r netRoute) bool { return r.dev == o.name })
		}
		return gone
	})
	return 0
}

func (p *ipCommand) setLink(args []string) int {
	if len(args) > 0 && args[0] == "dev" {
		args = args[1:]
	}
	if len(args) == 0 {
		p.printfErr("Not enough information: \"dev\" argument is required.\n")
		return 255
	}
	if args[0] == "up" || args[0] == "down" {
		args = append([]string{args[len(args)-1]}, args[:len(args)-1]...)
	}
	l := p.find(args[0])
	if l == nil {
		p.printfErr("Cannot find device \"%s\"\n", args[0])
		return 1
	}
	if p.refused() {
		return 2
	}
	p.net.mu.Lock()
	defer p.net.mu.Unlock()
	for i := 1; i < len(args); i++ {
		value := ""
		if i+1 < len(args) {
			value = args[i+1]
		}
		switch args[i] {
		case "up":
			p.activate(l, true)
		case "down":
			p.activate(l, false)
		case "mtu":
			if n, err := strconv.Atoi(value); err == nil && n >= 68 && n <= 65536 {
				l.mtu = n
			}
			i++
		case "address":
			l.mac = value
			i++
		case "name":
			if l.kind != "" && value != "" {
				p.fs.Delete("/sys/class/net/" + l.name)
				l.name = value
			}
			i++
		case "master":
			l.master = value
			i++
		case "nomaster":
			l.master = ""
		case "promisc", "arp", "multicast", "txqueuelen", "alias", "allmulticast", "group", "dynamic":
			i++
		case "dev":
		default:
			p.printfErr("Error: either \"dev\" is duplicate, or \"%s\" is a garbage.\n", args[i])
			return 255
		}
	}
	if l.kind != "" {
		p.putLink(l)
	}
	return 0
}

// activate switches an interface on or off, except those that are needed.
func (s *Session) activate(l *netLink, up bool) {
	if l.up == up || l.kind == "" {
		return
	}
	if l.up = up; !up {
		l.addrs = slices.DeleteFunc(l.addrs, func(a netAddr) bool { return a.scope == "link" })
		s.dropRoutes(func(r netRoute) bool { return r.dev == l.name })
		return
	}
	for _, a := range l.addrs {
		s.connected(l, a.ip)
	}
	if l.mac != "" && l.kind != "bridge" {
		l.addrs = append(l.addrs, netAddr{ip: netip.PrefixFrom(localAddress(l.mac), 64), scope: "link"})
	}
}

func (r netRoute) text() string {
	text := r.to.String()
	if r.to.Bits() == 0 {
		text = "default"
	} else if r.to.IsSingleIP() {
		text = r.to.Addr().String()
	}
	if r.via.IsValid() {
		text += " via " + r.via.String()
	}
	text += " dev " + r.dev + " "
	if r.proto != "" {
		text += "proto " + r.proto + " "
	}
	if r.link {
		text += "scope link "
	}
	if r.src.IsValid() {
		text += "src " + r.src.String() + " "
	}
	if r.metric > 0 {
		text += "metric " + itoa(r.metric) + " "
	}
	return text
}

func (p *ipCommand) route(args []string) int {
	command := ipVerb(args, "add", "append", "change", "replace", "delete", "show", "list", "lst", "get", "flush", "help", "save", "restore")
	if command == "" {
		p.printfErr("Command \"%s\" is unknown, try \"ip route help\".\n", args[0])
		return 255
	}
	if len(args) > 0 {
		args = args[1:]
	}
	value := func(name string) string {
		if i := slices.Index(args, name); i >= 0 && i+1 < len(args) {
			return args[i+1]
		}
		return ""
	}
	switch command {
	case "get":
		return p.routeTo(args)
	case "add", "append", "change", "replace", "delete":
		r := netRoute{to: netip.PrefixFrom(netip.IPv4Unspecified(), 0), dev: value("dev"), proto: value("proto")}
		if len(args) == 0 {
			p.replay("ip route help")
			return 255
		}
		if to := args[0]; to != "via" && to != "dev" {
			var ok bool
			if r.to, ok = parsePrefix(to); !ok {
				p.printfErr("Error: any valid prefix is expected rather than \"%s\".\n", to)
				return 1
			}
		}
		if via := value("via"); via != "" {
			if r.via, _ = netip.ParseAddr(via); !r.via.IsValid() {
				p.printfErr("Error: any valid address is expected rather than \"%s\".\n", via)
				return 1
			}
		}
		r.src, _ = netip.ParseAddr(value("src"))
		r.metric, _ = strconv.Atoi(value("metric"))
		if r.dev != "" && p.find(r.dev) == nil {
			p.printfErr("Cannot find device \"%s\"\n", r.dev)
			return 1
		}
		if p.refused() {
			return 2
		}
		return p.changeRoute(command, r)
	case "flush":
		if p.refused() {
			return 2
		}
		return 0
	case "help":
		p.replay("ip route help")
		return 255
	}
	if table := value("table"); table != "" && !slices.Contains([]string{"local", "all", "255", "main", "254", "default", "253"}, table) {
		if strings.Trim(table, "0123456789") != "" {
			p.printfErr("Error: argument \"%s\" is wrong: table id value is invalid\n", table)
			return 255
		}
		p.printfErr("Error: ipv4: FIB table does not exist.\nDump terminated\n")
		return 2
	}
	if table := value("table"); table == "local" || table == "all" || table == "255" {
		if table == "all" {
			for _, r := range p.allRoutes() {
				p.printf("%s\n", r.text())
			}
		}
		for _, l := range p.allLinks() {
			for _, a := range l.addrs {
				if ip := a.ip.Addr(); ip.Is4() && table == "all" {
					if l.name == "lo" {
						p.printf("local %s dev lo table local proto kernel scope host src %s \n", a.ip.Masked(), ip)
					}
					p.printf("local %s dev %s table local proto kernel scope host src %s \nbroadcast %s dev %s table local proto kernel scope link src %s \n", ip, l.name, ip, lastOf(a.ip), l.name, ip)
				}
			}
		}
		return 0
	}
	if p.family == 6 {
		for _, l := range p.allLinks() {
			if l.up && l.name != "lo" {
				p.printf("fe80::/64 dev %s proto kernel metric 256 pref medium\n", l.name)
			}
		}
		return 0
	}
	if device := value("dev"); device != "" && p.find(device) == nil {
		p.printfErr("Cannot find device \"%s\"\n", device)
		return 1
	}
	var items []string
	for _, r := range p.allRoutes() {
		device, only := value("dev"), ""
		if len(args) > 0 && args[0] != "dev" && args[0] != "table" && args[0] != "proto" {
			only = args[0]
		}
		if device != "" && r.dev != device || only == "default" && r.to.Bits() != 0 || only != "" && only != "default" && r.to.String() != only {
			continue
		}
		if device != "" {
			p.printf("%s\n", strings.Replace(r.text(), "dev "+device+" ", "", 1))
			continue
		}
		if p.json {
			item := `{"dst":"` + strings.Fields(r.text())[0] + `",`
			if r.via.IsValid() {
				item += `"gateway":"` + r.via.String() + `",`
			}
			item += `"dev":"` + r.dev + `",`
			if r.proto != "" {
				item += `"protocol":"` + r.proto + `",`
			}
			if r.link {
				item += `"scope":"link",`
			}
			if r.src.IsValid() {
				item += `"prefsrc":"` + r.src.String() + `",`
			}
			if r.metric > 0 {
				item += `"metric":` + itoa(r.metric) + `,`
			}
			items = append(items, item+`"flags":[]}`)
			continue
		}
		p.printf("%s\n", r.text())
	}
	if p.json {
		p.printf("[%s]\n", strings.Join(items, ","))
	}
	return 0
}

// device finds the interface through which an address can be reached.
func (s *Session) device(ip netip.Addr) (best netRoute, ok bool) {
	for _, r := range s.allRoutes() {
		if r.to.Contains(ip) && (!ok || r.to.Bits() > best.to.Bits()) {
			best, ok = r, true
		}
	}
	return best, ok
}

func (p *ipCommand) changeRoute(command string, r netRoute) int {
	if r.dev == "" && r.via.IsValid() && command != "delete" {
		way, ok := p.device(r.via)
		if !ok || !way.link {
			p.printfErr("Error: Nexthop has invalid gateway.\n")
			return 2
		}
		r.dev = way.dev
	}
	if r.dev == "" && command != "delete" {
		p.printfErr("RTNETLINK answers: No such device\n")
		return 2
	}
	if l := p.find(r.dev); l != nil && !l.up {
		p.printfErr("Error: Device for nexthop is not up.\n")
		return 2
	}
	if r.link = !r.via.IsValid(); r.to != r.to.Masked() {
		p.printfErr("Error: Invalid prefix for given prefix length.\n")
		return 2
	}
	p.net.mu.Lock()
	defer p.net.mu.Unlock()
	at := slices.IndexFunc(p.net.routes, func(o netRoute) bool {
		return o.to == r.to && (command != "delete" || (r.dev == "" || r.dev == o.dev) && (!r.via.IsValid() || r.via == o.via)) && (command == "delete" || o.metric == r.metric)
	})
	switch {
	case command == "delete" && at < 0:
		p.printfErr("RTNETLINK answers: No such process\n")
		return 2
	case command == "delete":
		if p.net.routes[at].proto != "dhcp" {
			p.net.routes = slices.Delete(p.net.routes, at, at+1)
		}
		return 0
	case at >= 0 && command == "add":
		p.printfErr("RTNETLINK answers: File exists\n")
		return 2
	case at >= 0:
		p.net.routes = slices.Delete(p.net.routes, at, at+1)
	}
	if len(p.net.routes) < 500 {
		p.addRoute(r)
	}
	return 0
}

func (p *ipCommand) routeTo(args []string) int {
	if len(args) > 1 && args[0] == "to" {
		args = args[1:]
	}
	if len(args) == 0 {
		p.printfErr("need at least a destination address\n")
		return 1
	}
	prefix, ok := parsePrefix(args[0])
	if !ok {
		p.printfErr("Error: any valid prefix is expected rather than \"%s\".\n", args[0])
		return 1
	}
	ip := prefix.Addr()
	for _, l := range p.allLinks() {
		for _, a := range l.addrs {
			if a.ip.Addr() == ip && ip.Is6() {
				p.printf("local %s from :: dev %s table local proto kernel src %s metric 0 pref medium\n", ip, l.name, ip)
				return 0
			}
			if a.ip.Addr() == ip || l.name == "lo" && a.ip.Contains(ip) {
				p.printf("local %s dev lo src %s uid %d \n    cache <local> \n", ip, ip, p.user.UID)
				return 0
			}
		}
	}
	r, ok := p.device(ip)
	if !ok || ip.Is6() {
		p.printfErr("RTNETLINK answers: Network is unreachable\n")
		return 2
	}
	src := r.src
	if !src.IsValid() {
		src = p.ownPrefix().Addr()
	}
	text := ip.String()
	if r.via.IsValid() {
		text += " via " + r.via.String()
	}
	p.printf("%s dev %s src %s uid %d \n    cache \n", text, r.dev, src, p.user.UID)
	return 0
}

func (p *ipCommand) rule([]string) int {
	p.printf("0:\tfrom all lookup local\n32766:\tfrom all lookup main\n")
	if p.family != 6 {
		p.printf("32767:\tfrom all lookup default\n")
	}
	return 0
}

func (p *ipCommand) neighbor(args []string) int {
	if command := ipVerb(args, "add", "change", "replace", "delete", "show", "list", "flush"); command != "show" && command != "list" && p.refused() {
		return 2
	}
	if i := slices.Index(args, "dev"); p.family != 6 && (i < 0 || i+1 < len(args) && args[i+1] == "eth0") {
		p.printf("%s dev eth0 lladdr %s REACHABLE \n", p.gatewayAddr(), p.Host.gatewayMAC())
	}
	return 0
}

func (p *ipCommand) multicast(args []string) int {
	links, ok := p.selected(slices.DeleteFunc(slices.Clone(args), func(s string) bool { return s == "show" || s == "list" }))
	if !ok {
		return 1
	}
	for _, l := range links {
		p.printf("%d:\t%s\n", l.index, l.name)
		if l.name != "lo" {
			p.printf("\tlink  33:33:00:00:00:01\n\tlink  01:00:5e:00:00:01\n")
		}
		p.printf("\tinet  224.0.0.1\n\tinet6 ff02::1\n\tinet6 ff01::1\n")
	}
	return 0
}

func (p *ipCommand) monitor([]string) int {
	p.work.waiting(func() { <-p.ctx.Done() })
	return 130
}

// The older net-tools.

func size(n int64) string {
	units := []string{"B", "KB", "MB", "GB", "TB"}
	value, i := float64(n), 0
	for value >= 1000 && i < len(units)-1 {
		value, i = value/1000, i+1
	}
	return fmt.Sprintf("%.1f %s", float64(int(value*10))/10, units[i])
}

// showInterfaces is what ifconfig prints, sorted by name.
func (c *call) showInterfaces(which func(l *netLink) bool) (found bool) {
	links := c.allLinks()
	slices.SortFunc(links, func(a, b netLink) int { return strings.Compare(a.name, b.name) })
	for i := range links {
		l := &links[i]
		if !which(l) {
			continue
		}
		found = true
		var names []string
		bits := 0
		for _, flag := range []struct {
			name string
			bit  int
			set  bool
		}{{"UP", 1, l.up}, {"BROADCAST", 2, l.name != "lo" && l.kind != "tun" && l.kind != "wireguard"}, {"LOOPBACK", 8, l.name == "lo"}, {"POINTOPOINT", 16, l.kind == "tun" || l.kind == "wireguard"}, {"RUNNING", 64, l.up && l.kind != "bridge"}, {"NOARP", 128, l.kind == "dummy" || l.kind == "tun" || l.kind == "wireguard"}, {"MULTICAST", 4096, l.name != "lo" && l.kind != "dummy" && l.kind != "wireguard"}} {
			if flag.set {
				names = append(names, flag.name)
				bits |= flag.bit
			}
		}
		c.printf("%s: flags=%d<%s>  mtu %d\n", l.name, bits, strings.Join(names, ","), l.mtu)
		first := true
		for _, a := range l.addrs {
			if a.ip.Addr().Is4() && first {
				first = false
				c.printf("        inet %s  netmask %s", a.ip.Addr(), netip.AddrFrom4([4]byte(maskOf(a.ip.Bits()))))
				if l.name != "lo" {
					brd := a.brd
					if !brd.IsValid() {
						brd = netip.IPv4Unspecified()
					}
					c.printf("  broadcast %s", brd)
				}
				c.printf("\n")
			}
		}
		for _, a := range l.addrs {
			if !a.ip.Addr().Is4() {
				scope := map[string]string{"host": "0x10<host>", "link": "0x20<link>"}[a.scope]
				c.printf("        inet6 %s  prefixlen %d  scopeid %s\n", a.ip.Addr(), a.ip.Bits(), cmpOr(scope, "0x0<global>"))
			}
		}
		if l.name == "lo" {
			c.printf("        loop  txqueuelen 1000  (Local Loopback)\n")
		} else if l.mac != "" {
			c.printf("        ether %s  txqueuelen 1000  (Ethernet)\n", l.mac)
		}
		t := c.counters(*l)
		c.printf("        RX packets %d  bytes %d (%s)\n        RX errors 0  dropped 0  overruns 0  frame 0\n        TX packets %d  bytes %d (%s)\n        TX errors 0  dropped 0 overruns 0  carrier 0  collisions 0\n\n", t[1], t[0], size(t[0]), t[3], t[2], size(t[2]))
	}
	return found
}

func (c *call) interfaceRows() {
	links := c.allLinks()
	slices.SortFunc(links, func(a, b netLink) int { return strings.Compare(a.name, b.name) })
	for i := range links {
		l := &links[i]
		if !l.up {
			continue
		}
		flags := "BMRU"
		switch {
		case l.name == "lo":
			flags = "LRU"
		case l.kind == "dummy":
			flags = "BORU"
		}
		t := c.counters(*l)
		c.printf("%-15s %5d %8d      0      0 0      %8d      0      0      0 %s\n", l.name, l.mtu, t[1], t[3], flags)
	}
}

func ifconfig(c *call) int {
	args := c.args[1:]
	all := false
	for len(args) > 0 && strings.HasPrefix(args[0], "-") {
		switch args[0] {
		case "-a":
			all = true
		case "-s":
			c.printf("Iface      MTU    RX-OK RX-ERR RX-DRP RX-OVR    TX-OK TX-ERR TX-DRP TX-OVR Flg\n")
			c.interfaceRows()
			return 0
		case "-v":
		case "-V", "--version":
			c.printfErr("net-tools 2.10\n")
			return 0
		case "-h", "--help", "-?":
			c.replay("ifconfig --help")
			return 0
		default:
			c.printfErr("ifconfig: option `%s' not recognised.\nifconfig: `--help' gives usage information.\n", args[0])
			return 1
		}
		args = args[1:]
	}
	if len(args) == 0 {
		c.showInterfaces(func(l *netLink) bool { return all || l.up })
		return 0
	}
	p := &ipCommand{call: c}
	name, alias, _ := strings.Cut(args[0], ":")
	l := p.find(name)
	if len(args) == 1 {
		if l == nil || !c.showInterfaces(func(o *netLink) bool { return o.name == l.name }) {
			c.printfErr("%s: error fetching interface information: Device not found\n", args[0])
			return 1
		}
		return 0
	}
	flag := "SIOCSIFFLAGS"
	if args[1] != "up" && args[1] != "down" {
		flag = "SIOCSIFADDR"
	}
	if l == nil {
		c.printfErr("%s: No such device\n%s: ERROR while getting interface flags: No such device\n", flag, args[0])
		return 255
	}
	if c.user.UID != 0 {
		c.printfErr("%s: Operation not permitted\n", flag)
		return 255
	}
	c.net.mu.Lock()
	defer c.net.mu.Unlock()
	var prefix netip.Prefix
	for i := 1; i < len(args); i++ {
		value := ""
		if i+1 < len(args) {
			value = args[i+1]
		}
		switch args[i] {
		case "up":
			c.activate(l, true)
		case "down":
			c.activate(l, false)
		case "netmask":
			i++
			if mask, err := netip.ParseAddr(value); err == nil && mask.Is4() && prefix.IsValid() {
				b := mask.As4()
				ones := 0
				for n := binary.BigEndian.Uint32(b[:]); n&(1<<31) != 0; n <<= 1 {
					ones++
				}
				prefix = netip.PrefixFrom(prefix.Addr(), ones)
			}
		case "mtu":
			if n, err := strconv.Atoi(value); err == nil && n >= 68 && n <= 65536 {
				l.mtu = n
			}
			i++
		case "broadcast", "hw", "metric", "txqueuelen":
			i++
		case "ether", "promisc", "-promisc", "arp", "-arp", "multicast", "-multicast", "add", "del", "inet", "inet6":
		default:
			if ip, ok := parsePrefix(args[i]); ok {
				if prefix = ip; ip.IsSingleIP() && ip.Addr().Is4() {
					bits := 24
					if b := ip.Addr().As4(); b[0] < 128 {
						bits = 8
					} else if b[0] < 192 {
						bits = 16
					}
					prefix = netip.PrefixFrom(ip.Addr(), bits)
				}
			} else if !strings.Contains(args[i], ":") {
				c.printfErr("%s: Host name lookup failure\nifconfig: `--help' gives usage information.\n", args[i])
				return 1
			}
		}
	}
	if prefix.IsValid() && prefix.Addr().Is4() {
		label := l.name
		if alias != "" {
			label += ":" + alias
		} else if l.kind != "" {
			l.addrs = slices.DeleteFunc(l.addrs, func(a netAddr) bool { return a.ip.Addr().Is4() })
		} else {
			return 0 // the connection would break
		}
		l.addrs = append(l.addrs, netAddr{ip: prefix, scope: "global", label: label, brd: lastOf(prefix)})
		c.activate(l, true)
		c.connected(l, prefix)
	}
	return 0
}

func (c *call) routingTable(numeric, old bool) int {
	last := "Metric Ref    Use Iface"
	if old {
		last = "  MSS Window  irtt Iface"
	}
	c.printf("Kernel IP routing table\nDestination     Gateway         Genmask         Flags %s\n", last)
	for _, r := range c.allRoutes() {
		to, via, flags := r.to.Addr().String(), "0.0.0.0", "U"
		if r.via.IsValid() {
			via, flags = r.via.String(), "UG"
		}
		if r.to.Bits() == 32 {
			flags += "H"
		}
		if !numeric {
			if r.to.Bits() == 0 {
				to = "default"
			}
			if c.gatewayAddr().String() == to {
				to = "_gateway"
			}
			if c.gatewayAddr().String() == via {
				via = "_gateway"
			}
		}
		c.printf("%-15s %-15s %-15s %-5s ", to, via, netip.AddrFrom4([4]byte(maskOf(r.to.Bits()))), flags)
		if old {
			c.printf("%5d %-5d %6d %s\n", 0, 0, 0, r.dev)
		} else {
			c.printf("%-6d %-2d %7d %s\n", r.metric, 0, 0, r.dev)
		}
	}
	return 0
}

func route(c *call) int {
	opts, args, _ := splitOptions(c.args[1:], false, []string{"-A"})
	if len(args) == 0 {
		return c.routingTable(given(opts, "-n", "--numeric"), given(opts, "-ee"))
	}
	if args[0] != "add" && args[0] != "del" && args[0] != "delete" || len(args) < 2 {
		c.replay("route --help")
		return 4
	}
	if c.user.UID != 0 {
		c.printfErr("SIOC%sRT: Operation not permitted\n", map[bool]string{true: "ADD", false: "DEL"}[args[0] == "add"])
		return 7
	}
	p := &ipCommand{call: c}
	r := netRoute{}
	text, mask := args[1], ""
	rest := args[2:]
	if (text == "-net" || text == "-host") && len(args) > 2 {
		text, rest = args[2], args[3:]
	} else if given(opts, "-n", "-h") && len(args) > 1 { // -net and -host look like options
		text = args[1]
	}
	for i := 0; i+1 < len(rest); i++ {
		switch rest[i] {
		case "gw", "gateway":
			r.via, _ = netip.ParseAddr(rest[i+1])
		case "netmask":
			mask = rest[i+1]
		case "dev":
			r.dev = rest[i+1]
		case "metric":
			r.metric, _ = strconv.Atoi(rest[i+1])
		}
	}
	if r.dev == "" && !r.via.IsValid() && len(rest) > 0 && p.find(rest[len(rest)-1]) != nil {
		r.dev = rest[len(rest)-1]
	}
	var ok bool
	if r.to, ok = parsePrefix(text); !ok {
		c.printfErr("%s: Unknown host\n", text)
		return 6
	}
	if m, err := netip.ParseAddr(mask); err == nil && m.Is4() {
		b := m.As4()
		ones := 0
		for n := binary.BigEndian.Uint32(b[:]); n&(1<<31) != 0; n <<= 1 {
			ones++
		}
		r.to = netip.PrefixFrom(r.to.Addr(), ones)
	}
	add := args[0] == "add"
	c.net.mu.Lock()
	c.setUpNetwork()
	at := slices.IndexFunc(c.net.routes, func(o netRoute) bool { return o.to == r.to && (!add || o.metric == r.metric) })
	c.net.mu.Unlock()
	if !add && at < 0 {
		c.printfErr("SIOCDELRT: No such process\n")
		return 7
	}
	if add && at >= 0 {
		c.printfErr("SIOCADDRT: File exists\n")
		return 7
	}
	if add && r.dev == "" && r.via.IsValid() {
		if way, ok := c.device(r.via); !ok || !way.link {
			c.printfErr("SIOCADDRT: Network is unreachable\n")
			return 7
		}
	}
	if add && r.dev != "" && p.find(r.dev) == nil || add && r.dev == "" && !r.via.IsValid() {
		c.printfErr("SIOCADDRT: No such device\n")
		return 7
	}
	p.changeRoute(map[bool]string{true: "add", false: "delete"}[add], r)
	return 0
}

func arp(c *call) int {
	opts, args, _ := splitOptions(c.args[1:], false, []string{"-i", "-H", "-t"})
	host := "?"
	if !given(opts, "-n") {
		host = "_gateway"
	}
	for _, arg := range args {
		if arg != c.gatewayAddr().String() && arg != "_gateway" {
			if ip, ok := c.lookupHost(arg); ok {
				c.printf("%s (%s) -- no entry\n", arg, ip)
				return 1
			}
			c.printfErr("%s: Unknown host\n", arg)
			return 255
		}
	}
	if given(opts, "-d", "-s") {
		if c.user.UID != 0 {
			c.printfErr("SIOC%sARP: Operation not permitted\n", map[bool]string{true: "D", false: "S"}[given(opts, "-d")])
			return 255
		}
		return 0
	}
	if given(opts, "-a") {
		c.printf("%s (%s) at %s [ether] on eth0\n", host, c.gatewayAddr(), c.Host.gatewayMAC())
		return 0
	}
	if host == "?" {
		host = c.gatewayAddr().String()
	}
	c.printf("Address                  HWtype  HWaddress           Flags Mask            Iface\n%-24s ether   %s   C                     eth0\n", host, c.Host.gatewayMAC())
	return 0
}

// thousands shortens a number to three digits, such as 97.2k.
func thousands(n int64) string {
	value, unit := float64(n), ""
	for _, u := range []string{"k", "M", "G", "T"} {
		if value < 1000 {
			break
		}
		value, unit = value/1000, u
	}
	if unit == "" {
		return strconv.FormatInt(n, 10)
	}
	digits := 2
	if value >= 100 {
		digits = 0
	} else if value >= 10 {
		digits = 1
	}
	return strconv.FormatFloat(value, 'f', digits, 64) + unit
}

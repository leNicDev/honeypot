package shell

import (
	"encoding/binary"
	"fmt"
	"io"
	"path"
	"slices"
	"strconv"
	"strings"
	"time"

	"honeypot/internal/vfs"
)

type rsyncFile struct {
	from, name string // name is relative to the target
	info       vfs.Info
}

// rsync copies files on this machine. Others cannot be reached.
func rsync(c *call) int {
	const version = "3.2.8"
	if len(c.args) == 1 {
		c.replay("rsync")
		return 1
	}
	opts, args, ok := c.options("avzhnPrlptgoDuqcxHAXSWRbIiCmdkKLEUNOJFy0468e:f:B:T:M:@:s", "archive=a verbose=v compress=z human-readable=h dry-run=n recursive=r links=l perms=p times=t group=g owner=o update=u quiet=q checksum=c one-file-system=x hard-links=H acls=A xattrs=X sparse=S whole-file=W relative=R backup=b ignore-times=I itemize-changes=i cvs-exclude=C dirs=d copy-links=L rsh=e filter=f block-size=B temp-dir=T "+
		"delete=1 delete-after=1 delete-before=1 delete-during=1 del=1 delete-excluded=1 delete-delay=1 progress=2 partial=3 stats=5 exclude= include= exclude-from= remove-source-files=7 bwlimit= password-file= port= timeout= info= list-only=9 rsync-path= chmod= chown= mkpath=w inplace= append= size-only= existing= ignore-existing=j backup-dir= suffix= no-owner= no-group= no-perms= files-from= numeric-ids= max-size= min-size= force= super= log-file= out-format= daemon=! config= compress-level= safe-links= specials= devices= daemon-port=")
	if !ok {
		if len(c.args) == 2 && (c.args[1] == "--help" || c.args[1] == "--version") {
			return 0
		}
		c.printfErr("rsync error: syntax or usage error (code 1) at main.c(1857) [client=%s]\n", version)
		return 1
	}
	if opts.has('!') {
		return 0
	}
	if len(c.args) == 2 && c.args[1] == "-h" {
		c.replay("rsync --help")
		return 0
	}
	var excluded, included []string
	for i, arg := range c.args {
		for option, list := range map[string]*[]string{"--exclude": &excluded, "--include": &included} {
			if value, ok := strings.CutPrefix(arg, option+"="); ok {
				*list = append(*list, value)
			} else if arg == option && i+1 < len(c.args) {
				*list = append(*list, c.args[i+1])
				args = slices.DeleteFunc(args, func(a string) bool { return a == c.args[i+1] })
			}
		}
		if file, ok := strings.CutPrefix(arg, "--exclude-from="); ok {
			excluded = append(excluded, strings.Fields(c.read(c.abs(file)))...)
		}
	}
	if len(args) == 0 {
		c.replay("rsync")
		return 1
	}
	for i, arg := range args {
		host, _, remote := strings.Cut(arg, ":")
		if !remote || strings.Contains(host, "/") {
			continue
		}
		role := "sender"
		if i == 0 && len(args) > 1 || len(args) == 1 {
			role = "Receiver"
		}
		if daemon := strings.HasPrefix(arg, "rsync://") || strings.Contains(arg, "::"); daemon {
			return c.rsyncDaemon(arg, role, version)
		}
		if host[strings.LastIndexByte(host, '@')+1:] == "" {
			continue
		}
		shell := strings.Fields(cmpOr(opts['e'], "ssh"))
		status := c.runProgram(append(shell, host, "true"), nil, 0, 0)
		if status == 0 {
			status = 12
		}
		c.printfErr("rsync: connection unexpectedly closed (0 bytes received so far) [%s]\nrsync error: %s (code %d) at io.c(262) [%s=%s]\n", role, map[bool]string{true: "unexplained error", false: "error in rsync protocol data stream"}[status == 255], status, role, version)
		return status
	}

	recursive, verbose := opts.has('r') || opts.has('a'), opts.has('v')
	dry, progress := opts.has('n'), opts.has('2') || opts.has('P')
	sources, target := args, ""
	listing := len(args) == 1 || opts.has('9')
	if !listing {
		sources, target = args[:len(args)-1], args[len(args)-1]
	}
	var files []rsyncFile
	failed := false
	skip := func(name string, dir bool) bool {
		match := func(patterns []string) bool {
			return slices.ContainsFunc(patterns, func(p string) bool {
				onlyDirs := strings.HasSuffix(p, "/")
				if p = strings.Trim(p, "/"); onlyDirs && !dir {
					return false
				}
				whole, _ := path.Match(p, name)
				base, _ := path.Match(p, path.Base(name))
				return whole || base || p == "**" || strings.HasSuffix(name, "/"+p)
			})
		}
		return match(excluded) && !match(included)
	}
	var walk func(from, name string, info vfs.Info, depth int)
	walk = func(from, name string, info vfs.Info, depth int) {
		if !c.alive() || depth > 50 {
			return
		}
		if name != "." && skip(name, info.Kind == vfs.Dir) {
			return
		}
		files = append(files, rsyncFile{from, name, info})
		if info.Kind != vfs.Dir {
			return
		}
		list, err := c.fs.ReadDir(c.cred(), from)
		if err != nil {
			c.printfErr("rsync: [sender] opendir \"%s\" failed: %s (13)\n", from, err)
			failed = true
			return
		}
		slices.SortStableFunc(list, func(a, b vfs.Info) int { return boolInt(a.Kind == vfs.Dir) - boolInt(b.Kind == vfs.Dir) }) // files come first
		for _, entry := range list {
			walk(path.Join(from, entry.Name), path.Join(name, entry.Name), entry, depth+1)
		}
	}
	for _, source := range sources {
		from := c.abs(source)
		info, err := c.fs.Stat(c.cred(), from, opts.has('L') || strings.HasSuffix(source, "/"))
		switch {
		case err != nil:
			c.printfErr("rsync: [sender] link_stat \"%s\" failed: %s (%d)\n", from, err, map[bool]int{true: 2, false: 13}[err == vfs.ErrNotExist])
			failed = true
		case info.Kind == vfs.Dir && !recursive && !listing:
			c.printf("skipping directory %s\n", path.Base(source))
		case info.Kind == vfs.Dir && !recursive:
			files = append(files, rsyncFile{from, ".", info})
			list, _ := c.fs.ReadDir(c.cred(), from)
			for _, entry := range list {
				files = append(files, rsyncFile{from + "/" + entry.Name, entry.Name, entry})
			}
		case strings.HasSuffix(source, "/") || path.Base(source) == ".":
			walk(from, ".", info, 0)
		default:
			walk(from, path.Base(from), info, 0)
		}
	}
	number := func(n int64) string {
		text := strconv.FormatInt(n, 10)
		for i := len(text) - 3; i > 0; i -= 3 {
			text = text[:i] + "," + text[i:]
		}
		if opts.has('h') && n >= 1000 {
			value, unit := float64(n), ""
			for _, unit = range []string{"K", "M", "G", "T"} {
				if value /= 1000; value < 1000 {
					break
				}
			}
			return fmt.Sprintf("%.2f%s", value, unit)
		}
		return text
	}
	end := func() int {
		if failed {
			c.printfErr("rsync error: some files/attrs were not transferred (see previous errors) (code 23) at main.c(1381) [sender=%s]\n", version)
			return 23
		}
		return 0
	}
	if listing {
		for _, f := range files {
			c.printf("%s %14s %s %s\n", modeString(f.info), number(f.info.Size), f.info.ModTime.UTC().Format("2006/01/02 15:04:05"), f.name)
		}
		return end()
	}

	to := c.abs(target)
	started := time.Now()
	var changes strings.Builder
	say := func(format string, args ...any) {
		if verbose || progress {
			c.printf(format, args...)
		}
	}
	say("sending incremental file list\n")
	targetInfo, err := c.fs.Stat(c.cred(), to, true)
	made := false
	single := len(files) == 1 && files[0].info.Kind != vfs.Dir && !strings.HasSuffix(target, "/")
	if err != nil && len(files) > 0 {
		if !single {
			if !dry {
				if err := c.fs.Mkdir(c.cred(), to, 0o755); err != nil {
					c.printfErr("rsync: [Receiver] mkdir \"%s\" failed: %s (2)\nrsync error: error in file IO (code 11) at main.c(791) [Receiver=%s]\n", to, err, version)
					return 11
				}
			}
			made = true
			say("created directory %s\n", strings.TrimSuffix(target, "/"))
		}
	} else if targetInfo.Kind == vfs.Dir {
		single = false
	}
	var total, sent, literal int64
	regular, dirs, created, moved, newDirs := 0, 0, 0, 0, 0
	wanted := map[string]bool{}
	for i, f := range files {
		at := path.Join(to, f.name)
		if single {
			at = to
		}
		wanted[at] = true
		old, err := c.fs.Stat(c.cred(), at, false)
		exists := err == nil
		if f.info.Kind == vfs.Dir {
			dirs++
			if !exists || i == 0 && f.name == "." && targetInfo.Kind != vfs.Dir {
				created++
				newDirs++
				if f.name == "." {
					say("./\n")
				} else {
					say("%s/\n", f.name)
				}
			}
			if !exists && !dry {
				_ = c.fs.Mkdir(c.cred(), at, f.info.Perm|0o700)
			}
			continue
		}
		if f.info.Kind != vfs.File && f.info.Kind != vfs.Symlink {
			if !opts.has('a') && !opts.has('D') {
				c.printf("skipping non-regular file \"%s\"\n", f.name)
			}
			continue
		}
		if f.info.Kind == vfs.Symlink {
			if !opts.has('a') && !opts.has('l') {
				c.printf("skipping non-regular file \"%s\"\n", f.name)
				continue
			}
			if exists && old.Target == f.info.Target {
				continue
			}
			say("%s -> %s\n", f.name, f.info.Target)
			if !dry {
				_ = c.fs.Remove(c.cred(), at, false, false)
				_ = c.fs.Symlink(c.cred(), f.info.Target, at)
			}
			continue
		}
		regular++
		total += f.info.Size
		keeps := opts.has('a') || opts.has('t')
		if exists && (old.Size == f.info.Size && old.ModTime.Unix() == f.info.ModTime.Unix() && !opts.has('I') || opts.has('j') || opts.has('u') && old.ModTime.After(f.info.ModTime)) {
			continue
		}
		if !exists {
			created++
		}
		if opts.has('i') {
			c.printf(">f%s %s\n", map[bool]string{true: ".st......", false: "+++++++++"}[exists], f.name)
		} else {
			say("%s\n", f.name)
		}
		if moved++; dry {
			continue
		}
		if exists && old.Kind != vfs.File {
			_ = c.fs.Remove(c.cred(), at, true, false)
		}
		if err := c.copyTree(f.from, at, f.info, 0); err != nil {
			failed = true
			if _, readable := c.fs.Open(c.cred(), f.from); readable != nil {
				c.printfErr("rsync: [sender] send_files failed to open \"%s\": Permission denied (13)\n", f.from)
			} else {
				c.printfErr("rsync: [receiver] write failed on \"%s\": %s (28)\n", at, err)
			}
			continue
		}
		if keeps {
			_ = c.fs.SetModTime(c.cred(), at, f.info.ModTime)
		}
		if opts.has('a') && c.user.UID == 0 {
			_ = c.fs.Chown(c.cred(), at, f.info.UID, f.info.GID, false)
			_ = c.fs.Chmod(c.cred(), at, f.info.Perm)
		}
		literal += f.info.Size
		if progress {
			c.wait(time.Duration(f.info.Size) * 4)
			line := fmt.Sprintf("%15s %3d%% %7.2f%s %4d:%02d:%02d", number(f.info.Size), 100, 0.0, "kB/s", 0, 0, 0)
			c.printf("\r%s\r%s (xfr#%d, to-chk=%d/%d)\n", line, line, moved, len(files)-i-1, len(files))
		}
		if opts.has('7') {
			_ = c.fs.Remove(c.cred(), f.from, false, false)
		}
	}
	for _, f := range slices.Backward(files) { // copying has changed them
		if at := path.Join(to, f.name); f.info.Kind == vfs.Dir && !dry && opts.has('a') {
			_ = c.fs.Chmod(c.cred(), at, f.info.Perm)
			_ = c.fs.SetModTime(c.cred(), at, f.info.ModTime)
		}
	}
	if opts.has('1') && recursive {
		var clean func(dir, name string)
		clean = func(dir, name string) {
			list, _ := c.fs.ReadDir(c.cred(), dir)
			for _, entry := range slices.Backward(list) {
				at, shown := path.Join(dir, entry.Name), path.Join(name, entry.Name)
				if !wanted[at] && !skip(shown, entry.Kind == vfs.Dir) {
					fmt.Fprintf(&changes, "deleting %s%s\n", shown, map[bool]string{true: "/"}[entry.Kind == vfs.Dir])
					if !dry {
						_ = c.fs.Remove(c.cred(), at, true, false)
					}
				} else if entry.Kind == vfs.Dir {
					clean(at, shown)
				}
			}
		}
		for _, f := range files {
			if f.info.Kind == vfs.Dir && (f.name == "." || !strings.Contains(f.name, "/")) {
				clean(path.Join(to, f.name), strings.TrimPrefix(f.name, "."))
				if f.name == "." {
					break
				}
			}
		}
		say("%s", changes.String())
	}
	sent = 34 + 16*int64(len(files))
	for _, f := range files {
		sent += int64(max(3, len(path.Base(f.name))))
	}
	received := int64(13)
	if made {
		received += 25
	}
	if moved > 0 && dry {
		sent, received = sent+int64(8*moved), received+int64(8*moved)
	} else if moved > 0 {
		sent, received = sent+literal+int64(moved)*48, received+12+int64(moved)*22
	}
	seconds := time.Since(started).Seconds() + 0.35
	speed := float64(sent+received) / (float64(int(seconds*2)) + 0.5)
	if opts.has('5') {
		newKinds := ""
		if created > 0 {
			newKinds = fmt.Sprintf(" (reg: %d", created-newDirs)
			if newDirs > 0 {
				newKinds += fmt.Sprintf(", dir: %d", newDirs)
			}
			newKinds += ")"
		}
		c.printf("\nNumber of files: %s (reg: %d, dir: %d)\nNumber of created files: %d%s\nNumber of deleted files: %d\nNumber of regular files transferred: %d\nTotal file size: %s bytes\nTotal transferred file size: %s bytes\nLiteral data: %s bytes\nMatched data: 0 bytes\nFile list size: 0\nFile list generation time: 0.001 seconds\nFile list transfer time: 0.000 seconds\nTotal bytes sent: %s\nTotal bytes received: %s\n",
			number(int64(len(files))), regular, dirs, created, newKinds, strings.Count(changes.String(), "\n"), moved, number(total), number(literal), number(literal), number(sent), number(received))
	}
	if verbose || opts.has('5') {
		rate := fmt.Sprintf("%.2f", speed)
		if whole, fraction, _ := strings.Cut(rate, "."); speed >= 1000 {
			n, _ := strconv.ParseInt(whole, 10, 64)
			rate = number(n)
			if !opts.has('h') {
				rate += "." + fraction
			}
		}
		c.printf("\nsent %s bytes  received %s bytes  %s bytes/sec\ntotal size is %s  speedup is %.2f%s\n", number(sent), number(received), rate, number(total), float64(total)/float64(sent+received), map[bool]string{true: " (DRY RUN)"}[dry])
	}
	return end()
}

func (c *call) rsyncDaemon(address, role, version string) int {
	host := strings.TrimPrefix(address, "rsync://")
	host, _, _ = strings.Cut(host, "/")
	host = host[strings.LastIndexByte(host, '@')+1:]
	host, port, _ := strings.Cut(host, ":")
	port = strings.Trim(port, ":")
	if n, err := strconv.Atoi(port); err != nil || n < 1 {
		port = "873"
	}
	ip, ok := c.lookupHost(host)
	if !ok {
		c.printfErr("rsync: getaddrinfo: %s %s: Name or service not known\nrsync error: error in socket IO (code 10) at clientserver.c(164) [%s=%s]\n", host, port, role, version)
		return 10
	}
	if _, err := c.dial(ip, host, port); err != nil {
		number := map[string]int{"Connection refused": 111, "Connection timed out": 110, "Network is unreachable": 101, "No route to host": 113}[err.Error()]
		c.printfErr("rsync: [%s] failed to connect to %s (%s): %s (%d)\nrsync error: error in socket IO (code 10) at clientserver.c(164) [%s=%s]\n", role, host, ip, err, number, role, version)
		return 10
	}
	c.wait(20 * time.Second)
	c.printfErr("rsync: safe_read failed to read 1 bytes: Connection reset by peer (104)\nrsync error: error in rsync protocol data stream (code 12) at io.c(276) [%s=%s]\n", role, version)
	return 12
}

// tcpdump shows the traffic of the attacker's own connection, as nothing else
// happens here.
func tcpdump(c *call) int {
	if len(c.args) == 2 && (c.args[1] == "--help" || c.args[1] == "-h") {
		c.replay("tcpdump --help")
		return 0
	}
	if len(c.args) == 2 && c.args[1] == "--version" {
		c.replay("tcpdump --version")
		return 0
	}
	values, rest := c.getopt("BcCEFGijMQrsTVwWyzZ", "interface")
	if has(values, "D") {
		c.printf("1.eth0 [Up, Running, Connected]\n2.any (Pseudo-device that captures on all interfaces) [Up, Running]\n3.lo [Up, Running, Loopback]\n4.nflog (Linux netfilter log (NFLOG) interface) [none]\n5.nfqueue (Linux netfilter queue (NFQUEUE) interface) [none]\n")
		return 0
	}
	device := cmpOr(values["i"], values["interface"], "eth0")
	if c.user.UID != 0 {
		c.printfErr("tcpdump: %s: You don't have permission to perform this capture on that device\n(socket: Operation not permitted)\n", device)
		return 1
	}
	if !slices.Contains([]string{"eth0", "lo", "any", "nflog", "1", "2", "3"}, device) {
		c.printfErr("tcpdump: %s: No such device exists\n(No such device exists)\n", device)
		return 1
	}
	link := "EN10MB (Ethernet)"
	if device == "any" || device == "2" {
		c.printfErr("tcpdump: data link type LINUX_SLL2\n")
		device, link = "any", "LINUX_SLL2 (Linux cooked v2)"
	}
	if file := values["w"]; file != "" {
		c.printfErr("tcpdump: listening on %s, link-type %s, snapshot length 262144 bytes\n", device, link)
		if file != "-" {
			_ = c.save(file, []byte("\xd4\xc3\xb2\xa1\x02\x00\x04\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x04\x00\x01\x00\x00\x00"))
		}
	} else if has(values, "v") {
		c.printfErr("tcpdump: listening on %s, link-type %s, snapshot length 262144 bytes\n", device, link)
	} else {
		c.printfErr("tcpdump: verbose output suppressed, use -v[v]... for full protocol decode\nlistening on %s, link-type %s, snapshot length 262144 bytes\n", device, link)
	}
	limit := -1
	if n, err := strconv.Atoi(values["c"]); err == nil && n > 0 {
		limit = n
	}
	filter := " " + strings.Join(rest, " ") + " "
	quiet := device == "lo" || device == "3"
	for _, word := range []string{" udp ", " icmp ", " arp ", " not port 22 ", " port not 22 ", " !port 22 ", " port 80 ", " port 443 ", " port 53 ", " port 21 ", " port 25 ", " port 3306 ", " not port ssh "} {
		quiet = quiet || strings.Contains(filter, word)
	}
	server, client := c.hostname()+".ssh", c.Client.Addr().Unmap().String()+"."+itoa(int(c.Client.Port()))
	if has(values, "n") {
		server = c.ownPrefix().Addr().String() + ".22"
	}
	count, seq, ack := 0, 1, 1
	begun := randomInt(1 << 30)
	for c.alive() && count != limit {
		if quiet {
			c.wait(time.Hour)
			continue
		}
		size := 36 + 8*(count%19) + 108*boolInt(count%2 == 0)
		show := func(text string) {
			if count++; values["w"] == "" {
				stamp := time.Now().UTC().Format("15:04:05.000000") + " "
				if has(values, "t") {
					stamp = ""
				}
				if device == "any" {
					stamp += "eth0  Out "
				}
				c.printf("%sIP %s\n", stamp, text)
			} else if values["w"] != "-" {
				packet := binary.LittleEndian.AppendUint32(nil, uint32(time.Now().Unix()))
				packet = binary.LittleEndian.AppendUint32(packet, uint32(time.Now().Nanosecond()/1000))
				packet = binary.LittleEndian.AppendUint32(binary.LittleEndian.AppendUint32(packet, 60), 60)
				_, _ = (&fileWriter{fs: c.fs, cred: c.cred(), path: c.abs(values["w"])}).Write(append(packet, noise(pySource(), 60)...))
			}
		}
		at := begun + count*7
		show(fmt.Sprintf("%s > %s: Flags [P.], seq %d:%d, ack %d, win 501, options [nop,nop,TS val %d ecr %d], length %d", server, client, seq, seq+size, ack, at, at-31, size))
		if seq += size; count != limit {
			c.wait(time.Duration(18+count%23) * time.Millisecond)
			show(fmt.Sprintf("%s > %s: Flags [.], ack %d, win 2047, options [nop,nop,TS val %d ecr %d], length 0", client, server, seq, at+3, at))
		}
		c.wait(time.Duration(5+count%40) * time.Millisecond)
	}
	if c.tty != nil {
		_, _ = io.WriteString(c.err, "\n")
	}
	c.printfErr("%d packet%s captured\n%d packet%s received by filter\n0 packets dropped by kernel\n", count, map[bool]string{true: "s"}[count != 1], count, map[bool]string{true: "s"}[count != 1])
	return 0
}

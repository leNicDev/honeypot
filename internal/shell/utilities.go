package shell

import (
	"bufio"
	"cmp"
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"io"
	"maps"
	"net/netip"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"honeypot/internal/vfs"
)

// Tools that show or change how the system is set up.

func init() {
	register(map[string]func(*call) int{
		"chattr": chattr, "lsattr": chattr, "stat": stat, "getent": getent, "ldd": ldd, "lsof": lsof, "fuser": fuser, "prlimit": prlimit, "taskset": taskset, "chrt": chrt, "renice": renice, "locale": locale,
		"mount": mount, "umount": umount, "df": df, "lsblk": lsblk, "lsmod": lsmod, "modprobe": modules2, "insmod": modules2, "rmmod": modules2, "modinfo": modules2, "depmod": succeed, "findmnt": findmnt, "blkid": blkid, "fdisk": fdisk,
		"sysctl": sysctl, "iptables": iptables, "ip6tables": iptables, "iptables-save": iptables, "ip6tables-save": iptables, "iptables-restore": iptables, "ufw": ufw, "nft": nft, "getconf": getconf, "timedatectl": timedatectl, "loginctl": loginctl,
		"cpio": cpio, "getcap": getcap, "mesg": mesg, "chage": chage, "getfacl": succeed, "ipcs": ipcs, "cloud-init": cloudInit,
	})
}

// flagBits are the flags of a file that chattr knows.
var flagBits = map[byte]uint32{'s': 1, 'u': 2, 'c': 4, 'S': 8, 'i': 0x10, 'a': 0x20, 'd': 0x40, 'A': 0x80, 'j': 0x4000, 't': 0x8000, 'D': 0x10000, 'T': 0x20000, 'e': 0x80000, 'C': 0x800000, 'x': 0x2000000, 'F': 0x40000000, 'P': 0x20000000}

func chattr(c *call) int {
	if c.args[0] == "lsattr" {
		opts, files, ok := c.options("Rdalvp", "")
		if !ok {
			return 1
		}
		if len(files) == 0 {
			files = []string{"."}
		}
		show := func(name string, info vfs.Info) {
			if info.Mount.Kind >= vfs.Proc || info.Kind == vfs.Symlink || info.Kind.Special() {
				c.fail("Operation not supported While reading flags on %s", name)
				return
			}
			letters := []byte("----------------------")
			flags := info.Flags | 0x80000
			for i, f := range []byte("suSDiadAcBZXjtTeCxFNPV") {
				if bit := flagBits[f]; bit != 0 && flags&bit != 0 {
					letters[i] = f
				}
			}
			c.printf("%s %s\n", letters, name)
		}
		status := 0
		for _, name := range files {
			info, err := c.fs.Stat(c.cred(), c.abs(name), true)
			if err != nil {
				status = c.fail("%s while trying to stat %s", err, name)
				continue
			}
			if info.Kind != vfs.Dir || opts.has('d') {
				show(name, info)
				continue
			}
			entries, _ := c.fs.ReadDir(c.cred(), c.abs(name))
			for _, entry := range entries {
				if entry.Name[0] != '.' || opts.has('a') {
					show(name+"/"+entry.Name, entry)
				}
			}
		}
		return status
	}
	const usage = "Usage: chattr [-RVf] [-+=aAcCdDeijPsStTuFx] [-p project] [-v version] files...\n"
	var change, remove uint32
	set, recursive, quiet := false, false, false
	var files []string
	for _, arg := range c.args[1:] {
		if len(arg) < 2 || strings.IndexByte("+-=", arg[0]) < 0 {
			files = append(files, arg)
			continue
		}
		for _, letter := range []byte(arg[1:]) {
			bit := flagBits[letter]
			switch {
			case arg[0] == '-' && letter == 'R':
				recursive = true
			case arg[0] == '-' && letter == 'f':
				quiet = true
			case arg[0] == '-' && letter == 'V':
			case bit == 0:
				c.printfErr("%s", usage)
				return 1
			case arg[0] == '-':
				remove |= bit
			default:
				change |= bit
				set = set || arg[0] == '='
			}
		}
	}
	if len(files) == 0 || change == 0 && remove == 0 {
		c.printfErr("%s", usage)
		return 1
	}
	status := 0
	apply := func(name string, info vfs.Info) {
		flags := info.Flags
		if set {
			flags = 0
		}
		if err := c.fs.SetFlags(c.cred(), c.abs(name), flags&^remove|change); err != nil && !quiet {
			status = c.fail("%s while setting flags on %s", err, name)
		}
	}
	for _, name := range files {
		info, err := c.fs.Stat(c.cred(), c.abs(name), true)
		if err != nil {
			if status = 1; !quiet {
				c.fail("%s while trying to stat %s", err, name)
			}
			continue
		}
		apply(name, info)
		if recursive && info.Kind == vfs.Dir {
			c.walk(name, func(inside string, info vfs.Info, depth int) bool {
				if depth > 0 && info.Kind <= vfs.Dir {
					apply(inside, info)
				}
				return true
			})
		}
	}
	return status
}

func fileKind(info vfs.Info) string {
	switch info.Kind {
	case vfs.Dir:
		return "directory"
	case vfs.Symlink:
		return "symbolic link"
	case vfs.Device:
		return "character special file"
	case vfs.BlockDevice:
		return "block special file"
	case vfs.Fifo:
		return "fifo"
	case vfs.Socket:
		return "socket"
	}
	if info.Size == 0 {
		return "regular empty file"
	}
	return "regular file"
}

func stat(c *call) int {
	opts, files, ok := c.options("Lc:ft0:", "dereference=L format=c printf=0 file-system=f terse=t cached=x")
	if !ok {
		return 1
	}
	if len(files) == 0 {
		return c.misuse("missing operand")
	}
	stamp := func(t time.Time) string { return t.UTC().Format("2006-01-02 15:04:05.000000000 -0700") }
	expand := func(format string, value func(verb byte) (string, bool), escapes bool) {
		if escapes {
			format, _ = unescapeText(format, formatEscapes)
		}
		var b strings.Builder
		for i := 0; i < len(format); i++ {
			if format[i] != '%' || i+1 == len(format) {
				b.WriteByte(format[i])
				continue
			}
			end := i + 1
			for end < len(format) && strings.IndexByte("-+ #0123456789.", format[end]) >= 0 {
				end++
			}
			if end < len(format) && (format[end] == 'H' || format[end] == 'L') && end+1 < len(format) {
				end++
			}
			if end == len(format) {
				b.WriteString(format[i:])
				break
			}
			if format[end] == '%' {
				b.WriteByte('%')
			} else if text, ok := value(format[end]); ok {
				flags := strings.TrimRight(format[i+1:end], "HL")
				width, _, _ := strings.Cut(strings.TrimLeft(flags, "-+ #0"), ".")
				n, _ := strconv.Atoi(width)
				n = min(n, 4096)
				switch {
				case strings.HasPrefix(flags, "-"):
					text = fmt.Sprintf("%-*s", n, text)
				case strings.HasPrefix(flags, "0") && len(text) < n:
					text = strings.Repeat("0", n-len(text)) + text
				default:
					text = fmt.Sprintf("%*s", n, text)
				}
				b.WriteString(text)
			} else {
				b.WriteByte('?')
			}
			i = end
		}
		c.printf("%s", b.String())
		if !escapes {
			c.printf("\n")
		}
	}
	format, printf := opts['c'], false
	if opts.has('0') {
		format, printf = opts['0'], true
	}
	status := 0
	for _, name := range files {
		info, err := c.fs.Stat(c.cred(), c.abs(name), opts.has('L') || opts.has('f'))
		if err != nil {
			if opts.has('f') {
				status = c.fail("cannot read file system information for '%s': %s", name, err)
			} else {
				status = c.fail("cannot statx '%s': %s", name, err)
			}
			continue
		}
		if opts.has('f') {
			kind, id := "ext2/ext3", "d1f0c2a83b5e6f17"
			total, free := int64(diskTotal/4), (diskTotal-c.diskInUse())/4
			inodes, freeInodes := int64(10321920), int64(10212481)
			switch info.Mount.Kind {
			case vfs.Memory:
				kind, id, total, free, inodes, freeInodes = "tmpfs", "6ab21e90f3c14d05", 203287, 203025, 1016433, 1015612
			case vfs.Proc:
				kind, id, total, free, inodes, freeInodes = "proc", "0", 0, 0, 0, 0
			case vfs.Sys:
				kind, id, total, free, inodes, freeInodes = "sysfs", "0", 0, 0, 0, 0
			}
			value := func(verb byte) (string, bool) {
				n := map[byte]int64{'a': free, 'b': total, 'c': inodes, 'd': freeInodes, 'f': free, 'l': 255, 's': 4096, 'S': 4096}
				if v, ok := n[verb]; ok {
					return strconv.FormatInt(v, 10), true
				}
				v, ok := map[byte]string{'T': kind, 'n': name, 'i': id, 't': map[string]string{"ext2/ext3": "ef53", "tmpfs": "1021994", "proc": "9fa0", "sysfs": "62656572"}[kind]}[verb]
				return v, ok
			}
			if format != "" {
				expand(format, value, printf)
				continue
			}
			c.printf("  File: \"%s\"\n    ID: %-8s Namelen: 255     Type: %s\nBlock size: 4096       Fundamental block size: 4096\nBlocks: Total: %-10d Free: %-10d Available: %d\nInodes: Total: %-10d Free: %d\n", name, id, kind, total, free, free, inodes, freeInodes)
			continue
		}
		mode := kindBits[info.Kind] | uint32(info.Perm)
		major, minor := info.Mount.Dev[0], info.Mount.Dev[1]
		device := major<<8 | minor
		link := quoteName(name)
		if link == name {
			link = "'" + name + "'"
		}
		if info.Kind == vfs.Symlink {
			link += " -> '" + info.Target + "'"
		}
		value := func(verb byte) (string, bool) {
			switch verb {
			case 'a':
				return fmt.Sprintf("%o", info.Perm), true
			case 'A':
				return modeString(info), true
			case 'b':
				return strconv.FormatInt(blocks(info)*2, 10), true
			case 'B':
				return "512", true
			case 'C':
				status = c.fail("failed to get security context of '%s': No data available", name)
				return "?", true
			case 'd':
				return itoa(device), true
			case 'D':
				return fmt.Sprintf("%x", device), true
			case 'f':
				return fmt.Sprintf("%x", mode), true
			case 'F':
				return fileKind(info), true
			case 'g':
				return itoa(info.GID), true
			case 'G':
				return c.groupName(info.GID), true
			case 'h':
				return itoa(info.Links), true
			case 'i':
				return strconv.FormatUint(info.Inode, 10), true
			case 'm':
				at := "/"
				for line := range strings.Lines(mountsOf(c.fs)) {
					dir := strings.Fields(line)[1]
					if real, err := c.fs.RealPath(c.cred(), c.abs(name)); err == nil && (real == dir || strings.HasPrefix(real, strings.TrimSuffix(dir, "/")+"/")) && len(dir) > len(at) {
						at = dir
					}
				}
				return at, true
			case 'n':
				return name, true
			case 'N':
				return link, true
			case 'o':
				return "4096", true
			case 's':
				return strconv.FormatInt(info.Size, 10), true
			case 't':
				return fmt.Sprintf("%x", info.Rdev[0]), true
			case 'T':
				return fmt.Sprintf("%x", info.Rdev[1]), true
			case 'u':
				return itoa(info.UID), true
			case 'U':
				return c.userName(info.UID), true
			case 'w':
				return stamp(info.Born), true
			case 'W':
				return strconv.FormatInt(info.Born.Unix(), 10), true
			case 'x':
				return stamp(info.Accessed), true
			case 'X':
				return strconv.FormatInt(info.Accessed.Unix(), 10), true
			case 'y':
				return stamp(info.ModTime), true
			case 'Y':
				return strconv.FormatInt(info.ModTime.Unix(), 10), true
			case 'z':
				return stamp(info.Changed), true
			case 'Z':
				return strconv.FormatInt(info.Changed.Unix(), 10), true
			}
			return "", false
		}
		if format != "" {
			expand(format, value, printf)
			continue
		}
		if opts.has('t') {
			expand("%n %s %b %f %u %g %D %i %h %t %T %X %Y %Z %W %o", value, false)
			continue
		}
		shown := name
		if info.Kind == vfs.Symlink {
			shown += " -> " + info.Target
		}
		special := ""
		if info.Kind == vfs.Device || info.Kind == vfs.BlockDevice {
			special = fmt.Sprintf("     Device type: %d,%d", info.Rdev[0], info.Rdev[1])
		}
		c.printf("  File: %s\n  Size: %-10d\tBlocks: %-10d IO Block: 4096   %s\nDevice: %d,%d\tInode: %-10d  Links: %s\nAccess: (%04o/%s)  Uid: (%5d/%8s)   Gid: (%5d/%8s)\nAccess: %s\nModify: %s\nChange: %s\n Birth: %s\n",
			shown, info.Size, blocks(info)*2, fileKind(info), major, minor, info.Inode, map[bool]string{false: itoa(info.Links), true: fmt.Sprintf("%-5d", info.Links)}[special != ""]+special, info.Perm, modeString(info), info.UID, c.userName(info.UID), info.GID, c.groupName(info.GID),
			stamp(info.Accessed), stamp(info.ModTime), stamp(info.Changed), stamp(info.Born))
	}
	return status
}

func getent(c *call) int {
	args := slices.DeleteFunc(slices.Clone(c.args[1:]), func(a string) bool { return strings.HasPrefix(a, "-") })
	if len(args) == 0 {
		c.replay("getent")
		return 1
	}
	file := map[string]string{"passwd": "passwd", "group": "group", "shadow": "shadow", "gshadow": "gshadow", "services": "services", "protocols": "protocols", "networks": "networks", "hosts": "hosts", "ahosts": "", "ahostsv4": "", "ahostsv6": "", "rpc": "rpc", "ethers": "ethers", "initgroups": "", "netgroup": "", "aliases": ""}
	base, known := file[args[0]]
	if !known {
		c.printfErr("Unknown database: %s\nTry `getent --help' or `getent --usage' for more information.\n", args[0])
		return 1
	}
	keys := args[1:]
	if strings.Contains(args[0], "hosts") && len(keys) > 0 {
		status := 0
		for _, key := range keys {
			ip, ok := c.lookupHost(key)
			if !ok {
				status = 2
				continue
			}
			if args[0] == "hosts" {
				names := key
				if key == "localhost" {
					ip, names = netip.IPv6Loopback(), "localhost ip6-localhost ip6-loopback"
				}
				c.printf("%-15s %s\n", ip, names)
				continue
			}
			addresses := []netip.Addr{ip}
			if key == "localhost" && args[0] == "ahosts" {
				addresses = []netip.Addr{netip.IPv6Loopback(), ip}
			}
			for n, address := range addresses {
				for i, kind := range []string{"STREAM", "DGRAM", "RAW"} {
					c.printf("%-15s %-6s %s\n", address, kind, map[bool]string{true: key}[n+i == 0])
				}
			}
		}
		return status
	}
	if base == "" {
		return 0
	}
	text, _ := c.readFile("/etc/" + base)
	columns := strings.Contains("services protocols networks hosts rpc", args[0])
	show := func(line string) {
		if !columns {
			c.printf("%s\n", line)
			return
		}
		line, _, _ = strings.Cut(line, "#")
		f := strings.Fields(line)
		width := map[string]int{"services": 21, "protocols": 21, "hosts": 15}[args[0]]
		c.printf("%-*s %s\n", max(width, 15), f[0], strings.Join(f[1:], " "))
	}
	status := 0
	if len(keys) == 0 {
		for line := range strings.Lines(text) {
			if line = strings.TrimSpace(line); line != "" && line[0] != '#' {
				show(line)
			}
		}
		return 0
	}
	for _, key := range keys {
		found := false
		for line := range strings.Lines(text) {
			line = strings.TrimSpace(line)
			if line == "" || line[0] == '#' || found {
				continue
			}
			if columns {
				f := strings.Fields(line)
				number, protocol, _ := strings.Cut(key, "/")
				found = len(f) > 1 && (f[0] == key || f[1] == key || strings.HasPrefix(f[1], number+"/") && (protocol == "" || strings.HasSuffix(f[1], protocol)))
			} else {
				f := strings.Split(line, ":")
				found = f[0] == key || len(f) > 2 && f[2] == key && strings.Trim(key, "0123456789") == "" && !strings.Contains(args[0], "shadow")
			}
			if found {
				show(line)
			}
		}
		if !found {
			status = 2
		}
	}
	return status
}

// libraries are what common programs need besides libc.
var libraries = map[string]string{
	"ls": "libselinux.so.1 libc.so.6 libpcre2-8.so.0", "bash": "libtinfo.so.6 libc.so.6", "rbash": "libtinfo.so.6 libc.so.6", "cp": "libselinux.so.1 libacl.so.1 libattr.so.1 libc.so.6 libpcre2-8.so.0", "mv": "libselinux.so.1 libacl.so.1 libattr.so.1 libc.so.6 libpcre2-8.so.0",
	"sshd": "libcrypt.so.1 libwrap.so.0 libaudit.so.1 libpam.so.0 libselinux.so.1 libgssapi_krb5.so.2 libkrb5.so.3 libcom_err.so.2 libcrypto.so.3 libz.so.1 libc.so.6 libnsl.so.2 libcap-ng.so.0 libpcre2-8.so.0 libk5crypto.so.3 libkrb5support.so.0 libkeyutils.so.1 libresolv.so.2 libtirpc.so.3",
	"ssh":  "libselinux.so.1 libgssapi_krb5.so.2 libcrypto.so.3 libz.so.1 libc.so.6 libpcre2-8.so.0 libkrb5.so.3 libk5crypto.so.3 libcom_err.so.2 libkrb5support.so.0 libkeyutils.so.1 libresolv.so.2",
	"curl": "libcurl.so.4 libz.so.1 libc.so.6 libnghttp2.so.14 libidn2.so.0 librtmp.so.1 libssh.so.4 libpsl.so.5 libssl.so.3 libcrypto.so.3 libgssapi_krb5.so.2 libldap.so.2 liblber.so.2 libzstd.so.1 libbrotlidec.so.1", "wget": "libpcre2-8.so.0 libuuid.so.1 libidn2.so.0 libssl.so.3 libcrypto.so.3 libz.so.1 libpsl.so.5 libc.so.6 libunistring.so.5",
	"python3": "libm.so.6 libz.so.1 libexpat.so.1 libc.so.6", "python3.12": "libm.so.6 libz.so.1 libexpat.so.1 libc.so.6", "perl": "libm.so.6 libcrypt.so.1 libc.so.6", "sudo": "libaudit.so.1 libselinux.so.1 libsudo_util.so.0 libc.so.6 libcap-ng.so.0 libpcre2-8.so.0", "grep": "libpcre2-8.so.0 libc.so.6", "sed": "libacl.so.1 libselinux.so.1 libc.so.6 libpcre2-8.so.0",
	"ps": "libproc2.so.0 libc.so.6 libsystemd.so.0 libcap.so.2 libgcrypt.so.20 liblz4.so.1 liblzma.so.5 libzstd.so.1 libgpg-error.so.0", "top": "libproc2.so.0 libtinfo.so.6 libc.so.6 libsystemd.so.0 libcap.so.2 libgcrypt.so.20 liblz4.so.1 liblzma.so.5 libzstd.so.1 libgpg-error.so.0", "openssl": "libssl.so.3 libcrypto.so.3 libc.so.6", "id": "libselinux.so.1 libc.so.6 libpcre2-8.so.0", "find": "libselinux.so.1 libm.so.6 libc.so.6 libpcre2-8.so.0",
	"tar": "libacl.so.1 libselinux.so.1 libc.so.6 libpcre2-8.so.0", "awk": "libm.so.6 libc.so.6", "mawk": "libm.so.6 libc.so.6", "gawk": "libsigsegv.so.2 libreadline.so.8 libmpfr.so.6 libgmp.so.10 libm.so.6 libc.so.6 libtinfo.so.6", "su": "libpam.so.0 libpam_misc.so.0 libc.so.6 libaudit.so.1 libcap-ng.so.0", "passwd": "libpam.so.0 libpam_misc.so.0 libaudit.so.1 libselinux.so.1 libc.so.6 libcap-ng.so.0 libpcre2-8.so.0", "systemctl": "libsystemd-shared-255.so libsystemd.so.0 libc.so.6", "netstat": "libselinux.so.1 libc.so.6 libpcre2-8.so.0",
}

func ldd(c *call) int {
	files := slices.DeleteFunc(slices.Clone(c.args[1:]), func(a string) bool { return strings.HasPrefix(a, "-") })
	if len(files) == 0 {
		c.replay("ldd")
		return 1
	}
	status := 0
	for _, name := range files {
		if len(files) > 1 {
			c.printf("%s:\n", name)
		}
		real, err := c.fs.RealPath(c.cred(), c.abs(name))
		if err == nil {
			_, err = c.fs.Stat(c.cred(), real, true)
		}
		if err != nil {
			c.printfErr("ldd: %s: %s\n", name, err)
			status = 1
			continue
		}
		start := make([]byte, 4)
		if r, err := c.fs.Open(c.cred(), real); err == nil {
			io.ReadFull(r, start)
		}
		info, _ := c.fs.Stat(c.cred(), real, true)
		if string(start) != "\x7fELF" || !info.Original {
			c.printfErr("\tnot a dynamic executable\n")
			status = 1
			continue
		}
		at := uint64(0x700000000000) + uint64(randomInt(1<<30))*0x3f00&^0xfff
		c.printf("\tlinux-vdso.so.1 (0x%016x)\n", uint64(0x7ffc00000000)+uint64(randomInt(1<<20))<<12)
		loader := at + 0x58000 + 0x34000
		for lib := range strings.FieldsSeq(cmpOr(libraries[path.Base(real)], "libc.so.6")) {
			step := map[string]uint64{"libc.so.6": 0x212000, "libcrypto.so.3": 0x514000, "libm.so.6": 0xe9000, "libpcre2-8.so.0": 0x9a000}[lib]
			if step == 0 {
				sum := sha256.Sum256([]byte(lib))
				step = 0x6000 + uint64(binary.BigEndian.Uint16(sum[:]))%0x40*0x1000
			}
			at -= step
			c.printf("\t%s => /lib/x86_64-linux-gnu/%s (0x%016x)\n", lib, lib, at)
		}
		c.printf("\t/lib64/ld-linux-x86-64.so.2 (0x%016x)\n", loader)
	}
	return status
}

// socketsOf returns the network sockets that a process has open.
func (s *Session) socketsOf(p process, all []*netSocket) (list []*netSocket) {
	for _, o := range all {
		if o.pid == p.pid || slices.Contains(o.sharedBy, p.pid) {
			list = append(list, o)
		}
	}
	slices.SortStableFunc(list, func(a, b *netSocket) int { return a.fd - b.fd })
	return list
}

func (o *netSocket) protocol() string { return map[bool]string{true: "UDP", false: "TCP"}[o.udp] }

func lsof(c *call) int {
	opts, files, ok := c.options("nPlUbwtaRi::p:u:c:d:F::T::s::o::", "")
	if !ok {
		return 1
	}
	if opts.has('i') && opts['i'] == "" && len(files) > 0 {
		opts['i'], files = files[0], files[1:]
	}
	type row [8]string
	rows := []row{{"COMMAND", "PID", "USER", "FD", "TYPE", "DEVICE", "SIZE/OFF", "NODE"}}
	names := []string{"NAME"}
	var pids []int
	show := func(p process, fd, kind, device, size, node, name string) {
		command, _, _ := strings.Cut(strings.TrimLeft(p.command, "-[@"), " ")
		command = path.Base(strings.TrimRight(command, ":]"))
		user := p.user
		if opts.has('l') {
			user = itoa(p.uid)
		}
		if n := strings.TrimRight(fd, "urw"); strings.Trim(n, "0123456789") == "" {
			fd = fmt.Sprintf("%4s%s ", n, fd[len(n):])
		} else {
			fd += "  "
		}
		if len(pids) == 0 || pids[len(pids)-1] != p.pid {
			pids = append(pids, p.pid)
		}
		rows, names = append(rows, row{command[:min(len(command), 9)], itoa(p.pid), user[:min(len(user), 8)], fd, kind, device, size, node}), append(names, name)
	}
	wanted := map[string]bool{}
	for _, name := range files {
		real, err := c.fs.RealPath(c.cred(), c.abs(name))
		if err != nil {
			c.printfErr("lsof: status error on %s: %s\n", name, err)
			continue
		}
		wanted[real] = true
	}
	inode := func(name string) string {
		info, _ := c.fs.Stat(vfs.Cred{}, name, true)
		return strconv.FormatUint(info.Inode, 10)
	}
	size := func(name string) string {
		info, _ := c.fs.Stat(vfs.Cred{}, name, true)
		if info.Kind == vfs.Dir {
			return "4096"
		}
		return strconv.FormatInt(info.Size, 10)
	}
	protocol, where, _ := strings.Cut(opts['i'], ":")
	host := ""
	if _, after, ok := strings.Cut(protocol, "@"); ok {
		protocol, host = protocol[:len(protocol)-len(after)-1], after
	}
	family := strings.Trim(protocol, "tcpudTCPUD")
	protocol = strings.ToUpper(strings.Trim(protocol, "46"))
	hasPort := func(port int) bool {
		for part := range strings.SplitSeq(where, ",") {
			from, to, ranged := strings.Cut(part, "-")
			first, _ := strconv.Atoi(from)
			last := first
			if ranged {
				last, _ = strconv.Atoi(to)
			}
			if port >= first && port <= last && first > 0 || portNames[port] != "" && portNames[port] == part {
				return true
			}
		}
		return where == ""
	}
	address := func(ip netip.Addr, port int) string {
		name := ip.String()
		if ip.Is6() {
			name = "[" + name + "]"
		}
		switch {
		case ip.IsUnspecified():
			name = "*"
		case opts.has('n'):
		case name == "127.0.0.53":
			name = "_localdnsstub"
		case name == "127.0.0.54":
			name = "_localdnsproxy"
		case name == "127.0.0.1":
			name = "localhost"
		case ip == netip.IPv6Loopback():
			name = "ip6-localhost"
		case ip == c.ownPrefix().Addr():
			name = c.hostname()
		}
		return name + ":" + portName(port, opts.has('P'))
	}
	states := strings.ToUpper(opts['s'])
	either := !opts.has('a')
	all := c.allSockets()
	for _, p := range c.processes() {
		// Without -a, one of the conditions is enough.
		conditions, met := 0, 0
		for option, holds := range map[byte]func(v string) bool{
			'p': func(v string) bool { return slices.Contains(strings.Split(v, ","), itoa(p.pid)) },
			'u': func(v string) bool {
				if other, not := strings.CutPrefix(v, "^"); not {
					return other != p.user && other != itoa(p.uid)
				}
				return slices.Contains(strings.Split(v, ","), p.user) || slices.Contains(strings.Split(v, ","), itoa(p.uid))
			},
			'c': func(v string) bool { return strings.HasPrefix(path.Base(strings.TrimLeft(p.command, "-@[")), v) },
		} {
			if opts.has(option) {
				if conditions++; holds(opts[option]) {
					met++
				}
			}
		}
		if !c.alive() {
			return 130
		}
		selected := conditions == met || either && met > 0
		network := opts.has('i') && (selected || either)
		if !selected && !network {
			continue
		}
		mine := c.user.UID == 0 || p.uid == c.user.UID
		if selected && (!opts.has('i') || either && conditions > 0) {
			type entry struct{ fd, kind, name string }
			list := []entry{{"cwd", "DIR", cmpOr(p.cwd, "/")}, {"rtd", "DIR", "/"}}
			if p.kernel() {
				if len(wanted) == 0 {
					for _, e := range list {
						if mine {
							show(p, e.fd, "DIR", "253,1", "4096", "2", "/")
						} else {
							show(p, e.fd, "unknown", "", "", "", "/proc/"+itoa(p.pid)+"/"+map[string]string{"cwd": "cwd", "rtd": "root"}[e.fd]+" (readlink: Permission denied)")
						}
					}
					show(p, "txt", "unknown", "", "", "", "/proc/"+itoa(p.pid)+"/exe"+map[bool]string{false: " (readlink: Permission denied)"}[mine])
				}
				continue
			}
			file := cmpOr(p.file, strings.Fields(p.command + " ?")[0])
			if real, err := c.fs.RealPath(vfs.Cred{}, file); err == nil {
				file = real
			}
			list = append(list, entry{"txt", "REG", file})
			if text, err := c.readRoot("/proc/" + itoa(p.pid) + "/maps"); err == nil {
				seen := map[string]bool{file: true}
				for line := range strings.Lines(text) {
					if f := strings.Fields(line); len(f) > 5 && f[5][0] == '/' && !seen[f[5]] {
						seen[f[5]] = true
						list = append(list, entry{"mem", "REG", f[5]})
					}
				}
			}
			for _, e := range list {
				if len(wanted) > 0 && !wanted[e.name] || !mine && e.fd == "mem" {
					continue
				}
				if !mine {
					show(p, e.fd, "unknown", "", "", "", "/proc/"+itoa(p.pid)+"/"+map[string]string{"cwd": "cwd", "rtd": "root", "txt": "exe"}[e.fd]+" (readlink: Permission denied)")
					continue
				}
				show(p, e.fd, e.kind, "253,1", size(e.name), inode(e.name), e.name)
			}
			if !mine && len(wanted) == 0 {
				show(p, "NOFD", "", "", "", "", "/proc/"+itoa(p.pid)+"/fd (opendir: Permission denied)")
			}
			ends := p.fds
			if ends == nil {
				ends = standardEnds(p)
			}
			for _, fd := range slices.Sorted(maps.Keys(ends)) {
				end := ends[fd]
				if len(wanted) > 0 && !wanted[end.target] || !mine {
					continue
				}
				number := itoa(fd) + map[uint16]string{0o500: "r", 0o300: "w"}[end.perm]
				if end.perm == 0o700 {
					number += "u"
				}
				kind, id, linked := strings.Cut(strings.TrimSuffix(end.target, "]"), ":[")
				switch {
				case linked && kind == "pipe":
					show(p, number, "FIFO", "0,14", "0t0", id, "pipe")
				case linked && kind == "socket":
					show(p, number, "unix", fmt.Sprintf("0xffff%012x", uint64(p.pid)*0x9c401), "0t0", id, "type=STREAM (CONNECTED)")
				case strings.HasPrefix(end.target, "/dev/pts/"):
					n, _ := strconv.Atoi(end.target[9:])
					show(p, number, "CHR", "136,"+itoa(n), "0t0", itoa(3+n), end.target)
				case end.kind == vfs.Device:
					info, _ := c.fs.Stat(vfs.Cred{}, end.target, true)
					show(p, number, "CHR", fmt.Sprintf("%d,%d", info.Rdev[0], info.Rdev[1]), "0t0", itoa(int(info.Inode)), end.target)
				default:
					show(p, number, map[vfs.Kind]string{vfs.Dir: "DIR", vfs.Fifo: "FIFO"}[end.kind]+map[bool]string{true: "REG"}[end.kind == vfs.File], "253,1", size(end.target), inode(end.target), end.target)
				}
			}
		}
		if len(wanted) > 0 || !mine {
			continue
		}
		for _, o := range c.socketsOf(p, all) {
			state := "LISTEN"
			if o.peer.IsValid() {
				state = "ESTABLISHED"
			}
			if opts.has('i') && (family == "4" && o.ip.Is6() || family == "6" && o.ip.Is4() || protocol != "" && protocol != o.protocol() || !hasPort(o.port) && (!o.peer.IsValid() || !hasPort(int(o.peer.Port()))) ||
				host != "" && host != o.ip.String() && host != o.peer.Addr().Unmap().String()) || strings.HasPrefix(states, "TCP:") && !o.udp && !strings.Contains(states, state) {
				continue
			}
			name := address(o.ip, o.port)
			if o.peer.IsValid() {
				name += "->" + address(o.peer.Addr().Unmap(), int(o.peer.Port()))
			}
			if !o.udp {
				name += " (" + state + ")"
			}
			show(p, itoa(o.fd)+"u", map[bool]string{true: "IPv6", false: "IPv4"}[o.ip.Is6()], itoa(o.inode), "0t0", o.protocol(), name)
		}
	}
	if opts.has('t') {
		for _, pid := range pids {
			c.printf("%d\n", pid)
		}
		return boolStatus(len(pids) > 0)
	}
	if len(names) == 1 {
		return 1
	}
	var width [8]int
	rows[0][3] = "FD  "
	for _, r := range rows {
		for i, cell := range r {
			width[i] = max(width[i], len(cell))
		}
	}
	for i, r := range rows {
		c.printf("%-*s %*s %*s %*s %*s %*s %*s %*s %s\n", width[0], r[0], width[1], r[1], width[2], r[2], width[3], r[3], width[4], r[4], width[5], r[5], width[6], r[6], width[7], r[7], names[i])
	}
	return 0
}

func fuser(c *call) int {
	var names []string
	kill, verbose, mounted, signal := false, false, false, 9
	namespace := ""
	args := c.args[1:]
	for i := 0; i < len(args); i++ {
		arg := args[i]
		switch {
		case arg == "-n" && i+1 < len(args):
			i++
			namespace = args[i]
		case len(arg) > 1 && arg[0] == '-':
			if n, ok := signalNumber(arg[1:]); ok {
				signal = n
				continue
			}
			kill = kill || strings.Contains(arg, "k")
			verbose = verbose || strings.Contains(arg, "v")
			mounted = mounted || strings.Contains(arg, "m")
		default:
			names = append(names, arg)
		}
	}
	if len(names) == 0 {
		c.printfErr("No process specification given\n")
		if r, ok := recordings()["fuser"]; ok {
			_, rest, _ := strings.Cut(r.err+r.out, "\n")
			c.printfErr("%s", rest)
		}
		return 1
	}
	found := false
	for _, name := range names {
		var list []process
		port, protocol, network := strings.Cut(name, "/")
		if network && strings.Trim(port, "0123456789") == "" && port != "" || namespace == "tcp" || namespace == "udp" {
			all := c.allSockets()
			for _, p := range c.processes() {
				for _, o := range c.socketsOf(p, all) {
					if strings.EqualFold(o.protocol(), cmpOr(protocol, namespace)) && itoa(o.port) == port && (c.user.UID == 0 || p.uid == c.user.UID) && (len(list) == 0 || list[len(list)-1].pid != p.pid) {
						list = append(list, p)
					}
				}
			}
		} else {
			real, err := c.fs.RealPath(c.cred(), c.abs(name))
			if err != nil {
				c.printfErr("Specified filename %s does not exist.\n", name)
				continue
			}
			for _, p := range c.processes() {
				if !p.kernel() && (p.file == real || p.cwd == real || p.tty != "" && real == "/dev/"+p.tty || mounted && real == "/") && (c.user.UID == 0 || p.uid == c.user.UID) {
					list = append(list, p)
				}
			}
		}
		if len(list) == 0 {
			continue
		}
		found = true
		if verbose {
			c.printfErr("                     USER        PID ACCESS COMMAND\n")
		}
		c.printfErr("%-20s ", name+":")
		for i, p := range list {
			if verbose {
				if i > 0 {
					c.printfErr("%21s", "")
				}
				c.printfErr("%-8s", p.user)
			}
			c.printf(" %5d", p.pid)
			if verbose {
				c.printfErr(" F.... %s\n", path.Base(strings.TrimRight(strings.Fields(p.command)[0], ":")))
			}
			if kill {
				defer c.kill(p, signal)
			}
		}
		if !verbose {
			c.printfErr("\n")
		}
	}
	return boolStatus(found)
}

func prlimit(c *call) int {
	args := c.args[1:]
	for len(args) > 0 && strings.HasPrefix(args[0], "-") {
		if (args[0] == "-p" || args[0] == "--pid") && len(args) > 1 {
			args = args[1:]
		}
		args = args[1:]
	}
	if len(args) > 0 {
		return c.runProgram(args, nil, 0, 0)
	}
	c.printf(`RESOURCE   DESCRIPTION                             SOFT      HARD UNITS
AS         address space limit                unlimited unlimited bytes
CORE       max core file size                         0 unlimited bytes
CPU        CPU time                           unlimited unlimited seconds
DATA       max data size                      unlimited unlimited bytes
FSIZE      max file size                      unlimited unlimited bytes
LOCKS      max number of file locks held      unlimited unlimited locks
MEMLOCK    max locked-in-memory address space 1040781312 1040781312 bytes
MSGQUEUE   max bytes in POSIX mqueues            819200    819200 bytes
NICE       max nice prio allowed to raise             0         0 
NOFILE     max number of open files                1024   1048576 files
NPROC      max number of processes                31680     31680 processes
RSS        max resident set size              unlimited unlimited bytes
RTPRIO     max real-time priority                     0         0 
RTTIME     timeout for real-time tasks        unlimited unlimited microsecs
SIGPENDING max number of pending signals          31680     31680 signals
STACK      max stack size                       8388608 unlimited bytes
`)
	return 0
}

func taskset(c *call) int {
	opts, args := "", c.args[1:]
	for len(args) > 0 && strings.HasPrefix(args[0], "-") {
		opts += args[0]
		args = args[1:]
	}
	if len(args) == 0 {
		return c.misuse("bad usage")
	}
	if strings.Contains(opts, "p") {
		pid := args[len(args)-1]
		if !slices.ContainsFunc(c.processes(), func(p process) bool { return itoa(p.pid) == pid }) {
			return c.fail("failed to get pid %s's affinity: No such process", pid)
		}
		what, value := "mask", "f"
		if strings.Contains(opts, "c") {
			what, value = "list", "0-3"
		}
		c.printf("pid %s's current affinity %s: %s\n", pid, what, value)
		if len(args) > 1 {
			c.printf("pid %s's new affinity %s: %s\n", pid, what, args[0])
		}
		return 0
	}
	if len(args) < 2 {
		return c.misuse("bad usage")
	}
	if strings.Trim(args[0], "0123456789abcdefABCDEFx,-:") != "" {
		return c.fail("failed to parse CPU mask: %s", args[0])
	}
	return c.runProgram(args[1:], nil, 0, 0)
}

func chrt(c *call) int {
	args := c.args[1:]
	pid := false
	for len(args) > 0 && strings.HasPrefix(args[0], "-") {
		pid = pid || strings.Contains(args[0], "p")
		args = args[1:]
	}
	if len(args) == 0 {
		return c.misuse("bad usage")
	}
	if pid {
		p := args[len(args)-1]
		if len(args) == 1 {
			c.printf("pid %s's current scheduling policy: SCHED_OTHER\npid %s's current scheduling priority: 0\n", p, p)
		}
		return 0
	}
	if len(args) < 2 {
		return c.misuse("bad usage")
	}
	return c.runProgram(args[1:], nil, 0, 0)
}

func renice(c *call) int {
	args := slices.DeleteFunc(slices.Clone(c.args[1:]), func(a string) bool { return a == "-n" || a == "-p" })
	if len(args) < 2 {
		return c.misuse("not enough arguments")
	}
	status := 0
	for _, pid := range args[1:] {
		if slices.ContainsFunc(c.processes(), func(p process) bool { return itoa(p.pid) == pid }) {
			c.printf("%s (process ID) old priority 0, new priority %s\n", pid, args[0])
		} else {
			status = c.fail("failed to get priority for %s (process ID): No such process", pid)
		}
	}
	return status
}

func locale(c *call) int {
	args := c.args[1:]
	if slices.Contains(args, "-a") {
		c.printf("C\nC.utf8\nPOSIX\n")
		return 0
	}
	if len(args) > 0 {
		switch args[len(args)-1] {
		case "charmap":
			lang := cmpOr(c.vars["LC_ALL"].Str, c.vars["LC_CTYPE"].Str, c.vars["LANG"].Str)
			c.printf("%s\n", map[bool]string{true: "UTF-8", false: "ANSI_X3.4-1968"}[strings.Contains(strings.ToLower(lang), "utf")])
		default:
			c.replay("locale " + strings.Join(args, " "))
		}
		return 0
	}
	get := func(name string) string {
		if v := c.vars[name]; v.Exported {
			return v.Str
		}
		return ""
	}
	lang, all := get("LANG"), get("LC_ALL")
	for _, value := range []string{lang, all} {
		if value != "" && !slices.Contains([]string{"C", "POSIX", "C.UTF-8", "C.utf8"}, value) {
			for _, what := range []string{"LC_CTYPE", "LC_MESSAGES", "LC_ALL"} {
				c.printfErr("locale: Cannot set %s to default locale: No such file or directory\n", what)
			}
			break
		}
	}
	c.printf("LANG=%s\nLANGUAGE=%s\n", lang, get("LANGUAGE"))
	for _, name := range strings.Fields("CTYPE NUMERIC TIME COLLATE MONETARY MESSAGES PAPER NAME ADDRESS TELEPHONE MEASUREMENT IDENTIFICATION") {
		if value := get("LC_" + name); value != "" && all == "" {
			c.printf("LC_%s=%s\n", name, value)
		} else {
			c.printf("LC_%s=\"%s\"\n", name, cmpOr(all, lang, "POSIX"))
		}
	}
	c.printf("LC_ALL=%s\n", all)
	return 0
}

type disk struct {
	name, kind   string
	total, used  int64 // KiB
	avail        int64
	inodes, busy int64
	at           string
	device       [2]int // of what was mounted later
}

// diskInUse is what the files on the disk take, in KiB.
func (s *machine) diskInUse() int64 { return s.diskUsed + s.fs.Allocated("/")/1024 }

func (c *call) disks() []disk {
	used := c.diskInUse()
	shared := c.fs.Allocated("/dev/shm") / 1024
	list := []disk{
		{"tmpfs", "tmpfs", 813148, 1048, 812100, 1016433, 821, "/run", [2]int{}},
		{"/dev/vda1", "ext4", diskTotal, used, diskTotal - used - 16384, 10321920, 109439 + int64(len(c.processes())%7), "/", [2]int{}},
		{"tmpfs", "tmpfs", 4065736, shared, 4065736 - shared, 1016433, 1, "/dev/shm", [2]int{}},
		{"tmpfs", "tmpfs", 5120, 0, 5120, 1016433, 3, "/run/lock", [2]int{}},
		{"/dev/vda15", "vfat", 106832, 6250, 100582, 0, 0, "/boot/efi", [2]int{}},
		{"tmpfs", "tmpfs", 813144, 12, 813132, 203286, 34, "/run/user/" + itoa(c.User.UID), [2]int{}},
	}
	for _, m := range c.attached() {
		if m.kind != "tmpfs" && m.dev[0] != 7 || m.root != "/" || slices.ContainsFunc(list, func(d disk) bool { return d.device == m.dev && d.device != [2]int{} }) {
			continue
		}
		size, inodes := cmp.Or(m.size, 4065736), cmp.Or(m.inodes, 1016433)
		used, reserved := c.fs.Allocated(m.at)/1024, int64(0)
		if m.kind == "ext4" {
			used, reserved = used+24, size*568/3568
		}
		busy := int64(1)
		c.walkRoot(m.at, func(string) bool { busy++; return true })
		list = append(list, disk{m.source, m.kind, size, used, size - used - reserved, inodes, busy, m.at, m.dev})
	}
	return list
}

func df(c *call) int {
	opts, files, ok := c.options("ahHiklmPTt:x:B:v", "all=a human-readable=h si=H inodes=i local=l portability=P print-type=T type=t exclude-type=x block-size=B total=Z output=O")
	if !ok {
		return 1
	}
	list := c.disks()
	status := 0
	if len(files) > 0 {
		var chosen []disk
		for _, name := range files {
			real, err := c.fs.RealPath(c.cred(), c.abs(name))
			if err != nil {
				status = c.fail("%s: %s", name, err)
				continue
			}
			best := -1
			for i, d := range list {
				if d.name == real {
					best = i
					break
				}
				if (real == d.at || strings.HasPrefix(real, strings.TrimSuffix(d.at, "/")+"/")) && (best < 0 || len(d.at) > len(list[best].at)) {
					best = i
				}
			}
			d := list[best]
			on := c.mountOf(real)
			switch {
			case on != nil && on[1] != d.at && slices.Contains([]string{"proc", "sysfs", "ramfs", "cgroup2", "devpts"}, on[2]):
				d = disk{name: on[0], kind: on[2], at: on[1]}
			case strings.HasPrefix(real+"/", "/proc/"):
				d = disk{name: "proc", kind: "proc", at: "/proc"}
			case strings.HasPrefix(real+"/", "/sys/"):
				d = disk{name: "sysfs", kind: "sysfs", at: "/sys"}
			case strings.HasPrefix(real+"/", "/dev/") && d.at == "/":
				d = disk{"udev", "devtmpfs", 4029224, 0, 4029224, 1007306, 451, "/dev", [2]int{}}
			}
			chosen = append(chosen, d)
		}
		if list = chosen; len(list) == 0 {
			return status
		}
	}
	list = slices.DeleteFunc(list, func(d disk) bool {
		return opts.has('t') && d.kind != opts['t'] || opts.has('x') && d.kind == opts['x']
	})
	if len(list) == 0 {
		return c.fail("no file systems processed")
	}
	if opts.has('Z') {
		sum := disk{name: "total", kind: "-", at: "-"}
		for _, d := range list {
			sum.total, sum.used, sum.avail, sum.inodes, sum.busy = sum.total+d.total, sum.used+d.used, sum.avail+d.avail, sum.inodes+d.inodes, sum.busy+d.busy
		}
		list = append(list, sum)
	}
	head, availHead := "1K-blocks", "Available"
	size := func(kib int64) string { return strconv.FormatInt(kib, 10) }
	unit := int64(0)
	switch {
	case opts.has('h'), opts['B'] == "h":
		head, availHead, size = "Size", "Avail", func(kib int64) string { return humanSize(kib * 1024) }
	case opts.has('m'):
		head, unit = "1M-blocks", 1<<20
	case opts.has('B'):
		if n, ok := byteCount(opts['B']); ok && n > 0 {
			head, unit = strings.TrimSuffix("1"+strings.TrimPrefix(opts['B'], "1"), "B")+"-blocks", n
		} else if n, ok := byteCount("1" + opts['B']); ok && n > 0 {
			head, unit = "1"+opts['B']+"-blocks", n
		}
	}
	if unit > 0 {
		size = func(kib int64) string { return strconv.FormatInt((kib*1024+unit-1)/unit, 10) }
	}
	percent := func(used, avail int64) string {
		if used+avail == 0 {
			return "-"
		}
		return fmt.Sprintf("%d%%", (used*100+used+avail-1)/(used+avail))
	}
	type column struct {
		title, name string
		value       func(disk) string
		left        bool
		width       int
	}
	source := column{"Filesystem", "source", func(d disk) string { return d.name }, true, 14}
	kind := column{"Type", "fstype", func(d disk) string { return d.kind }, true, 4}
	total := column{head, "size", func(d disk) string { return size(d.total) }, false, 5}
	used := column{"Used", "used", func(d disk) string { return size(d.used) }, false, 5}
	avail := column{availHead, "avail", func(d disk) string { return size(d.avail) }, false, 5}
	part := column{"Use%", "pcent", func(d disk) string { return percent(d.used, d.avail) }, false, 4}
	inodes := column{"Inodes", "itotal", func(d disk) string { return size2(d.inodes, opts.has('h')) }, false, 5}
	iused := column{"IUsed", "iused", func(d disk) string { return size2(d.busy, opts.has('h')) }, false, 5}
	ifree := column{"IFree", "iavail", func(d disk) string { return size2(d.inodes-d.busy, opts.has('h')) }, false, 5}
	ipart := column{"IUse%", "ipcent", func(d disk) string { return percent(d.busy, d.inodes-d.busy) }, false, 5}
	target := column{"Mounted on", "target", func(d disk) string { return d.at }, true, 0}
	if opts.has('P') {
		total.title, part.title = strings.Replace(total.title, "1K-", "1024-", 1), "Capacity"
	}
	columns := []column{source, total, used, avail, part, target}
	if opts.has('i') {
		columns = []column{source, inodes, iused, ifree, ipart, target}
	}
	if opts.has('T') {
		columns = slices.Insert(columns, 1, kind)
	}
	if opts.has('O') {
		all := []column{source, kind, inodes, iused, ifree, ipart, total, used, avail, part, target}
		if opts['O'] != "" {
			columns = nil
			for name := range strings.SplitSeq(opts['O'], ",") {
				at := slices.IndexFunc(all, func(col column) bool { return col.name == name })
				if at < 0 {
					return c.misuse("option --output: field ‘%s’ unknown", name)
				}
				columns = append(columns, all[at])
			}
		} else {
			columns = all
		}
	}
	for i := range columns {
		columns[i].width = max(columns[i].width, len(columns[i].title))
		for _, d := range list {
			columns[i].width = max(columns[i].width, len(columns[i].value(d)))
		}
	}
	line := func(text func(column) string) {
		var b strings.Builder
		for i, col := range columns {
			if i > 0 {
				b.WriteByte(' ')
			}
			switch {
			case col.left && i == len(columns)-1:
				b.WriteString(text(col))
			case col.left:
				fmt.Fprintf(&b, "%-*s", col.width, text(col))
			default:
				fmt.Fprintf(&b, "%*s", col.width, text(col))
			}
		}
		c.printf("%s\n", b.String())
	}
	line(func(col column) string { return col.title })
	for _, d := range list {
		line(func(col column) string { return col.value(d) })
	}
	return status
}

func size2(n int64, human bool) string {
	if human {
		return humanSize(n)
	}
	return strconv.FormatInt(n, 10)
}

func lsblk(c *call) int {
	opts, args, ok := c.options("abdfilmnpo:JrStTx:", "all=a bytes=b nodeps=d fs=f list=l noheadings=n paths=p output=o json=J raw=r")
	if !ok {
		return 1
	}
	for _, name := range args {
		if !strings.HasPrefix(name, "/dev/vda") {
			c.printfErr("lsblk: %s: not a block device\n", name)
			return 32
		}
	}
	type row struct{ tree, name, id, size, bytes, kind, at, fs, version, label, uuid, avail, used string }
	root, efi := c.Host.uuid("disk"), c.Host.efiID()
	rows := []row{
		{"", "vda", "253:0", "80G", "85899345920", "disk", "", "", "", "", "", "", ""},
		{"├─", "vda1", "253:1", "79G", "84822441472", "part", "/", "ext4", "1.0", "cloudimg-rootfs", root, humanSize((diskTotal - c.diskInUse()) * 1024), itoa(int(c.diskInUse()*100/diskTotal)) + "%"},
		{"├─", "vda14", "253:14", "4M", "4194304", "part", "", "", "", "", "", "", ""},
		{"└─", "vda15", "253:15", "106M", "111149056", "part", "/boot/efi", "vfat", "FAT32", "UEFI", efi, "98.2M", "6%"},
	}
	if opts.has('d') {
		rows = rows[:1]
	}
	names := []string{"NAME", "MAJ:MIN", "RM", "SIZE", "RO", "TYPE", "MOUNTPOINTS"}
	if opts.has('f') {
		names = []string{"NAME", "FSTYPE", "FSVER", "LABEL", "UUID", "FSAVAIL", "FSUSE%", "MOUNTPOINTS"}
	}
	if opts.has('o') {
		names = strings.Split(strings.ToUpper(strings.TrimPrefix(opts['o'], "+")), ",")
	}
	plain := opts.has('l') || opts.has('r')
	value := func(r row, name string) (string, bool) {
		switch name {
		case "NAME", "KNAME":
			text := r.name
			if opts.has('p') {
				text = "/dev/" + text
			}
			if !plain && name == "NAME" {
				text = r.tree + text
			}
			return text, true
		case "PATH":
			return "/dev/" + r.name, true
		case "MAJ:MIN":
			return r.id, true
		case "RM", "RO":
			return "0", true
		case "SIZE":
			if opts.has('b') {
				return r.bytes, true
			}
			return r.size, true
		case "TYPE":
			return r.kind, true
		case "MOUNTPOINT", "MOUNTPOINTS":
			return r.at, true
		case "FSTYPE":
			return r.fs, true
		case "FSVER":
			return r.version, true
		case "LABEL":
			return r.label, true
		case "UUID":
			return r.uuid, true
		case "FSAVAIL":
			return r.avail, true
		case "FSUSE%":
			return r.used, true
		case "MODEL", "SERIAL", "VENDOR":
			return "", true
		case "ROTA":
			return "1", true
		}
		return "", false
	}
	table := [][]string{names}
	if opts.has('n') {
		table = nil
	}
	for _, r := range rows {
		var line []string
		for _, name := range names {
			text, ok := value(r, name)
			if !ok {
				return c.fail("unknown column: %s", strings.ToLower(name))
			}
			line = append(line, text)
		}
		table = append(table, line)
	}
	width := make([]int, len(names))
	for _, line := range table {
		for i, cell := range line {
			width[i] = max(width[i], len([]rune(cell)))
		}
	}
	for _, line := range table {
		var b strings.Builder
		for i, cell := range line {
			if i > 0 {
				b.WriteByte(' ')
			}
			pad := strings.Repeat(" ", width[i]-len([]rune(cell)))
			switch {
			case opts.has('r'):
				b.WriteString(cell)
			case slices.Contains([]string{"MAJ:MIN"}, names[i]) && i > 0:
				major, minor, _ := strings.Cut(cell, ":")
				b.WriteString(fmt.Sprintf("%3s:%-3s", major, minor))
			case slices.Contains([]string{"RM", "SIZE", "RO", "FSAVAIL", "FSUSE%", "ROTA"}, names[i]):
				b.WriteString(pad + cell)
			case i == len(line)-1:
				b.WriteString(cell)
			default:
				b.WriteString(cell + pad)
			}
		}
		c.printf("%s\n", b.String())
	}
	return 0
}

func lsmod(c *call) int {
	c.printf("Module                  Size  Used by\n")
	for line := range strings.Lines(c.loadedModules()) {
		if f := strings.Fields(line); len(f) > 3 {
			by := ""
			if f[3] != "-" {
				by = " " + strings.TrimSuffix(f[3], ",")
			}
			c.printf("%-19s %8s  %s%s\n", f[0], f[1], f[2], by)
		}
	}
	return 0
}

// loadedModules is /proc/modules.
func (m *machine) loadedModules() string {
	if data, err := m.fs.Open(vfs.Cred{}, "/proc/modules"); err == nil {
		if text, err := io.ReadAll(data); err == nil {
			return string(text)
		}
	}
	return modules
}

func (m *machine) setModules(text string) {
	m.fs.PutGenerated("/proc/modules", vfs.Info{Perm: 0o444}, func() []byte { return []byte(text) })
}

func (c *call) removeModule(name, list string) int {
	var rest strings.Builder
	for line := range strings.Lines(list) {
		f := strings.Fields(line)
		if len(f) < 4 || f[0] != name {
			rest.WriteString(line)
			continue
		}
		if f[2] != "0" {
			if c.args[0] == "modprobe" {
				c.printfErr("modprobe: FATAL: Module %s is in use.\n", name)
			} else if by := strings.ReplaceAll(strings.Trim(f[3], ","), ",", " "); by != "-" {
				c.printfErr("rmmod: ERROR: Module %s is in use by: %s\n", name, by)
			} else {
				c.printfErr("rmmod: ERROR: Module %s is in use\n", name)
			}
			return 1
		}
	}
	c.setModules(rest.String())
	return 0
}

// modules2 is modprobe, insmod, rmmod and modinfo.
func modules2(c *call) int {
	args := slices.DeleteFunc(slices.Clone(c.args[1:]), func(a string) bool { return strings.HasPrefix(a, "-") })
	if len(args) == 0 {
		if !c.replay(c.args[0]) {
			c.printfErr("%s: ERROR: missing module name.\n", c.args[0])
		}
		return 1
	}
	name := strings.ReplaceAll(args[0], "-", "_")
	list := c.loadedModules()
	loaded := strings.Contains("\n"+list, "\n"+name+" ")
	file := ""
	c.walkRoot("/usr/lib/modules/"+kernel+"/kernel", func(p string) bool {
		base := strings.ReplaceAll(path.Base(p), "-", "_")
		if strings.HasPrefix(base, name+".ko") {
			file = p
		}
		return file == ""
	})
	switch c.args[0] {
	case "modinfo":
		if file == "" {
			c.printfErr("modinfo: ERROR: Module %s not found.\n", args[0])
			return 1
		}
		c.printf("filename:       %s\nlicense:        GPL\nsrcversion:     %X\nretpoline:      Y\nintree:         Y\nname:           %s\nvermagic:       %s SMP preempt mod_unload modversions \nsig_id:         PKCS#7\nsigner:         Build time autogenerated kernel key\n", strings.TrimPrefix(file, "/usr"), keyedContent("module "+name), name, kernel)
	case "modprobe":
		if c.user.UID != 0 && file != "" && !loaded {
			c.printfErr("modprobe: ERROR: could not insert '%s': Operation not permitted\n", name)
			return 1
		}
		if file == "" && !loaded {
			c.printfErr("modprobe: FATAL: Module %s not found in directory /lib/modules/%s\n", args[0], kernel)
			return 1
		}
		if removes := slices.ContainsFunc(c.args, func(a string) bool { return a == "-r" || a == "--remove" }); !removes && !loaded && len(list) < 64<<10 {
			info, _ := c.fs.Stat(vfs.Cred{}, file, true)
			c.setModules(fmt.Sprintf("%s %d 0 - Live 0x0000000000000000\n", name, max(12288, (info.Size/4096+2)*4096)) + list)
		} else if removes {
			return c.removeModule(name, list)
		}
	case "insmod":
		r, err := c.open(args[0])
		if err != nil {
			c.printfErr("insmod: ERROR: could not load module %s: %s\n", args[0], err)
			return 1
		}
		start := make([]byte, 4)
		io.ReadFull(r, start)
		why := "Invalid module format"
		if c.user.UID != 0 {
			why = "Operation not permitted"
		}
		c.printfErr("insmod: ERROR: could not insert module %s: %s\n", args[0], why)
		return 1
	case "rmmod":
		switch {
		case !loaded:
			c.printfErr("rmmod: ERROR: Module %s is not currently loaded\n", args[0])
			return 1
		case c.user.UID != 0:
			c.printfErr("rmmod: ERROR: ../libkmod/libkmod-module.c:856 kmod_module_remove_module() could not remove '%s': Operation not permitted\nrmmod: ERROR: could not remove module %s: Operation not permitted\n", name, args[0])
			return 1
		default:
			return c.removeModule(name, list)
		}
	}
	return 0
}

// walkRoot visits the files below a directory as the system itself.
func (sh *Shell) walkRoot(dir string, visit func(name string) bool) bool {
	entries, _ := sh.fs.ReadDir(vfs.Cred{}, dir)
	for _, entry := range entries {
		name := dir + "/" + entry.Name
		if entry.Kind == vfs.Dir {
			if !sh.walkRoot(name, visit) {
				return false
			}
		} else if !visit(name) {
			return false
		}
	}
	return true
}

func findmnt(c *call) int {
	opts, args, ok := c.options("lnro:t:T:J", "list=l noheadings=n raw=r output=o types=t target=T")
	if !ok {
		return 1
	}
	var rows [][]string
	for line := range strings.Lines(mountsOf(c.fs)) {
		f := strings.Fields(line)
		if opts.has('t') && f[2] != opts['t'] {
			continue
		}
		if at := strings.Join(args, ""); at != "" && f[1] != at && f[0] != at {
			continue
		}
		if opts.has('T') {
			if on := c.mountOf(c.abs(opts['T'])); on == nil || on[1] != f[1] {
				continue
			}
			rows = nil // the last one covers the others
		}
		rows = append(rows, []string{f[1], f[0], f[2], f[3]})
	}
	if len(rows) == 0 {
		return 1
	}
	names := []string{"TARGET", "SOURCE", "FSTYPE", "OPTIONS"}
	columns := []int{0, 1, 2, 3}
	if opts.has('o') {
		columns = nil
		for name := range strings.SplitSeq(strings.ToUpper(opts['o']), ",") {
			if at := slices.Index(names, name); at >= 0 {
				columns = append(columns, at)
			}
		}
	}
	slices.SortStableFunc(rows, func(a, b []string) int { return strings.Compare(a[0], b[0]) })
	if !opts.has('n') {
		rows = append([][]string{names}, rows...)
	}
	if len(args) == 0 && !opts.has('l') && !opts.has('r') && !opts.has('t') && !opts.has('T') { // as a tree
		for i, row := range rows {
			if depth := strings.Count(row[0], "/"); i > 0 && row[0] != "/" && row[0] != "TARGET" {
				last := i == len(rows)-1 || strings.Count(rows[i+1][0], "/") < depth
				row[0] = strings.Repeat("│ ", depth-1) + map[bool]string{true: "└─", false: "├─"}[last] + row[0]
			}
		}
	}
	width := [4]int{}
	for _, row := range rows {
		for i, cell := range row {
			width[i] = max(width[i], len([]rune(cell)))
		}
	}
	for _, row := range rows {
		var b strings.Builder
		for i, at := range columns {
			b.WriteString(row[at])
			if i < len(columns)-1 {
				b.WriteString(strings.Repeat(" ", width[at]-len([]rune(row[at]))+1))
			}
		}
		c.printf("%s\n", b.String())
	}
	return 0
}

func blkid(c *call) int {
	for _, line := range []string{
		`/dev/vda1: LABEL="cloudimg-rootfs" UUID="` + c.Host.uuid("disk") + `" BLOCK_SIZE="4096" TYPE="ext4" PARTUUID="` + c.Host.uuid("part0") + `"`,
		`/dev/vda15: LABEL_FATBOOT="UEFI" LABEL="UEFI" UUID="` + c.Host.efiID() + `" BLOCK_SIZE="512" TYPE="vfat" PARTUUID="` + c.Host.uuid("part2") + `"`,
		`/dev/vda14: PARTUUID="` + c.Host.uuid("part1") + `"`,
	} {
		if len(c.args) == 1 || slices.Contains(c.args, strings.SplitN(line, ":", 2)[0]) {
			c.printf("%s\n", line)
		}
	}
	return 0
}

func fdisk(c *call) int {
	if !slices.Contains(c.args, "-l") {
		if len(c.args) < 2 {
			return c.misuse("bad usage")
		}
		c.printf("\nWelcome to fdisk (util-linux 2.39.3).\nChanges will remain in memory only, until you decide to write them.\nBe careful before using the write command.\n\n")
		return c.fail("cannot open %s: Device or resource busy", c.args[len(c.args)-1])
	}
	if c.user.UID != 0 {
		c.printfErr("fdisk: cannot open /dev/vda: Permission denied\n")
		return 0
	}
	c.printf(`Disk /dev/vda: 80 GiB, 85899345920 bytes, 167772160 sectors
Units: sectors of 1 * 512 = 512 bytes
Sector size (logical/physical): 512 bytes / 512 bytes
I/O size (minimum/optimal): 512 bytes / 512 bytes
Disklabel type: gpt
Disk identifier: %s

Device      Start       End   Sectors  Size Type
/dev/vda1  227328 167772126 167544799 79.9G Linux filesystem
/dev/vda14   2048     10239      8192    4M BIOS boot
/dev/vda15  10240    227327    217088  106M EFI System

Partition table entries are not in disk order.
`, strings.ToUpper(c.Host.uuid("table")))
	return 0
}

func sysctl(c *call) int {
	opts, args, ok := c.options("aneNpwqr:bAX", "all=a values=n ignore=e names=N load=p write=w quiet=q system=s")
	if !ok {
		return 1
	}
	show := func(file string) bool {
		text, err := c.readFile(file)
		if err != nil {
			return false
		}
		key := strings.ReplaceAll(strings.TrimPrefix(file, "/proc/sys/"), "/", ".")
		text = strings.TrimSuffix(text, "\n")
		switch {
		case opts.has('N'):
			c.printf("%s\n", key)
		case opts.has('n'):
			c.printf("%s\n", text)
		default:
			for line := range strings.SplitSeq(text, "\n") {
				c.printf("%s = %s\n", key, line)
			}
		}
		return true
	}
	if opts.has('a') || opts.has('A') || opts.has('X') {
		c.walkRoot("/proc/sys", func(name string) bool {
			show(name)
			return c.alive()
		})
		return 0
	}
	if opts.has('p') || opts.has('s') {
		file := "/etc/sysctl.conf"
		if len(args) > 0 {
			file = args[0]
		}
		text, err := c.readFile(file)
		if err != nil {
			return c.fail("cannot open \"%s\": %s", file, err)
		}
		args = nil
		for line := range strings.Lines(text) {
			if line = strings.TrimSpace(line); line != "" && line[0] != '#' && line[0] != ';' {
				args = append(args, line)
			}
		}
	} else if len(args) == 0 {
		c.replay("sysctl")
		return 1
	}
	status := 0
	for _, arg := range args {
		key, value, assign := strings.Cut(arg, "=")
		key = strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(key), "-"))
		value = strings.TrimSpace(value)
		file := "/proc/sys/" + strings.ReplaceAll(key, ".", "/")
		if _, err := c.fs.Stat(c.cred(), file, true); err != nil {
			if !opts.has('e') {
				c.fail("cannot stat %s: %s", file, err)
			}
			status = 1
			continue
		}
		if !assign {
			show(file)
			continue
		}
		if c.user.UID != 0 {
			status = c.fail("permission denied on key \"%s\"", key)
			continue
		}
		if err := c.fs.Append(c.cred(), file, []byte(value+"\n"), 0); err != nil {
			status = c.fail("setting key \"%s\": %s", key, err)
			continue
		}
		if !opts.has('q') {
			c.printf("%s = %s\n", key, value)
		}
	}
	return status
}

// firewall holds the rules of iptables, as iptables -S shows them.
type firewall struct {
	policy map[string]string
	chains []string
	rules  []string // such as "-A INPUT -j DROP"
}

var tableChains = map[string][]string{"filter": {"INPUT", "FORWARD", "OUTPUT"}, "nat": {"PREROUTING", "INPUT", "OUTPUT", "POSTROUTING"}, "mangle": {"PREROUTING", "INPUT", "FORWARD", "OUTPUT", "POSTROUTING"}, "raw": {"PREROUTING", "OUTPUT"}, "security": {"INPUT", "FORWARD", "OUTPUT"}}

func (sh *Shell) firewall(table string) *firewall {
	if sh.state.firewall == nil {
		sh.state.firewall = map[string]*firewall{}
	}
	f := sh.state.firewall[table]
	if f == nil {
		f = &firewall{policy: map[string]string{}, chains: slices.Clone(tableChains[strings.TrimPrefix(table, "ip6:")])}
		for _, chain := range f.chains {
			f.policy[chain] = "ACCEPT"
		}
		sh.state.firewall[table] = f
	}
	return f
}

func iptables(c *call) int {
	name := c.args[0]
	family := ""
	if strings.HasPrefix(name, "ip6") {
		family = "ip6:"
	}
	if c.user.UID != 0 {
		c.printfErr("%s v1.8.10 (nf_tables): Could not fetch rule set generation id: Permission denied (you must be root)\n", strings.TrimSuffix(strings.TrimSuffix(name, "-save"), "-restore"))
		return 4
	}
	c.state.mu.Lock()
	defer c.state.mu.Unlock()
	if strings.HasSuffix(name, "-save") {
		for _, table := range []string{"nat", "filter", "mangle", "raw"} {
			f := c.state.firewall[family+table]
			if f == nil {
				continue
			}
			c.printf("# Generated by %s v1.8.10 (nf_tables) on %s\n*%s\n", name, time.Now().UTC().Format("Mon Jan _2 15:04:05 2006"), table)
			for _, chain := range f.chains {
				c.printf(":%s %s [0:0]\n", chain, cmpOr(f.policy[chain], "-"))
			}
			for _, rule := range f.rules {
				c.printf("%s\n", rule)
			}
			c.printf("COMMIT\n# Completed on %s\n", time.Now().UTC().Format("Mon Jan _2 15:04:05 2006"))
		}
		return 0
	}
	if strings.HasSuffix(name, "-restore") {
		table := "filter"
		for line := range c.lines(c.in) {
			switch {
			case strings.HasPrefix(line, "*"):
				table = strings.TrimSpace(line[1:])
				if tableChains[table] == nil {
					return c.fail("line 1 failed")
				}
				delete(c.state.firewall, family+table)
			case strings.HasPrefix(line, "-A "):
				if f := c.firewall(family + table); len(f.rules) < 1000 {
					f.rules = append(f.rules, line)
				}
			}
		}
		return 0
	}
	table, action, chain := "filter", "", ""
	numeric, verbose, numbers := false, false, false
	var rest []string
	args := c.args[1:]
	for i := 0; i < len(args); i++ {
		arg := args[i]
		long := map[string]string{"--table": "-t", "--append": "-A", "--insert": "-I", "--delete": "-D", "--check": "-C", "--list": "-L", "--list-rules": "-S", "--flush": "-F", "--zero": "-Z", "--policy": "-P", "--new-chain": "-N", "--delete-chain": "-X", "--jump": "-j", "--protocol": "-p", "--source": "-s", "--src": "-s", "--destination": "-d", "--in-interface": "-i", "--out-interface": "-o", "--numeric": "-n", "--verbose": "-v", "--match": "-m"}
		if short := long[arg]; short != "" {
			arg = short
		}
		switch {
		case arg == "-t" && i+1 < len(args):
			i++
			table = args[i]
		case len(arg) == 2 && strings.IndexByte("AIDCLSFZPNXR", arg[1]) >= 0 && arg[0] == '-':
			action = arg[1:]
			if i+1 < len(args) && !strings.HasPrefix(args[i+1], "-") {
				i++
				chain = args[i]
			}
		case arg == "-V" || arg == "--version":
			c.printf("%s v1.8.10 (nf_tables)\n", name)
			return 0
		case arg == "--line-numbers":
			numbers = true
		case arg == "-w" || arg == "--wait":
			if i+1 < len(args) && strings.Trim(args[i+1], "0123456789") == "" {
				i++
			}
		case len(arg) > 1 && arg[0] == '-' && strings.Trim(arg[1:], "nvxLS") == "":
			numeric = numeric || strings.Contains(arg, "n")
			verbose = verbose || strings.Contains(arg, "v")
			if strings.ContainsAny(arg, "LS") {
				action = map[bool]string{true: "L", false: "S"}[strings.Contains(arg, "L")]
				if i+1 < len(args) && !strings.HasPrefix(args[i+1], "-") {
					i++
					chain = args[i]
				}
			}
		default:
			rest = append(rest, arg)
		}
	}
	if tableChains[table] == nil {
		c.printfErr("%s v1.8.10 (nf_tables): table '%s' does not exist\nPerhaps iptables or your kernel needs to be upgraded.\n", name, table)
		return 1
	}
	if action == "" {
		c.printfErr("%s v1.8.10 (nf_tables): no command specified\nTry `%s -h' or '%s --help' for more information.\n", name, name, name)
		return 2
	}
	f := c.firewall(family + table)
	missing := func() int {
		c.printfErr("%s: No chain/target/match by that name.\n", name)
		return 1
	}
	if chain != "" && action != "N" && !slices.Contains(f.chains, chain) {
		return missing()
	}
	in := func(rule, chain string) bool { return strings.HasPrefix(rule+" ", "-A "+chain+" ") }
	spec := func() string {
		var out []string
		module := false
		for i, arg := range rest {
			if arg == "-p" && i+1 < len(rest) {
				module = true
			}
			if (arg == "--dport" || arg == "--sport") && module && !slices.Contains(rest, "-m") {
				out = append(out, "-m", rest[slices.Index(rest, "-p")+1])
				module = false
			}
			if i > 0 && (rest[i-1] == "-s" || rest[i-1] == "-d") && !strings.Contains(arg, "/") {
				arg += map[bool]string{true: "/32", false: "/128"}[family == ""]
			}
			out = append(out, arg)
		}
		return strings.Join(append([]string{"-A", chain}, out...), " ")
	}
	chains := f.chains
	if chain != "" {
		chains = []string{chain}
	}
	switch action {
	case "F":
		f.rules = slices.DeleteFunc(f.rules, func(rule string) bool { return chain == "" || in(rule, chain) })
	case "P":
		if len(rest) != 1 || rest[0] != "ACCEPT" && rest[0] != "DROP" {
			c.printfErr("%s: Bad policy name. Run `dmesg' for more information.\n", name)
			return 1
		}
		f.policy[chain] = rest[0]
	case "N":
		if slices.Contains(f.chains, chain) {
			c.printfErr("%s: Chain already exists.\n", name)
			return 1
		}
		if len(f.chains) < 100 {
			f.chains = append(f.chains, chain)
		}
	case "X":
		f.chains = slices.DeleteFunc(f.chains, func(n string) bool { return f.policy[n] == "" && (chain == "" || chain == n) })
	case "Z":
	case "A", "I":
		position := 1
		if action == "I" && len(rest) > 0 {
			if n, err := strconv.Atoi(rest[0]); err == nil {
				position, rest = n, rest[1:]
			}
		}
		if at := slices.Index(rest, "-j"); at >= 0 && at+1 < len(rest) {
			target := rest[at+1]
			if !slices.Contains(f.chains, target) && !slices.Contains([]string{"ACCEPT", "DROP", "REJECT", "RETURN", "LOG", "MASQUERADE", "DNAT", "SNAT", "REDIRECT", "MARK", "TCPMSS", "NFLOG"}, target) {
				c.printfErr("%s v1.8.10 (nf_tables): Chain '%s' does not exist\nTry `%s -h' or '%s --help' for more information.\n", name, target, name, name)
				return 2
			}
		}
		if len(f.rules) >= 1000 {
			return 0
		}
		at := len(f.rules)
		if action == "I" {
			at = 0
			for i, rule := range f.rules {
				if in(rule, chain) {
					if position--; position <= 0 {
						at = i
						break
					}
					at = i + 1
				}
			}
		}
		f.rules = slices.Insert(f.rules, at, spec())
	case "D", "C":
		at := -1
		if n, err := strconv.Atoi(strings.Join(rest, " ")); err == nil {
			for i, rule := range f.rules {
				if in(rule, chain) {
					if n--; n == 0 {
						at = i
					}
				}
			}
			if at < 0 {
				c.printfErr("%s: Index of deletion too big.\n", name)
				return 1
			}
		} else {
			at = slices.Index(f.rules, spec())
		}
		if at < 0 {
			c.printfErr("%s: Bad rule (does a matching rule exist in that chain?).\n", name)
			return 1
		}
		if action == "D" {
			f.rules = slices.Delete(f.rules, at, at+1)
		}
	case "S":
		for _, chain := range chains {
			if policy := f.policy[chain]; policy != "" {
				c.printf("-P %s %s\n", chain, policy)
			} else {
				c.printf("-N %s\n", chain)
			}
		}
		for _, rule := range f.rules {
			if chain == "" || in(rule, chain) {
				c.printf("%s\n", rule)
			}
		}
	case "L":
		for i, chain := range chains {
			if i > 0 {
				c.printf("\n")
			}
			if policy := f.policy[chain]; policy == "" {
				c.printf("Chain %s (0 references)\n", chain)
			} else if verbose {
				c.printf("Chain %s (policy %s 0 packets, 0 bytes)\n", chain, policy)
			} else {
				c.printf("Chain %s (policy %s)\n", chain, policy)
			}
			prefix := ""
			if numbers {
				prefix = "num  "
			}
			if verbose {
				c.printf("%s pkts bytes target     prot opt in     out     source               destination         \n", prefix)
			} else {
				c.printf("%starget     prot opt source               destination         \n", prefix)
			}
			n := 0
			for _, rule := range f.rules {
				if !in(rule, chain) {
					continue
				}
				n++
				words := strings.Fields(rule)[2:]
				get := func(flag, otherwise string) string {
					if at := slices.Index(words, flag); at >= 0 && at+1 < len(words) {
						return words[at+1]
					}
					return otherwise
				}
				anywhere, protocol := "anywhere", get("-p", "all")
				if numeric {
					anywhere = "0.0.0.0/0"
					protocol = cmpOr(map[string]string{"tcp": "6", "udp": "17", "icmp": "1", "all": "0"}[protocol], protocol)
				}
				extra := ""
				if p := get("--dport", ""); p != "" {
					service := map[string]string{"22": "ssh", "80": "http", "443": "https", "23": "telnet", "21": "ftp", "25": "smtp"}[p]
					extra = get("-p", "tcp") + " dpt:" + map[bool]string{true: p, false: cmpOr(service, p)}[numeric]
				}
				if s := cmpOr(get("--state", ""), get("--ctstate", "")); s != "" {
					extra += map[bool]string{true: "state ", false: "ctstate "}[slices.Contains(words, "--state")] + s
				}
				if numbers {
					c.printf("%-4d ", n)
				}
				source, destination := strings.TrimSuffix(get("-s", anywhere), "/32"), strings.TrimSuffix(get("-d", anywhere), "/32")
				if verbose {
					c.printf("    0     0 %-10s %-4s --  %-6s %-6s  %-20s %-20s %s\n", get("-j", ""), protocol, get("-i", cmpOr(map[bool]string{true: "*"}[numeric], "any")), get("-o", cmpOr(map[bool]string{true: "*"}[numeric], "any")), source, destination, extra)
				} else {
					c.printf("%-10s %-4s --  %-20s %-20s %s\n", get("-j", ""), protocol, source, destination, extra)
				}
			}
		}
	}
	return 0
}

func ufw(c *call) int {
	args := slices.DeleteFunc(slices.Clone(c.args[1:]), func(a string) bool { return strings.HasPrefix(a, "-") })
	if len(args) == 0 {
		c.replay("ufw")
		return 1
	}
	if c.user.UID != 0 {
		c.printfErr("ERROR: You need to be root to run this script\n")
		return 1
	}
	config, _ := c.readRoot("/etc/ufw/ufw.conf")
	on := strings.Contains(config, "ENABLED=yes")
	turn := func(to string) {
		if c.fs.Create(vfs.Cred{}, "/etc/ufw/ufw.conf", 0o644, true) == nil {
			c.fs.Append(vfs.Cred{}, "/etc/ufw/ufw.conf", []byte(regexp.MustCompile(`ENABLED=\w+`).ReplaceAllString(config, "ENABLED="+to)), 0)
		}
	}
	switch args[0] {
	case "status":
		c.printf("Status: %s\n", map[bool]string{true: "active", false: "inactive"}[on])
	case "disable":
		turn("no")
		c.printf("Firewall stopped and disabled on system startup\n")
	case "enable":
		if c.tty != nil && !slices.Contains(c.args, "--force") {
			c.printf("Command may disrupt existing ssh connections. Proceed with operation (y|n)? ")
			line, _ := readLine(bufio.NewReader(c.in))
			if !strings.HasPrefix(strings.ToLower(line), "y") {
				c.printf("Aborted\n")
				return 0
			}
		}
		turn("yes")
		c.printf("Firewall is active and enabled on system startup\n")
	case "allow", "deny", "reject", "limit", "delete":
		if on {
			c.printf("Rule added\nRule added (v6)\n")
		} else {
			c.printf("Rules updated\nRules updated (v6)\n")
		}
	case "reload":
		c.printf("%s\n", map[bool]string{true: "Firewall reloaded", false: "Firewall not enabled (skipping reload)"}[on])
	default:
		c.printfErr("ERROR: Invalid syntax\n")
		c.replay("ufw --help")
		return 1
	}
	return 0
}

func nft(c *call) int {
	if c.user.UID != 0 {
		c.printfErr("Operation not permitted (you must be root)\n")
		return 1
	}
	if len(c.args) < 2 {
		c.replay("nft")
		return 1
	}
	c.state.mu.Lock()
	defer c.state.mu.Unlock()
	if strings.Join(c.args[1:], " ") == "flush ruleset" {
		c.state.firewall = nil
	}
	return 0
}

func getconf(c *call) int {
	args := c.args[1:]
	if len(args) == 0 {
		c.replay("getconf")
		return 2
	}
	values := map[string]string{"LONG_BIT": "64", "_NPROCESSORS_ONLN": itoa(cpus), "_NPROCESSORS_CONF": itoa(cpus), "PAGESIZE": "4096", "PAGE_SIZE": "4096", "GNU_LIBC_VERSION": "glibc 2.39", "ARG_MAX": "2097152", "OPEN_MAX": "1024", "CLK_TCK": "100",
		"NAME_MAX": "255", "PATH_MAX": "4096", "HOST_NAME_MAX": "64", "GNU_LIBPTHREAD_VERSION": "NPTL 2.39", "PATH": "/bin:/usr/bin", "CHILD_MAX": "31680", "_PHYS_PAGES": itoa(memTotal / 4), "INT_MAX": "2147483647", "UINT_MAX": "4294967295", "CHAR_BIT": "8", "LOGIN_NAME_MAX": "256", "PIPE_BUF": "4096", "LEVEL1_DCACHE_LINESIZE": "64"}
	if args[0] == "-a" {
		for _, name := range slices.Sorted(maps.Keys(values)) {
			c.printf("%-34s %s\n", name, values[name])
		}
		return 0
	}
	value, ok := values[args[0]]
	if !ok {
		c.printfErr("getconf: Unrecognized variable `%s'\n", args[0])
		return 2
	}
	c.printf("%s\n", value)
	return 0
}

func timedatectl(c *call) int {
	now := time.Now().UTC()
	c.printf("               Local time: %s\n           Universal time: %s\n                 RTC time: %s\n                Time zone: Etc/UTC (UTC, +0000)\nSystem clock synchronized: yes\n              NTP service: active\n          RTC in local TZ: no\n",
		now.Format("Mon 2006-01-02 15:04:05 UTC"), now.Format("Mon 2006-01-02 15:04:05 UTC"), now.Format("Mon 2006-01-02 15:04:05"))
	return 0
}

func loginctl(c *call) int {
	type login struct {
		number, uid, leader int
		user, tty           string
		since               time.Time
		processes           []process
	}
	var logins []*login
	for _, p := range c.processes() {
		if p.session == 0 {
			continue
		}
		i := slices.IndexFunc(logins, func(l *login) bool { return l.number == p.session })
		if i < 0 {
			i = len(logins)
			logins = append(logins, &login{number: p.session, leader: p.pid, since: p.started})
		}
		l := logins[i]
		l.processes = append(l.processes, p)
		if l.user = cmpOr(l.user, p.user); p.uid != 0 {
			l.user, l.uid = p.user, p.uid
		}
		l.tty = cmpOr(l.tty, p.tty)
	}
	slices.SortFunc(logins, func(a, b *login) int { return a.number - b.number })
	action, args := "list-sessions", []string{}
	for _, arg := range c.args[1:] {
		if !strings.HasPrefix(arg, "-") {
			args = append(args, arg)
		}
	}
	if len(args) > 0 {
		action, args = args[0], args[1:]
	}
	plural := func(n int, what string) string {
		return fmt.Sprintf("%d %s%s", n, what, map[bool]string{true: "s"}[n != 1])
	}
	// The one that is meant, of a session or user.
	find := func(name string) *login {
		for _, l := range logins {
			if itoa(l.number) == name || name == "" && l.number == c.number {
				return l
			}
		}
		return nil
	}
	name := strings.Join(args, " ")
	stamp := func(at time.Time) string {
		return at.UTC().Format("Mon 2006-01-02 15:04:05 UTC") + "; " + ago(time.Since(at))
	}
	remote := c.Client.Addr().Unmap().String()
	switch action {
	case "list-sessions":
		c.printf("SESSION  UID USER SEAT TTY   STATE  IDLE SINCE\n")
		for _, l := range logins {
			c.printf("%7d %4d %-4s -    %-5s active no   -\n", l.number, l.uid, l.user, cmpOr(l.tty, "-"))
		}
		c.printf("\n%s listed.\n", plural(len(logins), "sessions"))
	case "list-users":
		c.printf("UID USER LINGER STATE\n")
		seen := map[int]bool{}
		for _, l := range logins {
			if !seen[l.uid] {
				seen[l.uid] = true
				c.printf("%3d %-4s no     active\n", l.uid, l.user)
			}
		}
		c.printf("\n%s listed.\n", plural(len(seen), "users"))
	case "list-seats":
		c.printf("SEAT \nseat0\n\n1 seats listed.\n")
	case "session-status":
		l := find(name)
		if l == nil {
			c.printfErr("Failed to get session path: No session '%s' known\n", name)
			return 1
		}
		c.printf("%d - %s (%d)\n  Since: %s\n  State: active\n Leader: %d (sshd)\n", l.number, l.user, l.uid, stamp(l.since), l.leader)
		if l.tty != "" {
			c.printf("    TTY: %s\n", l.tty)
		}
		c.printf(" Remote: %s\nService: sshd\n   Type: tty\n  Class: user\n   Idle: no\n   Unit: session-%d.scope\n", remote, l.number)
		for i, p := range l.processes {
			c.printf("         %s%d %s\n", map[bool]string{true: "└─", false: "├─"}[i == len(l.processes)-1], p.pid, p.command)
		}
	case "user-status":
		var l *login
		for _, one := range logins {
			if one.user == name || itoa(one.uid) == name || name == "" && one.number == c.number {
				l = one
				break
			}
		}
		if l == nil {
			c.printfErr("Failed to look up user %s: No such process\n", name)
			return 1
		}
		var numbers []string
		for _, one := range logins {
			if one.uid == l.uid {
				numbers = append(numbers, map[bool]string{true: "*"}[one.number == c.number]+itoa(one.number))
			}
		}
		c.printf("%s (%d)\n   Since: %s\n   State: active\nSessions: %s\n  Linger: no\n    Unit: user-%d.slice\n", l.user, l.uid, stamp(l.since), strings.Join(numbers, " "), l.uid)
	case "show-session":
		l := find(name)
		if l == nil {
			c.printfErr("Failed to get path for session '%s': No session '%s' known\n", name, name)
			return 1
		}
		c.printf("Id=%d\nUser=%d\nName=%s\nTimestamp=%s\nTimestampMonotonic=%d\nVTNr=0\n", l.number, l.uid, l.user, l.since.UTC().Format("Mon 2006-01-02 15:04:05 UTC"), l.since.Sub(c.Host.boot).Microseconds())
		if l.tty != "" {
			c.printf("TTY=%s\n", l.tty)
		}
		c.printf("Remote=yes\nRemoteHost=%s\nService=sshd\nScope=session-%d.scope\nLeader=%d\nAudit=%d\nType=tty\nClass=user\nActive=yes\nState=active\nIdleHint=no\nIdleSinceHint=0\nIdleSinceHintMonotonic=0\nLockedHint=no\n", remote, l.number, l.leader, l.number)
	case "enable-linger", "disable-linger", "terminate-session", "kill-session", "terminate-user", "kill-user", "lock-session", "unlock-session", "activate", "lock-sessions", "unlock-sessions", "show-user", "seat-status", "show-seat", "attach", "flush-devices", "terminate-seat":
	default:
		c.printfErr("Unknown command verb %s.\n", action)
		return 1
	}
	return 0
}

func cpio(c *call) int {
	opts, files, ok := c.options("oitpdmuvH:0F:AE:", "create=o extract=i list=t pass-through=p make-directories=d preserve-modification-time=m unconditional=u verbose=v format=H quiet=q null=0 file=F")
	if !ok {
		return 2
	}
	in, out := c.in, c.out
	if opts.has('F') {
		if opts.has('o') {
			w, err := c.create(opts['F'], false)
			if err != nil {
				c.fail("Cannot open %s: %s", opts['F'], err)
				return 2
			}
			out = w
		} else {
			r, err := c.open(opts['F'])
			if err != nil {
				c.fail("Cannot open %s: %s", opts['F'], err)
				return 2
			}
			in = r
		}
	}
	total := int64(0)
	finish := func() {
		if !opts.has('q') {
			n := (total + 511) / 512
			c.printfErr("%d block%s\n", n, map[bool]string{true: "s"}[n != 1])
		}
	}
	switch {
	case opts.has('o'):
		status := 0
		entry := func(name string, info vfs.Info, data []byte) {
			header := fmt.Sprintf("070701%08X%08X%08X%08X%08X%08X%08X%08X%08X%08X%08X%08X%08X%s\x00", uint32(info.Inode), kindBits[info.Kind]|uint32(info.Perm), info.UID, info.GID, info.Links, uint32(info.ModTime.Unix()), len(data), info.Mount.Dev[0], info.Mount.Dev[1], 0, 0, len(name)+1, 0, name)
			header += strings.Repeat("\x00", -len(header)&3)
			io.WriteString(out, header)
			out.Write(data)
			io.WriteString(out, strings.Repeat("\x00", -len(data)&3))
			total += int64(len(header) + len(data) + -len(data)&3)
		}
		for name := range c.lines(c.in) {
			info, err := c.fs.Stat(c.cred(), c.abs(name), false)
			if err != nil {
				c.fail("%s: Cannot stat: %s", name, err)
				status = 2
				continue
			}
			var data []byte
			if info.Kind == vfs.Symlink {
				data = []byte(info.Target)
			} else if info.Kind == vfs.File {
				if r, err := c.fs.Open(c.cred(), c.abs(name)); err == nil {
					data, _ = io.ReadAll(io.LimitReader(r, maxText))
				}
			}
			if opts.has('v') {
				c.printfErr("%s\n", name)
			}
			entry(name, info, data)
		}
		entry("TRAILER!!!", vfs.Info{Links: 1, ModTime: time.Unix(0, 0)}, nil)
		io.WriteString(out, strings.Repeat("\x00", int(-total&511)))
		finish()
		return status
	case opts.has('i') || opts.has('t'):
		for c.alive() {
			header := make([]byte, 110)
			if n, err := io.ReadFull(in, header); err != nil {
				if n > 0 || total == 0 {
					c.fail("premature end of archive")
					return 2
				}
				break
			}
			if string(header[:5]) != "07070" {
				c.fail("premature end of archive")
				return 2
			}
			field := func(i int) int64 {
				n, _ := strconv.ParseUint(string(header[6+8*i:14+8*i]), 16, 32)
				return int64(n)
			}
			nameSize, size := field(11), field(6)
			if nameSize > 4096 || size > diskQuota {
				c.fail("premature end of archive")
				return 2
			}
			name := make([]byte, nameSize+(-(110+nameSize)&3))
			io.ReadFull(in, name)
			data := make([]byte, size+(-size&3))
			io.ReadFull(in, data)
			total += 110 + int64(len(name)+len(data))
			file := strings.TrimRight(string(name[:nameSize]), "\x00")
			if file == "TRAILER!!!" {
				break
			}
			if len(files) > 0 && !slices.ContainsFunc(files, func(p string) bool { ok, _ := path.Match(p, file); return ok }) {
				continue
			}
			if opts.has('t') {
				c.printf("%s\n", file)
				continue
			}
			if opts.has('v') {
				c.printfErr("%s\n", file)
			}
			if opts.has('d') {
				c.makeAll(path.Dir(c.abs(file)))
			}
			perm := uint16(field(1) & 0o7777)
			var err error
			switch field(1) & 0o170000 {
			case 0o040000:
				if err = c.fs.Mkdir(c.cred(), c.abs(file), perm); err == vfs.ErrExist {
					err = nil
				}
			case 0o120000:
				err = c.fs.Symlink(c.cred(), string(data[:size]), c.abs(file))
			default:
				if err = c.fs.Create(c.cred(), c.abs(file), perm, true); err == nil {
					err = c.fs.Append(c.cred(), c.abs(file), data[:size], 0)
				}
			}
			if err != nil {
				c.fail("%s: Cannot open: %s", file, err)
			}
		}
		finish()
		return 0
	}
	if opts.has('p') && len(files) == 1 {
		for name := range c.lines(c.in) {
			info, err := c.fs.Stat(c.cred(), c.abs(name), false)
			if err != nil {
				c.fail("%s: Cannot stat: %s", name, err)
				continue
			}
			to := strings.TrimSuffix(files[0], "/") + "/" + strings.TrimPrefix(name, "/")
			if opts.has('d') {
				c.makeAll(path.Dir(c.abs(to)))
			}
			if opts.has('v') {
				c.printfErr("%s\n", to)
			}
			if info.Kind == vfs.Dir {
				c.fs.Mkdir(c.cred(), c.abs(to), info.Perm)
				continue
			}
			(&copying{c: c, keepLinks: true, keep: true}).copy(name, to, info, 0)
			total += info.Size
		}
		finish()
		return 0
	}
	c.fail("You must specify one of -oipt options.\nTry 'cpio --help' or 'cpio --usage' for more information.")
	return 2
}

func getcap(c *call) int {
	for _, name := range c.args[1:] {
		if strings.HasPrefix(name, "-") {
			continue
		}
		c.walk(name, func(name string, _ vfs.Info, _ int) bool {
			c.state.mu.Lock()
			caps, set := c.state.capabilities[c.abs(name)]
			c.state.mu.Unlock()
			if set {
				if caps != "" {
					c.printf("%s %s\n", name, caps)
				}
				return true
			}
			switch c.abs(name) {
			case "/usr/bin/ping":
				c.printf("%s cap_net_raw=ep\n", name)
			case "/usr/bin/mtr-packet":
				c.printf("%s cap_net_raw=ep\n", name)
			case "/usr/lib/x86_64-linux-gnu/gstreamer1.0/gstreamer-1.0/gst-ptp-helper":
				c.printf("%s cap_net_bind_service,cap_net_admin,cap_sys_nice=ep\n", name)
			}
			return true
		})
	}
	return 0
}

func mesg(c *call) int {
	if c.tty == nil {
		return 2
	}
	if len(c.args) == 1 {
		c.printf("is n\n")
		return 1
	}
	return 0
}

func chage(c *call) int {
	opts, args, ok := c.options("d:E:I:lm:M:W:iR:", "list=l")
	if !ok || len(args) != 1 {
		c.replay("chage")
		return 2
	}
	u, found := c.findUser(args[0])
	if !found {
		c.printfErr("chage: user '%s' does not exist in /etc/passwd\n", args[0])
		return 1
	}
	if c.user.UID != 0 && (!opts.has('l') || u.UID != c.user.UID) {
		c.printfErr("chage: Permission denied.\n")
		return 1
	}
	if opts.has('l') {
		day := c.Host.install
		text, _ := c.readRoot("/etc/shadow")
		for line := range strings.Lines(text) {
			if f := strings.Split(line, ":"); f[0] == u.Name && len(f) > 2 {
				if n, err := strconv.Atoi(f[2]); err == nil {
					day = time.Unix(int64(n)*86400, 0)
				}
			}
		}
		c.printf("Last password change\t\t\t\t\t: %s\nPassword expires\t\t\t\t\t: never\nPassword inactive\t\t\t\t\t: never\nAccount expires\t\t\t\t\t\t: never\nMinimum number of days between password change\t\t: 0\nMaximum number of days between password change\t\t: 99999\nNumber of days of warning before password expires\t: 7\n", day.UTC().Format("Jan 02, 2006"))
	}
	return 0
}

func ipcs(c *call) int {
	c.printf("\n------ Message Queues --------\nkey        msqid      owner      perms      used-bytes   messages    \n\n------ Shared Memory Segments --------\nkey        shmid      owner      perms      bytes      nattch     status      \n\n------ Semaphore Arrays --------\nkey        semid      owner      perms      nsems     \n\n")
	return 0
}

func cloudInit(c *call) int {
	if len(c.args) > 1 && c.args[1] == "status" {
		c.printf("status: done\n")
		return 0
	}
	c.replay("cloud-init")
	return 2
}

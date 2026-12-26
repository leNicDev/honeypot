package shell

import (
	"fmt"
	"path"
	"slices"
	"strconv"
	"strings"
	"time"

	"honeypot/internal/vfs"
)

// What attackers mount, besides what the image comes with.

type mounted struct {
	source, at, kind string
	flags            []string // besides rw or ro
	readOnly         bool
	more             string // options of the filesystem itself, with a comma before each
	dev              [2]int
	root             string // which part of the filesystem this is
	size, inodes     int64  // of a tmpfs, the size in KiB
}

func (m mounted) options() string {
	mode := "rw"
	if m.readOnly {
		mode = "ro"
	}
	return strings.Join(append([]string{mode}, m.flags...), ",")
}

func (m mounted) line() string {
	escape := strings.NewReplacer(" ", `\040`, "\t", `\011`, "\n", `\012`, `\`, `\134`).Replace
	return escape(m.source) + " " + escape(m.at) + " " + m.kind + " " + m.options() + m.more + " 0 0\n"
}

// attached returns what is mounted now besides the image's own filesystems.
func (s *machine) attached() []mounted {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.mounts = slices.DeleteFunc(s.mounts, func(m mounted) bool { return !s.fs.Attached(m.at) }) // as its directory is gone
	return slices.Clone(s.mounts)
}

// mountsOf is /proc/mounts on a filesystem.
func mountsOf(fs *vfs.FS) string {
	text := mounts
	if s, ok := fs.Owner.(*machine); ok {
		for _, m := range s.attached() {
			text += m.line()
		}
	}
	return text
}

// mountInfo is the same in the format of /proc/PID/mountinfo.
func mountInfo(fs *vfs.FS) string {
	var b strings.Builder
	minors := map[string]string{"/sys": "0:22", "/proc": "0:23", "/dev": "0:5", "/dev/pts": "0:24", "/run": "0:25", "/": "253:1", "/boot/efi": "253:15", "/dev/shm": "0:27", "/run/lock": "0:28"}
	i := 24
	for line := range strings.Lines(mounts) {
		f := strings.Fields(line)
		parent := 1
		for prefix, id := range map[string]int{"/sys/": 24, "/proc/": 25, "/dev/": 26, "/run/": 28, "/boot/": 29} {
			if strings.HasPrefix(f[1], prefix) {
				parent = id
			}
		}
		if parent == 1 && f[1] != "/" {
			parent = 29
		}
		device := minors[f[1]]
		if device == "" {
			device = "0:" + itoa(i)
		}
		own, super, _ := strings.Cut(f[3], ",relatime")
		if strings.HasSuffix(f[3], "inode64") || super != "" {
			super = "rw" + super
		} else {
			super = "rw"
		}
		fmt.Fprintf(&b, "%d %d %s / %s %s,relatime shared:%d - %s %s %s\n", i, parent, device, f[1], own, i-23, f[2], f[0], super)
		i++
	}
	if s, ok := fs.Owner.(*machine); ok {
		for n, m := range s.attached() {
			mode, _, _ := strings.Cut(m.options(), ",")
			fmt.Fprintf(&b, "%d 29 %d:%d %s %s %s shared:%d - %s %s %s%s\n", 290+53*n, m.dev[0], m.dev[1], m.root, m.at, m.options(), 153+n*7, m.kind, m.source, mode, m.more)
		}
	}
	return b.String()
}

// mountOf returns the line of the table for the filesystem that a file is on.
func (c *call) mountOf(name string) []string {
	real, err := c.fs.RealPath(c.cred(), name)
	if err != nil {
		return nil
	}
	var best []string
	for line := range strings.Lines(mountsOf(c.fs)) {
		if f := strings.Fields(line); (real == f[1] || strings.HasPrefix(real, strings.TrimSuffix(f[1], "/")+"/")) && (best == nil || len(f[1]) >= len(best[1])) {
			best = f
		}
	}
	return best
}

// knownKinds are the filesystems of the kernel, and whether they are on a
// device.
var knownKinds = map[string]bool{"tmpfs": false, "proc": false, "sysfs": false, "ramfs": false, "devtmpfs": false, "cgroup2": false, "devpts": false, "debugfs": false, "tracefs": false, "securityfs": false,
	"bpf": false, "mqueue": false, "hugetlbfs": false, "overlay": false, "configfs": false, "fusectl": false, "pstore": false, "efivarfs": false,
	"ext2": true, "ext3": true, "ext4": true, "vfat": true, "xfs": true, "btrfs": true, "squashfs": true, "iso9660": true, "udf": true, "ntfs3": true}

const mountHint = "       dmesg(1) may have more information after failed mount system call.\n"

func mount(c *call) int {
	opts, rest, ok := c.options("aBcfFilL:mMnN:o:O:rRsST:t:U:vwV", "all=a bind=B rbind=R move=M no-canonicalize=c fake=f fork=F fstab=T internal-only=i show-labels=l mkdir=m no-mtab=n options=o test-opts=O options-mode= options-source= read-only=r types=t source= target= verbose=v rw=w read-write=w label=L uuid=U make-shared=S make-slave=S make-private=S make-unbindable=S make-rshared=S make-rslave=S make-rprivate=S make-runbindable=S namespace=N onlyonce=n")
	if !ok {
		return 1
	}
	kind := opts['t']
	if opts.has('V') {
		c.replay("mount --version")
		return 0
	}
	if len(rest) == 0 && !opts.has('a') {
		if opts.has('o') || opts.has('B') {
			return c.misuse("bad usage")
		}
		for line := range strings.Lines(mountsOf(c.fs)) {
			if f := strings.Fields(line); len(f) > 3 && (kind == "" || slices.Contains(strings.Split(kind, ","), f[2])) {
				c.printf("%s on %s type %s (%s)\n", f[0], f[1], f[2], f[3])
			}
		}
		return 0
	}
	if opts.has('a') || opts.has('f') {
		return 0
	}
	if len(rest) > 2 {
		return c.misuse("bad usage")
	}
	var options []string
	for i, arg := range c.args { // each -o counts
		if (arg == "-o" || arg == "--options") && i+1 < len(c.args) {
			options = append(options, strings.Split(c.args[i+1], ",")...)
		}
	}
	if len(options) == 0 && opts['o'] != "" {
		options = strings.Split(opts['o'], ",")
	}
	if opts.has('r') {
		options = append(options, "ro")
	}
	target := rest[len(rest)-1]
	at := c.abs(target)
	fail := func(format string, args ...any) int {
		c.printfErr("mount: %s: %s\n"+mountHint, target, fmt.Sprintf(format, args...))
		return 32
	}
	remount := slices.Contains(options, "remount")
	if len(rest) == 1 && !remount && !opts.has('S') {
		if real, err := c.fs.RealPath(c.cred(), at); err == nil && (real == "/" || real == "/boot/efi") && c.user.UID == 0 {
			source := strings.Fields(mounts[strings.Index(mounts, "/dev/vda"+map[bool]string{true: "1 ", false: "15 "}[real == "/"]):])[0]
			return fail("%s already mounted on %s.", source, real)
		}
		c.printfErr("mount: %s: can't find in /etc/fstab.\n", target)
		return 1
	}
	if c.user.UID != 0 {
		return fail("must be superuser to use mount.")
	}
	if real, err := c.fs.RealPath(c.cred(), at); err == nil {
		at = real
	}
	m := mounted{at: at, kind: kind, root: "/"}
	change := func(option string, set bool) {
		m.flags = slices.DeleteFunc(m.flags, func(s string) bool { return s == option })
		if set {
			m.flags = append(m.flags, option)
		}
	}
	atime := "relatime"
	perm, uid, gid := uint16(0o1777), 0, 0
	apply := func() bool {
		for _, option := range options {
			name, value, _ := strings.Cut(option, "=")
			number, err := strconv.Atoi(value)
			switch name {
			case "", "defaults", "remount", "bind", "rbind", "auto", "noauto", "user", "users", "nouser", "nofail", "async", "loop", "private", "shared", "slave", "rprivate", "rshared", "rslave", "_netdev", "silent", "move":
			case "rw", "ro":
				m.readOnly = name == "ro"
			case "sync", "dirsync", "nosuid", "nodev", "noexec", "nodiratime", "lazytime", "nosymfollow":
				change(name, true)
			case "suid", "dev", "exec":
				change("no"+name, false)
			case "noatime", "relatime":
				atime = name
			case "strictatime", "atime":
				atime = ""
			case "size", "nr_blocks", "nr_inodes", "mode", "uid", "gid":
				if kind != "tmpfs" && kind != "devpts" && kind != "vfat" && !remount {
					return false
				}
				switch name {
				case "size", "nr_blocks":
					if percent, ok := strings.CutSuffix(value, "%"); ok {
						number, err := strconv.Atoi(percent)
						if err != nil {
							return false
						}
						m.size = memTotal * int64(number) / 100 &^ 3
						continue
					}
					if n, ok := mountSize(value); !ok {
						return false
					} else if name == "nr_blocks" {
						m.size = n * 4
					} else {
						m.size = (n + 4095) / 4096 * 4
					}
				case "nr_inodes":
					n, ok := mountSize(value)
					if !ok {
						return false
					}
					m.inodes = n
				case "mode":
					n, err := strconv.ParseUint(value, 8, 16)
					if err != nil {
						return false
					}
					perm = uint16(n)
					if n&0o7777 != 0o1777 {
						m.more += ",mode=" + strconv.FormatUint(n&0o7777, 8)
					}
				default:
					if err != nil {
						return false
					}
					if name == "uid" {
						uid = number
					} else {
						gid = number
					}
					if number != 0 {
						m.more += "," + name + "=" + value
					}
				}
			case "inode64", "huge", "hidepid", "newinstance", "ptmxmode", "lowerdir", "upperdir", "workdir", "umask", "fmask", "dmask", "errors", "discard", "nodiscard", "commit", "barrier", "noload", "data", "nsdelegate", "swap":
				if name != "inode64" {
					m.more += "," + option
				}
			default:
				return false
			}
		}
		change("noatime", atime == "noatime")
		change("relatime", atime == "relatime")
		order := []string{"sync", "dirsync", "lazytime", "nosuid", "nodev", "noexec", "noatime", "nodiratime", "relatime", "nosymfollow"}
		slices.SortStableFunc(m.flags, func(a, b string) int { return slices.Index(order, a) - slices.Index(order, b) })
		limits := ""
		if m.size > 0 {
			limits += ",size=" + strconv.FormatInt(m.size, 10) + "k"
		}
		if m.inodes > 0 {
			limits += ",nr_inodes=" + strconv.FormatInt(m.inodes, 10)
		}
		m.more = limits + m.more
		return true
	}
	flags := func(to *vfs.Mount) {
		to.ReadOnly, to.NoExec = m.readOnly, slices.Contains(m.flags, "noexec")
		if m.size > 0 {
			to.Size = m.size * 1024
		}
	}
	bad := func(source string) int {
		return fail("wrong fs type, bad option, bad superblock on %s, missing codepage or helper program, or other error.", source)
	}

	if remount {
		line := c.mountOf(at)
		if line == nil || line[1] != at {
			return fail("mount point not mounted or bad option.")
		}
		c.machine.mu.Lock()
		defer c.machine.mu.Unlock()
		for i := range slices.Backward(c.mounts) {
			if c.mounts[i].at != at {
				continue
			}
			before := c.mounts[i]
			if m = before; m.kind == "tmpfs" {
				m.more = strings.TrimPrefix(m.more, ",size="+strconv.FormatInt(m.size, 10)+"k")
				m.more = strings.TrimPrefix(m.more, ",nr_inodes="+strconv.FormatInt(m.inodes, 10))
			}
			m.flags = slices.Clone(m.flags)
			if !apply() {
				return bad(m.source)
			}
			c.mounts[i] = m
			c.fs.Remount(at, flags)
			break
		}
		return 0
	}
	info, err := c.fs.Stat(c.cred(), at, true)
	if opts.has('m') && err == vfs.ErrNotExist {
		c.mkdirAll(at)
		info, err = c.fs.Stat(c.cred(), at, true)
	}
	if err != nil {
		return fail("mount point does not exist.")
	}
	if opts.has('S') && len(rest) == 1 { // how it spreads makes no difference here
		if line := c.mountOf(at); line == nil || line[1] != at {
			return bad("none")
		}
		return 0
	}
	source := rest[0]
	bind := opts.has('B') || opts.has('R') || slices.Contains(options, "bind") || slices.Contains(options, "rbind")
	if device, ok := map[string]string{"LABEL=cloudimg-rootfs": "/dev/vda1", "LABEL=UEFI": "/dev/vda15", "UUID=" + c.Host.uuid("disk"): "/dev/vda1", "UUID=" + c.Host.efiID(): "/dev/vda15"}[source]; ok {
		source = device
	}
	from, fromErr := c.fs.Stat(c.cred(), c.abs(source), true)
	switch onDevice, known := knownKinds[kind]; {
	case bind:
		switch {
		case fromErr != nil:
			return fail("special device %s does not exist.", source)
		case info.Kind != vfs.Dir && from.Kind == vfs.Dir, info.Kind == vfs.Dir && from.Kind != vfs.Dir:
			return fail("mount point is not a directory.")
		}
		line := c.mountOf(c.abs(source))
		if line == nil {
			return bad(source)
		}
		m.source, m.kind, m.dev = line[0], line[2], from.Mount.Dev
		real, _ := c.fs.RealPath(c.cred(), c.abs(source))
		m.root = cmpOr(strings.TrimPrefix(real, strings.TrimSuffix(line[1], "/")), "/")
		if source == at && from.Kind != vfs.Dir {
			return 0
		}
		list := strings.Split(line[3], ",")
		m.readOnly = list[0] == "ro"
		for _, option := range list[1:] {
			switch name, _, _ := strings.Cut(option, "="); name {
			case "nosuid", "nodev", "noexec", "relatime", "noatime", "nodiratime":
				m.flags = append(m.flags, option)
			default:
				m.more += "," + option
			}
		}
		for _, other := range c.attached() {
			if other.at == line[1] {
				m.size, m.inodes = other.size, other.inodes
				m.more = strings.TrimPrefix(m.more, ",size="+strconv.FormatInt(m.size, 10)+"k")
				m.more = strings.TrimPrefix(m.more, ",nr_inodes="+strconv.FormatInt(m.inodes, 10))
			}
		}
		if !slices.Contains(options, "ro") {
			options = slices.DeleteFunc(options, func(string) bool { return true })
		}
		more := m.more
		if !apply() {
			return bad(source)
		}
		m.more = cmpOr(m.more, more)
		mount := from.Mount
		flags(&mount)
		if from.Kind == vfs.Dir {
			err = c.fs.Attach(at, c.abs(source), mount, 0, 0, 0)
		} else {
			err = c.fs.Attach(at, c.abs(source), vfs.Mount{}, 0, 0, 0)
		}
		if err != nil {
			return bad(source)
		}
	case opts.has('M'):
		if !c.fs.Attached(c.abs(source)) {
			return bad(source)
		}
		var moved mounted
		for _, other := range c.attached() {
			if other.at == c.abs(source) {
				moved = other
			}
		}
		if err := c.fs.Attach(at, moved.at, from.Mount, 0, 0, 0); err != nil {
			return bad(source)
		}
		c.unmount(moved.at)
		moved.at, m = at, moved
		m.at = at
	case info.Kind != vfs.Dir:
		return fail("mount point is not a directory.")
	case kind == "nfs", kind == "nfs4", kind == "cifs", kind == "smb3", kind == "glusterfs", kind == "ceph":
		return fail("bad option; for several filesystems (e.g. nfs, cifs) you might need a /sbin/mount.<type> helper program.")
	case kind == "" && strings.Contains(source, ":/") && fromErr != nil:
		return fail("bad option; for several filesystems (e.g. nfs, cifs) you might need a /sbin/mount.<type> helper program.")
	case kind != "" && !known && kind != "auto":
		return fail("unknown filesystem type '%s'.", kind)
	case kind == "" || kind == "auto" || onDevice:
		switch {
		case fromErr != nil:
			return fail("special device %s does not exist.", source)
		case from.Kind == vfs.BlockDevice && from.Rdev == [2]int{253, 1}:
			m.kind, m.dev, m.source = "ext4", [2]int{253, 1}, "/dev/vda1"
			m.flags = nil
			if !apply() {
				return bad(source)
			}
			m.more = ",discard,errors=remount-ro,commit=30"
			mount := vfs.Mount{Dev: m.dev}
			flags(&mount)
			if err := c.fs.Attach(at, "/", mount, 0, 0, 0); err != nil {
				return bad(source)
			}
		case from.Kind == vfs.BlockDevice:
			return bad(source)
		case from.Kind == vfs.Dir || from.Kind.Special():
			return fail("%s is not a block device.", source)
		default:
			start := make([]byte, 1082)
			if r, err := c.fs.Open(c.cred(), c.abs(source)); err == nil {
				_, _ = r.ReadAt(start, 0)
			}
			if string(start[1080:]) != "\x53\xef" {
				return bad(c.loopDevice())
			}
			m.source, m.kind, m.dev = c.loopDevice(), "ext4", [2]int{7, len(c.attached())}
			if !apply() {
				return bad(m.source)
			}
			m.size, m.more = loopSize(from.Size/1024), ""
			mount := vfs.Mount{Dev: m.dev}
			flags(&mount)
			if err := c.fs.Attach(at, "", mount, 0o755, 0, 0); err != nil {
				return bad(source)
			}
			c.fs.Put(at+"/lost+found", vfs.Info{Kind: vfs.Dir, Perm: 0o700, Size: 16384, ModTime: time.Now()}, "")
		}
	default:
		m.source, m.dev = source, [2]int{0, c.machine.nextDevice()}
		if !apply() {
			return bad(source)
		}
		mount := vfs.Mount{Kind: vfs.Memory, Dev: m.dev}
		origin := ""
		switch kind {
		case "tmpfs":
			m.more += ",inode64"
		case "ramfs":
			perm = 0o755
		case "overlay":
			perm = 0o755
			lower := ""
			for _, option := range options {
				if value, ok := strings.CutPrefix(option, "lowerdir="); ok {
					lower, _, _ = strings.Cut(value, ":")
				}
			}
			if origin = c.abs(lower); lower == "" || !c.exists(lower) {
				return bad(source)
			}
			mount.Kind = vfs.Disk
		default:
			origin = map[string]string{"proc": "/proc", "sysfs": "/sys", "devtmpfs": "/dev", "devpts": "/dev/pts", "cgroup2": "/sys/fs/cgroup"}[kind]
			if perm = 0o755; origin != "" {
				if other, err := c.fs.Stat(vfs.Cred{}, origin, true); err == nil {
					mount.Kind = other.Mount.Kind
				}
			}
			if kind == "devtmpfs" {
				m.more = ",size=4029224k,nr_inodes=1007306,mode=755,inode64"
			}
		}
		flags(&mount)
		if err := c.fs.Attach(at, origin, mount, perm, uid, gid); err != nil {
			return bad(source)
		}
	}
	c.machine.mu.Lock()
	c.mounts = append(c.mounts, m)
	c.machine.mu.Unlock()
	if opts.has('v') {
		if bind {
			c.printf("mount: %s bound on %s.\n", source, target)
		} else {
			c.printf("mount: %s mounted on %s.\n", m.source, target)
		}
	}
	return 0
}

// loopSize is how much of an image with ext4 can hold files, in KiB.
func loopSize(kib int64) int64 {
	blocks := kib / 4
	return kib - min(max(blocks/64, 1024), 16384)*4 - blocks/4 - 16
}

// mountSize understands sizes in mount options, such as 10m.
func mountSize(text string) (int64, bool) {
	unit := int64(1)
	if n := len(text); n > 1 {
		if at := strings.IndexByte("kmgt", text[n-1]|0x20); at >= 0 {
			text, unit = text[:n-1], 1<<(10*(at+1))
		}
	}
	n, err := strconv.ParseInt(text, 10, 64)
	return n * unit, err == nil && n >= 0 && n < 1<<40
}

// mkdirAll makes a directory and those above it.
func (c *call) mkdirAll(dir string) {
	if dir != "/" && !c.exists(dir) {
		c.mkdirAll(path.Dir(dir))
		_ = c.fs.Mkdir(c.cred(), dir, 0o755)
	}
}

// loopDevice is the next free one.
func (c *call) loopDevice() string {
	n := 0
	for _, m := range c.attached() {
		if m.dev[0] == 7 {
			n++
		}
	}
	return "/dev/loop" + itoa(n)
}

// nextDevice returns the number of the next filesystem without a device.
func (s *machine) nextDevice() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.devices++
	return 45 + s.devices
}

// unmount removes what was mounted last at a directory.
func (s *machine) unmount(at string) {
	if !s.fs.Detach(at) {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for i := range slices.Backward(s.mounts) {
		if s.mounts[i].at == at {
			s.mounts = slices.Delete(s.mounts, i, i+1)
			return
		}
	}
}

func umount(c *call) int {
	opts, args, ok := c.options("acdfilnN:O:qrRt:vV", "lazy=l force=f recursive=R all=a all-targets=A detach-loop=d fake=F internal-only=i no-canonicalize=c no-mtab=n types=t verbose=v quiet=q read-only=r")
	if !ok {
		return 1
	}
	if opts.has('V') {
		c.printf("umount from util-linux 2.39.3 (libmount 2.39.3: selinux, smack, btrfs, verity, namespaces, idmapping, statx, assert, debug)\n")
		return 0
	}
	if opts.has('a') {
		if c.user.UID != 0 {
			return 0
		}
		for _, m := range slices.Backward(c.attached()) {
			if opts['t'] == "" || opts['t'] == m.kind {
				c.unmount(m.at)
			}
		}
		return 0
	}
	if len(args) == 0 {
		return c.misuse("bad usage")
	}
	failed := 0
	for _, name := range args {
		list := c.attached()
		at := c.abs(name)
		if real, err := c.fs.RealPath(c.cred(), at); err == nil {
			at = real
		}
		complain := func(text string) {
			failed++
			if !opts.has('q') || text != "not mounted" {
				c.printfErr("umount: %s: %s.\n", name, text)
			}
		}
		index, inside := -1, false
		for i, m := range list {
			if m.at == at || m.source == name || m.dev[0] == 7 && m.source == at {
				index = i
			}
		}
		if index >= 0 {
			at = list[index].at
			for _, m := range list {
				inside = inside || strings.HasPrefix(m.at, at+"/")
			}
		}
		_, err := c.fs.Stat(c.cred(), at, true)
		own := slices.ContainsFunc(strings.Split(mounts, "\n"), func(line string) bool {
			f := strings.Fields(line)
			return len(f) > 1 && (f[1] == at || f[0] == name)
		})
		switch {
		case index < 0 && err != nil && !own:
			complain("no mount point specified")
		case index < 0 && !own:
			complain("not mounted")
		case c.user.UID != 0:
			complain("must be superuser to unmount")
		case index < 0:
			complain("target is busy")
		case opts.has('l'), opts.has('R'):
			for _, m := range slices.Backward(list) {
				if strings.HasPrefix(m.at, at+"/") {
					c.unmount(m.at)
				}
			}
			c.unmount(at)
		case inside || c.busy(at):
			complain("target is busy")
		default:
			c.unmount(at)
			if opts.has('v') {
				c.printf("umount: %s unmounted\n", name)
			}
		}
	}
	switch {
	case failed == 0:
		return 0
	case len(args) == 1:
		return 32
	case failed == len(args):
		return 64
	}
	return 64
}

// busy reports whether a process has its working directory or an open file
// below a directory.
func (c *call) busy(dir string) bool {
	below := func(name string) bool { return name == dir || strings.HasPrefix(name, dir+"/") }
	if below(c.cwd) {
		return true
	}
	return slices.ContainsFunc(c.processes(), func(p process) bool {
		if p.pid != c.self && below(p.cwd) || below(p.file) {
			return true
		}
		for _, end := range p.fds {
			if below(end.target) {
				return true
			}
		}
		return false
	})
}

// visible returns the processes that ps and the like can see: hiding one by
// mounting something over its directory in /proc works.
func (c *call) visible() []process {
	list := c.processes()
	for _, m := range c.attached() {
		if pid, err := strconv.Atoi(strings.TrimPrefix(m.at, "/proc/")); err == nil {
			list = slices.DeleteFunc(slices.Clone(list), func(p process) bool { return p.pid == pid && !c.exists(m.at+"/stat") })
		}
	}
	return list
}

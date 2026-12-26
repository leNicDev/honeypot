package shell

import (
	"bytes"
	"crypto/sha512"
	"encoding/binary"
	"fmt"
	"io"
	"maps"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"honeypot/internal/vfs"
)

// The machine the honeypot pretends to be: a small Ubuntu 24.04 cloud server.
// Its files come from the image, see image.go.
const (
	kernel        = "6.8.0-155-generic"
	kernelVersion = "#155-Ubuntu SMP PREEMPT_DYNAMIC Wed Dec  2 09:58:41 UTC 2026"
	kernelBuild   = "(buildd@lcy02-amd64-080) (x86_64-linux-gnu-gcc-13 (Ubuntu 13.3.0-6ubuntu2~24.04) 13.3.0, GNU ld (GNU Binutils for Ubuntu) 2.42)"
	kernelArgs    = "BOOT_IMAGE=/vmlinuz-" + kernel + " root=LABEL=cloudimg-rootfs ro console=tty1 console=ttyS0"
	release       = "24.04.5"
	cpuModel      = "Intel(R) Xeon(R) CPU E5-2680 v4 @ 2.40GHz"
	cpus          = 4
	memTotal      = 8131476    // KiB
	diskTotal     = 80_000_000 // KiB
	timeZone      = "Etc/UTC"
)

// User is an account on the fake host.
type User struct {
	Name     string
	UID, GID int
	Gecos    string
	Home     string
	Shell    string
}

// Host is the fake machine. It is shared by all sessions and never changes
// after NewHost and PutFile.
type Host struct {
	Hostname string
	secret   [32]byte
	diskUsed int64      // by what the image has, in KiB
	PublicIP netip.Addr // told to clients of "what is my IP" services; may be unset
	image    *vfs.FS
	base     *baseImage
	boot     time.Time
	install  time.Time
	bootID   string
	pids     atomic.Int32
	sessions atomic.Int32      // logins so far
	accounts map[string]string // logins that succeed, user to password
	shadow   map[string]string // the original password hashes
	users    []User

	files    *vfs.Pool // the memory for the files of all attackers
	maxFiles int64
	guard    memoryGuard

	mu       sync.Mutex
	machines map[netip.Addr]*machine // by attacker
}

// NewHost prepares a host with the given login names besides those of Ubuntu.
func NewHost(hostname string, installation Installation, accounts map[string]string) *Host {
	contentSecret.CompareAndSwap(nil, &installation.Secret)
	h := &Host{
		Hostname: hostname,
		secret:   installation.Secret,
		accounts: accounts,
		shadow:   map[string]string{},
		machines: map[netip.Addr]*machine{},
	}
	h.diskUsed = 11_600_000 + h.share("disk used", 900_000)
	// The installation does not change, so that restarts do not change the
	// machine's age. No machine is older than the packages in the image.
	age := time.Duration(h.share("age", int64(30*time.Hour)))
	h.install = time.Date(2026, 12, 17, 9, 14, 22, 0, time.UTC).Add(age)
	if set := installation.Created.Add(-3*24*time.Hour - time.Duration(h.share("set up", int64(25*24*time.Hour)))); set.After(h.install) {
		h.install = set.UTC()
	}
	if newest := time.Now().Add(-3 * 24 * time.Hour); h.install.After(newest) {
		h.install = newest
	}
	// It reboots every 97 days, whenever the sensor itself is restarted.
	const cycle = 97 * 24 * time.Hour
	h.boot = h.install.Add(max(0, (time.Since(h.install)-3*24*time.Hour)/cycle)*cycle + 41*time.Second)
	h.bootID = h.uuid("boot" + h.boot.String())
	h.pids.Store(int32(18000 + age/time.Minute%4000))
	h.sessions.Store(int32(2 + age/time.Hour%9))
	h.LimitFiles(1 << 30)
	h.buildImage()
	return h
}

// PutFile adds a file to the image. It must not be called once there are
// sessions.
func (h *Host) PutFile(path string, perm uint16, data string) {
	h.image.Put(path, vfs.Info{Perm: perm, ModTime: h.install}, data)
}

func (h *Host) user(name string) User {
	for _, u := range h.users {
		if u.Name == name {
			return u
		}
	}
	return h.users[0]
}

func (h *Host) nextPID() int {
	return 1000 + int(h.pids.Add(int32(1+randomInt(3))))%60000
}

func (h *Host) uptime() time.Duration { return time.Since(h.boot) }

// noise returns a number from 0 to 1 that stays the same for a period.
func (h *Host) noise(name string, period time.Duration) float64 {
	sum := h.keyed(fmt.Sprintf("%s %d", name, time.Now().UnixNano()/int64(period)))
	return float64(binary.BigEndian.Uint32(sum[:])) / (1 << 32)
}

// load returns the load averages of a server that does little.
func (h *Host) load() [3]float64 {
	short := h.noise("load1", 20*time.Second)
	long := h.noise("load5", 3*time.Minute)
	return [3]float64{0.22 * short * short, 0.02 + 0.09*long, 0.01 + 0.05*h.noise("load15", 11*time.Minute)}
}

// memory is what /proc/meminfo and free show, in KiB.
type memory struct{ free, available, buffers, cached, reclaimable int64 }

func (h *Host) memory() memory {
	drift := int64(h.noise("memory", 4*time.Second)*9000) + int64(h.noise("cache", 10*time.Minute)*60000) + h.share("memory", 300_000)
	return memory{
		free: 4_712_080 - drift, available: 7_290_312 - drift/2, buffers: 148_716 + drift/16, cached: 2_343_268 + drift/2,
		reclaimable: 214_880 + drift/32,
	}
}

func (m memory) used() int64  { return memTotal - m.available }
func (m memory) cache() int64 { return m.buffers + m.cached + m.reclaimable }

type process struct {
	pid, ppid int
	user      string
	vsz, rss  int
	stat      string
	command   string

	file    string // the program, unless command starts with it
	unit    string // its systemd unit
	tty     string // such as "pts/0"
	started time.Time
	cpu     time.Duration
	session int // number of the login session it belongs to
	args    []string
	env     []string
	cwd     string
	uid     int
	until   time.Time // when it ends, if known
	state   *runState // of a program that the shell runs
	fds     map[int]openEnd
}

// kernelThreads lists the threads that a kernel for 4 CPUs starts.
var kernelThreads = sync.OnceValue(func() []process {
	list := []process{{pid: 2, stat: "S", command: "[kthreadd]"}}
	pid := 3
	add := func(stat string, names ...string) {
		for _, name := range names {
			list = append(list, process{pid: pid, ppid: 2, stat: stat, command: "[" + name + "]"})
			pid++
		}
	}
	add("S", "pool_workqueue_release")
	add("I<", "kworker/R-rcu_g", "kworker/R-rcu_p", "kworker/R-slub_", "kworker/R-netns")
	add("I", "kworker/0:0-events")
	add("I<", "kworker/0:0H-events_highpri")
	add("I", "kworker/u8:0-events_unbound")
	add("I<", "kworker/R-mm_pe")
	add("I", "rcu_tasks_kthread", "rcu_tasks_rude_kthread", "rcu_tasks_trace_kthread")
	add("S", "ksoftirqd/0")
	add("I", "rcu_preempt")
	add("S", "migration/0", "idle_inject/0", "cpuhp/0")
	for cpu := 1; cpu < cpus; cpu++ {
		n := itoa(cpu)
		add("S", "cpuhp/"+n, "idle_inject/"+n, "migration/"+n, "ksoftirqd/"+n)
		add("I<", "kworker/"+n+":0H-events_highpri")
	}
	add("S", "kdevtmpfs")
	add("I<", "kworker/R-inet_")
	add("S", "kauditd", "khungtaskd", "oom_reaper")
	add("I<", "kworker/R-write")
	add("S", "kcompactd0")
	add("SN", "ksmd", "khugepaged")
	add("I<", "kworker/R-kinte", "kworker/R-kbloc", "kworker/R-blkcg")
	add("S", "irq/9-acpi")
	add("I<", "kworker/R-tpm_d", "kworker/R-ata_s", "kworker/R-md", "kworker/R-md_bi", "kworker/R-edac-", "kworker/R-devfr")
	add("S", "watchdogd")
	add("I<", "kworker/0:1H-kblockd")
	add("S", "kswapd0", "ecryptfs-kthread")
	add("I<", "kworker/R-kthro", "kworker/R-acpi_", "kworker/R-mld", "kworker/R-ipv6_", "kworker/R-kstrp", "kworker/u9:0")
	pid = 187
	add("S", "scsi_eh_0")
	add("I<", "kworker/R-scsi_")
	add("S", "scsi_eh_1")
	add("I<", "kworker/R-scsi_")
	pid = 241
	add("S", "jbd2/vda1-8")
	add("I<", "kworker/R-ext4-")
	pid = 312
	add("S", "psimon")
	pid = 466
	add("I<", "kworker/R-crypt")
	return list
})

// services are the daemons of a fresh Ubuntu server.
var services = []process{
	{pid: 1, user: "root", vsz: 22120, rss: 13244, stat: "Ss", command: "/sbin/init", file: "/usr/lib/systemd/systemd", unit: "init.scope", cpu: 3 * time.Second},
	{pid: 288, user: "root", vsz: 50520, rss: 16128, stat: "S<s", command: "/usr/lib/systemd/systemd-journald", unit: "systemd-journald.service", cpu: time.Second},
	{pid: 333, user: "root", vsz: 289108, rss: 27136, stat: "SLsl", command: "/sbin/multipathd -d -s", file: "/usr/sbin/multipathd", unit: "multipathd.service", cpu: 9 * time.Second},
	{pid: 341, user: "root", vsz: 27516, rss: 7680, stat: "Ss", command: "/usr/lib/systemd/systemd-udevd", file: "/usr/bin/udevadm", unit: "systemd-udevd.service"},
	{pid: 511, user: "systemd-resolve", vsz: 21580, rss: 12800, stat: "Ss", command: "/usr/lib/systemd/systemd-resolved", unit: "systemd-resolved.service", cpu: time.Second},
	{pid: 512, user: "systemd-timesync", vsz: 91020, rss: 7680, stat: "Ssl", command: "/usr/lib/systemd/systemd-timesyncd", unit: "systemd-timesyncd.service"},
	{pid: 588, user: "systemd-network", vsz: 19004, rss: 9472, stat: "Ss", command: "/usr/lib/systemd/systemd-networkd", unit: "systemd-networkd.service"},
	{pid: 611, user: "root", vsz: 6824, rss: 2816, stat: "Ss", command: "/usr/sbin/cron -f -P", unit: "cron.service"},
	{pid: 612, user: "messagebus", vsz: 9784, rss: 5248, stat: "Ss", command: "@dbus-daemon --system --address=systemd: --nofork --nopidfile --systemd-activation --syslog-only", file: "/usr/bin/dbus-daemon", unit: "dbus.service"},
	{pid: 618, user: "polkitd", vsz: 308160, rss: 7808, stat: "Ssl", command: "/usr/lib/polkit-1/polkitd --no-debug", unit: "polkit.service"},
	{pid: 619, user: "root", vsz: 18148, rss: 8704, stat: "Ss", command: "/usr/lib/systemd/systemd-logind", unit: "systemd-logind.service"},
	{pid: 633, user: "syslog", vsz: 222508, rss: 6016, stat: "Ssl", command: "/usr/sbin/rsyslogd -n -iNONE", unit: "rsyslog.service", cpu: time.Second},
	{pid: 672, user: "root", vsz: 6148, rss: 1920, stat: "Ss+", command: "/sbin/agetty -o -p -- \\u --keep-baud 115200,57600,38400,9600 - vt220", file: "/usr/sbin/agetty", unit: "system-serial\\x2dgetty.slice/serial-getty@ttyS0.service", tty: "ttyS0"},
	{pid: 689, user: "root", vsz: 6104, rss: 1920, stat: "Ss+", command: "/sbin/agetty -o -p -- \\u --noclear - linux", file: "/usr/sbin/agetty", unit: "system-getty.slice/getty@tty1.service", tty: "tty1"},
	{pid: 702, user: "root", vsz: 109648, rss: 22784, stat: "Ssl", command: "/usr/bin/python3 /usr/share/unattended-upgrades/unattended-upgrade-shutdown --wait-for-signal", file: "/usr/bin/python3.12", unit: "unattended-upgrades.service"},
	{pid: 741, user: "root", vsz: 12020, rss: 7936, stat: "Ss", command: "sshd: /usr/sbin/sshd -D [listener] 0 of 10-100 startups", file: "/usr/sbin/sshd", unit: "ssh.service"},
}

// processes lists what runs on the host when nobody is logged in.
func (h *Host) processes() []process {
	list := slices.Clone(services[:1])
	list = append(list, kernelThreads()...)
	list = append(list, services[1:]...)
	for i := range list {
		p := &list[i]
		if p.user == "" {
			p.user = "root"
		}
		if p.pid > 1 && p.ppid == 0 && p.pid != 2 {
			p.ppid = 1
		}
		p.uid = h.user(p.user).UID
		p.started = h.boot.Add(time.Duration(p.pid) * 11 * time.Millisecond)
	}
	return list
}

func (h *Host) buildImage() {
	h.base = loadBaseImage()
	fs := h.base.fs.Fork(1 << 62)
	fs.Installed = h.install
	h.image = fs
	dir := func(path string, perm uint16) {
		fs.Put(path, vfs.Info{Kind: vfs.Dir, Perm: perm, ModTime: h.install}, "")
	}
	file := func(path string, perm uint16, data string) {
		fs.Put(path, vfs.Info{Perm: perm, ModTime: h.install}, data)
	}
	link := func(path, target string) {
		fs.Put(path, vfs.Info{Kind: vfs.Symlink, Target: target, ModTime: h.install}, "")
	}
	atBoot := func(path string, perm uint16, data string) {
		fs.Put(path, vfs.Info{Perm: perm, ModTime: h.boot}, data)
	}
	text := func(path string) string {
		r, err := fs.Open(vfs.Cred{}, path)
		if err != nil {
			return ""
		}
		return readAll(r)
	}

	for _, path := range []string{"/home", "/run", "/run/sshd", "/run/log", "/run/user", "/run/systemd", "/run/systemd/system", "/run/systemd/sessions", "/run/systemd/resolve",
		"/run/cloud-init", "/var/lib/cloud", "/var/lib/cloud/data", "/var/lib/cloud/instances", "/var/log/apt", "/var/log/dist-upgrade", "/var/log/unattended-upgrades",
		"/var/log/sysstat", "/var/cache/apt", "/var/cache/apt/archives", "/var/lib/apt", "/var/lib/apt/lists", "/boot/efi", "/usr/local/bin", "/usr/local/sbin"} {
		dir(path, 0o755)
	}
	for _, path := range []string{"/tmp", "/var/tmp", "/run/lock", "/run/screen"} {
		dir(path, 0o1777)
	}
	dir("/lost+found", 0o700)
	fs.Put("/var/log", vfs.Info{Kind: vfs.Dir, Perm: 0o775, GID: 103, ModTime: h.install}, "")
	fs.Put("/var/spool/cron/crontabs", vfs.Info{Kind: vfs.Dir, Perm: 0o1730, GID: 997, ModTime: h.install}, "")
	link("/run/shm", "/dev/shm")

	h.putAccounts(file, text)

	// Configuration that the installation of a cloud server writes.
	file("/etc/hostname", 0o644, h.Hostname+"\n")
	file("/etc/hosts", 0o644, "# Your system has configured 'manage_etc_hosts' as True.\n# As a result, if you wish for changes to this file to persist\n# then you will need to either\n# a.) make changes to the master file in /etc/cloud/templates/hosts.debian.tmpl\n# b.) change or remove the value of 'manage_etc_hosts' in\n#     /etc/cloud/cloud.cfg or cloud-config from user-data\n#\n127.0.1.1 "+h.Hostname+" "+h.Hostname+"\n127.0.0.1 localhost\n\n# The following lines are desirable for IPv6 capable hosts\n::1 localhost ip6-localhost ip6-loopback\nff02::1 ip6-allnodes\nff02::2 ip6-allrouters\n")
	link("/etc/resolv.conf", "../run/systemd/resolve/stub-resolv.conf")
	atBoot("/run/systemd/resolve/stub-resolv.conf", 0o644, "# This file is managed by man:systemd-resolved(8). Do not edit.\n#\n# This file might be symlinked as /etc/resolv.conf. If you're looking at\n# /etc/resolv.conf and seeing this text, you have followed the symlink.\n#\n# This is a dynamic resolv.conf file for connecting local clients to the\n# internal DNS stub resolver of systemd-resolved. This file lists all\n# configured search domains.\n#\n# Run \"resolvectl status\" to see details about the uplink DNS servers\n# currently in use.\n\nnameserver 127.0.0.53\noptions edns0 trust-ad\nsearch .\n")
	file("/etc/timezone", 0o644, timeZone+"\n")
	link("/etc/localtime", "/usr/share/zoneinfo/"+timeZone)
	file("/etc/fstab", 0o644, "LABEL=cloudimg-rootfs\t/\t ext4\tdiscard,commit=30,errors=remount-ro\t0 1\nLABEL=UEFI\t/boot/efi\tvfat\tumask=0077\t0 1\n")
	file("/etc/default/locale", 0o644, "LANG=C.UTF-8\n")
	file("/etc/machine-id", 0o444, fmt.Sprintf("%x", h.keyed("machine-id"))[:32]+"\n")
	link("/var/lib/dbus/machine-id", "/etc/machine-id")
	fs.Put("/etc/sudoers.d/90-cloud-init-users", vfs.Info{Perm: 0o440, ModTime: h.install}, "# Created by cloud-init v. 26.2-0ubuntu1~24.04.3 on "+h.install.Format("Mon, 02 Jan 2006 15:04:05 -0700")+"\n\n# User rules for ubuntu\nubuntu ALL=(ALL) NOPASSWD:ALL\n")
	file("/etc/ssh/sshd_config", 0o644, strings.Replace(text("/etc/ssh/sshd_config"), "#PermitRootLogin prohibit-password", "PermitRootLogin yes", 1))
	file("/etc/ssh/sshd_config.d/50-cloud-init.conf", 0o600, "PasswordAuthentication yes\n")
	file("/etc/netplan/50-cloud-init.yaml", 0o600, "network:\n  version: 2\n  ethernets:\n    eth0:\n      match:\n        macaddress: \""+h.macAddress()+"\"\n      dhcp4: true\n      set-name: \"eth0\"\n")
	for _, name := range []string{"rsa", "ecdsa", "ed25519"} { // never the real ones
		random := sha512.Sum512(append(h.secret[:len(h.secret):len(h.secret)], "host key "+name...))
		lines := map[string]int{"rsa": 36, "ecdsa": 7, "ed25519": 5}[name]
		file("/etc/ssh/ssh_host_"+name+"_key", 0o600, "-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAABAAAB"+fakeBase64(random[:], 14+70*(lines-2)+30)+"==\n-----END OPENSSH PRIVATE KEY-----\n")
	}

	// Boot files.
	file("/boot/grub/grub.cfg", 0o600, "#\n# DO NOT EDIT THIS FILE\n#\n# It is automatically generated by grub-mkconfig using templates\n# from /etc/grub.d and settings from /etc/default/grub\n#\n\nmenuentry 'Ubuntu' --class ubuntu --class gnu-linux --class gnu --class os {\n\tsearch --no-floppy --label --set=root cloudimg-rootfs\n\tlinux\t/boot/"+strings.Replace(kernelArgs, "BOOT_IMAGE=/", "", 1)+"\n\tinitrd\t/boot/initrd.img-"+kernel+"\n}\n")
	file("/boot/efi/EFI/ubuntu/grub.cfg", 0o700, "search.fs_label cloudimg-rootfs root\nset prefix=($root)'/boot/grub'\nconfigfile $prefix/grub.cfg\n")
	for name, size := range map[string]int64{"BOOT/BOOTX64.EFI": 966664, "ubuntu/shimx64.efi": 966664, "ubuntu/grubx64.efi": 2688904, "ubuntu/mmx64.efi": 856280} {
		h.base.program(fs, "/boot/efi/EFI/"+name, vfs.Info{Perm: 0o700, Size: size, ModTime: h.install})
	}

	// What services leave in /run and /tmp.
	for name, pid := range map[string]int{"crond.pid": 611, "sshd.pid": 741, "rsyslogd.pid": 633, "unattended-upgrades.pid": 702} {
		atBoot("/run/"+name, 0o644, itoa(pid)+"\n")
	}
	for path, perm := range map[string]uint16{"/run/dbus/system_bus_socket": 0o666, "/run/systemd/journal/socket": 0o666, "/run/systemd/journal/stdout": 0o666, "/run/systemd/notify": 0o777, "/run/uuidd/request": 0o666, "/run/snapd.socket": 0o666, "/run/snapd-snap.socket": 0o666} {
		fs.Put(path, vfs.Info{Kind: vfs.Socket, Perm: perm, ModTime: h.boot}, "")
	}
	atBoot("/run/cloud-init/result.json", 0o644, "{\n \"v1\": {\n  \"datasource\": \"DataSourceNoCloud [seed=/dev/sr0]\",\n  \"errors\": []\n }\n}\n")
	atBoot("/run/cloud-init/instance-data.json", 0o644, "{}\n")
	fs.Put("/run/utmp", vfs.Info{Perm: 0o664, GID: 43, ModTime: h.boot, Size: 1152}, "")
	id := strings.ReplaceAll(h.bootID, "-", "")
	for i, name := range []string{"polkit", "systemd-logind", "systemd-resolved", "systemd-timesyncd"} {
		sum := h.keyed(id + name)
		for _, top := range []string{"/tmp", "/var/tmp"} {
			base := top + "/systemd-private-" + id + "-" + name + ".service-" + base62(sum[i:i+6])
			fs.Put(base, vfs.Info{Kind: vfs.Dir, Perm: 0o700, ModTime: h.boot}, "")
			fs.Put(base+"/tmp", vfs.Info{Kind: vfs.Dir, Perm: 0o1777, ModTime: h.boot}, "")
		}
	}
	for _, name := range []string{".ICE-unix", ".X11-unix", ".XIM-unix", ".font-unix"} {
		fs.Put("/tmp/"+name, vfs.Info{Kind: vfs.Dir, Perm: 0o1777, ModTime: h.boot}, "")
	}
	fs.Put("/tmp/snap-private-tmp", vfs.Info{Kind: vfs.Dir, Perm: 0o700, ModTime: h.boot}, "")

	h.putInstallLogs(file)
	h.putDevices()
	h.putKernelFiles()
}

// readAll returns the contents of a file, or its start if it is very large.
func readAll(r vfs.Reader) string {
	var b bytes.Buffer
	buf := make([]byte, 32<<10)
	for b.Len() < 4<<20 {
		n, err := r.Read(buf)
		if b.Write(buf[:n]); err != nil {
			break
		}
	}
	return b.String()
}

func (h *Host) putAccounts(file func(string, uint16, string), text func(string) string) {
	passwd, group, gshadow := text("/etc/passwd"), text("/etc/group"), text("/etc/gshadow")
	h.users = parseUsers(passwd)
	uid := 1000
	for _, u := range h.users {
		if u.UID >= uid && u.UID < 60000 {
			uid = u.UID + 1
		}
	}
	for _, name := range slices.Sorted(maps.Keys(h.accounts)) {
		if slices.ContainsFunc(h.users, func(u User) bool { return u.Name == name }) {
			continue
		}
		u := User{name, uid, uid, "", "/home/" + name, "/bin/bash"}
		h.users = append(h.users, u)
		passwd += fmt.Sprintf("%s:x:%d:%d:%s:%s:%s\n", u.Name, u.UID, u.GID, u.Gecos, u.Home, u.Shell)
		group = strings.Replace(group, "sudo:x:27:", "sudo:x:27:"+name+",", 1) + fmt.Sprintf("%s:x:%d:\n", name, uid)
		gshadow = strings.Replace(gshadow, "sudo:*::", "sudo:*::"+name+",", 1) + name + ":!::\n"
		uid++
	}
	built := h.install.AddDate(0, 0, -2).Unix() / 86400
	var shadow strings.Builder
	for _, u := range h.users {
		_, login := h.accounts[u.Name]
		switch {
		case login:
			sum := sha512.Sum512([]byte(h.Hostname + u.Name))
			h.shadow[u.Name] = yescrypt(sum[:])
			fmt.Fprintf(&shadow, "%s:%s:%d:0:99999:7:::\n", u.Name, h.shadow[u.Name], h.install.Unix()/86400)
		case u.UID == 0 || u.UID < 60 || u.UID == 65534:
			fmt.Fprintf(&shadow, "%s:*:%d:0:99999:7:::\n", u.Name, built)
		case u.UID >= 1000:
			fmt.Fprintf(&shadow, "%s:!:%d:0:99999:7:::\n", u.Name, built)
		case strings.HasPrefix(u.Name, "systemd-") || u.Name == "polkitd":
			fmt.Fprintf(&shadow, "%s:!*:%d::::::\n", u.Name, built)
		default:
			fmt.Fprintf(&shadow, "%s:!:%d::::::\n", u.Name, built)
		}
	}
	file("/etc/passwd", 0o644, passwd)
	file("/etc/group", 0o644, group)
	secret := func(path, data string) {
		h.image.Put(path, vfs.Info{Perm: 0o640, GID: 42, ModTime: h.install}, data)
	}
	secret("/etc/shadow", shadow.String())
	secret("/etc/gshadow", gshadow)

	for _, u := range h.users {
		if u.UID != 0 && u.UID < 1000 || u.UID == 65534 {
			continue
		}
		own := func(name string, perm uint16, kind vfs.Kind, data string) {
			h.image.Put(u.Home+name, vfs.Info{Kind: kind, Perm: perm, UID: u.UID, GID: u.GID, ModTime: h.install}, data)
		}
		if u.UID == 0 {
			own("", 0o700, vfs.Dir, "")
			h.image.Put("/root/.bashrc", vfs.Info{Perm: 0o644, ModTime: time.Date(2024, 4, 22, 13, 4, 0, 0, time.UTC)}, text("/usr/share/base-files/dot.bashrc"))
			h.image.Put("/root/.profile", vfs.Info{Perm: 0o644, ModTime: time.Date(2024, 4, 22, 13, 4, 0, 0, time.UTC)}, text("/usr/share/base-files/dot.profile"))
			own("/snap", 0o700, vfs.Dir, "")
		} else {
			own("", 0o750, vfs.Dir, "")
			for _, name := range []string{"/.bashrc", "/.profile", "/.bash_logout"} {
				h.image.Put(u.Home+name, vfs.Info{Perm: 0o644, UID: u.UID, GID: u.GID, ModTime: time.Date(2024, 3, 31, 8, 41, 3, 0, time.UTC)}, text("/etc/skel"+name))
			}
			own("/.sudo_as_admin_successful", 0o644, vfs.File, "")
		}
		own("/.ssh", 0o700, vfs.Dir, "")
		own("/.ssh/authorized_keys", 0o600, vfs.File, "")
		own("/.cache", 0o700, vfs.Dir, "")
		own("/.cache/motd.legal-displayed", 0o644, vfs.File, "")
		own("/.bash_history", 0o600, vfs.File, "sudo apt update\nsudo apt upgrade -y\nsudo reboot\ndf -h\nfree -m\nsystemctl status ssh\nexit\n")
	}
}

func (h *Host) putInstallLogs(file func(string, uint16, string)) {
	built := h.install.AddDate(0, 0, -2)
	var dpkgLog strings.Builder
	for i, p := range packages() {
		at := built.Add(time.Duration(i/9) * time.Second).Format("2006-01-02 15:04:05")
		name := strings.TrimSuffix(p.name, ":"+p.arch) + ":" + p.arch
		fmt.Fprintf(&dpkgLog, "%[1]s install %[2]s <none> %[3]s\n%[1]s status half-installed %[2]s %[3]s\n%[1]s status unpacked %[2]s %[3]s\n%[1]s configure %[2]s %[3]s <none>\n%[1]s status half-configured %[2]s %[3]s\n%[1]s status installed %[2]s %[3]s\n", at, name, p.version)
	}
	file("/var/log/dpkg.log", 0o644, dpkgLog.String())
	file("/var/log/apt/history.log", 0o644, "\nStart-Date: "+h.install.Add(140*time.Second).Format("2006-01-02  15:04:05")+"\nCommandline: apt upgrade -y\nRequested-By: ubuntu (1000)\nEnd-Date: "+h.install.Add(163*time.Second).Format("2006-01-02  15:04:05")+"\n")
	h.image.Put("/var/log/apt/term.log", vfs.Info{Perm: 0o640, GID: 4, ModTime: h.install}, "\nLog started: "+h.install.Format("2006-01-02  15:04:05")+"\nLog ended: "+h.install.Add(23*time.Second).Format("2006-01-02  15:04:05")+"\n\n")
	file("/var/log/cloud-init-output.log", 0o640, fmt.Sprintf("Cloud-init v. 26.2-0ubuntu1~24.04.3 running 'init-local' at %s. Up 8.41 seconds.\nCloud-init v. 26.2-0ubuntu1~24.04.3 running 'init' at %s. Up 11.02 seconds.\nCloud-init v. 26.2-0ubuntu1~24.04.3 finished at %s. Datasource DataSourceNoCloud [seed=/dev/sr0].  Up 21.77 seconds\n", h.boot.Format(time.RFC1123Z), h.boot.Add(3*time.Second).Format(time.RFC1123Z), h.boot.Add(13*time.Second).Format(time.RFC1123Z)))
	for name, info := range map[string]vfs.Info{
		"btmp": {Perm: 0o660, GID: 43, Size: 1152}, "faillog": {Perm: 0o644}, "cloud-init.log": {Perm: 0o640, UID: 103, GID: 4, Size: 118_204},
		"alternatives.log": {Perm: 0o644, Size: 21_904}, "bootstrap.log": {Perm: 0o644, Size: 61_237}, "fontconfig.log": {Perm: 0o644},
	} {
		info.ModTime = h.install
		h.image.Put("/var/log/"+name, info, "")
	}
	dmesg := h.kernelLog()
	h.image.Put("/var/log/dmesg", vfs.Info{Perm: 0o640, GID: 4, ModTime: h.boot}, dmesg)
	var kern strings.Builder
	for line := range strings.Lines(dmesg) {
		kern.WriteString(h.boot.UTC().Format(logTime) + " " + h.Hostname + " kernel: " + line)
	}
	h.image.Put("/var/log/kern.log", vfs.Info{Perm: 0o640, UID: 103, GID: 4, ModTime: h.boot}, kern.String())
	h.image.Put("/var/log/journal", vfs.Info{Kind: vfs.Dir, Perm: 0o2755, GID: 999, ModTime: h.install}, "")
	journal := fmt.Sprintf("/var/log/journal/%x", h.keyed("machine-id"))[:17+32]
	h.image.Put(journal, vfs.Info{Kind: vfs.Dir, Perm: 0o2755, GID: 999, ModTime: h.install}, "")
	h.base.program(h.image, journal+"/system.journal", vfs.Info{Perm: 0o640, GID: 999, ModTime: h.boot, Size: 16 << 20})
}

const logTime = "2006-01-02T15:04:05.000000-07:00"

// kernelLog is what the kernel printed while booting.
func (h *Host) kernelLog() string {
	var b strings.Builder
	at := 0.0
	add := func(after float64, format string, args ...any) {
		at += after
		fmt.Fprintf(&b, "[%12.6f] %s\n", at, fmt.Sprintf(format, args...))
	}
	add(0, "Linux version %s %s %s", kernel, kernelBuild, kernelVersion)
	add(0, "Command line: %s", kernelArgs)
	add(0, "KERNEL supported cpus:")
	add(0, "  Intel GenuineIntel")
	add(0, "BIOS-provided physical RAM map:")
	add(0, "BIOS-e820: [mem 0x0000000000000000-0x000000000009fbff] usable")
	add(0, "BIOS-e820: [mem 0x0000000000100000-0x00000000bffdbfff] usable")
	add(0, "BIOS-e820: [mem 0x0000000100000000-0x000000023fffffff] usable")
	add(0, "NX (Execute Disable) protection: active")
	add(0, "SMBIOS 2.8 present.")
	add(0, "DMI: QEMU Standard PC (i440FX + PIIX, 1996), BIOS 1.16.3-debian-1.16.3-2 04/01/2014")
	add(0, "Hypervisor detected: KVM")
	add(0, "kvm-clock: Using msrs 4b564d01 and 4b564d00")
	add(0.000012, "tsc: Detected 2399.996 MHz processor")
	add(0.021, "Kernel command line: %s", kernelArgs)
	add(0.09, "Memory: %dK/%dK available (22528K kernel code, 4443K rwdata, 14416K rodata, 4980K init, 4720K bss, 254100K reserved, 0K cma-reserved)", memTotal-140_000, memTotal+257_020)
	add(0.031, "smpboot: CPU0: %s (family: 0x6, model: 0x4f, stepping: 0x1)", cpuModel)
	add(0.012, "smp: Bringing up secondary CPUs ...")
	add(0.018, "smp: Brought up 1 node, %d CPUs", cpus)
	add(0.0002, "smpboot: Total of %d processors activated (19199.96 BogoMIPS)", cpus)
	add(0.21, "PCI: Using configuration type 1 for base access")
	add(0.4, "virtio_blk virtio1: [vda] 167772160 512-byte logical blocks (85.9 GB/80.0 GiB)")
	add(0.004, " vda: vda1 vda14 vda15")
	add(0.72, "EXT4-fs (vda1): mounted filesystem %s ro with ordered data mode. Quota mode: none.", h.uuid("disk"))
	add(0.4, "systemd[1]: systemd 255.4-1ubuntu8.19 running in system mode (+PAM +AUDIT +SELINUX +APPARMOR +IMA +SMACK +SECCOMP +GCRYPT -GNUTLS +OPENSSL +ACL +BLKID +CURL +ELFUTILS +FIDO2 +IDN2 -IDN +IPTC +KMOD +LIBCRYPTSETUP +LIBFDISK +PCRE2 -PWQUALITY +P11KIT +QRENCODE +TPM2 +BZIP2 +LZ4 +XZ +ZLIB +ZSTD -BPF_FRAMEWORK -XKBCOMMON +UTMP +SYSVINIT default-hierarchy=unified)")
	add(0.0001, "systemd[1]: Detected virtualization kvm.")
	add(0.0001, "systemd[1]: Detected architecture x86-64.")
	add(0.004, "systemd[1]: Hostname set to <%s>.", h.Hostname)
	add(1.31, "EXT4-fs (vda1): re-mounted %s r/w. Quota mode: none.", h.uuid("disk"))
	add(0.61, "systemd-journald[288]: Received client request to flush runtime journal.")
	add(2.2, "audit: type=1400 audit(%d.812:2): apparmor=\"STATUS\" operation=\"profile_load\" profile=\"unconfined\" name=\"lsb_release\" pid=477 comm=\"apparmor_parser\"", h.boot.Unix()+6)
	add(3.4, "systemd-journald[288]: /var/log/journal: Creating new journal file.")
	return b.String()
}

func parseUsers(text string) []User {
	users := []User{}
	for line := range strings.Lines(text) {
		f := strings.Split(strings.TrimSpace(line), ":")
		if len(f) != 7 || f[0] == "" {
			continue
		}
		uid, err1 := strconv.Atoi(f[2])
		gid, err2 := strconv.Atoi(f[3])
		if err1 == nil && err2 == nil {
			users = append(users, User{f[0], uid, gid, f[4], f[5], f[6]})
		}
	}
	return users
}

type group struct {
	name    string
	gid     int
	members []string
}

func parseGroups(text string) []group {
	groups := []group{}
	for line := range strings.Lines(text) {
		f := strings.Split(strings.TrimSpace(line), ":")
		if len(f) != 4 || f[0] == "" {
			continue
		}
		if gid, err := strconv.Atoi(f[2]); err == nil {
			groups = append(groups, group{f[0], gid, strings.FieldsFunc(f[3], func(r rune) bool { return r == ',' })})
		}
	}
	return groups
}

// cryptText encodes bytes in the alphabet of password hashes.
func cryptText(b []byte) string {
	const alphabet = "./0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"
	out := make([]byte, len(b))
	for i, c := range b {
		out[i] = alphabet[c&63]
	}
	return string(out)
}

// yescrypt makes up a password hash as Ubuntu writes it, from 64 or more
// random bytes.
func yescrypt(random []byte) string {
	text := bytes.Repeat(random, 2)[:65]
	for i := range text {
		text[i] ^= byte(i * 7) // so that nothing repeats
	}
	text[21] &= 3  // 22 characters hold 16 bytes
	text[64] &= 15 // and 43 hold 32
	return "$y$j9T$" + cryptText(text[:22]) + "$" + cryptText(text[22:])
}

func base62(b []byte) string {
	const alphabet = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"
	out := make([]byte, len(b))
	for i, c := range b {
		out[i] = alphabet[int(c)%len(alphabet)]
	}
	return string(out)
}

// fakeBase64 returns random text of n characters, continuing a first line
// that already has 56, with 70 on each.
func fakeBase64(seed []byte, n int) string {
	var b strings.Builder
	column := 56
	for i := range n {
		if column == 70 {
			b.WriteByte('\n')
			column = 0
		}
		if i%len(seed) == 0 {
			next := sha512.Sum512(seed)
			seed = next[:]
		}
		b.WriteString(base62(seed[i%len(seed) : i%len(seed)+1]))
		column++
	}
	return b.String()
}

// elfHeader returns what malware reads from a system binary to find out the
// architecture: the header of an x86-64 executable.

// identify returns which of the fake programs data is the start of.
func (h *Host) identify(data []byte) string {
	id := identity(data)
	if id == "" {
		return ""
	}
	if name, ok := extraPrograms.Load(id); ok {
		return name.(string)
	}
	return h.base.programs[id]
}

// bashrc returns the .bashrc that accounts start with.
func (h *Host) bashrc(root bool) (string, bool) {
	name := "/etc/skel/.bashrc"
	if root {
		name = "/usr/share/base-files/dot.bashrc"
	}
	r, err := h.image.Open(vfs.Cred{}, name)
	if err != nil {
		return "", false
	}
	text, err := io.ReadAll(r)
	return string(text), err == nil
}

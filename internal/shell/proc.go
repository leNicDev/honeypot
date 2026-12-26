package shell

import (
	"bytes"
	"encoding/hex"
	"fmt"
	"path"
	"strconv"
	"strings"
	"time"

	"honeypot/internal/vfs"
)

// The kernel's own filesystems: /dev, /proc and /sys.

func (h *Host) putDevices() {
	fs := h.image
	fs.Put("/dev", vfs.Info{Kind: vfs.Dir, Perm: 0o755, ModTime: h.boot}, "")
	fs.Mount("/dev", vfs.Mount{Kind: vfs.Memory, Dev: [2]int{0, 5}}, 1)
	device := func(kind vfs.Kind, name string, perm uint16, gid, major, minor int) {
		fs.Put("/dev/"+name, vfs.Info{Kind: kind, Perm: perm, GID: gid, ModTime: h.boot, Rdev: [2]int{major, minor}}, "")
	}
	for _, d := range []struct {
		name              string
		perm              uint16
		gid, major, minor int
	}{
		{"null", 0o666, 0, 1, 3}, {"zero", 0o666, 0, 1, 5}, {"full", 0o666, 0, 1, 7}, {"random", 0o666, 0, 1, 8}, {"urandom", 0o666, 0, 1, 9},
		{"kmsg", 0o644, 0, 1, 11}, {"mem", 0o640, 15, 1, 1}, {"port", 0o640, 15, 1, 4}, {"tty", 0o666, 5, 5, 0}, {"console", 0o600, 5, 5, 1}, {"ptmx", 0o666, 5, 5, 2},
		{"fuse", 0o666, 0, 10, 229}, {"hpet", 0o600, 0, 10, 228}, {"hwrng", 0o600, 0, 10, 183}, {"loop-control", 0o660, 6, 10, 237}, {"autofs", 0o644, 0, 10, 235},
		{"btrfs-control", 0o660, 6, 10, 234}, {"cpu_dma_latency", 0o600, 0, 10, 123}, {"mcelog", 0o600, 0, 10, 227}, {"nvram", 0o600, 0, 10, 144}, {"psaux", 0o600, 0, 10, 1},
		{"rfkill", 0o664, 0, 10, 242}, {"snapshot", 0o600, 0, 10, 231}, {"uinput", 0o600, 0, 10, 223}, {"uhid", 0o600, 0, 10, 239}, {"userfaultfd", 0o600, 0, 10, 126},
		{"vga_arbiter", 0o600, 0, 10, 127}, {"vhost-net", 0o600, 0, 10, 238}, {"vhost-vsock", 0o600, 0, 10, 241}, {"ecryptfs", 0o600, 0, 10, 124}, {"mapper/control", 0o600, 0, 10, 236},
		{"net/tun", 0o666, 0, 10, 200}, {"ppp", 0o600, 0, 108, 0}, {"rtc0", 0o600, 0, 249, 0}, {"input/mice", 0o660, 995, 13, 63}, {"input/event0", 0o660, 995, 13, 64},
		{"input/event1", 0o660, 995, 13, 65}, {"vport1p1", 0o600, 0, 243, 1}, {"zfs", 0o666, 0, 10, 249}, {"pts/ptmx", 0, 0, 5, 2},
		{"cpu/microcode", 0o600, 0, 10, 184}, {"bsg/0:0:0:0", 0o600, 0, 247, 0}, {"sg0", 0o660, 24, 21, 0},
	} {
		device(vfs.Device, d.name, d.perm, d.gid, d.major, d.minor)
	}
	for i := range 64 {
		device(vfs.Device, "tty"+itoa(i), map[bool]uint16{true: 0o600, false: 0o620}[i > 1], 5, 4, i)
	}
	for i := range 32 {
		device(vfs.Device, "ttyS"+itoa(i), 0o660, 20, 4, 64+i)
	}
	for _, name := range []string{"vcs", "vcsa", "vcsu"} {
		base := map[string]int{"vcs": 0, "vcsa": 128, "vcsu": 64}[name]
		device(vfs.Device, name, 0o660, 5, 7, base)
		for i := 1; i <= 6; i++ {
			device(vfs.Device, name+itoa(i), 0o660, 5, 7, base+i)
		}
	}
	for i := range 8 {
		device(vfs.BlockDevice, "loop"+itoa(i), 0o660, 6, 7, i)
	}
	device(vfs.BlockDevice, "sr0", 0o660, 24, 11, 0)
	for name, minor := range map[string]int{"vda": 0, "vda1": 1, "vda14": 14, "vda15": 15} {
		device(vfs.BlockDevice, name, 0o660, 6, 253, minor)
	}
	link := func(name, target string) {
		fs.Put("/dev/"+name, vfs.Info{Kind: vfs.Symlink, Target: target, ModTime: h.boot}, "")
	}
	for name, target := range map[string]string{
		"fd": "/proc/self/fd", "stdin": "/proc/self/fd/0", "stdout": "/proc/self/fd/1", "stderr": "/proc/self/fd/2", "core": "/proc/kcore", "log": "/run/systemd/journal/dev-log",
		"initctl": "/run/initctl", "rtc": "rtc0", "cdrom": "sr0", "block/253:0": "../vda", "block/253:1": "../vda1", "block/253:14": "../vda14", "block/253:15": "../vda15",
		"disk/by-label/cloudimg-rootfs": "../../vda1", "disk/by-label/UEFI": "../../vda15", "disk/by-uuid/" + h.uuid("disk"): "../../vda1", "disk/by-uuid/" + h.efiID(): "../../vda15",
	} {
		link(name, target)
	}
	for _, name := range []string{"shm", "mqueue"} {
		fs.Put("/dev/"+name, vfs.Info{Kind: vfs.Dir, Perm: 0o1777, ModTime: h.boot}, "")
	}
	fs.Put("/dev/hugepages", vfs.Info{Kind: vfs.Dir, Perm: 0o755, ModTime: h.boot}, "")
	for _, m := range []struct {
		path  string
		kind  vfs.MountKind
		dev   [2]int
		inode uint64
	}{
		{"/dev/pts", vfs.Memory, [2]int{0, 24}, 1}, {"/dev/shm", vfs.Memory, [2]int{0, 27}, 1}, {"/dev/mqueue", vfs.Memory, [2]int{0, 31}, 1}, {"/dev/hugepages", vfs.Memory, [2]int{0, 30}, 1},
		{"/run", vfs.Memory, [2]int{0, 25}, 1}, {"/run/lock", vfs.Memory, [2]int{0, 28}, 1}, {"/boot/efi", vfs.Disk, [2]int{253, 15}, 1}, {"/", vfs.Disk, [2]int{253, 1}, 2},
	} {
		fs.Mount(m.path, vfs.Mount{Kind: m.kind, Dev: m.dev}, m.inode)
	}
}

// putKernelFiles adds what differs between machines to the /proc and /sys of
// the image.
func (h *Host) putKernelFiles() {
	fs := h.image
	_ = fs.Chmod(vfs.Cred{}, "/sys", 0o555)
	fs.Mount("/proc", vfs.Mount{Kind: vfs.Proc, Dev: [2]int{0, 23}}, 1)
	fs.Mount("/sys", vfs.Mount{Kind: vfs.Sys, Dev: [2]int{0, 22}}, 1)
	generated := func(path string, f func() string) {
		fs.PutGenerated(path, vfs.Info{Perm: 0o444}, func() []byte { return []byte(f()) })
	}
	constant := func(path, text string) { generated(path, func() string { return text }) }
	writable := func(path, text string) {
		fs.PutGenerated(path, vfs.Info{Perm: 0o644}, func() []byte { return []byte(text) })
	}
	secret := func(path string, perm uint16, text string) {
		fs.PutGenerated(path, vfs.Info{Perm: perm}, func() []byte { return []byte(text) })
	}

	constant("/proc/cpuinfo", cpuinfo())
	generated("/proc/meminfo", h.meminfo)
	constant("/proc/version", "Linux version "+kernel+" "+kernelBuild+" "+kernelVersion+"\n")
	constant("/proc/version_signature", "Ubuntu "+strings.TrimSuffix(kernel, "-generic")+".155-generic 6.8.12\n")
	generated("/proc/uptime", func() string {
		up := h.uptime().Seconds()
		return fmt.Sprintf("%.2f %.2f\n", up, up*cpus*0.98)
	})
	generated("/proc/loadavg", func() string {
		l := h.load()
		return fmt.Sprintf("%.2f %.2f %.2f %d/%d %d\n", l[0], l[1], l[2], 1+int(1.2*h.noise("running", time.Second)), len(h.processes())+41, 1000+h.pids.Load()%60000)
	})
	fs.Put("/proc/mounts", vfs.Info{Kind: vfs.Symlink, Target: "self/mounts"}, "")
	constant("/proc/cmdline", kernelArgs+"\n")
	generated("/proc/stat", h.cpuStat)
	generated("/proc/interrupts", h.interrupts)
	constant("/proc/net/unix", "Num       RefCount Protocol Flags    Type St Inode Path\n0000000000000000: 00000002 00000000 00010000 0001 01  5213 /run/systemd/private\n0000000000000000: 00000002 00000000 00010000 0001 01  7033 /run/dbus/system_bus_socket\n0000000000000000: 00000002 00000000 00010000 0001 01  7041 /run/snapd.socket\n0000000000000000: 00000003 00000000 00000000 0002 01  5233 /run/systemd/notify\n0000000000000000: 00000009 00000000 00000000 0002 01  5247 /run/systemd/journal/dev-log\n0000000000000000: 00000008 00000000 00000000 0002 01  5249 /run/systemd/journal/socket\n")
	generated("/proc/net/dev", func() string {
		t := h.traffic()
		return fmt.Sprintf("Inter-|   Receive                                                |  Transmit\n face |bytes    packets errs drop fifo frame compressed multicast|bytes    packets errs drop fifo colls carrier compressed\n    lo: %7d %7d    0    0    0     0          0         0 %8d %7d    0    0    0     0       0          0\n  eth0: %7d %7d    0    0    0     0          0         0 %8d %7d    0    0    0     0       0          0\n",
			t.lo, t.lo/95, t.lo, t.lo/95, t.received, t.received/811, t.sent, t.sent/343)
	})
	constant("/proc/net/arp", "IP address       HW type     Flags       HW address            Mask     Device\n")
	constant("/proc/net/route", "Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT                                                       \n")
	constant("/proc/swaps", "Filename\t\t\t\tType\t\tSize\t\tUsed\t\tPriority\n")
	constant("/proc/modules", modules)
	constant("/proc/partitions", "major minor  #blocks  name\n\n  11        0    1048575 sr0\n 253        0   83886080 vda\n 253        1   82836463 vda1\n 253       14       4096 vda14\n 253       15     108544 vda15\n")
	generated("/proc/diskstats", func() string {
		n := int64(h.uptime().Seconds())
		return fmt.Sprintf("   7       0 loop0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0\n  11       0 sr0 291 0 2348 26 0 0 0 0 0 60 26 0 0 0 0 0 0\n 253       0 vda %d 5123 %d 10233 %d %d %d 48122 0 %d 61877 2210 0 %d 377 0 0\n 253       1 vda1 %d 5123 %d 10201 %d %d %d 48120 0 %d 58700 2210 0 %d 377 0 0\n 253      14 vda14 129 0 4840 11 0 0 0 0 0 28 11 0 0 0 0 0 0\n 253      15 vda15 263 1064 12473 21 1 0 1 0 0 40 21 0 0 0 0 0 0\n",
			31022+n/900, 1802341+n/20, 20411+n/7, 18220+n/11, 902212+n*2, n*2+40110, 9234110, 30615+n/900, 1784202+n/20, 20409+n/7, 18220+n/11, 902211+n*2, n*2+40042, 9234110)
	})
	writable("/proc/sys/kernel/hostname", h.Hostname+"\n")
	writable("/proc/sys/kernel/domainname", "(none)\n")
	writable("/proc/sys/kernel/core_pattern", "|/usr/share/apport/apport -p%p -s%s -c%c -d%d -P%P -u%u -g%g -F%F -- %E\n")
	writable("/proc/sys/kernel/threads-max", "63361\n")
	writable("/proc/sys/kernel/pid_max", "4194304\n")
	writable("/proc/sys/net/ipv4/ip_forward", "0\n")
	constant("/proc/sys/kernel/osrelease", kernel+"\n")
	constant("/proc/sys/kernel/version", kernelVersion+"\n")
	constant("/proc/sys/kernel/random/boot_id", h.bootID+"\n")
	generated("/proc/sys/kernel/random/uuid", func() string { return h.uuid(strconv.FormatInt(time.Now().UnixNano(), 10)) + "\n" })
	constant("/proc/sys/kernel/random/entropy_avail", "256\n")
	constant("/proc/sys/kernel/random/poolsize", "256\n")
	constant("/proc/iomem", "00000000-00000000 : Reserved\n00000000-00000000 : System RAM\n00000000-00000000 : Reserved\n00000000-00000000 : PCI Bus 0000:00\n00000000-00000000 : Video ROM\n00000000-00000000 : Reserved\n  00000000-00000000 : System ROM\n00000000-00000000 : System RAM\n00000000-00000000 : Reserved\n00000000-00000000 : PCI Bus 0000:00\n  00000000-00000000 : 0000:00:02.0\n  00000000-00000000 : 0000:00:04.0\n    00000000-00000000 : virtio-pci-modern\n00000000-00000000 : IOAPIC 0\n00000000-00000000 : HPET 0\n00000000-00000000 : Local APIC\n00000000-00000000 : System RAM\n  00000000-00000000 : Kernel code\n  00000000-00000000 : Kernel rodata\n  00000000-00000000 : Kernel data\n  00000000-00000000 : Kernel bss\n")
	constant("/proc/ioports", "0000-0000 : PCI Bus 0000:00\n  0000-0000 : dma1\n  0000-0000 : pic1\n  0000-0000 : timer0\n  0000-0000 : keyboard\n  0000-0000 : rtc0\n  0000-0000 : fpu\n  0000-0000 : ata_piix\n  0000-0000 : vga+\n  0000-0000 : serial\n0000-0000 : PCI conf1\n")
	secret("/proc/kmsg", 0o400, "")
	secret("/proc/kallsyms", 0o444, "0000000000000000 A fixed_percpu_data\n0000000000000000 A __per_cpu_start\n0000000000000000 T startup_64\n0000000000000000 T _stext\n0000000000000000 T _text\n")
	secret("/proc/kcore", 0o400, "")
	secret("/proc/sysrq-trigger", 0o200, "")
	secret("/proc/timer_list", 0o400, "Timer List Version: v0.9\n")
	secret("/proc/vmallocinfo", 0o400, "")
	secret("/proc/keys", 0o444, "")
	fs.Put("/proc/thread-self", vfs.Info{Kind: vfs.Symlink, Target: "1/task/1"}, "")

	// The network interfaces.
	for name, info := range map[string]map[string]string{
		"eth0": {"address": h.macAddress(), "operstate": "up", "mtu": "1500", "carrier": "1", "type": "1", "speed": "-1", "duplex": "unknown", "tx_queue_len": "1000", "ifindex": "2", "flags": "0x1003", "broadcast": "ff:ff:ff:ff:ff:ff"},
		"lo":   {"address": "00:00:00:00:00:00", "operstate": "unknown", "mtu": "65536", "carrier": "1", "type": "772", "tx_queue_len": "1000", "ifindex": "1", "flags": "0x9", "broadcast": "00:00:00:00:00:00"},
	} {
		device := "/sys/devices/virtual/net/lo"
		if name != "lo" {
			device = "/sys/devices/pci0000:00/0000:00:03.0/virtio0/net/" + name
		}
		for file, value := range info {
			constant(device+"/"+file, value+"\n")
		}
		for _, stat := range []string{"rx_bytes", "tx_bytes", "rx_packets", "tx_packets", "rx_errors", "tx_errors", "rx_dropped", "tx_dropped"} {
			generated(device+"/statistics/"+stat, func() string {
				t := h.traffic()
				value := map[string]int64{"rx_bytes": t.received, "tx_bytes": t.sent, "rx_packets": t.received / 811, "tx_packets": t.sent / 343}[stat]
				if name == "lo" {
					value = map[string]int64{"rx_bytes": t.lo, "tx_bytes": t.lo, "rx_packets": t.lo / 95, "tx_packets": t.lo / 95}[stat]
				}
				return strconv.FormatInt(value, 10) + "\n"
			})
		}
		fs.Put("/sys/class/net/"+name, vfs.Info{Kind: vfs.Symlink, Target: "../.." + strings.TrimPrefix(device, "/sys")}, "")
	}
	fs.Put("/sys/class/dmi/id", vfs.Info{Kind: vfs.Symlink, Target: "../../devices/virtual/dmi/id"}, "")
	for file, value := range dmi {
		perm := uint16(0o444)
		if strings.HasSuffix(file, "serial") || file == "product_uuid" {
			perm = 0o400
		}
		if file == "product_uuid" {
			value = h.uuid("dmi")
		}
		secret("/sys/devices/virtual/dmi/id/"+file, perm, value+"\n")
	}
	for name, target := range map[string]string{"vda": "../devices/pci0000:00/0000:00:04.0/virtio1/block/vda", "sr0": "../devices/pci0000:00/0000:00:01.1/ata1/host0/target0:0:0/0:0:0:0/block/sr0"} {
		device := path.Clean("/sys/block/" + target)
		size, rotational := "167772160", "1"
		if name == "sr0" {
			size = "732"
		}
		for file, value := range map[string]string{"size": size, "removable": map[bool]string{true: "1", false: "0"}[name == "sr0"], "ro": "0", "queue/rotational": rotational, "queue/scheduler": "none [mq-deadline] ", "dev": map[bool]string{true: "11:0", false: "253:0"}[name == "sr0"]} {
			constant(device+"/"+file, value+"\n")
		}
		fs.Put("/sys/block/"+name, vfs.Info{Kind: vfs.Symlink, Target: target}, "")
		fs.Put("/sys/class/block/"+name, vfs.Info{Kind: vfs.Symlink, Target: "../" + target}, "")
	}
	for i := range cpus {
		base := "/sys/devices/system/cpu/cpu" + itoa(i)
		for file, value := range map[string]string{"topology/core_id": itoa(i), "topology/physical_package_id": "0", "topology/thread_siblings_list": itoa(i), "topology/core_siblings_list": "0-3", "cache/index0/size": "32K", "cache/index2/size": "4096K", "cache/index3/size": "35840K"} {
			constant(base+"/"+file, value+"\n")
		}
	}
	for file, value := range map[string]string{"online": "0-3", "possible": "0-3", "present": "0-3", "offline": "", "kernel_max": "8191", "isolated": "", "smt/active": "0", "smt/control": "notsupported",
		"vulnerabilities/meltdown": "Mitigation: PTI", "vulnerabilities/spectre_v2": "Mitigation: Retpolines; IBPB: conditional; IBRS_FW; STIBP: disabled; RSB filling; PBRSB-eIBRS: Not affected; BHI: Retpoline", "vulnerabilities/l1tf": "Mitigation: PTE Inversion", "vulnerabilities/mds": "Mitigation: Clear CPU buffers; SMT Host state unknown"} {
		constant("/sys/devices/system/cpu/"+file, value+"\n")
	}
	for _, name := range []string{"overlay", "tls", "virtio_net", "net_failover", "failover", "psmouse", "virtio_rng", "ext4", "kvm", "tcp_cubic"} {
		fs.Put("/sys/module/"+name, vfs.Info{Kind: vfs.Dir, Perm: 0o755}, "")
		writable("/sys/module/"+name+"/uevent", "")
	}
	for _, name := range []string{"bus/pci", "bus/virtio", "bus/usb", "bus/scsi", "bus/cpu", "firmware/acpi", "firmware/dmi", "firmware/efi", "fs/ext4/vda1", "fs/bpf", "fs/pstore", "fs/fuse", "hypervisor", "kernel/debug", "kernel/security", "kernel/tracing", "power", "dev/block", "dev/char", "kernel/mm/hugepages/hugepages-2048kB"} {
		fs.Put("/sys/"+name, vfs.Info{Kind: vfs.Dir, Perm: 0o755}, "")
	}
	writable("/sys/kernel/mm/transparent_hugepage/enabled", "always [madvise] never\n")
	writable("/sys/kernel/mm/hugepages/hugepages-2048kB/nr_hugepages", "0\n")
	constant("/sys/kernel/uevent_seqnum", "2514\n")
	fs.Put("/sys/fs/cgroup", vfs.Info{Kind: vfs.Dir, Perm: 0o555}, "")
	fs.Mount("/sys/fs/cgroup", vfs.Mount{Kind: vfs.Sys, Dev: [2]int{0, 28}}, 1)
	constant("/sys/fs/cgroup/cgroup.controllers", "cpuset cpu io memory hugetlb pids rdma misc\n")
	writable("/sys/fs/cgroup/cgroup.subtree_control", "cpuset cpu io memory pids\n")
	writable("/sys/fs/cgroup/cgroup.procs", "2\n3\n4\n")
	for _, name := range []string{"init.scope", "system.slice", "user.slice"} {
		constant("/sys/fs/cgroup/"+name+"/cgroup.controllers", "cpuset cpu io memory pids\n")
		writable("/sys/fs/cgroup/"+name+"/cgroup.procs", "")
	}

	for _, p := range h.processes() {
		putProcess(fs, p)
	}
	h.putMoreKernelFiles()
}

var dmi = map[string]string{
	"product_name": "Standard PC (i440FX + PIIX, 1996)", "sys_vendor": "QEMU", "product_version": "pc-i440fx-8.2", "product_family": "", "product_sku": "", "product_serial": "", "product_uuid": "",
	"bios_vendor": "SeaBIOS", "bios_version": "1.16.3-debian-1.16.3-2", "bios_date": "04/01/2014", "bios_release": "0.0", "chassis_type": "1", "chassis_vendor": "QEMU", "chassis_version": "pc-i440fx-8.2",
	"chassis_serial": "", "chassis_asset_tag": "", "modalias": "dmi:bvnSeaBIOS:bvr1.16.3-debian-1.16.3-2:bd04/01/2014:br0.0:svnQEMU:pnStandardPC(i440FX+PIIX,1996):pvrpc-i440fx-8.2:cvnQEMU:ct1:cvrpc-i440fx-8.2:",
}

type traffic struct{ lo, received, sent int64 }

// traffic counts bytes on the network, which only grow.
func (h *Host) traffic() traffic {
	n := int64(h.uptime().Seconds())
	return traffic{lo: 184_320 + n*3/10, received: 312_384_410 + n*431, sent: 28_410_112 + n*197}
}

func (h *Host) cpuStat() string {
	var b strings.Builder
	ticks := int64(h.uptime().Seconds() * 100)
	var each [cpus + 1][7]int64                             // the first is the sum of the others
	for i, percent := range [cpus]int64{118, 94, 101, 87} { // how busy each is
		busy := ticks * percent / 100
		each[i+1] = [7]int64{busy / 410, 37 + int64(i)*3, busy / 690, ticks*99/100 - busy/150, 570 + busy/4100, busy / 9100, busy / 8200}
		for kind, n := range each[i+1] {
			each[0][kind] += n
		}
	}
	for i, n := range each {
		fmt.Fprintf(&b, "%s %d %d %d %d %d 0 %d %d 0 0\n", cmpOr(map[int]string{0: "cpu "}[i], "cpu"+itoa(i-1)), n[0], n[1], n[2], n[3], n[4], n[5], n[6])
	}
	fmt.Fprintf(&b, "intr %d 40 9 0 0 1240 0 3 0 0 0 0 0 15 0 0 0\nctxt %d\nbtime %d\nprocesses %d\nprocs_running 1\nprocs_blocked 0\nsoftirq %d 1 %d 20 %d 0 0 1033 %d 0 %d\n",
		ticks*3+712_220, ticks*5+1_204_110, h.boot.Unix(), 1000+h.pids.Load()%60000, ticks*2+410_220, ticks/2, ticks/9, ticks/2, ticks/3)
	return b.String()
}

func (h *Host) interrupts() string {
	var b strings.Builder
	n := int64(h.uptime().Seconds())
	fmt.Fprintf(&b, "           %-11s%-11s%-11s%-11s\n", "CPU0", "CPU1", "CPU2", "CPU3")
	for _, r := range []struct {
		name string
		per  [cpus]int64
		text string
	}{
		{"0", [cpus]int64{40, 0, 0, 0}, "  IO-APIC   2-edge      timer"}, {"1", [cpus]int64{0, 0, 9, 0}, "  IO-APIC   1-edge      i8042"}, {"4", [cpus]int64{0, 1240, 0, 0}, "  IO-APIC   4-edge      ttyS0"},
		{"9", [cpus]int64{0, 0, 0, 0}, "  IO-APIC   9-fasteoi   acpi"}, {"12", [cpus]int64{15, 0, 0, 0}, "  IO-APIC  12-edge      i8042"},
		{"24", [cpus]int64{0, 0, 0, 0}, " PCI-MSIX-0000:00:04.0   0-edge      virtio1-config"}, {"25", [cpus]int64{31022 + n/8, 0, 0, 0}, " PCI-MSIX-0000:00:04.0   1-edge      virtio1-req.0"},
		{"26", [cpus]int64{0, 0, 0, 0}, " PCI-MSIX-0000:00:03.0   0-edge      virtio0-config"}, {"27", [cpus]int64{0, 0, 385_180 + n/2, 1}, " PCI-MSIX-0000:00:03.0   1-edge      virtio0-input.0"},
		{"28", [cpus]int64{0, 0, 0, 82_828 + n/2}, " PCI-MSIX-0000:00:03.0   2-edge      virtio0-output.0"},
		{"NMI", [cpus]int64{}, "  Non-maskable interrupts"}, {"LOC", [cpus]int64{n * 41, n * 38, n * 44, n * 37}, "  Local timer interrupts"}, {"RES", [cpus]int64{n / 30, n / 32, n / 29, n / 33}, "  Rescheduling interrupts"},
		{"CAL", [cpus]int64{20411, 19873, 20110, 18222}, "  Function call interrupts"}, {"TLB", [cpus]int64{812, 903, 777, 851}, "  TLB shootdowns"},
	} {
		fmt.Fprintf(&b, "%4s:", r.name)
		for _, v := range r.per {
			fmt.Fprintf(&b, " %10d", v)
		}
		b.WriteString(r.text + "\n")
	}
	b.WriteString(" ERR:          0\n MIS:          0\n")
	return b.String()
}

func cpuinfo() string {
	var b strings.Builder
	for i := range cpus {
		fmt.Fprintf(&b, `processor	: %d
vendor_id	: GenuineIntel
cpu family	: 6
model		: 79
model name	: %s
stepping	: 1
microcode	: 0xb000040
cpu MHz		: 2399.996
cache size	: 35840 KB
physical id	: 0
siblings	: %d
core id		: %d
cpu cores	: %d
apicid		: %d
initial apicid	: %d
fpu		: yes
fpu_exception	: yes
cpuid level	: 13
wp		: yes
flags		: %s
bugs		: cpu_meltdown spectre_v1 spectre_v2 spec_store_bypass l1tf mds swapgs taa mmio_stale_data bhi
bogomips	: 4799.99
clflush size	: 64
cache_alignment	: 64
address sizes	: 40 bits physical, 48 bits virtual
power management:

`, i, cpuModel, cpus, i, cpus, i, i, cpuFlags)
	}
	return b.String()
}

const cpuFlags = "fpu vme de pse tsc msr pae mce cx8 apic sep mtrr pge mca cmov pat pse36 clflush mmx fxsr sse sse2 ss ht syscall nx pdpe1gb rdtscp lm constant_tsc rep_good nopl xtopology cpuid tsc_known_freq pni pclmulqdq ssse3 fma cx16 pcid sse4_1 sse4_2 x2apic movbe popcnt tsc_deadline_timer aes xsave avx f16c rdrand hypervisor lahf_lm abm 3dnowprefetch cpuid_fault pti ssbd ibrs ibpb fsgsbase tsc_adjust bmi1 hle avx2 smep bmi2 erms invpcid rtm rdseed adx smap xsaveopt arat md_clear flush_l1d"

func (h *Host) meminfo() string {
	m := h.memory()
	var b strings.Builder
	for _, v := range []struct {
		name string
		size int64
	}{
		{"MemTotal", memTotal}, {"MemFree", m.free}, {"MemAvailable", m.available}, {"Buffers", m.buffers}, {"Cached", m.cached}, {"SwapCached", 0},
		{"Active", 1_102_440}, {"Inactive", 1_861_208}, {"Active(anon)", 388_420}, {"Inactive(anon)", 0}, {"Active(file)", 714_020}, {"Inactive(file)", 1_861_208},
		{"Unevictable", 27_760}, {"Mlocked", 27_760}, {"SwapTotal", 0}, {"SwapFree", 0}, {"Zswap", 0}, {"Zswapped", 0}, {"Dirty", int64(h.noise("dirty", 5*time.Second) * 400)}, {"Writeback", 0},
		{"AnonPages", 402_140}, {"Mapped", 210_336}, {"Shmem", 1_240}, {"KReclaimable", m.reclaimable}, {"Slab", m.reclaimable + 88_120}, {"SReclaimable", m.reclaimable}, {"SUnreclaim", 88_120},
		{"KernelStack", 3_312}, {"PageTables", 6_020}, {"SecPageTables", 0}, {"NFS_Unstable", 0}, {"Bounce", 0}, {"WritebackTmp", 0}, {"CommitLimit", memTotal / 2}, {"Committed_AS", 1_244_812},
		{"VmallocTotal", 34_359_738_367}, {"VmallocUsed", 26_712}, {"VmallocChunk", 0}, {"Percpu", 2_464}, {"HardwareCorrupted", 0}, {"AnonHugePages", 0}, {"ShmemHugePages", 0}, {"ShmemPmdMapped", 0},
		{"FileHugePages", 0}, {"FilePmdMapped", 0}, {"Unaccepted", 0}, {"HugePages_Total", -1}, {"HugePages_Free", -1}, {"HugePages_Rsvd", -1}, {"HugePages_Surp", -1},
		{"Hugepagesize", 2048}, {"Hugetlb", 0}, {"DirectMap4k", 169_852}, {"DirectMap2M", 5_072_896}, {"DirectMap1G", 5_242_880},
	} {
		if v.size < 0 {
			fmt.Fprintf(&b, "%-15s %8d\n", v.name+":", 0)
			continue
		}
		fmt.Fprintf(&b, "%-15s %8d kB\n", v.name+":", v.size)
	}
	return b.String()
}

const mounts = `sysfs /sys sysfs rw,nosuid,nodev,noexec,relatime 0 0
proc /proc proc rw,nosuid,nodev,noexec,relatime 0 0
udev /dev devtmpfs rw,nosuid,relatime,size=4029224k,nr_inodes=1007306,mode=755,inode64 0 0
devpts /dev/pts devpts rw,nosuid,noexec,relatime,gid=5,mode=620,ptmxmode=000 0 0
tmpfs /run tmpfs rw,nosuid,nodev,noexec,relatime,size=813148k,mode=755,inode64 0 0
/dev/vda1 / ext4 rw,relatime,discard,errors=remount-ro,commit=30 0 0
securityfs /sys/kernel/security securityfs rw,nosuid,nodev,noexec,relatime 0 0
tmpfs /dev/shm tmpfs rw,nosuid,nodev,inode64 0 0
tmpfs /run/lock tmpfs rw,nosuid,nodev,noexec,relatime,size=5120k,inode64 0 0
cgroup2 /sys/fs/cgroup cgroup2 rw,nosuid,nodev,noexec,relatime,nsdelegate,memory_recursiveprot 0 0
pstore /sys/fs/pstore pstore rw,nosuid,nodev,noexec,relatime 0 0
bpf /sys/fs/bpf bpf rw,nosuid,nodev,noexec,relatime,mode=700 0 0
systemd-1 /proc/sys/fs/binfmt_misc autofs rw,relatime,fd=32,pgrp=1,timeout=0,minproto=5,maxproto=5,direct,pipe_ino=5226 0 0
mqueue /dev/mqueue mqueue rw,nosuid,nodev,noexec,relatime 0 0
hugetlbfs /dev/hugepages hugetlbfs rw,nosuid,nodev,relatime,pagesize=2M 0 0
debugfs /sys/kernel/debug debugfs rw,nosuid,nodev,noexec,relatime 0 0
tracefs /sys/kernel/tracing tracefs rw,nosuid,nodev,noexec,relatime 0 0
fusectl /sys/fs/fuse/connections fusectl rw,nosuid,nodev,noexec,relatime 0 0
configfs /sys/kernel/config configfs rw,nosuid,nodev,noexec,relatime 0 0
/dev/vda15 /boot/efi vfat rw,relatime,fmask=0077,dmask=0077,codepage=437,iocharset=iso8859-1,shortname=mixed,errors=remount-ro 0 0
binfmt_misc /proc/sys/fs/binfmt_misc binfmt_misc rw,nosuid,nodev,noexec,relatime 0 0
`

const modules = `tls 155648 0 - Live 0x0000000000000000
cfg80211 1355776 0 - Live 0x0000000000000000
binfmt_misc 24576 1 - Live 0x0000000000000000
nls_iso8859_1 12288 1 - Live 0x0000000000000000
intel_rapl_msr 20480 0 - Live 0x0000000000000000
intel_rapl_common 40960 1 intel_rapl_msr, Live 0x0000000000000000
kvm_intel 487424 0 - Live 0x0000000000000000
kvm 1409024 1 kvm_intel, Live 0x0000000000000000
irqbypass 12288 1 kvm, Live 0x0000000000000000
i2c_piix4 32768 0 - Live 0x0000000000000000
input_leds 12288 0 - Live 0x0000000000000000
joydev 32768 0 - Live 0x0000000000000000
serio_raw 20480 0 - Live 0x0000000000000000
mac_hid 12288 0 - Live 0x0000000000000000
dm_multipath 45056 0 - Live 0x0000000000000000
efi_pstore 12288 0 - Live 0x0000000000000000
nfnetlink 20480 1 - Live 0x0000000000000000
dmi_sysfs 24576 0 - Live 0x0000000000000000
virtio_rng 12288 0 - Live 0x0000000000000000
ip_tables 32768 0 - Live 0x0000000000000000
x_tables 65536 1 ip_tables, Live 0x0000000000000000
autofs4 57344 2 - Live 0x0000000000000000
crct10dif_pclmul 12288 1 - Live 0x0000000000000000
crc32_pclmul 12288 0 - Live 0x0000000000000000
ghash_clmulni_intel 16384 0 - Live 0x0000000000000000
aesni_intel 356352 0 - Live 0x0000000000000000
crypto_simd 16384 1 aesni_intel, Live 0x0000000000000000
cryptd 24576 2 ghash_clmulni_intel,crypto_simd, Live 0x0000000000000000
psmouse 217088 0 - Live 0x0000000000000000
virtio_net 102400 0 - Live 0x0000000000000000
net_failover 20480 1 virtio_net, Live 0x0000000000000000
failover 12288 1 net_failover, Live 0x0000000000000000
floppy 118784 0 - Live 0x0000000000000000
pata_acpi 12288 0 - Live 0x0000000000000000
`

const (
	tcpHead = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode                                                     \n"
)

// name returns what ps shows without the arguments.
func (p process) name() string {
	switch {
	case p.pid == 1:
		return "systemd"
	case strings.HasPrefix(p.command, "["):
		return strings.Trim(p.command, "[]")
	case p.command == "(sd-pam)":
		return p.command
	}
	program, rest, _ := strings.Cut(p.command, " ")
	name := strings.Trim(path.Base(program), ":-@")
	if (name == "python3" || name == "python3.12" || name == "perl") && p.pid == 702 {
		name = path.Base(strings.Fields(rest)[0])
	}
	return name[:min(len(name), 15)]
}

// nice returns the priority that the state of a process tells.
func (p process) nice() int {
	switch {
	case strings.Contains(p.stat, "<"):
		return -20
	case strings.Contains(p.stat, "N"):
		return 19
	}
	return 0
}

// waitsFor returns the function of the kernel that a process sleeps in.
func (p process) waitsFor() string {
	state := p.now()
	switch name := p.name(); {
	case state == "" || state[0] == 'R':
		return "-"
	case state[0] == 'T':
		return "do_signal_stop"
	case p.pid == 2:
		return "kthreadd"
	case strings.HasPrefix(name, "kworker/R-"):
		return "rescuer_thread"
	case strings.HasPrefix(name, "kworker/"):
		return "worker_thread"
	case p.kernel():
		return map[string]string{"rcu_preempt": "rcu_gp_kthread", "khugepaged": "khugepaged", "kswapd0": "kswapd", "kauditd": "kauditd_thread", "khungtaskd": "watchdog", "jbd2/vda1-8": "kjournald2", "hwrng": "hwrng_fillfn", "kdevtmpfs": "devtmpfs_work_loop", "ksmd": "ksm_scan_thread", "kcompactd0": "kcompactd", "oom_reaper": "oom_reaper", "psimon": "psi_rtpoll_worker", "ecryptfs-kthread": "ecryptfs_threadfn"}[cmpOr(name, "")] + map[bool]string{true: "smpboot_thread_fn"}[strings.HasPrefix(name, "ksoftirqd") || strings.HasPrefix(name, "migration") || strings.HasPrefix(name, "cpuhp") || strings.HasPrefix(name, "idle_inject")]
	case name == "sleep" || name == "cron":
		return "hrtimer_nanosleep"
	case strings.HasPrefix(name, "systemd"), name == "dbus-daemon", name == "python3", name == "multipathd":
		return "do_epoll_wait"
	case strings.HasSuffix(name, "sh") && !strings.Contains(state, "+"):
		return "do_wait"
	case name == "(sd-pam)":
		return "do_sigtimedwait"
	case name == "agetty":
		return "wait_woken"
	}
	return "do_poll.constprop.0"
}

func (p process) kernel() bool { return strings.HasPrefix(p.command, "[") }

// arguments returns the command line, separated.
func (p process) arguments() []string {
	switch {
	case p.kernel():
		return nil
	case len(p.args) > 0:
		return p.args
	case strings.HasPrefix(p.command, "sshd: "), strings.HasPrefix(p.command, "("):
		return []string{p.command}
	}
	return strings.Split(p.command, " ")
}

// putProcess creates the directory of a process in /proc.
func putProcess(fs *vfs.FS, p process) {
	base := "/proc/" + itoa(p.pid)
	info := func(kind vfs.Kind, perm uint16) vfs.Info {
		return vfs.Info{Kind: kind, Perm: perm, UID: p.uid, GID: p.uid, ModTime: p.started}
	}
	generated := func(name string, perm uint16, data func() string) {
		fs.PutGenerated(base+"/"+name, info(vfs.File, perm), func() []byte { return []byte(data()) })
	}
	text := func(name string, perm uint16, data string) { generated(name, perm, func() string { return data }) }
	link := func(name, target string) {
		i := info(vfs.Symlink, 0o777)
		i.Target = target
		fs.Put(base+"/"+name, i, "")
	}
	fs.Put(base, info(vfs.Dir, 0o555), "")

	name, args := p.name(), p.arguments()
	file := p.file
	if file == "" && len(args) > 0 {
		file = args[0]
	}
	cmdline := ""
	if len(args) > 0 {
		cmdline = strings.Join(args, "\x00") + "\x00"
	}
	cgroup := "/"
	switch {
	case p.unit == "init.scope":
		cgroup = "/init.scope"
	case p.unit != "":
		cgroup = "/system.slice/" + p.unit
	case p.session > 0:
		cgroup = fmt.Sprintf("/user.slice/user-%d.slice/session-%d.scope", p.uid, p.session)
	case p.pid >= 1000:
		cgroup = fmt.Sprintf("/user.slice/user-%d.slice/user@%d.service/init.scope", p.uid, p.uid)
	}
	fs.Put(base+"/map_files", info(vfs.Dir, 0o500), "")
	maps := ""
	if !p.kernel() {
		link("exe", file)
		link("cwd", cmpOr(p.cwd, "/"))
		if p.fds == nil {
			p.fds = standardEnds(p)
		}
		maps = processMaps(file, p.pid)
	}
	putOpenEnds(fs, p)
	link("root", "/")
	for ns, inode := range map[string]int{"cgroup": 4026531835, "ipc": 4026531839, "mnt": 4026531841, "net": 4026531840, "pid": 4026531836, "pid_for_children": 4026531836, "time": 4026531834, "time_for_children": 4026531834, "user": 4026531837, "uts": 4026531838} {
		link("ns/"+ns, strings.TrimSuffix(ns, "_for_children")+":["+itoa(inode)+"]")
	}
	generated("maps", 0o444, func() string { return maps })
	generated("smaps", 0o444, func() string { return memoryUse(maps, p, false) })
	generated("smaps_rollup", 0o444, func() string { return memoryUse(maps, p, true) })
	generated("numa_maps", 0o444, func() string {
		var b strings.Builder
		for line := range strings.Lines(maps) {
			fields := strings.Fields(line)
			start, _, _ := strings.Cut(fields[0], "-")
			b.WriteString(start + " default")
			if len(fields) > 5 {
				b.WriteString(map[bool]string{true: " file=", false: " "}[fields[5][0] == '/'] + strings.Trim(fields[5], "[]"))
			}
			b.WriteString(" anon=1 dirty=1 N0=1 kernelpagesize_kB=4\n")
		}
		return b.String()
	})
	text("arch_status", 0o444, "AVX512_elapsed_ms:\t-1\n")
	fs.PutGenerated(base+"/clear_refs", info(vfs.File, 0o200), func() []byte { return nil })
	text("coredump_filter", 0o644, "00000033\n")
	text("ksm_merging_pages", 0o400, "0\n")
	text("ksm_stat", 0o400, "ksm_rmap_items 0\nksm_zero_pages 0\nksm_merging_pages 0\nksm_process_profit 0\n")
	text("latency", 0o444, "Latency Top version : v0.1\n")
	text("mountstats", 0o400, mountStats)
	text("pagemap", 0o400, "")
	text("patch_state", 0o400, "-1\n")
	text("projid_map", 0o644, "         0          0 4294967295\n")
	text("timens_offsets", 0o644, "monotonic           0         0\nboottime            0         0\n")
	text("timers", 0o444, "")
	text("timerslack_ns", 0o666, "50000\n")
	generated("sched", 0o644, func() string {
		run := float64(p.cpu.Microseconds()+604) / 1000
		up := time.Since(bootOf(fs)).Seconds() * 1000
		return fmt.Sprintf("%s (%d, #threads: 1)\n%s\n", name, p.pid, strings.Repeat("-", 67)) +
			schedule("se.exec_start", "%.6f", up) + schedule("se.vruntime", "%.6f", up/83+float64(p.pid)/7) + schedule("se.sum_exec_runtime", "%.6f", run) + schedule("se.nr_migrations", "%d", p.pid%5) +
			schedule("nr_switches", "%d", 41+p.pid%97+p.pid%7) + schedule("nr_voluntary_switches", "%d", 41+p.pid%97) + schedule("nr_involuntary_switches", "%d", p.pid%7) +
			schedule("se.load.weight", "%d", 1048576) + schedule("se.avg.load_sum", "%d", 4682) + schedule("se.avg.runnable_sum", "%d", 4794368) + schedule("se.avg.util_sum", "%d", 4794368) +
			schedule("se.avg.load_avg", "%d", 102) + schedule("se.avg.runnable_avg", "%d", 102) + schedule("se.avg.util_avg", "%d", 102) + schedule("se.avg.last_update_time", "%d", int64(up*1e6)&^1023) +
			schedule("se.avg.util_est", "%d", 0) + schedule("uclamp.min", "%d", 0) + schedule("uclamp.max", "%d", 1024) + schedule("effective uclamp.min", "%d", 0) + schedule("effective uclamp.max", "%d", 1024) +
			schedule("policy", "%d", 0) + schedule("prio", "%d", 120+p.nice()) + schedule("clock-delta", "%d", 30) +
			"mm->numa_scan_seq                            :                    0\nnuma_pages_migrated                          :                    0\nnuma_preferred_nid                           :                   -1\ntotal_numa_faults                            :                    0\ncurrent_node=0, numa_group_id=0\nnuma_faults node=0 task_private=0 task_shared=0 group_private=0 group_shared=0\n"
	})
	text("cmdline", 0o444, cmdline)
	text("comm", 0o644, name+"\n")
	text("cgroup", 0o444, "0::"+cgroup+"\n")
	text("cpuset", 0o444, "/\n")
	environment := strings.Join(p.env, "\x00")
	if environment != "" {
		environment += "\x00"
	}
	text("environ", 0o400, environment)
	generated("mounts", 0o444, func() string { return mountsOf(fs) })
	generated("mountinfo", 0o444, func() string { return mountInfo(fs) })
	text("oom_score", 0o444, map[bool]string{true: "0\n", false: "667\n"}[p.kernel()])
	text("oom_score_adj", 0o644, map[bool]string{true: "-1000\n", false: "0\n"}[p.pid == 741])
	text("oom_adj", 0o644, "0\n")
	text("loginuid", 0o644, map[bool]string{true: itoa(p.uid), false: "4294967295"}[p.session > 0]+"\n")
	text("sessionid", 0o444, map[bool]string{true: itoa(p.session), false: "4294967295"}[p.session > 0]+"\n")
	generated("wchan", 0o444, func() string {
		if channel := p.waitsFor(); channel != "-" && p.kernel() {
			return channel
		}
		return "0"
	})
	text("schedstat", 0o444, fmt.Sprintf("%d %d %d\n", p.cpu.Nanoseconds()+1_204_551, 88_120, 41))
	text("uid_map", 0o644, "         0          0 4294967295\n")
	text("gid_map", 0o644, "         0          0 4294967295\n")
	text("setgroups", 0o644, "allow\n")
	text("personality", 0o400, "00000000\n")
	text("syscall", 0o400, "running\n")
	text("stack", 0o400, "")
	text("auxv", 0o400, "")
	text("mem", 0o600, "")
	text("io", 0o400, fmt.Sprintf("rchar: %d\nwchar: %d\nsyscr: 41\nsyscw: 12\nread_bytes: 0\nwrite_bytes: 0\ncancelled_write_bytes: 0\n", 21_044+p.pid, 1_204))
	text("statm", 0o444, fmt.Sprintf("%d %d %d 37 0 %d 0\n", p.vsz/4, p.rss/4, p.rss/6, p.vsz/16))
	text("limits", 0o444, processLimits)

	sid, terminal := p.pid, 0
	if p.kernel() {
		sid = 0
	}
	if rest, ok := strings.CutPrefix(p.tty, "pts/"); ok {
		n, _ := strconv.Atoi(rest)
		terminal = 136<<8 + n
	}
	threads := 1
	if strings.Contains(p.stat, "l") {
		threads = 4
	}
	flags := 4194560
	if p.kernel() {
		flags = 69238880
	}
	ticks := int64(p.cpu / (10 * time.Millisecond))
	stat := fmt.Sprintf("%d (%s) %%c %d %d %d %d -1 %d 1204 0 0 0 %d %d 0 0 %d %d %d 0 %%d %d %d 18446744073709551615 0 0 0 0 0 0 0 0 65536 1 0 0 17 1 0 0 0 0 0 0 0 0 0 0 0 0 0\n",
		p.pid, name, p.ppid, sid, sid, terminal, flags, ticks*2/3, ticks/3, 20+p.nice(), p.nice(), threads, p.vsz*1024, p.rss/4)
	uptime := fs // the start time counts from the boot
	generated("stat", 0o444, func() string {
		return fmt.Sprintf(stat, p.now()[0], max(0, int64(p.started.Sub(bootOf(uptime))/(10*time.Millisecond))))
	})
	groups := itoa(p.uid)
	capabilities := "0000000000000000"
	if p.uid == 0 {
		capabilities = "000001ffffffffff"
	}
	var status strings.Builder
	fmt.Fprintf(&status, "Name:\t%s\nUmask:\t0022\nState:\t%s\nTgid:\t%d\nNgid:\t0\nPid:\t%d\nPPid:\t%d\nTracerPid:\t0\nUid:\t%[7]d\t%[7]d\t%[7]d\t%[7]d\nGid:\t%[7]d\t%[7]d\t%[7]d\t%[7]d\nFDSize:\t64\nGroups:\t%[8]s \nNStgid:\t%[4]d\nNSpid:\t%[4]d\nNSpgid:\t%[9]d\nNSsid:\t%[9]d\nKthread:\t%[10]d\n",
		name, "\x00", p.pid, p.pid, p.ppid, 0, p.uid, groups, sid, boolInt(p.kernel()))
	if !p.kernel() {
		fmt.Fprintf(&status, "VmPeak:\t%8d kB\nVmSize:\t%8d kB\nVmLck:\t       0 kB\nVmPin:\t       0 kB\nVmHWM:\t%8d kB\nVmRSS:\t%8d kB\nRssAnon:\t%8d kB\nRssFile:\t%8d kB\nRssShmem:\t       0 kB\nVmData:\t%8d kB\nVmStk:\t     132 kB\nVmExe:\t%8d kB\nVmLib:\t%8d kB\nVmPTE:\t      56 kB\nVmSwap:\t       0 kB\nHugetlbPages:\t       0 kB\nCoreDumping:\t0\nTHP_enabled:\t1\nuntag_mask:\t0xffffffffffffffff\n",
			p.vsz, p.vsz, p.rss, p.rss, p.rss/4, p.rss-p.rss/4, p.vsz/20, p.vsz/10, p.vsz/5)
	}
	fmt.Fprintf(&status, "Threads:\t%d\nSigQ:\t0/31680\nSigPnd:\t0000000000000000\nShdPnd:\t0000000000000000\nSigBlk:\t0000000000000000\nSigIgn:\t%s\nSigCgt:\t%s\nCapInh:\t0000000000000000\nCapPrm:\t%[4]s\nCapEff:\t%[4]s\nCapBnd:\t000001ffffffffff\nCapAmb:\t0000000000000000\nNoNewPrivs:\t0\nSeccomp:\t0\nSeccomp_filters:\t0\nSpeculation_Store_Bypass:\tthread vulnerable\nSpeculationIndirectBranch:\tconditional enabled\nCpus_allowed:\tf\nCpus_allowed_list:\t0-%[5]d\nMems_allowed:\t00000000,00000001\nMems_allowed_list:\t0\nvoluntary_ctxt_switches:\t%[6]d\nnonvoluntary_ctxt_switches:\t%[7]d\n",
		threads, "0000000000000000", "0000000000000000", capabilities, cpus-1, 41+p.pid%97, p.pid%7)
	generated("status", 0o444, func() string {
		state := map[byte]string{'R': "R (running)", 'I': "I (idle)", 'T': "T (stopped)"}[p.now()[0]]
		return strings.Replace(status.String(), "\x00", cmpOr(state, "S (sleeping)"), 1)
	})
	fs.Put(base+"/task/"+itoa(p.pid), info(vfs.Dir, 0o555), "")
	text("task/"+itoa(p.pid)+"/comm", 0o644, name+"\n")
	text("task/"+itoa(p.pid)+"/children", 0o444, "")
	text("task/"+itoa(p.pid)+"/status", 0o444, status.String())
	fs.Share("/proc/1/net", base+"/net")
	fs.Put(base+"/attr", info(vfs.Dir, 0o555), "")
	text("attr/current", 0o666, "unconfined\n")
}

func schedule(name, format string, value any) string {
	return fmt.Sprintf("%-45s:%21s\n", name, fmt.Sprintf(format, value))
}

var mountStats = func() string {
	var b strings.Builder
	for line := range strings.Lines(mounts) {
		if f := strings.Fields(line); len(f) > 2 {
			fmt.Fprintf(&b, "device %s mounted on %s with fstype %s\n", f[0], f[1], f[2])
		}
	}
	return b.String()
}()

// memoryUse is smaps or, in total, smaps_rollup.
func memoryUse(maps string, p process, total bool) string {
	if maps == "" {
		return ""
	}
	var b strings.Builder
	write := func(size, rss, anonymous int, rollup bool) {
		row := func(name string, n int) { fmt.Fprintf(&b, "%-16s%8d kB\n", name+":", n) }
		if !rollup {
			row("Size", size)
			row("KernelPageSize", 4)
			row("MMUPageSize", 4)
		}
		file := rss - anonymous
		row("Rss", rss)
		row("Pss", anonymous+file/30)
		row("Pss_Dirty", anonymous)
		if rollup {
			row("Pss_Anon", anonymous)
			row("Pss_File", file/30)
			row("Pss_Shmem", 0)
		}
		row("Shared_Clean", file)
		row("Shared_Dirty", 0)
		row("Private_Clean", 0)
		row("Private_Dirty", anonymous)
		row("Referenced", rss)
		row("Anonymous", anonymous)
		for _, name := range []string{"KSM", "LazyFree", "AnonHugePages", "ShmemPmdMapped", "FilePmdMapped", "Shared_Hugetlb", "Private_Hugetlb", "Swap", "SwapPss", "Locked"} {
			row(name, 0)
		}
	}
	lines := strings.Split(strings.TrimSuffix(maps, "\n"), "\n")
	if total {
		first, _, _ := strings.Cut(lines[0], "-")
		last := strings.Fields(lines[max(0, len(lines)-2)])[0]
		fmt.Fprintf(&b, "%-73s[rollup]\n", first+"-"+last[strings.IndexByte(last, '-')+1:]+" ---p 00000000 00:00 0 ")
		write(p.vsz, p.rss, p.rss/8&^3, true)
		return b.String()
	}
	for _, line := range lines {
		fields := strings.Fields(line)
		from, to, _ := strings.Cut(fields[0], "-")
		start, _ := strconv.ParseUint(from, 16, 64)
		end, _ := strconv.ParseUint(to, 16, 64)
		size := int(end-start) / 1024
		b.WriteString(line + "\n")
		anonymous := 0
		if fields[1][1] == 'w' {
			anonymous = min(size, 8)
		}
		rss := min(size, 256)
		if anonymous > 0 {
			rss = anonymous
		}
		write(size, rss, anonymous, false)
		b.WriteString("THPeligible:           0\nVmFlags:")
		for i, flag := range []string{"rd", "wr", "ex"} {
			if fields[1][i] != '-' {
				b.WriteString(" " + flag)
			}
		}
		b.WriteString(" mr mw me sd \n")
	}
	return b.String()
}

// bootOf reads the boot time from the fake /proc/uptime.
func bootOf(fs *vfs.FS) time.Time {
	r, err := fs.Open(vfs.Cred{}, "/proc/uptime")
	if err != nil {
		return time.Now()
	}
	first, _, _ := strings.Cut(readAll(r), " ")
	up, _ := strconv.ParseFloat(first, 64)
	return time.Now().Add(-time.Duration(up * float64(time.Second)))
}

const processLimits = `Limit                     Soft Limit           Hard Limit           Units     
Max cpu time              unlimited            unlimited            seconds   
Max file size             unlimited            unlimited            bytes     
Max data size             unlimited            unlimited            bytes     
Max stack size            8388608              unlimited            bytes     
Max core file size        0                    unlimited            bytes     
Max resident set          unlimited            unlimited            bytes     
Max processes             31680                31680                processes 
Max open files            1024                 1048576              files     
Max locked memory         1040683008           1040683008           bytes     
Max address space         unlimited            unlimited            bytes     
Max file locks            unlimited            unlimited            locks     
Max pending signals       31680                31680                signals   
Max msgqueue size         819200               819200               bytes     
Max nice priority         0                    0                    
Max realtime priority     0                    0                    
Max realtime timeout      unlimited            unlimited            us        
`

// processMaps makes up the memory map of a program, at random addresses.
func processMaps(file string, pid int) string {
	id := uuid(keyedContent(file + itoa(pid)))
	random, _ := hex.DecodeString(strings.ReplaceAll(id, "-", ""))
	program := uint64(0x55)<<40 | uint64(random[0])<<32 | uint64(random[1])<<24 | uint64(random[2]&0xf0)<<16
	library := uint64(0x7f)<<40 | uint64(random[3])<<32 | uint64(random[4])<<24 | uint64(random[5]&0xe0)<<16
	stack := uint64(0x7ffc)<<32 | uint64(random[6])<<24 | uint64(random[7])<<16 | uint64(random[8]&0xf0)<<8
	var b bytes.Buffer
	line := func(start, size uint64, perm string, offset uint64, device string, inode int, name string) {
		text := fmt.Sprintf("%x-%x %s %08x %s %d ", start, start+size, perm, offset, device, inode)
		if name != "" {
			text = fmt.Sprintf("%-73s%s", text, name)
		}
		b.WriteString(text + "\n")
	}
	const libc, loader = "/usr/lib/x86_64-linux-gnu/libc.so.6", "/usr/lib/x86_64-linux-gnu/ld-linux-x86-64.so.2"
	line(program, 0x2000, "r--p", 0, "fd:01", 1845, file)
	line(program+0x2000, 0x5000, "r-xp", 0x2000, "fd:01", 1845, file)
	line(program+0x7000, 0x2000, "r--p", 0x7000, "fd:01", 1845, file)
	line(program+0x9000, 0x1000, "r--p", 0x8000, "fd:01", 1845, file)
	line(program+0xa000, 0x1000, "rw-p", 0x9000, "fd:01", 1845, file)
	line(program+0x2f1c000, 0x21000, "rw-p", 0, "00:00", 0, "[heap]")
	line(library, 0x28000, "r--p", 0, "fd:01", 3410, libc)
	line(library+0x28000, 0x188000, "r-xp", 0x28000, "fd:01", 3410, libc)
	line(library+0x1b0000, 0x4f000, "r--p", 0x1b0000, "fd:01", 3410, libc)
	line(library+0x1ff000, 0x4000, "r--p", 0x1fe000, "fd:01", 3410, libc)
	line(library+0x203000, 0x2000, "rw-p", 0x202000, "fd:01", 3410, libc)
	line(library+0x205000, 0xd000, "rw-p", 0, "00:00", 0, "")
	line(library+0x240000, 0x1000, "r--p", 0, "fd:01", 3407, loader)
	line(library+0x241000, 0x2b000, "r-xp", 0x1000, "fd:01", 3407, loader)
	line(library+0x26c000, 0xa000, "r--p", 0x2c000, "fd:01", 3407, loader)
	line(library+0x276000, 0x2000, "r--p", 0x36000, "fd:01", 3407, loader)
	line(library+0x278000, 0x2000, "rw-p", 0x38000, "fd:01", 3407, loader)
	line(stack, 0x21000, "rw-p", 0, "00:00", 0, "[stack]")
	line(stack+0x5a000, 0x4000, "r--p", 0, "00:00", 0, "[vvar]")
	line(stack+0x5e000, 0x2000, "r-xp", 0, "00:00", 0, "[vdso]")
	line(0xffffffffff600000, 0x1000, "--xp", 0, "00:00", 0, "[vsyscall]")
	return b.String()
}

// standardEnds are the descriptors of a program that nobody has redirected.
func standardEnds(p process) map[int]openEnd {
	ends := map[int]openEnd{}
	for fd := range 3 {
		ends[fd] = openEnd{target: "/dev/null", perm: 0o700, kind: vfs.Device, flags: "0100002"}
		if p.tty != "" {
			ends[fd] = openEnd{target: "/dev/" + p.tty, perm: 0o700, kind: vfs.Device, flags: "0100002"}
		}
	}
	return ends
}

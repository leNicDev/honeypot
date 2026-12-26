package shell

import (
	"slices"
	"strconv"
	"strings"
	"time"
)

// Programs that measure or list the hardware.

// statHeader is the first line of the programs of the package sysstat.
func (c *call) statHeader() {
	c.printf("Linux %s (%s) \t%s \t_x86_64_\t(%d CPU)\n\n", kernel, c.hostname(), time.Now().UTC().Format("01/02/06"), cpus)
}

// interval reads the numbers at the end of such a command line. Without any,
// there is one report about the time since the start.
func (c *call) interval(args []string) (pause time.Duration, count int, others []string, ok bool) {
	var numbers []int
	for _, arg := range args {
		if n, err := strconv.Atoi(arg); err == nil && len(numbers) < 2 {
			if n < 0 || n == 0 && len(numbers) > 0 {
				return 0, 0, nil, false
			}
			numbers = append(numbers, n)
		} else {
			others = append(others, arg)
		}
	}
	switch len(numbers) {
	case 0:
		return 0, 1, others, true
	case 1:
		return time.Duration(numbers[0]) * time.Second, -1, others, true
	}
	return time.Duration(numbers[0]) * time.Second, numbers[1], others, true
}

// counters are the numbers of /proc/stat and /proc/diskstats at one time.
type counters struct {
	at    time.Duration // since the start
	cpu   map[string][]float64
	disks map[string][]float64
	names []string // of the disks
}

func (c *call) measure() counters {
	s := counters{at: c.Host.uptime(), cpu: map[string][]float64{}, disks: map[string][]float64{}}
	numbers := func(fields []string) []float64 {
		list := make([]float64, max(len(fields), 20))
		for i, f := range fields {
			list[i], _ = strconv.ParseFloat(f, 64)
		}
		return list
	}
	text := c.read("/proc/stat")
	for line := range strings.Lines(text) {
		if f := strings.Fields(line); len(f) > 7 && strings.HasPrefix(f[0], "cpu") {
			s.cpu[f[0]] = numbers(f[1:])
		}
	}
	text = c.read("/proc/diskstats")
	for line := range strings.Lines(text) {
		if f := strings.Fields(line); len(f) > 10 {
			s.names = append(s.names, f[2])
			s.disks[f[2]] = numbers(f[3:])
		}
	}
	return s
}

// share returns which part of the time a CPU spent on each kind of work, in
// percent.
func (s counters) share(before counters, cpu string) []float64 {
	list := make([]float64, 10)
	total := 0.0
	for i := range list {
		list[i] = s.cpu[cpu][i]
		if old := before.cpu[cpu]; old != nil {
			list[i] = max(0, list[i]-old[i])
		}
		total += list[i]
	}
	for i := range list {
		if list[i] = list[i] / max(total, 1) * 100; total == 0 && i == 3 {
			list[i] = 100
		}
	}
	return list
}

// reports calls show for every report.
func (c *call) reports(pause time.Duration, count int, sinceStart bool, show func(now, before counters)) {
	var before counters
	if !sinceStart && pause > 0 {
		before = c.measure()
		c.wait(pause)
	}
	for i := 0; c.alive() && (count < 0 || i < count); i++ {
		if i > 0 {
			c.wait(pause)
			if !c.alive() {
				return
			}
		}
		now := c.measure()
		show(now, before)
		before = now
	}
}

func iostat(c *call) int {
	opts := ""
	var words []string
	for _, arg := range c.args[1:] {
		if letters, ok := strings.CutPrefix(arg, "-"); ok && letters != "" && !strings.HasPrefix(letters, "-") {
			if at := strings.IndexFunc(letters, func(r rune) bool { return !strings.ContainsRune("cdhkmNpstVxyz", r) }); at >= 0 {
				c.replay("iostat --help")
				return 1
			}
			opts += letters
		} else if !strings.HasPrefix(arg, "--") {
			words = append(words, arg)
		}
	}
	has := func(option string) bool { return strings.Contains(opts, option) }
	if has("V") {
		c.replay("iostat --version")
		return 0
	}
	pause, count, devices, ok := c.interval(words)
	if !ok {
		c.replay("iostat --help")
		return 1
	}
	for i := range devices {
		devices[i] = strings.TrimPrefix(devices[i], "/dev/")
	}
	unit, scale := "kB", 2.0
	if has("m") {
		unit, scale = "MB", 2048
	}
	c.statHeader()
	c.reports(pause, count, !has("y"), func(now, before counters) {
		if has("t") {
			c.printf("%s\n", time.Now().UTC().Format("01/02/06 15:04:05"))
		}
		if !has("d") || has("c") {
			s := now.share(before, "cpu")
			c.printf("avg-cpu:  %%user   %%nice %%system %%iowait  %%steal   %%idle\n         %7.2f %7.2f %7.2f %7.2f %7.2f %7.2f\n\n", s[0], s[1], s[2]+s[5]+s[6], s[4], s[7], s[3])
		}
		if has("c") && !has("d") {
			return
		}
		seconds := max((now.at - before.at).Seconds(), 0.01)
		if has("x") {
			c.printf("Device            r/s     r%s/s   rrqm/s  %%rrqm r_await rareq-sz     w/s     w%s/s   wrqm/s  %%wrqm w_await wareq-sz     d/s     d%s/s   drqm/s  %%drqm d_await dareq-sz     f/s f_await  aqu-sz  %%util\n", unit, unit, unit)
		} else {
			c.printf("Device             tps    %s_read/s    %s_wrtn/s    %s_dscd/s    %s_read    %s_wrtn    %s_dscd\n", unit, unit, unit, unit, unit, unit)
		}
		for _, name := range now.names {
			d := slices.Clone(now.disks[name])
			partition := strings.HasPrefix(name, "vda") && name != "vda"
			if len(devices) > 0 && !slices.Contains(devices, name) || len(devices) == 0 && partition && !has("p") || d[0]+d[4] == 0 && len(devices) == 0 {
				continue
			}
			if old := before.disks[name]; old != nil {
				for i := range d {
					d[i] = max(0, d[i]-old[i])
				}
			}
			if has("z") && d[0]+d[4] == 0 {
				continue
			}
			if !has("x") {
				c.printf("%-13s %7.2f %12.2f %12.2f %12.2f %10.0f %10.0f %10.0f\n", name, (d[0]+d[4]+d[11])/seconds, d[2]/scale/seconds, d[6]/scale/seconds, d[13]/scale/seconds, d[2]/scale, d[6]/scale, d[13]/scale)
				continue
			}
			c.printf("%-13s", name)
			for _, at := range []int{0, 4, 11} { // read, write, discard
				n, merged, sectors, spent := d[at], d[at+1], d[at+2], d[at+3]
				c.printf(" %7.2f %9.2f %8.2f %6.2f %7.2f %8.2f", n/seconds, sectors/scale/seconds, merged/seconds, merged/max(n+merged, 1)*100, spent/max(n, 1), sectors/2/max(n, 1))
			}
			c.printf(" %7.2f %7.2f %7.2f %6.2f\n", d[15]/seconds, d[16]/max(d[15], 1), (d[3]+d[7]+d[14])/1000/seconds, min(100, d[9]/10/seconds))
		}
		c.printf("\n")
	})
	c.printf("\n")
	return 0
}

// cifsiostat has nothing to list, and there is no tape drive.
func cifsiostat(c *call) int {
	c.statHeader()
	if c.args[0] == "tapestat" {
		c.printf("No tape drives with statistics found\n")
		return 0
	}
	c.printf("Filesystem                     rB/s         wB/s    rops/s    wops/s         fo/s         fc/s         fd/s\n\n")
	return 0
}

func mpstat(c *call) int {
	var words []string
	every := false
	args := c.args[1:]
	for i := 0; i < len(args); i++ {
		switch arg := args[i]; {
		case arg == "-V":
			c.replay("mpstat --version")
			return 0
		case arg == "-A":
			every = true
		case arg == "-P" && i+1 < len(args):
			i++
			every = args[i] != "all"
		case arg == "-u" || arg == "-n" || arg == "-T" || arg == "-H":
		case strings.HasPrefix(arg, "-"):
			c.replay("mpstat --help")
			return 1
		default:
			words = append(words, arg)
		}
	}
	pause, count, others, ok := c.interval(words)
	if !ok || len(others) > 0 {
		c.replay("mpstat --help")
		return 1
	}
	const heads = "     CPU    %usr   %nice    %sys %iowait    %irq   %soft  %steal  %guest  %gnice   %idle\n"
	names := []string{"cpu"}
	for i := range cpus {
		if every {
			names = append(names, "cpu"+itoa(i))
		}
	}
	table := func(stamp string, now, before counters) {
		for _, name := range names {
			s := now.share(before, name)
			c.printf("%-11s %4s %7.2f %7.2f %7.2f %7.2f %7.2f %7.2f %7.2f %7.2f %7.2f %7.2f\n", stamp, cmpOr(strings.TrimPrefix(name, "cpu"), "all"), s[0], s[1], s[2], s[4], s[5], s[6], s[7], s[8], s[9], s[3])
		}
	}
	c.statHeader()
	first := c.measure()
	last, shown := first, 0
	c.reports(pause, count, pause == 0, func(now, before counters) {
		stamp := time.Now().UTC().Format("15:04:05")
		if every && shown > 0 {
			c.printf("\n")
		}
		if every || shown == 0 {
			c.printf("%s%s", stamp, heads)
		}
		table(stamp, now, before)
		last = now
		shown++
	})
	if pause > 0 && shown > 0 {
		if every {
			c.printf("\nAverage:%s", heads)
		}
		table("Average:", last, first)
	}
	return 0
}

func pidstat(c *call) int {
	var words []string
	wanted := map[string]bool{}
	args := c.args[1:]
	for i := 0; i < len(args); i++ {
		switch arg := args[i]; {
		case arg == "-V":
			c.replay("pidstat --version")
			return 0
		case (arg == "-p" || arg == "-C" || arg == "-G") && i+1 < len(args):
			i++
			for _, one := range strings.Split(args[i], ",") {
				if one == "SELF" {
					one = itoa(c.self)
				}
				wanted[one] = arg == "-p" && one != "ALL"
			}
		case strings.HasPrefix(arg, "-") && strings.Trim(arg[1:], "dHhIlRrstuUvw") == "" && len(arg) > 1:
		case strings.HasPrefix(arg, "-"):
			c.replay("pidstat --help")
			return 1
		default:
			words = append(words, arg)
		}
	}
	pause, count, others, ok := c.interval(words)
	if !ok || len(others) > 0 {
		c.replay("pidstat --help")
		return 1
	}
	table := func(stamp string, seconds float64, spent func(p process) time.Duration) {
		c.printf("%-11s%6s %9s    %%usr %%system  %%guest   %%wait    %%CPU   CPU  Command\n", stamp, "UID", "PID")
		for _, p := range c.processes() {
			load := spent(p).Seconds() / max(seconds, 0.01) * 100
			if len(wanted) > 0 && !wanted[itoa(p.pid)] || len(wanted) == 0 && load < 0.00001 {
				continue
			}
			on := itoa(p.pid % cpus)
			if stamp == "Average:" {
				on = "-"
			}
			user := load * 0.6
			if p.kernel() {
				user = 0
			}
			c.printf("%-11s%6d %9d %7.2f %7.2f %7.2f %7.2f %7.2f %5s  %s\n", stamp, p.uid, p.pid, user, load-user, 0.0, 0.0, load, on, p.name())
		}
	}
	c.statHeader()
	if pause == 0 {
		table(time.Now().UTC().Format("15:04:05"), c.Host.uptime().Seconds(), func(p process) time.Duration { return p.cpu })
		return 0
	}
	snapshot := func() map[int]time.Duration {
		spent := map[int]time.Duration{}
		for _, p := range c.processes() {
			spent[p.pid] = p.cpu
		}
		return spent
	}
	first := snapshot()
	begun, before := c.Host.uptime(), first
	for i := 0; c.alive() && (count < 0 || i < count); i++ {
		if c.wait(pause); !c.alive() {
			break
		}
		if i > 0 {
			c.printf("\n")
		}
		old := before
		before = snapshot()
		table(time.Now().UTC().Format("15:04:05"), pause.Seconds(), func(p process) time.Duration { return p.cpu - old[p.pid] })
	}
	c.printf("\n")
	table("Average:", (c.Host.uptime() - begun).Seconds(), func(p process) time.Duration { return p.cpu - first[p.pid] })
	return 0
}

// hardwareItem is an entry of lshw.
type hardwareItem struct {
	depth                                  int
	id, path, device, class, short, detail string
}

func (c *call) hardware() []hardwareItem {
	flags := strings.Replace(cpuFlags, "syscall nx pdpe1gb rdtscp lm", "syscall nx pdpe1gb rdtscp x86-64", 1)
	list := []hardwareItem{
		{0, "", "", "", "system", "Standard PC (i440FX + PIIX, 1996)", "description: Computer\nproduct: Standard PC (i440FX + PIIX, 1996)\nvendor: QEMU\nversion: pc-i440fx-8.1\nwidth: 64 bits\ncapabilities: smbios-2.8 dmi-2.8 smp vsyscall32\nconfiguration: boot=normal"},
		{1, "core", "/0", "", "bus", "Motherboard", "description: Motherboard\nphysical id: 0"},
		{2, "firmware", "/0/0", "", "memory", "96KiB BIOS", "description: BIOS\nvendor: SeaBIOS\nphysical id: 0\nversion: 1.16.2-debian-1.16.2-1\ndate: 04/01/2014\nsize: 96KiB"},
		{2, "cpu", "/0/400", "", "processor", cpuModel, "description: CPU\nproduct: " + cpuModel + "\nvendor: Intel Corp.\nphysical id: 400\nbus info: cpu@0\nversion: 6.79.1\nslot: CPU 0\nsize: 2GHz\ncapacity: 2GHz\nwidth: 64 bits\ncapabilities: " + flags + "\nconfiguration: cores=" + itoa(cpus) + " enabledcores=" + itoa(cpus) + " microcode=1 threads=1"},
		{2, "memory", "/0/1000", "", "memory", "8GiB System Memory", "description: System Memory\nphysical id: 1000\nsize: 8GiB\ncapabilities: ecc\nconfiguration: errordetection=multi-bit-ecc"},
		{3, "bank", "/0/1000/0", "", "memory", "8GiB DIMM RAM", "description: DIMM RAM\nvendor: QEMU\nphysical id: 0\nslot: DIMM 0\nsize: 8GiB"},
		{2, "pci", "/0/100", "", "bridge", "440FX - 82441FX PMC [Natoma]", "description: Host bridge\nproduct: 440FX - 82441FX PMC [Natoma]\nvendor: Intel Corporation\nphysical id: 100\nbus info: pci@0000:00:00.0\nversion: 02\nwidth: 32 bits\nclock: 33MHz"},
		{3, "isa", "/0/100/1", "", "bridge", "82371SB PIIX3 ISA [Natoma/Triton II]", "description: ISA bridge\nproduct: 82371SB PIIX3 ISA [Natoma/Triton II]\nvendor: Intel Corporation\nphysical id: 1\nbus info: pci@0000:00:01.0\nversion: 00\nwidth: 32 bits\nclock: 33MHz\ncapabilities: isa\nconfiguration: latency=0"},
		{3, "ide", "/0/100/1.1", "scsi0", "storage", "82371SB PIIX3 IDE [Natoma/Triton II]", "description: IDE interface\nproduct: 82371SB PIIX3 IDE [Natoma/Triton II]\nvendor: Intel Corporation\nphysical id: 1.1\nbus info: pci@0000:00:01.1\nlogical name: scsi0\nversion: 00\nwidth: 32 bits\nclock: 33MHz\ncapabilities: ide isa_compat_mode bus_master emulated\nconfiguration: driver=ata_piix latency=0\nresources: irq:0 ioport:1f0(size=8) ioport:3f6 ioport:170(size=8) ioport:376 ioport:c0a0(size=16)"},
		{4, "cdrom", "/0/100/1.1/0.0.0", "/dev/cdrom", "disk", "QEMU DVD-ROM", "description: DVD reader\nproduct: QEMU DVD-ROM\nvendor: QEMU\nphysical id: 0.0.0\nbus info: scsi@0:0.0.0\nlogical name: /dev/cdrom\nlogical name: /dev/sr0\nversion: 2.5+\ncapabilities: removable audio dvd\nconfiguration: ansiversion=5 status=nodisc"},
		{3, "display", "/0/100/2", "", "display", "GD 5446", "description: VGA compatible controller\nproduct: GD 5446\nvendor: Cirrus Logic\nphysical id: 2\nbus info: pci@0000:00:02.0\nversion: 00\nwidth: 32 bits\nclock: 33MHz\ncapabilities: vga_controller rom\nconfiguration: driver=cirrus latency=0\nresources: irq:0 memory:fc000000-fdffffff memory:febf0000-febf0fff memory:c0000-dffff"},
		{3, "network", "/0/100/3", "", "network", "Virtio network device", "description: Ethernet controller\nproduct: Virtio network device\nvendor: Red Hat, Inc.\nphysical id: 3\nbus info: pci@0000:00:03.0\nversion: 00\nwidth: 64 bits\nclock: 33MHz\ncapabilities: msix bus_master cap_list rom\nconfiguration: driver=virtio-pci latency=0\nresources: irq:11 ioport:c000(size=64) memory:febf1000-febf1fff memory:fe000000-fe003fff memory:feb80000-febbffff"},
		{4, "virtio0", "/0/100/3/0", "eth0", "network", "Ethernet interface", "description: Ethernet interface\nphysical id: 0\nbus info: virtio@0\nlogical name: eth0\nserial: " + c.Host.macAddress() + "\ncapabilities: ethernet physical\nconfiguration: autonegotiation=off broadcast=yes driver=virtio_net driverversion=1.0.0 ip=" + c.ownPrefix().Addr().String() + " link=yes multicast=yes"},
		{3, "scsi", "/0/100/4", "", "storage", "Virtio block device", "description: SCSI storage controller\nproduct: Virtio block device\nvendor: Red Hat, Inc.\nphysical id: 4\nbus info: pci@0000:00:04.0\nversion: 00\nwidth: 64 bits\nclock: 33MHz\ncapabilities: scsi msix bus_master cap_list\nconfiguration: driver=virtio-pci latency=0\nresources: irq:11 ioport:c040(size=64) memory:febf2000-febf2fff memory:fe004000-fe007fff"},
		{4, "virtio1", "/0/100/4/0", "/dev/vda", "disk", "85GB Virtual I/O device", "description: Virtual I/O device\nphysical id: 0\nbus info: virtio@1\nlogical name: /dev/vda\nsize: 80GiB (85GB)\ncapabilities: gpt-1.00 partitioned partitioned:gpt\nconfiguration: driver=virtio_blk guid=" + c.Host.uuid("table") + " logicalsectorsize=512 sectorsize=512"},
		{5, "volume:0", "/0/100/4/0/1", "/dev/vda1", "volume", "78GiB EXT4 volume", "description: EXT4 volume\nvendor: Linux\nphysical id: 1\nbus info: virtio@1,1\nlogical name: /dev/vda1\nlogical name: /\nversion: 1.0\nserial: " + c.Host.uuid("disk") + "\nsize: 78GiB\ncapabilities: journaled extended_attributes large_files huge_files dir_nlink recover 64bit extents ext4 ext2 initialized\nconfiguration: filesystem=ext4 label=cloudimg-rootfs mount.fstype=ext4 mount.options=rw,relatime,discard,errors=remount-ro,commit=30 state=mounted"},
		{5, "volume:1", "/0/100/4/0/e", "/dev/vda14", "volume", "4095KiB BIOS Boot partition", "description: BIOS Boot partition\nvendor: EFI\nphysical id: e\nbus info: virtio@1,14\nlogical name: /dev/vda14\nserial: " + c.Host.uuid("part1") + "\ncapacity: 4095KiB\ncapabilities: nofs"},
		{5, "volume:2", "/0/100/4/0/f", "/dev/vda15", "volume", "105MiB Windows FAT volume", "description: Windows FAT volume\nvendor: mkfs.fat\nphysical id: f\nbus info: virtio@1,15\nlogical name: /dev/vda15\nlogical name: /boot/efi\nversion: FAT32\nserial: " + strings.ToLower(c.Host.efiID()) + "\nsize: 104MiB\ncapacity: 105MiB\ncapabilities: boot fat initialized\nconfiguration: FATs=2 filesystem=fat label=UEFI mount.fstype=vfat mount.options=rw,relatime,fmask=0077,dmask=0077,codepage=437,iocharset=iso8859-1,shortname=mixed,errors=remount-ro state=mounted"},
	}
	if c.user.UID != 0 { // without the tables of the firmware
		return slices.DeleteFunc(list, func(i hardwareItem) bool { return i.id == "firmware" || i.id == "bank" })
	}
	return list
}

func lshw(c *call) int {
	short, businfo := false, false
	classes := map[string]bool{}
	args := c.args[1:]
	for i := 0; i < len(args); i++ {
		switch arg := args[i]; arg {
		case "-short":
			short = true
		case "-businfo":
			businfo = true
		case "-class", "-C", "-c":
			if i++; i < len(args) {
				for _, class := range strings.Split(args[i], ",") {
					classes[strings.ToLower(class)] = true
				}
			}
		case "-version", "--version":
			c.replay("lshw --version")
			return 0
		case "-disable", "-enable", "-dump":
			i++
		case "-quiet", "-sanitize", "-numeric", "-notime", "-html", "-xml", "-json":
		default:
			c.replay("lshw --help")
			return 1
		}
	}
	if c.user.UID != 0 {
		c.printfErr("WARNING: you should run this program as super-user.\n")
	}
	if c.wait(400 * time.Millisecond); !c.alive() {
		return 0
	}
	if short || businfo {
		first := "H/W path          "
		if businfo {
			first = "Bus info          "
		}
		c.printf("%s  Device      Class          Description\n%s\n", first, strings.Repeat("=", 56))
	}
	for _, item := range c.hardware() {
		chosen := len(classes) == 0 || classes[item.class]
		if !chosen {
			continue
		}
		detail := strings.Split(item.detail, "\n")
		if short || businfo {
			at := item.path
			if businfo {
				at = ""
				for _, line := range detail {
					if bus, ok := strings.CutPrefix(line, "bus info: "); ok {
						at = bus
					}
				}
			}
			c.printf("%-18s  %-10s  %-13s  %s\n", at, item.device, item.class, item.short)
			continue
		}
		indent := strings.Repeat("   ", max(0, item.depth-1))
		if len(classes) > 0 {
			indent = ""
		}
		if item.depth == 0 {
			c.printf("%s\n", c.hostname())
			indent = "    "
		} else {
			c.printf("%s  *-%s\n", indent, item.id)
			indent += "       "
		}
		for _, line := range detail {
			c.printf("%s%s\n", indent, line)
		}
	}
	if c.user.UID != 0 {
		c.printfErr("WARNING: output may be incomplete or inaccurate, you should run this program as super-user.\n")
	}
	return 0
}

func init() {
	register(map[string]func(*call) int{"iostat": iostat, "cifsiostat": cifsiostat, "tapestat": cifsiostat, "mpstat": mpstat, "pidstat": pidstat, "lshw": lshw})
}

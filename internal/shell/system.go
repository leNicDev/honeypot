package shell

import (
	"fmt"
	"io"
	"maps"
	"path"
	"slices"
	"strconv"
	"strings"
	"time"

	"honeypot/internal/vfs"
)

// commands are the programs on the fake host, by the name of their file.
var commands = map[string]func(*call) int{}

// register adds programs. It is called by init functions, because a table with
// all of them would refer to itself.
func register(list map[string]func(*call) int) { maps.Copy(commands, list) }

func init() {
	register(map[string]func(*call) int{
		// Files.
		"cat": cat, "ls": ls, "dir": ls, "touch": touch,
		"mkdir": mkdir, "unlink": rm, "rmdir": rmdir,
		"chmod": chmod,
		"find":  find, "dd": dd, "tee": tee, "readlink": readlink, "realpath": readlink,
		"basename": pathPart, "dirname": pathPart, "sync": succeed, "shred": succeed,
		// Text.
		"grep": grep, "egrep": grep, "fgrep": grep, "sort": sortCommand,
		"sed": sed, "awk": awk, "mawk": awk, "md5sum": checksum, "sha1sum": checksum, "sha256sum": checksum, "sha512sum": checksum,
		"cmp": cmpCommand, "base64": baseCommand, "tac": reverseLines, "rev": reverseLines, "yes": yes, "expr": expr,
		"echo": echo, "printf": printf, "true": succeed, "false": func(*call) int { return 1 }, "test": testCommand, "[": testCommand, "pwd": pwd,
		// The system.
		"uname": uname, "id": id, "groups": id, "hostname": hostname, "hostnamectl": hostnamectl,
		"w": w, "who": who, "users": users, "last": last, "lastb": last, "lastlog": lastlog, "uptime": uptime, "ps": ps, "top": top, "pstree": pstree, "vmstat": vmstat,
		"free": free, "lscpu": lscpu, "nproc": nproc, "lspci": lspci, "arch": uname,
		"ifconfig": ifconfig, "ip": ip, "netstat": netstat, "ss": ss, "route": route, "arp": arp,
		"date": date, "env": env, "printenv": env, "which": which, "whereis": whereis, "sleep": sleepCommand,
		"kill": killCommand, "pkill": pgrep, "killall": killall, "pidof": pidof, "pgrep": pgrep,
		"passwd": passwd, "chpasswd": chpasswd,
		"service": service, "update-rc.d": updateRC, "runlevel": systemctl, "halt": reboot, "dmesg": dmesg, "lsb_release": lsbRelease,
		"tty": ttyCommand, "clear": clearScreen, "reset": clearScreen,
		"reboot": reboot, "shutdown": reboot, "poweroff": reboot, "nano": nano, "pico": nano, "rnano": nano, "vi": vim, "vim": vim, "view": vim, "ex": vim, "rvim": vim, "rview": vim, "vimdiff": vim,
		// Running other commands.
		"sh": shellCommand, "bash": shellCommand, "dash": shellCommand, "busybox": busybox, "sudo": sudo, "su": su,
		"nohup": prefix, "setsid": prefix, "nice": nice, "ionice": ionice, "timeout": prefix, "time": timeCommand, "stdbuf": prefix,
		// The network.
		"wget": wget, "curl": curl, "ping": ping, "scp": remoteLogin, "sftp-server": sftpCommand, "ssh": remoteLogin, "ftp": remoteLogin, "tftp": getFile, "ftpget": getFile, "nc": netcat,
		"git": git, "nslookup": dnsLookup, "host": dnsLookup, "dig": dnsLookup, "sshd": sshdCommand,
		// Tools and languages.
		"openssl": openssl, "tar": tarCommand, "gzip": gzipCommand, "gunzip": gzipCommand, "zcat": gzipCommand,
		"python3": pythonCommand, "python3.12": pythonCommand, "perl": perlCommand, "screen": screenCommand, "tmux": tmux, "rsync": rsync, "tcpdump": tcpdump, "systemd-detect-virt": detectVirt,
		"dmidecode": dmidecode, "snap": snap,
	})
}

func uname(c *call) int {
	if c.args[0] == "arch" {
		c.printf("%s\n", map[bool]string{true: "i686", false: "x86_64"}[c.narrow])
		return 0
	}
	opts, _, ok := c.options("asnrvmpio", "all=a kernel-name=s nodename=n kernel-release=r kernel-version=v machine=m processor=p hardware-platform=i operating-system=o")
	if !ok {
		return 1
	}
	if len(opts) == 0 {
		opts['s'] = ""
	}
	machine := "x86_64"
	if c.narrow {
		machine = "i686"
	}
	var parts []string
	for _, field := range []struct {
		flag  byte
		value string
	}{{'s', "Linux"}, {'n', c.hostname()}, {'r', kernel}, {'v', kernelVersion}, {'m', machine}, {'p', "x86_64"}, {'i', "x86_64"}, {'o', "GNU/Linux"}} {
		if opts.has('a') || opts.has(field.flag) {
			parts = append(parts, field.value)
		}
	}
	c.printf("%s\n", strings.Join(parts, " "))
	return 0
}

func id(c *call) int {
	opts, args, ok := c.options("ugnGrzaZ", "user=u group=g name=n groups=G real=r zero=z")
	if !ok {
		return 1
	}
	user := c.user
	if len(args) > 0 {
		var found bool
		if user, found = c.findUser(args[0]); !found {
			if n, err := strconv.Atoi(args[0]); err == nil && c.userName(n) != args[0] {
				user, found = c.findUser(c.userName(n))
			}
		}
		if !found {
			return c.fail("‘%s’: no such user", args[0])
		}
	}
	groups := append([]int{user.GID}, c.memberships(user)...)
	list := func(f func(gid int) string, separator string) string {
		var words []string
		for _, gid := range groups {
			words = append(words, f(gid))
		}
		return strings.Join(words, separator)
	}
	switch {
	case c.args[0] == "groups":
		names := list(c.groupName, " ")
		if len(args) > 0 {
			names = args[0] + " : " + names
		}
		c.printf("%s\n", names)
	case opts.has('u') && opts.has('n'):
		c.printf("%s\n", user.Name)
	case opts.has('u'):
		c.printf("%d\n", user.UID)
	case opts.has('g') && opts.has('n'):
		c.printf("%s\n", c.groupName(user.GID))
	case opts.has('g'):
		c.printf("%d\n", user.GID)
	case opts.has('G') && opts.has('n'):
		c.printf("%s\n", list(c.groupName, " "))
	case opts.has('G'):
		c.printf("%s\n", list(itoa, " "))
	case opts.has('n') || opts.has('r'):
		return c.fail("cannot print only names or real IDs in default format")
	default:
		c.printf("uid=%d(%s) gid=%d(%s) groups=%s\n", user.UID, user.Name, user.GID, c.groupName(user.GID), list(func(gid int) string { return fmt.Sprintf("%d(%s)", gid, c.groupName(gid)) }, ","))
	}
	return 0
}

func hostname(c *call) int {
	if len(c.args) > 1 {
		if strings.HasPrefix(c.args[1], "-") && strings.ContainsAny(c.args[1], "iI") {
			c.printf("%s \n", c.Server.Addr())
			return 0
		}
		if !strings.HasPrefix(c.args[1], "-") {
			if c.user.UID != 0 {
				return c.fail("you must be root to change the host name")
			}
			c.setHostname(c.args[1])
			return 0
		}
	}
	name := c.hostname()
	if len(c.args) > 1 && strings.HasPrefix(c.args[1], "-") && strings.Contains(c.args[1], "d") {
		_, domain, _ := strings.Cut(name, ".")
		name = domain
	} else if len(c.args) > 1 && strings.HasPrefix(c.args[1], "-") && strings.Contains(c.args[1], "s") {
		name, _, _ = strings.Cut(name, ".")
	}
	c.printf("%s\n", name)
	return 0
}

func hostnamectl(c *call) int {
	c.printf(" Static hostname: %s\n       Icon name: computer-vm\n         Chassis: vm\n  Virtualization: kvm\nOperating System: Ubuntu %s LTS\n          Kernel: Linux %s\n    Architecture: x86-64\n Hardware Vendor: QEMU\n  Hardware Model: KVM\n", c.Host.Hostname, release, kernel)
	return 0
}

func lscpu(c *call) int {
	c.printf(`Architecture:             x86_64
  CPU op-mode(s):         32-bit, 64-bit
  Address sizes:          40 bits physical, 48 bits virtual
  Byte Order:             Little Endian
CPU(s):                   %d
  On-line CPU(s) list:    0-%d
Vendor ID:                GenuineIntel
  Model name:             %s
    CPU family:           6
    Model:                79
    Thread(s) per core:   1
    Core(s) per socket:   %d
    Socket(s):            1
    Stepping:             1
    BogoMIPS:             4799.99
Virtualization features:  
  Hypervisor vendor:      KVM
  Virtualization type:    full
Caches (sum of all):      
  L1d:                    128 KiB (4 instances)
  L1i:                    128 KiB (4 instances)
  L2:                     16 MiB (4 instances)
  L3:                     35 MiB (1 instance)
NUMA:                     
  NUMA node(s):           1
  NUMA node0 CPU(s):      0-%d
`, cpus, cpus-1, cpuModel, cpus, cpus-1)
	return 0
}

func nproc(c *call) int {
	c.printf("%d\n", cpus)
	return 0
}

func lspci(c *call) int {
	c.printf("00:00.0 Host bridge: Intel Corporation 440FX - 82441FX PMC [Natoma] (rev 02)\n00:01.0 ISA bridge: Intel Corporation 82371SB PIIX3 ISA [Natoma/Triton II]\n00:01.1 IDE interface: Intel Corporation 82371SB PIIX3 IDE [Natoma/Triton II]\n00:02.0 VGA compatible controller: Cirrus Logic GD 5446\n00:03.0 Ethernet controller: Red Hat, Inc. Virtio network device\n00:04.0 SCSI storage controller: Red Hat, Inc. Virtio block device\n")
	return 0
}

func which(c *call) int {
	status := 0
	for _, name := range c.args[1:] {
		if strings.HasPrefix(name, "-") {
			continue
		}
		file, failed, _ := c.lookup(name)
		if failed != 0 {
			status = 1
			continue
		}
		c.printf("%s\n", file)
	}
	return status
}

func whereis(c *call) int {
	for _, name := range c.args[1:] {
		c.printf("%s:", name)
		if file, failed, _ := c.lookup(name); failed == 0 {
			c.printf(" %s", file)
		}
		c.printf("\n")
	}
	return 0
}

func passwd(c *call) int {
	user := c.user.Name
	if len(c.args) > 1 && !strings.HasPrefix(c.args[len(c.args)-1], "-") {
		user = c.args[len(c.args)-1]
	}
	if _, ok := c.findUser(user); !ok {
		return c.fail("user '%s' does not exist", user)
	}
	if user != c.user.Name && c.user.UID != 0 {
		return c.fail("You may not view or modify password information for %s.", user)
	}
	if len(c.args) > 1 {
		hash, _ := c.shadow(user)
		change := ""
		switch c.args[1] {
		case "-l", "--lock":
			hash, change = "!"+strings.TrimLeft(hash, "!"), "password changed."
		case "-u", "--unlock":
			hash, change = strings.TrimLeft(hash, "!"), "password changed."
		case "-d", "--delete":
			hash, change = "", "password changed."
		case "-S", "--status":
			c.printf("%s P %s 0 99999 7 -1\n", user, c.Host.install.Format("2006-01-02"))
			return 0
		}
		if change != "" {
			c.setHash(user, hash)
			c.printf("passwd: %s\n", change)
			return 0
		}
	}
	if c.tty == nil {
		io.WriteString(c.err, "New password: Retype new password: ")
	}
	first, err := c.askLine("New password: ", true)
	second, _ := c.askLine("Retype new password: ", true)
	if err != nil || first == "" {
		fmt.Fprintf(c.err, "Password change aborted.\npasswd: Authentication token manipulation error\npasswd: password unchanged\n")
		return 10
	}
	if first != second {
		fmt.Fprintf(c.err, "Sorry, passwords do not match.\npasswd: Authentication token manipulation error\npasswd: password unchanged\n")
		return 10
	}
	if err := c.setPassword(user, first); err != nil {
		return c.fail("%s", err)
	}
	fmt.Fprintf(c.err, "passwd: password updated successfully\n")
	return 0
}

func chpasswd(c *call) int {
	lines := c.slurp(c.in)
	if c.user.UID != 0 {
		return c.fail("Permission denied.")
	}
	status := 0
	for i, line := range lines {
		name, password, found := strings.Cut(line, ":")
		if !found {
			status = c.fail("line %d: missing new password", i+1)
		} else if _, ok := c.findUser(name); !ok {
			fmt.Fprintf(c.err, "chpasswd: (user %s) pam_chauthtok() failed, error:\nAuthentication token manipulation error\n", name)
			status = c.fail("(line %d, user %s) password not changed", i+1, name)
		} else if slices.Contains(c.args, "-e") || slices.Contains(c.args, "--encrypted") {
			c.setHash(name, strings.ReplaceAll(password, ":", ""))
		} else {
			c.setPassword(name, password)
		}
	}
	return status
}

func dmesg(c *call) int {
	if c.user.UID != 0 {
		return c.fail("read kernel buffer failed: %s", vfs.ErrNotOwner)
	}
	io.WriteString(c.out, c.Host.kernelLog())
	return 0
}

func lsbRelease(c *call) int {
	opts, _, ok := c.options("aidrcs", "all=a id=i description=d release=r codename=c short=s")
	if !ok {
		return 1
	}
	if opts.has('a') {
		io.WriteString(c.err, "No LSB modules are available.\n")
	}
	for _, field := range []struct {
		flag        byte
		name, value string
	}{{'i', "Distributor ID:", "Ubuntu"}, {'d', "Description:", "Ubuntu " + release + " LTS"}, {'r', "Release:", "24.04"}, {'c', "Codename:", "noble"}} {
		if !opts.has('a') && !opts.has(field.flag) {
			continue
		}
		if opts.has('s') {
			c.printf("%s\n", field.value)
		} else {
			c.printf("%s\t%s\n", field.name, field.value)
		}
	}
	return 0
}

func ttyCommand(c *call) int {
	if c.tty == nil {
		c.printf("not a tty\n")
		return 1
	}
	c.printf("/dev/%s\n", c.terminal)
	return 0
}

func clearScreen(c *call) int {
	if c.tty != nil {
		io.WriteString(c.out, "\x1b[H\x1b[2J\x1b[3J")
	}
	return 0
}

func reboot(c *call) int {
	if c.user.UID != 0 {
		fmt.Fprintf(c.err, "Failed to set wall message, ignoring: Interactive authentication required.\nFailed to reboot system via logind: Interactive authentication required.\n")
		return 1
	}
	if name := path.Base(c.args[0]); name != "shutdown" || !slices.Contains(c.args, "-c") {
		c.reboot()
	}
	c.flow = flowExit
	return 0
}

func noEditor(c *call) int {
	c.wait(200 * time.Millisecond)
	io.WriteString(c.err, "Error opening terminal: unknown.\n")
	return 1
}

// Commands that run commands.

func shellCommand(c *call) int {
	if c.args[0] != "bash" {
		return dashShell(c)
	}
	args := c.args[1:]
	command, fromStdin, interactive, login := false, false, false, false
	name := cmpOr(c.called, c.args[0])
	var options []string // for set
	for len(args) > 0 && len(args[0]) > 1 && (args[0][0] == '-' || args[0][0] == '+') {
		flag := args[0]
		args = args[1:]
		if flag == "--" {
			break
		}
		if strings.HasPrefix(flag, "--") {
			switch flag {
			case "--version", "--help":
				c.replay("bash " + flag)
				return c.status
			case "--login":
				login = true
			case "--rcfile", "--init-file":
				args = args[min(1, len(args)):]
			case "--norc", "--noprofile", "--posix", "--restricted", "--noediting", "--verbose":
			default:
				c.printfErr("%s: %s: invalid option\n", name, flag)
				if r, ok := recordings()["bash --help"]; ok {
					_, usage, _ := strings.Cut(r.out, "\n")
					usage, _, _ = strings.Cut(usage, "Type ")
					io.WriteString(c.err, usage)
				}
				return 2
			}
			continue
		}
		for i := 1; i < len(flag); i++ {
			switch flag[i] {
			case 'c':
				command = true
			case 's':
				fromStdin = true
			case 'i':
				interactive = true
			case 'l':
				login = true
			case 'o':
				if len(args) > 0 {
					options = append(options, flag[:1]+"o", args[0])
					args = args[1:]
				}
			case 'O':
				args = args[min(1, len(args)):]
			default:
				if !strings.ContainsRune("abefhkmnptuvxBCEHPTrD", rune(flag[i])) {
					c.printfErr("%s: %s: invalid option\n", name, flag)
					return 2
				}
				options = append(options, flag[:1]+flag[i:i+1])
			}
		}
	}
	sub := c.becomeShell()
	sub.name = name
	if login {
		sub.startLogin(false)
	}
	if len(options) > 0 {
		set(&call{Shell: sub, args: append([]string{"set"}, options...)})
	}
	switch {
	case command:
		if len(args) == 0 {
			c.printfErr("%s: -c: option requires an argument\n", name)
			return 2
		}
		sub.command0, sub.place = args[0], "-c: "
		if args[0] == "" {
			sub.command0 = " "
		}
		if len(args) > 1 {
			sub.name, sub.params = args[1], args[2:]
		}
		sub.runMain(args[0])
	case len(args) > 0 && !fromStdin:
		src, err := c.readFile(args[0])
		if err != nil {
			if found := c.search(args[0], false); !strings.Contains(args[0], "/") && len(found) > 0 {
				src, err = c.readFile(found[0])
			}
		}
		if info, statErr := c.fs.Stat(c.cred(), c.abs(args[0]), true); statErr == nil && info.Kind == vfs.Dir {
			c.printfErr("%s: %s: Is a directory\n", args[0], args[0])
			return 126
		}
		if err != nil {
			c.printfErr("%s: %s: %s\n", name, args[0], err)
			return map[bool]int{true: 126, false: 127}[err == vfs.ErrPermission]
		}
		if strings.HasPrefix(src, "\x7fELF") || strings.Contains(src[:min(len(src), 80)], "\x00") {
			c.printfErr("%s: %s: cannot execute binary file\n", args[0], args[0])
			return 126
		}
		sub.name, sub.params = args[0], args[1:]
		sub.runMain(src)
	default:
		sub.params, sub.fromStdin = args, true
		if interactive || c.fromTTY(c.in) && c.toTTY(c.err) {
			if c.args[0] != "bash" {
				sub.name = "sh"
			}
			if sub.startInteractive(); !c.fromTTY(c.in) {
				sub.tty = nil
				sub.errorf("cannot set terminal process group (%d): Inappropriate ioctl for device", c.parent)
				sub.errorf("no job control in this shell")
				delete(sub.opts, 'm')
			}
			sub.history = new(slices.Clone(*c.history))
		}
		sub.repl()
	}
	return c.endShell(sub)
}

func busybox(c *call) int {
	if len(c.args) == 1 || c.args[1] == "--help" {
		c.replay("busybox")
		return c.status
	}
	if c.args[1] == "--list" || c.args[1] == "--list-full" {
		c.replay("busybox --list")
		return c.status
	}
	name := path.Base(c.args[1])
	command := commands[name]
	if command == nil || !busyboxHas(name) {
		c.printfErr("%s: applet not found\n", c.args[1])
		return 127
	}
	c.args = append([]string{name}, c.args[2:]...)
	c.called = name
	return command(c)
}

// busyboxHas reports whether busybox contains a program.
func busyboxHas(name string) bool {
	r, ok := recordings()["busybox --list"]
	if !ok {
		return !strings.HasPrefix(name, "apt") && name != "bash" && name != "systemctl"
	}
	return slices.Contains(strings.Fields(r.out), name)
}

func sudo(c *call) int {
	args := c.args[1:]
	target := "root"
	login, shell, quiet := false, false, false
	usage := func() int {
		c.printfErr("usage: sudo -h | -K | -k | -V\nusage: sudo -v [-ABkNnS] [-g group] [-h host] [-p prompt] [-u user]\nusage: sudo -l [-ABkNnS] [-g group] [-h host] [-p prompt] [-U user] [-u user] [command [arg ...]]\nusage: sudo [-ABbEHkNnPS] [-r role] [-t type] [-C num] [-D directory] [-g group] [-h host] [-p prompt] [-R directory] [-T timeout] [-u user] [VAR=value] [-i | -s] [command [arg ...]]\nusage: sudo -e [-ABkNnS] [-r role] [-t type] [-C num] [-D directory] [-g group] [-h host] [-p prompt] [-R directory] [-T timeout] [-u user] file ...\n")
		return 1
	}
	stdin := false
	list, edits := false, false
	for len(args) > 0 && strings.HasPrefix(args[0], "-") {
		flag := args[0]
		args = args[1:]
		if flag == "--" {
			break
		}
		if name, value, ok := strings.Cut(flag, "="); ok && name == "--user" {
			target = value
			continue
		}
		if strings.HasPrefix(flag, "--") {
			flag = cmpOr(map[string]string{"--login": "-i", "--shell": "-s", "--list": "-l", "--user": "-u", "--stdin": "-S", "--non-interactive": "-n", "--validate": "-v", "--preserve-env": "-E", "--version": "-V", "--help": "-h", "--edit": "-e"}[flag], flag)
		}
		for i := 1; i < len(flag); i++ {
			switch flag[i] {
			case 'u', 'g', 'p', 'h', 'U', 'C', 'D', 'T', 'r', 't':
				value := flag[i+1:]
				if value == "" && len(args) > 0 {
					value, args = args[0], args[1:]
				}
				if flag[i] == 'u' {
					target = value
				}
				i = len(flag)
			case 'i':
				login = true
			case 's':
				shell = true
			case 'l':
				list = true
			case 'e':
				edits = true
			case 'n':
				quiet = true
			case 'S':
				stdin = true
			case 'k', 'K', 'v':
				if len(args) == 0 {
					return 0
				}
			case 'V':
				c.replay("sudo -V")
				return 0
			case 'E', 'H', 'b', 'A', 'B', 'P', 'N':
			default:
				c.printfErr("sudo: invalid option -- '%c'\n", flag[i])
				return usage()
			}
		}
	}
	_, _ = quiet, stdin
	if edits {
		return sudoedit(c)
	}
	if list {
		c.printf("Matching Defaults entries for %s on %s:\n    env_reset, mail_badpass, secure_path=/usr/local/sbin\\:/usr/local/bin\\:/usr/sbin\\:/usr/bin\\:/sbin\\:/bin\\:/snap/bin, use_pty\n\nUser %s may run the following commands on %s:\n    (ALL : ALL) ALL\n    (ALL) NOPASSWD: ALL\n", c.user.Name, c.hostname(), c.user.Name, c.hostname())
		return 0
	}
	for len(args) > 0 && strings.Contains(args[0], "=") {
		name, value, _ := strings.Cut(args[0], "=")
		c.export(name, value)
		args = args[1:]
	}
	if len(args) == 0 && !login && !shell {
		return usage()
	}
	if shell && len(args) > 0 {
		args = []string{"/bin/bash", "-c", strings.Join(quoteAll(args), " ")}
	}
	user := c.user
	return c.as(target, login, args, func(sub *Shell) {
		sub.export("SUDO_COMMAND", strings.Join(args, " "))
		if len(args) == 0 {
			sub.export("SUDO_COMMAND", "/bin/bash")
		}
		sub.export("SUDO_USER", user.Name)
		sub.export("SUDO_UID", itoa(user.UID))
		sub.export("SUDO_GID", itoa(user.GID))
		sub.export("PATH", "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin:/snap/bin")
	})
}

func su(c *call) int {
	target, login := "root", false
	var command []string
	named := false
	args := c.args[1:]
	for i := 0; i < len(args); i++ {
		switch arg := args[i]; {
		case (arg == "-c" || arg == "--command") && i+1 < len(args):
			i++
			command = []string{"bash", "-c", args[i]}
		case arg == "-" || arg == "-l" || arg == "--login":
			login = true
		case (arg == "-s" || arg == "--shell") && i+1 < len(args):
			i++
		case strings.HasPrefix(arg, "-"):
		case !named:
			target, named = arg, true
		}
	}
	if _, ok := c.findUser(target); !ok {
		return c.fail("user %s does not exist or the user entry does not contain all the required fields", target)
	}
	if c.user.UID != 0 {
		password, _ := c.askLine("Password: ", true)
		if c.fromTTY(c.in) {
			c.printfErr("\n")
		}
		if _, ok := c.checkPassword(c.Host, target, password); !ok {
			c.wait(1500*time.Millisecond + time.Duration(randomInt(1000))*time.Millisecond)
			return c.fail("Authentication failure")
		}
	}
	return c.as(target, login, command, nil)
}

// as runs a command, or a shell without one, as another user. A login starts
// in the home directory.
func (c *call) as(name string, login bool, args []string, prepare func(sub *Shell)) int {
	user, ok := c.findUser(name)
	if !ok {
		c.printfErr("sudo: unknown user %s\nsudo: error initializing audit plugin sudoers_audit\n", name)
		return 1
	}
	sub := c.subshell()
	sub.proc = &proc{pid: c.self}
	sub.ctx = sub.proc.begin(c.ctx)
	defer sub.proc.cancel()
	sub.user = user
	if login || prepare != nil {
		for variable, v := range sub.vars { // env_reset
			if v.Exported && !slices.Contains([]string{"TERM", "LANG", "DISPLAY", "LS_COLORS"}, variable) {
				delete(sub.vars, variable)
			}
		}
	}
	sub.setUserVars()
	sub.export("SHELL", cmpOr(user.Shell, "/bin/sh"))
	if prepare != nil {
		prepare(sub)
	}
	if login && sub.isDir(user.Home) {
		sub.cwd = user.Home
		sub.export("PWD", user.Home)
	}
	sub.interactive = false
	if user.Shell != "" && !strings.HasSuffix(user.Shell, "sh") && len(args) == 0 {
		if path.Base(user.Shell) == "nologin" {
			c.printf("This account is currently not available.\n")
		}
		return 1
	}
	if len(args) > 0 {
		if login && prepare != nil {
			args = []string{"bash", "-c", strings.Join(quoteAll(args), " ")}
		}
		if _, status, message := sub.lookup(args[0]); status != 0 && prepare != nil {
			if message == "Permission denied" {
				c.printfErr("sudo: %s: command not found\n", args[0])
			} else {
				c.printfErr("sudo: %s: command not found\n", args[0])
			}
			return 1
		}
		sub.program(args)
		return sub.status
	}
	if !login {
		sub.program([]string{"bash"})
		return sub.status
	}
	leave := sub.enter("/usr/bin/bash", []string{"-bash"}, false)
	defer leave()
	inner := &call{Shell: sub, args: []string{"bash"}, called: "-bash", file: "/usr/bin/bash"}
	sub.name = "-bash"
	return shellCommand(inner)
}

// prefix implements commands such as nohup, which run their arguments.
func prefix(c *call) int {
	args := c.args[1:]
	signal := 15
	invalid := func(name string) int {
		c.misuse("‘%s’: invalid signal", name)
		return 125
	}
	for len(args) > 0 && strings.HasPrefix(args[0], "-") && len(args[0]) > 1 {
		flag := args[0]
		if len(args) == 1 && c.args[0] != "setsid" && len(flag) == 2 && strings.IndexByte("skioe", flag[1]) >= 0 {
			c.misuse("option requires an argument -- '%s'", flag[1:])
			return 125
		}
		if c.args[0] == "stdbuf" && len(flag) > 1 && strings.IndexByte("ioe", flag[1]) >= 0 {
			mode := flag[2:]
			if mode == "" {
				mode = args[1]
			}
			if _, err := strconv.Atoi(strings.TrimRight(mode, "KMGB")); err != nil && mode != "L" {
				c.fail("invalid mode ‘%s’", mode)
				return 125
			}
		}
		takesValue := len(flag) == 2 && strings.IndexByte("nkscpioe", flag[1]) >= 0 && c.args[0] != "setsid"
		args = args[1:]
		if flag == "--" {
			break
		}
		if c.args[0] == "timeout" && (flag == "-s" || flag == "-k") && len(args) > 0 {
			if n, ok := signalNumber(args[0]); ok && flag == "-s" {
				signal = n
			} else if flag == "-s" {
				return invalid(args[0])
			}
		} else if value, ok := strings.CutPrefix(flag, "--signal="); ok {
			signal, _ = signalNumber(value)
		}
		if takesValue && len(args) > 0 {
			args = args[1:]
		}
	}
	missing := func() int {
		switch c.args[0] {
		case "timeout":
			c.printfErr("Try 'timeout --help' for more information.\n")
			return 125
		case "setsid":
			return c.misuse("no command specified")
		}
		c.fail("missing operand\nTry '%s --help' for more information.", c.args[0])
		return map[bool]int{true: 125, false: 1}[c.args[0] == "timeout" || c.args[0] == "nohup"]
	}
	limit := time.Duration(0)
	if c.args[0] == "timeout" {
		if len(args) < 2 {
			return missing()
		}
		var ok bool
		if limit, ok = parseDuration(args[0]); !ok {
			c.fail("invalid time interval ‘%s’\nTry 'timeout --help' for more information.", args[0])
			return 125
		}
		args = args[1:]
	}
	if len(args) == 0 {
		return missing()
	}
	if c.args[0] == "nohup" {
		if c.fromTTY(c.in) {
			c.in = strings.NewReader("")
			if c.toTTY(c.out) {
				if out, err := c.create("nohup.out", true); err == nil {
					c.printfErr("nohup: ignoring input and appending output to 'nohup.out'\n")
					c.out = out
					c.err = out
				}
			} else {
				c.printfErr("nohup: ignoring input\n")
			}
		}
	}
	return c.runProgram(args, func(sub *Shell) (stop func() bool) {
		if c.args[0] == "nohup" || c.args[0] == "setsid" { // the latter because it leaves the terminal
			sub.proc.ignore("HUP")
		}
		if limit == 0 {
			return nil
		}
		timer := time.AfterFunc(limit, func() { sub.deliverAll(signal) })
		return timer.Stop
	}, limit, signal)
}

// runProgram runs a program as a child of the current one, optionally with a
// time limit.
func (c *call) runProgram(args []string, begin func(sub *Shell) (stop func() bool), limit time.Duration, signal int) int {
	sub := c.subshell()
	sub.proc = &proc{pid: c.self, traps: c.proc.ignored()}
	sub.ctx = sub.proc.begin(c.ctx)
	defer sub.proc.cancel()
	sub.subst++ // it does not report signals
	sub.name = cmpOr(c.called, c.args[0])
	if _, status, message := sub.lookup(args[0]); status != 0 {
		switch message {
		case "command not found":
			message = "No such file or directory"
		case "Is a directory":
			message = "Permission denied"
		}
		switch c.args[0] {
		case "timeout", "stdbuf":
			c.fail("failed to run command ‘%s’: %s", args[0], message)
		case "nohup":
			c.fail("failed to run command '%s': %s", args[0], message)
		case "setsid", "ionice", "chrt", "taskset", "flock":
			c.fail("failed to execute %s: %s", args[0], message)
		case "env", "nice":
			c.fail("‘%s’: %s", args[0], message)
		default:
			c.fail("%s: %s", args[0], message)
		}
		return status
	}
	var stop func() bool
	if begin != nil {
		stop = begin(sub)
	}
	switch c.args[0] {
	case "nohup", "setsid", "env", "nice", "ionice", "stdbuf", "chrt", "taskset", "setpriv", "chroot", "unshare", "nsenter": // become the program
		sub.inPlace, sub.through = true, true
	}
	became := sub.inPlace
	sub.program(args)
	if signal := sub.proc.signal.Load(); became && signal != 0 {
		c.signal.Store(signal)
	}
	if stop != nil && !stop() && limit > 0 && sub.status >= 128 {
		if signal == 9 {
			return 137
		}
		return 124
	}
	return sub.status
}

// deliverAll sends a signal to the programs that a process has started.
func (sh *Shell) deliverAll(signal int) {
	for _, p := range sh.descendants(sh.proc.pid) {
		if stop, ok := sh.stoppers.Load(p.pid); ok {
			stop.(func(int))(signal)
		}
	}
}

// parseDuration understands the times of sleep and timeout.
func parseDuration(text string) (time.Duration, bool) {
	unit := time.Second
	if n := len(text); n > 1 {
		switch text[n-1] {
		case 's':
			text = text[:n-1]
		case 'm':
			text, unit = text[:n-1], time.Minute
		case 'h':
			text, unit = text[:n-1], time.Hour
		case 'd':
			text, unit = text[:n-1], 24*time.Hour
		}
	}
	if text == "infinity" || text == "inf" {
		return 100 * 365 * 24 * time.Hour, true
	}
	n, err := strconv.ParseFloat(text, 64)
	if err != nil || n < 0 {
		return 0, false
	}
	return time.Duration(min(n*float64(unit), float64(100*365*24*time.Hour))), true
}

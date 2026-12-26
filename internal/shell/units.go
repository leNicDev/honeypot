package shell

import (
	"fmt"
	"io"
	"path"
	"slices"
	"strings"
	"time"

	"honeypot/internal/vfs"
)

// Services as systemd manages them. They come from the unit files on the fake
// disk, so that those of an attacker work, too.

type unit struct {
	name, file string
	values     map[string][]string // the settings, whatever section they are in
}

func (u unit) get(name string) string {
	if v := u.values[name]; len(v) > 0 {
		return v[len(v)-1]
	}
	return ""
}

var unitDirs = []string{"/etc/systemd/system", "/run/systemd/system", "/usr/lib/systemd/system"}

func (sh *Shell) unit(name string) (unit, bool) {
	if !strings.Contains(name, ".") {
		name += ".service"
	}
	if name == "sshd.service" {
		name = "ssh.service"
	}
	files := []string{name}
	if stem, rest, ok := strings.Cut(name, "@"); ok {
		files = append(files, stem+"@"+path.Ext(rest))
	}
	for _, file := range files {
		for _, dir := range unitDirs {
			if text, err := sh.readRoot(dir + "/" + file); err == nil {
				u := unit{name: name, file: dir + "/" + file, values: map[string][]string{}}
				for line := range strings.Lines(text) {
					if key, value, ok := strings.Cut(strings.TrimSpace(line), "="); ok && key != "" && key[0] != '#' && len(u.values) < 200 {
						u.values[key] = append(u.values[key], strings.TrimSpace(value))
					}
				}
				return u, true
			}
		}
	}
	return unit{name: name}, false
}

// readRoot reads a small file as the system itself.
func (sh *Shell) readRoot(file string) (string, error) {
	r, err := sh.fs.Open(vfs.Cred{}, file)
	if err != nil {
		return "", err
	}
	data, err := io.ReadAll(io.LimitReader(r, 64<<10))
	return string(data), err
}

// mainProcess finds the process of a unit.
func (sh *Shell) mainProcess(name string) (process, bool) {
	for _, p := range sh.processes() {
		if p.unit == name || strings.HasSuffix(p.unit, "/"+name) {
			return p, true
		}
	}
	return process{}, false
}

// Units that finished their work at boot and count as active since.
var oneShot = []string{"apparmor", "blk-availability", "console-setup", "keyboard-setup", "kmod-static-nodes", "lvm2-monitor", "networkd-dispatcher", "setvtrgb", "snapd.apparmor", "snapd.seeded",
	"systemd-binfmt", "systemd-journal-flush", "systemd-modules-load", "systemd-network-generator", "systemd-networkd-wait-online", "systemd-random-seed", "systemd-remount-fs", "systemd-sysctl",
	"systemd-tmpfiles-setup-dev-early", "systemd-tmpfiles-setup-dev", "systemd-tmpfiles-setup", "systemd-udev-trigger", "systemd-update-utmp", "systemd-user-sessions", "ufw", "finalrd", "plymouth-quit", "plymouth-read-write"}

func (sh *Shell) isActive(u unit) bool {
	if _, ok := sh.mainProcess(u.name); ok {
		return true
	}
	switch path.Ext(u.name) {
	case ".target":
		return slices.Contains([]string{"basic.target", "cryptsetup.target", "getty.target", "graphical.target", "local-fs.target", "multi-user.target", "network-online.target", "network.target", "sysinit.target", "timers.target", "sockets.target", "paths.target", "slices.target", "swap.target"}, u.name)
	case ".timer":
		return sh.isEnabled(u.name)
	case ".socket":
		return strings.HasPrefix(u.name, "systemd-journald") || u.name == "dbus.socket" || u.name == "ssh.socket" || u.name == "snapd.socket" || strings.HasPrefix(u.name, "systemd-udevd")
	}
	return slices.Contains(oneShot, strings.TrimSuffix(u.name, ".service"))
}

func (sh *Shell) isEnabled(name string) bool {
	entries, _ := sh.fs.ReadDir(vfs.Cred{}, unitDirs[0])
	for _, entry := range entries {
		if !strings.HasSuffix(entry.Name, ".wants") && !strings.HasSuffix(entry.Name, ".requires") {
			continue
		}
		if _, err := sh.fs.Stat(vfs.Cred{}, unitDirs[0]+"/"+entry.Name+"/"+name, false); err == nil {
			return true
		}
	}
	return false
}

func (sh *Shell) startUnit(u unit) (failed bool) {
	if _, running := sh.mainProcess(u.name); running {
		return false
	}
	for _, p := range services {
		if p.unit == u.name || strings.HasSuffix(p.unit, "/"+u.name) {
			sh.revive(sh.Host, p.pid)
			return false
		}
	}
	command := strings.TrimLeft(u.get("ExecStart"), "-@+!:")
	args := strings.Fields(command)
	if len(args) == 0 {
		return u.get("ExecStart") == "" && strings.HasSuffix(u.name, ".service")
	}
	if info, err := sh.fs.Stat(vfs.Cred{}, args[0], true); err != nil || info.Perm&0o111 == 0 {
		return true
	}
	if slices.Contains(oneShot, strings.TrimSuffix(u.name, ".service")) || u.get("Type") == "oneshot" {
		return false
	}
	p := sh.newProcess(sh.Host.nextPID(), args[0], args)
	p.ppid, p.stat, p.tty, p.session, p.unit, p.cwd = 1, "Ss", "", 0, u.name, "/"
	p.user, p.uid = "root", 0
	if user, ok := sh.findUser(u.get("User")); ok {
		p.user, p.uid = user.Name, user.UID
	}
	p.env = []string{"LANG=C.UTF-8", "PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin:/snap/bin"}
	p.vsz, p.rss = 4*(1750+randomInt(2250)), 128*(12+randomInt(23))
	sh.add(p)
	return false
}

func (sh *Shell) stopUnit(u unit) {
	for _, p := range sh.processes() {
		if p.unit == u.name || strings.HasSuffix(p.unit, "/"+u.name) {
			sh.kill(p, 15)
		}
	}
}

func ago(d time.Duration) string {
	days := int(d.Hours()) / 24
	switch {
	case days >= 60:
		return fmt.Sprintf("%d months %d days ago", days/30, days%30)
	case days >= 14:
		if days%7 == 0 {
			return fmt.Sprintf("%d weeks ago", days/7)
		}
		return fmt.Sprintf("%d weeks %d day%s ago", days/7, days%7, map[bool]string{true: "s"}[days%7 > 1])
	case days >= 1:
		return fmt.Sprintf("%d day%s ago", days, map[bool]string{true: "s"}[days > 1])
	case d >= time.Hour:
		return fmt.Sprintf("%dh %dmin ago", int(d.Hours()), int(d.Minutes())%60)
	case d >= time.Minute:
		return fmt.Sprintf("%dmin %ds ago", int(d.Minutes()), int(d.Seconds())%60)
	}
	return fmt.Sprintf("%ds ago", int(d.Seconds()))
}

func humanBytes(kib int) string {
	if kib >= 1024 {
		return fmt.Sprintf("%.1fM", float64(kib)/1024)
	}
	return fmt.Sprintf("%.1fK", float64(kib))
}

func (c *call) unitStatus(u unit) int {
	active := c.isActive(u)
	p, running := c.mainProcess(u.name)
	bullet := "○"
	if active {
		bullet = "●"
	}
	if c.toTTY(c.out) && active {
		bullet = "\x1b[0;1;32m●\x1b[0m"
	}
	c.printf("%s %s", bullet, u.name)
	if description := u.get("Description"); description != "" {
		c.printf(" - %s", description)
	}
	enabled := "static"
	if len(u.values["WantedBy"])+len(u.values["RequiredBy"]) > 0 {
		enabled = map[bool]string{true: "enabled", false: "disabled"}[c.isEnabled(u.name)]
		enabled += "; preset: enabled"
	}
	c.printf("\n     Loaded: loaded (%s; %s)\n", u.file, enabled)
	since := c.Host.boot.Add(9 * time.Second)
	if running && !p.started.IsZero() {
		since = p.started
	}
	stamp := since.UTC().Format("Mon 2006-01-02 15:04:05 UTC") + "; " + ago(time.Since(since))
	switch {
	case running:
		c.printf("     Active: active (running) since %s\n", stamp)
	case active:
		c.printf("     Active: active (exited) since %s\n", stamp)
	default:
		c.printf("     Active: inactive (dead)\n")
	}
	if docs := strings.Fields(strings.Join(u.values["Documentation"], " ")); len(docs) > 0 {
		c.printf("       Docs: %s\n", strings.Join(docs, "\n             "))
	}
	if running {
		name := path.Base(cmpOr(p.file, strings.Fields(p.command)[0]))
		cgroup := "/system.slice/" + u.name
		c.printf("   Main PID: %d (%s)\n      Tasks: 1 (limit: 9486)\n     Memory: %s (peak: %s)\n        CPU: %.3fs\n     CGroup: %s\n             └─%d %s\n",
			p.pid, name[:min(15, len(name))], humanBytes(p.rss), humanBytes(p.rss*3/2), p.cpu.Seconds()+0.041, cgroup, p.pid, quotedCommand(p))
	}
	if !active {
		return 3
	}
	return 0
}

func quotedCommand(p process) string {
	if rest, ok := strings.CutPrefix(p.command, "sshd: "); ok {
		return `"sshd: ` + rest + `"`
	}
	return p.command
}

func systemctl(c *call) int {
	args := []string{}
	flags := map[string]string{}
	for i := 1; i < len(c.args); i++ {
		arg := c.args[i]
		name, value, _ := strings.Cut(arg, "=")
		switch {
		case !strings.HasPrefix(arg, "-"):
			args = append(args, arg)
		case (name == "-t" || name == "-p" || name == "-n" || name == "-o") && i+1 < len(c.args):
			i++
			flags[name] = c.args[i]
		default:
			flags[name] = value
		}
	}
	switch c.args[0] {
	case "reboot", "poweroff", "halt":
		return reboot(c)
	case "runlevel":
		c.printf("N 5\n")
		return 0
	}
	if len(args) == 0 {
		args = []string{"list-units"}
	}
	action, names := args[0], args[1:]
	needsRoot := func(what string) bool {
		if c.user.UID != 0 {
			c.printfErr("%s: Interactive authentication required.\nSee system logs and 'systemctl status %s' for details.\n", what, strings.Join(names, " "))
			return true
		}
		return false
	}
	switch action {
	case "list-units", "list-unit-files", "list-timers", "list-sockets":
		return c.listUnits(action, cmpOr(flags["--type"], flags["-t"]), flags["--state"])
	case "daemon-reload", "daemon-reexec", "reset-failed":
		if c.user.UID != 0 {
			c.printfErr("Failed to reload daemon: Interactive authentication required.\n")
			return 1
		}
		return 0
	case "is-system-running":
		c.printf("running\n")
		return 0
	case "get-default":
		c.printf("graphical.target\n")
		return 0
	case "reboot", "poweroff", "halt", "kexec", "suspend":
		return reboot(&call{Shell: c.Shell, args: []string{action}, called: action, file: c.file})
	case "show-environment":
		c.printf("LANG=C.UTF-8\nPATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin:/snap/bin\n")
		return 0
	case "status":
		if len(names) == 0 {
			c.printf("● %s\n    State: running\n    Units: 412 loaded (incl. loaded aliases)\n     Jobs: 0 queued\n   Failed: 0 units\n    Since: %s; %s\n  systemd: 255.4-1ubuntu8.19\n", c.hostname(), c.Host.boot.UTC().Format("Mon 2006-01-02 15:04:05 UTC"), ago(c.Host.uptime()))
			return 0
		}
	case "start", "stop", "restart", "reload", "try-restart", "reload-or-restart", "enable", "disable", "mask", "unmask", "is-active", "is-enabled", "is-failed", "cat", "show", "kill":
		if len(names) == 0 && action != "show" {
			c.printfErr("Too few arguments.\n")
			return 1
		}
	default:
		c.printfErr("Unknown command verb '%s'.\n", action)
		return 1
	}
	status := 0
	for i, name := range names {
		u, known := c.unit(name)
		if !known {
			switch action {
			case "status":
				c.printfErr("Unit %s could not be found.\n", u.name)
				status = 4
			case "is-active", "is-failed":
				if _, quiet := flags["-q"]; !quiet {
					c.printf("inactive\n")
				}
				status = 4
			case "is-enabled":
				c.printf("not-found\n")
				status = 4
			case "cat":
				c.printfErr("No files found for %s.\n", u.name)
				status = 1
			case "show":
				c.printf("LoadState=not-found\nActiveState=inactive\nSubState=dead\nId=%s\n", u.name)
			case "enable", "disable", "mask", "unmask":
				c.printfErr("Failed to %s unit: Unit file %s does not exist.\n", action, u.name)
				status = 1
			default:
				c.printfErr("Failed to %s %s: Unit %s not %s.\n", action, u.name, u.name, map[bool]string{true: "found", false: "loaded"}[action != "stop"])
				status = 5
			}
			continue
		}
		short := name
		if !strings.Contains(short, ".") {
			short += ".service"
		}
		switch action {
		case "status":
			if i > 0 {
				c.printf("\n")
			}
			status = max(status, c.unitStatus(u))
		case "is-active":
			active := c.isActive(u)
			_, quiet := flags["-q"]
			_, silent := flags["--quiet"]
			if !quiet && !silent {
				c.printf("%s\n", map[bool]string{true: "active", false: "inactive"}[active])
			}
			if !active {
				status = 3
			}
		case "is-failed":
			c.printf("%s\n", map[bool]string{true: "active", false: "inactive"}[c.isActive(u)])
			status = 1
		case "is-enabled":
			switch {
			case c.isEnabled(u.name):
				c.printf("enabled\n")
			case len(u.values["WantedBy"]) == 0:
				c.printf("static\n")
			default:
				c.printf("disabled\n")
				status = 1
			}
		case "cat":
			text, _ := c.readRoot(u.file)
			c.printf("# %s\n%s", u.file, text)
		case "show":
			p, _ := c.mainProcess(u.name)
			for _, line := range []string{"Type=" + cmpOr(u.get("Type"), "simple"), "Restart=" + cmpOr(u.get("Restart"), "no"), "MainPID=" + itoa(p.pid), "Id=" + u.name, "Description=" + u.get("Description"), "LoadState=loaded",
				"ActiveState=" + map[bool]string{true: "active", false: "inactive"}[c.isActive(u)], "SubState=" + map[bool]string{true: "running", false: "dead"}[p.pid > 0], "FragmentPath=" + u.file} {
				key, value, _ := strings.Cut(line, "=")
				wanted := cmpOr(flags["-p"], flags["--property"])
				if wanted != "" && !slices.Contains(strings.Split(wanted, ","), key) {
					continue
				}
				if _, only := flags["--value"]; only {
					line = value
				}
				c.printf("%s\n", line)
			}
		case "enable", "disable":
			if needsRoot("Failed to " + action + " unit") {
				return 1
			}
			c.enable(u, action == "enable")
			if _, now := flags["--now"]; now && action == "enable" {
				c.startUnit(u)
			} else if now {
				c.stopUnit(u)
			}
		case "mask", "unmask":
			if needsRoot("Failed to " + action + " unit") {
				return 1
			}
			link := unitDirs[0] + "/" + u.name
			if action == "mask" {
				if c.fs.Symlink(vfs.Cred{}, "/dev/null", link) == nil {
					c.printfErr("Created symlink %s → /dev/null.\n", link)
				}
			} else if info, err := c.fs.Stat(vfs.Cred{}, link, false); err == nil && info.Target == "/dev/null" {
				c.fs.Remove(vfs.Cred{}, link, false, false)
				c.printfErr("Removed \"%s\".\n", link)
			}
		default:
			if needsRoot("Failed to " + action + " " + short) {
				return 1
			}
			if action == "stop" || action == "restart" || action == "kill" {
				c.stopUnit(u)
			}
			if action != "stop" && action != "kill" && c.startUnit(u) {
				if u.get("ExecStart") == "" {
					c.printfErr("Failed to %s %s: Unit %s has a bad unit file setting.\nSee system logs and 'systemctl status %s' for details.\n", action, short, short, short)
				} else {
					c.printfErr("Job for %s failed because the control process exited with error code.\nSee \"systemctl status %s\" and \"journalctl -xeu %s\" for details.\n", short, short, short)
				}
				status = 1
			}
		}
	}
	return status
}

// enable makes the links that start a unit at boot, or removes them.
func (c *call) enable(u unit, on bool) {
	if text, err := c.readRoot("/etc/init.d/" + strings.TrimSuffix(u.name, ".service")); err == nil && text != "" {
		short := strings.TrimSuffix(u.name, ".service")
		c.printfErr("Synchronizing state of %s with SysV service script with /usr/lib/systemd/systemd-sysv-install.\nExecuting: /usr/lib/systemd/systemd-sysv-install %s %s\n", u.name, map[bool]string{true: "enable", false: "disable"}[on], short)
	}
	var links []string
	for _, setting := range []string{"WantedBy", "RequiredBy"} {
		for _, target := range strings.Fields(strings.Join(u.values[setting], " ")) {
			links = append(links, unitDirs[0]+"/"+path.Base(target)+map[string]string{"WantedBy": ".wants", "RequiredBy": ".requires"}[setting]+"/"+u.name)
		}
	}
	for _, alias := range strings.Fields(strings.Join(u.values["Alias"], " ")) {
		links = append(links, unitDirs[0]+"/"+path.Base(alias))
	}
	for _, link := range links {
		if on {
			c.fs.Mkdir(vfs.Cred{}, path.Dir(link), 0o755)
			if c.fs.Symlink(vfs.Cred{}, u.file, link) == nil {
				c.printfErr("Created symlink %s → %s.\n", link, u.file)
			}
		} else if c.fs.Remove(vfs.Cred{}, link, false, false) == nil {
			c.printfErr("Removed \"%s\".\n", link)
		}
	}
	if len(links) == 0 && on {
		c.printfErr("The unit files have no installation config (WantedBy=, RequiredBy=, UpheldBy=,\nAlias= settings in the [Install] section, and DefaultInstance= for template\nunits). This means they are not meant to be enabled or disabled using systemctl.\n")
	}
}

func (c *call) listUnits(action, kind, state string) int {
	names := map[string]unit{}
	for _, dir := range unitDirs {
		entries, _ := c.fs.ReadDir(vfs.Cred{}, dir)
		for _, entry := range entries {
			ext := path.Ext(entry.Name)
			if entry.Kind == vfs.Dir || kind != "" && ext != "."+kind || strings.Contains(entry.Name, "@.") && action != "list-unit-files" || ext == ".wants" || ext == ".d" || ext == ".conf" {
				continue
			}
			if _, seen := names[entry.Name]; !seen && len(names) < 2000 {
				if u, ok := c.unit(entry.Name); ok {
					names[entry.Name] = u
				}
			}
		}
	}
	for _, name := range []string{"getty@tty1.service", "serial-getty@ttyS0.service"} {
		if u, ok := c.unit(name); ok && (kind == "" || kind == "service") {
			names[name] = u
		}
	}
	list := make([]string, 0, len(names))
	for name := range names {
		list = append(list, name)
	}
	slices.Sort(list)
	width := 4
	var rows [][]string
	switch action {
	case "list-unit-files":
		for _, name := range list {
			u := names[name]
			is, preset := "static", "-"
			if len(u.values["WantedBy"])+len(u.values["RequiredBy"]) > 0 {
				is, preset = map[bool]string{true: "enabled", false: "disabled"}[c.isEnabled(name)], "enabled"
			}
			if state != "" && state != is {
				continue
			}
			rows = append(rows, []string{name, is, preset})
			width = max(width, len(name))
		}
		c.printf("%-*s %-8s PRESET\n", width, "UNIT FILE", "STATE")
		for _, row := range rows {
			c.printf("%-*s %-8s %s\n", width, row[0], row[1], row[2])
		}
		c.printf("\n%d unit files listed.\n", len(rows))
	case "list-timers":
		c.printf("NEXT                            LEFT LAST                              PASSED UNIT                           ACTIVATES\n")
		n := 0
		for _, t := range []struct {
			unit   string
			hour   int
			minute int
		}{{"dpkg-db-backup.timer", 0, 0}, {"logrotate.timer", 0, 0}, {"apt-daily-upgrade.timer", 6, 31}, {"man-db.timer", 9, 14}, {"apt-daily.timer", 17, 48}, {"systemd-tmpfiles-clean.timer", 20, 3}} {
			now := time.Now().UTC()
			next := time.Date(now.Year(), now.Month(), now.Day(), t.hour, t.minute, 0, 0, time.UTC)
			if !next.After(now) {
				next = next.AddDate(0, 0, 1)
			}
			previous := next.AddDate(0, 0, -1)
			short := func(d time.Duration) string {
				if d >= time.Hour {
					return fmt.Sprintf("%dh", int(d.Hours()))
				}
				return fmt.Sprintf("%dmin", int(d.Minutes()))
			}
			c.printf("%-28s %7s %-28s %11s %-30s %s\n", next.Format("Mon 2006-01-02 15:04:05 UTC"), short(next.Sub(now)), previous.Format("Mon 2006-01-02 15:04:05 UTC"), short(now.Sub(previous))+" ago", t.unit, strings.TrimSuffix(t.unit, ".timer")+".service")
			n++
		}
		c.printf("\n%d timers listed.\nPass --all to see loaded but inactive timers, too.\n", n)
	default:
		for _, name := range list {
			u := names[name]
			if !c.isActive(u) {
				continue
			}
			sub := "active"
			if _, running := c.mainProcess(name); running {
				sub = "running"
			} else if strings.HasSuffix(name, ".service") {
				sub = "exited"
			} else if strings.HasSuffix(name, ".timer") {
				sub = "waiting"
			} else if strings.HasSuffix(name, ".socket") {
				sub = "listening"
			}
			if state != "" && state != sub && state != "active" {
				continue
			}
			rows = append(rows, []string{name, sub, strings.ReplaceAll(cmpOr(u.get("Description"), name), "%I", strings.TrimSuffix(strings.SplitAfter(name+"@", "@")[1], ".service"))})
			width = max(width, len(name))
		}
		c.printf("  %-*s LOAD   ACTIVE %-9s DESCRIPTION\n", width, "UNIT", "SUB")
		for _, row := range rows {
			c.printf("  %-*s loaded active %-9s %s\n", width, row[0], row[1], row[2])
		}
		c.printf("\nLegend: LOAD   → Reflects whether the unit definition was properly loaded.\n        ACTIVE → The high-level unit activation state, i.e. generalization of SUB.\n        SUB    → The low-level unit activation state, values depend on unit type.\n\n%d loaded units listed.", len(rows))
		if state == "" {
			c.printf(" Pass --all to see loaded but inactive units, too.\nTo show all installed unit files use 'systemctl list-unit-files'.")
		}
		c.printf("\n")
	}
	return 0
}

func service(c *call) int {
	args := c.args[1:]
	if len(args) == 0 {
		c.printfErr("Usage: service < option > | --status-all | [ service_name [ command | --full-restart ] ]\n")
		return 1
	}
	if args[0] == "--status-all" {
		entries, _ := c.fs.ReadDir(vfs.Cred{}, "/etc/init.d")
		for _, entry := range entries {
			mark := "-"
			if u, ok := c.unit(entry.Name); ok && c.isActive(u) {
				mark = "+"
			}
			c.printf(" [ %s ]  %s\n", mark, entry.Name)
		}
		return 0
	}
	if len(args) == 1 {
		args = append(args, "")
	}
	if _, known := c.unit(args[0]); !known {
		if _, err := c.readRoot("/etc/init.d/" + path.Base(args[0])); err != nil {
			c.printfErr("%s: unrecognized service\n", args[0])
			return 1
		}
	}
	action := args[1]
	if action == "--full-restart" {
		action = "restart"
	}
	if action == "" {
		c.printf("Usage: /etc/init.d/%s {start|stop|restart|force-reload|status}\n", args[0])
		return 1
	}
	return systemctl(&call{Shell: c.Shell, args: []string{"systemctl", action, args[0]}, called: "systemctl", file: c.file})
}

func updateRC(c *call) int {
	args := slices.DeleteFunc(slices.Clone(c.args[1:]), func(a string) bool { return strings.HasPrefix(a, "-") })
	if len(args) < 2 {
		c.replay("update-rc.d")
		return 1
	}
	if _, err := c.readRoot("/etc/init.d/" + path.Base(args[0])); err != nil && args[1] != "remove" {
		c.printfErr("update-rc.d: error: unable to read /etc/init.d/%s\n", args[0])
		return 1
	}
	return 0
}

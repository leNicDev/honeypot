package shell

import (
	"fmt"
	"path"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"honeypot/internal/vfs"
)

// state is what an attacker changes on the fake host besides files.
type state struct {
	mu      sync.Mutex
	running []process    // everything that the host itself did not start
	killed  map[int]bool // processes of the host
	halts   atomic.Int32 // how many processes are stopped

	accounts []User // parsed from passwd
	groups   []group
	parsed   [2]vfs.Info // passwd and group when they were parsed

	firewall map[string]*firewall // by table

	identities map[string][]string // that ssh-agent knows, by socket
	swapAreas  []swapArea

	capabilities map[string]string // set with setcap, by file

	packages map[string]*debPackage // installed by the attacker, or nil for removed ones
	updated  bool                   // apt update has run
}

// accountFiles parses /etc/passwd and /etc/group again if they have changed,
// so that editing them takes effect.
func (s *machine) accountFiles() ([]User, []group) {
	var infos [2]vfs.Info
	for i, file := range []string{"/etc/passwd", "/etc/group"} {
		infos[i], _ = s.fs.Stat(vfs.Cred{}, file, true)
	}
	s.state.mu.Lock()
	defer s.state.mu.Unlock()
	same := func(a, b vfs.Info) bool { return a.Size == b.Size && a.ModTime.Equal(b.ModTime) }
	if old := s.state.parsed; s.state.accounts == nil || !same(old[0], infos[0]) || !same(old[1], infos[1]) {
		s.state.accounts = parseUsers(s.read("/etc/passwd"))
		s.state.groups = parseGroups(s.read("/etc/group"))
		s.state.parsed = infos
	}
	return s.state.accounts, s.state.groups
}

func (s *machine) users() []User {
	users, _ := s.accountFiles()
	return users
}

func (s *machine) findUser(name string) (User, bool) {
	for _, u := range s.users() {
		if u.Name == name {
			return u, true
		}
	}
	return User{}, false
}

// userName returns the name for a UID, or the number if there is none.
func (s *machine) userName(uid int) string {
	for _, u := range s.users() {
		if u.UID == uid {
			return u.Name
		}
	}
	return itoa(uid)
}

func (s *machine) groupName(gid int) string {
	_, groups := s.accountFiles()
	for _, g := range groups {
		if g.gid == gid {
			return g.name
		}
	}
	return itoa(gid)
}

// memberships returns the groups of a user besides the first one.
func (s *machine) memberships(u User) []int {
	_, groups := s.accountFiles()
	var gids []int
	for _, g := range groups {
		if g.gid != u.GID && slices.Contains(g.members, u.Name) {
			gids = append(gids, g.gid)
		}
	}
	return gids
}

// processes lists what runs on the machine, by PID.
func (s *Session) processes() []process {
	s.state.mu.Lock()
	defer s.state.mu.Unlock()
	list := slices.DeleteFunc(s.Host.processes(), func(p process) bool { return s.state.killed[p.pid] })
	now := time.Now()
	s.state.running = slices.DeleteFunc(s.state.running, func(p process) bool {
		over := !p.until.IsZero() && now.After(p.until)
		if over {
			s.fs.Delete("/proc/" + itoa(p.pid))
		}
		return over
	})
	for _, p := range s.state.running {
		p.stat = p.now()
		list = append(list, p)
	}
	slices.SortFunc(list, func(a, b process) int { return a.pid - b.pid })
	return list
}

const maxProcesses = 300

// add makes a process show up.
func (s *machine) add(p process) {
	s.state.mu.Lock()
	defer s.state.mu.Unlock()
	if len(s.state.running) >= maxProcesses {
		return
	}
	if p.state == nil {
		p.state = new(runState)
	}
	s.state.running = append(s.state.running, p)
	putProcess(s.fs, p)
}

// remove ends processes. It reports whether the first one was still there.
func (s *machine) remove(pids ...int) bool {
	s.state.mu.Lock()
	defer s.state.mu.Unlock()
	found := false
	for i, pid := range pids {
		at := slices.IndexFunc(s.state.running, func(q process) bool { return q.pid == pid })
		if at < 0 {
			continue
		}
		found = found || i == 0
		s.state.running = slices.Delete(s.state.running, at, at+1)
		s.fs.Delete("/proc/" + itoa(pid))
	}
	return found
}

// mayKill reports whether the user may send signals to a process.
func (sh *Shell) mayKill(p process) bool { return sh.user.UID == 0 || sh.user.UID == p.uid }

// sendSignal sends a signal to processes. It reports whether one of them got
// it, and passes errors on.
func (sh *Shell) sendSignal(pids []int, signal int, failed func(pid int, err error)) bool {
	list := sh.processes()
	sent := false
	for _, pid := range pids {
		at := slices.IndexFunc(list, func(p process) bool { return p.pid == pid })
		switch {
		case at < 0:
			failed(pid, vfs.Error("No such process"))
		case !sh.mayKill(list[at]):
			failed(pid, vfs.Error("Operation not permitted"))
		default:
			sent = true
			sh.kill(list[at], signal)
		}
	}
	return sent
}

// kill sends a signal to a process.
func (sh *Shell) kill(p process, signal int) {
	if signal == 0 || p.pid == 1 || p.kernel() { // these survive everything
		return
	}
	if p.pid == sh.pid {
		sh.forget = sh.forget || signal == 9
	}
	if sh.halt(p, signal) {
		return
	}
	if stop, ok := sh.stoppers.Load(p.pid); ok {
		stop.(func(int))(signal)
		return
	}
	if harmless(signal) || sh.remove(p.pid) {
		return
	}
	s := sh.Session
	s.state.mu.Lock()
	defer s.state.mu.Unlock()
	if s.state.killed == nil {
		s.state.killed = map[int]bool{}
	}
	s.state.killed[p.pid] = true
	s.fs.Delete("/proc/" + itoa(p.pid))
}

// revive restarts a service that was killed.
func (s *machine) revive(h *Host, pid int) {
	s.state.mu.Lock()
	defer s.state.mu.Unlock()
	delete(s.state.killed, pid)
	for _, p := range h.processes() {
		if p.pid == pid {
			putProcess(s.fs, p)
		}
	}
}

// runState tells what a process does at the moment.
type runState struct {
	asleep atomic.Bool
	halted atomic.Pointer[chan struct{}] // closed when it continues
}

// working are the programs that need the CPU for as long as they run.
const working = " yes sha1sum sha256sum sha512sum md5sum openssl gzip bzip2 xz zstd python3.12 perl mawk find grep dd top bash dash ps "

// now returns the state of a process the way ps shows it.
func (p process) now() string {
	if p.state == nil || p.stat == "" {
		return p.stat
	}
	switch {
	case p.state.halted.Load() != nil:
		return "T" + p.stat[1:]
	case p.stat[0] == 'R' && (p.state.asleep.Load() || time.Since(p.started) > 300*time.Millisecond && !strings.Contains(working, " "+path.Base(p.file)+" ")):
		return "S" + p.stat[1:]
	}
	return p.stat
}

// halt stops a process or lets it go on, if the signal does that.
func (sh *Shell) halt(p process, signal int) bool {
	if p.state == nil {
		return false
	}
	j := sh.jobs.byPID(p.pid)
	switch signal {
	case 19, 20, 21, 22:
		resumed := make(chan struct{})
		if p.state.halted.CompareAndSwap(nil, &resumed) {
			sh.state.halts.Add(1)
		}
		if j != nil {
			j.halted.Store(true)
		}
		return true
	case 18, 9:
		if resumed := p.state.halted.Swap(nil); resumed != nil {
			sh.state.halts.Add(-1)
			close(*resumed)
		}
		if j != nil {
			j.halted.Store(false)
		}
	}
	return false
}

// doing returns what the current process does.
func (sh *Shell) doing() *runState {
	sh.state.mu.Lock()
	defer sh.state.mu.Unlock()
	for i := len(sh.state.running) - 1; i >= 0; i-- {
		if p := sh.state.running[i]; p.pid == sh.self {
			return p.state
		}
	}
	return nil
}

// halted waits while the current process is stopped.
func (sh *Shell) halted() {
	if sh.state.halts.Load() == 0 {
		return
	}
	if s := sh.doing(); s != nil {
		if resumed := s.halted.Load(); resumed != nil {
			sh.work.waiting(func() {
				select {
				case <-*resumed:
				case <-sh.ctx.Done():
				}
			})
		}
	}
}

// newProcess describes a program that the shell starts.
func (sh *Shell) newProcess(pid int, file string, args []string) process {
	command := oneLine(strings.Join(args, " "))
	p := process{pid: pid, ppid: sh.proc.pid, user: sh.user.Name, uid: sh.user.UID, vsz: 6800 + len(file)*132, rss: 2048 + len(file)*128, stat: "S",
		command: command[:min(len(command), 4000)], file: file, started: time.Now(), session: sh.number, cwd: sh.cwd, fds: sh.openEnds()}
	if len(args) < 200 {
		p.args = args
	}
	size := 0
	for _, name := range sh.exported() {
		p.env = append(p.env, name+"="+sh.vars[name].String())
		if size += len(p.env[len(p.env)-1]); size > 16<<10 {
			p.env = nil
			break
		}
	}
	if sh.tty != nil {
		p.tty = sh.terminal
		if sh.job == nil {
			p.stat += "+"
		}
	}
	return p
}

// spawn makes a program that cannot really run show up as running, the way
// most malware goes to the background.
func (sh *Shell) spawn(file string, args []string) {
	p := sh.newProcess(sh.Host.nextPID(), file, args)
	p.ppid, p.stat, p.tty = 1, "Ssl", ""
	p.vsz, p.rss = 4*(1750+randomInt(2250)), 128*(12+randomInt(23))
	sh.add(p)
}

// enter shows a program that is about to run until leave is called, and points
// /proc/self at it. In place, it takes over the process of the shell.
func (sh *Shell) enter(file string, args []string, inPlace bool) (leave func()) {
	pid := sh.proc.pid
	if !inPlace {
		pid = sh.Host.nextPID()
	}
	p := sh.newProcess(pid, file, args)
	p.stat = strings.Replace(p.stat, "S", "R", 1)
	previous := sh.self
	sh.self = pid
	if inPlace {
		sh.replace(p)
		sh.pointSelf()
		return func() {}
	}
	sh.add(p)
	sh.pointSelf()
	return func() {
		sh.remove(pid)
		sh.self = previous
		sh.pointSelf()
	}
}

// replace changes the program of a process, like exec.
func (s *machine) replace(p process) {
	s.state.mu.Lock()
	defer s.state.mu.Unlock()
	at := slices.IndexFunc(s.state.running, func(q process) bool { return q.pid == p.pid })
	if at < 0 {
		return
	}
	old := s.state.running[at]
	p.ppid, p.started, p.stat, p.state = old.ppid, old.started, strings.Replace(old.stat, "S", "R", 1), old.state
	s.state.running[at] = p
	putProcess(s.fs, p)
}

func (sh *Shell) pointSelf() {
	sh.fs.Put("/proc/self", vfs.Info{Kind: vfs.Symlink, Target: itoa(sh.self)}, "")
	sh.fs.Put("/proc/thread-self", vfs.Info{Kind: vfs.Symlink, Target: itoa(sh.self) + "/task/" + itoa(sh.self)}, "")
}

// openTerminal takes the first free pseudoterminal and notes the login.
func (s *Session) openTerminal() *loginRecord {
	s.machine.mu.Lock()
	defer s.machine.mu.Unlock()
	record := &loginRecord{user: s.User.Name, tty: s.takeTerminalLocked(), from: s.Client.Addr().Unmap(), start: time.Now()}
	for _, r := range slices.Backward(s.logins) {
		if r.user == s.User.Name {
			s.previous = r
			break
		}
	}
	s.logins = append(s.logins[max(0, len(s.logins)-maxLoginLog+1):], record)
	return record
}

func (m *machine) closeTerminal(r *loginRecord) {
	m.mu.Lock()
	defer m.mu.Unlock()
	r.end = time.Now()
	delete(m.terminals, r.tty)
}

// hostname returns the name of the machine, which root can change.
func (s *Session) hostname() string {
	s.machine.mu.Lock()
	defer s.machine.mu.Unlock()
	return cmpOr(s.machine.hostname, s.Host.Hostname)
}

func (s *Session) setHostname(name string) {
	s.machine.mu.Lock()
	defer s.machine.mu.Unlock()
	if len(name) <= 64 {
		s.machine.hostname = name
	}
}

// welcome is what a login on a terminal shows first.
func (s *Session) welcome(tty *TTY) string {
	if _, err := s.fs.Stat(vfs.Cred{}, s.User.Home+"/.hushlogin", true); err == nil {
		return ""
	}
	m := s.Host.memory()
	address := s.Server.Addr().Unmap().String()
	row := func(a, av, b, bv string) string { return fmt.Sprintf("  %-13s %-19s %-22s %s\n", a, av, b, bv) }
	text := "Welcome to Ubuntu " + release + " LTS (GNU/Linux " + kernel + " x86_64)\n\n * Documentation:  https://help.ubuntu.com\n * Management:     https://landscape.canonical.com\n * Support:        https://ubuntu.com/pro\n\n System information as of " +
		time.Now().UTC().Format("Mon Jan _2 15:04:05 UTC 2006") + "\n\n" +
		row("System load:", strings.TrimSuffix(strconv.FormatFloat(s.Host.load()[0], 'f', 2, 64), "0"), "Processes:", itoa(len(s.processes()))) +
		row("Usage of /:", fmt.Sprintf("%.1f%% of %.2fGB", 100*float64(s.diskInUse())/float64(diskTotal), float64(diskTotal)/(1<<20)), "Users logged in:", itoa(max(0, len(s.present())-1))) +
		row("Memory usage:", itoa(int(100*m.used()/memTotal))+"%", "IPv4 address for eth0:", address) +
		row("Swap usage:", "0%", "", "")
	text = strings.TrimRight(text, " \n") + "\n\n\nExpanded Security Maintenance for Applications is not enabled.\n\n0 updates can be applied immediately.\n\nEnable ESM Apps to receive additional future security updates.\nSee https://ubuntu.com/esm or run: sudo pro status\n\n\n"
	if r := s.previous; r != nil {
		text += "Last login: " + r.start.UTC().Format("Mon Jan _2 15:04:05 2006") + " from " + r.from.String() + "\r\n"
	}
	return text
}

// startServing adds the processes of sshd that serve this client.
func (s *Session) startServing() {
	name, uid := s.User.Name, s.User.UID
	list := []process{
		{pid: s.pid, ppid: 741, user: "root", vsz: 14948, rss: 10240, stat: "Ss", command: "sshd: " + name + " [priv]", file: "/usr/sbin/sshd"},
		{pid: s.pid + 1, ppid: s.pid, user: name, uid: uid, vsz: 15104, rss: 6784, stat: "S", command: "sshd: " + name, file: "/usr/sbin/sshd"},
	}
	if uid == 0 { // no separate process for root
		list = list[:1]
		list[0].command = "sshd: " + name
	}
	for _, p := range list {
		p.started, p.session = s.start, s.number
		s.stoppers.Store(p.pid, func(signal int) {
			if !harmless(signal) && s.Hangup != nil {
				s.Hangup()
			}
		})
		s.add(p)
	}
}

// child is the PID of the sshd that starts the shells.
func (s *Session) child() int {
	if s.User.UID == 0 {
		return s.pid
	}
	return s.pid + 1
}

// serves changes the title of sshd, which names the terminals it serves.
func (s *Session) serves(at string, begins bool) {
	defer func() {
		for _, o := range s.allSockets() {
			if o.program == "sshd" {
				s.linkSocket(o)
			}
		}
	}()
	s.state.mu.Lock()
	defer s.state.mu.Unlock()
	if i := slices.Index(s.serving, at); !begins && i >= 0 {
		s.serving = slices.Delete(s.serving, i, i+1)
	} else if begins {
		s.serving = append(s.serving, at)
	}
	var terminals []string
	for _, at := range s.serving {
		if _, tty, _ := strings.Cut(at, "@"); tty != "notty" {
			terminals = append(terminals, tty)
		}
	}
	title := "sshd: " + s.User.Name
	if len(terminals) > 0 {
		title += "@" + strings.Join(terminals, ",")
	} else if len(s.serving) > 0 {
		title += "@notty"
	}
	for i := range s.state.running {
		if p := &s.state.running[i]; p.pid == s.child() && p.command != title {
			p.command = title
			putProcess(s.fs, *p)
		}
	}
}

// login adds the processes that belong to a login.
func (sh *Shell) login(command []string) (logout func()) {
	var record *loginRecord
	if sh.tty != nil {
		record = sh.openTerminal()
		sh.terminal = record.tty
		sh.export("SSH_TTY", "/dev/"+sh.terminal)
	}
	name := sh.User.Name
	at := name + "@notty"
	if sh.tty != nil {
		at = name + "@" + sh.terminal
	}
	uid := sh.User.UID
	model := sh.newProcess(sh.pid, "", nil)
	sh.serves(at, true)
	shell := process{pid: sh.pid, ppid: sh.parent, user: name, uid: uid, vsz: 8648, rss: 5504, stat: "Ss", command: strings.Join(command, " "), args: command, file: "/usr/bin/bash", tty: sh.terminal, cwd: sh.cwd, env: model.env, fds: model.fds}
	sh.state.mu.Lock()
	managed := slices.ContainsFunc(sh.state.running, func(p process) bool { return p.command == "(sd-pam)" && p.uid == uid })
	sh.state.mu.Unlock()
	if !managed {
		manager := sh.Host.nextPID()
		sh.Host.pids.Add(1) // for its helper
		for _, p := range []process{
			{pid: manager, ppid: 1, user: name, uid: uid, vsz: 20312, rss: 11264, stat: "Ss", command: "/usr/lib/systemd/systemd --user"},
			{pid: manager + 1, ppid: manager, user: name, uid: uid, vsz: 21152, rss: 3516, stat: "S", command: "(sd-pam)", file: "/usr/lib/systemd/systemd"},
		} {
			p.started = sh.start
			sh.add(p)
		}
	}
	shell.started, shell.session = time.Now(), sh.number
	sh.add(shell)
	sh.pointSelf()
	if sh.tty != nil {
		sh.putTerminal(sh.terminal, uid)
	}
	run := "/run/user/" + itoa(uid)
	sh.fs.Put(run, vfs.Info{Kind: vfs.Dir, Perm: 0o700, UID: uid, GID: sh.User.GID, ModTime: sh.start}, "")
	sh.fs.Put(run+"/bus", vfs.Info{Kind: vfs.Socket, Perm: 0o666, UID: uid, GID: sh.User.GID, ModTime: sh.start}, "")
	sh.stoppers.Store(sh.pid, sh.deliver)
	return func() {
		sh.remove(sh.pid)
		sh.stoppers.Delete(sh.pid)
		sh.serves(at, false)
		if sh.tty != nil {
			sh.fs.Delete("/dev/" + sh.terminal)
			sh.closeTerminal(record)
		}
	}
}

// putLogs writes the logs of a machine that does little, up to this login, and
// the network connection.
func (s *Session) putLogs(method string) {
	s.putNetwork()

	const layout = logTime
	now := s.start.UTC()
	var auth, system strings.Builder
	// Logs are rotated on Sundays.
	day := now.AddDate(0, 0, -int(now.Weekday())).Truncate(24 * time.Hour)
	s.machine.mu.Lock()
	last := s.logged
	s.logged = s.start
	s.machine.mu.Unlock()
	if day.Before(s.Host.boot) {
		day = s.Host.boot.UTC().Truncate(time.Hour).Add(time.Hour)
	}
	for i := 0; ; i++ {
		at := day.Add(time.Duration(i)*time.Hour + 17*time.Minute + time.Second + time.Duration(i*7919%900_000)*time.Microsecond)
		if at.After(now) {
			break
		}
		if !at.After(last) {
			continue
		}
		pid := 11_000 + i*41
		fmt.Fprintf(&auth, "%s %s CRON[%d]: pam_unix(cron:session): session opened for user root(uid=0) by root(uid=0)\n", at.Format(layout), s.hostname(), pid)
		fmt.Fprintf(&auth, "%s %s CRON[%d]: pam_unix(cron:session): session closed for user root\n", at.Add(3*time.Millisecond).Format(layout), s.hostname(), pid)
		fmt.Fprintf(&system, "%s %s CRON[%d]: (root) CMD (cd / && run-parts --report /etc/cron.hourly)\n", at.Format(layout), s.hostname(), pid+1)
	}
	at, pid := now.Format(layout), s.pid
	method, detail, _ := strings.Cut(method, " ") // the key, for "publickey"
	if detail != "" {
		detail = ": " + detail
	}
	fmt.Fprintf(&auth, "%s %s sshd[%d]: Accepted %s for %s from %s port %d ssh2%s\n", at, s.hostname(), pid, method, s.User.Name, s.Client.Addr(), s.Client.Port(), detail)
	fmt.Fprintf(&auth, "%s %s sshd[%d]: pam_unix(sshd:session): session opened for user %s(uid=%d) by %s(uid=0)\n", at, s.hostname(), pid, s.User.Name, s.User.UID, s.User.Name)
	fmt.Fprintf(&auth, "%s %s systemd-logind[619]: New session %d of user %s.\n", at, s.hostname(), s.number, s.User.Name)
	fmt.Fprintf(&system, "%s %s systemd[1]: Started session-%d.scope - Session %d of User %s.\n", at, s.hostname(), pid/40, s.number, s.User.Name)
	info := vfs.Info{Perm: 0o640, UID: 103, GID: 4, ModTime: s.start}
	for name, text := range map[string]string{"/var/log/auth.log": auth.String(), "/var/log/syslog": system.String()} {
		if last.IsZero() {
			s.fs.Put(name, info, text)
		} else if _, err := s.fs.Stat(vfs.Cred{}, name, true); err == nil { // unless deleted
			_ = s.fs.Append(vfs.Cred{}, name, []byte(text), 0)
		}
	}
	s.fs.Put("/var/log/wtmp", vfs.Info{Perm: 0o664, GID: 43, ModTime: s.start, Size: 38400}, "")
	s.fs.Put("/var/log/lastlog", vfs.Info{Perm: 0o664, GID: 43, ModTime: s.start, Size: 292292}, "")
}

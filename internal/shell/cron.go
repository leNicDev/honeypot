package shell

import (
	"cmp"
	"context"
	"fmt"
	"io"
	"maps"
	"path"
	"slices"
	"strconv"
	"strings"
	"time"

	"honeypot/internal/vfs"

	"mvdan.cc/sh/v3/expand"
)

// Jobs that run at given times, and the programs that ask for an editor.

func init() {
	register(map[string]func(*call) int{"crontab": crontabCommand, "select-editor": selectEditor, "editor": editorCommand, "sensible-editor": sensibleEditor, "vipw": vipw, "vigr": vipw, "visudo": visudo, "sudoedit": sudoedit})
}

type cronJob struct {
	times   [5]uint64 // minute, hour, day, month, weekday
	anyDay  bool      // one of the two days is a star
	reboot  bool
	user    string
	command string
	env     []string
}

var cronNames = [5][]string{
	3: {"", "jan", "feb", "mar", "apr", "may", "jun", "jul", "aug", "sep", "oct", "nov", "dec"},
	4: {"sun", "mon", "tue", "wed", "thu", "fri", "sat"},
}

var cronLimits = [5][2]int{{0, 59}, {0, 23}, {1, 31}, {1, 12}, {0, 7}}

func cronField(text string, field int) (mask uint64, ok bool) {
	low, high := cronLimits[field][0], cronLimits[field][1]
	number := func(s string) (int, bool) {
		if i := slices.Index(cronNames[field], strings.ToLower(s)); i >= 0 && s != "" {
			return i, true
		}
		n, err := strconv.Atoi(s)
		return n, err == nil && n >= low && n <= high && s[0] != '+' && s[0] != '-'
	}
	for _, part := range strings.Split(text, ",") {
		span, every, stepped := strings.Cut(part, "/")
		step := 1
		if stepped {
			var err error
			if step, err = strconv.Atoi(every); err != nil || step < 1 {
				return 0, false
			}
		}
		from, to := low, high
		if span != "*" {
			first, second, ranged := strings.Cut(span, "-")
			if from, ok = number(first); !ok {
				return 0, false
			}
			if to = from; ranged {
				if to, ok = number(second); !ok || to < from {
					return 0, false
				}
			} else if stepped {
				return 0, false
			}
		}
		for n := from; n <= to; n += step {
			mask |= 1 << n
		}
	}
	return mask, true
}

// parseCron reads a table. A problem comes with the number that crontab
// prints: how many lines it has finished reading.
func parseCron(text string, system bool, user string) (jobs []cronJob, problem string, line int) {
	var env []string
	for i, l := range strings.Split(text, "\n") {
		l = strings.TrimLeft(l, " \t")
		if strings.TrimRight(l, " \t") == "" || l[0] == '#' {
			continue
		}
		ends := false // the line, with this word
		fail := func(what string) ([]cronJob, string, int) { return jobs, what, i + boolInt(ends) }
		if name, value, found := strings.Cut(l, "="); found && !strings.ContainsAny(strings.TrimSpace(name), " \t*@") && name != "" {
			value = strings.TrimSpace(value)
			if len(value) > 1 && (value[0] == '"' || value[0] == '\'') && value[len(value)-1] == value[0] {
				value = value[1 : len(value)-1]
			}
			env = append(slices.Clone(env), strings.Trim(strings.TrimSpace(name), `"'`)+"="+value)
			continue
		}
		next := func() string {
			end := strings.IndexAny(l, " \t")
			if ends = end < 0; ends {
				end = len(l)
			}
			word := l[:end]
			l = strings.TrimLeft(l[end:], " \t")
			return word
		}
		job := cronJob{user: user, env: env}
		if l[0] == '@' {
			fields, ok := map[string]string{"@reboot": "", "@yearly": "0 0 1 1 *", "@annually": "0 0 1 1 *", "@monthly": "0 0 1 * *", "@weekly": "0 0 * * 0", "@daily": "0 0 * * *", "@midnight": "0 0 * * *", "@hourly": "0 * * * *"}[next()]
			if !ok {
				return fail("bad time specifier")
			}
			if job.reboot = fields == ""; !job.reboot {
				for field, word := range strings.Fields(fields) {
					job.times[field], _ = cronField(word, field)
				}
				job.anyDay = true
			}
		} else {
			for field, what := range []string{"minute", "hour", "day-of-month", "month", "day-of-week"} {
				word := next()
				mask, ok := cronField(word, field)
				if !ok {
					return fail("bad " + what)
				}
				if field == 4 && mask&(1<<7) != 0 {
					mask |= 1
				}
				job.times[field] = mask
				job.anyDay = job.anyDay || (field == 2 || field == 4) && strings.HasPrefix(word, "*")
			}
		}
		if system {
			job.user = next()
		}
		job.command = l
		jobs = append(jobs, job)
	}
	return jobs, "", 0
}

func (j cronJob) due(t time.Time) bool {
	has := func(field, n int) bool { return j.times[field]&(1<<n) != 0 }
	if j.reboot || !has(0, t.Minute()) || !has(1, t.Hour()) || !has(3, int(t.Month())) {
		return false
	}
	day, weekday := has(2, t.Day()), has(4, int(t.Weekday()))
	if j.anyDay {
		return day && weekday
	}
	return day || weekday
}

// cronJobs collects the jobs of the whole machine.
func (m *machine) cronJobs() []cronJob {
	var jobs []cronJob
	add := func(file string, system bool, user string) {
		found, _, _ := parseCron(m.read(file), system, user)
		if jobs = append(jobs, found...); len(jobs) > 1000 {
			jobs = jobs[:1000]
		}
	}
	add("/etc/crontab", true, "")
	files, _ := m.fs.ReadDir(vfs.Cred{}, "/etc/cron.d")
	for _, f := range files {
		// The jobs that Ubuntu brings along do nothing that can be seen.
		if f.Kind == vfs.File && f.UID == 0 && f.Perm&0o022 == 0 && f.Name != "sysstat" && f.Name != "e2scrub_all" && !strings.ContainsAny(f.Name, ".~#") {
			add("/etc/cron.d/"+f.Name, true, "")
		}
	}
	files, _ = m.fs.ReadDir(vfs.Cred{}, "/var/spool/cron/crontabs")
	for _, f := range files {
		if _, ok := m.findUser(f.Name); ok && f.Kind == vfs.File && f.Perm&0o022 == 0 {
			add("/var/spool/cron/crontabs/"+f.Name, false, f.Name)
		}
	}
	return jobs
}

const maxCronJobs = 20 // that start in the same minute

// runCron does the work of the cron daemon as long as someone is connected.
// What was due in the meantime runs once when they come back.
func (s *Session) runCron(ctx context.Context) {
	for {
		s.cronTick(ctx, time.Now().UTC())
		now := time.Now()
		if sleep(ctx, now.Truncate(time.Minute).Add(time.Minute+time.Second+time.Duration(randomInt(90))*time.Millisecond).Sub(now)); ctx.Err() != nil {
			return
		}
	}
}

func (s *Session) cronTick(ctx context.Context, now time.Time) {
	minute := now.Truncate(time.Minute)
	s.machine.mu.Lock()
	last, booted := s.cronTime, s.boot
	if minute.After(last) {
		s.cronTime = minute
	}
	s.machine.mu.Unlock()
	if last.IsZero() || !minute.After(last) {
		return
	}
	started := 0
	for _, job := range s.cronJobs() {
		run := job.reboot && booted.After(last)
		for t := max(-7*24*60, -int(minute.Sub(last)/time.Minute)+1); t <= 0 && !run; t++ {
			run = job.due(minute.Add(time.Duration(t) * time.Minute))
		}
		if !run {
			continue
		}
		if started++; started > maxCronJobs {
			break
		}
		go s.cronRun(ctx, job, now, job.due(minute))
	}
	s.machine.mu.Lock()
	if s.logged.Before(now) { // the hourly job is in the log already
		s.logged = now
	}
	s.machine.mu.Unlock()
}

// logLine adds to a log of the system, as rsyslog does.
func (m *machine) logLine(file, host, format string, args ...any) {
	if _, err := m.fs.Stat(vfs.Cred{}, file, true); err == nil {
		_ = m.fs.Append(vfs.Cred{}, file, fmt.Appendf(nil, "%s %s %s\n", time.Now().UTC().Format("2006-01-02T15:04:05.000000-07:00"), host, fmt.Sprintf(format, args...)), 0)
	}
}

func (s *Session) cronRun(ctx context.Context, job cronJob, now time.Time, log bool) {
	defer func() {
		_ = recover() // a job must not stop the sensor
	}()
	user, ok := s.findUser(job.user)
	if !ok {
		return
	}
	sh := s.newShell(ctx, strings.NewReader(""), io.Discard, io.Discard, nil, nil)
	defer sh.root.stop()
	if _, runs := sh.mainProcess("cron.service"); !runs {
		return
	}
	sh.user, sh.name = user, "sh"
	sh.vars = map[string]expand.Variable{}
	maps.DeleteFunc(sh.attrs, func(string, string) bool { return true })
	sh.cwd = "/"
	if sh.isDir(user.Home) {
		sh.cwd = user.Home
	}
	shellName := "/bin/sh"
	for _, v := range append([]string{"HOME=" + user.Home, "LOGNAME=" + user.Name, "PATH=/usr/bin:/bin", "SHELL=/bin/sh", "PWD=" + sh.cwd}, job.env...) {
		name, value, _ := strings.Cut(v, "=")
		sh.export(name, value)
		if name == "SHELL" {
			shellName = value
		}
	}
	sh.setVar("IFS", expand.Variable{Set: true, Kind: expand.String, Str: " \t\n"})
	pid := sh.self
	if log {
		s.logLine("/var/log/auth.log", s.hostname(), "CRON[%d]: pam_unix(cron:session): session opened for user %s(uid=%d) by %s(uid=0)", pid, user.Name, user.UID, user.Name)
		s.logLine("/var/log/syslog", s.hostname(), "CRON[%d]: (%s) CMD (%s)", pid+1, user.Name, job.command)
	}
	command := job.command
	for i := 0; i < len(command); i++ { // the first percent sign ends the command
		if command[i] == '\\' && i+1 < len(command) && command[i+1] == '%' {
			command = command[:i] + command[i+1:]
		} else if command[i] == '%' {
			sh.in = strings.NewReader(strings.ReplaceAll(command[i+1:], "%", "\n") + "\n")
			command = command[:i]
		}
	}
	sh.proc = &proc{pid: 611}
	sh.ctx = sh.proc.begin(sh.root.ctx)
	sh.self = 611
	s.usage.running.Add(1)
	defer s.usage.running.Add(-1)
	sh.program([]string{shellName, "-c", command})
	sh.close()
	if log {
		s.logLine("/var/log/auth.log", s.hostname(), "CRON[%d]: pam_unix(cron:session): session closed for user %s", pid, user.Name)
	}
}

// Editors.

// editor returns the command that starts the editor of the user's choice.
func (c *call) editor() string {
	for _, name := range []string{"VISUAL", "EDITOR"} {
		if v := c.vars[name].Str; v != "" {
			return v
		}
	}
	file := c.vars["HOME"].Str + "/.selected_editor"
	text, err := c.readFile(file)
	if err != nil && c.tty != nil && c.in == io.Reader(c.tty) {
		selectEditor(c.renamed("select-editor"))
		text, _ = c.readFile(file)
	}
	if _, after, ok := strings.Cut(text, "SELECTED_EDITOR="); ok {
		first, _, _ := strings.Cut(after, "\n")
		return strings.Trim(first, `"' `)
	}
	return "/bin/nano"
}

// edit opens a file in an editor and returns the status of that.
func (c *call) edit(editor, file string) int {
	return c.runProgram([]string{"/bin/sh", "-c", editor + " " + file}, nil, 0, 0)
}

func editorCommand(c *call) int {
	return c.runProgram(append([]string{"/bin/nano"}, c.args[1:]...), nil, 0, 0)
}

func sensibleEditor(c *call) int {
	words := strings.Fields(c.editor())
	return c.runProgram(append(words, c.args[1:]...), nil, 0, 0)
}

func selectEditor(c *call) int {
	c.printf("\nSelect an editor.  To change later, run 'select-editor'.\n  1. /bin/nano        <---- easiest\n  2. /usr/bin/vim.basic\n  3. /usr/bin/vim.tiny\n  4. /bin/ed\n\n")
	for c.alive() {
		answer, err := c.askLine("Choose 1-4 [1]: ", false)
		if err != nil {
			return 1
		}
		n, _ := strconv.Atoi(strings.TrimSpace(cmpOr(strings.TrimSpace(answer), "1")))
		if n < 1 || n > 4 {
			continue
		}
		_ = c.save(c.vars["HOME"].Str+"/.selected_editor", fmt.Appendf(nil, "# Generated by /usr/bin/select-editor\nSELECTED_EDITOR=\"%s\"\n", []string{"/bin/nano", "/usr/bin/vim.basic", "/usr/bin/vim.tiny", "/bin/ed"}[n-1]))
		return 0
	}
	return 1
}

const newCrontab = `# Edit this file to introduce tasks to be run by cron.
# 
# Each task to run has to be defined through a single line
# indicating with different fields when the task will be run
# and what command to run for the task
# 
# To define the time you can provide concrete values for
# minute (m), hour (h), day of month (dom), month (mon),
# and day of week (dow) or use '*' in these fields (for 'any').
# 
# Notice that tasks will be started based on the cron's system
# daemon's notion of time and timezones.
# 
# Output of the crontab jobs (including errors) is sent through
# email to the user the crontab file belongs to (unless redirected).
# 
# For example, you can run a backup of all your user accounts
# at 5 a.m every week with:
# 0 5 * * 1 tar -zcf /var/backups/home.tgz /home/
# 
# For more information see the manual pages of crontab(5) and cron(8)
# 
# m h  dom mon dow   command
`

func crontabCommand(c *call) int {
	usage := func(problem string) int {
		c.printfErr("crontab: usage error: %s\nusage:\tcrontab [-u user] [-n] file\n\tcrontab [ -u user ] [ -i ] { -e | -l | -r }\n\n\t-h\t(displays this help message)\n\n\tfile\t(default operation is replace, per 1003.2)\n\t-n\t(dry run: checks the syntax, then bails out)\n\t-u user\t(choose the user whose crontab is touched)\n\n\t-e\t(edit user's crontab)\n\t-l\t(list user's crontab)\n\t-r\t(delete user's crontab)\n\n\t-i\t(prompt before deleting user's crontab)\n", problem)
		return 1
	}
	complain := c.err
	c.err = io.Discard
	opts, args, ok := c.options("leru:inh", "")
	c.err = complain
	if !ok {
		// crontab takes -x with a value, for debugging.
		flag := "?"
		for _, arg := range c.args[1:] {
			if letters := strings.TrimLeft(arg, "-"); len(arg) > 1 && arg[0] == '-' && strings.Trim(letters, "leruinh") != "" {
				flag = strings.Trim(letters, "leruinh")[:1]
				break
			}
		}
		if flag == "x" {
			c.printfErr("crontab: option requires an argument -- 'x'\n")
		} else {
			c.printfErr("crontab: invalid option -- '%s'\n", flag)
		}
		return usage("unrecognized option")
	}
	if opts.has('h') {
		return usage("")
	}
	if len(args) > 0 && (opts.has('l') || opts.has('e') || opts.has('r')) {
		return usage("no arguments permitted after this option")
	}
	user := c.user.Name
	if name, given := opts['u']; given {
		if c.user.UID != 0 && name != user {
			c.printfErr("must be privileged to use -u\n")
			return 1
		}
		if !slices.ContainsFunc(c.users(), func(u User) bool { return u.Name == name }) {
			c.printfErr("crontab:  user `%s' unknown\n", name)
			return 1
		}
		user = name
	}
	root := vfs.Cred{}
	file := "/var/spool/cron/crontabs/" + path.Base(user)
	log := func(what string) {
		c.logLine("/var/log/syslog", c.hostname(), "crontab[%d]: (%s) %s (%s)", c.proc.pid, c.user.Name, what, user)
	}
	// check says what is wrong with a new table.
	check := func(text, name string) bool {
		if text != "" && !strings.HasSuffix(text, "\n") {
			c.printfErr("new crontab file is missing newline before EOF, can't install.\n")
			return false
		}
		if _, problem, line := parseCron(text, false, user); problem != "" {
			c.printfErr("\"%s\":%d: %s\nerrors in crontab file, can't install.\n", name, line, problem)
			return false
		}
		return true
	}
	install := func(text string) {
		if err := c.fs.Create(vfs.Cred{GID: 997}, file, 0o600, true); err == nil {
			_, _ = (&fileWriter{fs: c.fs, cred: root, path: file}).Write([]byte(text))
			log("REPLACE")
		}
	}
	switch {
	case opts.has('l'):
		r, err := c.fs.Open(root, file)
		log("LIST")
		if err != nil {
			c.printfErr("no crontab for %s\n", user)
			return 1
		}
		c.copy(c.out, r)
	case opts.has('r'):
		if opts.has('i') {
			prompt := "crontab: really delete " + user + "'s crontab? (y/n) "
			for {
				answer, err := c.askLine(prompt, false)
				if err != nil || strings.HasPrefix(strings.ToLower(answer), "n") {
					return 0
				}
				if strings.HasPrefix(strings.ToLower(answer), "y") {
					break
				}
				prompt = "Please enter Y or N: "
			}
		}
		if c.fs.Remove(root, file, false, false) != nil {
			c.printfErr("no crontab for %s\n", user)
			return 1
		}
		log("DELETE")
	case opts.has('e'):
		text := c.read(file)
		if _, err := c.fs.Stat(root, file, true); err != nil {
			c.printfErr("no crontab for %s - using an empty one\n", user)
			text = newCrontab
		}
		log("BEGIN EDIT")
		defer log("END EDIT")
		dir := "/tmp/crontab." + randomName(6)
		if c.fs.Mkdir(c.cred(), dir, 0o700) != nil {
			c.printfErr("mkdtemp: No such file or directory\n")
			return 1
		}
		defer c.fs.Remove(root, dir, true, false)
		name := dir + "/crontab"
		if c.save(name, []byte(text)) != nil {
			return 1
		}
		editor := c.editor()
		for c.alive() {
			if status := c.edit(editor, name); status != 0 {
				c.printfErr("crontab: \"%s\" exited with status %d\n", editor, status)
				return 1
			}
			edited := c.read(name)
			if edited == text {
				c.printfErr("No modification made\n")
				return 0
			}
			c.printfErr("crontab: installing new crontab\n")
			if check(edited, name) {
				install(edited)
				return 0
			}
			for {
				answer, err := c.askLine("Do you want to retry the same edit? (y/n) ", false)
				if err != nil || strings.HasPrefix(strings.ToLower(answer), "n") {
					c.printfErr("crontab: edits left in %s\n", name)
					return 1
				}
				if strings.HasPrefix(strings.ToLower(answer), "y") {
					break
				}
			}
		}
	default:
		in, name := c.in, "-"
		if len(args) == 0 && c.tty != nil && c.in == io.Reader(c.tty) && len(c.args) == 1 {
			return usage("file name must be specified for replace")
		}
		if len(args) > 0 && args[0] != "-" {
			name = args[0]
			if c.isDir(name) {
				c.printfErr("%s: Not a regular file.\n", name)
				return 1
			}
			r, err := c.open(name)
			if err != nil {
				c.printfErr("%s: %s\n", name, err)
				return 1
			}
			in = r
		}
		b, _ := io.ReadAll(io.LimitReader(in, maxValue))
		if !check(string(b), name) {
			return 1
		}
		if opts.has('n') {
			c.printfErr("The syntax of the crontab file was successfully checked.\n")
			return 0
		}
		install(string(b))
	}
	return 0
}

// vipw edits the files with the accounts.
func vipw(c *call) int {
	opts, _, ok := c.options("ghpqR:s", "group=g help=h passwd=p quiet=q root=R: shadow=s")
	if !ok {
		return 2
	}
	name := cmp.Or(c.called, c.args[0])
	if opts.has('h') {
		c.printf("Usage: %s [options]\n\nOptions:\n  -g, --group                   edit group database\n  -h, --help                    display this help message and exit\n  -p, --passwd                  edit passwd database\n  -q, --quiet                   quiet mode\n  -R, --root CHROOT_DIR         directory to chroot into\n  -s, --shadow                  edit shadow or gshadow database\n\n", name)
		return 0
	}
	group := path.Base(name) == "vigr" && !opts.has('p') || opts.has('g')
	file := "/etc/passwd"
	switch {
	case group && opts.has('s'):
		file = "/etc/gshadow"
	case group:
		file = "/etc/group"
	case opts.has('s'):
		file = "/etc/shadow"
	}
	if c.user.UID != 0 {
		c.printfErr("%s: Couldn't lock file: Permission denied\n%s: %s is unchanged\n", name, name, file)
		return 1
	}
	info, err := c.fs.Stat(vfs.Cred{}, file, true)
	if err != nil {
		c.printfErr("%s: Couldn't open file: %s\n", name, err)
		return 1
	}
	text := c.read(file)
	c.fs.Put(file+".edit", vfs.Info{Perm: info.Perm, UID: info.UID, GID: info.GID, ModTime: time.Now()}, text)
	defer c.fs.Remove(vfs.Cred{}, file+".edit", false, false)
	if status := c.edit(c.editor(), file+".edit"); status != 0 {
		c.printfErr("%s: %s: %s\n", name, "editor", "exited with an error")
		return 1
	}
	edited := c.read(file + ".edit")
	if edited == text {
		c.printf("%s: %s is unchanged\n", name, file)
		return 0
	}
	c.fs.Put(file+"-", info, text)
	_ = c.save(file, []byte(edited))
	if !opts.has('q') {
		other := map[string]string{"/etc/passwd": "You have modified /etc/passwd.\nYou may need to modify /etc/shadow for consistency.\nPlease use the command 'vipw -s' to do so.\n", "/etc/shadow": "You have modified /etc/shadow.\nYou may need to modify /etc/passwd for consistency.\nPlease use the command 'vipw' to do so.\n",
			"/etc/group": "You have modified /etc/group.\nYou may need to modify /etc/gshadow for consistency.\nPlease use the command 'vigr -s' to do so.\n", "/etc/gshadow": "You have modified /etc/gshadow.\nYou may need to modify /etc/group for consistency.\nPlease use the command 'vigr' to do so.\n"}[file]
		c.printf("%s", other)
	}
	return 0
}

// sudoersProblem finds a line that sudo would not accept.
func sudoersProblem(text string) (line, column int, content string) {
	lines := strings.Split(strings.ReplaceAll(text, "\\\n", "  "), "\n")
	for i, l := range lines {
		plain, _, _ := strings.Cut(l, "#")
		words := strings.Fields(plain)
		if len(words) == 0 || strings.HasPrefix(l, "#include") || words[0] == "@include" || words[0] == "@includedir" || strings.HasPrefix(words[0], "Defaults") || strings.HasSuffix(words[0], "_Alias") {
			continue
		}
		if !strings.Contains(plain, "=") {
			return i + 1, len(strings.TrimRight(plain, " \t")) + 1, l
		}
	}
	return 0, 0, ""
}

func visudo(c *call) int {
	opts, args, ok := c.options("cf:hIOPqsVx:", "check=c file=f: help=h quiet=q strict=s version=V owner=O perms=P no-includes=I")
	if !ok {
		return 1
	}
	if opts.has('h') || opts.has('V') {
		c.replay("visudo " + c.args[1])
		return c.status
	}
	file := "/etc/sudoers"
	given := false
	if name := cmpOr(opts['f'], append(args, "")[0]); name != "" {
		file, given = name, true
	}
	if !given && c.user.UID != 0 {
		c.printfErr("visudo: /etc/sudoers: Permission denied\n")
		return 1
	}
	report := func(name, text string) bool {
		line, column, content := sudoersProblem(text)
		if line == 0 {
			return true
		}
		c.printfErr("%s:%d:%d: syntax error\n%s\n%s^\n", name, line, column, content, strings.Repeat(" ", max(0, column-1)))
		return false
	}
	if opts.has('c') {
		files := []string{file}
		entries, _ := c.fs.ReadDir(vfs.Cred{}, "/etc/sudoers.d")
		for _, f := range entries {
			if !given && !strings.ContainsAny(f.Name, ".~") {
				files = append(files, "/etc/sudoers.d/"+f.Name)
			}
		}
		for _, name := range files {
			text, err := c.readFile(name)
			if err != nil {
				c.printfErr("visudo: unable to open %s: %s\n", name, err)
				return 1
			}
			if !report(name, text) {
				return 1
			}
			if !opts.has('q') {
				c.printf("%s: parsed OK\n", name)
			}
		}
		return 0
	}
	full := c.abs(file)
	text := c.read(full)
	temporary := full + ".tmp"
	if err := c.save(temporary, []byte(text)); err != nil {
		c.printfErr("visudo: %s: %s\n", temporary, err)
		return 1
	}
	defer c.fs.Remove(vfs.Cred{}, temporary, false, false)
	editor := cmpOr(c.vars["SUDO_EDITOR"].Str, c.vars["VISUAL"].Str, c.vars["EDITOR"].Str, "/usr/bin/editor")
	if _, status, _ := c.lookup(strings.Fields(editor + " x")[0]); status != 0 {
		editor = "/usr/bin/editor"
	}
	for c.alive() {
		c.edit(editor, temporary)
		edited := c.read(temporary)
		if edited == text {
			c.printfErr("visudo: %s unchanged\n", temporary)
			return 0
		}
		if report(full, edited) {
			text = edited
			break
		}
		for again := false; !again; {
			answer, err := c.askLine("What now? ", false)
			if err != nil {
				return 1
			}
			switch strings.TrimSpace(answer) {
			case "e":
				again = true
			case "x":
				return 0
			case "Q":
				_ = c.save(full, []byte(edited))
				return 0
			default:
				c.printf("Options are:\n  (e)dit sudoers file again\n  e(x)it without saving changes to sudoers file\n  (Q)uit and save changes to sudoers file (DANGER!)\n\n")
			}
		}
	}
	_ = c.save(full, []byte(text))
	return 0
}

// sudoedit lets a user edit a copy of a file.
func sudoedit(c *call) int {
	var files []string
	for i := 1; i < len(c.args); i++ {
		arg := c.args[i]
		if (arg == "-u" || arg == "-g" || arg == "-p" || arg == "-h") && i+1 < len(c.args) {
			i++
		} else if !strings.HasPrefix(arg, "-") {
			files = append(files, arg)
		}
	}
	if len(files) == 0 {
		c.printfErr("usage: sudoedit -h | -V\nusage: sudoedit [-ABkNnS] [-r role] [-t type] [-C num] [-D directory]\n                [-g group] [-h host] [-p prompt] [-R directory] [-T timeout]\n                [-u user] file ...\n")
		return 1
	}
	name := "sudoedit"
	if c.args[0] == "sudo" {
		name = "sudo"
	}
	root := vfs.Cred{}
	var copies []string
	texts := map[string]string{}
	for _, file := range files {
		full := c.abs(file)
		if info, err := c.fs.Stat(root, full, true); err == nil && info.Kind == vfs.Dir {
			c.printfErr("%s: %s: not a regular file\n", name, file)
			return 1
		}
		base, extension := path.Base(full), path.Ext(full)
		temporary := "/var/tmp/" + strings.TrimSuffix(base, extension) + "." + randomName(8) + extension
		if texts[temporary] = c.read(full); c.fs.Create(c.cred(), temporary, 0o600, true) != nil {
			return 1
		}
		_ = c.save(temporary, []byte(texts[temporary]))
		copies = append(copies, temporary)
	}
	editor := cmpOr(c.vars["SUDO_EDITOR"].Str, c.vars["VISUAL"].Str, c.vars["EDITOR"].Str, "/usr/bin/editor")
	c.edit(editor, strings.Join(quoteAll(copies), " "))
	for i, temporary := range copies {
		text := c.read(temporary)
		if text == texts[temporary] {
			c.printfErr("%s: %s unchanged\n", name, files[i])
		} else {
			full := c.abs(files[i])
			if _, err := c.fs.Stat(root, full, true); err != nil {
				_ = c.fs.Create(root, full, 0o644, true)
			} else {
				_ = c.fs.Create(root, full, 0, true)
			}
			_, _ = (&fileWriter{fs: c.fs, cred: root, path: full}).Write([]byte(text))
		}
		c.fs.Remove(root, temporary, false, false)
	}
	return 0
}

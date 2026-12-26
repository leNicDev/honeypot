package shell

import (
	"fmt"
	"io"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"honeypot/internal/vfs"
)

// Programs that show or signal processes, and who is logged in.

func clock(d time.Duration) string {
	s := int(d.Seconds())
	return fmt.Sprintf("%02d:%02d:%02d", s/3600, s/60%60, s%60)
}

// elapsed is how ps writes the age of a process.
func elapsed(d time.Duration) string {
	s := int(d.Seconds())
	switch {
	case s >= 86400:
		return fmt.Sprintf("%d-%02d:%02d:%02d", s/86400, s/3600%24, s/60%60, s%60)
	case s >= 3600:
		return fmt.Sprintf("%02d:%02d:%02d", s/3600, s/60%60, s%60)
	}
	return fmt.Sprintf("%02d:%02d", s/60, s%60)
}

func shortStart(t time.Time) string {
	if time.Since(t) < 24*time.Hour {
		return t.UTC().Format("15:04")
	}
	return t.UTC().Format("Jan02")
}

// psColumn is a column of ps.
type psColumn struct {
	head  string
	width int // negative if it is aligned to the left
	value func(p process) string
}

// oneLine replaces what ps does not print in a command line.
func oneLine(s string) string {
	return strings.Map(func(r rune) rune {
		if r < ' ' || r == 0x7f {
			return '?'
		}
		return r
	}, s)
}

func (c *call) psColumns() map[string]psColumn {
	age := func(p process) time.Duration { return max(0, time.Since(p.started)) }
	user := func(p process) string {
		if len(p.user) > 8 {
			return p.user[:7] + "+"
		}
		return p.user
	}
	command := func(p process) string {
		if p.kernel() {
			return p.command
		}
		return oneLine(strings.Join(p.arguments(), " "))
	}
	percent := func(p process) string {
		if a := age(p).Seconds(); a > 1 {
			return fmt.Sprintf("%.1f", min(99, 100*p.cpu.Seconds()/a))
		}
		return "0.0"
	}
	tty := func(p process) string { return cmpOr(p.tty, "?") }
	number := func(f func(p process) int) func(p process) string {
		return func(p process) string { return itoa(f(p)) }
	}
	pid := func(p process) int { return p.pid }
	session := func(p process) int {
		if p.kernel() {
			return 0
		}
		return c.sessionOf(p)
	}
	memory := func(p process) string { return fmt.Sprintf("%.1f", 100*float64(p.rss)/memTotal) }
	columns := map[string]psColumn{
		"pid": {"PID", 7, number(pid)}, "ppid": {"PPID", 7, number(func(p process) int { return p.ppid })},
		"pgid": {"PGID", 7, number(pid)}, "sid": {"SID", 7, number(session)}, "tpgid": {"TPGID", 7, func(p process) string { return "-1" }},
		"user": {"USER", -8, user}, "ruser": {"RUSER", -8, user}, "group": {"GROUP", -8, func(p process) string { return c.groupName(p.uid) }},
		"uid": {"UID", 5, number(func(p process) int { return p.uid })}, "gid": {"GID", 5, number(func(p process) int { return p.uid })},
		"pcpu": {"%CPU", 4, percent}, "pmem": {"%MEM", 4, memory}, "c": {"C", 2, func(p process) string { return "0" }},
		"vsz": {"VSZ", 6, number(func(p process) int { return p.vsz })}, "rss": {"RSS", 5, number(func(p process) int { return p.rss })}, "sz": {"SZ", 5, number(func(p process) int { return p.vsz / 4 })},
		"tty": {"TT", -8, tty}, "tname": {"TTY", -8, tty}, "stat": {"STAT", -4, func(p process) string { return p.stat }}, "s": {"S", -1, func(p process) string { return p.stat[:1] }},
		"comm": {"COMMAND", -15, process.name}, "args": {"COMMAND", -27, command}, "cmd": {"CMD", -27, command}, "ucmd": {"CMD", -15, process.name}, "exe": {"EXE", -27, func(p process) string { return cmpOr(p.file, "-") }},
		"start_time": {"START", -5, func(p process) string { return shortStart(p.started) }}, "stime": {"STIME", -5, func(p process) string { return shortStart(p.started) }},
		"start": {"STARTED", 8, func(p process) string {
			if age(p) < 24*time.Hour {
				return p.started.UTC().Format("15:04:05")
			}
			return p.started.UTC().Format("Jan 02")
		}},
		"lstart": {"STARTED", 24, func(p process) string { return p.started.UTC().Format("Mon Jan _2 15:04:05 2006") }},
		"etime":  {"ELAPSED", 11, func(p process) string { return elapsed(age(p)) }}, "etimes": {"ELAPSED", 7, func(p process) string { return itoa(int(age(p).Seconds())) }},
		"time": {"TIME", 8, func(p process) string { return clock(p.cpu) }}, "times": {"TIME", 8, func(p process) string { return itoa(int(p.cpu.Seconds())) }},
		"bsdtime": {"TIME", 6, func(p process) string {
			return fmt.Sprintf("%d:%02d", int(p.cpu.Minutes()), int(p.cpu.Seconds())%60)
		}},
		"ni": {"NI", 3, func(p process) string { return itoa(p.nice()) }}, "pri": {"PRI", 3, func(p process) string { return itoa(19 - p.nice()) }}, "opri": {"PRI", 3, func(p process) string { return itoa(80 + p.nice()) }},
		"psr": {"PSR", 3, func(p process) string { return itoa(p.pid % cpus) }}, "nlwp": {"NLWP", 4, func(p process) string { return map[bool]string{true: "4", false: "1"}[strings.Contains(p.stat, "l")] }},
		"lwp": {"LWP", 7, number(pid)}, "wchan": {"WCHAN", -6, func(p process) string {
			if p.uid != c.user.UID && c.user.UID != 0 {
				return "-"
			}
			return cmpOr(p.waitsFor(), "-")
		}}, "cls": {"CLS", 3, func(p process) string { return "TS" }}, "f": {"F", 1, func(p process) string { return "4" }}, "addr": {"ADDR", 4, func(p process) string { return "-" }},
		"unit": {"UNIT", -31, func(p process) string { return cmpOr(path.Base(cmpOr(p.unit, "-")), "-") }},
		"cgroup": {"CGROUP", -27, func(p process) string {
			switch {
			case p.unit == "init.scope":
				return "0::/init.scope"
			case p.unit != "":
				return "0::/system.slice/" + p.unit
			case p.session > 0:
				return fmt.Sprintf("0::/user.slice/user-%d.slice/session-%d.scope", p.uid, p.session)
			}
			return "-"
		}},
	}
	for alias, name := range map[string]string{"euser": "user", "uname": "user", "ruid": "uid", "euid": "uid", "egroup": "group", "rgroup": "group", "%cpu": "pcpu", "%mem": "pmem", "vsize": "vsz", "rssize": "rss", "rsz": "rss",
		"tt": "tty", "state": "s", "command": "args", "sess": "sid", "session": "sid", "pgrp": "pgid", "cputime": "time", "bsdstart": "start_time", "nice": "ni", "thcount": "nlwp", "fname": "comm", "ucomm": "comm", "tid": "lwp", "class": "cls", "flags": "f"} {
		column := columns[name]
		switch alias {
		case "euser", "ruid", "euid", "egroup", "rgroup", "%cpu", "%mem":
			column.head = strings.ToUpper(alias)
		case "state":
			column.head = "S"
		}
		columns[alias] = column
	}
	return columns
}

// sessionOf returns the leader of the session that a process belongs to.
func (sh *Shell) sessionOf(p process) int {
	if strings.Contains(p.stat, "s") {
		return p.pid
	}
	list := sh.processes()
	for range 100 {
		at := slices.IndexFunc(list, func(q process) bool { return q.pid == p.ppid })
		if at < 0 || p.ppid == 1 {
			break
		}
		if p = list[at]; strings.Contains(p.stat, "s") {
			return p.pid
		}
	}
	return p.pid
}

func ps(c *call) int {
	const (
		aux    = "user,pid,pcpu,pmem,vsz,rss,tname,stat,start_time,bsdtime,args"
		plain  = "pid,tname,time,ucmd"
		full   = "uid_name,pid,ppid,c,stime,tname,time,cmd"
		long   = "f,s,uid,pid,ppid,c,opri,ni,addr,sz,wchan,tname,time,ucmd"
		bsd    = "pid,tname,stat,bsdtime,args"
		jobs   = "ppid,pid,pgid,sid,tname,tpgid,stat,uid,bsdtime,args"
		unixJ  = "pid,pgid,sid,tname,time,ucmd"
		fullLF = "f,s,uid_name,pid,ppid,c,opri,ni,addr,sz,wchan,stime,tname,time,cmd"
	)
	format, custom, sortKey := "", "", ""
	all, terminals, detached, own, headers, forest, wide, isBSD := false, false, false, false, true, false, false, false
	var pids, parents, users, names, ttys []string
	list := func(s string) []string {
		return strings.FieldsFunc(s, func(r rune) bool { return r == ',' || r == ' ' })
	}
	args := c.args[1:]
	take := func(rest string) string {
		if rest != "" {
			return rest
		}
		if len(args) == 0 {
			return ""
		}
		value := args[0]
		args = args[1:]
		return value
	}
	usage := func(message string) int {
		c.printfErr("error: %s\n\nUsage:\n ps [options]\n\n Try 'ps --help <simple|list|output|threads|misc|all>'\n  or 'ps --help <s|l|o|t|m|a>'\n for additional help text.\n\nFor more details see ps(1).\n", message)
		return 1
	}
	for len(args) > 0 {
		arg := args[0]
		args = args[1:]
		switch {
		case strings.HasPrefix(arg, "--"):
			name, value, assigned := strings.Cut(arg[2:], "=")
			if !assigned && slices.Contains([]string{"sort", "pid", "ppid", "user", "User", "format", "tty"}, name) {
				value = take("")
			}
			switch name {
			case "sort":
				sortKey = value
			case "pid":
				pids = append(pids, list(value)...)
			case "ppid":
				parents = append(parents, list(value)...)
			case "user", "User":
				users = append(users, list(value)...)
			case "tty":
				ttys = append(ttys, list(value)...)
			case "format":
				custom += "," + value
			case "no-headers", "no-heading", "noheader", "no-header", "noheaders":
				headers = false
			case "forest":
				forest = true
			case "headers", "cols", "columns", "width":
			default:
				return usage("unknown gnu long option")
			}
		case strings.HasPrefix(arg, "-") && len(arg) > 1 && arg != "-aux" && arg != "-auxf" && arg != "-auxw" && arg != "-auxww":
			for i := 1; i < len(arg); i++ {
				rest := arg[i+1:]
				switch arg[i] {
				case 'e', 'A':
					all = true
				case 'a', 'd', 'N':
					all = true
				case 'f':
					format = full
				case 'F':
					format = full
				case 'l':
					format = map[bool]string{true: fullLF, false: long}[format == full]
				case 'j':
					format = unixJ
				case 'H':
					forest = true
				case 'w':
					wide = true
				case 'L', 'T', 'm', 'y', 'c', 'M', 'Z', 'P':
				case 'o', 'O':
					custom += "," + take(rest)
					i = len(arg)
				case 'p', 'q':
					pids = append(pids, list(take(rest))...)
					i = len(arg)
				case 'u', 'U':
					users = append(users, list(take(rest))...)
					i = len(arg)
				case 'C':
					names = append(names, list(take(rest))...)
					i = len(arg)
				case 't':
					ttys = append(ttys, list(take(rest))...)
					i = len(arg)
				case 'g', 's', 'G':
					pids = append(pids, list(take(rest))...)
					i = len(arg)
				case 'V':
					c.replay("ps --version")
					return 0
				default:
					return usage("unsupported SysV option")
				}
			}
		case arg != "" && arg[0] >= '0' && arg[0] <= '9':
			pids = append(pids, list(arg)...)
			isBSD = true
		default:
			isBSD = true
			arg = strings.TrimPrefix(arg, "-")
			for i := 0; i < len(arg); i++ {
				rest := arg[i+1:]
				switch arg[i] {
				case 'a':
					terminals = true
				case 'x':
					detached = true
				case 'u':
					format = aux
				case 'j':
					format = jobs
				case 'l':
					format = "f,uid,pid,ppid,pri,ni,vsz,rss,wchan,stat,tname,bsdtime,args"
				case 'f':
					forest = true
				case 'w':
					wide = true
				case 'h':
					headers = false
				case 'e', 'c', 'r', 'n', 'S', 'm', 'v', 's', 'T', 'H', 'L':
				case 'o', 'O':
					custom += "," + take(rest)
					i = len(arg)
				case 'p':
					pids = append(pids, list(take(rest))...)
					i = len(arg)
				case 'U':
					users = append(users, list(take(rest))...)
					i = len(arg)
				case 't':
					ttys = append(ttys, list(take(rest))...)
					i = len(arg)
				case 'k':
					sortKey = take(rest)
					i = len(arg)
				default:
					return usage("unsupported option (BSD syntax)")
				}
			}
		}
	}
	if format == "" {
		if format = plain; isBSD {
			format = bsd
		}
	}

	known := c.psColumns()
	uid := known["user"]
	uid.head = "UID"
	known["uid_name"] = uid
	var columns []psColumn
	if custom != "" {
		format = custom[1:]
	}
	for _, name := range strings.FieldsFunc(strings.ReplaceAll(format, "=,", "=\x00,"), func(r rune) bool { return r == ',' || r == ' ' && !strings.Contains(format, "=") }) {
		name, head, renamed := strings.Cut(strings.TrimSpace(name), "=")
		for part := range strings.FieldsSeq(name) {
			part, size, sized := strings.Cut(part, ":")
			column, ok := known[strings.ToLower(part)]
			width, err := strconv.Atoi(size)
			if sized && (err != nil || width <= 0 || width > 1<<17) {
				ok = false
			} else if sized && column.width < 0 {
				column.width = -width
			} else if sized {
				column.width = width
			}
			if !ok {
				return usage(`unknown user-defined format specifier "` + part + `"`)
			}
			if renamed {
				if column.head = strings.Trim(head, "\x00"); column.width > 0 {
					column.width = max(column.width, len(column.head))
				} else {
					column.width = min(column.width, -len(column.head))
				}
			}
			if custom != "" && part == "comm" && !sized {
				column.width = -15
			}
			columns = append(columns, column)
		}
	}
	if custom != "" && !slices.ContainsFunc(columns, func(column psColumn) bool { return column.head != "" }) {
		headers = false
	}

	processes := c.visible()
	me := slices.IndexFunc(processes, func(p process) bool { return p.pid == c.self })
	terminal := ""
	if me >= 0 {
		terminal = processes[me].tty
	}
	own = !all && len(pids)+len(parents)+len(users)+len(names)+len(ttys) == 0
	var shown []process
	for _, p := range processes {
		contains := func(list []string, words ...string) bool {
			return slices.ContainsFunc(words, func(word string) bool { return slices.Contains(list, word) })
		}
		mine := p.uid == c.user.UID
		switch {
		case all, terminals && detached:
		case own && isBSD:
			if !(terminals && p.tty != "" || detached && mine || !terminals && !detached && mine && p.tty == terminal) {
				continue
			}
		case own:
			if p.tty != terminal || !mine {
				continue
			}
		case !contains(pids, itoa(p.pid)) && !contains(parents, itoa(p.ppid)) && !contains(users, p.user, itoa(p.uid)) && !contains(names, p.name()) && !contains(ttys, p.tty, path.Base(cmpOr(p.tty, "?"))):
			continue
		}
		shown = append(shown, p)
	}
	indent := map[int]string{}
	if forest {
		shown = forestOrder(shown, indent, !isBSD && !slices.Contains(c.args, "--forest"))
	}
	if sortKey != "" {
		for _, key := range slices.Backward(list(sortKey)) {
			down := strings.HasPrefix(key, "-")
			column, ok := known[strings.ToLower(strings.TrimLeft(key, "+-"))]
			if !ok {
				return usage("unknown sort specifier")
			}
			slices.SortStableFunc(shown, func(a, b process) int {
				x, y := column.value(a), column.value(b)
				n, err := strconv.ParseFloat(x, 64)
				m, err2 := strconv.ParseFloat(y, 64)
				result := strings.Compare(x, y)
				if err == nil && err2 == nil {
					result = int(max(-1, min(1, (n-m)*1000)))
				}
				if down {
					return -result
				}
				return result
			})
		}
	}

	width := 1 << 20
	if c.toTTY(c.out) && !wide {
		width, _ = c.tty.size()
	}
	print := func(value func(column psColumn) string) {
		var b strings.Builder
		for i, column := range columns {
			if i > 0 {
				b.WriteByte(' ')
			}
			text := value(column)
			switch {
			case i == len(columns)-1 && column.width < 0:
				b.WriteString(text)
			case column.width < 0:
				if (column.head == "COMMAND" || column.head == "CMD" || column.head == "WCHAN") && len(text) > -column.width {
					text = text[:-column.width]
				}
				fmt.Fprintf(&b, "%*s", column.width, text)
			default:
				fmt.Fprintf(&b, "%*s", column.width, text)
			}
		}
		line := b.String()
		c.printf("%s\n", line[:min(len(line), width)])
	}
	if headers {
		print(func(column psColumn) string { return column.head })
	}
	for _, p := range shown {
		print(func(column psColumn) string {
			text := column.value(p)
			if column.head == "COMMAND" || column.head == "CMD" {
				text = indent[p.pid] + text
			}
			return text
		})
	}
	return boolStatus(len(shown) > 0)
}

// forestOrder puts processes below their parents and says how far to indent
// their commands.
func forestOrder(list []process, indent map[int]string, plain bool) []process {
	children := map[int][]process{}
	present := map[int]bool{}
	for _, p := range list {
		present[p.pid] = true
	}
	var roots []process
	for _, p := range list {
		if present[p.ppid] && p.ppid != p.pid && (plain || p.ppid != 1 && p.ppid != 2 || p.ppid == 2) {
			children[p.ppid] = append(children[p.ppid], p)
		} else {
			roots = append(roots, p)
		}
	}
	var ordered []process
	var walk func(p process, prefix string, depth int)
	walk = func(p process, prefix string, depth int) {
		if ordered = append(ordered, p); depth > 50 {
			return
		}
		for i, child := range children[p.pid] {
			if plain {
				indent[child.pid] = strings.Repeat("  ", depth+1)
				walk(child, prefix, depth+1)
				continue
			}
			indent[child.pid] = prefix + ` \_ `
			next := prefix + " |  "
			if i == len(children[p.pid])-1 {
				next = prefix + "    "
			}
			walk(child, next, depth+1)
		}
	}
	for _, p := range roots {
		walk(p, "", 0)
	}
	return ordered
}

func pstree(c *call) int {
	opts, args, ok := c.options("pualnhA", "show-pids=p arguments=a")
	if !ok {
		return 1
	}
	list := c.visible()
	root := 1
	if len(args) > 0 {
		root, _ = strconv.Atoi(args[0])
	}
	children := map[int][]process{}
	var top process
	for _, p := range list {
		if p.pid == root {
			top = p
		}
		if p.pid != 2 && p.ppid != 2 {
			children[p.ppid] = append(children[p.ppid], p)
		}
	}
	if top.pid == 0 {
		return 1
	}
	label := func(p process) string {
		name := p.name()
		if opts.has('p') {
			name += "(" + itoa(p.pid) + ")"
		}
		return name
	}
	var tree func(p process) []string
	tree = func(p process) []string {
		name := label(p)
		var groups [][]string
		kids := children[p.pid]
		slices.SortStableFunc(kids, func(a, b process) int { return strings.Compare(a.name(), b.name()) })
		counts := []int{}
		for _, child := range kids {
			lines := tree(child)
			if n := len(groups); n > 0 && !opts.has('p') && slices.Equal(groups[n-1], lines) {
				counts[n-1]++
				continue
			}
			groups, counts = append(groups, lines), append(counts, 1)
		}
		if strings.Contains(p.stat, "l") {
			groups, counts = append(groups, []string{"{" + p.name() + "}"}), append(counts, 3)
		}
		if len(groups) == 0 {
			return []string{name}
		}
		var out []string
		pad := strings.Repeat(" ", len([]rune(name)))
		for i, lines := range groups {
			if counts[i] > 1 {
				lines = slices.Clone(lines)
				for j := range lines {
					lines[j] = map[bool]string{true: itoa(counts[i]) + "*[" + lines[j] + "]", false: "   " + lines[j]}[j == 0]
				}
			}
			for j, line := range lines {
				start := pad
				var link string
				switch {
				case i == 0 && j == 0:
					start = name
					if link = "─┬─"; len(groups) == 1 {
						link = "───"
					}
				case j == 0 && i == len(groups)-1:
					link = " └─"
				case j == 0:
					link = " ├─"
				case i == len(groups)-1:
					link = "   "
				default:
					link = " │ "
				}
				out = append(out, start+link+line)
			}
		}
		return out
	}
	for _, line := range tree(top) {
		c.printf("%s\n", line)
	}
	return 0
}

func top(c *call) int {
	opts, _, ok := c.options("bcHin:d:p:u:o:w:1", "")
	if !ok {
		return 1
	}
	for _, arg := range c.args[1:] { // as in "top bn1"
		if !strings.HasPrefix(arg, "-") {
			sub, _, _ := (&call{Shell: c.Shell, args: []string{"top", "-" + arg}}).options("bcHin:d:p:u:o:w:1", "")
			for flag, value := range sub {
				opts[flag] = value
			}
		}
	}
	if !opts.has('b') && !c.toTTY(c.out) {
		c.printfErr("top: failed tty get\n")
		return 1
	}
	rounds, err := strconv.Atoi(opts['n'])
	if err != nil {
		rounds = 1 << 30
	}
	screen := func(height int) string {
		list := c.visible()
		if opts['p'] != "" {
			wanted := strings.Split(opts['p'], ",")
			list = slices.DeleteFunc(list, func(p process) bool { return !slices.Contains(wanted, itoa(p.pid)) })
		}
		if opts['u'] != "" {
			list = slices.DeleteFunc(list, func(p process) bool { return p.user != opts['u'] })
		}
		var b strings.Builder
		m := c.Host.memory()
		busy := 0.2 + 0.8*c.Host.noise("cpu", 3*time.Second)
		fmt.Fprintf(&b, "top -%s", strings.TrimPrefix(c.uptimeLine(), ""))
		running, stopped := 1, 0
		for _, p := range list {
			running += boolInt(p.stat[0] == 'R' && p.pid != c.self)
			stopped += boolInt(p.stat[0] == 'T')
		}
		fmt.Fprintf(&b, "Tasks: %3d total, %3d running, %3d sleeping, %3d stopped,   0 zombie\n", len(list), running, max(0, len(list)-running-stopped), stopped)
		fmt.Fprintf(&b, "%%Cpu(s): %4.1f us, %4.1f sy,  0.0 ni, %4.1f id,  0.0 wa,  0.0 hi,  0.0 si,  0.0 st \n", busy, busy/2, 100-busy*1.5)
		fmt.Fprintf(&b, "MiB Mem : %8.1f total, %8.1f free, %8.1f used, %8.1f buff/cache     \n", memTotal/1024.0, float64(m.free)/1024, float64(m.used())/1024, float64(m.cache())/1024)
		swap := float64(c.swapTotal()) / 1024
		fmt.Fprintf(&b, "MiB Swap: %8.1f total, %8.1f free, %8.1f used. %8.1f avail Mem \n\n", swap, swap, 0.0, float64(m.available)/1024)
		b.WriteString("    PID USER      PR  NI    VIRT    RES    SHR S  %CPU  %MEM     TIME+ COMMAND\n")
		slices.SortStableFunc(list, func(a, b process) int { return int(b.cpu-a.cpu) / int(time.Second) })
		for i, p := range list {
			if height > 0 && i >= height-8 {
				break
			}
			user, name := p.user, p.name()
			if len(user) > 8 {
				user = user[:7] + "+"
			}
			if opts.has('c') {
				name = p.command
			}
			state, virt, res := p.stat[:1], p.vsz, p.rss
			if p.pid == c.self {
				state = "R"
			}
			priority := itoa(20 + p.nice())
			fmt.Fprintf(&b, "%7d %-8s %3s %3d %7d %6d %6d %s %5.1f %5.1f %6d:%02d.%02d %s\n", p.pid, user, priority, p.nice(), virt, res, res*2/3, state, 0.0, 100*float64(p.rss)/memTotal,
				int(p.cpu.Minutes()), int(p.cpu.Seconds())%60, p.pid%97, name)
		}
		return b.String()
	}
	delay := 3 * time.Second
	if d, err := strconv.ParseFloat(opts['d'], 64); err == nil {
		delay = max(100*time.Millisecond, time.Duration(d*float64(time.Second)))
	}
	if opts.has('b') {
		for i := range rounds {
			if i > 0 {
				c.wait(delay)
				c.printf("\n")
			}
			if !c.alive() {
				return 0
			}
			io.WriteString(c.out, screen(0))
		}
		return 0
	}
	defer c.tty.setRaw(true)()
	c.printf("\x1b[?1h\x1b=\x1b[?25l\x1b[H\x1b[2J")
	defer func() { c.printf("\x1b[?12l\x1b[?25h\x1b[?1l\x1b>") }()
	for range rounds {
		_, height := c.tty.size()
		c.printf("\x1b[H%s\x1b[J", strings.ReplaceAll(screen(height), "\n", "\x1b[K\n"))
		stop := c.limitTime(delay)
		key, err := c.tty.key()
		stop()
		if err == nil && (key == 'q' || key == keyInterrupt) || c.ctx.Err() != nil || err == io.EOF {
			break
		}
	}
	c.printf("\n")
	return 0
}

func free(c *call) int {
	opts, _, ok := c.options("bkmghtlws:c:v", "human=h mebi=m gibi=g kibi=k bytes=b total=t wide=w si=S lohi=l count=c: seconds=s:")
	if !ok {
		return 1
	}
	size := func(kib int64) string {
		switch {
		case opts.has('h'):
			unit, v := "Ki", float64(kib)
			for _, next := range []string{"Mi", "Gi"} {
				if v >= 1000 {
					unit, v = next, v/1024
				}
			}
			switch {
			case v == 0:
				return "0B"
			case v < 9.95:
				return fmt.Sprintf("%.1f%s", v, unit)
			}
			return fmt.Sprintf("%.0f%s", v, unit)
		case opts.has('b'):
			kib *= 1024
		case opts.has('m'):
			kib /= 1024
		case opts.has('g'):
			kib /= 1024 * 1024
		}
		return strconv.FormatInt(kib, 10)
	}
	m := c.Host.memory()
	if opts.has('w') {
		c.printf("               total        used        free      shared     buffers       cache   available\n")
		c.printf("Mem:    %12s%12s%12s%12s%12s%12s%12s\n", size(memTotal), size(m.used()), size(m.free), size(1240), size(m.buffers), size(m.cached+m.reclaimable), size(m.available))
	} else {
		c.printf("               total        used        free      shared  buff/cache   available\n")
		c.printf("Mem:    %12s%12s%12s%12s%12s%12s\n", size(memTotal), size(m.used()), size(m.free), size(1240), size(m.cache()), size(m.available))
	}
	c.printf("Swap:   %12s%12s%12s\n", size(c.swapTotal()), size(0), size(c.swapTotal()))
	if opts.has('t') {
		c.printf("Total:  %12s%12s%12s\n", size(memTotal+c.swapTotal()), size(m.used()), size(m.free+c.swapTotal()))
	}
	return 0
}

func vmstat(c *call) int {
	m := c.Host.memory()
	c.printf("procs -----------memory---------- ---swap-- -----io---- -system-- -------cpu-------\n r  b   swpd   free   buff  cache   si   so    bi    bo   in   cs us sy id wa st gu\n")
	rounds, delay := 1, 0
	numbers := slices.DeleteFunc(slices.Clone(c.args[1:]), func(a string) bool { return strings.HasPrefix(a, "-") })
	if len(numbers) > 0 {
		delay, _ = strconv.Atoi(numbers[0])
		rounds = 1 << 30
	}
	if len(numbers) > 1 {
		rounds, _ = strconv.Atoi(numbers[1])
	}
	for i := 0; i < rounds && c.alive(); i++ {
		if i > 0 {
			c.wait(time.Duration(max(delay, 1)) * time.Second)
			m = c.Host.memory()
		}
		n := randomInt(40)
		c.printf(" 0  0      0 %6d %6d %6d    0    0 %5d %5d %4d %4d  0  0 100  0  0  0\n", m.free, m.buffers, m.cached+m.reclaimable, max(0, 3-i), 11+n/4, 90+n, 140+2*n)
	}
	return 0
}

// Who is logged in.

// visitors returns those who have a terminal now, as /run/utmp lists them.
func (m *machine) present() []loginRecord {
	list := slices.DeleteFunc(m.visits(), func(r loginRecord) bool { return !r.end.IsZero() })
	slices.SortStableFunc(list, func(a, b loginRecord) int { return strings.Compare(a.tty, b.tty) })
	return list
}

func (s *Session) uptimeLine() string {
	users := len(s.present())
	up := s.uptime()
	days, hours, minutes := int(up.Hours())/24, int(up.Hours())%24, int(up.Minutes())%60
	plural := "s"
	if users < 2 {
		plural = ""
	}
	l := s.Host.load()
	length := fmt.Sprintf("%2d:%02d", hours, minutes)
	if hours == 0 {
		length = fmt.Sprintf("%d min", minutes)
	}
	switch {
	case days == 1:
		length = "1 day, " + length
	case days > 1:
		length = fmt.Sprintf("%d days, %s", days, length)
	}
	return fmt.Sprintf(" %s up %s, %2d user%s,  load average: %.2f, %.2f, %.2f\n",
		time.Now().UTC().Format("15:04:05"), length, users, plural, l[0], l[1], l[2])
}

func uptime(c *call) int {
	opts, _, ok := c.options("psV", "pretty=p since=s")
	if !ok {
		return 1
	}
	switch {
	case opts.has('s'):
		c.printf("%s\n", c.booted().UTC().Format("2006-01-02 15:04:05"))
	case opts.has('p'):
		up := c.uptime()
		var parts []string
		for _, part := range []struct {
			n    int
			name string
		}{{int(up.Hours()) / 168, "week"}, {int(up.Hours()) / 24 % 7, "day"}, {int(up.Hours()) % 24, "hour"}, {int(up.Minutes()) % 60, "minute"}} {
			if part.n == 1 {
				parts = append(parts, "1 "+part.name)
			} else if part.n > 0 {
				parts = append(parts, itoa(part.n)+" "+part.name+"s")
			}
		}
		c.printf("up %s\n", strings.Join(parts, ", "))
	default:
		io.WriteString(c.out, c.uptimeLine())
	}
	return 0
}

func w(c *call) int {
	opts, args, ok := c.options("hsfiu", "no-header=h short=s")
	if !ok {
		return 1
	}
	if !opts.has('h') {
		io.WriteString(c.out, c.uptimeLine())
		c.printf("USER     TTY      FROM             LOGIN@   IDLE   JCPU   PCPU  WHAT\n")
	}
	for _, r := range c.present() {
		if len(args) > 0 && r.user != args[0] {
			continue
		}
		idle, what := "0.00s", "-bash"
		if r.tty != c.terminal {
			since := max(0, time.Since(r.start))
			idle = fmt.Sprintf("%d:%02d", int(since.Minutes()), int(since.Seconds())%60)
			if since < time.Minute {
				idle = fmt.Sprintf("%.2fs", since.Seconds())
			}
		} else {
			what = strings.Join(append([]string{cmpOr(c.called, "w")}, c.args[1:]...), " ")
		}
		c.printf("%-8.8s %-8s %-16.16s %5s %7s  0.02s  0.00s %s\n", r.user, r.tty, r.from, r.start.UTC().Format("15:04"), idle, what)
	}
	return 0
}

func who(c *call) int {
	opts, args, ok := c.options("abdHlmpqrstuTw", "all=a boot=b heading=H count=q runlevel=r")
	if !ok {
		return 1
	}
	list := c.present()
	if opts.has('q') {
		var names []string
		for _, r := range list {
			names = append(names, r.user)
		}
		c.printf("%s\n# users=%d\n", strings.Join(names, " "), len(names))
		return 0
	}
	if opts.has('H') {
		c.printf("NAME     LINE         TIME             COMMENT\n")
	}
	if opts.has('b') || opts.has('a') {
		c.printf("         system boot  %s\n", c.booted().UTC().Format("2006-01-02 15:04"))
	}
	if opts.has('r') || opts.has('a') {
		c.printf("         run-level 5  %s\n", c.booted().Add(20*time.Second).UTC().Format("2006-01-02 15:04"))
	}
	if (opts.has('b') || opts.has('r')) && !opts.has('a') {
		return 0
	}
	for _, r := range list {
		if (opts.has('m') || len(args) == 2) && r.tty != c.terminal {
			continue
		}
		c.printf("%-8s %-12s %s (%s)\n", r.user, r.tty, r.start.UTC().Format("2006-01-02 15:04"), r.from)
	}
	return 0
}

func users(c *call) int {
	var names []string
	for _, r := range c.present() {
		names = append(names, r.user)
	}
	if slices.Sort(names); len(names) > 0 {
		c.printf("%s\n", strings.Join(names, " "))
	}
	return 0
}

func last(c *call) int {
	if c.args[0] == "lastb" {
		if c.user.UID != 0 {
			return c.fail("cannot open /var/log/btmp: %s", vfs.ErrPermission)
		}
		c.printf("\nbtmp begins %s\n", c.Host.install.UTC().Format("Mon Jan _2 15:04:05 2006"))
		return 0
	}
	limit, only := 1<<30, ""
	args := c.args[1:]
	for i := 0; i < len(args); i++ {
		n, err := strconv.Atoi(strings.TrimLeft(args[i], "-n"))
		switch {
		case strings.HasPrefix(args[i], "-") && err == nil:
			limit = n
		case args[i] == "-n" && i+1 < len(args):
			i++
			limit, _ = strconv.Atoi(args[i])
		case !strings.HasPrefix(args[i], "-"):
			only = args[i]
		}
	}
	show := func(format string, a ...any) {
		if limit--; limit >= 0 {
			c.printf(format, a...)
		}
	}
	visits := c.visits()
	rebooted := false
	boot := func() {
		if !rebooted && (only == "" || only == "reboot") {
			show("reboot   system boot  %-16.16s %s   still running\n", kernel, c.booted().UTC().Format("Mon Jan _2 15:04"))
		}
		rebooted = true
	}
	for _, r := range slices.Backward(visits) {
		if r.start.Before(c.booted()) {
			boot()
		}
		if only != "" && only != r.user && only != r.tty {
			continue
		}
		end := "  still logged in"
		if !r.end.IsZero() {
			took := r.end.Sub(r.start)
			end = fmt.Sprintf("- %s  (%02d:%02d)", r.end.UTC().Format("15:04"), int(took.Hours()), int(took.Minutes())%60)
		}
		show("%-8.8s %-12.12s %-16.16s %s %s\n", r.user, r.tty, r.from, r.start.UTC().Format("Mon Jan _2 15:04"), end)
	}
	boot()
	c.printf("\nwtmp begins %s\n", c.Host.install.UTC().Format("Mon Jan _2 15:04:05 2006"))
	return 0
}

func lastlog(c *call) int {
	only := ""
	for i, arg := range c.args {
		if (arg == "-u" || arg == "--user") && i+1 < len(c.args) {
			only = c.args[i+1]
		}
	}
	c.printf("Username         Port     From                                       Latest\n")
	visits := c.visits()
	for _, u := range c.users() {
		if only != "" && u.Name != only {
			continue
		}
		at := len(visits) - 1
		for ; at >= 0 && visits[at].user != u.Name; at-- {
		}
		if at >= 0 {
			c.printf("%-16s %-8s %-42s %s\n", u.Name, visits[at].tty, visits[at].from, visits[at].start.UTC().Format("Mon Jan _2 15:04:05 -0700 2006"))
		} else {
			c.printf("%-16s                                                     **Never logged in**\n", u.Name)
		}
	}
	return 0
}

// Signals.

// matching returns the processes that pgrep finds.
func (c *call) matching(rx *regexp.Regexp, full bool) []process {
	var found []process
	for _, p := range c.visible() {
		text := p.name()
		if full {
			text = strings.Join(p.arguments(), " ")
			if p.kernel() {
				text = strings.Trim(p.command, "[]")
			}
		}
		if p.pid != c.self && rx.MatchString(text) {
			found = append(found, p)
		}
	}
	return found
}

// pgrep is pgrep and pkill.
func pgrep(c *call) int {
	kills := c.args[0] == "pkill"
	args := c.args[1:]
	signal := 15
	args = slices.Clone(args)
	for i := 0; kills && i < len(args); i++ { // -9, -KILL
		if n, ok := signalNumber(strings.TrimPrefix(args[i], "-")); ok && strings.HasPrefix(args[i], "-") {
			signal = n
			args = slices.Delete(args, i, i+1)
			break
		}
	}
	opts, words, ok := (&call{Shell: c.Shell, args: append([]string{c.args[0]}, args...), called: c.called}).options("flacnovxwieu:U:P:t:s:g:d:", "full=f list-name=l list-full=a count=c newest=n oldest=o inverse=v exact=x ignore-case=i echo=e euid=u: uid=U: parent=P: signal=S: terminal=t:")
	if !ok {
		return 2
	}
	if opts['S'] != "" {
		signal, _ = signalNumber(opts['S'])
	}
	selecting := opts.has('u') || opts.has('U') || opts.has('P') || opts.has('t') || opts.has('s') || opts.has('g')
	if len(words) == 0 && !selecting {
		c.printfErr("%s: no matching criteria specified\nTry `%s --help' for more information.\n", c.args[0], c.args[0])
		return 2
	}
	if len(words) > 1 {
		c.printfErr("%s: only one pattern can be provided\nTry `%s --help' for more information.\n", c.args[0], c.args[0])
		return 2
	}
	pat := ""
	if len(words) > 0 {
		pat = words[0]
	}
	if opts.has('x') {
		pat = "^(" + pat + ")$"
	}
	if opts.has('i') {
		pat = "(?i)" + pat
	}
	rx, err := regexp.Compile(pat)
	if err != nil {
		rx = regexp.MustCompile(regexp.QuoteMeta(pat))
	}
	found := c.matching(rx, opts.has('f'))
	filter := func(value string, matches func(p process, word string) bool) {
		if value != "" {
			wanted := strings.Split(value, ",")
			found = slices.DeleteFunc(found, func(p process) bool {
				return !slices.ContainsFunc(wanted, func(word string) bool { return matches(p, word) })
			})
		}
	}
	filter(opts['u']+opts['U'], func(p process, word string) bool { return p.user == word || itoa(p.uid) == word })
	filter(opts['P'], func(p process, word string) bool { return itoa(p.ppid) == word })
	filter(opts['t'], func(p process, word string) bool { return p.tty == word })
	if len(found) > 1 && (opts.has('n') || opts.has('o')) {
		if opts.has('n') {
			found = found[len(found)-1:]
		} else {
			found = found[:1]
		}
	}
	if kills {
		status := 1
		for _, p := range found {
			if c.sendSignal([]int{p.pid}, signal, func(pid int, err error) {
				c.printfErr("pkill: killing pid %d failed: %s\n", pid, err)
			}) {
				if status = 0; opts.has('e') {
					c.printf("%s killed (pid %d)\n", p.name(), p.pid)
				}
			}
		}
		return status
	}
	if opts.has('c') {
		c.printf("%d\n", len(found))
		return boolStatus(len(found) > 0)
	}
	separator := "\n"
	if opts.has('d') {
		separator = opts['d']
	}
	var lines []string
	for _, p := range found {
		line := itoa(p.pid)
		if opts.has('a') {
			line += " " + strings.Trim(strings.Join(append([]string{map[bool]string{true: p.name()}[p.kernel()]}, p.arguments()...), " "), " ")
		} else if opts.has('l') {
			line += " " + p.name()
		}
		lines = append(lines, line)
	}
	if len(lines) > 0 {
		c.printf("%s\n", strings.Join(lines, separator))
	}
	return boolStatus(len(found) > 0)
}

func killall(c *call) int {
	signal, quiet := 15, false
	var names []string
	args := c.args[1:]
	for i := 0; i < len(args); i++ {
		arg := args[i]
		if !strings.HasPrefix(arg, "-") {
			names = append(names, arg)
			continue
		}
		if n, ok := signalNumber(arg[1:]); ok {
			signal = n
			continue
		}
		switch arg {
		case "-l", "--list":
			c.printf("HUP INT QUIT ILL TRAP ABRT BUS FPE KILL USR1 SEGV USR2 PIPE ALRM TERM STKFLT\nCHLD CONT STOP TSTP TTIN TTOU URG XCPU XFSZ VTALRM PROF WINCH POLL PWR SYS\n")
			return 0
		case "-V", "--version":
			c.printfErr("killall (PSmisc) 23.7\nCopyright (C) 1993-2024 Werner Almesberger and Craig Small\n\nPSmisc comes with ABSOLUTELY NO WARRANTY.\nThis is free software, and you are welcome to redistribute it under\nthe terms of the GNU General Public License.\nFor more information about these matters, see the files named COPYING.\n")
			return 0
		case "-s", "--signal":
			if i++; i < len(args) {
				var ok bool
				if signal, ok = signalNumber(args[i]); !ok {
					c.printfErr("%s: unknown signal; killall -l lists signals.\n", args[i])
					return 1
				}
			}
		case "-u", "--user":
			if i++; i < len(args) && !slices.ContainsFunc(c.users(), func(u User) bool { return u.Name == args[i] }) {
				c.printfErr("Cannot find user %s\n", args[i])
				return 1
			}
		case "-o", "-y", "-n", "-Z":
			i++
		default:
			if letters := strings.Trim(arg[1:], "eIgiqrvwz"); !strings.HasPrefix(arg, "--") && letters != "" && letters == strings.ToUpper(letters) {
				c.printfErr("%s: unknown signal; killall -l lists signals.\n", arg[1:])
				return 1
			} else if letters != "" && !strings.HasPrefix(arg, "--") {
				c.replay("killall --help")
				return 1
			}
			quiet = quiet || strings.Contains(arg, "q")
		}
	}
	if len(names) == 0 {
		c.replay("killall --help")
		return 1
	}
	status := 0
	for _, name := range names {
		var pids []int
		for _, p := range c.visible() {
			if p.name() == path.Base(name)[:min(len(path.Base(name)), 15)] && p.pid != c.self && !p.kernel() {
				pids = append(pids, p.pid)
			}
		}
		if len(pids) == 0 {
			if status = 1; !quiet {
				c.printfErr("%s: no process found\n", name)
			}
			continue
		}
		if !c.sendSignal(pids, signal, func(pid int, err error) { c.printfErr("%s(%d): %s\n", name, pid, err) }) {
			if status = 1; !quiet {
				c.printfErr("%s: no process found\n", name)
			}
		}
	}
	return status
}

func pidof(c *call) int {
	opts, args, ok := c.options("scnxqo:zS:", "")
	if !ok {
		return 1
	}
	var pids []string
	for _, p := range slices.Backward(c.visible()) {
		for _, name := range args {
			program := ""
			if words := p.arguments(); len(words) > 0 {
				program = strings.TrimSuffix(strings.TrimPrefix(words[0], "-"), ":")
				program, _, _ = strings.Cut(program, " ")
				program = strings.TrimSuffix(program, ":")
			}
			if p.pid != c.self && !p.kernel() && (program == name || p.file == name || path.Base(program) == name || path.Base(cmpOr(p.file, "-")) == name) {
				pids = append(pids, itoa(p.pid))
				break
			}
		}
	}
	if opts.has('s') && len(pids) > 1 {
		pids = pids[:1]
	}
	if len(pids) > 0 && !opts.has('q') {
		c.printf("%s\n", strings.Join(pids, " "))
	}
	return boolStatus(len(pids) > 0)
}

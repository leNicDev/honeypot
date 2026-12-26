package shell

import (
	"path"
	"slices"
	"strconv"
	"strings"
	"time"

	"honeypot/internal/vfs"
)

// Programs that change users and groups. They edit the files below /etc like
// the real ones do.

func init() {
	register(map[string]func(*call) int{
		"useradd": useradd, "usermod": usermod, "userdel": userdel, "groupadd": groupadd, "groupmod": groupmod, "groupdel": groupdel, "gpasswd": gpasswd,
		"adduser": adduser, "addgroup": adduser, "deluser": deluser, "delgroup": deluser,
	})
}

// table is a file of lines with fields between colons.
type table struct {
	c       *call
	file    string
	rows    [][]string
	changed bool
}

func (c *call) table(name string) *table {
	t := &table{c: c, file: "/etc/" + name}
	for line := range strings.Lines(c.read(t.file)) {
		t.rows = append(t.rows, strings.Split(strings.TrimRight(line, "\n"), ":"))
	}
	return t
}

func (t *table) find(name string) []string {
	for _, row := range t.rows {
		if row[0] == name {
			return row
		}
	}
	return nil
}

func (t *table) add(row ...string) { t.rows, t.changed = append(t.rows, row), true }

func (t *table) remove(name string) {
	t.rows, t.changed = slices.DeleteFunc(t.rows, func(row []string) bool { return row[0] == name }), true
}

// accounts are the files that describe users and groups.
type accounts struct{ passwd, shadow, group, gshadow, subuid, subgid *table }

func (c *call) accounts() *accounts {
	return &accounts{c.table("passwd"), c.table("shadow"), c.table("group"), c.table("gshadow"), c.table("subuid"), c.table("subgid")}
}

func (a *accounts) save() bool {
	root := vfs.Cred{}
	for _, t := range []*table{a.passwd, a.shadow, a.group, a.gshadow, a.subuid, a.subgid} {
		if !t.changed {
			continue
		}
		var b strings.Builder
		for _, row := range t.rows {
			b.WriteString(strings.Join(row, ":") + "\n")
		}
		if t.c.fs.Create(root, t.file, 0o644, true) != nil || t.c.fs.Append(root, t.file, []byte(b.String()), 0) != nil {
			t.c.fail("failure while writing changes to %s", t.file)
			return false
		}
	}
	return true
}

// members returns the names in the last field of a group.
func members(row []string) []string {
	if len(row) < 4 || row[3] == "" {
		return nil
	}
	return strings.Split(row[3], ",")
}

func (a *accounts) join(user, group string) {
	for _, t := range []*table{a.group, a.gshadow} {
		if row := t.find(group); len(row) > 3 && !slices.Contains(members(row), user) {
			row[3], t.changed = strings.Join(append(members(row), user), ","), true
		}
	}
}

func (a *accounts) leave(user, group string) {
	for _, t := range []*table{a.group, a.gshadow} {
		if row := t.find(group); len(row) > 3 && slices.Contains(members(row), user) {
			row[3], t.changed = strings.Join(slices.DeleteFunc(members(row), func(s string) bool { return s == user }), ","), true
		}
	}
}

// groupOf finds a group by name or number.
func (a *accounts) groupOf(s string) []string {
	if row := a.group.find(s); len(row) > 2 {
		return row
	}
	for _, row := range a.group.rows {
		if len(row) > 2 && row[2] == s {
			return row
		}
	}
	return nil
}

func number(row []string, field int) int {
	if len(row) <= field {
		return -1
	}
	n, err := strconv.Atoi(row[field])
	if err != nil {
		return -1
	}
	return n
}

// freeID returns an unused ID. Those of ordinary accounts count up, those of the
// system count down for useradd and up for adduser.
func freeID(from, to int, taken func(int) bool) int {
	if from > to {
		for ; from > to && taken(from); from-- {
		}
		return from
	}
	highest := from - 1
	for n := from; n <= to; n++ {
		if taken(n) {
			highest = n
		}
	}
	if highest < to && from >= 1000 {
		return highest + 1
	}
	for ; from < to && taken(from); from++ {
	}
	return from
}

func (a *accounts) uidTaken(n int) bool {
	return slices.ContainsFunc(a.passwd.rows, func(row []string) bool { return number(row, 2) == n })
}

func (a *accounts) gidTaken(n int) bool {
	return slices.ContainsFunc(a.group.rows, func(row []string) bool { return number(row, 2) == n })
}

func validAccount(name string) bool {
	return name != "" && len(name) <= 32 && !strings.ContainsAny(name[:1], "-0123456789.") && strings.Trim(name, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._-$") == ""
}

// mayEdit checks for root like the programs do: by failing to lock a file.
func (c *call) mayEdit(file string) bool {
	if c.user.UID == 0 {
		return true
	}
	c.printfErr("%s: Permission denied.\n%s: cannot lock %s; try again later.\n", c.args[0], c.args[0], file)
	return false
}

func (c *call) usageOnly() int {
	if !c.replay(c.args[0]) {
		c.printfErr("Usage: %s [options] LOGIN\n", c.args[0])
	}
	return 2
}

const accountOptions = "comment=c home-dir=d home=d expiredate=e inactive=f gid=g groups=G skel=k key=K no-log-init=l create-home=m no-create-home=M no-user-group=N non-unique=o password=p system=r root=R prefix=P shell=s uid=u user-group=U selinux-user=Z badname=B base-dir=b defaults=D"

func today() string { return itoa(int(time.Now().Unix() / 86400)) }

func useradd(c *call) int {
	opts, args, ok := c.options("b:c:d:De:f:Fg:G:hk:K:lmMNop:rR:P:s:u:UZ:B", accountOptions)
	if !ok {
		return 2
	}
	if opts.has('D') && len(args) == 0 {
		c.printf("GROUP=100\nHOME=/home\nINACTIVE=-1\nEXPIRE=\nSHELL=/bin/sh\nSKEL=/etc/skel\nCREATE_MAIL_SPOOL=no\nLOG_INIT=yes\n")
		return 0
	}
	if len(args) != 1 {
		return c.usageOnly()
	}
	name := args[0]
	if !validAccount(name) && !opts.has('B') {
		c.fail("invalid user name '%s': use --badname to ignore", name)
		return 3
	}
	shell := opts['s']
	if shell != "" {
		if !strings.HasPrefix(shell, "/") {
			c.fail("invalid shell '%s'", shell)
			return 3
		}
		if info, err := c.fs.Stat(c.cred(), shell, true); err != nil || info.Kind == vfs.Dir || info.Perm&0o111 == 0 {
			c.fail("Warning: missing or non-executable shell '%s'", shell)
		}
	}
	a := c.accounts()
	var groups []string
	for _, g := range strings.FieldsFunc(opts['G'], func(r rune) bool { return r == ',' }) {
		row := a.groupOf(g)
		if row == nil {
			c.fail("group '%s' does not exist", g)
			return 6
		}
		groups = append(groups, row[0])
	}
	if opts['g'] != "" && a.groupOf(opts['g']) == nil {
		c.fail("group '%s' does not exist", opts['g'])
		return 6
	}
	if !c.mayEdit("/etc/passwd") {
		return 1
	}
	if a.passwd.find(name) != nil {
		c.fail("user '%s' already exists", name)
		return 9
	}
	if opts['g'] == "" && !opts.has('N') && a.group.find(name) != nil {
		c.fail("group %s exists - if you want to add this user to that group, use -g.", name)
		return 9
	}
	uid := 0
	if opts.has('u') {
		n, err := strconv.Atoi(opts['u'])
		if err != nil || n < 0 {
			c.fail("invalid user ID '%s'", opts['u'])
			return 3
		}
		if uid = n; a.uidTaken(uid) && !opts.has('o') {
			c.fail("UID %d is not unique", uid)
			return 4
		}
		if uid < 1000 && !opts.has('r') {
			c.printfErr("useradd warning: %s's uid %d outside of the UID_MIN 1000 and UID_MAX 60000 range.\n", name, uid)
		}
	} else if opts.has('r') {
		uid = freeID(999, 100, func(n int) bool { return a.uidTaken(n) || a.gidTaken(n) })
	} else {
		uid = freeID(1000, 60000, a.uidTaken)
	}
	gid := 100
	if row := a.groupOf(opts['g']); opts['g'] != "" {
		gid = number(row, 2)
	} else if !opts.has('N') {
		if gid = uid; a.gidTaken(gid) {
			gid = freeID(1000, 60000, a.gidTaken)
		}
		a.group.add(name, "x", itoa(gid), "")
		a.gshadow.add(name, "!", "", "")
	}
	home := cmpOr(opts['d'], path.Join(cmpOr(opts['b'], "/home"), name))
	a.passwd.add(name, "x", itoa(uid), itoa(gid), strings.ReplaceAll(opts['c'], ":", ""), home, cmpOr(shell, "/bin/sh"))
	a.addShadow(name, opts['p'], opts['e'], opts.has('r'))
	for _, g := range groups {
		a.join(name, g)
	}
	if !a.save() {
		return 1
	}
	if opts['p'] != "" {
		c.markChanged(name)
	}
	if opts.has('m') {
		if _, err := c.fs.Stat(vfs.Cred{}, home, true); err == nil {
			c.printfErr("useradd: warning: the home directory %s already exists.\nuseradd: Not copying any file from skel directory into it.\n", home)
		} else {
			c.makeHome(home, uid, gid)
		}
	}
	return 0
}

func (a *accounts) addShadow(name, hash, expires string, system bool) {
	if t, err := time.Parse("2006-01-02", expires); err == nil {
		expires = itoa(int(t.Unix() / 86400))
	} else {
		expires = ""
	}
	row := []string{name, strings.ReplaceAll(cmpOr(hash, "!"), ":", ""), today(), "0", "99999", "7", "", expires, ""}
	if system {
		row[3], row[4], row[5] = "", "", ""
		a.shadow.add(row...)
		return
	}
	a.shadow.add(row...)
	for _, t := range []*table{a.subuid, a.subgid} {
		next := 100000
		for _, r := range t.rows {
			next = max(next, number(r, 1)+65536)
		}
		t.add(name, itoa(next), "65536")
	}
}

func (c *call) makeHome(home string, uid, gid int) {
	root := vfs.Cred{}
	c.fs.Mkdir(root, home, 0o750)
	names, _ := c.fs.ReadDir(root, "/etc/skel")
	for _, f := range names {
		if data, err := c.readFile("/etc/skel/" + f.Name); err == nil {
			c.fs.Create(root, home+"/"+f.Name, 0o644, false)
			c.fs.Append(root, home+"/"+f.Name, []byte(data), 0)
		}
	}
	c.fs.Chown(root, home, uid, gid, true)
	for _, f := range names {
		c.fs.Chown(root, home+"/"+f.Name, uid, gid, true)
	}
}

func usermod(c *call) int {
	opts, args, ok := c.options("abc:d:e:f:g:G:hl:LmoP:p:rR:s:u:Uv:V:w:W:Z:B", "append=a badname=b comment=c home=d expiredate=e inactive=f gid=g groups=G login=l lock=L move-home=m non-unique=o password=p remove=r shell=s uid=u unlock=U")
	if !ok {
		return 2
	}
	if len(args) != 1 {
		return c.usageOnly()
	}
	name := args[0]
	a := c.accounts()
	row := a.passwd.find(name)
	if len(row) < 7 {
		c.fail("user '%s' does not exist", name)
		return 6
	}
	if len(opts) == 0 {
		c.fail("no options")
		return 2
	}
	var groups []string
	for _, g := range strings.FieldsFunc(opts['G'], func(r rune) bool { return r == ',' }) {
		found := a.groupOf(g)
		if found == nil {
			c.fail("group '%s' does not exist", g)
			return 6
		}
		groups = append(groups, found[0])
	}
	if opts.has('g') && a.groupOf(opts['g']) == nil {
		c.fail("group '%s' does not exist", opts['g'])
		return 6
	}
	if !c.mayEdit("/etc/passwd") {
		return 1
	}
	if opts.has('G') {
		for _, g := range a.group.rows {
			if slices.Contains(groups, g[0]) {
				if opts.has('r') {
					a.leave(name, g[0])
				} else {
					a.join(name, g[0])
				}
			} else if !opts.has('a') && !opts.has('r') {
				a.leave(name, g[0])
			}
		}
	}
	shadow := a.shadow.find(name)
	old := row[5]
	for flag, value := range opts {
		value = strings.ReplaceAll(value, ":", "")
		a.passwd.changed = true
		switch flag {
		case 'c':
			row[4] = value
		case 'd':
			row[5] = value
		case 's':
			row[6] = value
		case 'g':
			row[3] = a.groupOf(value)[2]
		case 'u':
			n, err := strconv.Atoi(value)
			if err != nil || n < 0 {
				c.fail("invalid user ID '%s'", value)
				return 3
			}
			if a.uidTaken(n) && itoa(n) != row[2] && !opts.has('o') {
				c.fail("UID '%d' already exists", n)
				return 4
			}
			row[2] = itoa(n)
		case 'p', 'L', 'U', 'e':
			if len(shadow) < 8 {
				continue
			}
			a.shadow.changed = true
			switch flag {
			case 'p':
				shadow[1] = value
				defer c.markChanged(name)
			case 'L':
				if !strings.HasPrefix(shadow[1], "!") {
					shadow[1] = "!" + shadow[1]
				}
			case 'U':
				if shadow[1] == "!" || shadow[1] == "!!" {
					c.fail("unlocking the user's password would result in a passwordless account.\nYou should set a password with usermod -p to unlock this user's password.")
				} else {
					shadow[1] = strings.TrimPrefix(shadow[1], "!")
				}
			case 'e':
				shadow[7] = ""
				if t, err := time.Parse("2006-01-02", value); err == nil {
					shadow[7] = itoa(int(t.Unix() / 86400))
				} else if _, err := strconv.Atoi(value); err == nil && value != "-1" {
					shadow[7] = value
				}
			}
		case 'l':
			if a.passwd.find(value) != nil {
				c.fail("user '%s' already exists", value)
				return 9
			}
			row[0] = value
			if shadow != nil {
				shadow[0], a.shadow.changed = value, true
			}
			for _, t := range []*table{a.subuid, a.subgid} {
				if r := t.find(name); r != nil {
					r[0], t.changed = value, true
				}
			}
			for _, g := range a.group.rows {
				if slices.Contains(members(g), name) {
					a.leave(name, g[0])
					a.join(value, g[0])
				}
			}
		}
	}
	if !a.save() {
		return 1
	}
	if opts.has('m') && opts.has('d') && old != row[5] {
		c.fs.Rename(vfs.Cred{}, old, row[5])
	}
	return 0
}

func (a *accounts) drop(name string) {
	row := a.passwd.find(name)
	for _, t := range []*table{a.passwd, a.shadow, a.subuid, a.subgid} {
		t.remove(name)
	}
	for _, g := range a.group.rows {
		a.leave(name, g[0])
	}
	// The group of the same name goes too unless somebody else needs it.
	if g := a.group.find(name); g != nil && len(row) > 3 && g[2] == row[3] && len(members(g)) == 0 && !a.primary(g) {
		a.group.remove(name)
		a.gshadow.remove(name)
	}
}

// primary reports whether a group is the main one of a user.
func (a *accounts) primary(group []string) bool { return a.primaryOf(group) != "" }

func (a *accounts) primaryOf(group []string) string {
	for _, row := range a.passwd.rows {
		if len(row) > 3 && len(group) > 2 && row[3] == group[2] {
			return row[0]
		}
	}
	return ""
}

// inUse finds a process of a user.
func (c *call) inUse(name string, uid int) int {
	if uid == 0 {
		return 1
	}
	for _, p := range c.processes() {
		if p.user == name && p.uid == uid {
			return p.pid
		}
	}
	return 0
}

func userdel(c *call) int {
	opts, args, ok := c.options("fhrR:P:Z", "force=f remove=r root=R prefix=P selinux-user=Z extrausers=x")
	if !ok {
		return 2
	}
	if len(args) != 1 {
		return c.usageOnly()
	}
	name := args[0]
	a := c.accounts()
	row := a.passwd.find(name)
	if len(row) < 7 {
		c.fail("user '%s' does not exist", name)
		return 6
	}
	if !c.mayEdit("/etc/passwd") {
		return 1
	}
	if pid := c.inUse(name, number(row, 2)); pid > 0 {
		c.fail("user %s is currently used by process %d", name, pid)
		if !opts.has('f') {
			return 8
		}
	}
	a.drop(name)
	if !a.save() {
		return 1
	}
	if opts.has('r') {
		c.printfErr("userdel: %s mail spool (/var/mail/%s) not found\n", name, name)
		if c.fs.Remove(vfs.Cred{}, row[5], true, false) != nil {
			c.printfErr("userdel: %s home directory (%s) not found\n", name, row[5])
			return 12
		}
	}
	return 0
}

func groupadd(c *call) int {
	opts, args, ok := c.options("fg:hK:op:rR:P:U:", "force=f gid=g key=K non-unique=o password=p system=r root=R prefix=P users=U")
	if !ok {
		return 2
	}
	if len(args) != 1 {
		return c.usageOnly()
	}
	name := args[0]
	if !validAccount(name) {
		c.fail("'%s' is not a valid group name", name)
		return 3
	}
	a := c.accounts()
	if a.group.find(name) != nil {
		if opts.has('f') {
			return 0
		}
		c.fail("group '%s' already exists", name)
		return 9
	}
	gid := 0
	if opts.has('g') {
		n, err := strconv.Atoi(opts['g'])
		if err != nil || n < 0 {
			c.fail("invalid group ID '%s'", opts['g'])
			return 3
		}
		if gid = n; a.gidTaken(gid) && !opts.has('o') {
			if !opts.has('f') {
				c.fail("GID '%d' already exists", gid)
				return 4
			}
			gid = freeID(1000, 60000, a.gidTaken)
		}
	} else if opts.has('r') {
		gid = freeID(999, 100, a.gidTaken)
	} else {
		gid = freeID(1000, 60000, a.gidTaken)
	}
	if !c.mayEdit("/etc/group") {
		return 10
	}
	a.group.add(name, "x", itoa(gid), opts['U'])
	a.gshadow.add(name, "!", "", opts['U'])
	if !a.save() {
		return 1
	}
	return 0
}

func groupmod(c *call) int {
	opts, args, ok := c.options("ag:hn:op:R:P:U:", "append=a gid=g new-name=n non-unique=o password=p root=R prefix=P users=U")
	if !ok {
		return 2
	}
	if len(args) != 1 {
		return c.usageOnly()
	}
	a := c.accounts()
	row := a.group.find(args[0])
	if len(row) < 4 {
		c.fail("group '%s' does not exist", args[0])
		return 6
	}
	if v := opts['n']; v != "" && a.group.find(v) != nil && v != row[0] {
		c.fail("group '%s' already exists", v)
		return 9
	}
	if !c.mayEdit("/etc/group") {
		return 10
	}
	if v := opts['g']; v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 0 {
			c.fail("invalid group ID '%s'", v)
			return 3
		}
		if a.gidTaken(n) && row[2] != itoa(n) && !opts.has('o') {
			c.fail("GID '%d' already exists", n)
			return 4
		}
		for _, u := range a.passwd.rows {
			if len(u) > 3 && u[3] == row[2] {
				u[3], a.passwd.changed = itoa(n), true
			}
		}
		row[2] = itoa(n)
	}
	if v := opts['n']; v != "" {
		if g := a.gshadow.find(row[0]); g != nil {
			g[0], a.gshadow.changed = v, true
		}
		row[0] = v
	}
	if opts.has('U') {
		row[3] = opts['U']
	}
	a.group.changed = true
	if !a.save() {
		return 1
	}
	return 0
}

func groupdel(c *call) int {
	_, args, ok := c.options("fhR:P:", "force=f root=R prefix=P")
	if !ok {
		return 2
	}
	if len(args) != 1 {
		return c.usageOnly()
	}
	return c.dropGroup(c.accounts(), args[0])
}

func (c *call) dropGroup(a *accounts, name string) int {
	row := a.group.find(name)
	if row == nil {
		c.printfErr("groupdel: group '%s' does not exist\n", name)
		return 6
	}
	if user := a.primaryOf(row); user != "" {
		c.printfErr("groupdel: cannot remove the primary group of user '%s'\n", user)
		return 8
	}
	if !c.mayEdit("/etc/group") {
		return 10
	}
	a.group.remove(name)
	a.gshadow.remove(name)
	if !a.save() {
		return 1
	}
	return 0
}

func gpasswd(c *call) int {
	opts, args, ok := c.options("a:d:hQ:rRA:M:", "add=a delete=d root=Q delete-password=r restrict=R administrators=A members=M")
	if !ok {
		return 2
	}
	if len(args) != 1 {
		return c.usageOnly()
	}
	name := args[0]
	a := c.accounts()
	row := a.group.find(name)
	if row == nil {
		c.printfErr("gpasswd: group '%s' does not exist in /etc/group\n", name)
		return 1
	}
	if c.user.UID != 0 {
		c.printfErr("gpasswd: Permission denied.\n")
		return 1
	}
	switch {
	case opts.has('a'), opts.has('d'):
		user := opts['a'] + opts['d']
		if opts.has('a') {
			if a.passwd.find(user) == nil {
				c.printfErr("gpasswd: user '%s' does not exist\n", user)
				return 3
			}
			c.printf("Adding user %s to group %s\n", user, name)
			a.join(user, name)
			break
		}
		c.printf("Removing user %s from group %s\n", user, name)
		if !slices.Contains(members(row), user) {
			c.printfErr("gpasswd: user '%s' is not a member of '%s'\n", user, name)
			return 3
		}
		a.leave(user, name)
	case opts.has('M'):
		row[3], a.group.changed = opts['M'], true
	case opts.has('r'), opts.has('R'), opts.has('A'):
	default:
		c.printf("Changing the password for group %s\n", name)
		first, _ := c.askLine("New Password: ", true)
		c.printf("\n")
		second, _ := c.askLine("Re-enter new password: ", true)
		c.printf("\n")
		if first != second {
			c.printfErr("gpasswd: They don't match; try again\n")
			return 1
		}
	}
	if !a.save() {
		return 1
	}
	return 0
}

// adduser is Debian's friendlier program, which is also addgroup.
func adduser(c *call) int {
	values := map[string]string{}
	var args []string
	for i := 1; i < len(c.args); i++ {
		arg := c.args[i]
		if !strings.HasPrefix(arg, "-") {
			args = append(args, arg)
			continue
		}
		name, value, given := strings.Cut(strings.TrimLeft(arg, "-"), "=")
		if short := map[string]string{"h": "help", "q": "quiet", "v": "version"}[name]; short != "" {
			name = short
		}
		switch name {
		case "help", "version":
			c.replay(c.args[0] + " --" + name)
			return 0
		case "home", "shell", "uid", "gid", "firstuid", "lastuid", "firstgid", "lastgid", "ingroup", "gecos", "comment", "conf", "add-extra-groups", "stdoutmsglevel", "stderrmsglevel", "logmsglevel":
			if !given && i+1 < len(c.args) && name != "add-extra-groups" {
				i++
				value = c.args[i]
			}
		case "system", "group", "disabled-password", "disabled-login", "no-create-home", "allow-badname", "allow-bad-names", "force-badname", "allow-all-names", "quiet", "debug", "verbose", "encrypt-home":
		default:
			c.printfErr("Unknown option: %s\n%s: Unrecognized options\n", name, c.args[0])
			return 1
		}
		values[name] = value
	}
	info := func(format string, args ...any) {
		if !has(values, "quiet") {
			c.printf("info: "+format+"\n", args...)
		}
	}
	fatal := func(format string, args ...any) int {
		c.printfErr("fatal: "+format+"\n", args...)
		return 1
	}
	if c.user.UID != 0 {
		return fatal("Only root may add a user or group to the system.")
	}
	if len(args) == 0 {
		return fatal("Only one or two names allowed.")
	}
	name := args[0]
	a := c.accounts()
	if len(args) == 2 {
		group := args[1]
		switch {
		case a.passwd.find(name) == nil:
			return fatal("The user `%s' does not exist.", name)
		case a.group.find(group) == nil:
			return fatal("The group `%s' does not exist.", group)
		case slices.Contains(members(a.group.find(group)), name):
			info("The user `%s' is already a member of `%s'.", name, group)
			return 0
		}
		info("Adding user `%s' to group `%s' ...", name, group)
		a.join(name, group)
		if !a.save() {
			return 1
		}
		return 0
	}
	system := has(values, "system")
	if !validAccount(name) || strings.ToLower(name) != name && !has(values, "allow-bad-names", "allow-badname", "force-badname", "allow-all-names") {
		return fatal("Please enter a username matching the regular expression\n            configured via the NAME_REGEX configuration variable.  Use the\n            `--allow-bad-names' option to relax this check or reconfigure\n            NAME_REGEX in configuration.")
	}
	low, high := 1000, 59999
	if system {
		low, high = 100, 999
	}
	if c.args[0] == "addgroup" || has(values, "group") && !system {
		if a.group.find(name) != nil {
			if system {
				info("The group `%s' already exists as a system group. Exiting.", name)
				return 0
			}
			return fatal("The group `%s' already exists.", name)
		}
		gid, err := strconv.Atoi(values["gid"])
		if err != nil {
			info("Selecting GID from range %d to %d ...", low, high)
			gid = freeID(low, high, a.gidTaken)
		} else if a.gidTaken(gid) {
			return fatal("The GID `%d' is already in use.", gid)
		}
		info("Adding group `%s' (GID %d) ...", name, gid)
		a.group.add(name, "x", itoa(gid), "")
		a.gshadow.add(name, "!", "", "")
		if !a.save() {
			return 1
		}
		return 0
	}
	if row := a.passwd.find(name); row != nil {
		if system {
			info("The system user `%s' already exists. Exiting.\n", name)
			return 0
		}
		return fatal("The user `%s' already exists.", name)
	}
	uid, err := strconv.Atoi(values["uid"])
	if err == nil && a.uidTaken(uid) {
		return fatal("The UID %d is already in use.", uid)
	}
	if system {
		if err != nil {
			info("Selecting UID from range %d to %d ...\n", low, high)
			uid = freeID(low, high, func(n int) bool { return a.uidTaken(n) || has(values, "group") && a.gidTaken(n) })
		}
		info("Adding system user `%s' (UID %d) ...", name, uid)
		gid, group := 65534, "nogroup"
		if has(values, "group") {
			gid, group = uid, name
			info("Adding new group `%s' (GID %d) ...", group, gid)
			a.group.add(name, "x", itoa(gid), "")
			a.gshadow.add(name, "!", "", "")
		} else if g := cmpOr(values["ingroup"], values["gid"]); g != "" {
			row := a.groupOf(g)
			if row == nil {
				return fatal("The group `%s' does not exist.", g)
			}
			gid, group = number(row, 2), row[0]
		}
		info("Adding new user `%s' (UID %d) with group `%s' ...", name, uid, group)
		home := cmpOr(values["home"], "/nonexistent")
		a.passwd.add(name, "x", itoa(uid), itoa(gid), values["gecos"]+values["comment"], home, cmpOr(values["shell"], "/usr/sbin/nologin"))
		a.addShadow(name, "!", "", true)
		if !a.save() {
			return 1
		}
		if home == "/nonexistent" || has(values, "no-create-home") {
			info("Not creating `%s'.", home)
		} else {
			info("Creating home directory `%s' ...", home)
			c.makeHome(home, uid, gid)
		}
		return 0
	}
	info("Adding user `%s' ...", name)
	if err != nil {
		info("Selecting UID/GID from range %d to %d ...", low, high)
		uid = freeID(low, high, func(n int) bool { return a.uidTaken(n) || a.gidTaken(n) })
	}
	gid, group := uid, name
	if g := cmpOr(values["ingroup"], values["gid"]); g != "" {
		row := a.groupOf(g)
		if row == nil {
			return fatal("The group `%s' does not exist.", g)
		}
		gid, group = number(row, 2), row[0]
	} else if a.group.find(name) != nil {
		return fatal("The group `%s' already exists.", name)
	} else {
		info("Adding new group `%s' (%d) ...", name, gid)
		a.group.add(name, "x", itoa(gid), "")
		a.gshadow.add(name, "!", "", "")
	}
	info("Adding new user `%s' (%d) with group `%s (%d)' ...", name, uid, group, gid)
	home := cmpOr(values["home"], "/home/"+name)
	a.passwd.add(name, "x", itoa(uid), itoa(gid), strings.ReplaceAll(values["gecos"]+values["comment"], ":", ""), home, cmpOr(values["shell"], "/bin/bash"))
	a.addShadow(name, "!", "", false)
	if !a.save() {
		return 1
	}
	if has(values, "no-create-home") {
		info("Not creating `%s'.", home)
	} else if _, err := c.fs.Stat(vfs.Cred{}, home, true); err == nil {
		c.printfErr("warn: The home directory `%s' already exists.  Not touching this directory.\n", home)
	} else {
		info("Creating home directory `%s' ...", home)
		info("Copying files from `/etc/skel' ...")
		c.makeHome(home, uid, gid)
	}
	if !has(values, "disabled-password", "disabled-login") {
		for passwd(&call{Shell: c.Shell, args: []string{"passwd", name}}) != 0 {
			answer, ok := c.askLine("Try again? [y/N] ", false)
			if ok != nil || !strings.HasPrefix(strings.ToLower(answer), "y") {
				break
			}
		}
	}
	if !has(values, "gecos", "comment") {
		c.printf("Changing the user information for %s\nEnter the new value, or press ENTER for the default\n", name)
		var fields []string
		for _, field := range []string{"Full Name", "Room Number", "Work Phone", "Home Phone", "Other"} {
			answer, _ := c.askLine("\t"+field+" []: ", false)
			fields = append(fields, strings.NewReplacer(":", "", ",", "").Replace(answer))
		}
		if gecos := strings.TrimRight(strings.Join(fields, ","), ","); true {
			b := c.accounts()
			if row := b.passwd.find(name); len(row) > 4 {
				if row[4] = gecos; gecos != "" {
					row[4] += strings.Repeat(",", max(0, 3-strings.Count(gecos, ",")))
				} else {
					row[4] = ",,,"
				}
				b.passwd.changed = true
				b.save()
			}
		}
		c.askLine("Is the information correct? [Y/n] ", false)
	}
	info("Adding new user `%s' to supplemental / extra groups `users' ...", name)
	info("Adding user `%s' to group `users' ...", name)
	b := c.accounts()
	b.join(name, "users")
	b.save()
	return 0
}

func deluser(c *call) int {
	flags := map[string]bool{}
	var args []string
	for _, arg := range c.args[1:] {
		if strings.HasPrefix(arg, "-") {
			flags[strings.TrimLeft(arg, "-")] = true
		} else {
			args = append(args, arg)
		}
	}
	for _, name := range []string{"help", "version"} {
		if flags[name] || flags[name[:1]] {
			c.replay(c.args[0] + " --" + name)
			return 0
		}
	}
	info := func(format string, args ...any) {
		if !flags["quiet"] && !flags["q"] {
			c.printf("info: "+format+"\n", args...)
		}
	}
	fatal := func(status int, format string, args ...any) int {
		c.printfErr("fatal: "+format+"\n", args...)
		return status
	}
	if c.user.UID != 0 {
		return fatal(1, "Only root may remove a user or group from the system.")
	}
	if len(args) == 0 {
		return fatal(1, "Only one or two names allowed.")
	}
	name := args[0]
	a := c.accounts()
	group := c.args[0] == "delgroup" || flags["group"]
	if len(args) == 2 {
		of := args[1]
		if group {
			name, of = of, name
		}
		switch {
		case a.passwd.find(name) == nil:
			return fatal(2, "The user `%s' does not exist.", name)
		case a.group.find(of) == nil:
			return fatal(3, "The group `%s' does not exist.", of)
		case !slices.Contains(members(a.group.find(of)), name):
			return fatal(6, "The user `%s' is not a member of group `%s'.", name, of)
		}
		info("Removing user `%s' from group `%s' ...", name, of)
		a.leave(name, of)
		if !a.save() {
			return 1
		}
		return 0
	}
	if group {
		if a.group.find(name) == nil {
			c.printfErr("warn: The group `%s' does not exist.\n", name)
			return 0
		}
		info("Removing group `%s' ...", name)
		if status := c.dropGroup(a, name); status != 0 {
			return fatal(status, "`/sbin/groupdel %s' returned error code %d. Exiting.", name, status)
		}
		return 0
	}
	row := a.passwd.find(name)
	switch {
	case len(row) < 7:
		return fatal(2, "The user `%s' does not exist.", name)
	case row[2] == "0" && !flags["no-preserve-root"]:
		return fatal(1, "WARNING: You are just about to delete the root account (uid 0). Usually this is never required as it may render the whole system unusable. If you really want this, call deluser with parameter --no-preserve-root. Stopping now without having performed any action")
	}
	if flags["remove-home"] || flags["remove-all-files"] {
		info("Looking for files to backup/remove ...")
		info("Removing files ...")
		c.fs.Remove(vfs.Cred{}, row[5], true, false)
	}
	info("Removing crontab ...")
	c.fs.Remove(vfs.Cred{}, "/var/spool/cron/crontabs/"+name, false, false)
	info("Removing user `%s' ...", name)
	if pid := c.inUse(name, number(row, 2)); pid > 0 {
		c.printfErr("userdel: user %s is currently used by process %d\n", name, pid)
		return fatal(8, "`/sbin/userdel %s' returned error code 8. Exiting.", name)
	}
	a.drop(name)
	if !a.save() {
		return 1
	}
	return 0
}

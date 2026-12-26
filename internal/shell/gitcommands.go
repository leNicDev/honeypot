package shell

import (
	"fmt"
	"io"
	"maps"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"honeypot/internal/vfs"
)

// What the commands of git.go print.

// gitOptions separates options from other arguments. Those in valued take the
// next argument if nothing is attached.
func gitOptions(args []string, valued ...string) (opts map[string]string, rest, paths []string) {
	return splitOptions(args, true, valued)
}

// splitOptions does the same, optionally without treating -5 as a number.
func splitOptions(args []string, numbers bool, valued []string) (opts map[string]string, rest, paths []string) {
	opts = map[string]string{}
	for i := 0; i < len(args); i++ {
		arg := args[i]
		name, value, attached := strings.Cut(arg, "=")
		switch {
		case arg == "--":
			return opts, rest, append(paths, args[i+1:]...)
		case len(arg) < 2 || arg[0] != '-':
			rest = append(rest, arg)
		case slices.Contains(valued, name) && !attached && i+1 < len(args):
			i++
			opts[name] = args[i]
		case strings.HasPrefix(arg, "--"):
			opts[name] = value
		case numbers && arg[1] >= '0' && arg[1] <= '9':
			opts["-n"] = arg[1:]
		default:
			for j := 1; j < len(arg); j++ {
				letter := "-" + arg[j:j+1]
				opts[letter] = ""
				if slices.Contains(valued, letter) {
					if opts[letter] = arg[j+1:]; opts[letter] == "" && i+1 < len(args) {
						i++
						opts[letter] = args[i]
					}
					break
				}
			}
		}
	}
	return opts, rest, paths
}

func given(opts map[string]string, names ...string) bool {
	return slices.ContainsFunc(names, func(name string) bool { _, ok := opts[name]; return ok })
}

func (r *gitRepo) init(args []string) int {
	opts, rest, _ := gitOptions(args, "-b", "--initial-branch", "--template", "--separate-git-dir")
	r.work = r.cwd
	if len(rest) > 0 {
		r.work = r.abs(rest[0])
	}
	bare := given(opts, "--bare")
	r.dir = r.work + "/.git"
	if bare {
		r.dir = r.work
	}
	initial := cmpOr(opts["-b"], opts["--initial-branch"])
	if initial == "" {
		initial, _ = r.setting("init.defaultbranch")
	}
	quiet := given(opts, "-q", "--quiet")
	if r.isDir(r.dir + "/objects") {
		if !quiet {
			r.printf("Reinitialized existing Git repository in %s/\n", r.dir)
		}
		return 0
	}
	if initial == "" && !quiet {
		for _, line := range strings.Split(`Using 'master' as the name for the initial branch. This default branch name
is subject to change. To configure the initial branch name to use in all
of your new repositories, which will suppress this warning, call:

	git config --global init.defaultBranch <name>

Names commonly chosen instead of 'master' are 'main', 'trunk' and
'development'. The just-created branch can be renamed via this command:

	git branch -m <name>`, "\n") {
			r.printfErr("hint: %s\n", line)
		}
	}
	if err := r.create(cmpOr(initial, "master"), bare); err != nil {
		return r.fatal(128, "cannot mkdir %s: %s", r.work, err)
	}
	if !quiet {
		r.printf("Initialized empty Git repository in %s/\n", r.dir)
	}
	return 0
}

// create makes the files of an empty repository.
func (r *gitRepo) create(branch string, bare bool) error {
	for _, dir := range []string{"", "/branches", "/hooks", "/info", "/objects/info", "/objects/pack", "/refs/heads", "/refs/tags"} {
		if err := r.mkdirs(r.dir + dir); err != nil {
			return err
		}
	}
	const hooks = "/usr/share/git-core/templates/hooks"
	list, _ := r.fs.ReadDir(r.cred(), hooks)
	for _, info := range list {
		if text, err := r.readFile(hooks + "/" + info.Name); err == nil {
			r.put(r.dir+"/hooks/"+info.Name, []byte(text), 0o777)
		}
	}
	r.keep("description", "Unnamed repository; edit this file 'description' to name the repository.\n")
	r.keep("info/exclude", "# git ls-files --others --exclude-from=.git/info/exclude\n# Lines that start with '#' are comments.\n# For a project mostly in C, the following would be a good set of\n# exclude patterns (uncomment them if you want to use them):\n# *.[oa]\n# *~\n")
	r.keep("HEAD", "ref: refs/heads/"+branch+"\n")
	config := "[core]\n\trepositoryformatversion = 0\n\tfilemode = true\n\tbare = " + strconv.FormatBool(bare) + "\n"
	if !bare {
		config += "\tlogallrefupdates = true\n"
	}
	return r.keep("config", config)
}

// clone copies a local repository, or makes one up for a remote address.
func (r *gitRepo) clone(args []string) int {
	opts, rest, paths := gitOptions(args, "--depth", "-b", "--branch", "-o", "--origin", "-c", "--config", "-j", "--jobs", "--filter", "--reference", "--template", "-u", "--upload-pack", "--separate-git-dir", "--shallow-since", "--server-option")
	rest = append(rest, paths...)
	if len(rest) == 0 {
		r.printfErr("fatal: You must specify a repository to clone.\n\nusage: git clone [<options>] [--] <repo> [<dir>]\n\n")
		return 129
	}
	quiet := given(opts, "-q", "--quiet")
	source := rest[0]
	name := strings.TrimSuffix(path.Base(strings.TrimRight(source, "/")), ".git")
	if _, after, ok := strings.Cut(name, ":"); ok {
		name = after
	}
	if len(rest) > 1 {
		name = rest[1]
	}
	existed := false
	if list, err := r.fs.ReadDir(r.cred(), r.abs(name)); err == nil && len(list) == 0 {
		existed = true
	} else if _, err := r.fs.Stat(r.cred(), r.abs(name), true); err == nil {
		return r.fatal(128, "destination path '%s' already exists and is not an empty directory.", name)
	}
	say := func(format string, args ...any) {
		if !quiet {
			r.printfErr(format, args...)
		}
	}
	remote := strings.Contains(source, "://") || strings.Contains(source, ":") && !strings.HasPrefix(source, "/") && !strings.HasPrefix(source, ".")
	var from *gitRepo
	if !remote {
		c := &call{Shell: r.subshellWith(r.out), args: r.args, called: r.called}
		c.cwd = r.abs(source)
		from = &gitRepo{call: c}
		if from.find(); from.dir == "" && r.isDir(c.cwd+"/objects") {
			from.dir = c.cwd
		}
		if from.dir == "" || from.work != c.cwd && from.dir != c.cwd {
			return r.fatal(128, "repository '%s' does not exist", source)
		}
		source = c.cwd
	}
	say("Cloning into '%s'...\n", name)
	r.work = r.abs(name)
	r.dir = r.work + "/.git"
	branch, tip := "main", ""
	if strings.Contains(source, "/octocat/Hello-World") {
		branch = "master"
	}
	if remote {
		if status := r.reach(source); status != 0 {
			return status
		}
	}
	if !existed {
		if err := r.mkdirs(r.work); err != nil {
			return r.fatal(128, "could not create work tree dir '%s': %s", name, err)
		}
	}
	if from != nil {
		branch, tip = from.currentBranch(), from.head()
	}
	r.create(branch, given(opts, "--bare"))
	refs := map[string]string{}
	if remote {
		tip = r.invent(source, name)
		refs["refs/remotes/origin/"+branch] = tip
		if r.toTTY(r.err) {
			n := 20 + len(source)*7%300
			say("remote: Enumerating objects: %d, done.\n", n)
			say("remote: Counting objects: 100%% (%d/%d), done.\nremote: Compressing objects: 100%% (%d/%d), done.\n", n/2, n/2, n/3, n/3)
			say("remote: Total %d (delta %d), reused %d (delta %d), pack-reused %d (from 1)\n", n, n/5, n/3, n/6, n-n/2)
			say("Receiving objects: 100%% (%d/%d), %d.%02d KiB | 1.%02d MiB/s, done.\nResolving deltas: 100%% (%d/%d), done.\n", n, n, n*3, n%100, n%100, n/5, n/5)
		}
	} else {
		r.copyObjects(from.dir+"/objects", r.dir+"/objects", 0)
		for _, ref := range from.refs("refs/heads/") {
			refs["refs/remotes/origin/"+strings.TrimPrefix(ref, "refs/heads/")] = from.ref(ref)
		}
		for _, ref := range from.refs("refs/tags/") {
			refs[ref] = from.ref(ref)
		}
	}
	packed := "# pack-refs with: peeled fully-peeled sorted \n"
	for _, ref := range slices.Sorted(maps.Keys(refs)) {
		packed += refs[ref] + " " + ref + "\n"
	}
	r.keep("packed-refs", packed)
	config := r.text("config") + "[remote \"origin\"]\n\turl = " + source + "\n\tfetch = +refs/heads/*:refs/remotes/origin/*\n"
	if tip != "" {
		r.keep("refs/remotes/origin/HEAD", "ref: refs/remotes/origin/"+branch+"\n")
		config += "[branch \"" + branch + "\"]\n\tremote = origin\n\tmerge = refs/heads/" + branch + "\n"
	}
	r.keep("config", config)
	if tip == "" {
		say("warning: You appear to have cloned an empty repository.\n")
	} else {
		r.move(tip, "clone: from "+source)
		files := r.treeOf(tip)
		for _, name := range slices.Sorted(maps.Keys(files)) {
			files[name] = r.place(name, files[name])
		}
		r.saveIndex(files)
	}
	if !remote {
		say("done.\n")
	}
	return 0
}

func (r *gitRepo) copyObjects(from, to string, depth int) {
	list, _ := r.fs.ReadDir(r.cred(), from)
	for _, info := range list {
		if info.Kind == vfs.Dir && depth < 3 {
			r.copyObjects(from+"/"+info.Name, to+"/"+info.Name, depth+1)
		} else if text, err := r.readFile(from + "/" + info.Name); info.Kind == vfs.File && err == nil {
			r.put(to+"/"+info.Name, []byte(text), 0o444)
		}
	}
}

// reach pretends to contact a server, and complains like git if that fails.
func (r *gitRepo) reach(source string) int {
	const unreadable = "Could not read from remote repository.\n\nPlease make sure you have the correct access rights\nand the repository exists."
	u, port := parseURL(source)
	if u == nil || !strings.Contains(source, "://") || u.Scheme == "ssh" || u.Scheme == "git+ssh" {
		host := source
		if u != nil && strings.Contains(source, "://") {
			host = u.Hostname()
		} else {
			host, _, _ = strings.Cut(source, ":")
			port = "22"
		}
		if _, after, ok := strings.Cut(host, "@"); ok {
			host = after
		}
		if u != nil && u.Port() == "" {
			port = "22"
		}
		ip, ok := r.lookupHost(host)
		switch {
		case !ok:
			r.printfErr("ssh: Could not resolve hostname %s: Temporary failure in name resolution\n", host)
		case r.connect(ip, port) != nil:
			r.printfErr("ssh: connect to host %s port %s: Connection refused\n", host, port)
		default:
			r.wait(300 * time.Millisecond)
			r.printfErr("Host key verification failed.\n")
		}
		return r.fatal(128, "%s", unreadable)
	}
	source = strings.TrimSuffix(source, "/") + "/"
	if u.Scheme != "http" && u.Scheme != "https" && u.Scheme != "git" {
		return r.fatal(128, "unable to find remote helper for '%s'", u.Scheme)
	}
	ip, ok := r.lookupHost(u.Hostname())
	if !ok {
		return r.fatal(128, "unable to access '%s': Could not resolve host: %s", source, u.Hostname())
	}
	if err := r.connect(ip, port); err != nil {
		return r.fatal(128, "unable to access '%s': Failed to connect to %s port %s after %d ms: Couldn't connect to server", source, u.Hostname(), port, randomInt(3))
	}
	r.fetch(u, true)
	return 0
}

// invent makes up the contents of a remote repository.
func (r *gitRepo) invent(source, name string) string {
	owner := path.Base(path.Dir(strings.TrimSuffix(source, "/")))
	files := gitTree{}
	readme, title := "README.md", "Initial commit"
	contents := map[string]string{"README.md": "# " + path.Base(name) + "\n", "LICENSE": "MIT License\n\nCopyright (c) 2023 " + owner + "\n"}
	when := time.Date(2023, 3, 1, 9, 0, 0, 0, time.UTC).Add(time.Duration(len(source)*len(name)*7919%20000000) * time.Second)
	if strings.EqualFold(strings.TrimSuffix(strings.TrimSuffix(source, "/"), ".git"), "https://github.com/octocat/Hello-World") {
		readme, title, owner = "README", "first commit", "The Octocat"
		contents = map[string]string{readme: "Hello World!\n"}
		when = time.Date(2011, 1, 26, 19, 6, 8, 0, time.UTC)
	}
	for file, text := range contents {
		hash, err := r.store("blob", []byte(text))
		if err != nil {
			return ""
		}
		files[file] = gitEntry{mode: 0o100644, hash: hash}
	}
	tree, _ := r.storeTree(files)
	who := owner + " <" + strings.ToLower(strings.ReplaceAll(owner, " ", "")) + "@users.noreply.github.com> " + strconv.FormatInt(when.Unix(), 10) + " +0000"
	hash, _ := r.store("commit", []byte("tree "+tree+"\nauthor "+who+"\ncommitter "+who+"\n\n"+title+"\n"))
	return hash
}

// change is a file that differs between two trees.
type gitChange struct {
	kind     byte // A, D, M, T or R
	name     string
	from     string // of a renamed file
	old, new gitEntry
}

func compareTrees(a, b gitTree, renames bool) []gitChange {
	var list []gitChange
	for name, old := range a {
		now, ok := b[name]
		switch {
		case !ok:
			list = append(list, gitChange{'D', name, "", old, gitEntry{}})
		case old.mode>>12 != now.mode>>12:
			list = append(list, gitChange{'T', name, "", old, now})
		case old.hash != now.hash || old.mode != now.mode:
			list = append(list, gitChange{'M', name, "", old, now})
		}
	}
	for name, now := range b {
		if _, ok := a[name]; !ok {
			list = append(list, gitChange{'A', name, "", gitEntry{}, now})
		}
	}
	slices.SortFunc(list, func(x, y gitChange) int { return strings.Compare(x.name, y.name) })
	if !renames {
		return list
	}
	for i := range list {
		if list[i].kind != 'A' || list[i].new.hash == gitHash("blob", nil) {
			continue
		}
		for j := range list {
			if list[j].kind == 'D' && list[j].old.hash == list[i].new.hash {
				list[i].kind, list[i].from, list[i].old = 'R', list[j].name, list[j].old
				list[j].kind = 0
				break
			}
		}
	}
	return slices.DeleteFunc(list, func(c gitChange) bool { return c.kind == 0 })
}

// working returns the tracked files as they are now.
func (r *gitRepo) working(index gitTree) gitTree {
	now := gitTree{}
	for name := range index {
		if e, _, ok := r.file(name); ok {
			now[name] = e
		}
	}
	return now
}

// untracked lists files that are not in the index; directories without any
// that are count as one.
func (r *gitRepo) untracked(index gitTree, all bool) []string {
	tracked := map[string]bool{}
	for name := range index {
		for dir := path.Dir(name); dir != "."; dir = path.Dir(dir) {
			tracked[dir] = true
		}
	}
	var list []string
	for _, name := range r.scan(".", index, false) {
		if _, ok := index[name]; ok {
			continue
		}
		if !all {
			parts := strings.Split(name, "/")
			for i := 1; i < len(parts); i++ {
				if dir := strings.Join(parts[:i], "/"); !tracked[dir] {
					name = dir + "/"
					break
				}
			}
		}
		if len(list) == 0 || list[len(list)-1] != name {
			list = append(list, name)
		}
	}
	slices.Sort(list)
	return slices.Compact(list)
}

// quotedPath writes a name the way git does, with quotes if it is unusual.
func quotedPath(name string, spaces bool) string {
	if !strings.ContainsFunc(name, func(c rune) bool { return c < ' ' || c == '"' || c == '\\' || c >= 127 }) {
		if spaces && strings.Contains(name, " ") {
			return `"` + name + `"`
		}
		return name
	}
	var b strings.Builder
	for _, c := range []byte(name) {
		switch at := strings.IndexByte("\a\b\t\n\v\f\r\"\\", c); {
		case at >= 0:
			b.WriteString(`\` + `abtnvfr"\`[at:at+1])
		case c < ' ' || c >= 127:
			fmt.Fprintf(&b, `\%03o`, c)
		default:
			b.WriteByte(c)
		}
	}
	return `"` + b.String() + `"`
}

func (r *gitRepo) tracking() (upstream string, ahead, behind int) {
	branch := r.currentBranch()
	remote, ok := r.setting("branch." + branch + ".remote")
	if !ok || branch == "" {
		return "", 0, 0
	}
	merge, _ := r.setting("branch." + branch + ".merge")
	upstream = remote + "/" + strings.TrimPrefix(merge, "refs/heads/")
	theirs, ours := map[string]bool{}, map[string]bool{}
	for _, commit := range r.history(r.ref("refs/remotes/" + upstream)) {
		theirs[commit.hash] = true
	}
	for _, commit := range r.history(r.head()) {
		if ours[commit.hash] = true; !theirs[commit.hash] {
			ahead++
		}
	}
	for hash := range theirs {
		if !ours[hash] {
			behind++
		}
	}
	return upstream, ahead, behind
}

func (r *gitRepo) trackingText() string {
	upstream, ahead, behind := r.tracking()
	commits := func(n int) string { return itoa(n) + " commit" + map[bool]string{true: "s"}[n != 1] }
	switch {
	case upstream == "":
		return ""
	case ahead > 0 && behind > 0:
		return fmt.Sprintf("Your branch and '%s' have diverged,\nand have %d and %d different commits each, respectively.\n  (use \"git pull\" if you want to integrate the remote branch with yours)\n", upstream, ahead, behind)
	case ahead > 0:
		return "Your branch is ahead of '" + upstream + "' by " + commits(ahead) + ".\n  (use \"git push\" to publish your local commits)\n"
	case behind > 0:
		return "Your branch is behind '" + upstream + "' by " + commits(behind) + ", and can be fast-forwarded.\n  (use \"git pull\" to update your local branch)\n"
	}
	return "Your branch is up to date with '" + upstream + "'.\n"
}

func (r *gitRepo) status(args []string) int {
	opts, rest, paths := gitOptions(args)
	var specs []string
	for _, arg := range append(rest, paths...) {
		if name, ok := r.inside(arg); ok {
			specs = append(specs, name)
		}
	}
	short := given(opts, "-s", "--short", "--porcelain")
	return r.showStatus(short, given(opts, "-b", "--branch"), given(opts, "--porcelain"), opts["-u"] == "all" || opts["--untracked-files"] == "all", specs)
}

func (r *gitRepo) showStatus(short, branch, porcelain, all bool, specs []string) int {
	index := r.index()
	head := r.head()
	pick := func(list []gitChange) []gitChange {
		return slices.DeleteFunc(list, func(c gitChange) bool { return !matches(c.name, specs) })
	}
	staged := pick(compareTrees(r.treeOf(head), index, true))
	unstaged := pick(compareTrees(index, r.working(index), false))
	unknown := slices.DeleteFunc(r.untracked(index, all), func(name string) bool { return !matches(strings.TrimSuffix(name, "/"), specs) })
	color := r.toTTY(r.out) && !porcelain
	paint := func(code, text string) string {
		if !color {
			return text
		}
		return "\x1b[" + code + "m" + text + "\x1b[m"
	}
	shown := r.shown
	if porcelain {
		shown = func(name string) string { return name }
	}
	if short {
		if branch {
			line := "## "
			if head == "" {
				line += "No commits yet on "
			}
			line += paint("32", cmpOr(r.currentBranch(), "HEAD (no branch)"))
			if upstream, ahead, behind := r.tracking(); upstream != "" {
				line += "..." + paint("31", upstream)
				var counts []string
				if ahead > 0 {
					counts = append(counts, "ahead "+paint("32", itoa(ahead)))
				}
				if behind > 0 {
					counts = append(counts, "behind "+paint("31", itoa(behind)))
				}
				if len(counts) > 0 {
					line += " [" + strings.Join(counts, ", ") + "]"
				}
			}
			r.printf("%s\n", line)
		}
		type marks struct {
			x, y byte
			from string
		}
		files := map[string]*marks{}
		at := func(name string) *marks {
			if files[name] == nil {
				files[name] = &marks{' ', ' ', ""}
			}
			return files[name]
		}
		for _, c := range staged {
			at(c.name).x, at(c.name).from = c.kind, c.from
		}
		for _, c := range unstaged {
			at(c.name).y = c.kind
		}
		for _, name := range slices.Sorted(maps.Keys(files)) {
			m := files[name]
			text := quotedPath(shown(name), true)
			if m.from != "" {
				text = quotedPath(shown(m.from), true) + " -> " + text
			}
			x, y := string(m.x), string(m.y)
			if m.x != ' ' {
				x = paint("32", x)
			}
			if m.y != ' ' {
				y = paint("31", y)
			}
			r.printf("%s%s %s\n", x, y, text)
		}
		for _, name := range unknown {
			r.printf("%s %s\n", paint("31", "??"), quotedPath(shown(name), true))
		}
		return 0
	}
	if name := r.currentBranch(); name != "" {
		r.printf("On branch %s\n", name)
	} else {
		r.printf("%s%s\n", paint("31", "HEAD detached at "), head[:min(7, len(head))])
	}
	if head != "" {
		if text := r.trackingText(); text != "" {
			r.printf("%s\n", text)
		}
	} else {
		r.printf("\nNo commits yet\n\n")
	}
	words := map[byte]string{'A': "new file:   ", 'D': "deleted:    ", 'M': "modified:   ", 'R': "renamed:    ", 'T': "typechange: "}
	list := func(changes []gitChange, code string) {
		for _, c := range changes {
			text := quotedPath(r.shown(c.name), false)
			if c.from != "" {
				text = quotedPath(r.shown(c.from), false) + " -> " + text
			}
			r.printf("\t%s\n", paint(code, words[c.kind]+text))
		}
		r.printf("\n")
	}
	if len(staged) > 0 {
		r.printf("Changes to be committed:\n")
		if head == "" {
			r.printf("  (use \"git rm --cached <file>...\" to unstage)\n")
		} else {
			r.printf("  (use \"git restore --staged <file>...\" to unstage)\n")
		}
		list(staged, "32")
	}
	if len(unstaged) > 0 {
		add := "add"
		if slices.ContainsFunc(unstaged, func(c gitChange) bool { return c.kind == 'D' }) {
			add = "add/rm"
		}
		r.printf("Changes not staged for commit:\n  (use \"git %s <file>...\" to update what will be committed)\n  (use \"git restore <file>...\" to discard changes in working directory)\n", add)
		list(unstaged, "31")
	}
	if len(unknown) > 0 {
		r.printf("Untracked files:\n  (use \"git add <file>...\" to include in what will be committed)\n")
		for _, name := range unknown {
			r.printf("\t%s\n", paint("31", quotedPath(r.shown(name), false)))
		}
		r.printf("\n")
	}
	switch {
	case len(staged) > 0:
	case len(unstaged) > 0:
		r.printf("no changes added to commit (use \"git add\" and/or \"git commit -a\")\n")
	case len(unknown) > 0:
		r.printf("nothing added to commit but untracked files present (use \"git add\" to track)\n")
	case head == "":
		r.printf("nothing to commit (create/copy files and use \"git add\" to track)\n")
	default:
		r.printf("nothing to commit, working tree clean\n")
	}
	return 0
}

func (r *gitRepo) add(args []string) int {
	opts, rest, paths := gitOptions(args)
	rest = append(rest, paths...)
	all := given(opts, "-A", "--all", "-u", "--update")
	if len(rest) == 0 && !all {
		r.printfErr("Nothing specified, nothing added.\nhint: Maybe you wanted to say 'git add .'?\nhint: Turn this message off by running\nhint: \"git config advice.addEmptyPathspec false\"\n")
		return 0
	}
	index := r.index()
	names := r.scan(".", index, given(opts, "-f", "--force"))
	var specs []string
	for _, arg := range rest {
		spec, ok := r.inside(arg)
		if !ok {
			return r.fatal(128, "%s: '%s' is outside repository at '%s'", arg, arg, r.work)
		}
		found := spec == "." || slices.ContainsFunc(names, func(name string) bool { return matches(name, []string{spec}) })
		for name := range index {
			found = found || matches(name, []string{spec})
		}
		if info, err := r.fs.Stat(r.cred(), r.work+"/"+spec, false); !found && err == nil {
			if info.Kind == vfs.Dir {
				found = true
			} else if r.ignores()(spec, false) {
				r.printfErr("The following paths are ignored by one of your .gitignore files:\n%s\nhint: Use -f if you really want to add them.\nhint: Turn this message off by running\nhint: \"git config advice.addIgnoredFile false\"\n", spec)
				return 1
			}
		}
		if !found {
			return r.fatal(128, "pathspec '%s' did not match any files", arg)
		}
		specs = append(specs, spec)
	}
	changed := map[string]byte{}
	for _, name := range names {
		old, known := index[name]
		if !matches(name, specs) || !known && given(opts, "-u", "--update") {
			continue
		}
		e, data, ok := r.file(name)
		if !ok {
			r.printfErr("error: open(\"%s\"): Permission denied\nerror: unable to index file '%s'\n", name, name)
			return r.fatal(128, "adding files failed")
		}
		if !known || old.hash != e.hash || old.mode != e.mode {
			changed[name] = 'a'
		}
		if _, err := r.store("blob", data); err != nil {
			r.printfErr("error: insufficient permission for adding an object to repository database .git/objects\nerror: %s: failed to insert into database\nerror: unable to index file '%s'\n", name, name)
			return r.fatal(128, "adding files failed")
		}
		index[name] = e
	}
	for name := range index {
		if _, _, ok := r.file(name); !ok && matches(name, specs) {
			delete(index, name)
			changed[name] = 'r'
		}
	}
	if given(opts, "-v", "--verbose", "-n", "--dry-run") {
		for _, name := range slices.Sorted(maps.Keys(changed)) {
			r.printf("%s '%s'\n", map[byte]string{'a': "add", 'r': "remove"}[changed[name]], name)
		}
	}
	if !given(opts, "-n", "--dry-run") {
		r.saveIndex(index)
	}
	return 0
}

func (r *gitRepo) commit(args []string) int {
	opts, rest, paths := gitOptions(args, "-m", "--message", "-F", "--file", "--author", "--date", "-C", "-c")
	var messages []string
	for i, arg := range args {
		switch {
		case (arg == "-m" || arg == "--message" || regexp.MustCompile(`^-[a-zA-Z]*m$`).MatchString(arg)) && i+1 < len(args):
			messages = append(messages, args[i+1])
		case strings.HasPrefix(arg, "--message="):
			messages = append(messages, arg[len("--message="):])
		case strings.HasPrefix(arg, "-m") && len(arg) > 2:
			messages = append(messages, arg[2:])
		}
	}
	message := strings.Join(messages, "\n\n")
	if file := cmpOr(opts["-F"], opts["--file"]); file != "" {
		if file == "-" {
			file = "/dev/stdin"
		}
		text, err := r.readFile(file)
		if err != nil {
			return r.fatal(128, "could not read log file '%s': %s", file, err)
		}
		message = text
	}
	if given(opts, "-a", "--all") {
		if status := r.add([]string{"-u"}); status != 0 {
			return status
		}
	}
	if rest = append(rest, paths...); len(rest) > 0 {
		if status := r.add(append([]string{"--"}, rest...)); status != 0 {
			return status
		}
	}
	index, head := r.index(), r.head()
	var parents []string
	base := head
	var amended *gitCommit
	if given(opts, "--amend") {
		if amended = r.commitAt(head); amended == nil {
			return r.fatal(128, "You have nothing to amend.")
		}
		parents, base = amended.parents, ""
		if len(parents) > 0 {
			base = parents[0]
		}
		message = cmpOr(message, amended.message)
	} else if head != "" {
		parents = []string{head}
	}
	author, ok := r.identity("AUTHOR")
	committer, ok2 := r.identity("COMMITTER")
	if !ok || !ok2 {
		r.printfErr(noIdentity, map[bool]string{false: "Author", true: "Committer"}[ok], r.user.Name, r.hostname())
		return 128
	}
	if who := opts["--author"]; who != "" {
		author = who + " " + r.stamp()
	}
	if amended != nil {
		author = amended.author
	}
	changes := compareTrees(r.treeOf(base), index, true)
	if len(changes) == 0 && amended == nil && !given(opts, "--allow-empty") {
		r.showStatus(false, false, false, false, nil)
		return 1
	}
	if len(changes) == 0 && amended != nil && !given(opts, "--allow-empty") {
		r.printfErr("You asked to amend the most recent commit, but doing so would make\nit empty. You can repeat your command with --allow-empty, or you can\nremove the commit entirely with \"git reset HEAD^\".\n")
		r.showStatus(false, false, false, false, nil)
		return 1
	}
	message = strings.TrimSpace(message)
	if message == "" && !given(opts, "--allow-empty-message") {
		if len(messages) == 0 && opts["-F"] == "" && !r.toTTY(r.out) {
			r.printfErr("error: Terminal is dumb, but EDITOR unset\nPlease supply the message using either -m or -F option.\n")
			return 1
		}
		r.printfErr("Aborting commit due to empty commit message.\n")
		return 1
	}
	tree, err := r.storeTree(index)
	if err != nil {
		r.printfErr("error: insufficient permission for adding an object to repository database .git/objects\nerror: Error building trees\n")
		return 128
	}
	text := "tree " + tree + "\n"
	for _, parent := range parents {
		text += "parent " + parent + "\n"
	}
	hash, _ := r.store("commit", []byte(text+"author "+author+"\ncommitter "+committer+"\n\n"+message+"\n"))
	r.keep("COMMIT_EDITMSG", message+"\n")
	commit := r.commitAt(hash)
	if commit == nil {
		return 128
	}
	why := "commit"
	switch {
	case amended != nil:
		why += " (amend)"
	case len(parents) == 0:
		why += " (initial)"
	}
	r.move(hash, why+": "+commit.subject())
	if given(opts, "-q", "--quiet") {
		return 0
	}
	place := cmpOr(r.currentBranch(), "detached HEAD")
	if len(parents) == 0 {
		place += " (root-commit)"
	}
	r.printf("[%s %s] %s\n", place, hash[:7], commit.subject())
	if len(changes) > 0 {
		r.printf("%s", r.stat(changes, true))
		r.modes(changes)
	}
	return 0
}

func (r *gitRepo) modes(changes []gitChange) {
	for _, c := range changes {
		switch {
		case c.kind == 'A':
			r.printf(" create mode %06o %s\n", c.new.mode, quotedPath(c.name, false))
		case c.kind == 'D':
			r.printf(" delete mode %06o %s\n", c.old.mode, quotedPath(c.name, false))
		case c.kind == 'R':
			r.printf(" rename %s => %s (100%%)\n", quotedPath(c.from, false), quotedPath(c.name, false))
		case c.old.mode != c.new.mode:
			r.printf(" mode change %06o => %06o %s\n", c.old.mode, c.new.mode, quotedPath(c.name, false))
		}
	}
}

// contents returns both sides of a change.
func (r *gitRepo) contents(c gitChange) (a, b []byte) {
	get := func(e gitEntry, name string) []byte {
		if e.hash == "" {
			return nil
		}
		if kind, data := r.load(e.hash); kind == "blob" {
			return data
		}
		_, data, _ := r.file(name)
		return data
	}
	return get(c.old, cmpOr(c.from, c.name)), get(c.new, c.name)
}

func gitLines(data []byte) []string {
	lines := strings.SplitAfter(string(data), "\n")
	if lines[len(lines)-1] == "" {
		lines = lines[:len(lines)-1]
	}
	return lines
}

func isBinary(data []byte) bool {
	return strings.IndexByte(string(data[:min(len(data), 8000)]), 0) >= 0
}

// stat is "--stat", or only its last line.
func (r *gitRepo) stat(changes []gitChange, short bool) string {
	type row struct {
		name       string
		plus, less int
		binary     string
	}
	var rows []row
	plus, less, width, most := 0, 0, 0, 0
	for _, c := range changes {
		a, b := r.contents(c)
		item := row{name: quotedPath(c.name, false)}
		if c.from != "" {
			item.name = quotedPath(c.from, false) + " => " + item.name
		}
		if isBinary(a) || isBinary(b) {
			item.binary = fmt.Sprintf("Bin %d -> %d bytes", len(a), len(b))
		} else if c.kind != 'R' {
			for _, e := range edits(gitLines(a), gitLines(b)) {
				item.plus += e.b2 - e.b1
				item.less += e.a2 - e.a1
			}
		}
		plus, less = plus+item.plus, less+item.less
		width, most = max(width, len(item.name)), max(most, item.plus+item.less)
		rows = append(rows, item)
	}
	var b strings.Builder
	width = min(width, 50)
	digits := len(itoa(most))
	if slices.ContainsFunc(rows, func(r row) bool { return r.binary != "" }) {
		digits = max(digits, 3)
	}
	room := max(80-width-digits-6, 10)
	for _, item := range rows {
		if short {
			break
		}
		name := item.name
		if len(name) > width {
			name = "..." + name[len(name)-width+3:]
		}
		if item.binary != "" {
			fmt.Fprintf(&b, " %-*s | %s\n", width, name, item.binary)
			continue
		}
		p, l := item.plus, item.less
		if most > room {
			scale := func(n int) int {
				if n == 0 {
					return 0
				}
				return 1 + n*(room-1)/most
			}
			total := scale(p + l)
			if p < l {
				p = scale(p)
				l = total - p
			} else {
				l = scale(l)
				p = total - l
			}
		}
		marks := ""
		if p+l > 0 {
			marks = " " + strings.Repeat("+", max(p, 0)) + strings.Repeat("-", max(l, 0))
			if r.toTTY(r.out) {
				marks = " \x1b[32m" + strings.Repeat("+", max(p, 0)) + "\x1b[m\x1b[31m" + strings.Repeat("-", max(l, 0)) + "\x1b[m"
			}
		}
		fmt.Fprintf(&b, " %-*s | %*d%s\n", width, name, digits, item.plus+item.less, marks)
	}
	if len(rows) == 0 {
		return ""
	}
	count := func(n int, word, sign string) string {
		if n != 1 {
			word += "s"
		}
		return ", " + itoa(n) + " " + word + sign
	}
	fmt.Fprintf(&b, " %d file%s changed", len(rows), map[bool]string{true: "s"}[len(rows) != 1])
	if plus > 0 || less == 0 {
		b.WriteString(count(plus, "insertion", "(+)"))
	}
	if less > 0 || plus == 0 {
		b.WriteString(count(less, "deletion", "(-)"))
	}
	return b.String() + "\n"
}

// patch prints changes as "git diff" does.
func (r *gitRepo) patch(out io.Writer, changes []gitChange) {
	color := r.toTTY(r.out)
	paint := func(code, text string) string {
		if !color || text == "" {
			return text
		}
		return "\x1b[" + code + "m" + text + "\x1b[m"
	}
	for _, c := range changes {
		old := cmpOr(c.from, c.name)
		a, b := r.contents(c)
		head := []string{"diff --git " + quotedPath("a/"+old, false) + " " + quotedPath("b/"+c.name, false)}
		before, after := c.old.hash, c.new.hash
		from, to := "a/"+old, "b/"+c.name
		switch {
		case c.old.hash == "":
			head = append(head, fmt.Sprintf("new file mode %06o", c.new.mode))
			before, from = strings.Repeat("0", 40), "/dev/null"
		case c.new.hash == "":
			head = append(head, fmt.Sprintf("deleted file mode %06o", c.old.mode))
			after, to = strings.Repeat("0", 40), "/dev/null"
		case c.old.mode != c.new.mode:
			head = append(head, fmt.Sprintf("old mode %06o", c.old.mode), fmt.Sprintf("new mode %06o", c.new.mode))
		}
		if c.from != "" {
			head = append(head, "similarity index 100%", "rename from "+c.from, "rename to "+c.name)
		}
		if before != after {
			line := "index " + before[:7] + ".." + after[:7]
			if c.old.mode == c.new.mode {
				line += fmt.Sprintf(" %06o", c.new.mode)
			}
			head = append(head, line)
		}
		changed := edits(gitLines(a), gitLines(b))
		binary := isBinary(a) || isBinary(b)
		if len(changed) > 0 && !binary {
			tab := func(name string) string {
				if strings.Contains(name, " ") {
					return name + "\t"
				}
				return name
			}
			head = append(head, "--- "+tab(from), "+++ "+tab(to))
		}
		for _, line := range head {
			fmt.Fprintln(out, paint("1", line))
		}
		if binary {
			if before != after {
				fmt.Fprintf(out, "Binary files %s and %s differ\n", from, to)
			}
			continue
		}
		r.hunks(out, gitLines(a), gitLines(b), changed, paint)
	}
}

func (r *gitRepo) hunks(out io.Writer, a, b []string, changes []edit, paint func(code, text string) string) {
	line := func(mark, code, text string) {
		text, ended := strings.CutSuffix(text, "\n")
		fmt.Fprintln(out, paint(code, mark+text))
		if !ended {
			fmt.Fprintln(out, `\ No newline at end of file`)
		}
	}
	for len(changes) > 0 && r.alive() {
		n := 1
		for n < len(changes) && changes[n].a1-changes[n-1].a2 <= 6 {
			n++
		}
		group := changes[:n]
		changes = changes[n:]
		first, last := group[0], group[n-1]
		before, after := min(3, first.a1), min(3, len(a)-last.a2)
		a1, a2, b1, b2 := first.a1-before, last.a2+after, first.b1-before, last.b2+after
		span := func(from, to int) string {
			switch to - from {
			case 0:
				return itoa(from) + ",0"
			case 1:
				return itoa(from + 1)
			}
			return itoa(from+1) + "," + itoa(to-from)
		}
		heading := ""
		for i := a1 - 1; i >= 0; i-- {
			if c := a[i][0]; c == '_' || c == '$' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' {
				heading = " " + strings.TrimRight(a[i][:min(len(a[i]), 80)], " \t\r\n")
				break
			}
		}
		fmt.Fprintln(out, paint("36", "@@ -"+span(a1, a2)+" +"+span(b1, b2)+" @@")+heading)
		at := a1
		for _, e := range group {
			for ; at < e.a1; at++ {
				line(" ", "", a[at])
			}
			for ; at < e.a2; at++ {
				line("-", "31", a[at])
			}
			for _, text := range b[e.b1:e.b2] {
				line("+", "32", text)
			}
		}
		for ; at < a2; at++ {
			line(" ", "", a[at])
		}
	}
}

// showChanges prints changes in the way that the options ask for.
func (r *gitRepo) showChanges(changes []gitChange, opts map[string]string, patch bool) {
	switch {
	case given(opts, "--name-only"):
		for _, c := range changes {
			r.printf("%s\n", quotedPath(c.name, false))
		}
	case given(opts, "--name-status"):
		for _, c := range changes {
			if c.from != "" {
				r.printf("R100\t%s\t%s\n", quotedPath(c.from, false), quotedPath(c.name, false))
				continue
			}
			r.printf("%c\t%s\n", c.kind, quotedPath(c.name, false))
		}
	case given(opts, "--stat"):
		r.printf("%s", r.stat(changes, false))
	case given(opts, "--shortstat"):
		r.printf("%s", r.stat(changes, true))
	case given(opts, "--numstat"):
		for _, c := range changes {
			plus, less := 0, 0
			a, b := r.contents(c)
			for _, e := range edits(gitLines(a), gitLines(b)) {
				plus, less = plus+e.b2-e.b1, less+e.a2-e.a1
			}
			r.printf("%d\t%d\t%s\n", plus, less, quotedPath(c.name, false))
		}
	case patch && !given(opts, "-q", "--quiet", "-s", "--no-patch"):
		r.patch(r.out, changes)
	}
}

// revisions splits arguments into revisions and paths.
func (r *gitRepo) revisions(args []string, paths []string) (revs, specs []string, bad string) {
	for i, arg := range args {
		if a, b, ok := strings.Cut(arg, ".."); ok && r.resolve(cmpOr(a, "HEAD")) != "" && r.resolve(cmpOr(strings.TrimPrefix(b, "."), "HEAD")) != "" {
			revs = append(revs, "^"+r.resolve(cmpOr(a, "HEAD")), r.resolve(cmpOr(strings.TrimPrefix(b, "."), "HEAD")))
			continue
		}
		if hash := r.resolve(strings.TrimPrefix(arg, "^")); hash != "" {
			if arg[0] == '^' {
				hash = "^" + hash
			}
			revs = append(revs, hash)
			continue
		}
		if _, err := r.fs.Stat(r.cred(), r.abs(arg), false); err != nil {
			return nil, nil, arg
		}
		paths = append(slices.Clone(args[i:]), paths...)
		break
	}
	for _, name := range paths {
		if name, ok := r.inside(name); ok {
			specs = append(specs, name)
		}
	}
	return revs, specs, ""
}

func (r *gitRepo) diff(args []string) int {
	opts, rest, paths := gitOptions(args, "-U", "-G", "-S")
	if r.dir == "" || given(opts, "--no-index") {
		if len(rest) != 2 {
			return r.fatal(129, "not a git repository. Use --no-index to compare two paths outside a working tree")
		}
		r.work = r.cwd
		a, dataA, okA := r.file(rest[0])
		b, dataB, okB := r.file(rest[1])
		if !okA || !okB {
			r.printfErr("error: Could not access '%s'\n", map[bool]string{false: rest[0], true: rest[1]}[okA])
			return 1
		}
		if string(dataA) == string(dataB) {
			return 0
		}
		r.patch(r.out, []gitChange{{'M', rest[1], rest[0], a, b}})
		return 1
	}
	revs, specs, bad := r.revisions(rest, paths)
	if bad != "" {
		return r.unknown(bad)
	}
	var a, b gitTree
	index := r.index()
	cached := given(opts, "--cached", "--staged")
	switch {
	case len(revs) > 1:
		a, b = r.treeOf(strings.TrimPrefix(revs[0], "^")), r.treeOf(revs[1])
	case cached && len(revs) == 1:
		a, b = r.treeOf(revs[0]), index
	case cached:
		a, b = r.treeOf(r.head()), index
	case len(revs) == 1:
		a, b = r.treeOf(revs[0]), r.working(index)
	default:
		a, b = index, r.working(index)
	}
	changes := slices.DeleteFunc(compareTrees(a, b, true), func(c gitChange) bool { return !matches(c.name, specs) })
	r.showChanges(changes, opts, true)
	return boolStatus(len(changes) == 0 || !given(opts, "--exit-code", "--quiet"))
}

// decorations names the references that point to each commit.
func (r *gitRepo) decorations(color bool) map[string]string {
	paint := func(code, text string) string {
		if !color {
			return text
		}
		return "\x1b[" + code + "m" + text + "\x1b[m"
	}
	names := map[string][]string{}
	current := r.headRef()
	if head := r.head(); head != "" {
		text := paint("1;36", "HEAD")
		if current != "" {
			text = paint("1;36", "HEAD -> ") + paint("1;32", r.currentBranch())
		}
		names[head] = []string{text}
	}
	for _, group := range []struct{ prefix, name, code string }{{"refs/tags/", "tag: ", "1;33"}, {"refs/remotes/", "", "1;31"}, {"refs/heads/", "", "1;32"}} {
		for _, ref := range r.refs(group.prefix) {
			if ref == current {
				continue
			}
			hash := r.ref(ref)
			if commit := r.commitAt(hash); commit != nil {
				hash = commit.hash
			}
			names[hash] = append(names[hash], paint(group.code, group.name+strings.TrimPrefix(ref, group.prefix)))
		}
	}
	texts := map[string]string{}
	for hash, list := range names {
		texts[hash] = strings.Join(list, ", ")
	}
	return texts
}

const gitTime = "Mon Jan 2 15:04:05 2006 -0700"

func (r *gitRepo) log(args []string) int {
	opts, rest, paths := gitOptions(args, "-n", "--max-count", "--author", "--since", "--until", "--grep", "--format", "--pretty", "-S", "-G", "-L", "--skip")
	revs, specs, bad := r.revisions(rest, paths)
	if bad != "" {
		return r.unknown(bad)
	}
	for name := range opts {
		if strings.HasPrefix(name, "--") && !slices.Contains(logOptions, name) {
			return r.fatal(128, "unrecognized argument: %s", name)
		}
	}
	var from []string
	hidden := map[string]bool{}
	for _, rev := range revs {
		if hash, not := strings.CutPrefix(rev, "^"); not {
			for _, commit := range r.history(hash) {
				hidden[commit.hash] = true
			}
		} else {
			from = append(from, rev)
		}
	}
	if given(opts, "--all", "--branches") {
		for _, ref := range r.refs("refs/") {
			from = append(from, r.ref(ref))
		}
	} else if len(from) == 0 {
		if r.head() == "" {
			return r.fatal(128, "your current branch '%s' does not have any commits yet", r.currentBranch())
		}
		from = []string{r.head()}
	}
	list := slices.DeleteFunc(r.history(from...), func(commit *gitCommit) bool {
		if hidden[commit.hash] || opts["--author"] != "" && !strings.Contains(commit.author, opts["--author"]) || opts["--grep"] != "" && !strings.Contains(commit.message, opts["--grep"]) {
			return true
		}
		return len(specs) > 0 && !slices.ContainsFunc(r.changesOf(commit), func(c gitChange) bool { return matches(c.name, specs) })
	})
	if n, err := strconv.Atoi(cmpOr(opts["-n"], opts["--max-count"])); err == nil && n >= 0 {
		list = list[:min(n, len(list))]
	}
	if given(opts, "--reverse") {
		slices.Reverse(list)
	}
	r.commits(list, opts, given(opts, "-p", "-u", "--patch"), true)
	return 0
}

var logOptions = strings.Fields("--oneline --stat --shortstat --numstat --name-only --name-status --patch --graph --all --branches --format --pretty --decorate --no-decorate --max-count --author --since --until --after --before --grep --skip --reverse --follow --abbrev-commit --no-merges --merges --first-parent --date --color --no-color --tags --remotes --no-patch --topo-order --date-order --cached")

func (r *gitRepo) changesOf(commit *gitCommit) []gitChange {
	parent := gitTree{}
	if len(commit.parents) > 0 {
		parent = r.treeOf(commit.parents[0])
	}
	return compareTrees(parent, r.treeOf(commit.tree), true)
}

// commits prints commits for log and show.
func (r *gitRepo) commits(list []*gitCommit, opts map[string]string, patch, log bool) {
	color := r.toTTY(r.out) && !given(opts, "--no-color")
	decorate := color || given(opts, "--decorate")
	if given(opts, "--no-decorate") {
		decorate = false
	}
	names := r.decorations(color)
	format, custom := opts["--format"], given(opts, "--format", "--pretty")
	if format == "" {
		format = opts["--pretty"]
	}
	oneline := given(opts, "--oneline") || format == "oneline"
	separate := strings.HasPrefix(format, "format:")
	if strings.HasPrefix(format, "tformat:") || separate {
		_, format, _ = strings.Cut(format, ":")
	} else if slices.Contains([]string{"", "oneline", "medium", "short", "full", "fuller", "raw", "reference", "email"}, format) {
		custom = false
	}
	graph := given(opts, "--graph")
	yellow := func(text string) string {
		if !color {
			return text
		}
		return "\x1b[33m" + text + "\x1b[m"
	}
	for i, commit := range list {
		if !r.alive() {
			return
		}
		var b strings.Builder
		id := commit.hash
		if given(opts, "--abbrev-commit") || given(opts, "--oneline") {
			id = id[:7]
		}
		label := ""
		if text := names[commit.hash]; decorate && text != "" {
			label = yellow(" (") + text + yellow(")")
		}
		changes := func() string {
			inner := *r
			inner.call = &call{Shell: r.subshellWith(&b), args: r.args, called: r.called}
			at := b.Len()
			inner.showChanges(r.changesOf(commit), opts, patch)
			return b.String()[at:]
		}
		has := patch || given(opts, "--stat", "--shortstat", "--numstat", "--name-only", "--name-status")
		switch {
		case custom:
			b.WriteString(r.formatted(commit, format, names))
			if !separate || i+1 < len(list) {
				b.WriteString("\n")
			}
			if has {
				b.WriteString("\n")
				changes()
			}
		case oneline:
			b.WriteString(yellow(id) + label + " " + commit.subject() + "\n")
			if has {
				changes()
			}
		default:
			name, mail, at := person(commit.author)
			b.WriteString(yellow("commit "+id) + label + "\n")
			if len(commit.parents) > 1 {
				b.WriteString("Merge:")
				for _, parent := range commit.parents {
					b.WriteString(" " + parent[:7])
				}
				b.WriteString("\n")
			}
			fmt.Fprintf(&b, "Author: %s <%s>\n", name, mail)
			if format != "short" {
				fmt.Fprintf(&b, "Date:   %s\n", at.Format(gitTime))
			}
			b.WriteString("\n")
			for line := range strings.SplitSeq(strings.TrimRight(commit.message, "\n"), "\n") {
				b.WriteString("    " + line + "\n")
			}
			if has && len(commit.parents) < 2 {
				b.WriteString("\n")
				changes()
			}
			if i+1 < len(list) {
				b.WriteString("\n")
			}
		}
		text := b.String()
		if graph {
			lines := strings.SplitAfter(strings.TrimSuffix(text, "\n"), "\n")
			for j := range lines {
				switch {
				case j == 0:
					lines[j] = "* " + lines[j]
				case len(commit.parents) == 0 || i+1 == len(list):
					lines[j] = "  " + lines[j]
				default:
					lines[j] = "| " + lines[j]
				}
			}
			text = strings.Join(lines, "") + "\n"
		}
		io.WriteString(r.out, text)
	}
}

func (sh *Shell) subshellWith(out io.Writer) *Shell {
	c := *sh
	c.out = out
	return &c
}

// formatted fills in the placeholders of --format.
func (r *gitRepo) formatted(commit *gitCommit, format string, names map[string]string) string {
	an, ae, at := person(commit.author)
	cn, ce, ct := person(commit.committer)
	parents := func(n int) string {
		var list []string
		for _, parent := range commit.parents {
			list = append(list, parent[:n])
		}
		return strings.Join(list, " ")
	}
	_, body, _ := strings.Cut(strings.TrimSpace(commit.message), "\n\n")
	plain := names[commit.hash]
	wrapped := ""
	if plain != "" {
		wrapped = " (" + plain + ")"
	}
	if body != "" {
		body += "\n"
	}
	return strings.NewReplacer("%%", "%", "%n", "\n", "%H", commit.hash, "%h", commit.hash[:7], "%T", commit.tree, "%t", commit.tree[:min(7, len(commit.tree))],
		"%P", parents(40), "%p", parents(7), "%an", an, "%ae", ae, "%ad", at.Format(gitTime), "%ar", since(at), "%at", strconv.FormatInt(at.Unix(), 10),
		"%ai", at.Format("2006-01-02 15:04:05 -0700"), "%aI", at.Format(time.RFC3339), "%as", at.Format("2006-01-02"),
		"%cn", cn, "%ce", ce, "%cd", ct.Format(gitTime), "%cr", since(ct), "%ct", strconv.FormatInt(ct.Unix(), 10),
		"%ci", ct.Format("2006-01-02 15:04:05 -0700"), "%cI", ct.Format(time.RFC3339), "%cs", ct.Format("2006-01-02"),
		"%s", commit.subject(), "%b", body, "%B", commit.message, "%d", wrapped, "%D", plain, "%Creset", "", "%Cred", "", "%Cgreen", "", "%Cblue", "").Replace(format)
}

func since(t time.Time) string {
	seconds := int(time.Since(t).Seconds())
	count := func(n int, unit string) string {
		if n != 1 {
			unit += "s"
		}
		return itoa(n) + " " + unit + " ago"
	}
	switch {
	case seconds < 90:
		return count(max(seconds, 0), "second")
	case seconds < 90*60:
		return count((seconds+30)/60, "minute")
	case seconds < 36*3600:
		return count((seconds+1800)/3600, "hour")
	case seconds < 14*86400:
		return count((seconds+43200)/86400, "day")
	case seconds < 70*86400:
		return count((seconds/86400+3)/7, "week")
	case seconds < 365*86400:
		return count((seconds/86400+15)/30, "month")
	}
	return count(seconds/86400/365, "year")
}

func (r *gitRepo) show(args []string) int {
	opts, rest, paths := gitOptions(args, "--format", "--pretty")
	if len(rest) == 0 {
		if rest = []string{"HEAD"}; r.head() == "" {
			return r.fatal(128, "your current branch '%s' does not have any commits yet", r.currentBranch())
		}
	}
	_ = paths
	for _, rev := range rest {
		hash := r.resolve(rev)
		if hash == "" {
			if base, file, ok := strings.Cut(rev, ":"); ok && r.resolve(base) != "" {
				return r.fatal(128, "path '%s' does not exist in '%s'", file, base)
			}
			return r.unknown(rev)
		}
		kind, data := r.load(hash)
		switch kind {
		case "tag":
			head, message, _ := strings.Cut(string(data), "\n\n")
			name, who := "", ""
			for line := range strings.SplitSeq(head, "\n") {
				if v, ok := strings.CutPrefix(line, "tag "); ok {
					name = v
				}
				if v, ok := strings.CutPrefix(line, "tagger "); ok {
					who = v
				}
			}
			n, mail, at := person(who)
			r.printf("tag %s\nTagger: %s <%s>\nDate:   %s\n\n%s\n", name, n, mail, at.Format(gitTime), message)
			fallthrough
		case "commit":
			r.commits([]*gitCommit{r.commitAt(hash)}, opts, !given(opts, "--stat", "-s", "--no-patch", "--name-only", "--name-status"), false)
		case "tree":
			r.printf("tree %s\n\n", rev)
			seen := map[string]bool{}
			for _, name := range slices.Sorted(maps.Keys(r.treeOf(hash))) {
				if dir, _, nested := strings.Cut(name, "/"); nested {
					name = dir + "/"
				}
				if !seen[name] {
					r.printf("%s\n", name)
				}
				seen[name] = true
			}
		default:
			r.out.Write(data)
		}
	}
	return 0
}

func (r *gitRepo) branch(args []string) int {
	opts, rest, _ := gitOptions(args, "-u", "--set-upstream-to")
	current := r.currentBranch()
	switch {
	case given(opts, "-d", "-D", "--delete"):
		status := 0
		for _, name := range rest {
			hash := r.ref("refs/heads/" + name)
			switch {
			case hash == "":
				r.printfErr("error: branch '%s' not found\n", name)
				status = 1
			case name == current:
				r.printfErr("error: cannot delete branch '%s' used by worktree at '%s'\n", name, r.work)
				status = 1
			case !given(opts, "-D") && !slices.ContainsFunc(r.history(r.head()), func(c *gitCommit) bool { return c.hash == hash }):
				r.printfErr("error: the branch '%s' is not fully merged.\nIf you are sure you want to delete it, run 'git branch -D %s'\n", name, name)
				status = 1
			default:
				r.fs.Remove(r.cred(), r.dir+"/refs/heads/"+name, false, false)
				r.fs.Remove(r.cred(), r.dir+"/logs/refs/heads/"+name, false, false)
				r.printf("Deleted branch %s (was %s).\n", name, hash[:7])
			}
		}
		return status
	case given(opts, "-m", "-M", "--move"):
		if len(rest) == 0 {
			return r.fatal(128, "branch name required")
		}
		from, to := current, rest[len(rest)-1]
		if len(rest) > 1 {
			from = rest[0]
		}
		if hash := r.ref("refs/heads/" + from); hash != "" {
			r.keep("refs/heads/"+to, hash+"\n")
			r.fs.Remove(r.cred(), r.dir+"/refs/heads/"+from, false, false)
		} else if from != current || r.head() != "" {
			return r.fatal(128, "No branch named '%s'.", from)
		}
		if from == current {
			r.keep("HEAD", "ref: refs/heads/"+to+"\n")
		}
		return 0
	case given(opts, "--show-current"):
		r.printf("%s\n", current)
		return 0
	case given(opts, "-u", "--set-upstream-to"):
		remote, name, _ := strings.Cut(cmpOr(opts["-u"], opts["--set-upstream-to"]), "/")
		r.setSetting(r.configFile(false), "branch."+current+".remote", remote, false)
		r.setSetting(r.configFile(false), "branch."+current+".merge", "refs/heads/"+name, false)
		r.printf("branch '%s' set up to track '%s/%s'.\n", current, remote, name)
		return 0
	case len(rest) > 0 && !given(opts, "-l", "--list", "--contains", "--merged"):
		at := "HEAD"
		if len(rest) > 1 {
			at = rest[1]
		}
		hash := r.resolve(at)
		if hash == "" {
			return r.fatal(128, "not a valid object name: '%s'", map[bool]string{true: at, false: current}[len(rest) > 1])
		}
		if r.ref("refs/heads/"+rest[0]) != "" && !given(opts, "-f", "--force") {
			return r.fatal(128, "a branch named '%s' already exists", rest[0])
		}
		r.keep("refs/heads/"+rest[0], hash+"\n")
		r.note("refs/heads/"+rest[0], "", hash, "branch: Created from "+at)
		return 0
	}
	color := r.toTTY(r.out)
	type row struct{ name, ref string }
	var rows []row
	if !given(opts, "-r", "--remotes") {
		if current == "" && r.head() != "" {
			rows = append(rows, row{"(HEAD detached at " + r.head()[:7] + ")", "HEAD"})
		}
		for _, ref := range r.refs("refs/heads/") {
			rows = append(rows, row{strings.TrimPrefix(ref, "refs/heads/"), ref})
		}
	}
	if given(opts, "-r", "--remotes", "-a", "--all") {
		for _, ref := range r.refs("refs/remotes/") {
			name := ref[len("refs/"):]
			if given(opts, "-r", "--remotes") {
				name = ref[len("refs/remotes/"):]
			}
			rows = append(rows, row{name, ref})
		}
	}
	width := 0
	for _, row := range rows {
		width = max(width, len(row.name))
	}
	for _, row := range rows {
		mark, name := "  ", row.name
		if row.ref == r.headRef() || row.ref == "HEAD" {
			if mark = "* "; color {
				name = "\x1b[32m" + name + "\x1b[m"
			}
		} else if color && strings.HasPrefix(row.ref, "refs/remotes/") {
			name = "\x1b[31m" + name + "\x1b[m"
		}
		if target, ok := strings.CutPrefix(strings.TrimSpace(r.text(row.ref)), "ref: refs/remotes/"); ok {
			r.printf("%s%s -> %s\n", mark, name, target)
			continue
		}
		if commit := r.commitAt(r.ref(row.ref)); given(opts, "-v", "--verbose") && commit != nil {
			r.printf("%s%s%s %s %s\n", mark, name, strings.Repeat(" ", width-len(row.name)), commit.hash[:7], commit.subject())
			continue
		}
		r.printf("%s%s\n", mark, name)
	}
	return 0
}

// moveTree changes the working tree and index to those of a commit, keeping
// local changes if they do not collide.
func (r *gitRepo) moveTree(to string, force bool) (kept []gitChange, collisions []string) {
	index, from, target := r.index(), r.treeOf(r.head()), r.treeOf(to)
	now := r.working(index)
	for _, c := range compareTrees(from, target, false) {
		if e, ok := now[c.name]; !force && (index[c.name].hash != c.old.hash || ok && e.hash != c.old.hash) {
			collisions = append(collisions, c.name)
		}
	}
	if len(collisions) > 0 {
		return nil, collisions
	}
	if force {
		for name := range index {
			if _, ok := target[name]; !ok {
				r.unplace(name)
			}
		}
		for name, e := range target {
			if old, ok := now[name]; ok && old.hash == e.hash && old.mode == e.mode {
				target[name] = old
				continue
			}
			target[name] = r.place(name, e)
		}
		r.saveIndex(target)
		return nil, nil
	}
	for _, c := range compareTrees(from, target, false) {
		if c.kind == 'D' {
			delete(index, c.name)
			r.unplace(c.name)
		} else {
			index[c.name] = r.place(c.name, c.new)
		}
	}
	r.saveIndex(index)
	return compareTrees(target, r.working(index), false), nil
}

func (r *gitRepo) goTo(name, hash string, detach, force bool) int {
	kept, collisions := r.moveTree(hash, force)
	if len(collisions) > 0 {
		r.printfErr("error: Your local changes to the following files would be overwritten by checkout:\n\t%s\nPlease commit your changes or stash them before you switch branches.\nAborting\n", strings.Join(collisions, "\n\t"))
		return 1
	}
	from, old := cmpOr(r.currentBranch(), r.head()), r.head()
	previous := r.commitAt(old)
	if !detach && name == r.currentBranch() {
		for _, c := range kept {
			r.printf("%c\t%s\n", c.kind, c.name)
		}
		r.printfErr("Already on '%s'\n", name)
		r.printf("%s", r.trackingText())
		return 0
	}
	wasDetached := r.currentBranch() == ""
	if detach {
		r.keep("HEAD", hash+"\n")
	} else {
		r.keep("HEAD", "ref: refs/heads/"+name+"\n")
	}
	r.note("HEAD", old, hash, "checkout: moving from "+from+" to "+name)
	for _, c := range kept {
		r.printf("%c\t%s\n", c.kind, c.name)
	}
	if wasDetached && previous != nil && old != hash {
		r.printfErr("Previous HEAD position was %s %s\n", old[:7], previous.subject())
	}
	if !detach {
		r.printfErr("Switched to branch '%s'\n", name)
		r.printf("%s", r.trackingText())
		return 0
	}
	if !wasDetached {
		r.printfErr("Note: switching to '%s'.\n\nYou are in 'detached HEAD' state. You can look around, make experimental\nchanges and commit them, and you can discard any commits you make in this\nstate without impacting any branches by switching back to a branch.\n\nIf you want to create a new branch to retain commits you create, you may\ndo so (now or later) by using -c with the switch command. Example:\n\n  git switch -c <new-branch-name>\n\nOr undo this operation with:\n\n  git switch -\n\nTurn off this advice by setting config variable advice.detachedHead to false\n\n", name)
	}
	r.printfErr("HEAD is now at %s %s\n", hash[:7], r.commitAt(hash).subject())
	return 0
}

func (r *gitRepo) newBranch(name, at string, reset bool) int {
	if r.ref("refs/heads/"+name) != "" && !reset {
		return r.fatal(128, "a branch named '%s' already exists", name)
	}
	hash := r.resolve(cmpOr(at, "HEAD"))
	if hash == "" && at != "" {
		return r.fatal(128, "'%s' is not a commit and a branch '%s' cannot be created from it", at, name)
	}
	if hash != "" {
		if at != "" {
			if _, collisions := r.moveTree(hash, false); len(collisions) > 0 {
				return r.goTo(name, hash, false, false)
			}
		}
		r.keep("refs/heads/"+name, hash+"\n")
		r.note("refs/heads/"+name, "", hash, "branch: Created from "+cmpOr(at, "HEAD"))
		r.note("HEAD", r.head(), hash, "checkout: moving from "+cmpOr(r.currentBranch(), r.head())+" to "+name)
	}
	r.keep("HEAD", "ref: refs/heads/"+name+"\n")
	r.printfErr("Switched to a new branch '%s'\n", name)
	return 0
}

// previousBranch is what "-" means.
func (r *gitRepo) previousBranch() string {
	lines := strings.Split(strings.TrimSpace(r.text("logs/HEAD")), "\n")
	for _, line := range slices.Backward(lines) {
		if _, rest, ok := strings.Cut(line, "\tcheckout: moving from "); ok {
			from, _, _ := strings.Cut(rest, " to ")
			return from
		}
	}
	return "@{-1}"
}

func (r *gitRepo) checkout(args []string) int {
	opts, rest, paths := gitOptions(args, "-b", "-B", "--orphan")
	if slices.Contains(args, "-") {
		if rest = slices.DeleteFunc(rest, func(s string) bool { return s == "-" }); len(rest) == 0 {
			rest = []string{r.previousBranch()}
		}
	}
	if name := cmpOr(opts["-b"], opts["-B"]); name != "" {
		return r.newBranch(name, cmpOr(strings.Join(rest, ""), ""), given(opts, "-B"))
	}
	from := ""
	if len(rest) > 0 {
		name := rest[0]
		hash := r.ref("refs/heads/" + name)
		switch {
		case hash != "" && len(rest) == 1 && len(paths) == 0:
			return r.goTo(name, hash, given(opts, "--detach"), given(opts, "-f", "--force"))
		case r.resolve(name) != "" && len(rest) == 1 && len(paths) == 0:
			return r.goTo(name, r.commitAt(r.resolve(name)).hash, true, given(opts, "-f", "--force"))
		case len(rest) == 1 && len(paths) == 0 && r.ref("refs/remotes/origin/"+name) != "":
			return r.follow(name)
		case r.resolve(name) != "":
			from, rest = r.resolve(name), rest[1:]
		}
	}
	paths = append(rest, paths...)
	if len(paths) == 0 {
		return 0
	}
	n, status := r.bringBack(paths, from, false)
	if status == 0 && !slices.Contains(args, "--") {
		source := "the index"
		if from != "" {
			source = r.commitAt(from).hash[:7]
		}
		r.printfErr("Updated %d path%s from %s\n", n, map[bool]string{true: "s"}[n != 1], source)
	}
	return status
}

// follow makes a branch for one of the remote's.
func (r *gitRepo) follow(name string) int {
	hash := r.ref("refs/remotes/origin/" + name)
	if _, collisions := r.moveTree(hash, false); len(collisions) > 0 {
		return r.goTo(name, hash, false, false)
	}
	r.keep("refs/heads/"+name, hash+"\n")
	r.setSetting(r.configFile(false), "branch."+name+".remote", "origin", false)
	r.setSetting(r.configFile(false), "branch."+name+".merge", "refs/heads/"+name, false)
	r.note("HEAD", r.head(), hash, "checkout: moving from "+cmpOr(r.currentBranch(), r.head())+" to "+name)
	r.keep("HEAD", "ref: refs/heads/"+name+"\n")
	r.printfErr("Switched to a new branch '%s'\n", name)
	r.printf("branch '%s' set up to track 'origin/%s'.\n", name, name)
	return 0
}

func (r *gitRepo) switchBranch(args []string) int {
	opts, rest, _ := gitOptions(args, "-c", "-C", "--create", "--orphan")
	if name := cmpOr(cmpOr(opts["-c"], opts["-C"]), opts["--create"]); name != "" {
		return r.newBranch(name, strings.Join(rest, ""), given(opts, "-C"))
	}
	if len(rest) == 0 {
		return r.fatal(128, "missing branch or commit argument")
	}
	name := rest[0]
	if name == "-" {
		name = r.previousBranch()
	}
	if hash := r.ref("refs/heads/" + name); hash != "" {
		return r.goTo(name, hash, false, given(opts, "-f", "--force", "--discard-changes"))
	}
	if r.ref("refs/remotes/origin/"+name) != "" {
		return r.follow(name)
	}
	if hash := r.resolve(name); hash != "" {
		if given(opts, "-d", "--detach") {
			return r.goTo(name, hash, true, false)
		}
		r.printfErr("fatal: a branch is expected, got commit '%s'\nhint: If you want to detach HEAD at the commit, try again with the --detach option.\n", name)
		return 128
	}
	return r.fatal(128, "invalid reference: %s", name)
}

// bringBack restores files from the index or a commit.
func (r *gitRepo) bringBack(paths []string, from string, staged bool) (n, status int) {
	index := r.index()
	source := index
	if from != "" || staged {
		source = r.treeOf(cmpOr(from, r.head()))
	}
	var specs []string
	for _, arg := range paths {
		spec, _ := r.inside(arg)
		found := false
		for name := range source {
			found = found || matches(name, []string{spec})
		}
		for name := range index {
			found = found || matches(name, []string{spec})
		}
		if !found {
			r.printfErr("error: pathspec '%s' did not match any file(s) known to git\n", arg)
			return 0, 1
		}
		specs = append(specs, spec)
	}
	for name, e := range source {
		if !matches(name, specs) {
			continue
		}
		if staged {
			if now, _, ok := r.file(name); ok && now.hash == e.hash {
				e = now
			}
			index[name] = e
			n++
			continue
		}
		if now, _, ok := r.file(name); !ok || now.hash != e.hash || now.mode != e.mode {
			index[name] = r.place(name, e)
			n++
		}
	}
	if staged {
		for name := range index {
			if _, ok := source[name]; !ok && matches(name, specs) {
				delete(index, name)
			}
		}
	}
	r.saveIndex(index)
	return n, 0
}

func (r *gitRepo) restore(args []string) int {
	opts, rest, paths := gitOptions(args, "-s", "--source")
	paths = append(rest, paths...)
	if len(paths) == 0 {
		return r.fatal(128, "you must specify path(s) to restore")
	}
	from := ""
	if source := cmpOr(opts["-s"], opts["--source"]); source != "" {
		if from = r.resolve(source); from == "" {
			return r.fatal(128, "could not resolve %s", source)
		}
	}
	staged := given(opts, "-S", "--staged")
	if _, status := r.bringBack(paths, from, staged); status != 0 || !staged || !given(opts, "-W", "--worktree") {
		return status
	}
	_, status := r.bringBack(paths, "", false)
	return status
}

func (r *gitRepo) reset(args []string) int {
	opts, rest, paths := gitOptions(args)
	to := r.head()
	if len(rest) > 0 {
		if hash := r.resolve(rest[0]); hash != "" {
			to, rest = hash, rest[1:]
		} else if _, err := r.fs.Stat(r.cred(), r.abs(rest[0]), false); err != nil {
			return r.unknown(rest[0])
		}
	}
	quiet := given(opts, "-q", "--quiet")
	unstaged := func() {
		index := r.index()
		if changes := compareTrees(index, r.working(index), false); len(changes) > 0 && !quiet {
			r.printf("Unstaged changes after reset:\n")
			for _, c := range changes {
				r.printf("%c\t%s\n", c.kind, c.name)
			}
		}
	}
	if paths = append(rest, paths...); len(paths) > 0 {
		_, status := r.bringBack(paths, to, true)
		unstaged()
		return status
	}
	old := r.head()
	hard, soft := given(opts, "--hard"), given(opts, "--soft")
	if to == "" {
		if hard {
			for name := range r.index() {
				r.unplace(name)
			}
		}
		r.saveIndex(gitTree{})
		return 0
	}
	if hard {
		r.moveTree(to, true)
	} else if !soft {
		files := r.treeOf(to)
		for name, e := range files {
			if now, _, ok := r.file(name); ok && now.hash == e.hash {
				files[name] = now
			}
		}
		r.saveIndex(files)
	}
	r.keep("ORIG_HEAD", old+"\n")
	r.move(to, "reset: moving to "+cmpOr(strings.Join(slices.DeleteFunc(slices.Clone(args), func(a string) bool { return strings.HasPrefix(a, "-") }), " "), "HEAD"))
	if commit := r.commitAt(to); hard && !quiet && commit != nil {
		r.printf("HEAD is now at %s %s\n", to[:7], commit.subject())
	} else if !soft {
		unstaged()
	}
	return 0
}

func (r *gitRepo) tag(args []string) int {
	opts, rest, _ := gitOptions(args, "-m", "--message", "-F")
	if given(opts, "-d", "--delete") {
		status := 0
		for _, name := range rest {
			hash := r.ref("refs/tags/" + name)
			if hash == "" {
				r.printfErr("error: tag '%s' not found.\n", name)
				status = 1
				continue
			}
			r.fs.Remove(r.cred(), r.dir+"/refs/tags/"+name, false, false)
			r.printf("Deleted tag '%s' (was %s)\n", name, hash[:7])
		}
		return status
	}
	if len(rest) == 0 || given(opts, "-l", "--list") {
		for _, ref := range r.refs("refs/tags/") {
			r.printf("%s\n", strings.TrimPrefix(ref, "refs/tags/"))
		}
		return 0
	}
	at := "HEAD"
	if len(rest) > 1 {
		at = rest[1]
	}
	hash := r.resolve(at)
	if hash == "" {
		return r.fatal(128, "Failed to resolve '%s' as a valid ref.", at)
	}
	if r.ref("refs/tags/"+rest[0]) != "" && !given(opts, "-f", "--force") {
		return r.fatal(128, "tag '%s' already exists", rest[0])
	}
	if message := cmpOr(opts["-m"], opts["--message"]); message != "" || given(opts, "-a") {
		who, ok := r.identity("COMMITTER")
		if !ok {
			r.printfErr(noIdentity, "Committer", r.user.Name, r.hostname())
			return 128
		}
		if message == "" {
			r.printfErr("error: Terminal is dumb, but EDITOR unset\nPlease supply the message using either -m or -F option.\n")
			return 1
		}
		hash, _ = r.store("tag", []byte("object "+hash+"\ntype commit\ntag "+rest[0]+"\ntagger "+who+"\n\n"+message+"\n"))
	}
	r.keep("refs/tags/"+rest[0], hash+"\n")
	return 0
}

func (r *gitRepo) remotes() []string {
	var names []string
	for _, pair := range r.configured(r.configFile(false)) {
		if name, ok := strings.CutPrefix(pair[0], "remote."); ok && strings.HasSuffix(name, ".url") {
			names = append(names, strings.TrimSuffix(name, ".url"))
		}
	}
	return names
}

func (r *gitRepo) remote(args []string) int {
	opts, rest, _ := gitOptions(args)
	if len(rest) == 0 {
		names := r.remotes()
		slices.Sort(names)
		for _, name := range names {
			if url, _ := r.setting("remote." + name + ".url"); given(opts, "-v", "--verbose") {
				r.printf("%s\t%s (fetch)\n%s\t%s (push)\n", name, url, name, url)
			} else {
				r.printf("%s\n", name)
			}
		}
		return 0
	}
	config := r.configFile(false)
	name := ""
	if len(rest) > 1 {
		name = rest[1]
	}
	url, exists := r.setting("remote." + name + ".url")
	switch command := rest[0]; {
	case command == "add" && len(rest) < 3:
		r.printfErr("usage: git remote add [<options>] <name> <url>\n\n    -f, --[no-]fetch      fetch the remote branches\n    --[no-]tags           import all tags and associated objects when fetching\n                          or do not fetch any tag at all (--no-tags)\n    -t, --[no-]track <branch>\n                          branch(es) to track\n    -m, --[no-]master <branch>\n                          master branch\n    --[no-]mirror[=(push|fetch)]\n                          set up remote as a mirror to push to or fetch from\n\n")
		return 129
	case command == "add" && exists:
		r.printfErr("error: remote %s already exists.\n", name)
		return 3
	case command == "add":
		r.setSetting(config, "remote."+name+".url", rest[2], false)
		r.setSetting(config, "remote."+name+".fetch", "+refs/heads/*:refs/remotes/"+name+"/*", false)
	case !exists:
		r.printfErr("error: No such remote%s '%s'\n", map[bool]string{true: ":"}[command == "remove" || command == "rm"], name)
		return 2
	case command == "remove" || command == "rm":
		text := r.text("config")
		text = regexp.MustCompile(`(?m)^\[remote "`+regexp.QuoteMeta(name)+`"\]\n(?:[ \t].*\n)*`).ReplaceAllLiteralString(text, "")
		r.keep("config", text)
	case command == "set-url" && len(rest) > 2:
		r.setSetting(config, "remote."+name+".url", rest[2], false)
	case command == "get-url":
		r.printf("%s\n", url)
	case command == "show":
		r.printf("* remote %s\n  Fetch URL: %s\n  Push  URL: %s\n", name, url, url)
	}
	return 0
}

func (r *gitRepo) config(args []string) int {
	opts, rest, _ := gitOptions(args, "-f", "--file")
	global := given(opts, "--global")
	if !global && r.dir == "" && !given(opts, "--system", "-l", "--list") && len(rest) > 1 {
		return r.fatal(128, "not in a git directory")
	}
	file := r.configFile(global)
	if name := cmpOr(opts["-f"], opts["--file"]); name != "" {
		file = r.abs(name)
	}
	list := r.allSettings()
	if global || opts["-f"] != "" || given(opts, "--local") {
		list = r.configured(file)
	}
	if given(opts, "-l", "--list") {
		if _, err := r.fs.Stat(r.cred(), file, true); err != nil && global {
			return r.fatal(128, "unable to read config file '%s': %s", file, err)
		}
		for _, pair := range list {
			r.printf("%s=%s\n", pair[0], pair[1])
		}
		return 0
	}
	if len(rest) == 0 {
		if given(opts, "-e", "--edit") {
			return 0
		}
		r.printfErr("usage: git config [<options>]\n")
		return 129
	}
	key := rest[0]
	at := strings.LastIndexByte(key, '.')
	if at <= 0 {
		r.printfErr("error: key does not contain a section: %s\n", key)
		return 1
	}
	lower := key[:at] + "." + strings.ToLower(key[at+1:])
	if first, others, ok := strings.Cut(lower, "."); ok {
		lower = strings.ToLower(first) + "." + others
	}
	switch {
	case given(opts, "--unset", "--unset-all"):
		if !r.setSetting(file, key, "", true) {
			return 5
		}
	case len(rest) > 1:
		r.setSetting(file, key, rest[1], false)
	default:
		value, found := "", false
		for _, pair := range list {
			if pair[0] == lower {
				if value, found = pair[1], true; given(opts, "--get-all") {
					r.printf("%s\n", value)
				}
			}
		}
		if !found {
			return 1
		}
		if !given(opts, "--get-all") {
			r.printf("%s\n", value)
		}
	}
	return 0
}

func (r *gitRepo) revParse(args []string) int {
	short, symbolic, verify := false, false, false
	for _, arg := range args {
		switch {
		case arg == "--show-toplevel":
			r.printf("%s\n", r.work)
		case arg == "--git-dir" || arg == "--git-common-dir":
			if r.work == r.cwd {
				r.printf(".git\n")
			} else {
				r.printf("%s\n", r.dir)
			}
		case arg == "--absolute-git-dir":
			r.printf("%s\n", r.dir)
		case arg == "--is-inside-work-tree":
			r.printf("true\n")
		case arg == "--is-inside-git-dir" || arg == "--is-bare-repository" || arg == "--is-shallow-repository":
			r.printf("false\n")
		case arg == "--show-prefix":
			if here, ok := r.inside("."); ok && here != "." {
				r.printf("%s/\n", here)
			} else {
				r.printf("\n")
			}
		case strings.HasPrefix(arg, "--short"):
			short = true
		case arg == "--abbrev-ref":
			symbolic = true
		case arg == "--verify" || arg == "-q" || arg == "--quiet":
			verify = true
		case strings.HasPrefix(arg, "-"):
			r.printf("%s\n", arg)
		default:
			hash := r.resolve(arg)
			if hash == "" {
				if verify {
					return r.fatal(128, "Needed a single revision")
				}
				r.printf("%s\n", arg)
				return r.unknown(arg)
			}
			if symbolic {
				if arg == "HEAD" {
					arg = cmpOr(r.currentBranch(), "HEAD")
				}
				hash = arg
			} else if short {
				hash = hash[:7]
			}
			r.printf("%s\n", hash)
		}
	}
	return 0
}

func (r *gitRepo) lsFiles(args []string) int {
	opts, _, _ := gitOptions(args)
	index := r.index()
	if given(opts, "-o", "--others") {
		for _, name := range r.untracked(index, true) {
			r.printf("%s\n", quotedPath(r.shown(name), false))
		}
		return 0
	}
	here, _ := r.inside(".")
	for _, name := range slices.Sorted(maps.Keys(index)) {
		e := index[name]
		if !below(name, cmpOr(here, ".")) {
			continue
		}
		if given(opts, "-s", "--stage") {
			r.printf("%06o %s 0\t", e.mode, e.hash)
		}
		r.printf("%s\n", quotedPath(r.shown(name), false))
	}
	return 0
}

func (r *gitRepo) catFile(args []string) int {
	opts, rest, _ := gitOptions(args)
	if len(rest) == 0 {
		r.printfErr("fatal: only two arguments allowed in <type> <object> mode, not %d\n", len(rest))
		return 129
	}
	name := rest[len(rest)-1]
	hash := r.resolve(name)
	if hash == "" {
		return r.fatal(128, "Not a valid object name %s", name)
	}
	kind, data := r.load(hash)
	switch {
	case given(opts, "-t"):
		r.printf("%s\n", kind)
	case given(opts, "-s"):
		r.printf("%d\n", len(data))
	case given(opts, "-e"):
	case kind == "tree" && given(opts, "-p"):
		for len(data) > 0 {
			head, rest, ok := strings.Cut(string(data), "\x00")
			if !ok || len(rest) < 20 {
				break
			}
			mode, file, _ := strings.Cut(head, " ")
			kind := "blob"
			if mode == "40000" {
				kind, mode = "tree", "040000"
			}
			r.printf("%s %s %x\t%s\n", mode, kind, rest[:20], quotedPath(file, false))
			data = []byte(rest[20:])
		}
	default:
		r.out.Write(data)
	}
	return 0
}

func (r *gitRepo) hashObject(args []string) int {
	opts, rest, _ := gitOptions(args, "-t")
	if given(opts, "--stdin") {
		rest = append(rest, "/dev/stdin")
	}
	for _, name := range rest {
		text, err := r.readFile(name)
		if err != nil {
			return r.fatal(128, "could not open '%s' for reading: %s", name, err)
		}
		hash := gitHash("blob", []byte(text))
		if given(opts, "-w") {
			r.store("blob", []byte(text))
		}
		r.printf("%s\n", hash)
	}
	return 0
}

func (r *gitRepo) reflog([]string) int {
	lines := strings.Split(strings.TrimSpace(r.text("logs/HEAD")), "\n")
	slices.Reverse(lines)
	for i, line := range lines {
		head, why, ok := strings.Cut(line, "\t")
		words := strings.Fields(head)
		if ok && len(words) > 1 {
			r.printf("%s HEAD@{%d}: %s\n", words[1][:7], i, why)
		}
	}
	return 0
}

func (r *gitRepo) stash(args []string) int {
	command := "push"
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		command = args[0]
	}
	entries := strings.Split(strings.TrimSpace(r.text("logs/refs/stash")), "\n")
	if entries[0] == "" {
		entries = nil
	}
	name := func(i int) string { return fmt.Sprintf("stash@{%d}", i) }
	switch command {
	case "list":
		for i, line := range slices.Backward(entries) {
			_, why, _ := strings.Cut(line, "\t")
			r.printf("%s: %s\n", name(len(entries)-1-i), why)
		}
	case "push", "save":
		index, head := r.index(), r.head()
		if head == "" {
			r.printfErr("You do not have the initial commit yet\n")
			return 1
		}
		now := r.working(index)
		if len(compareTrees(r.treeOf(head), index, false)) == 0 && len(compareTrees(index, now, false)) == 0 {
			r.printf("No local changes to save\n")
			return 0
		}
		for name := range now {
			_, data, _ := r.file(name)
			r.store("blob", data)
		}
		who, ok := r.identity("COMMITTER")
		if !ok {
			r.printfErr(noIdentity, "Committer", r.user.Name, r.hostname())
			return 128
		}
		tree, _ := r.storeTree(now)
		why := "WIP on " + cmpOr(r.currentBranch(), "(no branch)") + ": " + head[:7] + " " + r.commitAt(head).subject()
		hash, _ := r.store("commit", []byte("tree "+tree+"\nparent "+head+"\nauthor "+who+"\ncommitter "+who+"\n\n"+why+"\n"))
		old := r.ref("refs/stash")
		r.keep("refs/stash", hash+"\n")
		r.note("refs/stash", old, hash, why)
		r.moveTree(head, true)
		r.printf("Saved working directory and index state %s\n", why)
	case "pop", "apply", "drop", "show", "clear":
		if command == "clear" {
			r.fs.Remove(r.cred(), r.dir+"/refs/stash", false, false)
			r.fs.Remove(r.cred(), r.dir+"/logs/refs/stash", false, false)
			return 0
		}
		if len(entries) == 0 {
			r.printfErr("No stash entries found.\n")
			return 1
		}
		last := entries[len(entries)-1]
		hash := strings.Fields(last)[1]
		commit := r.commitAt(hash)
		if commit == nil {
			return 1
		}
		changes := r.changesOf(commit)
		if command == "show" {
			r.printf("%s", r.stat(changes, false))
			return 0
		}
		if command != "drop" {
			for _, c := range changes {
				if c.kind == 'D' {
					r.unplace(c.name)
				} else {
					r.place(c.name, c.new)
				}
			}
			r.showStatus(false, false, false, false, nil)
		}
		if command != "apply" {
			entries = entries[:len(entries)-1]
			if len(entries) == 0 {
				r.fs.Remove(r.cred(), r.dir+"/refs/stash", false, false)
				r.fs.Remove(r.cred(), r.dir+"/logs/refs/stash", false, false)
			} else {
				r.keep("refs/stash", strings.Fields(entries[len(entries)-1])[1]+"\n")
				r.keep("logs/refs/stash", strings.Join(entries, "\n")+"\n")
			}
			r.printf("Dropped %s (%s)\n", "refs/stash@{0}", hash)
		}
	default:
		r.printfErr("fatal: subcommand wasn't specified; 'push' can't be assumed due to unexpected token '%s'\n", command)
		return 128
	}
	return 0
}

func (r *gitRepo) rm(args []string) int {
	opts, rest, paths := gitOptions(args)
	rest = append(rest, paths...)
	if len(rest) == 0 {
		return r.fatal(128, "No pathspec was given. Which files should I remove?")
	}
	index, head := r.index(), r.treeOf(r.head())
	var names []string
	for _, arg := range rest {
		spec, _ := r.inside(arg)
		found := false
		for _, name := range slices.Sorted(maps.Keys(index)) {
			if matches(name, []string{spec}) {
				if found = true; name != spec && !given(opts, "-r") && !strings.ContainsAny(spec, "*?[") {
					return r.fatal(128, "not removing '%s' recursively without -r", arg)
				}
				names = append(names, name)
			}
		}
		if !found && !given(opts, "--ignore-unmatch") {
			return r.fatal(128, "pathspec '%s' did not match any files", arg)
		}
	}
	cached := given(opts, "--cached")
	for _, name := range names {
		now, _, ok := r.file(name)
		if given(opts, "-f", "--force") || cached {
			break
		}
		if index[name].hash != head[name].hash {
			r.printfErr("error: the following file has changes staged in the index:\n    %s\n(use --cached to keep the file, or -f to force removal)\n", name)
			return 1
		}
		if ok && now.hash != index[name].hash {
			r.printfErr("error: the following file has local modifications:\n    %s\n(use --cached to keep the file, or -f to force removal)\n", name)
			return 1
		}
	}
	for _, name := range names {
		if delete(index, name); !cached {
			r.unplace(name)
		}
		if !given(opts, "-q", "--quiet") {
			r.printf("rm '%s'\n", name)
		}
	}
	r.saveIndex(index)
	return 0
}

func (r *gitRepo) mv(args []string) int {
	_, rest, paths := gitOptions(args)
	rest = append(rest, paths...)
	if len(rest) < 2 {
		r.printfErr("usage: git mv [<options>] <source>... <destination>\n\n    -v, --[no-]verbose    be verbose\n    -n, --[no-]dry-run    dry run\n    -f, --[no-]force      force move/rename even if target exists\n    -k                    skip move/rename errors\n    --[no-]sparse         allow updating entries outside of the sparse-checkout cone\n\n")
		return 129
	}
	index := r.index()
	target := rest[len(rest)-1]
	into := r.isDir(r.abs(target))
	for _, arg := range rest[:len(rest)-1] {
		from, _ := r.inside(arg)
		to, _ := r.inside(target)
		if into {
			to = path.Join(to, path.Base(from))
		}
		var names []string
		for name := range index {
			if below(name, from) {
				names = append(names, name)
			}
		}
		if len(names) == 0 {
			why := "bad source"
			if _, err := r.fs.Stat(r.cred(), r.work+"/"+from, false); err == nil {
				why = "not under version control"
			}
			return r.fatal(128, "%s, source=%s, destination=%s", why, from, to)
		}
		if _, err := r.fs.Stat(r.cred(), r.work+"/"+to, false); err == nil {
			return r.fatal(128, "destination exists, source=%s, destination=%s", from, to)
		}
		if err := r.fs.Rename(r.cred(), r.work+"/"+from, r.work+"/"+to); err != nil {
			return r.fatal(128, "renaming '%s' failed: %s", from, err)
		}
		for _, name := range names {
			e := index[name]
			delete(index, name)
			index[to+strings.TrimPrefix(name, from)] = e
		}
	}
	r.saveIndex(index)
	return 0
}

func (r *gitRepo) clean(args []string) int {
	opts, _, _ := gitOptions(args)
	dry := given(opts, "-n", "--dry-run")
	if !dry && !given(opts, "-f", "--force") {
		return r.fatal(128, "clean.requireForce defaults to true and neither -i, -n, nor -f given; refusing to clean")
	}
	for _, name := range r.untracked(r.index(), false) {
		dir := strings.HasSuffix(name, "/")
		if dir && !given(opts, "-d") {
			continue
		}
		if dry {
			r.printf("Would remove %s\n", name)
			continue
		}
		r.printf("Removing %s\n", name)
		r.fs.Remove(r.cred(), r.work+"/"+strings.TrimSuffix(name, "/"), dir, false)
	}
	return 0
}

// contact reaches the server of a remote.
func (r *gitRepo) contact(name string) (url string, status int) {
	url, ok := r.setting("remote." + name + ".url")
	if !ok {
		url = name
	}
	if strings.Contains(url, ":") {
		return url, r.reach(url)
	}
	if !r.isDir(r.abs(url)+"/.git") && !r.isDir(r.abs(url)+"/objects") {
		r.printfErr("fatal: '%s' does not appear to be a git repository\n", url)
		return url, r.fatal(128, "Could not read from remote repository.\n\nPlease make sure you have the correct access rights\nand the repository exists.")
	}
	return url, 0
}

func (r *gitRepo) fetchRemote(args []string) int {
	_, rest, _ := gitOptions(args, "--depth")
	if len(rest) == 0 {
		if len(r.remotes()) == 0 {
			return 0
		}
		rest = r.remotes()[:1]
	}
	_, status := r.contact(rest[0])
	return status
}

func (r *gitRepo) pull(args []string) int {
	_, rest, _ := gitOptions(args, "--depth")
	branch := r.currentBranch()
	upstream, _, _ := r.tracking()
	if len(rest) == 0 && upstream == "" {
		if len(r.remotes()) > 0 {
			if status := r.fetchRemote(nil); status != 0 {
				return status
			}
		}
		remote := "<remote>"
		if names := r.remotes(); len(names) == 1 {
			remote = names[0]
		}
		r.printfErr("There is no tracking information for the current branch.\nPlease specify which branch you want to merge with.\nSee git-pull(1) for details.\n\n    git pull <remote> <branch>\n\nIf you wish to set tracking information for this branch you can do so with:\n\n    git branch --set-upstream-to=%s/<branch> %s\n\n", remote, branch)
		return 1
	}
	if status := r.fetchRemote(rest); status != 0 {
		return status
	}
	r.printf("Already up to date.\n")
	return 0
}

func (r *gitRepo) push(args []string) int {
	opts, rest, _ := gitOptions(args)
	branch := r.currentBranch()
	upstream, ahead, _ := r.tracking()
	if len(rest) == 0 && len(r.remotes()) == 0 {
		r.printfErr("fatal: No configured push destination.\nEither specify the URL from the command-line or configure a remote repository using\n\n    git remote add <name> <url>\n\nand then push using the remote name\n\n    git push <name>\n\n")
		return 128
	}
	if len(rest) < 2 && upstream == "" && !given(opts, "--all", "--tags", "--mirror") {
		r.printfErr("fatal: The current branch %s has no upstream branch.\nTo push the current branch and set the remote as upstream, use\n\n    git push --set-upstream %s %s\n\nTo have this happen automatically for branches without a tracking\nupstream, see 'push.autoSetupRemote' in 'git help config'.\n\n", branch, append(r.remotes(), "origin")[0], branch)
		return 128
	}
	remote := "origin"
	if len(rest) > 0 {
		remote = rest[0]
	}
	if len(rest) > 1 {
		if name, _, _ := strings.Cut(rest[1], ":"); r.resolve(name) == "" {
			url, _ := r.setting("remote." + remote + ".url")
			r.printfErr("error: src refspec %s does not match any\nerror: failed to push some refs to '%s'\n", name, cmpOr(url, remote))
			return 1
		}
	}
	url, status := r.contact(remote)
	if status != 0 {
		return status
	}
	if ahead == 0 && upstream != "" && len(rest) < 2 {
		r.printfErr("Everything up-to-date\n")
		return 0
	}
	// Servers want to know who pushes.
	if u, _ := parseURL(url); u != nil && strings.HasPrefix(u.Scheme, "http") {
		site := u.Scheme + "://" + u.Host
		if r.tty == nil {
			return r.fatal(128, "could not read Username for '%s': No such device or address", site)
		}
		name, err := r.askLine("Username for '"+site+"': ", false)
		if err != nil {
			return 130
		}
		if _, err := r.askLine("Password for '"+u.Scheme+"://"+name+"@"+u.Host+"': ", true); err != nil {
			return 130
		}
		r.wait(600 * time.Millisecond)
		if u.Hostname() == "github.com" {
			r.printfErr("remote: Support for password authentication was removed on August 13, 2021.\nremote: Please see https://docs.github.com/get-started/getting-started-with-git/about-remote-repositories#cloning-with-https-urls for information on currently recommended modes of authentication.\n")
		}
		return r.fatal(128, "Authentication failed for '%s/'", strings.TrimSuffix(url, "/"))
	}
	return 0
}

func (r *gitRepo) lsRemote(args []string) int {
	_, rest, _ := gitOptions(args)
	name := "origin"
	if len(rest) > 0 {
		name = rest[0]
	} else if r.dir == "" || len(r.remotes()) == 0 {
		return r.fatal(128, "No remote configured to list refs from.")
	}
	url, status := r.contact(name)
	if status != 0 {
		return status
	}
	sum := gitHash("commit", []byte(url))
	r.printf("%s\tHEAD\n%s\trefs/heads/main\n", sum, sum)
	return 0
}

func (r *gitRepo) revList(args []string) int {
	opts, rest, paths := gitOptions(args, "-n", "--max-count")
	revs, _, bad := r.revisions(rest, paths)
	if bad != "" {
		return r.unknown(bad)
	}
	if given(opts, "--all") {
		for _, ref := range r.refs("refs/") {
			revs = append(revs, r.ref(ref))
		}
	}
	list := r.history(revs...)
	if given(opts, "--count") {
		r.printf("%d\n", len(list))
		return 0
	}
	for i, commit := range list {
		if n, err := strconv.Atoi(cmpOr(opts["-n"], opts["--max-count"])); err == nil && i >= n {
			break
		}
		r.printf("%s\n", commit.hash)
	}
	return 0
}

func (r *gitRepo) describe(args []string) int {
	opts, _, _ := gitOptions(args)
	tags := map[string]string{}
	annotated := 0
	for _, ref := range r.refs("refs/tags/") {
		hash := r.ref(ref)
		kind, _ := r.load(hash)
		if commit := r.commitAt(hash); commit != nil && (kind == "tag" || given(opts, "--tags", "--all")) {
			tags[commit.hash] = strings.TrimPrefix(ref, "refs/tags/")
			annotated++
		}
	}
	for i, commit := range r.history(r.head()) {
		if name := tags[commit.hash]; name != "" {
			if i > 0 {
				name += fmt.Sprintf("-%d-g%s", i, r.head()[:7])
			}
			r.printf("%s\n", name)
			return 0
		}
	}
	if given(opts, "--always") && r.head() != "" {
		r.printf("%s\n", r.head()[:7])
		return 0
	}
	if annotated > 0 || len(r.refs("refs/tags/")) == 0 {
		return r.fatal(128, "No names found, cannot describe anything.")
	}
	return r.fatal(128, "No annotated tags can describe '%s'.\nHowever, there were unannotated tags: try --tags.", r.head())
}

func (r *gitRepo) merge(args []string) int {
	_, rest, _ := gitOptions(args, "-m")
	if len(rest) == 0 {
		return r.fatal(128, "No remote for the current branch.")
	}
	hash := r.resolve(rest[0])
	if hash == "" {
		r.printfErr("merge: %s - not something we can merge\n", rest[0])
		return 1
	}
	head := r.head()
	if slices.ContainsFunc(r.history(head), func(c *gitCommit) bool { return c.hash == hash }) {
		r.printf("Already up to date.\n")
		return 0
	}
	if !slices.ContainsFunc(r.history(hash), func(c *gitCommit) bool { return c.hash == head }) {
		return r.fatal(128, "Not possible to fast-forward, aborting.")
	}
	changes := compareTrees(r.treeOf(head), r.treeOf(hash), true)
	if _, collisions := r.moveTree(hash, false); len(collisions) > 0 {
		r.printf("Updating %s..%s\n", head[:7], hash[:7])
		r.printfErr("error: Your local changes to the following files would be overwritten by merge:\n\t%s\nPlease commit your changes or stash them before you merge.\nAborting\n", strings.Join(collisions, "\n\t"))
		return 1
	}
	r.move(hash, "merge "+rest[0]+": Fast-forward")
	r.printf("Updating %s..%s\nFast-forward\n%s", head[:7], hash[:7], r.stat(changes, false))
	r.modes(changes)
	return 0
}

func (r *gitRepo) grep(args []string) int {
	opts, rest, paths := gitOptions(args, "-e")
	expr := opts["-e"]
	if expr == "" {
		if len(rest) == 0 {
			return r.fatal(128, "no pattern given")
		}
		expr, rest = rest[0], rest[1:]
	}
	if given(opts, "-i") {
		expr = "(?i)" + expr
	}
	re, err := regexp.Compile(expr)
	if err != nil {
		re = regexp.MustCompile(regexp.QuoteMeta(expr))
	}
	var specs []string
	for _, arg := range append(rest, paths...) {
		if name, ok := r.inside(arg); ok {
			specs = append(specs, name)
		}
	}
	status := 1
	for _, name := range slices.Sorted(maps.Keys(r.index())) {
		if !matches(name, specs) {
			continue
		}
		_, data, _ := r.file(name)
		for i, line := range gitLines(data) {
			if !re.MatchString(strings.TrimSuffix(line, "\n")) {
				continue
			}
			status = 0
			if isBinary(data) {
				r.printf("Binary file %s matches\n", name)
				break
			}
			if given(opts, "-l") {
				r.printf("%s\n", name)
				break
			}
			at := ""
			if given(opts, "-n") {
				at = itoa(i+1) + ":"
			}
			r.printf("%s:%s%s\n", name, at, strings.TrimSuffix(line, "\n"))
		}
	}
	return status
}

func (r *gitRepo) shortlog(args []string) int {
	opts, _, _ := gitOptions(args)
	by := map[string][]string{}
	for _, commit := range slices.Backward(r.history(r.head())) {
		name, _, _ := person(commit.author)
		by[name] = append(by[name], commit.subject())
	}
	names := slices.Sorted(maps.Keys(by))
	if given(opts, "-n") {
		slices.SortStableFunc(names, func(a, b string) int { return len(by[b]) - len(by[a]) })
	}
	for _, name := range names {
		if given(opts, "-s") {
			r.printf("%6d\t%s\n", len(by[name]), name)
			continue
		}
		r.printf("%s (%d):\n", name, len(by[name]))
		for _, subject := range by[name] {
			r.printf("      %s\n", subject)
		}
		r.printf("\n")
	}
	return 0
}

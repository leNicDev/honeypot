package shell

import (
	"bytes"
	"compress/zlib"
	"crypto/sha1"
	"encoding/binary"
	"encoding/hex"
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

// A small git: repositories have real objects, an index and references, which
// all live in the made-up file system.

type gitRepo struct {
	*call
	work, dir string // the working tree and its .git
	settings  [][2]string
}

type gitEntry struct {
	mode     uint32
	hash     string
	size     int64
	modified time.Time
	inode    uint64
	uid, gid int
}

type gitTree map[string]gitEntry

type gitCommit struct {
	hash, tree        string
	parents           []string
	author, committer string // with the time
	message           string
}

func git(c *call) int {
	r := &gitRepo{call: c}
	args := c.args[1:]
	for len(args) > 0 && strings.HasPrefix(args[0], "-") {
		arg := args[0]
		args = args[1:]
		name, value, _ := strings.Cut(arg, "=")
		switch name {
		case "-v", "--version":
			c.printf("git version 2.43.0\n")
			return 0
		case "-h", "--help":
			c.printf("%s", gitUsage)
			return 0
		case "--exec-path":
			if value == "" {
				c.printf("/usr/lib/git-core\n")
				return 0
			}
		case "-C", "-c":
			if len(args) == 0 {
				return r.fatal(129, "no %s given for '%s' option\n", map[string]string{"-C": "directory", "-c": "config key"}[name], name)
			}
			value, args = args[0], args[1:]
			if name == "-c" {
				key, value, _ := strings.Cut(value, "=")
				r.settings = append(r.settings, [2]string{key, value})
				continue
			}
			info, err := c.fs.Stat(c.cred(), c.abs(value), true)
			if err == nil && info.Kind != vfs.Dir {
				err = vfs.ErrNotDir
			}
			if err != nil {
				return r.fatal(128, "cannot change to '%s': %s", value, err)
			}
			cwd := c.cwd
			defer func() { c.cwd = cwd }()
			c.cwd = c.abs(value)
		case "--git-dir":
			if value == "" && len(args) > 0 {
				value, args = args[0], args[1:]
			}
			r.dir = c.abs(value)
			r.work = c.cwd
		case "--work-tree":
			if value == "" && len(args) > 0 {
				value, args = args[0], args[1:]
			}
			r.work = c.abs(value)
		case "--no-pager", "-p", "--paginate", "-P", "--no-replace-objects", "--bare", "--no-optional-locks", "--literal-pathspecs":
		default:
			c.printfErr("unknown option: %s\n%s", arg, gitUsage[:strings.Index(gitUsage, "\nThese are")])
			return 129
		}
	}
	if len(args) == 0 {
		c.printf("%s", gitUsage)
		return 1
	}
	command := args[0]
	args = args[1:]
	switch command {
	case "version":
		c.printf("git version 2.43.0\n")
		return 0
	case "help":
		c.printf("%s", gitUsage)
		return 0
	case "init":
		return r.init(args)
	case "clone":
		return r.clone(args)
	}
	run, known := gitCommands[command]
	if !known {
		c.printfErr("git: '%s' is not a git command. See 'git --help'.\n", command)
		c.printfErr("%s", gitSimilar(command))
		return 1
	}
	if r.dir == "" {
		r.find()
	}
	if r.dir == "" && command != "config" && command != "ls-remote" && !(command == "diff" && len(args) > 1) {
		return r.fatal(128, "not a git repository (or any of the parent directories): .git")
	}
	return run(r, args)
}

// gitSimilar suggests commands for one that does not exist, as git does.
func gitSimilar(command string) string {
	const all = "add am annotate apply archive bisect blame branch bugreport bundle cat-file check-attr check-ignore check-mailmap check-ref-format checkout checkout-index cherry cherry-pick citool clean clone column commit commit-graph commit-tree config count-objects credential credential-cache credential-store daemon describe diagnose diff diff-files diff-index diff-tree difftool fast-export fast-import fetch fetch-pack filter-branch fmt-merge-msg for-each-ref for-each-repo format-patch fsck fsck-objects gc get-tar-commit-id grep gui hash-object help hook http-backend http-fetch http-push imap-send index-pack init init-db instaweb interpret-trailers log ls-files ls-remote ls-tree mailinfo mailsplit maintenance merge merge-base merge-file merge-index merge-octopus merge-one-file merge-ours merge-recursive merge-recursive-ours merge-recursive-theirs merge-resolve merge-subtree merge-tree mergetool mktag mktree multi-pack-index mv name-rev notes pack-objects pack-redundant pack-refs patch-id prune prune-packed pull push quiltimport range-diff read-tree rebase receive-pack reflog remote remote-ext remote-fd remote-ftp remote-ftps remote-http remote-https repack replace request-pull rerere reset restore rev-list rev-parse revert rm send-pack shell shortlog show show-branch show-index show-ref sparse-checkout stage stash status stripspace submodule subtree switch symbolic-ref tag unpack-file unpack-objects update-index update-ref update-server-info upload-archive upload-pack var verify-commit verify-pack verify-tag version whatchanged worktree write-tree"
	common := strings.Fields("clone init add mv restore rm bisect diff grep log show status branch commit merge rebase reset switch tag fetch pull push")
	if len(command) > 100 {
		return ""
	}
	type candidate struct {
		name  string
		score int
	}
	var list []candidate
	for _, name := range strings.Fields(all) {
		if slices.Contains(common, name) && strings.HasPrefix(name, command) {
			list = append(list, candidate{name, 0})
			continue
		}
		row := make([]int, len(name)+1)
		for j := range row {
			row[j] = j // letters to add
		}
		before := row
		for i := range len(command) {
			next := make([]int, len(row))
			next[0] = (i + 1) * 3
			for j := range len(name) {
				next[j+1] = row[j] + 2*boolInt(command[i] != name[j])
				if i > 0 && j > 0 && command[i-1] == name[j] && command[i] == name[j-1] {
					next[j+1] = min(next[j+1], before[j-1])
				}
				next[j+1] = min(next[j+1], row[j+1]+3, next[j]+1)
			}
			before, row = row, next
		}
		list = append(list, candidate{name, row[len(name)] + 1})
	}
	slices.SortStableFunc(list, func(a, b candidate) int { return a.score - b.score })
	n := 0
	for n < len(list) && list[n].score == 0 {
		n++
	}
	best := list[n].score
	for n < len(list) && list[n].score == best {
		n++
	}
	if best >= 7 {
		return ""
	}
	text := map[bool]string{true: "\nThe most similar command is\n", false: "\nThe most similar commands are\n"}[n == 1]
	for _, c := range list[:n] {
		text += "\t" + c.name + "\n"
	}
	return text
}

var gitCommands map[string]func(r *gitRepo, args []string) int

func init() {
	quiet := func(*gitRepo, []string) int { return 0 }
	gitCommands = map[string]func(r *gitRepo, args []string) int{
		"add": (*gitRepo).add, "stage": (*gitRepo).add, "status": (*gitRepo).status, "commit": (*gitRepo).commit, "log": (*gitRepo).log,
		"show": (*gitRepo).show, "diff": (*gitRepo).diff, "branch": (*gitRepo).branch, "checkout": (*gitRepo).checkout,
		"switch": (*gitRepo).switchBranch, "restore": (*gitRepo).restore, "reset": (*gitRepo).reset, "tag": (*gitRepo).tag,
		"remote": (*gitRepo).remote, "config": (*gitRepo).config, "rev-parse": (*gitRepo).revParse, "ls-files": (*gitRepo).lsFiles,
		"cat-file": (*gitRepo).catFile, "reflog": (*gitRepo).reflog, "stash": (*gitRepo).stash, "rm": (*gitRepo).rm, "mv": (*gitRepo).mv,
		"clean": (*gitRepo).clean, "fetch": (*gitRepo).fetchRemote, "pull": (*gitRepo).pull, "push": (*gitRepo).push,
		"rev-list": (*gitRepo).revList, "describe": (*gitRepo).describe, "merge": (*gitRepo).merge, "ls-remote": (*gitRepo).lsRemote,
		"hash-object": (*gitRepo).hashObject, "grep": (*gitRepo).grep, "shortlog": (*gitRepo).shortlog, "whatchanged": (*gitRepo).log,
		"gc": quiet, "fsck": quiet, "prune": quiet, "submodule": quiet, "apply": quiet, "am": quiet, "rebase": quiet, "bisect": quiet,
		"worktree": quiet, "notes": quiet, "blame": quiet, "archive": quiet, "bundle": quiet, "cherry-pick": quiet, "revert": quiet,
		"update-index": quiet, "maintenance": quiet, "lfs": nil,
	}
	delete(gitCommands, "lfs")
}

const gitUsage = `usage: git [-v | --version] [-h | --help] [-C <path>] [-c <name>=<value>]
           [--exec-path[=<path>]] [--html-path] [--man-path] [--info-path]
           [-p | --paginate | -P | --no-pager] [--no-replace-objects] [--bare]
           [--git-dir=<path>] [--work-tree=<path>] [--namespace=<name>]
           [--config-env=<name>=<envvar>] <command> [<args>]

These are common Git commands used in various situations:

start a working area (see also: git help tutorial)
   clone     Clone a repository into a new directory
   init      Create an empty Git repository or reinitialize an existing one

work on the current change (see also: git help everyday)
   add       Add file contents to the index
   mv        Move or rename a file, a directory, or a symlink
   restore   Restore working tree files
   rm        Remove files from the working tree and from the index

examine the history and state (see also: git help revisions)
   bisect    Use binary search to find the commit that introduced a bug
   diff      Show changes between commits, commit and working tree, etc
   grep      Print lines matching a pattern
   log       Show commit logs
   show      Show various types of objects
   status    Show the working tree status

grow, mark and tweak your common history
   branch    List, create, or delete branches
   commit    Record changes to the repository
   merge     Join two or more development histories together
   rebase    Reapply commits on top of another base tip
   reset     Reset current HEAD to the specified state
   switch    Switch branches
   tag       Create, list, delete or verify a tag object signed with GPG

collaborate (see also: git help workflows)
   fetch     Download objects and refs from another repository
   pull      Fetch from and integrate with another repository or a local branch
   push      Update remote refs along with associated objects

'git help -a' and 'git help -g' list available subcommands and some
concept guides. See 'git help <command>' or 'git help <concept>'
to read about a specific subcommand or concept.
See 'git help git' for an overview of the system.
`

func (r *gitRepo) fatal(status int, format string, args ...any) int {
	r.printfErr("fatal: "+format+"\n", args...)
	return status
}

func (r *gitRepo) isDir(name string) bool {
	info, err := r.fs.Stat(r.cred(), name, true)
	return err == nil && info.Kind == vfs.Dir
}

// find looks for the repository that the current directory belongs to.
func (r *gitRepo) find() {
	for dir := r.cwd; ; dir = path.Dir(dir) {
		if at := path.Join(dir, ".git"); r.isDir(at+"/objects") && r.isDir(at+"/refs") {
			r.work, r.dir = dir, at
			return
		}
		if dir == "/" || dir == "." || dir == "" {
			return
		}
	}
}

// Files of the repository.

func (r *gitRepo) text(name string) string {
	text, err := r.readFile(r.dir + "/" + name)
	if err != nil {
		return ""
	}
	return text
}

func (r *gitRepo) mkdirs(dir string) error {
	if r.isDir(dir) {
		return nil
	}
	if parent := path.Dir(dir); parent != dir {
		if err := r.mkdirs(parent); err != nil {
			return err
		}
	}
	return r.fs.Mkdir(r.cred(), dir, 0o777&^r.umask)
}

func (r *gitRepo) put(name string, data []byte, perm uint16) error {
	if err := r.mkdirs(path.Dir(name)); err != nil {
		return err
	}
	if err := r.fs.Create(r.cred(), name, perm&^r.umask, true); err != nil {
		return err
	}
	if len(data) == 0 {
		return nil
	}
	return r.fs.Append(r.cred(), name, data, 0)
}

func (r *gitRepo) keep(name, text string) error {
	return r.put(r.dir+"/"+name, []byte(text), 0o666)
}

// Objects.

func gitHash(kind string, data []byte) string {
	h := sha1.New()
	fmt.Fprintf(h, "%s %d\x00", kind, len(data))
	h.Write(data)
	return hex.EncodeToString(h.Sum(nil))
}

func (r *gitRepo) store(kind string, data []byte) (string, error) {
	hash := gitHash(kind, data)
	name := r.dir + "/objects/" + hash[:2] + "/" + hash[2:]
	if _, err := r.fs.Stat(r.cred(), name, true); err == nil {
		return hash, nil
	}
	var b bytes.Buffer
	w := zlib.NewWriter(&b)
	fmt.Fprintf(w, "%s %d\x00", kind, len(data))
	w.Write(data)
	w.Close()
	if err := r.put(name, b.Bytes(), 0o666); err != nil {
		return "", err
	}
	r.fs.Chmod(r.cred(), name, 0o444)
	return hash, nil
}

func (r *gitRepo) load(hash string) (kind string, data []byte) {
	if len(hash) != 40 {
		return "", nil
	}
	z, err := zlib.NewReader(strings.NewReader(r.text("objects/" + hash[:2] + "/" + hash[2:])))
	if err != nil {
		return "", nil
	}
	all, err := io.ReadAll(io.LimitReader(z, maxValue))
	header, rest, ok := bytes.Cut(all, []byte{0})
	if err != nil || !ok {
		return "", nil
	}
	kind, _, _ = strings.Cut(string(header), " ")
	return kind, rest
}

func (r *gitRepo) commitAt(hash string) *gitCommit {
	kind, data := r.load(hash)
	if kind == "tag" {
		target, _, _ := strings.Cut(strings.TrimPrefix(string(data), "object "), "\n")
		return r.commitAt(target)
	}
	if kind != "commit" {
		return nil
	}
	commit := &gitCommit{hash: hash}
	head, message, _ := strings.Cut(string(data), "\n\n")
	commit.message = message
	for line := range strings.SplitSeq(head, "\n") {
		switch key, value, _ := strings.Cut(line, " "); key {
		case "tree":
			commit.tree = value
		case "parent":
			commit.parents = append(commit.parents, value)
		case "author":
			commit.author = value
		case "committer":
			commit.committer = value
		}
	}
	return commit
}

func (commit *gitCommit) subject() string {
	text, _, _ := strings.Cut(strings.TrimSpace(commit.message), "\n\n")
	return strings.ReplaceAll(text, "\n", " ")
}

// person splits "Name <mail> 1700000000 +0000".
func person(s string) (name, mail string, at time.Time) {
	name, rest, _ := strings.Cut(s, " <")
	mail, rest, _ = strings.Cut(rest, "> ")
	seconds, zone, _ := strings.Cut(rest, " ")
	n, _ := strconv.ParseInt(seconds, 10, 64)
	at = time.Unix(n, 0).UTC()
	if offset, err := time.Parse("-0700", zone); err == nil {
		at = at.In(offset.Location())
	}
	return name, mail, at
}

func (r *gitRepo) tree(hash, prefix string, into gitTree, depth int) gitTree {
	kind, data := r.load(hash)
	if kind == "commit" {
		return r.tree(r.commitAt(hash).tree, prefix, into, depth)
	}
	for kind == "tree" && depth < 64 && len(into) < 20000 {
		head, rest, ok := bytes.Cut(data, []byte{0})
		if !ok || len(rest) < 20 {
			break
		}
		mode, name, _ := strings.Cut(string(head), " ")
		n, _ := strconv.ParseUint(mode, 8, 32)
		id := hex.EncodeToString(rest[:20])
		data = rest[20:]
		if n == 0o40000 {
			r.tree(id, prefix+name+"/", into, depth+1)
			continue
		}
		into[prefix+name] = gitEntry{mode: uint32(n), hash: id, size: -1}
	}
	return into
}

func (r *gitRepo) treeOf(rev string) gitTree {
	if rev == "" {
		return gitTree{}
	}
	return r.tree(rev, "", gitTree{}, 0)
}

// storeTree writes the objects for a tree.
func (r *gitRepo) storeTree(files gitTree) (string, error) {
	type item struct {
		name, mode, hash string
	}
	var items []item
	dirs := map[string]gitTree{}
	for name, e := range files {
		if dir, rest, nested := strings.Cut(name, "/"); nested {
			if dirs[dir] == nil {
				dirs[dir] = gitTree{}
			}
			dirs[dir][rest] = e
			continue
		}
		items = append(items, item{name, strconv.FormatUint(uint64(e.mode), 8), e.hash})
	}
	for name, files := range dirs {
		hash, err := r.storeTree(files)
		if err != nil {
			return "", err
		}
		items = append(items, item{name, "40000", hash})
	}
	key := func(i item) string {
		if i.mode == "40000" {
			return i.name + "/"
		}
		return i.name
	}
	slices.SortFunc(items, func(a, b item) int { return strings.Compare(key(a), key(b)) })
	var b bytes.Buffer
	for _, i := range items {
		id, _ := hex.DecodeString(i.hash)
		b.WriteString(i.mode + " " + i.name + "\x00")
		b.Write(id)
	}
	return r.store("tree", b.Bytes())
}

// The index.

func (r *gitRepo) index() gitTree {
	files := gitTree{}
	data := []byte(r.text("index"))
	if len(data) < 12 || string(data[:4]) != "DIRC" {
		return files
	}
	n := int(binary.BigEndian.Uint32(data[8:]))
	data = data[12:]
	for ; n > 0 && len(data) > 62; n-- {
		word := func(i int) uint32 { return binary.BigEndian.Uint32(data[4*i:]) }
		end := bytes.IndexByte(data[62:], 0)
		if end < 0 {
			break
		}
		files[string(data[62:62+end])] = gitEntry{mode: word(6), hash: hex.EncodeToString(data[40:60]), size: int64(word(9)),
			modified: time.Unix(int64(word(2)), int64(word(3))), inode: uint64(word(5)), uid: int(word(7)), gid: int(word(8))}
		data = data[min(len(data), (62+end+8)/8*8):]
	}
	return files
}

func (r *gitRepo) saveIndex(files gitTree) {
	var b bytes.Buffer
	b.WriteString("DIRC\x00\x00\x00\x02")
	binary.Write(&b, binary.BigEndian, uint32(len(files)))
	for _, name := range slices.Sorted(maps.Keys(files)) {
		e := files[name]
		at := b.Len()
		seconds, nanos := uint32(e.modified.Unix()), uint32(e.modified.Nanosecond())
		if e.modified.IsZero() {
			seconds, nanos = 0, 0
		}
		binary.Write(&b, binary.BigEndian, []uint32{seconds, nanos, seconds, nanos, 0xfd01, uint32(e.inode), e.mode, uint32(e.uid), uint32(e.gid), uint32(max(e.size, 0))})
		id, _ := hex.DecodeString(e.hash)
		b.Write(id)
		binary.Write(&b, binary.BigEndian, uint16(min(len(name), 0xfff)))
		b.WriteString(name)
		b.Write(make([]byte, 8-(b.Len()-at)%8))
	}
	sum := sha1.Sum(b.Bytes())
	b.Write(sum[:])
	r.put(r.dir+"/index", b.Bytes(), 0o666)
}

// The working tree.

// file reads a file of the working tree as an entry, hashing its contents.
func (r *gitRepo) file(name string) (e gitEntry, data []byte, ok bool) {
	info, err := r.fs.Stat(r.cred(), r.work+"/"+name, false)
	if err != nil {
		return e, nil, false
	}
	e = gitEntry{mode: 0o100644, size: info.Size, modified: info.ModTime, inode: info.Inode, uid: info.UID, gid: info.GID}
	switch {
	case info.Kind == vfs.Symlink:
		e.mode, data = 0o120000, []byte(info.Target)
	case info.Kind != vfs.File:
		return e, nil, false
	default:
		if info.Perm&0o100 != 0 {
			e.mode = 0o100755
		}
		text, err := r.readFile(r.work + "/" + name)
		if err != nil {
			return e, nil, false
		}
		data = []byte(text)
	}
	e.hash = gitHash("blob", data)
	return e, data, true
}

// scan lists the files below a directory of the working tree.
func (r *gitRepo) scan(dir string, tracked gitTree, all bool) []string {
	var names []string
	ignored := r.ignores()
	var walk func(dir string, depth int)
	walk = func(dir string, depth int) {
		list, err := r.fs.ReadDir(r.cred(), path.Join(r.work, dir))
		if err != nil || depth > 40 {
			return
		}
		for _, info := range list {
			name := path.Join(dir, info.Name)
			if info.Name == ".git" || len(names) > 20000 || !r.alive() {
				continue
			}
			if _, known := tracked[name]; !known && !all && ignored(name, info.Kind == vfs.Dir) {
				continue
			}
			switch info.Kind {
			case vfs.Dir:
				walk(name, depth+1)
			case vfs.File, vfs.Symlink:
				names = append(names, name)
			}
		}
	}
	walk(dir, 0)
	slices.Sort(names)
	return names
}

// ignores reads .gitignore at the top of the working tree.
func (r *gitRepo) ignores() func(name string, dir bool) bool {
	type rule struct {
		pattern            *regexp.Regexp
		not, dir, anchored bool
	}
	var rules []rule
	text, _ := r.readFile(r.work + "/.gitignore")
	for line := range strings.SplitSeq(text+"\n"+r.text("info/exclude"), "\n") {
		line = strings.TrimRight(line, " \r")
		if line == "" || line[0] == '#' || len(rules) > 1000 {
			continue
		}
		var rl rule
		line, rl.not = strings.CutPrefix(line, "!")
		line, rl.dir = strings.CutSuffix(line, "/")
		rl.anchored = strings.Contains(line, "/")
		line = strings.TrimPrefix(line, "/")
		expr := strings.NewReplacer(`\*\*/`, `(.*/)?`, `/\*\*`, `/.*`, `\*`, `[^/]*`, `\?`, `[^/]`, `\[`, `[`, `\]`, `]`).Replace(regexp.QuoteMeta(line))
		re, err := regexp.Compile("^" + expr + "$")
		if err != nil {
			continue
		}
		rl.pattern = re
		rules = append(rules, rl)
	}
	return func(name string, dir bool) bool {
		found := false
		for _, rl := range rules {
			tested := name
			if !rl.anchored {
				tested = path.Base(name)
			}
			if (dir || !rl.dir) && rl.pattern.MatchString(tested) {
				found = !rl.not
			}
		}
		return found
	}
}

// place writes a tracked file to the working tree.
func (r *gitRepo) place(name string, e gitEntry) gitEntry {
	_, data := r.load(e.hash)
	at := r.work + "/" + name
	r.fs.Remove(r.cred(), at, false, false)
	if e.mode == 0o120000 {
		r.mkdirs(path.Dir(at))
		r.fs.Symlink(r.cred(), string(data), at)
	} else {
		perm := uint16(0o666)
		if e.mode == 0o100755 {
			perm = 0o777
		}
		r.put(at, data, perm)
	}
	if now, _, ok := r.file(name); ok {
		now.mode, now.hash = e.mode, e.hash
		return now
	}
	return e
}

func (r *gitRepo) unplace(name string) {
	r.fs.Remove(r.cred(), r.work+"/"+name, false, false)
	for dir := path.Dir(name); dir != "."; dir = path.Dir(dir) {
		if list, err := r.fs.ReadDir(r.cred(), r.work+"/"+dir); err != nil || len(list) > 0 {
			return
		}
		r.fs.Remove(r.cred(), r.work+"/"+dir, false, true)
	}
}

// inside turns an argument into a path relative to the working tree.
func (r *gitRepo) inside(arg string) (string, bool) {
	full := path.Clean(r.abs(arg))
	if full == r.work {
		return ".", true
	}
	rest, ok := strings.CutPrefix(full, strings.TrimSuffix(r.work, "/")+"/")
	return rest, ok
}

// shown writes a path relative to the current directory.
func (r *gitRepo) shown(name string) string {
	here, ok := r.inside(".")
	if !ok || here == "." {
		return name
	}
	up := ""
	for dir := here; dir != "."; dir = path.Dir(dir) {
		if rest, found := strings.CutPrefix(name, dir+"/"); found {
			return cmpOr(up+rest, "./")
		}
		up += "../"
	}
	return up + name
}

func below(name, spec string) bool {
	return spec == "." || name == spec || strings.HasPrefix(name, spec+"/")
}

func matches(name string, specs []string) bool {
	if len(specs) == 0 {
		return true
	}
	return slices.ContainsFunc(specs, func(spec string) bool {
		if strings.ContainsAny(spec, "*?[") {
			re, err := regexp.Compile("^" + strings.NewReplacer(`\*`, `.*`, `\?`, `.`, `\[`, `[`, `\]`, `]`).Replace(regexp.QuoteMeta(spec)) + "$")
			return err == nil && re.MatchString(name)
		}
		return below(name, spec)
	})
}

// References.

func (r *gitRepo) headRef() string {
	ref, ok := strings.CutPrefix(strings.TrimSpace(r.text("HEAD")), "ref: ")
	if !ok {
		return ""
	}
	return ref
}

func (r *gitRepo) currentBranch() string { return strings.TrimPrefix(r.headRef(), "refs/heads/") }

func (r *gitRepo) ref(name string) string {
	if hash := strings.TrimSpace(r.text(name)); hash != "" {
		if target, ok := strings.CutPrefix(hash, "ref: "); ok && target != name {
			return strings.TrimSpace(r.text(target))
		}
		return hash
	}
	for line := range strings.SplitSeq(r.text("packed-refs"), "\n") {
		if hash, ref, _ := strings.Cut(line, " "); ref == name && len(hash) == 40 {
			return hash
		}
	}
	return ""
}

func (r *gitRepo) head() string {
	if ref := r.headRef(); ref != "" {
		return r.ref(ref)
	}
	return strings.TrimSpace(r.text("HEAD"))
}

// refs lists the references below a directory like "refs/heads/".
func (r *gitRepo) refs(prefix string) []string {
	names := map[string]bool{}
	var walk func(dir string, depth int)
	walk = func(dir string, depth int) {
		list, err := r.fs.ReadDir(r.cred(), r.dir+"/"+dir)
		for _, info := range list {
			if err == nil && info.Kind == vfs.Dir && depth < 10 {
				walk(dir+info.Name+"/", depth+1)
			} else if info.Kind == vfs.File {
				names[dir+info.Name] = true
			}
		}
	}
	walk(prefix, 0)
	for line := range strings.SplitSeq(r.text("packed-refs"), "\n") {
		if _, ref, _ := strings.Cut(line, " "); strings.HasPrefix(ref, prefix) {
			names[ref] = true
		}
	}
	return slices.Sorted(maps.Keys(names))
}

var (
	revisionSteps = regexp.MustCompile(`^(.*?)((?:[~^][0-9]*)*)$`)
	revisionStep  = regexp.MustCompile(`([~^])([0-9]*)`)
	hexadecimal   = regexp.MustCompile(`^[0-9a-f]{4,40}$`)
)

// resolve finds the object that a revision means.
func (r *gitRepo) resolve(rev string) string {
	rev, wanted, _ := strings.Cut(rev, "^{")
	if base, file, ok := strings.Cut(rev, ":"); ok {
		if base == "" {
			return r.index()[file].hash
		}
		if file == "" {
			return r.resolve(base + "^{tree}")
		}
		return r.treeOf(r.resolve(base))[file].hash
	}
	m := revisionSteps.FindStringSubmatch(rev)
	if m == nil {
		return ""
	}
	name, hash := m[1], ""
	switch {
	case name == "HEAD" || name == "@":
		hash = r.head()
	case name == "":
		return ""
	default:
		for _, prefix := range []string{"", "refs/", "refs/tags/", "refs/heads/", "refs/remotes/"} {
			if prefix == "" && !strings.HasPrefix(name, "refs/") && name != "ORIG_HEAD" && name != "FETCH_HEAD" {
				continue
			}
			if hash = r.ref(prefix + name); hash != "" {
				break
			}
		}
		if hash == "" {
			hash = r.ref("refs/remotes/" + name + "/HEAD")
		}
		if hash == "" && hexadecimal.MatchString(name) {
			if list, err := r.fs.ReadDir(r.cred(), r.dir+"/objects/"+name[:2]); err == nil {
				for _, info := range list {
					if strings.HasPrefix(info.Name, name[2:]) {
						hash = name[:2] + info.Name
					}
				}
			}
		}
	}
	if m[2] != "" || wanted != "" {
		commit := r.commitAt(hash)
		for _, step := range revisionStep.FindAllStringSubmatch(m[2], -1) {
			n := 1
			if step[2] != "" {
				n, _ = strconv.Atoi(step[2])
			}
			if step[1] == "^" {
				if n > 0 && commit != nil {
					if len(commit.parents) < n {
						return ""
					}
					commit = r.commitAt(commit.parents[n-1])
				}
				continue
			}
			for ; n > 0 && commit != nil; n-- {
				if len(commit.parents) == 0 {
					return ""
				}
				commit = r.commitAt(commit.parents[0])
			}
		}
		if commit == nil {
			return ""
		}
		if hash = commit.hash; wanted == "tree}" {
			hash = commit.tree
		}
	}
	return hash
}

func (r *gitRepo) unknown(rev string) int {
	return r.fatal(128, "ambiguous argument '%s': unknown revision or path not in the working tree.\nUse '--' to separate paths from revisions, like this:\n'git <command> [<revision>...] -- [<file>...]'", rev)
}

// history lists commits, newest first.
func (r *gitRepo) history(from ...string) []*gitCommit {
	seen := map[string]bool{}
	var list []*gitCommit
	queue := from
	for len(queue) > 0 && len(list) < 5000 && r.alive() {
		hash := queue[0]
		if queue = queue[1:]; seen[hash] {
			continue
		}
		seen[hash] = true
		if commit := r.commitAt(hash); commit != nil {
			list = append(list, commit)
			queue = append(queue, commit.parents...)
		}
	}
	slices.SortStableFunc(list, func(a, b *gitCommit) int {
		_, _, x := person(a.committer)
		_, _, y := person(b.committer)
		return y.Compare(x)
	})
	return list
}

// move points HEAD, or the branch it is on, to a commit and notes why.
func (r *gitRepo) move(to, why string) {
	from := r.head()
	if ref := r.headRef(); ref != "" {
		r.keep(ref, to+"\n")
		r.note(ref, from, to, why)
	} else {
		r.keep("HEAD", to+"\n")
	}
	r.note("HEAD", from, to, why)
}

func (r *gitRepo) note(ref, from, to, why string) {
	who, ok := r.identity("COMMITTER")
	if !ok {
		who = r.user.Name + " <" + r.user.Name + "@" + r.hostname() + "> " + r.stamp()
	}
	name := r.dir + "/logs/" + ref
	if _, err := r.fs.Stat(r.cred(), name, true); err != nil {
		r.put(name, nil, 0o666)
	}
	r.fs.Append(r.cred(), name, []byte(cmpOr(from, strings.Repeat("0", 40))+" "+to+" "+who+"\t"+why+"\n"), 0)
}

func (r *gitRepo) stamp() string {
	return strconv.FormatInt(time.Now().Unix(), 10) + time.Now().UTC().Format(" -0700")
}

func (r *gitRepo) hostname() string {
	name, _ := r.readFile("/etc/hostname")
	return strings.TrimSpace(name)
}

// Settings.

func (r *gitRepo) configFile(global bool) string {
	if global {
		return cmpOr(r.vars["HOME"].Str, r.user.Home) + "/.gitconfig"
	}
	return r.dir + "/config"
}

func (r *gitRepo) configured(file string) [][2]string {
	text, _ := r.readFile(file)
	var list [][2]string
	section := ""
	for line := range strings.SplitSeq(text, "\n") {
		line = strings.TrimSpace(line)
		switch {
		case line == "" || line[0] == '#' || line[0] == ';':
		case line[0] == '[':
			section = strings.TrimSuffix(line[1:], "]")
			if name, sub, ok := strings.Cut(section, " "); ok {
				section = strings.ToLower(name) + "." + strings.Trim(sub, `"`)
			}
		default:
			key, value, _ := strings.Cut(line, "=")
			list = append(list, [2]string{section + "." + strings.ToLower(strings.TrimSpace(key)), strings.Trim(strings.TrimSpace(value), `"`)})
		}
	}
	return list
}

func (r *gitRepo) allSettings() [][2]string {
	list := r.configured(r.configFile(true))
	if r.dir != "" {
		list = append(list, r.configured(r.configFile(false))...)
	}
	return append(list, r.settings...)
}

func (r *gitRepo) setting(key string) (string, bool) {
	value, found := "", false
	for _, pair := range r.allSettings() {
		if pair[0] == key {
			value, found = pair[1], true
		}
	}
	return value, found
}

// setSetting changes a line in a settings file, or removes it.
func (r *gitRepo) setSetting(file, key, value string, remove bool) bool {
	at := strings.LastIndexByte(key, '.')
	section, name := key[:at], key[at+1:]
	header := "[" + section + "]"
	if a, b, ok := strings.Cut(section, "."); ok {
		header = "[" + a + ` "` + b + `"]`
	}
	text, _ := r.readFile(file)
	lines := strings.SplitAfter(text, "\n")
	inside, last, found := false, -1, false
	var out []string
	for _, line := range lines {
		if t := strings.TrimSpace(line); strings.HasPrefix(t, "[") {
			inside = t == header
		} else if k, _, _ := strings.Cut(t, "="); inside && strings.EqualFold(strings.TrimSpace(k), name) {
			found = true
			if remove {
				continue
			}
			line = "\t" + name + " = " + value + "\n"
		}
		if out = append(out, line); inside && strings.TrimSpace(line) != "" {
			last = len(out)
		}
	}
	if !found && !remove {
		added := "\t" + name + " = " + value + "\n"
		if last < 0 {
			out = append(out, header+"\n", added)
		} else {
			out = slices.Insert(out, last, added)
		}
	}
	r.put(file, []byte(strings.Join(out, "")), 0o666)
	return found
}

func (r *gitRepo) identity(role string) (string, bool) {
	name, mail := r.vars["GIT_"+role+"_NAME"].Str, r.vars["GIT_"+role+"_EMAIL"].Str
	if name == "" {
		name, _ = r.setting("user.name")
	}
	if mail == "" {
		mail, _ = r.setting("user.email")
	}
	if mail == "" {
		mail = r.vars["EMAIL"].Str
	}
	if name == "" && mail != "" {
		name, _, _ = strings.Cut(r.user.Gecos, ",")
		name = cmpOr(name, r.user.Name)
	}
	return name + " <" + mail + "> " + r.stamp(), mail != ""
}

const noIdentity = `%s identity unknown

*** Please tell me who you are.

Run

  git config --global user.email "you@example.com"
  git config --global user.name "Your Name"

to set your account's default identity.
Omit --global to set the identity only in this repository.

fatal: unable to auto-detect email address (got '%s@%s.(none)')
`

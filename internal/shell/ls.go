package shell

import (
	"cmp"
	"fmt"
	"path"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"honeypot/internal/vfs"
)

var lsColorTable = sync.OnceValues(func() (kinds, suffixes map[string]string) {
	kinds, suffixes = map[string]string{}, map[string]string{}
	for entry := range strings.SplitSeq(strings.TrimSuffix(lsColors, ":"), ":") {
		key, color, _ := strings.Cut(entry, "=")
		if suffix, ok := strings.CutPrefix(key, "*"); ok {
			suffixes[suffix] = color
		} else {
			kinds[key] = color
		}
	}
	return kinds, suffixes
})

// lsColor returns the colour that ls gives a file, if any.
func (c *call) lsColor(info vfs.Info, dir string) string {
	kinds, suffixes := lsColorTable()
	key := ""
	switch info.Kind {
	case vfs.Dir:
		switch sticky, open := info.Perm&0o1000 != 0, info.Perm&0o002 != 0; {
		case sticky && open:
			key = "tw"
		case open:
			key = "ow"
		case sticky:
			key = "st"
		default:
			key = "di"
		}
	case vfs.Symlink:
		key = "ln"
		if _, err := c.fs.Stat(c.cred(), path.Join(c.abs(dir), info.Name), true); err != nil {
			key = "or"
		}
	case vfs.Device:
		key = "cd"
	case vfs.BlockDevice:
		key = "bd"
	case vfs.Fifo:
		key = "pi"
	case vfs.Socket:
		key = "so"
	default:
		switch {
		case info.Perm&0o4000 != 0:
			key = "su"
		case info.Perm&0o2000 != 0:
			key = "sg"
		case info.Perm&0o111 != 0:
			key = "ex"
		default:
			for i := range len(info.Name) {
				if strings.IndexByte(".~#", info.Name[i]) >= 0 && suffixes[info.Name[i:]] != "" {
					return suffixes[info.Name[i:]]
				}
			}
			return ""
		}
	}
	return kinds[key]
}

// needsQuotes reports whether ls puts a name into quotes on a terminal.
func needsQuotes(name string) bool {
	return name == "" || strings.ContainsAny(name, " \t\n\r!\"$&'()*;<=>?[\\^`|") || name[0] == '#' || name[0] == '~' || strings.ContainsFunc(name, func(r rune) bool { return r < ' ' || r == 127 })
}

func quoteName(name string) string {
	switch {
	case !needsQuotes(name):
		return name
	case strings.ContainsFunc(name, func(r rune) bool { return r < ' ' || r == 127 }):
		var b strings.Builder
		plain := true
		b.WriteByte('\'')
		for _, r := range name {
			if special := r < ' ' || r == 127; special == plain {
				b.WriteString(map[bool]string{true: "'$'", false: "''"}[special])
				plain = !special
			}
			if !plain {
				b.WriteString(strings.Trim(strconv.QuoteRune(r), "'"))
			} else {
				b.WriteRune(r)
			}
		}
		b.WriteByte('\'')
		return b.String()
	case strings.Contains(name, "'") && !strings.ContainsAny(name, "\"$`\\!"):
		return `"` + name + `"`
	}
	return "'" + strings.ReplaceAll(name, "'", `'\''`) + "'"
}

func blocks(info vfs.Info) int64 {
	switch info.Kind {
	case vfs.File, vfs.Dir:
		if info.Mount.Kind == vfs.Proc || info.Mount.Kind == vfs.Sys {
			return 0
		}
		return (info.Size - info.Holes + 4095) / 4096 * 4
	}
	return 0
}

type lsEntry struct {
	vfs.Info
	target *vfs.Info // of a symlink
	dir    string
	shown  string // with quotes and indicator
	width  int
}

func ls(c *call) int {
	opts, files, ok := c.options("aAbBcCdDfFgGhHiI:klLmnNopqQrRsStT:uUvw:xXZ1", "all=a almost-all=A escape=b ignore-backups=B directory=d classify=F file-type=P group-directories-first=% no-group=G human-readable=h si=h inode=i ignore=I dereference=L "+
		"dereference-command-line=H numeric-uid-gid=n literal=N quote-name=Q reverse=r recursive=R size=s sort=* time=@ time-style=+ full-time=! width=w color=^ block-size=& kibibytes=k show-control-chars=, hide-control-chars=q context=Z zero=0 hide=I format=/ indicator-style=| author=; dired=D hyperlink=\"")
	if !ok {
		return map[bool]int{true: 0, false: 2}[len(c.args) == 2 && c.args[1] == "--help"]
	}
	terminal := c.toTTY(c.out)
	long := opts.has('l') || opts.has('n') || opts.has('g') || opts.has('o') || opts.has('!') || opts['/'] == "long" || opts['/'] == "verbose"
	single := opts.has('1') || opts['/'] == "single-column" || !terminal && !opts.has('C') && !opts.has('x') && !opts.has('m')
	colored := opts.has('^') && (opts['^'] == "" || opts['^'] == "always" || opts['^'] == "yes" || opts['^'] == "force" || (opts['^'] == "auto" || opts['^'] == "tty") && terminal)
	quoting := opts.has('Q') || terminal && !opts.has('N') && !opts.has('b')
	classify := opts.has('F') && opts['F'] != "never" && (opts['F'] != "auto" || terminal) || opts['|'] == "classify"
	all := opts.has('a') || opts.has('f')
	unsorted := opts.has('U') || opts.has('f') || opts['*'] == "none"
	if sort := opts['*']; sort != "" {
		if letter := map[string]byte{"size": 'S', "time": 't', "extension": 'X', "version": 'v'}[sort]; letter != 0 {
			opts[letter] = ""
		}
	}
	width := 80
	if terminal {
		width, _ = c.tty.size()
	}
	if n, err := strconv.Atoi(opts['w']); err == nil {
		width = max(n, 0)
		if n == 0 {
			width = 1 << 20
		}
	}
	status := 0
	usedColor := false

	stamp := func(info vfs.Info) time.Time {
		switch {
		case opts.has('u') || opts['@'] == "atime" || opts['@'] == "access" || opts['@'] == "use":
			return info.Accessed
		case opts.has('c') || opts['@'] == "ctime" || opts['@'] == "status":
			return info.Changed
		case opts['@'] == "birth" || opts['@'] == "creation":
			return info.Born
		}
		return info.ModTime
	}
	style := opts['+']
	if opts.has('!') {
		style = "full-iso"
	}
	switch style {
	case "", "locale", "iso", "long-iso", "full-iso", "posix-iso", "posix-long-iso", "posix-full-iso":
	default:
		if style[0] != '+' {
			c.fail("invalid argument ‘%s’ for ‘time style’\nValid arguments are:\n  - [posix-]full-iso\n  - [posix-]long-iso\n  - [posix-]iso\n  - [posix-]locale\n  - +FORMAT (e.g., +%%H:%%M) for a 'date'-style format\nTry 'ls --help' for more information.", style)
			return 2
		}
	}
	timeText := func(t time.Time) string {
		age := time.Since(t)
		recent := age <= 31556952/2*time.Second && age >= -time.Second
		switch strings.TrimPrefix(style, "posix-") {
		case "", "locale":
			if recent {
				return t.UTC().Format("Jan _2 15:04")
			}
			return t.UTC().Format("Jan _2  2006")
		case "iso":
			if recent {
				return t.UTC().Format("01-02 15:04")
			}
			return t.UTC().Format("2006-01-02 ")
		case "long-iso":
			return t.UTC().Format("2006-01-02 15:04")
		case "full-iso":
			return t.UTC().Format("2006-01-02 15:04:05.000000000 -0700")
		}
		layout := style[1:]
		if old, new, two := strings.Cut(layout, "\n"); two {
			if layout = old; recent {
				layout = new
			}
		}
		return strftime(layout, t.UTC())
	}

	order := func(list []lsEntry) {
		if !unsorted {
			slices.SortStableFunc(list, func(a, b lsEntry) int {
				result := 0
				switch {
				case opts.has('%') && (a.Kind == vfs.Dir) != (b.Kind == vfs.Dir):
					if a.Kind == vfs.Dir {
						return -1
					}
					return 1
				case opts.has('t') || opts['@'] != "" && !long || (opts.has('u') || opts.has('c')) && !long:
					result = stamp(b.Info).Compare(stamp(a.Info))
				case opts.has('S'):
					result = cmp.Compare(b.Size, a.Size)
				case opts.has('X'):
					result = cmp.Compare(path.Ext(a.Name), path.Ext(b.Name))
				case opts.has('v'):
					result = compareVersions(a.Name, b.Name)
				}
				return cmp.Or(result, cmp.Compare(a.Name, b.Name))
			})
			if opts.has('r') {
				slices.Reverse(list)
			}
		}
	}
	paint := func(entry lsEntry, text string) string {
		if !colored {
			return text
		}
		info := entry.Info
		color := c.lsColor(info, entry.dir)
		if color == "" {
			return text
		}
		start := "\x1b[" + color + "m"
		if !usedColor {
			start, usedColor = "\x1b[0m"+start, true
		}
		name := strings.TrimLeft(text, " ")
		return text[:len(text)-len(name)] + start + name + "\x1b[0m"
	}
	indicator := func(info vfs.Info) string {
		slash := opts.has('p') || classify || opts.has('P') || opts['|'] == "slash" || opts['|'] == "file-type"
		switch {
		case info.Kind == vfs.Dir && slash:
			return "/"
		case !classify && !opts.has('P') && opts['|'] != "file-type":
		case info.Kind == vfs.Symlink && !long:
			return "@"
		case info.Kind == vfs.Fifo:
			return "|"
		case info.Kind == vfs.Socket:
			return "="
		case info.Kind == vfs.File && info.Perm&0o111 != 0 && classify:
			return "*"
		}
		return ""
	}

	show := func(list []lsEntry) {
		order(list)
		pad := false
		for i := range list {
			e := &list[i]
			e.shown = e.Name
			if opts.has('Q') {
				e.shown = strconv.Quote(e.Name)
			} else if quoting {
				e.shown = quoteName(e.Name)
				pad = pad || e.shown != e.Name
			} else if opts.has('b') {
				e.shown = strings.NewReplacer(" ", `\ `, "\n", `\n`, "\t", `\t`, `\`, `\\`).Replace(e.Name)
			}
		}
		prefix := make([]string, len(list))
		inodes, sizes := 0, 0
		blockText := func(info vfs.Info) string {
			if opts.has('h') {
				return humanSize(blocks(info) * 1024)
			}
			return strconv.FormatInt(blocks(info), 10)
		}
		for _, e := range list {
			inodes = max(inodes, len(strconv.FormatUint(e.Inode, 10)))
			sizes = max(sizes, len(blockText(e.Info)))
		}
		if single && !long || opts.has('m') {
			if !terminal {
				pad = false
			}
			if opts.has('m') {
				inodes, sizes = 0, 0
			}
		}
		for i := range list {
			e := &list[i]
			if opts.has('i') {
				prefix[i] += fmt.Sprintf("%*d ", inodes, e.Inode)
			}
			if opts.has('s') {
				prefix[i] += fmt.Sprintf("%*s ", sizes, blockText(e.Info))
			}
			if opts.has('Z') && !long {
				prefix[i] += "? "
			}
			if pad && !opts.has('m') && strings.IndexByte(`'"`, e.shown[0]) < 0 {
				e.shown = " " + e.shown
			}
			e.width = len(prefix[i]) + len([]rune(e.shown)) + len(indicator(e.Info))
		}
		if long {
			c.lsLong(list, prefix, opts, timeText, stamp, paint, indicator)
			return
		}
		texts := make([]string, len(list))
		for i, e := range list {
			texts[i] = prefix[i] + paint(e, e.shown) + indicator(e.Info)
		}
		switch {
		case len(list) == 0:
		case opts.has('0'):
			c.printf("%s\x00", strings.Join(texts, "\x00"))
		case opts.has('m'):
			line := 0
			var b strings.Builder
			for i, text := range texts {
				if i > 0 {
					b.WriteByte(',')
					if line++; line+1+list[i].width+1 > width {
						b.WriteByte('\n')
						line = 0
					} else {
						b.WriteByte(' ')
						line++
					}
				}
				b.WriteString(text)
				line += list[i].width
			}
			c.printf("%s\n", b.String())
		case single:
			c.printf("%s\n", strings.Join(texts, "\n"))
		default:
			c.printf("%s", lsColumns(list, texts, width, opts.has('x'), !colored))
		}
	}

	if len(files) == 0 {
		files = []string{"."}
	}
	var singles []lsEntry
	var dirs []string
	entry := func(dir, name string, info vfs.Info) lsEntry {
		info.Name = name
		e := lsEntry{Info: info, dir: dir}
		if info.Kind == vfs.Symlink && (long || colored) {
			if target, err := c.fs.Stat(c.cred(), path.Join(c.abs(dir), name), true); err == nil {
				e.target = &target
			}
		}
		return e
	}
	for _, name := range files {
		follow := opts.has('L') || opts.has('H') || !long && !classify && !opts.has('d')
		info, err := c.fs.Stat(c.cred(), c.abs(name), follow)
		if err == vfs.ErrNotExist && follow { // a dangling link
			info, err = c.fs.Stat(c.cred(), c.abs(name), false)
		}
		if err != nil || name == "" {
			if name == "" {
				err = vfs.ErrNotExist
			}
			c.fail("cannot access '%s': %s", name, err)
			status = 2
			continue
		}
		if strings.HasSuffix(name, "/") && info.Kind == vfs.Symlink {
			info, _ = c.fs.Stat(c.cred(), c.abs(name), true)
		}
		if info.Kind == vfs.Dir && !opts.has('d') {
			dirs = append(dirs, name)
			continue
		}
		dir := ""
		if strings.HasPrefix(name, "/") {
			dir = "/"
		}
		singles = append(singles, entry(dir, name, info))
	}
	show(singles)
	if !unsorted {
		slices.Sort(dirs)
		if opts.has('r') {
			slices.Reverse(dirs)
		}
	}
	titled := len(files) > 1 || opts.has('R')
	first := len(singles) == 0
	for len(dirs) > 0 && c.alive() {
		dir := dirs[0]
		dirs = dirs[1:]
		c.opensDir(c.abs(dir), 3)
		found, err := c.fs.ReadDir(c.cred(), c.abs(dir))
		if err != nil {
			c.fail("cannot open directory '%s': %s", dir, err)
			if status == 0 && !slices.Contains(files, dir) {
				status = 1
			} else {
				status = 2
			}
			continue
		}
		var list []lsEntry
		var below []string
		if all {
			self, _ := c.fs.Stat(c.cred(), c.abs(dir), true)
			parent, _ := c.fs.Stat(c.cred(), c.abs(dir)+"/..", true)
			list = append(list, entry(dir, ".", self), entry(dir, "..", parent))
		}
		if unsorted {
			found = diskOrder(found)
		}
		total := int64(0)
		for _, info := range found {
			if strings.HasPrefix(info.Name, ".") && !all && !opts.has('A') || opts.has('B') && strings.HasSuffix(info.Name, "~") || opts.has('I') && match(opts['I'], info.Name) {
				continue
			}
			if opts.has('L') {
				if target, err := c.fs.Stat(c.cred(), c.abs(dir)+"/"+info.Name, true); err == nil {
					target.Name = info.Name
					info = target
				}
			}
			list = append(list, entry(dir, info.Name, info))
		}
		for _, e := range list {
			total += blocks(e.Info)
		}
		if titled {
			if !first {
				c.printf("\n")
			}
			c.printf("%s:\n", map[bool]string{true: quoteName(dir), false: dir}[quoting])
		}
		first = false
		if long || opts.has('s') {
			if opts.has('h') {
				c.printf("total %s\n", humanSize(total*1024))
			} else {
				c.printf("total %d\n", total)
			}
		}
		show(list)
		if opts.has('R') {
			for _, e := range list {
				if e.Kind == vfs.Dir && e.Name != "." && e.Name != ".." {
					below = append(below, strings.TrimSuffix(dir, "/")+"/"+e.Name)
				}
			}
			dirs = append(below, dirs...)
		}
	}
	return status
}

func (c *call) lsLong(list []lsEntry, prefix []string, opts options, timeText func(time.Time) string, stamp func(vfs.Info) time.Time, paint func(lsEntry, string) string, indicator func(vfs.Info) string) {
	rows := make([][]string, len(list))
	major, minor := 0, 0
	for _, e := range list {
		if e.Kind == vfs.Device || e.Kind == vfs.BlockDevice {
			major, minor = max(major, len(itoa(e.Rdev[0]))), max(minor, len(itoa(e.Rdev[1])))
		}
	}
	users, groups := map[int]string{}, map[int]string{}
	name := func(names map[int]string, id int, find func(int) string) string {
		if opts.has('n') {
			return itoa(id)
		}
		if _, ok := names[id]; !ok {
			names[id] = find(id)
		}
		return names[id]
	}
	for i, e := range list {
		size := strconv.FormatInt(e.Size, 10)
		if e.Kind == vfs.Device || e.Kind == vfs.BlockDevice {
			size = fmt.Sprintf("%*d, %*d", major, e.Rdev[0], minor, e.Rdev[1])
		} else if opts.has('h') {
			size = humanSize(e.Size)
		}
		rows[i] = []string{itoa(e.Links), name(users, e.UID, c.userName), name(groups, e.GID, c.groupName), size, timeText(stamp(e.Info))}
	}
	var width [5]int
	for _, row := range rows {
		for i, cell := range row {
			width[i] = max(width[i], len(cell))
		}
	}
	for i, row := range rows {
		e := list[i]
		line := prefix[i] + modeString(e.Info) + " " + fmt.Sprintf("%*s", width[0], row[0]) + " "
		if !opts.has('g') {
			line += fmt.Sprintf("%-*s ", width[1], row[1])
		}
		if !opts.has('o') && !opts.has('G') {
			line += fmt.Sprintf("%-*s ", width[2], row[2])
		}
		if opts.has('Z') {
			line += "? "
		}
		line += fmt.Sprintf("%*s %*s ", width[3], row[3], width[4], row[4]) + paint(e, e.shown)
		if e.Kind == vfs.Symlink && e.Target != "" {
			target := e.Target
			if strings.HasPrefix(strings.TrimLeft(e.shown, " "), "'") || opts.has('Q') || c.toTTY(c.out) {
				target = quoteName(target)
			}
			line += " -> "
			if e.target != nil {
				pointed := *e.target
				pointed.Name = e.Target
				line += paint(lsEntry{Info: pointed, dir: e.dir}, target) + indicator(pointed)
			} else {
				line += paint(e, target)
			}
		} else {
			line += indicator(e.Info)
		}
		c.printf("%s\n", line)
	}
}

// lsColumns lays out names in as many columns as fit, each as wide as needed.
func lsColumns(list []lsEntry, texts []string, width int, across, tabs bool) string {
	n := len(list)
	const minWidth = 3
	best, bestWidths := 1, []int(nil)
	for columns := min(n, max(1, width/minWidth)); columns > 1; columns-- {
		rows := (n + columns - 1) / columns
		widths := make([]int, columns)
		for i := range widths {
			widths[i] = minWidth
		}
		for i, e := range list {
			column := i / rows
			if across {
				column = i % columns
			}
			w := e.width
			if column < columns-1 {
				w += 2
			}
			widths[column] = max(widths[column], w)
		}
		total := 0
		for _, w := range widths {
			total += w
		}
		if total < width {
			best, bestWidths = columns, widths
			break
		}
	}
	rows := (n + best - 1) / best
	var b strings.Builder
	for row := range rows {
		position, next := 0, 0
		for column := range best {
			i := row + column*rows
			if across {
				i = row*best + column
			}
			if i >= n || across && i >= (row+1)*best {
				break
			}
			for position < next {
				if tabs && next/8 > (position+1)/8 {
					b.WriteByte('\t')
					position += 8 - position%8
				} else {
					b.WriteByte(' ')
					position++
				}
			}
			b.WriteString(texts[i])
			position += list[i].width
			if bestWidths != nil {
				next += bestWidths[column]
			}
		}
		b.WriteByte('\n')
	}
	return b.String()
}

// compareVersions orders names like "sort -V".
func compareVersions(a, b string) int {
	for a != "" && b != "" {
		if isDigit(a[0], 10) && isDigit(b[0], 10) {
			i, j := 0, 0
			for i < len(a) && isDigit(a[i], 10) {
				i++
			}
			for j < len(b) && isDigit(b[j], 10) {
				j++
			}
			x, y := strings.TrimLeft(a[:i], "0"), strings.TrimLeft(b[:j], "0")
			if result := cmp.Or(len(x)-len(y), strings.Compare(x, y)); result != 0 {
				return result
			}
			a, b = a[i:], b[j:]
			continue
		}
		if a[0] != b[0] {
			rank := func(ch byte) int {
				switch {
				case ch == '~':
					return -2
				case isDigit(ch, 10):
					return -1
				case ch >= 'a' && ch <= 'z' || ch >= 'A' && ch <= 'Z':
					return int(ch)
				}
				return int(ch) + 256
			}
			return rank(a[0]) - rank(b[0])
		}
		a, b = a[1:], b[1:]
	}
	return len(a) - len(b)
}

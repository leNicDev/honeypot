package shell

import (
	"bytes"
	"cmp"
	"fmt"
	"io"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"

	"honeypot/internal/vfs"
)

// vim, as vi, view and vimdiff as well.

type vimRegister struct {
	text  string
	whole bool // lines
}

type vimEditor struct {
	c    *call
	scr  *canvas
	kb   *keyboard
	b    textBuffer
	file string
	info string // what the file is, such as "[New]"

	readonly, noEnd, dos bool
	number, list, ignore bool
	cut                  bool // long lines are cut, not wrapped
	directory            bool
	none                 bool // the last line was deleted
	splash               bool

	top     int
	scroll  int // that ^D and ^U use
	want    int // the column that the cursor wants to keep
	mode    string
	message string
	style   string
	hold    bool // the message survives scrolling
	pending string

	visual       byte // v, V or 0
	fromY, fromX int

	registers  map[rune]vimRegister
	marks      map[rune][2]int
	pattern    string
	back       bool
	find       [2]rune // the command and letter of f, t, F and T
	substitute [3]string
	history    []string

	recorded []press // the command that runs
	last     []press // the last change
	repeats  bool
	macro    rune
	taped    []press
	macros   map[rune][]press
	steps    int

	quit bool
	exit int
	err  error
}

const (
	vimError   = "97;41"
	vimWarning = "31"
	vimEnter   = "\x1b[?1049h\x1b[22;0;0t\x1b[>4;2m\x1b[?1h\x1b=\x1b[?2004h\x1b[?1004h"
	vimLeave   = "\x1b[?1004l\x1b[?2004l\x1b[?1l\x1b>\x1b[?1049l\x1b[23;0;0t\x1b[?25h\x1b[>4;m"
)

func vim(c *call) int {
	args := c.args[1:]
	v := &vimEditor{c: c, registers: map[rune]vimRegister{}, marks: map[rune][2]int{}, macros: map[rune][]press{}}
	v.readonly = strings.HasSuffix(c.called, "view")
	var commands, files []string
	for i := 0; i < len(args); i++ {
		switch arg := args[i]; {
		case arg == "--version" || arg == "--help" || arg == "-h":
			c.replay("vim " + strings.Replace(arg, "-h", "--help", 1))
			return c.status
		case arg == "--":
			files = append(files, args[i+1:]...)
			i = len(args)
		case arg == "-c" || arg == "--cmd" || arg == "-S":
			if i++; i < len(args) {
				if arg == "-S" {
					args[i] = "source " + args[i]
				}
				commands = append(commands, args[i])
			}
		case arg == "-R":
			v.readonly = true
		case arg == "-u" || arg == "-U" || arg == "-T" || arg == "-t" || arg == "-w" || arg == "-W" || arg == "-s" || arg == "-i":
			i++
		case strings.HasPrefix(arg, "+"):
			commands = append(commands, cmpOr(arg[1:], "$"))
		case strings.HasPrefix(arg, "-") && len(arg) > 1:
			if strings.Trim(arg[1:], "abdeEfFglmMnNoOpPrRsvVxXyZACDHqLu0123456789") != "" || strings.HasPrefix(arg, "--") {
				c.printfErr("VIM - Vi IMproved 9.1 (2024 Jan 02, compiled Dec 16 2026 01:39:52)\nUnknown option argument: \"%s\"\nMore info with: \"vim -h\"\n", arg)
				return 1
			}
		default:
			files = append(files, arg)
		}
	}
	leave, ok := c.fullScreen()
	if !ok {
		c.printfErr("Vim: Warning: Output is not to a terminal\n")
		return 1
	}
	defer leave()
	v.scr = &canvas{c: c, reset: "\x1b[m"}
	v.kb = &keyboard{c: c, noAlt: true}
	v.b.lines = []string{""}
	c.printf(vimEnter)
	v.scr.resize()
	c.printf("\x1b[1;%dr\x1b[?12h\x1b[?12l\x1b[22;2t\x1b[22;1t\x1b[27m\x1b[23m\x1b[29m\x1b[m\x1b[H\x1b[2J\x1b[2;1H▽\x1b[6n\x1b[2;1H  \x1b[3;1H\x1bPzz\x1b\\\x1b[0%%m\x1b[6n\x1b[3;1H           \x1b[1;1H\x1b[>c\x1b]10;?\x07\x1b]11;?\x07", v.scr.height)
	switch {
	case len(files) > 0 && files[0] == "-":
		b, _ := io.ReadAll(io.LimitReader(c.in, maxValue))
		v.setText(string(b))
		v.file, v.b.modified = "", true
		v.say("\"-stdin-\" %dL, %dB", len(v.b.lines), len(b))
	case len(files) > 0:
		v.load(files[0])
	default:
		v.splash = true
	}
	v.b.saved = v.b.lines
	for _, command := range commands {
		if v.ex(strings.TrimPrefix(command, ":")); v.quit {
			break
		}
	}
	for !v.quit && v.err == nil {
		v.command()
	}
	v.b.commit()
	h := v.scr.height
	c.printf("\r\x1b[?2004l\x1b[>4;m")
	if v.message != "" && v.err == nil {
		c.printf("\x1b[%d;1H\x1b[K%s", h, v.message)
	}
	c.printf("\r\x1b[23;2t\x1b[23;1t\x1b[%d;1H", h)
	if v.message != "" {
		c.printf("\n")
	} else {
		c.printf("\x1b[K")
	}
	c.printf(vimLeave)
	v.remember()
	if v.err != nil {
		return 1
	}
	return v.exit
}

// vimMemory is what .viminfo keeps between sessions.
type vimMemory struct {
	pattern  string
	commands []string // the newest first, with their times
	searches []string
	marks    []string // of files, '0 to '9
	files    []vimPlace
}

type vimPlace struct {
	name string
	when int64
	y, x int
}

const maxVimMemory = 100 // entries of each kind

// recall reads .viminfo.
func (v *vimEditor) recall() (m vimMemory) {
	section := ""
	lines := strings.Split(v.c.read(v.c.user.Home+"/.viminfo"), "\n")
	for i, line := range lines {
		next := ""
		if i+1 < len(lines) {
			next = lines[i+1]
		}
		switch {
		case strings.HasPrefix(line, "# "):
			section, _, _ = strings.Cut(line[2:], " (")
		case strings.HasPrefix(line, "~MS") && section == "Last Search Pattern:":
			if _, pattern, ok := strings.Cut(line, "/"); ok {
				m.pattern = pattern
			}
		case len(m.commands) > maxVimMemory || len(m.searches) > maxVimMemory || len(m.files) > maxVimMemory:
		case section == "Command Line History" && strings.HasPrefix(line, ":"):
			m.commands = append(m.commands, line+"\n"+next+"\n")
		case section == "Search String History" && strings.HasPrefix(line, "?"):
			m.searches = append(m.searches, line+"\n"+next+"\n")
		case section == "File marks:" && strings.HasPrefix(line, "'") && len(line) > 2:
			m.marks = append(m.marks, line[2:]+"\n"+next+"\n")
		case section == "History of marks within files" && strings.HasPrefix(line, "> "):
			m.files = append(m.files, vimPlace{name: line[2:]})
		case section == "History of marks within files" && len(m.files) > 0:
			f := &m.files[len(m.files)-1]
			if fields := strings.Split(line, "\t"); len(fields) == 4 {
				first, _ := strconv.ParseInt(fields[2], 10, 64)
				second, _ := strconv.Atoi(fields[3])
				if fields[1] == "*" {
					f.when = first
				} else if fields[1] == `"` {
					f.y, f.x = int(min(first, 1<<30)), second
				}
			}
		}
	}
	return m
}

// remember writes .viminfo.
func (v *vimEditor) remember() {
	home := v.c.user.Home
	if !v.c.isDir(home) || len(v.history) == 0 {
		return
	}
	m := v.recall()
	now := time.Now().Unix()
	// The newest come first, and nothing twice.
	merge := func(list []string, entry string) []string {
		first, _, _ := strings.Cut(entry, "\n")
		list = slices.DeleteFunc(list, func(s string) bool { return strings.HasPrefix(s, first+"\n") })
		return append([]string{entry}, list[:min(len(list), maxVimMemory)]...)
	}
	for _, command := range v.history {
		m.commands = merge(m.commands, fmt.Sprintf(":%s\n|2,0,%d,,%q\n", command, now, command))
	}
	if v.pattern != "" {
		m.pattern = v.pattern
		m.searches = merge(m.searches, fmt.Sprintf("?/%s\n|2,1,%d,47,%q\n", v.pattern, now, v.pattern))
	}
	if name := v.c.abs(v.file); v.file != "" && !v.directory {
		m.marks = append([]string{fmt.Sprintf("  %d  %d  %s\n|4,48,%d,%d,%d,%q\n", v.b.y+1, v.b.x, name, v.b.y+1, v.b.x, now, name)}, m.marks...)
		m.files = slices.DeleteFunc(m.files, func(f vimPlace) bool { return f.name == name })
		m.files = append([]vimPlace{{name, now, v.b.y + 1, v.b.x}}, m.files...)
	}
	var b strings.Builder
	b.WriteString("# This viminfo file was generated by Vim 9.1.\n# You may edit it if you're careful!\n\n# Viminfo version\n|1,4\n\n# Value of 'encoding' when this file was written\n*encoding=utf-8\n\n\n# hlsearch on (H) or off (h):\n~h\n")
	if m.pattern != "" {
		fmt.Fprintf(&b, "# Last Search Pattern:\n~MSle0~/%s\n\n", m.pattern)
	}
	fmt.Fprintf(&b, "# Command Line History (newest to oldest):\n%s\n# Search String History (newest to oldest):\n%s", strings.Join(m.commands, ""), strings.Join(m.searches, ""))
	b.WriteString("\n# Expression History (newest to oldest):\n\n# Input Line History (newest to oldest):\n\n# Debug Line History (newest to oldest):\n\n# Registers:\n\n# File marks:\n")
	for i, mark := range m.marks[:min(len(m.marks), 10)] {
		fmt.Fprintf(&b, "'%d%s", i, strings.Replace(mark, "|4,48,", fmt.Sprintf("|4,%d,", 48+i), 1))
	}
	b.WriteString("\n# Jumplist (newest first):\n")
	for _, f := range m.files[:min(len(m.files), maxVimMemory)] {
		fmt.Fprintf(&b, "-'  %d  %d  %s\n|4,39,%d,%d,%d,%q\n", f.y, f.x, f.name, f.y, f.x, f.when, f.name)
	}
	b.WriteString("\n# History of marks within files (newest to oldest):\n")
	for _, f := range m.files[:min(len(m.files), maxVimMemory)] {
		fmt.Fprintf(&b, "\n> %s\n\t*\t%d\t0\n\t\"\t%d\t%d\n", f.name, f.when, f.y, f.x)
	}
	mask := v.c.umask
	v.c.umask = 0o077
	_ = v.c.save(home+"/.viminfo", []byte(b.String()))
	v.c.umask = mask
}

// resume goes to where the cursor was when the file was last open.
func (v *vimEditor) resume() {
	name := v.c.abs(v.file)
	for _, f := range v.recall().files {
		if f.name == name && f.y >= 1 && f.y <= len(v.b.lines) {
			v.b.y, v.b.x = f.y-1, max(0, min(f.x, len([]rune(v.b.lines[f.y-1]))-1))
			if v.b.y >= v.scr.height-1 {
				v.top = max(0, v.b.y-(v.scr.height-1)/2)
			}
			return
		}
	}
}

func (v *vimEditor) say(format string, args ...any) {
	v.message, v.style, v.hold = fmt.Sprintf(format, args...), "", false
}

func (v *vimEditor) fail(format string, args ...any) {
	v.say(format, args...)
	v.style, v.hold = vimError, true
	v.kb.queue, v.repeats = nil, false
}

func (v *vimEditor) setText(text string) {
	v.noEnd = text != "" && !strings.HasSuffix(text, "\n")
	text = strings.TrimSuffix(text, "\n")
	v.dos = strings.HasSuffix(text, "\r") && strings.Count(text, "\r\n") == strings.Count(text, "\n")
	if v.dos {
		text = strings.TrimSuffix(strings.ReplaceAll(text, "\r\n", "\n"), "\r")
	}
	v.b = textBuffer{lines: strings.Split(strings.ToValidUTF8(text, "\uFFFD"), "\n")}
	if len(v.b.lines) > maxEditLines {
		v.b.lines = v.b.lines[:maxEditLines]
	}
	v.top, v.want = 0, 0
}

func (v *vimEditor) load(file string) {
	c := v.c
	v.file, v.directory, v.info, v.cut = file, false, "", false
	info, err := c.fs.Stat(c.cred(), c.abs(file), true)
	switch {
	case err != nil && err.Error() == "Permission denied":
		v.setText("")
		v.say("\"%s\" [Permission Denied]", file)
	case err != nil:
		v.setText("")
		v.info = "[New]"
		if !c.isDir(path.Dir(c.abs(file))) {
			v.say("\"%s\" [New DIRECTORY]", file)
		} else {
			v.say("\"%s\" [New]", file)
		}
	case info.Kind == vfs.Dir:
		v.listing(file)
	default:
		text, err := c.readFile(file)
		if err != nil {
			v.setText("")
			v.say("\"%s\" [Permission Denied]", file)
			break
		}
		v.setText(text)
		notes := ""
		if n := (&nanoEditor{c: c}); c.user.UID != 0 && !n.writable(info) {
			v.readonly = true
		}
		if v.readonly {
			notes += "[readonly]"
		}
		if v.noEnd {
			notes += "[noeol]"
		}
		if v.dos {
			notes += "[dos]"
		}
		if notes != "" {
			notes += " "
		}
		lines := len(v.b.lines)
		if text == "" {
			lines = 0
		}
		v.say("\"%s\" %s%dL, %dB", file, notes, lines, len(text))
		v.resume()
	}
	v.b.saved = v.b.lines
}

// listing is what the netrw plugin shows for a directory.
func (v *vimEditor) listing(dir string) {
	c := v.c
	entries, err := c.fs.ReadDir(c.cred(), c.abs(dir))
	full := path.Clean(c.abs(dir))
	lines := []string{
		"\" ============================================================================", "\" Netrw Directory Listing                                        (netrw v173)", "\"   " + full, "\"   Sorted by      name",
		`"   Sort sequence: [\/]$,\<core\%(\.\d\+\)\=\>,\.h$,\.c$,\.cpp$,\~\=\*$,*,\.o$,\.obj$,\.info$,\.swp$,\.bak$,\~$`,
		"\"   Quick Help: <F1>:help  -:go up dir  D:delete  R:rename  s:sort-by  x:special", "\" ==============================================================================", "../", "./",
	}
	var dirs, files []string
	for _, f := range entries {
		switch f.Kind {
		case vfs.Dir:
			dirs = append(dirs, f.Name+"/")
		case vfs.Symlink:
			files = append(files, f.Name+"@")
		default:
			files = append(files, f.Name)
		}
	}
	slices.Sort(dirs)
	slices.Sort(files)
	v.setText(strings.Join(slices.Concat(lines, dirs, files), "\n") + "\n")
	v.directory, v.readonly, v.cut = true, true, true
	v.b.y = 7
	v.say("\"%s\" is a directory", dir)
	if err != nil {
		v.fail("\"%s\" %s", dir, err)
	}
}

// Drawing.

func (v *vimEditor) rows() int { return max(v.scr.height-1, 1) }

func (v *vimEditor) margin() int {
	if !v.number {
		return 0
	}
	return max(3, len(itoa(len(v.b.lines)))) + 1
}

// tall returns how many rows a line takes.
func (v *vimEditor) tall(y int) int {
	if v.cut {
		return 1
	}
	line := v.b.lines[y]
	width := max(v.scr.width-v.margin(), 1)
	if len(line) < width/8 {
		return 1
	}
	r := []rune(line)
	return max(1, (columnOf(r, len(r))+width-1)/width)
}

// bottom returns the first line below the screen.
func (v *vimEditor) bottom() int {
	used, y := 0, v.top
	for y < len(v.b.lines) && used < v.rows() {
		if used += v.tall(y); used > v.rows() && y > v.top {
			break
		}
		y++
	}
	return y
}

func (v *vimEditor) halfway() {
	b := &v.b
	used, above, below := v.tall(b.y), 0, 0
	top, bottom := b.y, b.y
	for top > 0 {
		if above < below {
			n := v.tall(top - 1)
			if used += n; used > v.rows() {
				break
			}
			above += n
			top--
		} else if bottom+1 < len(b.lines) {
			bottom++
			n := v.tall(bottom)
			if used += n; used > v.rows() {
				break
			}
			below += n
		} else {
			below++
		}
	}
	v.top = top
}

func (v *vimEditor) margins() int { return min(5, (v.rows()-1)/2) }

// above returns the first line that has to be seen when the cursor is on y.
func (v *vimEditor) above(y int) int {
	for left := v.margins(); y > 0 && left > 0; {
		y--
		left -= v.tall(y)
	}
	return y
}

// lacking returns how many rows are missing below the cursor.
func (v *vimEditor) lacking() int {
	n, y := 0, v.top
	for ; y <= v.b.y && n <= 3*v.rows(); y++ {
		n += v.tall(y)
	}
	after := 0
	for y = v.b.y + 1; y < len(v.b.lines) && after < v.margins(); y++ {
		after += v.tall(y)
	}
	return n + min(after, v.margins()) - v.rows()
}

// keep moves the cursor to where it can stay without scrolling.
func (v *vimEditor) keep() {
	b := &v.b
	for v.top > 0 && b.y < len(b.lines)-1 && v.above(b.y) < v.top {
		b.y++
	}
	for b.y > v.top && v.lacking() > 0 {
		b.y--
	}
	b.x = firstLetter(b.line())
	v.message = ""
}

// follow scrolls so that the cursor can be seen, with a few lines around it.
func (v *vimEditor) follow() {
	b := &v.b
	b.y = min(max(b.y, 0), len(b.lines)-1)
	line := b.line()
	limit := len(line)
	if v.mode == "" && v.visual == 0 {
		limit--
	}
	b.x = max(min(b.x, limit), 0)
	v.top = min(max(v.top, 0), len(b.lines)-1)
	was := v.top
	if from := v.above(b.y); from < v.top {
		n := 0
		for y := from; y < v.top && n <= v.rows(); y++ {
			n += v.tall(y)
		}
		if n >= v.rows()/2 {
			v.halfway()
			v.top = min(v.top, from)
		} else {
			v.top = from
		}
	} else if more := v.lacking(); more > v.rows()+1 {
		v.halfway()
	} else {
		for v.top < b.y && v.lacking() > 0 {
			v.top++
		}
	}
	if v.top != was && !v.hold {
		v.message = ""
	}
	v.hold = false
}

func (v *vimEditor) ruler() (place, part string) {
	b := &v.b
	line := b.line()
	place = fmt.Sprintf("%d,", b.y+1)
	switch column := columnOf(line, b.x) + 1; {
	case v.none && len(b.lines) == 1 && len(line) == 0 && v.mode == "", len(b.lines) == 1 && len(line) == 0 && b.lines[0] == "" && v.mode == "" && !b.modified && len(b.saved) <= 1 && (len(b.saved) == 0 || b.saved[0] == ""):
		place = "0,0-1"
	case len(line) == 0 && v.mode == "":
		place += "0-1"
	case len(line) == 0:
		place = fmt.Sprintf("%d,1", b.y+1)
		if len(b.lines) == 1 && !b.modified {
			place = "0,1"
		}
	default:
		if b.x < len(line) && line[b.x] == '\t' && v.mode == "" {
			column += 7 - (column-1)%8
		}
		bytes := len(string(line[:b.x])) + 1
		if place += itoa(bytes); bytes != column {
			place += "-" + itoa(column)
		}
	}
	above, below := v.top, len(b.lines)-v.bottom()
	switch {
	case below <= 0 && above == 0:
		part = "All"
	case below <= 0:
		part = "Bot"
	case above == 0:
		part = "Top"
	default:
		part = fmt.Sprintf("%2d%%", above*100/(above+below))
	}
	return place, part
}

// selected returns the range of the visual mode. The end is part of it.
func (v *vimEditor) selected() (y0, x0, y1, x1 int) {
	b := &v.b
	y0, x0, y1, x1 = v.fromY, v.fromX, b.y, b.x
	if y1 < y0 || y1 == y0 && x1 < x0 {
		y0, x0, y1, x1 = y1, x1, y0, x0
	}
	return y0, x0, y1, x1
}

func (v *vimEditor) draw() {
	s, b := v.scr, &v.b
	v.follow()
	s.clear()
	margin := v.margin()
	width := max(s.width-margin, 1)
	row, cy, cx := 0, 0, 0
	y0, x0, y1, x1 := v.selected()
	y := v.top
	for ; y < len(b.lines) && row < v.rows(); y++ {
		height := v.tall(y)
		cut := row+height > v.rows()
		line := []rune(b.lines[y])
		if margin > 0 {
			s.put(row, 0, fmt.Sprintf("%*d ", margin-1, y+1), "33")
		}
		column := 0
		for x := 0; x <= len(line); x++ {
			if y == b.y && x == b.x {
				at := column
				if x < len(line) && line[x] == '\t' && v.mode == "" {
					at += 7 - column%8
				}
				cy, cx = row+at/width, margin+at%width
			}
			style, text := "", ""
			if x < len(line) {
				if text = drawn(line[x], column); line[x] < ' ' && line[x] != '\t' {
					style = "34"
				}
			} else if v.visual == 'V' || y < y1 {
				text = " "
			}
			if v.visual != 0 && y >= y0 && y <= y1 && (v.visual == 'V' || (y > y0 || x >= x0) && (y < y1 || x <= x1)) {
				style = "47"
			} else if x == len(line) {
				text = ""
			}
			for _, r := range text {
				if at := row + column/width; at < v.rows() && (!v.cut || column < width) {
					s.put(at, margin+column%width, string(r), style)
				}
				column++
			}
			if column/width > v.rows() {
				break
			}
		}
		if row += height; cut && y > v.top {
			for x := range s.width {
				s.put(v.rows()-1, x, " ", "")
			}
			s.put(v.rows()-1, 0, "@@@", "94")
		}
	}
	for ; row < v.rows(); row++ {
		s.put(row, 0, "~", "94")
	}
	last := s.height - 1
	mode := v.mode
	switch v.visual {
	case 'v':
		mode = "VISUAL"
	case 'V':
		mode = "VISUAL LINE"
	}
	if mode != "" {
		s.put(last, 0, "-- "+mode+" --", "1")
	} else {
		message := []rune(v.message)
		if limit := s.width - 20; len(message) > limit && limit > 1 {
			message = append([]rune{'<'}, message[len(message)-limit+1:]...)
		}
		s.put(last, 0, string(message), v.style)
	}
	if v.macro != 0 {
		s.put(last, len([]rune(v.message)), "recording @"+string(v.macro), "1")
	}
	place, part := v.ruler()
	for x := max(s.width-18, 0); x < s.width; x++ {
		s.put(last, x, " ", "")
	}
	s.put(last, s.width-28, v.pending, "")
	s.put(last, s.width-18, place, "")
	s.put(last, max(s.width-4, s.width-18+len(place)+1), part, "")
	if v.splash {
		v.welcome()
	}
	s.flush(cy, cx)
}

func (v *vimEditor) welcome() {
	s := v.scr
	lines := []string{"VIM - Vi IMproved", "", "version 9.1.697", "by Bram Moolenaar et al.", "Modified by team+vim@tracker.debian.org", "Vim is open source and freely distributable", "", "Help poor children in Uganda!", "type  :help iccf<Enter>       for information ", "", "type  :q<Enter>               to exit         ", "type  :help<Enter>  or  <F1>  for on-line help", "type  :help version9<Enter>   for version info"}
	if s.height < 18 || s.width < 50 {
		return
	}
	row := (s.height - 14) / 2
	for i, line := range lines {
		x := (s.width - len(line)) / 2
		for line != "" {
			at := strings.Index(line, "<")
			if at < 0 {
				at = len(line)
			}
			x = s.put(row+i, x, line[:at], "")
			end := strings.Index(line, ">") + 1
			if line = line[at:]; line != "" {
				x = s.put(row+i, x, line[:end-at], "34")
				line = line[end-at:]
			}
		}
	}
}

// Keys.

func (v *vimEditor) key() press {
	if v.err != nil || v.quit {
		return press{name: "esc"}
	}
	if v.steps++; v.steps > 200_000 { // a macro that runs itself
		v.kb.queue, v.steps = nil, 0
	}
	for {
		if !v.kb.waiting() {
			v.steps = 0
			v.draw()
		}
		key, err := v.kb.next()
		if err == errResized {
			v.scr.resize()
			continue
		}
		if err != nil {
			v.err = err
			return press{name: "esc"}
		}
		v.recorded = append(v.recorded, key)
		if v.macro != 0 && len(v.taped) < 10_000 {
			v.taped = append(v.taped, key)
		}
		return key
	}
}

// more reads another key of the same command.
func (v *vimEditor) more() rune {
	key := v.key()
	if key.name != "" || key.ctrl('C') {
		return 27
	}
	v.pending += string(key.r)
	return key.r
}

// place is where a motion leads.
type place struct {
	y, x      int
	whole     bool // the motion covers lines
	inclusive bool
	ok        bool
	fromY     int // of a text object
	fromX     int
	object    bool
}

func class(r rune, big bool) int {
	switch {
	case unicode.IsSpace(r):
		return 0
	case big || isWordRune(r):
		return 1
	}
	return 2
}

func (v *vimEditor) wordForward(y, x int, big bool) (int, int) {
	line := []rune(v.b.lines[y])
	if x < len(line) {
		kind := class(line[x], big)
		for x < len(line) && kind != 0 && class(line[x], big) == kind {
			x++
		}
	}
	for {
		for x < len(line) && class(line[x], big) == 0 {
			x++
		}
		if x < len(line) {
			return y, x
		}
		if y == len(v.b.lines)-1 {
			return y, len(line)
		}
		y, x = y+1, 0
		if line = []rune(v.b.lines[y]); len(line) == 0 {
			return y, 0
		}
	}
}

func (v *vimEditor) wordBack(y, x int, big bool) (int, int) {
	line := []rune(v.b.lines[y])
	x = min(x, len(line))
	for {
		for x > 0 && class(line[x-1], big) == 0 {
			x--
		}
		if x > 0 {
			break
		}
		if y == 0 {
			return 0, 0
		}
		y--
		if line = []rune(v.b.lines[y]); len(line) == 0 {
			return y, 0
		}
		x = len(line)
	}
	for kind := class(line[x-1], big); x > 0 && class(line[x-1], big) == kind; {
		x--
	}
	return y, x
}

func (v *vimEditor) wordEnd(y, x int, big bool) (int, int) {
	line := []rune(v.b.lines[y])
	x++
	for {
		for x < len(line) && class(line[x], big) == 0 {
			x++
		}
		if x < len(line) {
			break
		}
		if y == len(v.b.lines)-1 {
			return y, max(0, len(line)-1)
		}
		y, x = y+1, 0
		line = []rune(v.b.lines[y])
	}
	for kind := class(line[x], big); x+1 < len(line) && class(line[x+1], big) == kind; {
		x++
	}
	return y, x
}

func firstLetter(line []rune) int {
	for i, r := range line {
		if !unicode.IsSpace(r) {
			return i
		}
	}
	return max(0, len(line)-1)
}

// motion interprets a key as a movement.
func (v *vimEditor) motion(key press, count int, given bool) (p place, known bool) {
	b := &v.b
	line := b.line()
	p = place{y: b.y, x: b.x, ok: true, fromY: b.y, fromX: b.x}
	keep := false
	defer func() {
		if known && p.ok && !keep && v.err == nil {
			l := []rune(v.b.lines[min(p.y, len(v.b.lines)-1)])
			v.want = columnOf(l, p.x)
		}
	}()
	vertical := func(by int) {
		p.whole, keep = true, true
		if p.y = b.y + by; p.y < 0 || p.y >= len(b.lines) {
			p.ok = by != 1 && by != -1 && len(b.lines) > 1
			p.y = min(max(p.y, 0), len(b.lines)-1)
		}
		target := []rune(b.lines[p.y])
		p.x = min(indexAt(target, v.want), max(0, len(target)-1))
	}
	toLine := func(y int) {
		p.whole = true
		p.y = min(max(y, 0), len(b.lines)-1)
		p.x = firstLetter([]rune(b.lines[p.y]))
	}
	switch key.name {
	case "left":
		key.r = 'h'
	case "right":
		key.r = 'l'
	case "up":
		key.r = 'k'
	case "down":
		key.r = 'j'
	case "home":
		key.r = '0'
	case "end":
		key.r = '$'
	case "nextword":
		key.r = 'w'
	case "previousword":
		key.r = 'b'
	case "":
	default:
		return p, false
	}
	switch r := key.r; r {
	case 'h', 8, 127:
		if p.x = b.x - count; p.x < 0 {
			p.x = 0
			if p.ok = b.x > 0; r != 'h' && b.y > 0 {
				p.y, p.ok = b.y-1, true
				p.x = max(0, len([]rune(b.lines[p.y]))-1)
			}
		}
	case 'l', ' ':
		if p.x = min(b.x+count, len(line)); b.x >= len(line)-1 {
			p.ok = v.pending != "" && len(line) > 0
			if r == ' ' && b.y < len(b.lines)-1 {
				p.y, p.x, p.ok = b.y+1, 0, true
			}
		}
	case 'j', 'N' & 31, '\n':
		vertical(count)
	case 'k', 'P' & 31:
		vertical(-count)
	case '\r', '+':
		toLine(b.y + count)
		p.ok = b.y < len(b.lines)-1
	case '-':
		toLine(b.y - count)
		p.ok = b.y > 0
	case '_':
		toLine(b.y + count - 1)
	case '0':
		p.x = 0
	case '^':
		p.x = firstLetter(line)
	case '|':
		p.x = min(count-1, max(0, len(line)-1))
	case '$':
		p.y = min(b.y+count-1, len(b.lines)-1)
		p.x, p.inclusive = max(0, len([]rune(b.lines[p.y]))-1), true
		v.want, keep = 1<<30, true
	case 'w', 'W':
		for range count {
			p.y, p.x = v.wordForward(p.y, p.x, r == 'W')
		}
		p.ok = p.y != b.y || p.x != b.x
	case 'b', 'B':
		for range count {
			p.y, p.x = v.wordBack(p.y, p.x, r == 'B')
		}
		p.ok = p.y != b.y || p.x != b.x
	case 'e', 'E':
		for range count {
			p.y, p.x = v.wordEnd(p.y, p.x, r == 'E')
		}
		p.inclusive = true
	case 'G':
		if y := len(b.lines) - 1; given {
			toLine(count - 1)
		} else {
			toLine(y)
		}
	case 'g':
		switch v.more() {
		case 'g':
			toLine(count - 1)
		case 'j':
			vertical(count)
		case 'k':
			vertical(-count)
		case '_':
			p.inclusive = true
			for p.x = len(line) - 1; p.x > 0 && unicode.IsSpace(line[p.x]); p.x-- {
			}
			p.x = max(p.x, 0)
		case 'e':
			y, x := v.wordBack(b.y, b.x, false)
			y, x = v.wordBack(y, x, false)
			p.y, p.x = v.wordEnd(y, x, false)
			p.inclusive = true
		default:
			return p, false
		}
	case 'H':
		toLine(v.top + count - 1 + v.margins()*boolInt(v.top > 0))
	case 'M':
		toLine((v.top + v.bottom() - 1) / 2)
	case 'L':
		toLine(v.bottom() - count - v.margins()*boolInt(v.bottom() < len(b.lines)))
	case 'f', 'F', 't', 'T':
		letter := v.more()
		v.find = [2]rune{r, letter}
		p.x, p.ok = v.findLetter(line, r, letter, count, false)
		p.inclusive = r == 'f' || r == 't'
	case ';', ',':
		command := v.find[0]
		if command == 0 {
			p.ok = false
			break
		}
		if r == ',' {
			command ^= 'a' ^ 'A'
		}
		p.x, p.ok = v.findLetter(line, command, v.find[1], count, true)
		p.inclusive = command == 'f' || command == 't'
	case '{', '}':
		step := 1
		if r == '{' {
			step = -1
		}
		p.x = 0
		for range count {
			for p.y += step; p.y > 0 && p.y < len(b.lines)-1 && b.lines[p.y] != ""; {
				p.y += step
			}
		}
		if p.y >= len(b.lines) {
			p.y = len(b.lines) - 1
		}
		p.y = max(p.y, 0)
		if r == '}' && b.lines[p.y] != "" {
			p.x = max(0, len([]rune(b.lines[p.y]))-1)
		}
	case '%':
		if given {
			toLine((count*len(b.lines)+99)/100 - 1)
			break
		}
		p.y, p.x, p.ok = v.match(b.y, b.x)
		p.inclusive = true
	case 'n', 'N':
		if v.pattern == "" {
			v.fail("E35: No previous regular expression")
			p.ok = false
			break
		}
		for range min(count, 1000) {
			if p.y, p.x, p.ok = v.search(p.y, p.x, v.back != (r == 'N')); !p.ok {
				break
			}
		}
	case '*', '#':
		start, end := b.x, b.x
		for start < len(line) && !isWordRune(line[start]) {
			start++
		}
		if start == len(line) {
			v.fail("E348: No string under cursor")
			p.ok = false
			break
		}
		for end = start; end < len(line) && isWordRune(line[end]); end++ {
		}
		for start > 0 && isWordRune(line[start-1]) {
			start--
		}
		v.pattern, v.back = `\<`+string(line[start:end])+`\>`, r == '#'
		v.say("/%s", v.pattern)
		p.y, p.x, p.ok = v.search(b.y, start, v.back)
	case '/', '?':
		text, ok := v.prompt(string(r), "")
		if !ok {
			p.ok = false
			break
		}
		pattern, _, _ := strings.Cut(text, string(r))
		if pattern != "" {
			v.pattern = pattern
		}
		v.back = r == '?'
		if v.pattern == "" {
			v.fail("E35: No previous regular expression")
			p.ok = false
			break
		}
		v.say("%c%s", r, v.pattern)
		p.y, p.x, p.ok = v.search(b.y, b.x, v.back)
	case '\'', '`':
		mark, ok := v.marks[v.more()]
		if !ok {
			v.fail("E20: Mark not set")
			p.ok = false
			break
		}
		p.y, p.x = min(mark[0], len(b.lines)-1), mark[1]
		if r == '\'' {
			toLine(p.y)
		}
	default:
		return p, false
	}
	return p, true
}

func (v *vimEditor) findLetter(line []rune, command, letter rune, count int, again bool) (int, bool) {
	x, step := v.b.x, 1
	if command == 'F' || command == 'T' {
		step = -1
	}
	till := command == 't' || command == 'T'
	if till && again && x+step >= 0 && x+step < len(line) && line[x+step] == letter {
		x += step
	}
	for x += step; x >= 0 && x < len(line); x += step {
		if line[x] == letter {
			if count--; count == 0 {
				if till {
					x -= step
				}
				return x, true
			}
		}
	}
	return v.b.x, false
}

const brackets = "()[]{}"

// match finds the other one of a pair of brackets.
func (v *vimEditor) match(y, x int) (int, int, bool) {
	line := []rune(v.b.lines[y])
	for x < len(line) && !strings.ContainsRune(brackets, line[x]) {
		x++
	}
	if x >= len(line) {
		return v.b.y, v.b.x, false
	}
	at := strings.IndexRune(brackets, line[x])
	step := 1 - at%2*2
	open, other := rune(brackets[at]), rune(brackets[at+step])
	depth := 0
	for n := 0; n < 1<<20; n++ {
		if x >= 0 && x < len(line) {
			if line[x] == open {
				depth++
			} else if line[x] == other {
				if depth--; depth == 0 {
					return y, x, true
				}
			}
		}
		if x += step; x < 0 || x >= len(line) {
			if y += step; y < 0 || y >= len(v.b.lines) {
				break
			}
			if line = []rune(v.b.lines[y]); step > 0 {
				x = 0
			} else {
				x = len(line) - 1
			}
		}
	}
	return v.b.y, v.b.x, false
}

// object finds what iw, a" and the like stand for.
func (v *vimEditor) object(around bool) (p place) {
	b := &v.b
	line := b.line()
	p = place{y: b.y, fromY: b.y, object: true, inclusive: true}
	switch r := v.more(); r {
	case 'w', 'W':
		if len(line) == 0 {
			return p
		}
		x := min(b.x, len(line)-1)
		from, to := x, x
		kind := class(line[x], r == 'W')
		for from > 0 && class(line[from-1], r == 'W') == kind {
			from--
		}
		for to+1 < len(line) && class(line[to+1], r == 'W') == kind {
			to++
		}
		if around {
			end := to
			for end+1 < len(line) && class(line[end+1], false) == 0 {
				end++
			}
			if end == to {
				for from > 0 && class(line[from-1], false) == 0 {
					from--
				}
			}
			to = end
		}
		p.fromX, p.x, p.ok = from, to, true
	case '"', '\'', '`':
		open := -1
		for x, letter := range line {
			if letter != r {
				continue
			}
			if open < 0 {
				open = x
				continue
			}
			if x >= b.x {
				p.fromX, p.x, p.ok = open, x, true
				if !around {
					p.fromX, p.x = open+1, x-1
				}
				return p
			}
			open = -1
		}
	case '(', ')', 'b', '[', ']', '{', '}', 'B', '<', '>':
		at := map[rune]int{'(': 0, ')': 0, 'b': 0, '[': 2, ']': 2, '{': 4, '}': 4, 'B': 4}[r]
		open, other := rune(brackets[at]), rune(brackets[at+1])
		y, x, depth := b.y, b.x, 0
		if x < len(line) && line[x] == other {
			x--
		}
		for range 1 << 20 {
			if x < 0 {
				if y--; y < 0 {
					return p
				}
				line = []rune(b.lines[y])
				x = len(line)
			} else if x < len(line) {
				if line[x] == other {
					depth++
				} else if line[x] == open {
					if depth == 0 {
						break
					}
					depth--
				}
			}
			x--
		}
		if y < 0 || x < 0 {
			return p
		}
		toY, toX, ok := v.match(y, x)
		if !ok {
			return p
		}
		p.fromY, p.fromX, p.y, p.x, p.ok = y, x, toY, toX, true
		if !around {
			if p.fromX++; p.fromX >= len([]rune(b.lines[y])) && toY > y {
				p.fromY, p.fromX = y+1, 0
			}
			if p.x--; p.x < 0 && p.y > p.fromY {
				p.y--
				p.x, p.whole = max(0, len([]rune(b.lines[p.y]))-1), true
			}
		}
	case 'p':
		from, to := b.y, b.y
		blank := b.lines[b.y] == ""
		for from > 0 && (b.lines[from-1] == "") == blank {
			from--
		}
		for to+1 < len(b.lines) && (b.lines[to+1] == "") == blank {
			to++
		}
		for around && to+1 < len(b.lines) && b.lines[to+1] == "" {
			to++
		}
		p.fromY, p.y, p.whole, p.ok = from, to, true, true
	}
	return p
}

func (v *vimEditor) regexp(pattern string) (*regexp.Regexp, bool) {
	prefix := "(?m)"
	if v.ignore || strings.Contains(pattern, `\c`) {
		prefix = "(?mi)"
		pattern = strings.ReplaceAll(pattern, `\c`, "")
	}
	pattern = strings.NewReplacer(`\<`, `\b`, `\>`, `\b`).Replace(pattern)
	if rest, ok := strings.CutPrefix(pattern, `\v`); ok {
		rx, err := regexp.Compile(prefix + rest)
		return rx, err == nil
	}
	rx, err := regexp.Compile(prefix + basicRegexp(strings.ReplaceAll(pattern, `\=`, `\?`)))
	if err != nil {
		rx, err = regexp.Compile(prefix + regexp.QuoteMeta(pattern))
	}
	return rx, err == nil
}

func (v *vimEditor) search(y, x int, back bool) (int, int, bool) {
	rx, ok := v.regexp(v.pattern)
	if !ok {
		v.fail("E486: Pattern not found: %s", v.pattern)
		return y, x, false
	}
	lines := v.b.lines
	for step := 0; step <= len(lines) && v.c.alive(); step++ {
		at := (y + step) % len(lines)
		if back {
			at = ((y-step)%len(lines) + len(lines)) % len(lines)
		}
		found := -1
		for _, m := range rx.FindAllStringIndex(lines[at], -1) {
			column := len([]rune(lines[at][:m[0]]))
			switch {
			case step == 0 && !back && column <= x, step == 0 && back && column >= x:
				continue
			case step == len(lines) && !back && column > x, step == len(lines) && back && column < x:
				continue
			}
			if found = column; !back {
				break
			}
		}
		if found < 0 {
			continue
		}
		if !back && (at < y || step == len(lines)) {
			v.say("search hit BOTTOM, continuing at TOP")
			v.style, v.hold = vimWarning, true
		} else if back && (at > y || step == len(lines)) {
			v.say("search hit TOP, continuing at BOTTOM")
			v.style, v.hold = vimWarning, true
		}
		return at, found, true
	}
	v.fail("E486: Pattern not found: %s", v.pattern)
	return y, x, false
}

// Commands.

func (v *vimEditor) bell() {
	v.kb.queue, v.repeats = nil, false
}

func (v *vimEditor) mayChange() bool {
	if v.directory {
		v.fail("E21: Cannot make changes, 'modifiable' is off")
		return false
	}
	if v.readonly && !v.b.modified {
		v.say("W10: Warning: Changing a readonly file")
		v.style = vimWarning
	}
	return true
}

func (v *vimEditor) store(name rune, r vimRegister, deleted bool) {
	if name == '_' {
		return
	}
	v.registers['"'] = r
	if name != 0 {
		if unicode.IsUpper(name) {
			old := v.registers[unicode.ToLower(name)]
			r = vimRegister{old.text + r.text, old.whole || r.whole}
			name = unicode.ToLower(name)
		}
		v.registers[name] = r
	} else if !deleted {
		v.registers['0'] = r
	}
}

func (v *vimEditor) report(before int) {
	switch n := len(v.b.lines) - before; {
	case n > 2:
		v.say("%d more lines", n)
		v.hold = true
	case n < -2:
		v.say("%d fewer lines", -n)
		v.hold = true
	case n < 0:
		v.message = ""
	}
}

// operate runs an operator on a range.
func (v *vimEditor) operate(operator rune, p place, name rune) {
	b := &v.b
	y0, x0, y1, x1 := p.fromY, p.fromX, p.y, p.x
	if y1 < y0 || y1 == y0 && x1 < x0 {
		y0, x0, y1, x1 = y1, x1, y0, x0
	}
	if p.inclusive {
		x1++
	} else if !p.whole && y1 > y0 && x1 == 0 { // as Vim does for "dw" on the last word
		y1--
		x1 = len([]rune(b.lines[y1]))
	}
	if operator != 'y' && !v.mayChange() {
		return
	}
	before := len(b.lines)
	if operator == '>' || operator == '<' || p.whole {
		text := strings.Join(b.lines[y0:y1+1], "\n") + "\n"
		switch operator {
		case 'y':
			v.store(name, vimRegister{text, true}, false)
			if y0 != b.y {
				b.y = y0
			}
			if n := y1 - y0 + 1; n > 2 {
				v.say("%d lines yanked", n)
			}
		case 'd':
			v.store(name, vimRegister{text, true}, true)
			b.begin("", false)
			b.y = y0
			b.replace(y0, y1+1)
			b.y = min(y0, len(b.lines)-1)
			b.x = firstLetter(b.line())
			b.touched()
			b.commit()
			v.report(before)
			if len(b.lines) == 1 && b.lines[0] == "" {
				v.say("--No lines in buffer--")
				v.none = true
			}
		case 'c':
			v.store(name, vimRegister{text, true}, true)
			b.begin("", false)
			b.y, b.x = y0, 0
			b.replace(y0, y1+1, "")
			b.touched()
			v.insertMode()
		case '>', '<':
			b.begin("", false)
			for y := y0; y <= y1; y++ {
				line := b.lines[y]
				if operator == '>' && line != "" {
					line = "\t" + line
				} else if operator == '<' {
					if short := strings.TrimPrefix(line, "\t"); short != line {
						line = short
					} else {
						line = line[min(8, len(line)-len(strings.TrimLeft(line, " "))):]
					}
				}
				b.replace(y, y+1, line)
			}
			b.y = y0
			b.x = firstLetter(b.line())
			b.touched()
			b.commit()
			if n := y1 - y0 + 1; n > 2 {
				v.say("%d lines %ced 1 time", n, operator)
			}
		case '~', 'u', 'U':
			b.begin("", false)
			for y := y0; y <= y1; y++ {
				b.replace(y, y+1, changeCase(b.lines[y], operator))
			}
			b.touched()
			b.commit()
		}
		return
	}
	switch operator {
	case 'y':
		y, x := b.y, b.x
		kept := b.lines
		text := b.cut(y0, x0, y1, x1)
		b.lines = kept
		b.y, b.x = y, x
		if y0 < y || y0 == y && x0 < x || p.object {
			b.y, b.x = y0, x0
		}
		v.store(name, vimRegister{text, false}, false)
	case 'd', 'c':
		b.begin("", false)
		v.store(name, vimRegister{b.cut(y0, x0, y1, x1), false}, true)
		b.touched()
		if operator == 'c' {
			v.insertMode()
			return
		}
		b.commit()
		v.report(before)
	default:
		b.begin("", false)
		text := b.cut(y0, x0, y1, x1)
		b.insert(changeCase(text, operator))
		b.y, b.x = y0, x0
		b.touched()
		b.commit()
	}
	v.want = columnOf(b.line(), b.x)
}

func changeCase(s string, operator rune) string {
	return strings.Map(func(r rune) rune {
		switch {
		case operator == 'u' || operator == '~' && unicode.IsUpper(r):
			return unicode.ToLower(r)
		}
		return unicode.ToUpper(r)
	}, s)
}

func (v *vimEditor) put(name rune, count int, after bool) {
	if name == 0 {
		name = '"'
	}
	r, ok := v.registers[unicode.ToLower(name)]
	if !ok || r.text == "" {
		v.fail("E353: Nothing in register %c", name)
		return
	}
	if !v.mayChange() {
		return
	}
	if count = min(count, 10_000); len(r.text)*count > maxValue {
		return
	}
	b := &v.b
	before := len(b.lines)
	b.begin("", false)
	if r.whole {
		lines := strings.Split(strings.TrimSuffix(strings.Repeat(r.text, count), "\n"), "\n")
		at := b.y
		if after {
			at++
		}
		b.replace(at, at, lines...)
		b.y = min(at, len(b.lines)-1)
		b.x = firstLetter(b.line())
	} else {
		if after && len(b.line()) > 0 {
			b.x++
		}
		y, x := b.y, b.x
		b.insert(strings.Repeat(r.text, count))
		if strings.Contains(r.text, "\n") {
			b.y, b.x = y, x
		} else {
			b.x--
		}
	}
	b.touched()
	b.commit()
	v.report(before)
	v.want = columnOf(b.line(), max(b.x, 0))
}

// command reads and runs one command of the normal or visual mode.
func (v *vimEditor) command() {
	v.pending = ""
	v.recorded = nil
	if !v.repeats {
		v.b.commit()
	}
	b := &v.b
	key := v.key()
	v.splash = false
	if v.repeats && len(v.kb.queue) == 0 {
		v.repeats = false
	}
	var name rune
	count, given := 1, false
	number := func() {
		for key.name == "" && (key.r >= '1' && key.r <= '9' || given && key.r == '0') {
			if !given {
				count = 0
			}
			given = true
			count = min(count*10+int(key.r-'0'), 99_999_999)
			v.pending += string(key.r)
			key = v.key()
		}
	}
	number()
	for key.name == "" && key.r == '"' {
		v.pending += `"`
		name = v.more()
		key = v.key()
		number()
	}
	change := func() {
		if v.err == nil && !v.quit {
			v.last = v.recorded
		}
	}
	page := func(down bool) {
		if down {
			if v.top == len(b.lines)-1 {
				v.bell()
				return
			}
			v.top = min(max(v.bottom()-2, v.top+1), len(b.lines)-1)
		} else {
			if v.top == 0 {
				v.bell()
				return
			}
			used, bottom := 0, min(v.top+2, len(b.lines))
			for v.top = bottom; v.top > 0; v.top-- {
				if used += v.tall(v.top - 1); used > v.rows() {
					break
				}
			}
			v.top = min(v.top, bottom-1)
		}
		b.y = min(max(b.y, v.top), len(b.lines)-1)
		v.keep()
	}
	half := func(down bool) {
		if given {
			v.scroll = min(count, v.rows())
		}
		n := cmp.Or(v.scroll, max(v.rows()/2, 1))
		if down && b.y == len(b.lines)-1 || !down && b.y == 0 {
			v.bell()
			return
		}
		left, steps := n, n
		if down {
			for v.bottom() < len(b.lines) && (left == n || v.tall(v.top) <= left) && left > 0 {
				left -= v.tall(v.top)
				v.top++
			}
			for ; steps > 0 && b.y < len(b.lines)-1; b.y++ {
				steps -= v.tall(b.y)
			}
		} else {
			for v.top > 0 && (left == n || v.tall(v.top-1) <= left) && left > 0 {
				v.top--
				left -= v.tall(v.top)
			}
			for ; steps > 0 && b.y > 0; b.y-- {
				steps -= v.tall(b.y - 1)
			}
		}
		v.keep()
	}
	switch key.name {
	case "pagedown":
		page(true)
		return
	case "pageup":
		page(false)
		return
	case "delete":
		key = press{r: 'x'}
	case "insert":
		key = press{r: 'i'}
	case "f1":
		v.ex("help")
		return
	case "paste":
		b.begin("", false)
		b.insert(key.text)
		b.touched()
		b.commit()
		return
	case "esc":
		v.visual = 0
		return
	}
	if key.ctrl('C') {
		if v.visual != 0 {
			v.visual = 0
			return
		}
		v.say("Type  :qa  and press <Enter> to exit Vim")
		if b.modified {
			v.say("Type  :qa!  and press <Enter> to abandon all changes and exit Vim")
		}
		v.hold = true
		return
	}
	if v.visual != 0 && v.selection(key, count, given, name) {
		return
	}
	v.pending += string(key.r)
	if key.name != "" || !strings.ContainsRune("dcy<>=!", key.r) {
		if key.name != "" {
			v.pending = ""
		}
		held := v.pending
		if len(held) == 1 {
			v.pending = "" // so that motions know they are on their own
		}
		if p, known := v.motion(key, count, given); known {
			if !p.ok {
				v.bell()
				return
			}
			if p.y != b.y && strings.ContainsRune("GgnN/?*#%HML'`{}", key.r) {
				v.marks['\''], v.marks['`'] = [2]int{b.y, b.x}, [2]int{b.y, b.x}
			}
			b.y, b.x = p.y, p.x
			return
		}
		v.pending = held
	}
	line := b.line()
	switch r := key.r; r {
	case 'd', 'c', 'y', '<', '>':
		second := v.key()
		key, given2 := second, given
		inner := 1
		if second.name == "" && second.r >= '1' && second.r <= '9' {
			inner = 0
			for key.name == "" && key.r >= '0' && key.r <= '9' {
				inner = min(inner*10+int(key.r-'0'), 99_999_999)
				key = v.key()
			}
			given2 = true
		}
		total := min(count*inner, 99_999_999)
		var p place
		known := true
		v.pending += string(key.r)
		switch {
		case key.name == "" && key.r == r:
			last := min(b.y+total-1, len(b.lines)-1)
			p = place{y: last, fromY: b.y, whole: true, ok: b.y+total <= len(b.lines) || total == 1}
			if !p.ok && r != 'd' && r != 'y' && r != 'c' {
				p.ok = true
			}
			p.ok = true
		case key.name == "" && (key.r == 'i' || key.r == 'a'):
			p = v.object(key.r == 'a')
		case r == 'c' && key.name == "" && (key.r == 'w' || key.r == 'W') && b.x < len(line) && !unicode.IsSpace(line[b.x]):
			// "cw" leaves the space after the word.
			y, x := b.y, b.x-1
			for range total {
				y, x = v.wordEnd(y, x, key.r == 'W')
			}
			if total == 1 {
				x = b.x
				for kind := class(line[x], key.r == 'W'); x+1 < len(line) && class(line[x+1], key.r == 'W') == kind; {
					x++
				}
				y = b.y
			}
			p = place{y: y, x: x, fromY: b.y, fromX: b.x, inclusive: true, ok: true}
		default:
			if p, known = v.motion(key, total, given2); known && key.r == 'w' && p.y > b.y && p.x == firstLetter([]rune(b.lines[p.y])) {
				p.y, p.x = b.y, len(line)
			}
		}
		if !known || !p.ok {
			v.bell()
			return
		}
		v.operate(r, p, name)
		if r != 'y' {
			change()
		}
	case 'x', 'X', 'D', 'C', 's':
		p := place{y: b.y, fromY: b.y, fromX: b.x, x: min(b.x+count, len(line)), ok: true}
		switch r {
		case 'X':
			p.fromX, p.x = max(0, b.x-count), b.x
		case 'D', 'C':
			p.x = len(line)
		}
		if p.fromX == p.x && (r == 'x' || r == 'X' || r == 'D') {
			v.bell()
			return
		}
		operator := 'd'
		if r == 'C' || r == 's' {
			operator = 'c'
		}
		v.operate(operator, p, name)
		change()
	case 'S':
		v.operate('c', place{y: min(b.y+count-1, len(b.lines)-1), fromY: b.y, whole: true}, name)
		change()
	case 'Y':
		v.operate('y', place{y: min(b.y+count-1, len(b.lines)-1), fromY: b.y, whole: true}, name)
	case 'p', 'P':
		v.put(name, count, r == 'p')
		change()
	case 'i', 'a', 'I', 'A', 'o', 'O':
		if !v.mayChange() {
			return
		}
		b.begin("", false)
		switch r {
		case 'a':
			b.x = min(b.x+1, len(line))
		case 'I':
			if b.x = firstLetter(line); len(line) > 0 && unicode.IsSpace(line[b.x]) {
				b.x = len(line)
			}
		case 'A':
			b.x = len(line)
		case 'o':
			b.replace(b.y+1, b.y+1, "")
			b.y, b.x = b.y+1, 0
			b.touched()
		case 'O':
			b.replace(b.y, b.y, "")
			b.x = 0
			b.touched()
		}
		v.insertMode()
		change()
	case 'R':
		if v.mayChange() {
			b.begin("", false)
			v.mode = "REPLACE"
			v.typing()
			change()
		}
	case 'r':
		letter := v.key()
		if letter.name != "" || letter.r == 27 || b.x+count > len(line) || !v.mayChange() {
			v.bell()
			return
		}
		b.begin("", false)
		b.cut(b.y, b.x, b.y, b.x+count)
		if letter.r == '\r' {
			b.insert("\n")
		} else {
			b.insert(strings.Repeat(string(letter.r), count))
			b.x--
		}
		b.touched()
		b.commit()
		change()
	case '~':
		if b.x < len(line) && v.mayChange() {
			end := min(b.x+count, len(line))
			b.begin("", false)
			b.insert(changeCase(b.cut(b.y, b.x, b.y, end), '~'))
			b.touched()
			b.commit()
			change()
		}
	case 'J':
		if b.y == len(b.lines)-1 {
			v.bell()
			return
		}
		if v.mayChange() {
			v.join(b.y, max(count-1, 1), true)
			change()
		}
	case 'u':
		for range min(count, maxUndo) {
			if ch, ok := b.undo(); ok {
				v.undone(ch, true)
			} else {
				v.say("Already at oldest change")
				break
			}
		}
	case 'R' & 31:
		for range min(count, maxUndo) {
			if ch, ok := b.redo(); ok {
				v.undone(ch, false)
			} else {
				v.say("Already at newest change")
				break
			}
		}
	case '.':
		if len(v.last) > 0 && len(v.kb.queue) < 100_000 {
			for range min(count, 1000) {
				v.kb.queue = append(slices.Clone(v.last), v.kb.queue...)
			}
			v.repeats = true
		}
	case 'v', 'V', 'V' & 31:
		v.visual, v.fromY, v.fromX = 'v', b.y, b.x
		if r == 'V' {
			v.visual = 'V'
		}
		v.message = ""
	case 'D' & 31:
		half(true)
	case 'U' & 31:
		half(false)
	case 'F' & 31:
		page(true)
	case 'B' & 31:
		page(false)
	case 'E' & 31:
		if v.top = min(v.top+count, len(b.lines)-1); b.y < v.top+v.margins() {
			b.y = min(v.top+v.margins(), len(b.lines)-1)
		}
		v.message = ""
	case 'Y' & 31:
		v.top = max(v.top-count, 0)
		b.y = min(b.y, max(v.bottom()-1-v.margins(), 0))
		v.message = ""
	case 'z':
		switch v.more() {
		case 'z', '.':
			v.top = b.y
			for used := v.rows() / 2; v.top > 0 && used > 0; {
				v.top--
				used -= v.tall(v.top)
			}
		case 't', '\r':
			v.top = max(0, b.y-v.margins())
		case 'b', '-':
			v.top = max(0, b.y-v.rows()+1+v.margins())
		}
	case 'g':
		switch v.recorded[len(v.recorded)-1].r {
		case 'v':
			v.visual = 'v'
		case 'J':
			v.join(b.y, max(count-1, 1), false)
		case 'U', 'u', '~':
			v.operate(v.recorded[len(v.recorded)-1].r, place{y: b.y, fromY: b.y, whole: true}, 0)
		}
	case 'm':
		v.marks[v.more()] = [2]int{b.y, b.x}
	case 'q':
		if v.macro != 0 {
			v.macros[v.macro] = v.taped[:max(0, len(v.taped)-1)]
			v.macro = 0
			v.message = ""
		} else if letter := v.more(); letter != 27 {
			v.macro, v.taped = letter, nil
			v.message = ""
		}
	case '@':
		letter := v.more()
		keys := v.macros[letter]
		if len(v.kb.queue) < 100_000 && len(keys) > 0 {
			for range min(count, 100_000/len(keys)+1) {
				v.kb.queue = append(slices.Clone(keys), v.kb.queue...)
			}
		}
	case 'Z':
		switch v.more() {
		case 'Z':
			v.ex("x")
		case 'Q':
			v.ex("q!")
		}
	case 'A' & 31, 'X' & 31:
		by := count
		if r == 'X'&31 {
			by = -count
		}
		if v.mayChange() {
			v.add(by)
			change()
		}
	case 'G' & 31:
		text := cmpOr(v.file, "[No Name]")
		if b.modified {
			text = "\"" + text + "\" [Modified]"
		} else {
			text = "\"" + text + "\""
		}
		if len(b.lines) == 1 && b.lines[0] == "" {
			v.say("%s --No lines in buffer--", text)
		} else {
			v.say("%s %d line%s --%d%%--", text, len(b.lines), plural(len(b.lines)), (b.y+1)*100/len(b.lines))
		}
	case 'L' & 31:
		v.scr.stale = true
		v.message = ""
	case ':':
		prefix := ""
		if given {
			prefix = "."
			if count > 1 {
				prefix = ".,.+" + itoa(count-1)
			}
		}
		if text, ok := v.prompt(":", prefix); ok {
			v.say(":%s", text)
			v.ex(text)
		}
	default:
		v.bell()
	}
}

func (v *vimEditor) undone(ch textChange, back bool) {
	n := len(ch.after) - len(ch.before)
	if v.none && back && len(ch.after) == 1 {
		n--
	}
	v.none = false
	number, direction := ch.number, "after"
	if back {
		n, direction = -n, "before"
	}
	what := ""
	switch {
	case n == 1:
		what = "1 more line"
	case n == -1:
		what = "1 line less"
	case n > 1:
		what = fmt.Sprintf("%d more lines", n)
	case n < -1:
		what = fmt.Sprintf("%d fewer lines", -n)
	default:
		changed := len(ch.after)
		what = fmt.Sprintf("%d change%s", changed, plural(changed))
	}
	ago := time.Since(ch.when)
	when := ch.when.UTC().Format("15:04:05")
	if ago < 100*time.Second {
		seconds := int(ago.Seconds())
		when = fmt.Sprintf("%d second%s ago", seconds, plural(seconds))
	}
	v.say("%s; %s #%d  %s", what, direction, number, when)
	v.hold = true
	b := &v.b
	b.y = min(ch.at, len(b.lines)-1)
	kept := len(ch.after)
	if back {
		kept = len(ch.before)
	}
	if ch.y0+1 >= ch.at && ch.y0 <= ch.at+kept {
		b.y = min(ch.y0, len(b.lines)-1)
	}
	if b.x = ch.x0; b.y != ch.y0 {
		b.x = firstLetter(b.line())
	}
}

func (v *vimEditor) join(y, count int, spaces bool) {
	b := &v.b
	b.begin("", false)
	for range count {
		if y+1 >= len(b.lines) {
			break
		}
		first, second := b.lines[y], b.lines[y+1]
		if b.x = len([]rune(first)); spaces {
			second = strings.TrimLeft(second, " \t")
			if first != "" && second != "" && second[0] != ')' && !strings.HasSuffix(first, " ") {
				first += " "
			}
		}
		b.replace(y, y+2, first+second)
	}
	b.y = y
	b.touched()
	b.commit()
	v.message = ""
}

// add changes the number at or after the cursor.
func (v *vimEditor) add(by int) {
	b := &v.b
	line := b.line()
	from := b.x
	for from < len(line) && !unicode.IsDigit(line[from]) {
		from++
	}
	if from == len(line) {
		v.bell()
		return
	}
	to := from
	for from > 0 && unicode.IsDigit(line[from-1]) {
		from--
	}
	for to < len(line) && unicode.IsDigit(line[to]) {
		to++
	}
	if from > 0 && line[from-1] == '-' {
		from--
	}
	n, err := strconv.ParseInt(string(line[from:to]), 10, 64)
	if err != nil {
		return
	}
	b.begin("", false)
	b.cut(b.y, from, b.y, to)
	b.insert(strconv.FormatInt(n+int64(by), 10))
	b.x--
	b.touched()
	b.commit()
}

// selection runs a command of the visual mode. It returns false for motions.
func (v *vimEditor) selection(key press, count int, given bool, name rune) bool {
	b := &v.b
	if key.name != "" {
		return false
	}
	y0, x0, y1, x1 := v.selected()
	p := place{fromY: y0, fromX: x0, y: y1, x: x1, inclusive: true, whole: v.visual == 'V', ok: true}
	if !p.whole && x1 >= len([]rune(b.lines[y1])) && y1+1 < len(b.lines) {
		p.y, p.x, p.inclusive = y1+1, 0, false // with the end of the line
		if len([]rune(b.lines[y1])) > 0 || true {
			p.inclusive = true
			p.x = -1
		}
	}
	done := func() {
		v.visual = 0
	}
	switch r := key.r; r {
	case 'd', 'x', 'c', 's', 'y', '>', '<', '~', 'u', 'U':
		if r == 'x' {
			r = 'd'
		} else if r == 's' {
			r = 'c'
		}
		done()
		v.operate(r, p, name)
		if r == 'y' {
			b.y, b.x = y0, x0
		}
	case 'X', 'D', 'Y', 'C', 'S':
		done()
		p.whole = true
		v.operate(map[rune]rune{'X': 'd', 'D': 'd', 'Y': 'y', 'C': 'c', 'S': 'c'}[r], p, name)
	case 'p', 'P':
		done()
		held := v.registers[cmp.Or(name, '"')]
		v.operate('d', p, '_')
		v.registers['"'] = held
		v.put(0, count, p.whole && y0 >= len(b.lines) || !p.whole && x0 >= len(b.line()) && len(b.line()) > 0)
	case 'J':
		done()
		v.join(y0, max(y1-y0, 1), true)
	case 'r':
		letter := v.more()
		done()
		b.begin("", false)
		for y := y0; y <= y1; y++ {
			line := []rune(b.lines[y])
			for x := range line {
				if p.whole || (y > y0 || x >= x0) && (y < y1 || x <= x1) {
					line[x] = letter
				}
			}
			b.replace(y, y+1, string(line))
		}
		b.y, b.x = y0, x0
		b.touched()
		b.commit()
	case 'v', 'V':
		if v.visual == byte(r) {
			done()
		} else {
			v.visual = byte(r)
		}
	case 'o':
		v.fromY, v.fromX, b.y, b.x = b.y, b.x, v.fromY, v.fromX
	case 'i', 'a':
		if o := v.object(r == 'a'); o.ok {
			v.fromY, v.fromX, b.y, b.x = o.fromY, o.fromX, o.y, o.x
			if o.whole {
				v.visual = 'V'
			}
		}
	case ':':
		v.marks['<'], v.marks['>'] = [2]int{y0, x0}, [2]int{y1, x1}
		if text, ok := v.prompt(":", "'<,'>"); ok {
			done()
			v.say(":%s", text)
			v.ex(text)
		}
		done()
	default:
		return false
	}
	return true
}

func (v *vimEditor) insertMode() {
	v.mode = "INSERT"
	v.typing()
}

// typing is the insert and the replace mode.
func (v *vimEditor) typing() {
	b := &v.b
	v.message, v.pending, v.none = "", "", false
	changed := false
	edit := func(f func()) {
		if b.base == nil {
			b.begin("", false)
		}
		f()
		b.touched()
		changed = true
	}
	for {
		key := v.key()
		line := b.line()
		if key.name == "esc" || key.ctrl('C') {
			break
		}
		moved := true
		switch key.name {
		case "left":
			b.x = max(0, b.x-1)
		case "right":
			b.x = min(len(line), b.x+1)
		case "up", "down":
			by := 1
			if key.name == "up" {
				by = -1
			}
			column := columnOf(line, b.x)
			b.y = min(max(b.y+by, 0), len(b.lines)-1)
			b.x = indexAt(b.line(), column)
		case "home":
			b.x = 0
		case "end":
			b.x = len(line)
		case "pagedown":
			b.y = min(b.y+v.rows()-2, len(b.lines)-1)
		case "pageup":
			b.y = max(b.y-v.rows()+2, 0)
		default:
			moved = false
		}
		if moved {
			b.commit()
			continue
		}
		switch {
		case key.name == "paste":
			edit(func() { b.insert(key.text) })
		case key.name == "delete":
			edit(func() {
				if b.x < len(line) {
					b.cut(b.y, b.x, b.y, b.x+1)
				} else if b.y < len(b.lines)-1 {
					b.cut(b.y, b.x, b.y+1, 0)
				}
			})
		case key.name != "":
		case key.r == 127 || key.ctrl('H'):
			edit(func() {
				if v.mode == "REPLACE" {
					b.x = max(0, b.x-1)
				} else if b.x > 0 {
					b.cut(b.y, b.x-1, b.y, b.x)
				} else if b.y > 0 {
					b.cut(b.y-1, len([]rune(b.lines[b.y-1])), b.y, 0)
				}
			})
		case key.ctrl('W'):
			edit(func() {
				x := b.x
				for x > 0 && unicode.IsSpace(line[x-1]) {
					x--
				}
				if x > 0 {
					for kind := class(line[x-1], false); x > 0 && class(line[x-1], false) == kind; {
						x--
					}
				}
				b.cut(b.y, x, b.y, b.x)
			})
		case key.ctrl('U'):
			edit(func() { b.cut(b.y, 0, b.y, b.x) })
		case key.ctrl('R'):
			letter := v.key()
			edit(func() { b.insert(v.registers[letter.r].text) })
		case key.ctrl('V'):
			letter := v.key()
			if letter.name == "" {
				edit(func() { b.insert(string(letter.r)) })
			}
		case key.r == '\r' || key.r == '\n':
			edit(func() { b.insert("\n") })
		case key.r == '\t' || key.r >= ' ':
			edit(func() {
				if v.mode == "REPLACE" && b.x < len(line) {
					b.cut(b.y, b.x, b.y, b.x+1)
				}
				b.insert(string(key.r))
			})
		}
	}
	_ = changed
	v.mode = ""
	if b.x > 0 {
		b.x--
	}
	b.commit()
	v.want = columnOf(b.line(), b.x)
}

// prompt reads a line at the bottom.
func (v *vimEditor) prompt(sign, text string) (string, bool) {
	line := []rune(text)
	at, recall := len(line), len(v.history)
	mark := len(v.recorded)
	for {
		if !v.kb.waiting() {
			// Everything else stays as it is.
			row := v.scr.height - 1
			for x := range v.scr.width {
				v.scr.put(row, x, " ", "")
			}
			shown := []rune(sign + string(line))
			from := max(0, at+1-v.scr.width+1)
			x := 0
			for _, r := range shown[min(from, len(shown)):] {
				x = v.scr.put(row, x, drawn(r, 0), "")
			}
			v.scr.flush(row, at+1-from)
		}
		key, err := v.kb.next()
		if err == errResized {
			v.scr.resize()
			v.draw()
			continue
		}
		if err != nil {
			v.err = err
			return "", false
		}
		v.recorded = append(v.recorded, key)
		if v.macro != 0 && len(v.taped) < 10_000 {
			v.taped = append(v.taped, key)
		}
		switch {
		case key.name == "esc" || key.ctrl('C'):
			v.message = ""
			return "", false
		case key.name == "left":
			at = max(0, at-1)
		case key.name == "right":
			at = min(len(line), at+1)
		case key.name == "home" || key.ctrl('B'):
			at = 0
		case key.name == "end" || key.ctrl('E'):
			at = len(line)
		case key.name == "up" || key.name == "down":
			if sign != ":" {
				break
			}
			if key.name == "up" {
				recall = max(0, recall-1)
			} else {
				recall = min(len(v.history), recall+1)
			}
			if line = nil; recall < len(v.history) {
				line = []rune(v.history[recall])
			}
			at = len(line)
		case key.name == "delete":
			if at < len(line) {
				line = slices.Delete(line, at, at+1)
			}
		case key.name == "paste":
			first, _, _ := strings.Cut(key.text, "\n")
			line = slices.Insert(line, at, []rune(first)...)
			at += len([]rune(first))
		case key.name != "":
		case key.r == '\r' || key.r == '\n':
			if sign == ":" && len(line) > 0 && len(v.history) < 200 {
				v.history = append(v.history, string(line))
			}
			return string(line), true
		case key.r == 127 || key.ctrl('H'):
			if at == 0 {
				if len(line) == 0 {
					v.message = ""
					return "", false
				}
				break
			}
			at--
			line = slices.Delete(line, at, at+1)
		case key.ctrl('U'):
			line, at = line[at:], 0
		case key.ctrl('W'):
			from := at
			for from > 0 && line[from-1] == ' ' {
				from--
			}
			for from > 0 && line[from-1] != ' ' {
				from--
			}
			line, at = slices.Delete(line, from, at), from
		case key.r >= ' ' && len(line) < 4096:
			line = slices.Insert(line, at, key.r)
			at++
		}
		_ = mark
	}
}

// Commands that start with a colon.

// address reads a line number.
func (v *vimEditor) address(text string) (line int, rest string, ok bool) {
	b := &v.b
	line = b.y
	switch {
	case text == "":
		return line, text, false
	case text[0] == '.':
		text = text[1:]
	case text[0] == '$':
		line, text = len(b.lines)-1, text[1:]
	case text[0] >= '0' && text[0] <= '9':
		end := 0
		for end < len(text) && text[end] >= '0' && text[end] <= '9' {
			end++
		}
		n, err := strconv.Atoi(text[:end])
		if err != nil {
			n = 1 << 30
		}
		line, text = n-1, text[end:]
	case text[0] == '\'' && len(text) > 1:
		line = v.marks[rune(text[1])][0]
		text = text[2:]
	case text[0] == '/' || text[0] == '?':
		pattern, after, _ := strings.Cut(text[1:], text[:1])
		if pattern != "" {
			v.pattern = pattern
		}
		y, _, found := v.search(b.y, 1<<30, text[0] == '?')
		if !found {
			return 0, "", false
		}
		line, text = y, after
	case text[0] == '+' || text[0] == '-':
	default:
		return line, text, false
	}
	for text != "" && (text[0] == '+' || text[0] == '-') {
		sign := 1
		if text[0] == '-' {
			sign = -1
		}
		text = text[1:]
		end := 0
		for end < len(text) && text[end] >= '0' && text[end] <= '9' {
			end++
		}
		n, err := strconv.Atoi(text[:end])
		if err != nil {
			n = 1
		}
		line, text = line+sign*n, text[end:]
	}
	return line, text, true
}

func (v *vimEditor) ex(text string) {
	b := &v.b
	v.style = ""
	full := text
	text = strings.TrimLeft(text, " \t:")
	if text == "" || text[0] == '"' {
		return
	}
	from, to, addresses := b.y, b.y, 0
	if rest, all := strings.CutPrefix(text, "%"); all {
		from, to, addresses, text = 0, len(b.lines)-1, 2, rest
	} else {
		for {
			line, rest, ok := v.address(text)
			if v.style == vimError {
				return
			}
			if !ok && !strings.HasPrefix(text, ",") && !strings.HasPrefix(text, ";") {
				break
			}
			if from, to = to, line; addresses == 0 {
				from = line
			}
			addresses++
			if text = rest; strings.HasPrefix(text, ",") || strings.HasPrefix(text, ";") {
				if text = text[1:]; text == "" || !strings.ContainsAny(text[:1], ".$+-'/?0123456789") {
					from, to = to, b.y
					addresses++
					break
				}
				continue
			}
			break
		}
	}
	if from > to {
		from, to = to, from
	}
	text = strings.TrimLeft(text, " \t")
	if text == "" {
		if addresses > 0 {
			b.y = min(max(to, 0), len(b.lines)-1)
			b.x = firstLetter(b.line())
			v.want = b.x
		}
		return
	}
	if from < 0 || from >= len(b.lines) || to >= len(b.lines) {
		if addresses > 0 && !(from == -1 && (text[0] == 'r' || text[0] == 'p')) {
			v.fail("E16: Invalid range")
			return
		}
	}
	end := 0
	for end < len(text) && (text[end] >= 'a' && text[end] <= 'z' || text[end] >= 'A' && text[end] <= 'Z') {
		end++
	}
	name, rest := text[:end], text[end:]
	if end == 0 {
		name, rest = text[:1], text[1:]
	}
	if len(name) > 1 && name[0] == 's' && strings.Trim(name[1:], "gci") == "" { // as in "sgi"
		name, rest = "s", name[1:]+rest
	}
	bang := name != "!" && strings.HasPrefix(rest, "!")
	if bang {
		rest = rest[1:]
	}
	arg := strings.TrimSpace(rest)
	is := func(short, long string) bool {
		return len(name) >= len(short) && strings.HasPrefix(long, name)
	}
	if name != "!" && name != "s" && name != "g" && name != "v" && !strings.HasPrefix(arg, "!") && !is("norm", "normal") { // several commands
		if first, second, more := strings.Cut(arg, "|"); more {
			arg = strings.TrimSpace(first)
			defer func() {
				if v.style != vimError {
					v.ex(second)
				}
			}()
		}
	}
	leave := func(force bool) {
		if b.commit(); b.modified && !force {
			v.fail("E37: No write since last change (add ! to override)")
			return
		}
		v.message, v.quit = "", true
	}
	switch {
	case is("w", "write") || name == "wq" || is("x", "xit") || is("exi", "exit") || name == "wqa" || name == "xa" || name == "wa" || name == "wqall" || is("up", "update"):
		quits := name[0] == 'x' || name[0] == 'e' || strings.Contains(name, "q")
		if quits && name[0] != 'w' && !b.modified && arg == "" || is("up", "update") && !b.modified {
			if quits {
				leave(true)
			}
			return
		}
		if command, ok := strings.CutPrefix(arg, "!"); ok && !quits {
			v.shell(command, strings.Join(b.lines[from:to+1], "\n")+"\n")
			return
		}
		if v.write(arg, bang, addresses > 0, from, to) && quits {
			message := v.message
			leave(true)
			v.message = message
		}
	case is("q", "quit") || name == "qa" || name == "qall" || name == "quita" || name == "quitall" || name == "clo" || name == "close":
		leave(bang)
	case is("cq", "cquit"):
		leave(true)
		v.exit = 1
	case is("e", "edit") || is("vie", "view") || is("o", "open") || is("n", "next") && arg != "" || is("fin", "find") || is("tabe", "tabedit") || is("sp", "split") && arg != "" || is("vs", "vsplit") && arg != "" || is("new", "new"):
		if b.commit(); b.modified && !bang && name[0] != 't' && name[0] != 's' {
			v.fail("E37: No write since last change (add ! to override)")
			return
		}
		if arg == "" && v.file == "" {
			if name[0] == 'e' {
				v.fail("E32: No file name")
			}
			return
		}
		v.readonly = is("vie", "view")
		v.load(v.expand(cmpOr(arg, v.file)))
		v.hold = true
	case is("r", "read"):
		var content string
		if command, ok := strings.CutPrefix(arg, "!"); ok {
			var out bytes.Buffer
			v.c.outside([]string{cmpOr(v.c.vars["SHELL"].Str, "/bin/sh"), "-c", v.expandCommand(command)}, strings.NewReader(""), &out)
			content = strings.ToValidUTF8(out.String(), "\uFFFD")
		} else {
			file := v.expand(cmpOr(arg, v.file))
			var err error
			if content, err = v.c.readFile(file); err != nil {
				v.fail("E484: Can't open file %s", file)
				return
			}
		}
		if content == "" || !v.mayChange() {
			return
		}
		lines := strings.Split(strings.TrimSuffix(content, "\n"), "\n")
		b.begin("", false)
		b.replace(to+1, to+1, lines...)
		b.y, b.x = min(to+1, len(b.lines)-1), 0
		b.touched()
		b.commit()
		if strings.HasPrefix(arg, "!") {
			if len(lines) > 2 {
				v.say("%d more lines", len(lines))
			}
		} else {
			v.say("\"%s\" %dL, %dB", cmpOr(arg, v.file), len(lines), len(content))
		}
		v.hold = true
	case name == "s" || name == "&" || is("s", "substitute"):
		v.replace(rest, from, to)
	case is("d", "delete"):
		if len(arg) > 0 {
			if n, err := strconv.Atoi(arg); err == nil {
				from, to = to, min(to+n-1, len(b.lines)-1)
			}
		}
		v.operate('d', place{fromY: from, y: to, whole: true}, 0)
	case is("y", "yank"):
		y, x := b.y, b.x
		v.operate('y', place{fromY: from, y: to, whole: true}, 0)
		b.y, b.x = y, x
	case is("pu", "put"):
		b.y = max(to, 0)
		v.put(0, 1, to >= 0 && !bang)
	case is("m", "move") || is("co", "copy") || name == "t":
		target, _, ok := v.address(arg)
		if !ok || target < -1 || target >= len(b.lines) {
			v.fail("E14: Invalid address")
			return
		}
		if !v.mayChange() {
			return
		}
		moved := slices.Clone(b.lines[from : to+1])
		b.begin("", false)
		if name[0] == 'm' {
			if target >= from && target < to {
				v.fail("E134: Cannot move a range of lines into itself")
				return
			}
			if b.replace(from, to+1); target > to {
				target -= len(moved)
			}
			if len(moved) == 1 && len(b.lines) == 1 && b.lines[0] == "" {
				b.lines = nil
			}
		}
		b.replace(target+1, target+1, moved...)
		b.y, b.x = min(target+len(moved), len(b.lines)-1), 0
		b.touched()
		b.commit()
	case name == ">" || name == "<":
		v.operate(rune(name[0]), place{fromY: from, y: to, whole: true}, 0)
	case is("j", "join"):
		v.join(from, max(to-from, 1), !bang)
	case is("norm", "normal"):
		var keys []press
		for y := from; y <= to && len(keys) < 100_000; y++ {
			if addresses > 0 {
				for _, r := range itoa(y+1) + "G0" {
					keys = append(keys, press{r: r})
				}
			}
			for _, r := range arg {
				keys = append(keys, press{r: r})
			}
			keys = append(keys, press{name: "esc"})
		}
		v.kb.queue = append(keys, v.kb.queue...)
	case is("g", "global") || is("v", "vglobal"):
		v.global(rest, name[0] == 'v' || bang, from, to, addresses)
	case is("se", "set") || is("setl", "setlocal"):
		v.set(arg)
	case is("noh", "nohlsearch") || is("sy", "syntax") || is("filet", "filetype") || is("hi", "highlight") || is("colo", "colorscheme") || is("map", "map") || is("nn", "nnoremap") || is("let", "let") || is("au", "autocmd") || is("so", "source") || is("mak", "make") || is("sil", "silent") || is("redr", "redraw"):
		if is("sil", "silent") {
			v.ex(arg)
		}
	case name == "!":
		if addresses > 0 {
			var out bytes.Buffer
			v.c.outside([]string{cmpOr(v.c.vars["SHELL"].Str, "/bin/sh"), "-c", v.expandCommand(rest)}, strings.NewReader(strings.Join(b.lines[from:to+1], "\n")+"\n"), &out)
			if v.mayChange() {
				b.begin("", false)
				b.replace(from, to+1, strings.Split(strings.TrimSuffix(strings.ToValidUTF8(out.String(), "\uFFFD"), "\n"), "\n")...)
				b.y, b.x = min(from, len(b.lines)-1), 0
				b.touched()
				b.commit()
				if n := to - from + 1; n > 2 {
					v.say("%d lines filtered", n)
				}
			}
			return
		}
		v.shell(rest, "")
	case is("sh", "shell") || is("ter", "terminal"):
		v.shell(cmpOr(v.c.vars["SHELL"].Str, "/bin/bash"), "")
	case is("u", "undo"):
		if ch, ok := b.undo(); ok {
			v.undone(ch, true)
		} else {
			v.say("Already at oldest change")
		}
	case is("red", "redo"):
		if ch, ok := b.redo(); ok {
			v.undone(ch, false)
		} else {
			v.say("Already at newest change")
		}
	case is("f", "file"):
		if arg != "" {
			v.file = arg
		}
		v.kb.queue = append([]press{{r: 'G' & 31}}, v.kb.queue...)
	case name == "=":
		if addresses == 0 {
			to = len(b.lines) - 1
		}
		v.say("%d", to+1)
	case is("ma", "mark") || name == "k":
		for _, r := range arg {
			v.marks[r] = [2]int{to, 0}
			break
		}
	case is("p", "print") || is("P", "Print") || is("nu", "number") || name == "#":
		b.y = to
		v.say("%s", b.lines[to])
		v.hold = true
	case is("pw", "pwd"):
		v.say("%s", v.c.cwd)
	case is("cd", "cd") || is("lcd", "lcd"):
		if !v.c.isDir(cmpOr(arg, v.c.user.Home)) {
			v.fail("E344: Can't find directory \"%s\" in cdpath", arg)
		}
	case is("ec", "echo"):
		if unquoted := strings.Trim(arg, "\"'"); unquoted != arg || strings.Trim(arg, "0123456789") == "" {
			v.say("%s", unquoted)
		} else {
			v.fail("E121: Undefined variable: %s", arg)
		}
	case is("ve", "version"):
		if r, ok := recordings()["vim --version"]; ok {
			v.outside(func() { io.WriteString(v.c.out, r.out) }, ":"+full)
		}
	case is("h", "help"):
		v.fail("E433: No tags file")
		v.fail("E149: Sorry, no help for %s", cmpOr(arg, "help.txt"))
	case is("on", "only") || is("ls", "ls") || is("buffers", "buffers") || is("files", "files"):
		if name == "ls" || name[0] == 'b' || name[0] == 'f' {
			v.say("  1 %%a   \"%s\"%sline %d", cmpOr(v.file, "[No Name]"), strings.Repeat(" ", max(1, 30-len(v.file))), b.y+1)
		}
	case is("n", "next") || is("prev", "previous") || is("bn", "bnext") || is("bp", "bprevious") || is("sp", "split") || is("vs", "vsplit"):
		if name[0] == 'n' || name[0] == 'p' {
			v.fail("E163: There is only one file to edit")
		}
	default:
		if strings.ContainsAny(name, "ABCDEFGHIJKLMNOPQRSTUVWXYZ") || end > 0 || true {
			v.fail("E492: Not an editor command: %s", full)
		}
	}
}

// expand replaces the signs that stand for file names.
func (v *vimEditor) expand(name string) string {
	if name == "%" {
		return v.file
	}
	if rest, ok := strings.CutPrefix(name, "~"); ok && (rest == "" || rest[0] == '/') {
		return v.c.user.Home + rest
	}
	if rest, ok := strings.CutPrefix(name, "$HOME"); ok {
		return v.c.user.Home + rest
	}
	return strings.ReplaceAll(strings.ReplaceAll(name, `\ `, " "), "%:p:h", path.Dir(v.c.abs(v.file)))
}

func (v *vimEditor) expandCommand(command string) string {
	if v.file == "" {
		return command
	}
	return strings.ReplaceAll(strings.ReplaceAll(command, "%:p", v.c.abs(v.file)), "%", v.file)
}

func (v *vimEditor) write(name string, force, ranged bool, from, to int) bool {
	b := &v.b
	b.commit()
	appends := false
	if rest, ok := strings.CutPrefix(name, ">>"); ok {
		appends, name = true, strings.TrimSpace(rest)
	}
	other := name != "" && v.expand(name) != v.file
	file := v.expand(cmpOr(name, v.file))
	if file == "" {
		v.fail("E32: No file name")
		return false
	}
	info, err := v.c.fs.Stat(v.c.cred(), v.c.abs(file), true)
	switch {
	case v.readonly && !other && !force:
		v.fail("E45: 'readonly' option is set (add ! to override)")
		return false
	case err == nil && info.Kind == vfs.Dir:
		v.fail("\"%s\" E17: \"%s\" is a directory", file, file)
		return false
	case other && err == nil && !force && !appends && v.file != "":
		v.fail("E13: File exists (add ! to override)")
		return false
	}
	lines := b.lines
	if ranged {
		lines = lines[from : to+1]
	}
	end := "\n"
	if v.dos {
		end = "\r\n"
	}
	text := strings.Join(lines, end) + end
	count := len(lines)
	if len(lines) == 1 && lines[0] == "" && len(b.saved) <= 1 && !b.modified && b.number == 0 {
		text, count = "", 0
	}
	if v.noEnd && !b.modified {
		text = strings.TrimSuffix(text, end)
	}
	if appends {
		old, _ := v.c.readFile(file)
		text = old + text
	}
	if problem := v.c.write(file, []byte(text)); problem != nil {
		v.fail("\"%s\" E212: Can't open file for writing", file)
		return false
	}
	isNew := ""
	if err != nil {
		isNew = "[New] "
	}
	what := "written"
	if appends {
		what = "appended"
	}
	v.say("\"%s\" %s%dL, %dB %s", file, isNew, count, len(text), what)
	v.hold = true
	if v.file == "" {
		v.file = file
	}
	if !other && !ranged || v.file == file {
		b.modified, b.saved = false, b.lines
	}
	return true
}

// outside shows the output of something on the normal screen.
func (v *vimEditor) outside(run func(), command string) {
	c := v.c
	c.printf("\x1b[?25l\x1b[%d;1H\x1b[K%s\r%s%s\n", v.scr.height, command, command, vimLeave)
	run()
	c.printf("\n\x1b[32mPress ENTER or type command to continue\x1b[m")
	for v.err == nil {
		key, err := v.kb.next()
		if err == errResized {
			continue
		}
		if err != nil {
			v.err = err
		}
		if key.r == ':' {
			v.kb.queue = append([]press{key}, v.kb.queue...)
		}
		break
	}
	c.printf(vimEnter)
	v.scr.resize()
	v.message = ""
}

func (v *vimEditor) shell(command, input string) {
	v.outside(func() {
		var in io.Reader
		if input != "" {
			in = strings.NewReader(input)
		}
		status := v.c.outside([]string{cmpOr(v.c.vars["SHELL"].Str, "/bin/sh"), "-c", v.expandCommand(command)}, in, nil)
		if status != 0 {
			v.c.printf("\nshell returned %d\n", status)
		}
	}, ":!"+command)
}

func (v *vimEditor) set(arg string) {
	for _, option := range strings.Fields(arg) {
		name, value, given := strings.Cut(option, "=")
		on := true
		plain := strings.TrimSuffix(strings.TrimSuffix(name, "!"), "?")
		if rest, ok := strings.CutPrefix(plain, "no"); ok && plain != "nolazyredraw" {
			plain, on = rest, false
		}
		toggle := func(flag *bool) {
			switch {
			case strings.HasSuffix(name, "?"):
				v.say("%s%s", map[bool]string{true: "  ", false: "no"}[*flag], plain)
			case strings.HasSuffix(name, "!"):
				*flag = !*flag
			default:
				*flag = on
			}
		}
		switch plain {
		case "nu", "number":
			toggle(&v.number)
		case "ro", "readonly":
			toggle(&v.readonly)
		case "ic", "ignorecase":
			toggle(&v.ignore)
		case "wrap":
			toggle(&v.cut)
			if !strings.HasSuffix(name, "!") && !strings.HasSuffix(name, "?") {
				v.cut = !on
			}
		case "list":
			toggle(&v.list)
		case "ff", "fileformat":
			if given {
				v.dos = value == "dos"
				v.b.modified = true
			} else {
				v.say("  fileformat=%s", map[bool]string{true: "dos", false: "unix"}[v.dos])
			}
		case "", "all", "hlsearch", "hls", "is", "incsearch", "paste", "ai", "autoindent", "si", "smartindent", "et", "expandtab", "ts", "tabstop", "sw", "shiftwidth", "sts", "softtabstop", "ruler", "ru", "sc", "showcmd", "mouse", "bg", "background", "nocompatible", "compatible", "cp",
			"ft", "filetype", "syntax", "enc", "encoding", "fenc", "fileencoding", "scs", "smartcase", "rnu", "relativenumber", "cursorline", "cul", "laststatus", "ls", "so", "scrolloff", "history", "backup", "swapfile", "wb", "writebackup", "shell", "sh", "tw", "textwidth", "bs", "backspace", "eol", "binary", "bin", "modifiable", "ma", "viminfo", "modified", "mod":
		default:
			v.fail("E518: Unknown option: %s", option)
			return
		}
	}
}

// splitPattern cuts the parts of /pattern/text/flags.
func splitPattern(text string, sign byte) (part, rest string) {
	for i := 0; i < len(text); i++ {
		if text[i] == '\\' {
			i++
		} else if text[i] == sign {
			return strings.ReplaceAll(text[:i], `\`+string(sign), string(sign)), text[i+1:]
		}
	}
	return strings.ReplaceAll(text, `\`+string(sign), string(sign)), ""
}

// replace is the command s.
func (v *vimEditor) replace(text string, from, to int) {
	b := &v.b
	flags := text
	if text != "" && !strings.ContainsAny(text[:1], "abcdefghijklmnopqrstuvwxyz \"|&0123456789") {
		sign := text[0]
		pattern, rest := splitPattern(text[1:], sign)
		with, after := splitPattern(rest, sign)
		if pattern == "" {
			pattern = v.pattern
		}
		if with == "~" {
			with = v.substitute[1]
		}
		v.substitute = [3]string{pattern, with, ""}
		flags = after
	}
	if v.substitute[0] == "" {
		v.fail("E35: No previous regular expression")
		return
	}
	flags = strings.TrimSpace(flags)
	v.pattern = v.substitute[0]
	old := v.ignore
	v.ignore = old || strings.Contains(flags, "i")
	rx, ok := v.regexp(v.pattern)
	v.ignore = old
	if !ok {
		v.fail("E486: Pattern not found: %s", v.pattern)
		return
	}
	if !v.mayChange() {
		return
	}
	b.begin("", false)
	count, changed, last := 0, 0, -1
	added := 0
	for y := from; y <= to+added && y < len(b.lines) && v.c.alive(); y++ {
		line := b.lines[y]
		limit := 1
		if strings.Contains(flags, "g") {
			limit = -1
		}
		found := rx.FindAllStringSubmatchIndex(line, limit)
		if len(found) == 0 {
			continue
		}
		var out strings.Builder
		at := 0
		for _, m := range found {
			out.WriteString(line[at:m[0]])
			for i := 0; i < len(v.substitute[1]); i++ {
				switch r := v.substitute[1][i]; {
				case r == '&':
					out.WriteString(line[m[0]:m[1]])
				case r == '\\' && i+1 < len(v.substitute[1]):
					i++
					switch next := v.substitute[1][i]; {
					case next >= '0' && next <= '9':
						if n := int(next-'0') * 2; n+1 < len(m) && m[n] >= 0 {
							out.WriteString(line[m[n]:m[n+1]])
						}
					case next == 'r' || next == 'n':
						out.WriteByte('\n')
					case next == 't':
						out.WriteByte('\t')
					default:
						out.WriteByte(next)
					}
				default:
					out.WriteByte(r)
				}
			}
			at = m[1]
			count++
		}
		out.WriteString(line[at:])
		if out.Len() > maxValue {
			break
		}
		changed++
		if strings.Contains(flags, "n") {
			continue
		}
		lines := strings.Split(out.String(), "\n")
		b.replace(y, y+1, lines...)
		y += len(lines) - 1
		added += len(lines) - 1
		last = y
	}
	if count == 0 {
		b.commit()
		if !strings.Contains(flags, "e") {
			v.fail("E486: Pattern not found: %s", v.pattern)
		}
		return
	}
	if last >= 0 {
		b.y = min(last, len(b.lines)-1)
		b.x = firstLetter(b.line())
		b.touched()
		b.commit()
	}
	if count > 2 {
		v.say("%d substitution%s on %d line%s", count, plural(count), changed, plural(changed))
		v.hold = true
	}
}

// global runs a command on every line that matches.
func (v *vimEditor) global(text string, not bool, from, to, addresses int) {
	b := &v.b
	if addresses == 0 {
		from, to = 0, len(b.lines)-1
	}
	if text == "" {
		v.fail("E148: Regular expression missing from global")
		return
	}
	pattern, command := splitPattern(text[1:], text[0])
	if pattern != "" {
		v.pattern = pattern
	}
	rx, ok := v.regexp(v.pattern)
	if !ok {
		return
	}
	before := len(b.lines)
	kept := slices.Clone(b.lines[:from])
	var hits []int
	for y := from; y <= to; y++ {
		if rx.MatchString(b.lines[y]) != not {
			hits = append(hits, y)
		} else {
			kept = append(kept, b.lines[y])
		}
	}
	if len(hits) == 0 {
		v.fail("E486: Pattern not found: %s", v.pattern)
		return
	}
	switch command = strings.TrimSpace(command); {
	case command == "d" || command == "delete":
		if !v.mayChange() {
			return
		}
		b.begin("", false)
		if b.lines = append(kept, b.lines[to+1:]...); len(b.lines) == 0 {
			b.lines = []string{""}
		}
		b.y, b.x = min(hits[len(hits)-1]-len(hits)+1, len(b.lines)-1), 0
		b.touched()
		b.commit()
		v.report(before)
	case strings.HasPrefix(command, "s"):
		for _, y := range hits {
			v.replace(command[1:]+"e", y, y)
		}
	default:
		b.y = hits[len(hits)-1]
	}
}

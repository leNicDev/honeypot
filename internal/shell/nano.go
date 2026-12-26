package shell

import (
	"bytes"
	_ "embed"
	"fmt"
	"path"
	"slices"
	"strconv"
	"strings"
	"unicode"

	"honeypot/internal/vfs"
)

// nano and pico.

//go:embed image/nanohelp.txt
var nanoHelp string

type nanoEditor struct {
	c      *call
	scr    *canvas
	kb     *keyboard
	b      textBuffer
	file   string
	exists bool

	status, statusStyle string
	statusKeys          int // until the status vanishes
	top                 int
	column              int // that the cursor wants to keep; -1 if none
	clip                []string
	cutting             bool
	pattern             string
	numbers, view       bool
	noTitle, noHelp     bool
}

const nanoError = "1;37;41"

func nano(c *call) int {
	opts, args, ok := c.options("ABDEFGHIJ:KLMNOPQ:RST:UVWX:Y:Z!@%_aB:C:bcdef:ghijklmnpo:qr:s:tuvwxyz/", "linenumbers=l view=v nowrap=w constantshow=c help=9 nonewlines=L softwrap=S mouse=m backup=B tabstospaces=E autoindent=i syntax=Y")
	if !ok {
		return 1
	}
	n := &nanoEditor{c: c, column: -1, numbers: opts.has('l'), view: opts.has('v')}
	line, column := 0, 0
	var files []string
	for _, arg := range args {
		if strings.HasPrefix(arg, "+") {
			fmt.Sscanf(arg, "+%d,%d", &line, &column)
		} else {
			files = append(files, arg)
		}
	}
	leave, ok := c.fullScreen()
	if !ok {
		return noEditor(c)
	}
	defer leave()
	n.scr = &canvas{c: c, reset: "\x1b(B\x1b[m"}
	n.kb = &keyboard{c: c}
	c.printf("\x1b[?2004h\x1b[?1049h\x1b[22;0;0t")
	n.scr.resize()
	c.printf("\x1b[1;%dr\x1b(B\x1b[m\x1b[4l\x1b[?7h\x1b[39;49m\x1b[?1h\x1b=", n.scr.height)
	defer func() {
		c.printf("\x1b[?25l\x1b[%d;1H\x1b[J\x1b[%d;1H\x1b[?12l\x1b[?25h\x1b[?1049l\x1b[23;0;0t\r\x1b[?1l\x1b>\x1b[?2004l", max(1, n.scr.height-2), n.scr.height)
	}()
	if len(files) == 0 {
		files = []string{""}
	}
	for _, file := range files {
		n.load(file)
		if line != 0 {
			n.b.y = min(max(line, 1), len(n.b.lines)) - 1
			n.b.x = min(max(column-1, 0), len(n.b.line()))
			n.centre()
			line = 0
		}
		if !n.run() {
			return 1
		}
	}
	return 0
}

func (n *nanoEditor) say(format string, args ...any) {
	n.status, n.statusStyle, n.statusKeys = "[ "+fmt.Sprintf(format, args...)+" ]", "7", 20
}

func (n *nanoEditor) alert(format string, args ...any) {
	n.say(format, args...)
	n.statusStyle = nanoError
}

func (n *nanoEditor) load(file string) {
	n.b = textBuffer{lines: []string{""}}
	n.top, n.file, n.exists = 0, file, false
	if file == "" {
		n.say("Welcome to nano.  For basic help, type Ctrl+G.")
		return
	}
	info, err := n.c.fs.Stat(n.c.cred(), n.c.abs(file), true)
	switch {
	case err != nil && !n.c.isDir(path.Dir(n.c.abs(file))):
		n.alert("Directory '%s' does not exist", path.Dir(file))
	case err != nil:
		n.say("New File")
	case info.Kind == vfs.Dir:
		n.alert("\"%s\" is a directory", file)
		n.file = ""
	case info.Kind != vfs.File:
		n.alert("\"%s\" is not a normal file", file)
		n.file = ""
	default:
		text, err := n.c.readFile(file)
		if err != nil {
			n.alert("Error reading %s: %s", file, err)
			return
		}
		n.exists = true
		n.b.lines = strings.Split(strings.ReplaceAll(strings.ToValidUTF8(text, "\uFFFD"), "\r\n", "\n"), "\n")
		if len(n.b.lines) > maxEditLines {
			n.b.lines = n.b.lines[:maxEditLines]
		}
		count := len(n.b.lines)
		if n.b.lines[count-1] == "" {
			count--
		} else {
			n.b.lines = append(n.b.lines, "")
		}
		n.say("Read %d line%s", count, plural(count))
		if n.c.user.UID != 0 && !n.writable(info) {
			n.alert("File '%s' is unwritable", file)
		}
	}
	n.b.saved = n.b.lines
}

func (n *nanoEditor) writable(info vfs.Info) bool {
	cred := n.c.cred()
	switch {
	case info.UID == cred.UID:
		return info.Perm&0o200 != 0
	case info.GID == cred.GID || slices.Contains(cred.Groups, info.GID):
		return info.Perm&0o020 != 0
	}
	return info.Perm&0o002 != 0
}

func (n *nanoEditor) rows() int { return max(n.scr.height-4, 1) }

// margin is the width of the line numbers.
func (n *nanoEditor) margin() int {
	if !n.numbers {
		return 0
	}
	return len(itoa(len(n.b.lines))) + 2
}

// follow scrolls so that the cursor can be seen.
func (n *nanoEditor) follow() {
	if n.b.y < n.top {
		n.top = n.b.y
	} else if n.b.y >= n.top+n.rows() {
		n.top = n.b.y - n.rows() + 1
	}
}

// centre is for jumps to a place that is not on the screen.
func (n *nanoEditor) centre() {
	if n.b.y < n.top || n.b.y >= n.top+n.rows() {
		n.top = max(0, n.b.y-n.rows()/2)
	}
}

// pageStart returns the first column that is shown of a line with the cursor
// at a column.
func pageStart(column, width int) int {
	if column == 0 || column+2 < width || width < 9 {
		return 0
	}
	return column - 6 - (column-6)%(width-8)
}

type nanoKey struct{ key, label string }

var (
	nanoMain = []nanoKey{
		{"^G", "Help"}, {"^X", "Exit"}, {"^O", "Write Out"}, {"^R", "Read File"}, {"^W", "Where Is"}, {"^\\", "Replace"}, {"^K", "Cut"}, {"^U", "Paste"}, {"^T", "Execute"}, {"^J", "Justify"}, {"^C", "Location"}, {"^/", "Go To Line"},
		{"M-U", "Undo"}, {"M-E", "Redo"}, {"M-A", "Set Mark"}, {"M-6", "Copy"}, {"M-]", "To Bracket"}, {"^Q", "Where Was"}, {"M-Q", "Previous"}, {"M-W", "Next"}, {"^B", "Back"}, {"^F", "Forward"}, {"^◂", "Prev Word"}, {"^▸", "Next Word"}, {"^A", "Home"}, {"^E", "End"},
		{"^P", "Prev Line"}, {"^N", "Next Line"}, {"M-▴", "Scroll Up"}, {"M-▾", "Scroll Down"},
	}
	nanoWrite   = []nanoKey{{"^G", "Help"}, {"^C", "Cancel"}, {"M-D", "DOS Format"}, {"M-M", "Mac Format"}, {"M-A", "Append"}, {"M-P", "Prepend"}, {"M-B", "Backup File"}, {"^T", "Browse"}}
	nanoSearch  = []nanoKey{{"^G", "Help"}, {"^C", "Cancel"}, {"M-C", "Case Sens"}, {"M-R", "Reg.exp."}, {"M-B", "Backwards"}, {"^R", "Replace"}, {"^P", "Older"}, {"^N", "Newer"}, {"^T", "Go To Line"}}
	nanoReplace = []nanoKey{{"^G", "Help"}, {"^C", "Cancel"}, {"M-C", "Case Sens"}, {"M-R", "Reg.exp."}, {"M-B", "Backwards"}, {"^R", "No Replace"}, {"^P", "Older"}, {"^N", "Newer"}}
	nanoWith    = []nanoKey{{"^G", "Help"}, {"^C", "Cancel"}, {"^P", "Older"}, {"^N", "Newer"}}
	nanoGoto    = []nanoKey{{"^G", "Help"}, {"^C", "Cancel"}, {"^W", "Begin of Paragr."}, {"^O", "End of Paragraph"}, {"^Y", "First Line"}, {"^V", "Last Line"}, {"^T", "Go To Text"}}
	nanoInsert  = []nanoKey{{"^G", "Help"}, {"^C", "Cancel"}, {"M-F", "New Buffer"}, {"M-N", "No Conversion"}, {"^X", "Execute Command"}, {"^T", "Browse"}}
	nanoExecute = []nanoKey{{"^G", "Help"}, {"^C", "Cancel"}, {"M-F", "New Buffer"}, {"M-\\", "Pipe Text"}, {"^S", "Spell Check"}, {"^Y", "Linter"}, {"^J", "Full Justify"}, {"^O", "Formatter"}, {"^V", "Cut Till End"}, {"^Z", "Suspend"}}
	nanoHelpBar = []nanoKey{{"^L", "Refresh"}, {"^X", "Close"}, {"^W", "Where Is"}, {"^Q", "Where Was"}, {"M-Q", "Previous"}, {"M-W", "Next"}, {"^P", "Prev Line"}, {"^N", "Next Line"}, {"^Y", "Prev Page"}, {"^V", "Next Page"}, {"M-\\", "First Line"}, {"M-/", "Last Line"}}
)

func (n *nanoEditor) help(keys []nanoKey) {
	count := min(len(keys), (n.scr.width+40)/20*2)
	if count == 0 {
		return
	}
	columns := (count + 1) / 2
	width := n.scr.width / columns
	for i, k := range keys[:count] {
		y, x := n.scr.height-2+i%2, i/2*width
		after := n.scr.put(y, x, k.key, "7")
		n.scr.put(y, after+1, string([]rune(k.label)[:max(0, min(len([]rune(k.label)), width-1-(after-x)))]), "")
	}
}

func (n *nanoEditor) title(name string) {
	w := n.scr.width
	n.scr.put(0, 0, strings.Repeat(" ", w), "7")
	n.scr.put(0, 2, "GNU nano 7.2", "7")
	room := w - 27
	if len([]rune(name)) > room && room > 3 {
		r := []rune(name)
		name = "..." + string(r[len(r)-room+3:])
	}
	at := 15 + max(0, w-25-len([]rune(name)))/2
	if n.b.modified {
		name += " *"
	}
	n.scr.put(0, at, name, "7")
}

func (n *nanoEditor) text() (cy, cx int) {
	margin := n.margin()
	width := n.scr.width - margin
	for row := range n.rows() {
		at := n.top + row
		if at >= len(n.b.lines) {
			break
		}
		line := []rune(n.b.lines[at])
		start := 0
		if at == n.b.y {
			column := columnOf(line, n.b.x)
			start = pageStart(column, width)
			cy, cx = row+1, margin+column-start
		}
		if margin > 0 {
			n.scr.put(row+1, 0, fmt.Sprintf("%*d", margin-1, at+1), "7")
		}
		column := 0
		for _, r := range line {
			for _, d := range drawn(r, column) {
				if column >= start && column-start < width {
					n.scr.put(row+1, margin+column-start, string(d), "")
				}
				column++
			}
			if column-start > width {
				break
			}
		}
		if start > 0 {
			n.scr.put(row+1, margin, "<", "7")
		}
		if column-start > width {
			n.scr.put(row+1, n.scr.width-1, ">", "7")
		}
	}
	return cy, cx
}

func (n *nanoEditor) draw(keys []nanoKey) (cy, cx int) {
	n.scr.clear()
	n.title(cmpOr(n.file, "New Buffer"))
	cy, cx = n.text()
	if n.status != "" {
		text := []rune(n.status)
		if len(text) > n.scr.width {
			text = text[:n.scr.width]
		}
		n.scr.put(n.scr.height-3, (n.scr.width-len(text))/2, string(text), n.statusStyle)
	}
	n.help(keys)
	return cy, cx
}

// key waits for a key while the screen is drawn.
func (n *nanoEditor) key(draw func()) (press, error) {
	for {
		if !n.kb.waiting() {
			draw()
		}
		key, err := n.kb.next()
		if err == errResized {
			n.scr.resize()
			n.follow()
			continue
		}
		return key, err
	}
}

// ask reads an answer at the bottom. The key is the one that ended it, or
// empty if that was Enter.
func (n *nanoEditor) ask(prompt, answer string, keys []nanoKey, ending string) (string, string, error) {
	text := []rune(answer)
	at := len(text)
	n.status = ""
	for {
		key, err := n.key(func() {
			n.draw(keys)
			row := n.scr.height - 3
			n.scr.put(row, 0, strings.Repeat(" ", n.scr.width), "7")
			x := n.scr.put(row, 0, prompt+" ", "7")
			from := max(0, x+at-n.scr.width+1)
			n.scr.put(row, x, string(text[min(from, len(text)):]), "7")
			n.scr.flush(row, x+at-from)
		})
		if err != nil {
			return "", "", err
		}
		switch {
		case key.name == "paste":
			line, _, _ := strings.Cut(key.text, "\n")
			text = slices.Insert(text, at, []rune(line)...)
			at += len([]rune(line))
		case key.name == "left" || key.ctrl('B'):
			at = max(0, at-1)
		case key.name == "right" || key.ctrl('F'):
			at = min(len(text), at+1)
		case key.name == "home" || key.ctrl('A'):
			at = 0
		case key.name == "end" || key.ctrl('E'):
			at = len(text)
		case key.name == "delete" || key.ctrl('D'):
			if at < len(text) {
				text = slices.Delete(text, at, at+1)
			}
		case key.r == 127 || key.ctrl('H'):
			if at > 0 {
				at--
				text = slices.Delete(text, at, at+1)
			}
		case key.ctrl('K') || key.ctrl('U') && key.name == "":
			text, at = nil, 0
		case key.ctrl('C'):
			return "", "^C", nil
		case key.r == '\r' || key.r == '\n':
			return string(text), "", nil
		case key.name == "" && !key.alt && key.r < ' ' && strings.ContainsRune(ending, key.r+64):
			return string(text), "^" + string(key.r+64), nil
		case key.name == "" && !key.alt && key.r >= ' ' && len(text) < 4096:
			text = slices.Insert(text, at, key.r)
			at++
		}
	}
}

// choose asks for yes or no: 'y', 'n', 'a' for all, or 0.
func (n *nanoEditor) choose(question string, all bool) (byte, error) {
	n.status = ""
	for {
		key, err := n.key(func() {
			n.draw(nil)
			h := n.scr.height
			for _, row := range []int{h - 2, h - 1} {
				n.scr.put(row, 0, strings.Repeat(" ", n.scr.width), "")
			}
			n.scr.put(h-3, 0, strings.Repeat(" ", n.scr.width), "7")
			x := n.scr.put(h-3, 0, question+" ", "7")
			n.scr.put(h-2, 0, " Y", "7")
			n.scr.put(h-2, 3, "Yes", "")
			n.scr.put(h-1, 0, " N", "7")
			n.scr.put(h-1, 3, "No", "")
			if all {
				n.scr.put(h-2, 16, " A", "7")
				n.scr.put(h-2, 19, "All", "")
			}
			n.scr.put(h-1, 16, "^C", "7")
			n.scr.put(h-1, 19, "Cancel", "")
			n.scr.flush(h-3, x)
		})
		if err != nil {
			return 0, err
		}
		switch r := unicode.ToLower(key.r); {
		case key.name == "" && (r == 'y' || r == 'n' || all && r == 'a'):
			return byte(r), nil
		case key.ctrl('C'):
			n.say("Cancelled")
			return 0, nil
		}
	}
}

// writeOut saves the text. It reports whether that worked.
func (n *nanoEditor) writeOut(ask bool) (bool, error) {
	name := n.file
	for ask || name == "" {
		answer, key, err := n.ask("File Name to Write:", name, nanoWrite, "")
		if err != nil {
			return false, err
		}
		if key != "" || answer == "" {
			n.say("Cancelled")
			return false, nil
		}
		if answer != n.file {
			if _, err := n.c.fs.Stat(n.c.cred(), n.c.abs(answer), true); err == nil {
				choice, err := n.choose(fmt.Sprintf("File \"%s\" exists; OVERWRITE?", answer), false)
				if err != nil {
					return false, err
				}
				if choice != 'y' {
					name = answer
					continue
				}
			} else if n.file != "" {
				choice, err := n.choose("Save file under DIFFERENT NAME?", false)
				if err != nil {
					return false, err
				}
				if choice != 'y' {
					name = answer
					continue
				}
			}
		}
		name = answer
		break
	}
	count := len(n.b.lines)
	if n.b.lines[count-1] == "" {
		count--
	}
	if err := n.c.write(name, []byte(strings.Join(n.b.lines, "\n"))); err != nil {
		n.alert("Error writing %s: %s", name, err)
		return false, nil
	}
	n.b.commit()
	n.file, n.exists, n.b.modified, n.b.saved = name, true, false, n.b.lines
	n.say("Wrote %d line%s", count, plural(count))
	return true, nil
}

// find moves to the next match. It returns false if there is none.
func (n *nanoEditor) find(back bool) bool {
	lines := n.b.lines
	needle := []rune(strings.ToLower(n.pattern))
	if len(needle) == 0 {
		return false
	}
	index := func(line string, from, to int) int { // of the first match that starts in this range, or the last
		text := []rune(strings.ToLower(line))
		found := -1
		for i := max(from, 0); i < to && i+len(needle) <= len(text); i++ {
			if slices.Equal(text[i:i+len(needle)], needle) {
				if found = i; !back {
					break
				}
			}
		}
		return found
	}
	const all = 1 << 30
	for step := 0; step <= len(lines) && n.c.alive(); step++ {
		y := (n.b.y + step) % len(lines)
		if back {
			y = ((n.b.y-step)%len(lines) + len(lines)) % len(lines)
		}
		from, to := 0, all
		switch {
		case step == 0 && back:
			to = n.b.x
		case step == 0:
			from = n.b.x + 1
		case step == len(lines) && back:
			from = n.b.x
		case step == len(lines):
			to = n.b.x + 1
		}
		at := index(lines[y], from, to)
		if at < 0 {
			continue
		}
		if step == len(lines) {
			n.say("This is the only occurrence")
		} else if !back && y < n.b.y || back && y > n.b.y {
			n.say("Search Wrapped")
		}
		n.b.y, n.b.x = y, at
		n.centre()
		return true
	}
	n.alert("\"%s\" not found", n.pattern)
	return false
}

func (n *nanoEditor) search(back, replace bool) error {
	for {
		prompt, keys := "Search", nanoSearch
		if back {
			prompt += " [Backwards]"
		}
		if replace {
			prompt, keys = "Search (to replace)", nanoReplace
		}
		if n.pattern != "" {
			prompt += " [" + n.pattern + "]"
		}
		answer, key, err := n.ask(prompt+":", "", keys, "RT")
		switch {
		case err != nil:
			return err
		case key == "^C":
			n.say("Cancelled")
			return nil
		case key == "^R":
			replace = !replace
			continue
		case key == "^T":
			return n.goTo()
		}
		if answer != "" {
			n.pattern = answer
		}
		if n.pattern == "" {
			n.say("Cancelled")
			return nil
		}
		if !replace {
			n.status = ""
			n.find(back)
			return nil
		}
		with, key, err := n.ask("Replace with:", "", nanoWith, "")
		if err != nil || key != "" {
			n.say("Cancelled")
			return err
		}
		return n.replaceAll(with)
	}
}

func (n *nanoEditor) replaceAll(with string) error {
	y, x := n.b.y, n.b.x
	n.b.y, n.b.x = 0, -1
	count, all := 0, false
	needle := len([]rune(n.pattern))
	for {
		fromY, fromX := n.b.y, n.b.x
		if !n.find(false) || n.b.y < fromY || n.b.y == fromY && n.b.x <= fromX {
			break
		}
		choice := byte('a')
		if !all {
			var err error
			if choice, err = n.choose("Replace this instance?", true); err != nil {
				return err
			}
		}
		if choice == 0 {
			break
		}
		if choice == 'n' {
			continue
		}
		all = choice == 'a'
		n.b.begin("replacement", true)
		atX := n.b.x
		n.b.cut(n.b.y, atX, n.b.y, atX+needle)
		n.b.insert(with)
		n.b.x--
		n.b.touched()
		count++
	}
	n.b.y, n.b.x = min(y, len(n.b.lines)-1), 0
	n.b.x = min(x, len(n.b.line()))
	n.centre()
	if count > 0 {
		n.say("Replaced %d occurrence%s", count, plural(count))
	}
	return nil
}

func (n *nanoEditor) goTo() error {
	answer, key, err := n.ask("Enter line number, column number:", "", nanoGoto, "YVTW")
	switch {
	case err != nil:
		return err
	case key == "^Y":
		n.b.y, n.b.x = 0, 0
	case key == "^V":
		n.b.y, n.b.x = len(n.b.lines)-1, 0
	case key == "^T" || key == "^W":
		return n.search(false, false)
	case key != "" || answer == "":
		n.say("Cancelled")
		return nil
	default:
		first, second, _ := strings.Cut(strings.ReplaceAll(answer, ".", ","), ",")
		line, err := strconv.Atoi(strings.TrimSpace(first))
		if first != "" && err != nil {
			n.alert("Invalid line or column number")
			return nil
		}
		if first == "" {
			line = n.b.y + 1
		}
		if line < 0 {
			line += len(n.b.lines) + 1
		}
		n.b.y, n.b.x = min(max(line, 1), len(n.b.lines))-1, 0
		if column, err := strconv.Atoi(strings.TrimSpace(second)); err == nil && column > 0 {
			n.b.x = indexAt(n.b.line(), column-1)
		}
	}
	n.centre()
	return nil
}

func (n *nanoEditor) helpText() error {
	lines := strings.Split(strings.TrimSuffix(nanoHelp, "\n"), "\n")
	top := 0
	for {
		rows := n.rows()
		key, err := n.key(func() {
			n.scr.clear()
			n.scr.put(0, 0, strings.Repeat(" ", n.scr.width), "7")
			n.scr.put(0, (n.scr.width-19)/2, "Main nano help text", "7")
			for i := range rows - 1 {
				if top+i < len(lines) {
					n.scr.put(i+2, 0, lines[top+i], "")
				}
			}
			n.help(nanoHelpBar)
			n.scr.flush(1, 0)
		})
		if err != nil {
			return err
		}
		last := max(0, len(lines)-rows+1)
		switch {
		case key.ctrl('X') || key.ctrl('C') || key.ctrl('G') || key.r == 'q' || key.name == "f1" || key.name == "f2":
			return nil
		case key.name == "down" || key.ctrl('N') || key.r == '\r':
			top = min(top+1, last)
		case key.name == "up" || key.ctrl('P'):
			top = max(top-1, 0)
		case key.name == "pagedown" || key.ctrl('V') || key.r == ' ':
			top = min(top+rows-2, last)
		case key.name == "pageup" || key.ctrl('Y'):
			top = max(top-rows+2, 0)
		case key.name == "home" || key.alt && key.r == '\\':
			top = 0
		case key.name == "end" || key.alt && key.r == '/':
			top = last
		}
	}
}

// insertFile reads a file, or the output of a command, into the text.
func (n *nanoEditor) insertFile(command bool) error {
	for {
		prompt, keys, ending := "File to insert [from ./]:", nanoInsert, "X"
		if command {
			prompt, keys, ending = "Command to execute:", nanoExecute, "XJSYOVZ"
		}
		answer, key, err := n.ask(prompt, "", keys, ending)
		if err != nil {
			return err
		}
		if key == "^X" {
			command = !command
			continue
		}
		if key != "" || answer == "" {
			n.say("Cancelled")
			return nil
		}
		var text string
		if command {
			var out bytes.Buffer
			n.c.outside([]string{"sh", "-c", answer}, strings.NewReader(""), &out)
			text = strings.ToValidUTF8(out.String(), "\uFFFD")
		} else if text, err = n.c.readFile(answer); err != nil {
			n.alert("Error reading %s: %s", answer, err)
			if n.c.isDir(answer) {
				n.alert("\"%s\" is a directory", answer)
			}
			return nil
		}
		n.b.begin("insertion", false)
		n.b.insert(text)
		n.magicLine()
		n.b.touched()
		count := strings.Count(text, "\n")
		if !strings.HasSuffix(text, "\n") && text != "" {
			count++
		}
		n.follow()
		n.say("Read %d line%s", count, plural(count))
		return nil
	}
}

// magicLine keeps an empty line at the end.
func (n *nanoEditor) magicLine() {
	if last := len(n.b.lines) - 1; n.b.lines[last] != "" {
		n.b.lines = append(slices.Clip(n.b.lines), "")
	}
}

func (n *nanoEditor) location() {
	line := n.b.line()
	column, width := columnOf(line, n.b.x)+1, columnOf(line, len(line))+1
	total, at := 0, 0
	for i, l := range n.b.lines {
		if i == n.b.y {
			at = total + n.b.x
		}
		total += len([]rune(l)) + 1
	}
	total--
	percent := func(a, b int) int { return a * 100 / max(b, 1) }
	digits := func(v int) int { return max(2, len(itoa(v))) }
	lines := len(n.b.lines)
	n.say("line %*d/%d (%d%%), col %2d/%2d (%3d%%), char %*d/%d (%d%%)", digits(lines), n.b.y+1, lines, percent(n.b.y+1, lines), column, width, percent(column, width), digits(total), at, total, percent(at, total))
}

func isWordRune(r rune) bool { return unicode.IsLetter(r) || unicode.IsDigit(r) || r == '_' }

func (n *nanoEditor) word(back bool) {
	b := &n.b
	line := b.line()
	if back {
		seen := false
		for {
			if b.x == 0 {
				if seen || b.y == 0 {
					return
				}
				b.y--
				line = b.line()
				b.x = len(line)
				continue
			}
			if isWordRune(line[b.x-1]) {
				seen = true
			} else if seen {
				return
			}
			b.x--
		}
	}
	inside := true
	for {
		if b.x >= len(line) {
			if b.y == len(b.lines)-1 {
				return
			}
			b.y, b.x, inside = b.y+1, 0, false
			if line = b.line(); len(line) > 0 && isWordRune(line[0]) {
				return
			}
			continue
		}
		if !isWordRune(line[b.x]) {
			inside = false
		} else if !inside {
			return
		}
		b.x++
	}
}

// vertical moves the cursor to another line at the same column.
func (n *nanoEditor) vertical(by int) {
	b := &n.b
	if n.column < 0 {
		n.column = columnOf(b.line(), b.x)
	}
	b.y = min(max(b.y+by, 0), len(b.lines)-1)
	b.x = indexAt(b.line(), n.column)
}

func (n *nanoEditor) edit(kind string, join bool, change func(b *textBuffer)) {
	if n.view {
		n.alert("Key is invalid in view mode")
		return
	}
	n.b.begin(kind, join)
	change(&n.b)
	n.magicLine()
	n.b.touched()
}

// run edits until the file is closed. It returns false if the terminal went
// away.
func (n *nanoEditor) run() bool {
	b := &n.b
	for {
		key, err := n.key(func() {
			y, x := n.draw(nanoMain)
			n.scr.flush(y, x)
		})
		if err != nil {
			return false
		}
		if n.statusKeys--; n.statusKeys <= 0 {
			n.status = ""
		}
		vertical, cutting := false, false
		r := key.r
		if key.name != "" {
			r = 0
		} else if key.alt {
			r = 0
			switch unicode.ToLower(key.r) {
			case 'u':
				if n.view {
					n.alert("Key is invalid in view mode")
				} else if ch, ok := b.undo(); ok {
					n.say("Undid %s", ch.kind)
					n.centre()
				} else {
					n.alert("Nothing to undo")
				}
			case 'e':
				if ch, ok := b.redo(); ok {
					n.say("Redid %s", ch.kind)
					n.centre()
				} else {
					n.alert("Nothing to redo")
				}
			case 'g':
				err = n.goTo()
			case 'w':
				n.find(false)
			case 'q':
				n.find(true)
			case 'r':
				err = n.search(false, true)
			case '\\', '|':
				b.y, b.x, n.top = 0, 0, 0
			case '/', '?':
				b.y, b.x = len(b.lines)-1, 0
				n.follow()
			case 'n', '#':
				if n.numbers = !n.numbers; n.numbers {
					n.say("Line numbering enabled")
				} else {
					n.say("Line numbering disabled")
				}
			case '6', '^':
				if b.y < len(b.lines)-1 {
					if !n.cutting {
						n.clip = nil
					}
					n.clip, cutting = append(n.clip, b.lines[b.y]), true
					b.y, b.x = b.y+1, 0
				}
			case 't':
				n.edit("cut", false, func(b *textBuffer) { b.cut(b.y, b.x, len(b.lines)-1, 1<<30) })
			case 'd':
				words, letters := 0, 0
				for _, line := range b.lines {
					words += len(strings.Fields(line))
					letters += len([]rune(line)) + 1
				}
				n.say("In file:  %d line%s,  %d word%s,  %d character%s", len(b.lines)-1, plural(len(b.lines)-1), words, plural(words), letters-1, plural(letters-1))
			default:
				n.alert("Unbound key: M-%c", unicode.ToUpper(key.r))
			}
		}
		switch key.name {
		case "up":
			n.vertical(-1)
			vertical = true
		case "down":
			n.vertical(1)
			vertical = true
		case "left":
			r = 'B' & 31
		case "right":
			r = 'F' & 31
		case "home":
			r = 'A' & 31
		case "end":
			r = 'E' & 31
		case "pageup", "f7":
			r = 'Y' & 31
		case "pagedown", "f8":
			r = 'V' & 31
		case "delete":
			r = 'D' & 31
		case "nextword":
			n.word(false)
		case "previousword":
			n.word(true)
		case "top":
			b.y, b.x = 0, 0
		case "bottom":
			b.y, b.x = len(b.lines)-1, 0
		case "f1":
			r = 'G' & 31
		case "f2":
			r = 'X' & 31
		case "f3":
			r = 'O' & 31
		case "f4":
			r = 'J' & 31
		case "f5":
			r = 'R' & 31
		case "f6":
			r = 'W' & 31
		case "paste":
			n.edit("paste", false, func(b *textBuffer) { b.insert(key.text) })
		}
		switch r {
		case 0:
		case 'A' & 31:
			b.x = 0
		case 'E' & 31:
			b.x = len(b.line())
		case 'B' & 31:
			if b.x > 0 {
				b.x--
			} else if b.y > 0 {
				b.y--
				b.x = len(b.line())
			}
		case 'F' & 31:
			if b.x < len(b.line()) {
				b.x++
			} else if b.y < len(b.lines)-1 {
				b.y, b.x = b.y+1, 0
			}
		case 'P' & 31:
			n.vertical(-1)
			vertical = true
		case 'N' & 31:
			n.vertical(1)
			vertical = true
		case 'Y' & 31:
			step := max(n.rows()-2, 1)
			row := b.y - n.top
			if b.x = 0; b.y-step < 0 {
				b.y, n.top = 0, 0
			} else {
				b.y -= step
				n.top = max(0, b.y-row)
			}
		case 'V' & 31:
			step := max(n.rows()-2, 1)
			row := b.y - n.top
			if b.x = 0; b.y+step > len(b.lines)-1 {
				b.y = len(b.lines) - 1
				n.top = max(0, b.y-n.rows()+1)
			} else {
				b.y += step
				n.top = b.y - row
			}
		case 'D' & 31:
			if b.x < len(b.line()) {
				n.edit("deletion", true, func(b *textBuffer) { b.cut(b.y, b.x, b.y, b.x+1) })
			} else if b.y < len(b.lines)-1 {
				n.edit("line join", false, func(b *textBuffer) { b.cut(b.y, b.x, b.y+1, 0) })
			}
		case 127, 'H' & 31:
			if b.x > 0 {
				n.edit("deletion", true, func(b *textBuffer) { b.cut(b.y, b.x-1, b.y, b.x) })
			} else if b.y > 0 {
				n.edit("line join", false, func(b *textBuffer) { b.cut(b.y-1, len([]rune(b.lines[b.y-1])), b.y, 0) })
			}
		case '\r', 'J' & 31:
			if r == '\r' {
				n.edit("line break", false, func(b *textBuffer) { b.insert("\n") })
			}
		case '\t':
			n.edit("addition", true, func(b *textBuffer) { b.insert("\t") })
		case 'K' & 31:
			if b.y == len(b.lines)-1 && b.lines[b.y] == "" {
				n.alert("Nothing was cut")
				break
			}
			if !n.cutting {
				n.clip = nil
			}
			cutting, n.status = true, ""
			n.edit("cut", true, func(b *textBuffer) {
				n.clip = append(n.clip, b.lines[b.y])
				b.replace(b.y, b.y+1)
				b.y, b.x = min(b.y, len(b.lines)-1), 0
			})
		case 'U' & 31:
			if len(n.clip) == 0 {
				n.alert("Cutbuffer is empty")
				break
			}
			n.edit("paste", false, func(b *textBuffer) {
				b.replace(b.y, b.y, n.clip...)
				b.y = min(b.y+len(n.clip), len(b.lines)-1)
			})
		case 'S' & 31:
			_, err = n.writeOut(false)
		case 'O' & 31:
			_, err = n.writeOut(true)
		case 'W' & 31:
			err = n.search(false, false)
		case 'Q' & 31:
			err = n.search(true, false)
		case '\\' & 31:
			err = n.search(false, true)
		case '_' & 31:
			err = n.goTo()
		case 'C' & 31:
			n.location()
		case 'G' & 31:
			if err = n.helpText(); err == nil {
				n.status = ""
			}
		case 'L' & 31:
			n.scr.stale = true
		case 'R' & 31:
			err = n.insertFile(false)
		case 'T' & 31:
			err = n.insertFile(true)
		case 'X' & 31:
			b.commit()
			if !b.modified || n.view {
				return true
			}
			var choice byte
			if choice, err = n.choose("Save modified buffer?", false); err == nil && choice == 'n' {
				return true
			} else if choice == 'y' {
				var written bool
				if written, err = n.writeOut(true); written {
					return true
				}
			}
		case 'Z' & 31:
			n.alert("Suspension is not enabled")
		default:
			if r < ' ' {
				n.alert("Unbound key: ^%c", r+64)
				break
			}
			n.edit("addition", true, func(b *textBuffer) { b.insert(string(r)) })
		}
		if err != nil {
			return false
		}
		if !vertical {
			n.column = -1
		}
		n.cutting = cutting
		n.follow()
	}
}

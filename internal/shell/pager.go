package shell

import (
	_ "embed"
	"fmt"
	"io"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"honeypot/internal/vfs"
)

// less, more, and the way systemd uses less.

//go:embed image/lesshelp.txt
var lessHelp string

const moreHelp = `Most commands optionally preceded by integer argument k.  Defaults in brackets.
Star (*) indicates argument becomes new default.
-------------------------------------------------------------------------------
<space>                 Display next k lines of text [current screen size]
z                       Display next k lines of text [current screen size]*
<return>                Display next k lines of text [1]*
d or ctrl-D             Scroll k lines [current scroll size, initially 11]*
q or Q or <interrupt>   Exit from more
s                       Skip forward k lines of text [1]
f                       Skip forward k screenfuls of text [1]
b or ctrl-B             Skip backwards k screenfuls of text [1]
'                       Go to place where previous search started
=                       Display current line number
/<regular expression>   Search for kth occurrence of regular expression [1]
n                       Search for kth occurrence of last r.e [1]
!<cmd> or :!<cmd>       Execute <cmd> in a subshell
v                       Start up '/usr/bin/vi' at current line
ctrl-L                  Redraw screen
:n                      Go to kth next file [1]
:p                      Go to kth previous file [1]
:f                      Display current file name and line number
.                       Repeat previous command
-------------------------------------------------------------------------------
`

func init() {
	register(map[string]func(*call) int{"less": less, "more": more, "pager": less, "sensible-pager": less, "systemctl": paged(systemctl), "journalctl": paged(journalctl)})
}

// pagedOutput collects what a program wants to show in a pager.
type pagedOutput struct{ buffer }

// paged shows the output of a program as systemd does: in less, if it does not
// fit the screen.
func paged(run func(*call) int) func(*call) int {
	return func(c *call) int {
		follow := false
		for _, arg := range c.args[1:] {
			switch arg {
			case "--no-pager", "--follow", "status", "start", "stop", "restart", "edit", "--help", "enable", "disable", "poweroff", "reboot":
				follow = follow || arg != "status"
			default:
				follow = follow || c.args[0] == "journalctl" && len(arg) > 1 && arg[0] == '-' && arg[1] != '-' && strings.Contains(arg, "f")
			}
		}
		pagerName := cmpOr(c.vars["SYSTEMD_PAGER"].Str, c.vars["PAGER"].Str)
		if c.tty == nil || !c.toTTY(c.out) || follow || pagerName == "cat" || c.vars["TERM"].Str == "dumb" {
			return run(c)
		}
		out := &pagedOutput{}
		sub := *c.Shell
		sub.out = out
		status := run(&call{Shell: &sub, args: c.args, called: c.called, file: c.file})
		text := string(out.data)
		if text == "" {
			return status
		}
		options := "FRSXMK"
		for _, arg := range c.args[1:] {
			if arg == "--pager-end" || c.args[0] == "journalctl" && len(arg) > 1 && arg[0] == '-' && arg[1] != '-' && strings.Contains(arg, "e") {
				options += "+G"
			}
		}
		p := &pager{c: c}
		p.options(options)
		p.show([]string{""}, text)
		return status
	}
}

type pager struct {
	c  *call
	kb *keyboard

	files  []string
	at     int
	named  bool // the prompt still has to name the file
	help   bool
	text   string
	lines  []string
	starts []int    // of the lines, in bytes
	rows   [][2]int // line and part
	top    int
	known  bool // the length of the input is known

	chop, numbers, raw, ignore, always  bool
	prompts                             int
	oneScreen, keep, onInterrupt, atEnd bool

	shift   int
	half    int
	pattern *regexp.Regexp
	back    bool
	filter  *regexp.Regexp
	marks   map[rune]int
	start   string // the command after a plus
	quit    bool
	status  int

	prompted bool // a prompt is on the screen
	fooled   bool // the help made less forget that it is at the end
}

const (
	lessEnter = "\x1b[?1049h\x1b[22;0;0t\x1b[?1h\x1b=\r"
	lessLeave = "\x1b[?1l\x1b>\x1b[?1049l\x1b[23;0;0t"
)

// options reads options as in the variable LESS. It returns false and the
// culprit if one does not exist.
func (p *pager) options(text string) (rune, bool) {
	text = strings.TrimSpace(text)
	for i := 0; i < len(text); i++ {
		switch r := rune(text[i]); r {
		case '-', ' ', '$':
		case '+':
			p.start = text[i+1:]
			return 0, true
		case 'S':
			p.chop = true
		case 'N':
			p.numbers = true
		case 'n':
			p.numbers = false
		case 'R', 'r':
			p.raw = true
		case 'i':
			p.ignore = true
		case 'I':
			p.ignore, p.always = true, true
		case 'M':
			p.prompts = 2
		case 'm':
			p.prompts = 1
		case 'F':
			p.oneScreen = true
		case 'X':
			p.keep = true
		case 'K':
			p.onInterrupt = true
		case 'E', 'e':
			p.atEnd = true
		case 'p':
			p.start = "/" + text[i+1:]
			return 0, true
		case 'P', 'k', 'o', 'O', 'T', 't', 'D', 'b', 'h', 'j', 'x', 'y', 'z', '"', '#': // with an argument
			return 0, true
		case 'a', 'A', 'B', 'c', 'C', 'd', 'f', 'g', 'G', 'J', 'L', 'q', 'Q', 's', 'u', 'U', 'V', 'w', 'W', '~':
		default:
			return r, false
		}
	}
	return 0, true
}

func less(c *call) int {
	p := &pager{c: c}
	p.options(c.vars["LESS"].Str)
	var files []string
	for i := 1; i < len(c.args); i++ {
		switch arg := c.args[i]; {
		case arg == "--help" || arg == "-?":
			p.show([]string{""}, lessHelp)
			return 0
		case arg == "-V" || arg == "--version":
			c.replay("less --version")
			return c.status
		case arg == "--":
			files = append(files, c.args[i+1:]...)
			i = len(c.args)
		case strings.HasPrefix(arg, "--"):
			short := map[string]string{"chop-long-lines": "S", "LINE-NUMBERS": "N", "RAW-CONTROL-CHARS": "R", "raw-control-chars": "r", "quit-if-one-screen": "F", "no-init": "X", "LONG-PROMPT": "M", "long-prompt": "m", "ignore-case": "i", "IGNORE-CASE": "I", "quit-on-intr": "K", "quit-at-eof": "e", "QUIT-AT-EOF": "E"}[arg[2:]]
			p.options(short)
		case arg == "-" || !strings.HasPrefix(arg, "-") && !strings.HasPrefix(arg, "+"):
			files = append(files, arg)
		default:
			if (arg == "-p" || arg == "-P" || arg == "-x" || arg == "-j" || arg == "-b" || arg == "-h" || arg == "-t" || arg == "-T" || arg == "-k" || arg == "-o" || arg == "-O" || arg == "-y" || arg == "-z") && i+1 < len(c.args) {
				i++
				arg += c.args[i]
			}
			if r, ok := p.options(arg); !ok {
				c.printfErr("There is no -%c option (\"less --help\" for help)\n", r)
				return 1
			}
		}
	}
	if len(files) == 0 {
		if c.tty != nil && c.in == io.Reader(c.tty) {
			c.printfErr("Missing filename (\"less --help\" for help)\n")
			return 1
		}
		files = []string{"-"}
	}
	if !c.toTTY(c.out) {
		status := 0
		for _, name := range files {
			if text, problem := p.load(name); problem != "" {
				c.printfErr("%s\n", problem)
				status = 1
			} else {
				io.WriteString(c.out, text)
			}
		}
		return status
	}
	return p.show(files, "")
}

// load reads a file or says what is wrong with it.
func (p *pager) load(name string) (text, problem string) {
	c := p.c
	if name == "-" {
		b, _ := io.ReadAll(io.LimitReader(c.in, maxValue))
		return string(b), ""
	}
	if c.isDir(name) {
		return "", name + " is a directory"
	}
	text, err := c.readFile(name)
	if err != nil {
		return "", name + ": " + err.Error()
	}
	if strings.HasSuffix(name, ".gz") && c.vars["LESSOPEN"].Str != "" { // lesspipe
		if plain, err := decompress(strings.NewReader(text)); err == nil {
			if b, err := io.ReadAll(io.LimitReader(plain, maxValue)); err == nil {
				text = string(b)
			}
		}
	}
	return text, ""
}

func (p *pager) printf(format string, args ...any) { fmt.Fprintf(p.c.out, format, args...) }

func (p *pager) size() (width, height int) {
	width, height = p.c.tty.size()
	return max(width, 1), max(height, 2)
}

func (p *pager) page() int {
	_, height := p.size()
	return height - 1
}

// unprintable guesses as less does.
func unprintable(text string) bool {
	n := 0
	for i := 0; i < min(len(text), 256); {
		r, size := utf8.DecodeRuneInString(text[i:])
		if r == utf8.RuneError && size == 1 && len(text)-i > 3 || r < ' ' && r != '\n' && r != '\t' && r != '\r' && r != '\b' && r != 27 {
			n++
		}
		i += size
	}
	return n > 5
}

func (p *pager) show(files []string, text string) int {
	c := p.c
	leave, ok := c.fullScreen()
	if !ok {
		io.WriteString(c.out, text)
		return 0
	}
	defer leave()
	p.kb = &keyboard{c: c}
	p.marks = map[rune]int{}
	p.files = files
	if files[0] != "" {
		found := false
		for p.at = 0; p.at < len(p.files); {
			name := p.files[p.at]
			loaded, problem := p.load(name)
			if problem == "" && unprintable(loaded) {
				p.printf("\"%s\" may be a binary file.  See it anyway? ", name)
				if key, err := p.kb.next(); err != nil || key.r != 'y' && key.r != 'Y' && key.r != ' ' {
					p.printf("\n")
					problem = "-"
				} else {
					p.printf("\n")
				}
			} else if problem != "" {
				c.printfErr("%s\n", problem)
			}
			if problem == "" {
				text, found = loaded, true
				break
			}
			p.files = slices.Delete(slices.Clone(p.files), p.at, p.at+1)
		}
		if !found {
			return 1
		}
	}
	p.set(text)
	if p.oneScreen && len(p.files) == 1 && len(p.rows) <= p.page() {
		if !p.keep {
			p.printf("\r")
			p.paint(0, len(p.rows))
			p.printf("\r\x1b[K")
		} else {
			p.printf("\x1b[?1h\x1b=\r")
			p.paint(0, len(p.rows))
			p.printf("\r\x1b[K\x1b[?1l\x1b>")
		}
		return 0
	}
	p.enter()
	command := p.start
	switch {
	case command == "" || command == "0":
		p.paint(p.top, p.page())
	case command[0] == '/':
		if rx, err := p.compile(command[1:]); err == nil {
			p.pattern = rx
			if row, ok := p.find(0, false); ok {
				p.top = row
			}
		}
		p.paint(p.top, p.page())
	default:
		n, _ := strconv.Atoi(strings.TrimRight(command, "gG"))
		p.top = p.rowOf(n - 1)
		if n == 0 && strings.ContainsAny(command, "GF") {
			p.top = p.last()
		}
		p.paint(p.top, p.page())
	}
	p.prompt()
	for !p.quit {
		p.command()
	}
	p.leave()
	return p.status
}

func (p *pager) enter() {
	if p.keep {
		p.printf("\x1b[?1h\x1b=\r")
	} else {
		p.printf(lessEnter)
	}
}

func (p *pager) leave() {
	if p.keep {
		p.printf("\x1b[?1l\x1b>")
	} else {
		p.printf(lessLeave)
	}
}

func (p *pager) name() string {
	if p.files[p.at] == "-" {
		return ""
	}
	return p.files[p.at]
}

func (p *pager) set(text string) {
	p.text = text
	p.lines = strings.Split(strings.TrimSuffix(text, "\n"), "\n")
	if text == "" {
		p.lines = nil
	}
	p.starts = make([]int, len(p.lines)+1)
	for i, line := range p.lines {
		p.starts[i+1] = p.starts[i] + len(line) + 1
	}
	p.starts[len(p.lines)] = len(text)
	p.top, p.shift = 0, 0
	p.named = p.name() != ""
	p.known = p.named || p.help
	p.layout()
}

// layout works out how the lines are spread over the rows.
func (p *pager) layout() {
	width, _ := p.size()
	p.rows = p.rows[:0]
	for i, line := range p.lines {
		if p.filter != nil && !p.filter.MatchString(line) {
			continue
		}
		p.rows = append(p.rows, [2]int{i, 0})
		if p.chop || len(line) <= width/8 && !p.numbers {
			continue
		}
		cells := len(p.cells(i))
		if p.numbers {
			cells += 8
		}
		for part := 1; part*width < cells; part++ {
			p.rows = append(p.rows, [2]int{i, part})
		}
	}
}

func (p *pager) rowOf(line int) int {
	return min(sort.Search(len(p.rows), func(i int) bool { return p.rows[i][0] >= line }), max(len(p.rows)-1, 0))
}

// last returns the top row that shows the end of the text.
func (p *pager) last() int { return max(0, len(p.rows)-p.page()) }

type pagerCell struct {
	escape string // sequences before the letter
	text   string
	style  byte // '7' reversed, '1' bold, '4' underlined
}

// cells returns what a line looks like.
func (p *pager) cells(i int) []pagerCell {
	line := strings.TrimSuffix(p.lines[i], "\r")
	if len(line) != len(p.lines[i]) {
		line += "\r"
	}
	var cells []pagerCell
	var at []int
	escape := ""
	add := func(text string, style byte, from int) {
		for _, r := range text {
			cells = append(cells, pagerCell{escape, string(r), style})
			at = append(at, from)
			escape = ""
		}
	}
	for x := 0; x < len(line) && len(cells) < 1<<20; {
		r, size := utf8.DecodeRuneInString(line[x:])
		if x+size < len(line) && line[x+size] == '\b' && x+size+1 < len(line) { // struck twice
			next, more := utf8.DecodeRuneInString(line[x+size+1:])
			switch {
			case next == r && r != '_':
				add(string(r), '1', x)
			case r == '_':
				add(string(next), '4', x)
			default:
				add(string(next), 0, x)
			}
			x += size + 1 + more
			continue
		}
		switch {
		case r == '\t':
			add(strings.Repeat(" ", 8-len(cells)%8), 0, x)
		case r == 27 && p.raw && x+1 < len(line) && line[x+1] == '[':
			end := x + 2
			for end < len(line) && (line[end] >= '0' && line[end] <= '9' || line[end] == ';') {
				end++
			}
			if end < len(line) && line[end] == 'm' {
				escape += line[x : end+1]
				x = end + 1
				continue
			}
			add("ESC", '7', x)
		case r == 27:
			add("ESC", '7', x)
		case r < ' ' || r == 127:
			add("^"+string(r^64), '7', x)
		case r == utf8.RuneError && size == 1:
			add(fmt.Sprintf("<%02X>", line[x]), '7', x)
		default:
			add(string(r), 0, x)
		}
		x += size
	}
	if escape != "" {
		if len(cells) > 0 {
			cells[len(cells)-1].text += escape
		} else if p.raw {
			cells = append(cells, pagerCell{escape, " ", 0})
			at = append(at, 0)
		}
	}
	if p.pattern != nil {
		for _, m := range p.pattern.FindAllStringIndex(line, 1000) {
			from := sort.SearchInts(at, m[0])
			for ; from < len(at) && at[from] < m[1]; from++ {
				cells[from].style = '7'
			}
		}
	}
	return cells
}

// draw returns the text of a row.
func (p *pager) draw(row int) string {
	if row >= len(p.rows) {
		return "\x1b[1m~\x1b[0m\n"
	}
	width, _ := p.size()
	i, part := p.rows[row][0], p.rows[row][1]
	cells := p.cells(i)
	if p.chop {
		if p.shift > 0 {
			cells = cells[min(p.shift, len(cells)):]
		}
	}
	if p.numbers {
		var label []pagerCell
		for _, r := range fmt.Sprintf("%7d ", i+1) {
			label = append(label, pagerCell{text: string(r)})
		}
		cells = append(label, cells...)
	}
	full := false
	if p.chop {
		if len(cells) > width {
			cells = append(slices.Clone(cells[:width-1]), pagerCell{text: ">", style: '7'})
		}
	} else {
		full = len(cells) > (part+1)*width
		cells = cells[min(part*width, len(cells)):min((part+1)*width, len(cells))]
	}
	var b strings.Builder
	var style byte
	off := func() {
		switch style {
		case '7':
			b.WriteString("\x1b[27m")
		case '4':
			b.WriteString("\x1b[24m")
		case '1':
			b.WriteString("\x1b[0m")
		}
	}
	for _, cell := range cells {
		if cell.style != style || cell.escape != "" && style != 0 {
			off()
			b.WriteString(cell.escape)
			if cell.escape = ""; cell.style != 0 {
				b.WriteString("\x1b[" + string(rune(cell.style)) + "m")
			}
			style = cell.style
		}
		b.WriteString(cell.escape + cell.text)
	}
	off()
	if full {
		b.WriteString(" \b")
	} else {
		if p.raw {
			b.WriteString("\x1b[m")
		}
		b.WriteString("\n")
	}
	return b.String()
}

// paint shows rows one after another. Rows after the end are marked.
func (p *pager) paint(from, count int) {
	if from+count > len(p.rows) && from == 0 && !p.moved() {
		count = len(p.rows) - from
	}
	var b strings.Builder
	for row := from; row < from+count; row++ {
		b.WriteString(p.draw(row))
	}
	if from+count >= len(p.rows) {
		p.known = true
	}
	io.WriteString(p.c.out, b.String())
}

// moved says whether the screen was in use before, when less marks the rows
// after the end.
func (p *pager) moved() bool { return p.half < 0 }

func (p *pager) ended() bool { return p.top+p.page() >= len(p.rows) && !p.fooled }

func percent(n, of int) int {
	if of == 0 {
		return 0
	}
	return (100*n + of/2) / of
}

// lastByte returns how much of the text has been seen.
func (p *pager) lastByte() int {
	row := min(p.top+p.page(), len(p.rows)) - 1
	if row < 0 {
		return 0
	}
	if line := p.rows[row][0]; row+1 == len(p.rows) || p.rows[row+1][1] == 0 {
		return p.starts[line+1]
	} else {
		width, _ := p.size()
		return min(p.starts[line]+(p.rows[row][1]+1)*width, p.starts[line+1])
	}
}

func (p *pager) describe(long bool) string {
	text := ""
	if name := p.name(); name != "" && (p.named || long || p.prompts == 2) {
		text = name + " "
	}
	if len(p.files) > 1 && (p.named || long) {
		text += fmt.Sprintf("(file %d of %d) ", p.at+1, len(p.files))
	}
	next := ""
	if p.at+1 < len(p.files) {
		next = "- Next: " + p.files[p.at+1]
	}
	if (long || p.prompts == 2) && len(p.rows) > 0 {
		text += fmt.Sprintf("lines %d-%d", p.rows[min(p.top, len(p.rows)-1)][0]+1, p.rows[min(p.top+p.page(), len(p.rows))-1][0]+1)
		if p.known {
			text += "/" + itoa(len(p.lines))
		}
		text += " "
		if long {
			text += fmt.Sprintf("byte %d", p.lastByte())
			if p.known {
				text += "/" + itoa(len(p.text))
			}
			text += " "
		}
	}
	switch {
	case p.ended():
		text += "(END) " + next
	case p.prompts > 0 || long:
		if p.known {
			text += fmt.Sprintf("%d%%", percent(p.lastByte(), len(p.text)))
		}
	}
	return strings.TrimRight(text, " ")
}

func (p *pager) prompt() {
	if p.prompted = len(p.kb.queue) == 0; !p.prompted {
		return
	}
	if p.filter != nil {
		p.printf("& ")
	}
	text := p.describe(false)
	if p.help {
		if text = "HELP -- Press RETURN for more, or q when done"; p.ended() {
			text = "HELP -- END -- Press g to see it again, or q when done"
		}
	}
	if p.named = false; text == "" {
		p.printf(":\x1b[K")
	} else {
		p.printf("\x1b[7m%s\x1b[27m\x1b[K", text)
	}
	p.half = -1
}

func (p *pager) key() press {
	for {
		key, err := p.kb.next()
		if err == errResized {
			p.repaint()
			p.prompt()
			continue
		}
		if err != nil {
			p.quit = true
			return press{r: 'q'}
		}
		return key
	}
}

// repaint draws everything again.
func (p *pager) repaint() {
	line := 0
	if p.top < len(p.rows) {
		line = p.rows[p.top][0]
	}
	p.layout()
	p.top = p.rowOf(line)
	p.printf("\x1b[H\x1b[2J\x1b[H\x1b[H\x1b[2J\x1b[H")
	p.half = -1
	p.paint(p.top, p.page())
}

// tell shows a message until a key is pressed.
func (p *pager) tell(format string, args ...any) {
	_, height := p.size()
	p.printf("\r\x1b[K\x1b[7m%s  (press RETURN)\x1b[27m", fmt.Sprintf(format, args...))
	if key := p.key(); !p.quit && key.r != '\r' && key.r != '\n' && key.r != ' ' {
		p.kb.queue = append([]press{key}, p.kb.queue...)
	}
	p.printf("\x1b[%d;1H\x1b[K", height)
}

// ask reads a line after a prompt.
func (p *pager) ask(prompt string) (string, bool) {
	p.printf("%s", prompt)
	var line []rune
	for {
		key := p.key()
		switch {
		case p.quit || key.name == "esc" || key.ctrl('C') || key.ctrl('G'):
			p.printf("\r\x1b[K")
			return "", false
		case key.name == "paste":
			first, _, _ := strings.Cut(key.text, "\n")
			line = append(line, []rune(first)...)
			p.printf("%s", first)
		case key.name != "" || key.alt:
			p.printf("\a")
		case key.r == '\r' || key.r == '\n':
			p.printf("\r\x1b[K")
			return string(line), true
		case key.r == 127 || key.ctrl('H'):
			if len(line) == 0 {
				p.printf("\r\x1b[K")
				return "", false
			}
			line = line[:len(line)-1]
			p.printf("\b \b\x1b[K")
		case key.ctrl('U'):
			p.printf("%s\x1b[K", strings.Repeat("\b", len(line)))
			line = nil
		case key.r >= ' ' && len(line) < 1024:
			line = append(line, key.r)
			p.printf("\x1b[K%c\b%c", key.r, key.r)
		}
	}
}

// jump moves the text so that a row is at the top.
func (p *pager) jump(row int) {
	_, height := p.size()
	n := row - p.top
	switch {
	case n == 0:
	case n > 0 && n <= p.page():
		p.paint(p.top+p.page(), n)
	case n > 0:
		p.printf("...skipping...\n")
		p.paint(row, p.page())
	default:
		count := -n
		if count > p.page() {
			p.printf("\x1b[H\x1b[2J")
			count = p.page()
		}
		var b strings.Builder
		for at := row + count - 1; at >= row; at-- {
			b.WriteString("\x1b[H\x1bM" + p.draw(at))
		}
		p.printf("%s\x1b[%d;1H\r\x1b[K", b.String(), height)
	}
	p.top = row
}

func (p *pager) down(n int, over bool) {
	limit := p.last()
	if over {
		limit = max(len(p.rows)-1, 0)
	}
	if p.ended() && !over || p.top >= limit {
		if p.atEnd {
			p.quit = true
			return
		}
		p.printf("\a\r\x1b[K")
		return
	}
	p.jump(min(p.top+n, limit))
}

func (p *pager) up(n int) {
	if p.top == 0 {
		p.printf("\a\r\x1b[K")
		return
	}
	p.jump(max(p.top-n, 0))
}

func (p *pager) compile(pattern string) (*regexp.Regexp, error) {
	flags := ""
	if p.ignore && (p.always || strings.ToLower(pattern) == pattern) {
		flags = "(?i)"
	}
	translated, _ := extendedRegexp(pattern)
	return regexp.Compile(flags + translated)
}

// find returns the row of the first match, starting at a row.
func (p *pager) find(row int, back bool) (int, bool) {
	step := 1
	if back {
		step = -1
	}
	for ; row >= 0 && row < len(p.rows) && p.c.alive(); row += step {
		if p.rows[row][1] == 0 && p.pattern.MatchString(p.lines[p.rows[row][0]]) {
			return row, true
		}
	}
	return 0, false
}

func (p *pager) search(count int, back, again bool) {
	from := p.top
	switch {
	case back && !again:
		from = min(p.top+p.page(), len(p.rows)) - 1
	case back:
		from--
	case again:
		from++
	}
	row := from
	for i := range min(count, 10_000) {
		if i > 0 {
			if row++; back {
				row -= 2
			}
		}
		var ok bool
		if row, ok = p.find(row, back); !ok {
			p.tell("Pattern not found")
			p.printf("\r\x1b[K")
			return
		}
	}
	p.jump(row)
}

// highlight draws the screen again with the matches of a new pattern.
func (p *pager) highlight() {
	_, height := p.size()
	var b strings.Builder
	for i := range p.page() {
		if p.top+i < len(p.rows) {
			fmt.Fprintf(&b, "\x1b[%d;1H%s", i+1, p.draw(p.top+i))
		}
	}
	p.printf("%s\x1b[%d;1H", b.String(), height)
}

func (p *pager) line() int {
	if len(p.rows) == 0 {
		return 0
	}
	return p.rows[min(p.top, len(p.rows)-1)][0]
}

// open shows another file of the list.
func (p *pager) open(at int) bool {
	text, problem := p.load(p.files[at])
	if problem != "" {
		p.tell("%s", problem)
		p.files = slices.Delete(slices.Clone(p.files), at, at+1)
		if at < p.at {
			p.at--
		}
		return false
	}
	p.at = at
	p.set(text)
	p.printf("...skipping...\n")
	p.paint(0, p.page())
	return true
}

func (p *pager) command() {
	key := p.key()
	if p.quit {
		return
	}
	if p.prompted && !(p.help && key.r == 'q') {
		p.printf("\r\x1b[K")
	}
	number, given := 0, false
	if key.name == "" && key.r >= '0' && key.r <= '9' {
		p.printf(":")
		for key.name == "" && key.r >= '0' && key.r <= '9' {
			p.printf("\x1b[K%c\b%c", key.r, key.r)
			number, given = min(number*10+int(key.r-'0'), 1<<30), true
			key = p.key()
		}
		p.printf("\r\x1b[K")
	}
	count := max(number, 1)
	page := p.page()
	if given {
		page = count
	}
	width, height := p.size()
	switch key.name {
	case "down":
		key.r = 'j'
	case "up":
		key.r = 'k'
	case "pagedown":
		key.r = ' '
	case "pageup":
		key.r = 'b'
	case "home":
		key.r = 'g'
	case "end":
		key.r = 'G'
	case "f1":
		key.r = 'h'
	case "left", "right":
		by := width / 2
		if key.name == "left" {
			by = -by
		}
		p.chop, p.shift = true, max(0, p.shift+by)
		p.repaint()
		p.prompt()
		return
	case "":
	default:
		p.printf("\a\r\x1b[K")
		p.prompt()
		return
	}
	if key.alt {
		switch key.r {
		case 'v':
			key.r = 'b'
		case '<':
			key.r = 'g'
		case '>':
			key.r = 'G'
		case 'u':
			p.pattern = nil
			p.repaint()
		default:
			key.r = 0
		}
	}
	switch r := key.r; r {
	case 'q', 'Q':
		if p.help {
			p.quit = true
			return
		}
		p.quit = true
		return
	case 3:
		if p.onInterrupt {
			p.printf("\a")
			p.quit, p.status = true, 2
			return
		}
		p.printf("\a\r\x1b[K")
	case 'j', 'e', '\r', '\n', 'N' & 31, 'E' & 31:
		p.down(count, false)
	case 'J':
		p.down(count, true)
	case 'k', 'y', 'P' & 31, 'K' & 31, 'Y' & 31:
		p.up(count)
	case ' ', 'f', 'z', 'F' & 31, 'V' & 31:
		p.down(page, false)
	case 'b', 'w', 'B' & 31:
		p.up(page)
	case 'd', 'D' & 31:
		if !given {
			count = max(height/2, 1)
		}
		p.down(count, false)
	case 'u', 'U' & 31:
		if !given {
			count = max(height/2, 1)
		}
		p.up(count)
	case 'g', '<':
		p.jump(p.rowOf(count - 1))
	case 'G', '>':
		if given {
			p.jump(p.rowOf(count - 1))
			break
		}
		p.printf("...skipping...\n")
		p.top = p.last()
		p.paint(p.top, p.page())
	case 'p', '%':
		at := len(p.text) * min(count, 100) / 100
		p.jump(p.rowOf(sort.SearchInts(p.starts, at+1) - 1))
	case 'r', 'R', 'L' & 31, 'R' & 31:
		p.repaint()
	case '=', 'G' & 31:
		p.known = true
		p.tell("%s", p.describe(true))
		p.printf("\r\x1b[K")
	case '/', '?':
		text, ok := p.ask(string(r))
		if !ok {
			break
		}
		if text != "" {
			rx, err := p.compile(text)
			if err != nil {
				p.tell("Invalid pattern")
				p.printf("\r\x1b[K")
				break
			}
			p.pattern = rx
			p.back = r == '?'
			p.highlight()
			if p.find2(count, r == '?') {
				break
			}
		}
		if p.pattern == nil {
			p.tell("No previous regular expression")
			p.printf("\r\x1b[K")
			break
		}
		p.search(count, r == '?', text == "")
	case 'n', 'N':
		if p.pattern == nil {
			p.tell("No previous regular expression")
			p.printf("\r\x1b[K")
			break
		}
		back := p.back != (r == 'N')
		p.printf("%c\r\x1b[K", map[bool]rune{true: '?', false: '/'}[back])
		p.search(count, back, true)
	case '&':
		text, ok := p.ask("&/")
		if !ok {
			break
		}
		if p.filter = nil; text != "" {
			p.filter, _ = p.compile(text)
		}
		p.repaint()
	case 'm':
		p.printf("mark: ")
		if letter := p.key(); letter.name == "" {
			p.marks[letter.r] = p.line()
		}
		p.printf("\r\x1b[K")
	case '\'':
		p.printf("goto mark: ")
		letter := p.key()
		p.printf("\r\x1b[K")
		switch line, ok := p.marks[letter.r]; {
		case letter.r == '^':
			p.jump(0)
		case letter.r == '$':
			p.jump(p.last())
		case ok:
			p.jump(p.rowOf(line))
		default:
			p.tell("Mark not set")
			p.printf("\r\x1b[K")
		}
	case 'h', 'H':
		if p.help {
			p.printf("\a\r\x1b[K")
			break
		}
		sub := &pager{c: p.c, kb: p.kb, files: []string{""}, help: true, marks: map[rune]int{}}
		sub.set(lessHelp)
		p.printf("...skipping...\n")
		sub.paint(0, sub.page())
		for sub.prompt(); !sub.quit; {
			sub.command()
		}
		p.layout()
		p.printf("...skipping...\n")
		p.paint(p.top, p.page())
		p.fooled = true
		p.prompt()
		p.fooled = false
		return
	case '-', '_':
		p.printf("-")
		p.option(p.key().r)
	case ':':
		p.printf(" \x1b[K:\b:")
		letter := p.key()
		switch letter.r {
		case 'q', 'Q':
			p.quit = true
			return
		case 'n', 'p', 'x':
			p.printf("\x1b[K%c\b%c", letter.r, letter.r)
			at := p.at + 1
			if letter.r == 'p' {
				at = p.at - 1
			} else if letter.r == 'x' {
				at = 0
			}
			for {
				if at < 0 || at >= len(p.files) {
					p.tell("No %s file", map[bool]string{true: "previous", false: "next"}[letter.r == 'p'])
					p.printf("\r\x1b[K")
					break
				}
				if p.open(at) || p.quit {
					break
				}
				if letter.r == 'p' {
					at--
				}
			}
		case 'e':
			p.printf("\x1b[Ke\be\r\x1b[K")
			name, ok := p.ask("Examine: ")
			if !ok || name == "" {
				break
			}
			at := slices.Index(p.files, name)
			if at < 0 {
				at = p.at + 1
				p.files = slices.Insert(slices.Clone(p.files), at, name)
			}
			p.open(at)
		case 'f':
			p.tell("%s", p.describe(true))
			p.printf("\r\x1b[K")
		default:
			p.printf("\a\r\x1b[K")
		}
	case 'E', 'X' & 31:
		if name, ok := p.ask("Examine: "); ok && name != "" {
			p.files = slices.Insert(slices.Clone(p.files), p.at+1, name)
			p.open(p.at + 1)
		}
	case '!':
		command, ok := p.ask("!")
		if !ok {
			break
		}
		if command == "" {
			command = cmpOr(p.c.vars["SHELL"].Str, "sh")
		}
		p.run([]string{cmpOr(p.c.vars["SHELL"].Str, "/bin/sh"), "-c", command}, command, true)
	case 'v':
		if p.name() == "" {
			p.tell("Cannot edit standard input")
			p.printf("\r\x1b[K")
			break
		}
		editor := cmpOr(p.c.vars["VISUAL"].Str, p.c.vars["EDITOR"].Str, "/usr/bin/editor")
		line := 1
		if len(p.rows) > 0 {
			line = p.rows[min(p.top+p.page()/2, len(p.rows)-1)][0] + 1
		}
		p.printf("!\r\x1b[K")
		args := append(strings.Fields(editor), "+"+itoa(line), p.name())
		top := p.top
		p.run(args, strings.Join(args, " "), false)
		if text, problem := p.load(p.name()); problem == "" && text != p.text {
			p.set(text)
			p.named = false
			p.top = min(top, p.last())
		}
	case 's', 'o':
		name, ok := p.ask("log file: ")
		if ok && name != "" {
			if p.name() != "" {
				p.tell("Input is not a pipe")
			} else if err := p.c.save(name, []byte(p.text)); err != nil {
				p.tell("%s: %s", name, err)
			}
			p.printf("\r\x1b[K")
		}
	case 'F':
		p.follow()
	case 'V':
		p.tell("less 590")
		p.printf("\r\x1b[K")
	case 'Z':
		if p.key().r == 'Z' {
			p.quit = true
			return
		}
	default:
		p.printf("\a\r\x1b[K")
	}
	if !p.quit {
		p.prompt()
	}
}

// find2 stays where it is if the first match is the top row already.
func (p *pager) find2(count int, back bool) bool {
	if count != 1 || back {
		return false
	}
	row, ok := p.find(p.top, false)
	if ok && row == p.top {
		p.printf("\r\x1b[K")
		return true
	}
	return false
}

func (p *pager) option(r rune) {
	message, paint := "", false
	toggle := func(flag *bool, on, off string) {
		if *flag = !*flag; *flag {
			message = on
		} else {
			message = off
		}
	}
	switch r {
	case 'S':
		toggle(&p.chop, "Chop long lines", "Fold long lines")
		p.shift, paint = 0, true
	case 'N':
		toggle(&p.numbers, "Constantly display line numbers", "Don't use line numbers")
		paint = true
	case 'n':
		p.numbers, paint, message = false, true, "Don't use line numbers"
	case 'R':
		toggle(&p.raw, "Display ANSI sequences directly, prompt in caret notation", "Display control characters as ^X")
		paint = true
	case 'r':
		toggle(&p.raw, "Display control characters directly", "Display control characters as ^X")
		paint = true
	case 'i', 'I':
		toggle(&p.ignore, "Ignore case in searches", "Case is significant in searches")
		if p.always = r == 'I' && p.ignore; p.always {
			message = "Ignore case in searches and in patterns"
		}
	case 'M':
		p.prompts, message = 2, "Long prompt"
	case 'm':
		p.prompts, message = 1, "Medium prompt"
	case 'F':
		toggle(&p.oneScreen, "Quit if entire file fits on first screen", "Don't quit if entire file fits on first screen")
	case 'X':
		toggle(&p.keep, "Don't send init/deinit strings to terminal", "Send init/deinit strings to terminal")
	case 'e', 'E':
		toggle(&p.atEnd, "Quit at end-of-file", "Don't quit at end-of-file")
	default:
		if p.quit || r == 27 || r == '\r' {
			p.printf("\r\x1b[K")
			return
		}
		p.tell("There is no -%c option", r)
		p.printf("\r\x1b[K")
		return
	}
	if p.tell("%s", message); p.quit {
		return
	}
	if paint {
		p.repaint()
	} else {
		p.printf("\r\x1b[K")
	}
}

// run starts a program while less waits.
func (p *pager) run(args []string, shown string, wait bool) {
	p.printf("\r\x1b[K!%s\n", shown)
	p.leave()
	p.c.outside(args, nil, nil)
	if wait {
		p.printf("!done  (press RETURN)")
		if key := p.key(); key.r != '\r' && key.r != '\n' && key.r != ' ' && !p.quit {
			p.kb.queue = append([]press{key}, p.kb.queue...)
		}
		p.printf("\n")
	}
	if p.quit {
		return
	}
	p.enter()
	p.layout()
	p.printf("...skipping...\n")
	p.paint(p.top, p.page())
}

// follow waits for more of a file until it is interrupted.
func (p *pager) follow() {
	if !p.ended() {
		p.printf("...skipping...\n")
		p.top = p.last()
		p.paint(p.top, p.page())
	}
	wait := func() {
		p.printf("\r\x1b[K\x1b[7mWaiting for data... (interrupt to abort)\x1b[27m")
	}
	wait()
	for !p.quit {
		stop := p.c.limitTime(time.Second)
		b, err := p.kb.byte()
		stop()
		if err == nil {
			if b == 3 || b == 'q' {
				break
			}
			continue
		}
		if !p.c.alive() {
			p.quit = true
			return
		}
		if p.name() == "" {
			continue
		}
		text, problem := p.load(p.name())
		if problem != "" || text == p.text {
			continue
		}
		before := len(p.rows)
		top := p.top
		p.set(text)
		p.named = false
		p.top = top
		p.printf("\r\x1b[K")
		if more := len(p.rows) - before; more > 0 {
			p.paint(before, more)
			p.top = max(p.last(), top)
		}
		wait()
	}
	p.printf("\r\x1b[K")
}

// More.

type moreReader struct {
	c       *call
	kb      *keyboard
	files   []string
	at      int
	lines   []string
	size    int // -1 for a pipe
	seen    int // bytes
	next    int
	pattern string
	quit    bool
}

func more(c *call) int {
	opts, args, ok := c.options("cdefhlpsuVn:", "silent=d logical=f no-pause=l print-over=p clean-print=c squeeze=s plain=u lines=n: exit-on-eof=e help=h version=V")
	if !ok {
		return 1
	}
	if opts.has('h') {
		c.replay("more --help")
		return c.status
	}
	if opts.has('V') {
		c.replay("more --version")
		return c.status
	}
	var files []string
	start, search := 0, ""
	for _, arg := range args {
		if n, err := strconv.Atoi(strings.TrimPrefix(arg, "+")); err == nil && arg[0] == '+' {
			start = max(n-1, 0)
		} else if strings.HasPrefix(arg, "+/") {
			search = arg[2:]
		} else {
			files = append(files, arg)
		}
	}
	if len(files) == 0 {
		if c.tty != nil && c.in == io.Reader(c.tty) {
			c.printfErr("more: bad usage\nTry 'more --help' for more information.\n")
			return 1
		}
		files = []string{"-"}
	}
	m := &moreReader{c: c, files: files}
	shows := c.toTTY(c.out) && c.tty != nil
	if shows {
		leave, _ := c.fullScreen()
		defer leave()
		m.kb = &keyboard{c: c}
	}
	status := 0
	for m.at = 0; m.at < len(m.files) && !m.quit; m.at++ {
		name := m.files[m.at]
		var text string
		if m.size = -1; name == "-" {
			b, _ := io.ReadAll(io.LimitReader(c.in, maxValue))
			text = string(b)
		} else if info, err := c.fs.Stat(c.cred(), c.abs(name), true); err == nil && info.Kind == vfs.Dir {
			c.printf("\n*** %s: directory ***\n\n", name)
			continue
		} else if text, err = c.readFile(name); err != nil {
			c.printfErr("more: cannot open %s: %s\n", name, err)
			status = 1
			continue
		} else if strings.HasPrefix(text, "\x7fELF") {
			c.printf("\n******** %s: Not a text file ********\n\n", name)
			continue
		} else {
			m.size = len(text)
		}
		used := 0
		if len(files) > 1 {
			c.printf("::::::::::::::\n%s\n::::::::::::::\n", name)
			used = 3
		}
		if !shows {
			io.WriteString(c.out, text)
			continue
		}
		if m.lines = strings.SplitAfter(text, "\n"); m.lines[len(m.lines)-1] == "" {
			m.lines = m.lines[:len(m.lines)-1]
		}
		m.next, m.seen = 0, 0
		m.skip(start)
		if search != "" {
			m.find(search)
		}
		m.show(m.page()-used, "")
		m.loop()
	}
	return status
}

func (m *moreReader) page() int {
	_, height := m.c.tty.size()
	return max(height-1, 1)
}

func (m *moreReader) skip(n int) {
	for ; n > 0 && m.next < len(m.lines); n-- {
		m.seen += len(m.lines[m.next])
		m.next++
	}
}

func (m *moreReader) prompt() string {
	switch {
	case m.next >= len(m.lines) && m.at+1 < len(m.files):
		return "--More--(Next file: " + m.files[m.at+1] + ")"
	case m.size > 0:
		return fmt.Sprintf("--More--(%d%%)", m.seen*100/m.size)
	}
	return "--More--"
}

// show prints rows. The first one replaces the prompt.
func (m *moreReader) show(rows int, prompt string) {
	width, _ := m.c.tty.size()
	width = max(width, 1)
	for rows > 0 && m.next < len(m.lines) {
		line := strings.TrimSuffix(m.lines[m.next], "\n")
		cells := columnOf([]rune(line), len([]rune(line)))
		rows -= max(1, (cells+width-1)/width)
		if cells < len(prompt) {
			line += "\x1b[K"
		}
		prompt = ""
		m.c.printf("%s\n", line)
		m.skip(1)
	}
}

func (m *moreReader) find(pattern string) bool {
	rx, err := regexp.Compile(basicRegexp(pattern))
	if err != nil {
		return false
	}
	for i := m.next; i < len(m.lines); i++ {
		if rx.MatchString(m.lines[i]) {
			m.pattern = pattern
			m.skip(max(0, i-m.next-2))
			return true
		}
	}
	return false
}

func (m *moreReader) key() press {
	for {
		key, err := m.kb.next()
		if err == errResized {
			continue
		}
		if err != nil {
			m.quit = true
		}
		return key
	}
}

func (m *moreReader) loop() {
	c := m.c
	shown := true
	for !m.quit && (m.next < len(m.lines) || m.at+1 < len(m.files)) {
		prompt := m.prompt()
		if shown {
			c.printf("\x1b[7m%s\x1b[27m", prompt)
		}
		shown = true
		key := m.key()
		count, given := 0, false
		for key.name == "" && key.r >= '0' && key.r <= '9' {
			count, given = min(count*10+int(key.r-'0'), 1<<30), true
			key = m.key()
		}
		if m.quit {
			break
		}
		rows := func(standard int) int {
			if given {
				return count
			}
			return standard
		}
		advance := func(n int) bool {
			if m.next >= len(m.lines) {
				c.printf("\r\x1b[K")
				return false
			}
			c.printf("\r")
			m.show(n, prompt)
			return true
		}
		if key.name == "pagedown" {
			key.r = ' '
		}
		switch key.r {
		case ' ', 'z', 'f', 'F' & 31:
			if !advance(rows(m.page())) {
				return
			}
		case '\r', '\n', 'j':
			if !advance(rows(1)) {
				return
			}
		case 'd', 'D' & 31:
			if !advance(rows(11)) {
				return
			}
		case 's':
			n := rows(1)
			c.printf("\r\r\x1b[K\n...skipping %d line%s\n\r", n, plural(n))
			m.skip(n)
			m.show(m.page(), "")
		case 'b', 'B' & 31:
			back := rows(1)
			c.printf("\r\x1b[K...back %d page%s\n\r", back, plural(back))
			line := max(0, m.next-(back+1)*m.page())
			m.next, m.seen = 0, 0
			m.skip(line)
			m.show(m.page(), "")
		case 'q', 'Q', 3:
			c.printf("\r\x1b[K")
			m.quit = true
			return
		case '=':
			c.printf("\r\x1b[K%d", m.next)
			shown = false
		case 'h', '?':
			c.printf("\r\x1b[K%s", moreHelp)
		case 'L' & 31:
			line := max(0, m.next-m.page())
			m.next, m.seen = 0, 0
			c.printf("\r\x1b[K")
			m.skip(line)
			m.show(m.page(), "")
		case '/':
			c.printf("\r\x1b[K/")
			pattern := m.ask()
			if pattern = cmpOr(pattern, m.pattern); pattern == "" || !m.find(pattern) {
				c.printf("\r\r\x1b[K\x1b[7mPattern not found\x1b[27m")
				shown = false
				break
			}
			c.printf("\r\r\n...skipping\n\r")
			m.show(m.page()-1, "/"+pattern)
		case 'n':
			if m.pattern == "" {
				c.printf("\r\x1b[K\x1b[7mNo previous regular expression\x1b[27m")
				shown = false
				break
			}
			if m.find(m.pattern) {
				c.printf("\r\x1b[K/\r\r\n...skipping\n\r")
				m.show(m.page()-1, "")
			} else {
				c.printf("\r\x1b[K/\r\r\x1b[K\x1b[7mPattern not found\x1b[27m")
				shown = false
			}
		case '!':
			c.printf("!")
			m.shell(m.ask())
		case 'v':
			if m.files[m.at] != "-" {
				c.printf("\r\x1b[Kvi +%d %s\n", max(1, m.next-m.page()/2), m.files[m.at])
				c.outside([]string{"vi", fmt.Sprintf("+%d", max(1, m.next-m.page()/2)), m.files[m.at]}, nil, nil)
				c.printf("------------------------\n")
			}
		case ':':
			switch m.key().r {
			case 'f':
				c.printf("\r\x1b[K\"%s\" line %d", m.files[m.at], m.next)
				shown = false
			case 'n':
				if m.at+1 >= len(m.files) {
					c.printf("\r\x1b[K")
					m.quit = true
					return
				}
				c.printf("\r\r\x1b[K\n...Skipping \n...Skipping to file %s\n\n\r", m.files[m.at+1])
				m.next = len(m.lines)
			case 'p':
				if m.at > 0 {
					c.printf("\r\r\x1b[K\n...Skipping \n...Skipping back to file %s\n\n\r", m.files[m.at-1])
					m.at -= 2
				} else {
					c.printf("\r\r\x1b[K\n...Skipping \n...Skipping back to file %s\n\n\r", m.files[0])
					m.at--
				}
				return
			case '!':
				c.printf("\r\x1b[K!")
				m.shell(m.ask())
			case 'q', 'Q':
				c.printf("\r\x1b[K")
				m.quit = true
				return
			}
		default:
			c.printf("\a")
			shown = false
		}
	}
}

func (m *moreReader) ask() string {
	var line []rune
	for !m.quit {
		key := m.key()
		switch {
		case key.r == '\r' || key.r == '\n' || key.r == 3 || key.name == "esc":
			return string(line)
		case key.r == 127 && len(line) > 0:
			line = line[:len(line)-1]
			m.c.printf("\b \b")
		case key.r >= ' ' && key.name == "" && len(line) < 1024:
			line = append(line, key.r)
			m.c.printf("%c", key.r)
		}
	}
	return ""
}

func (m *moreReader) shell(command string) {
	m.c.printf("\n")
	m.c.outside([]string{cmpOr(m.c.vars["SHELL"].Str, "/bin/sh"), "-c", command}, nil, nil)
	m.c.printf("------------------------\n")
}

// The journal.

func journalctl(c *call) int {
	opts, _, ok := c.options("mM:D:S:U:c:bu:t:p:g:ko:n:!rxaf qeNF:hq", "system= user= since=S: until=U: cursor=c: boot=b unit=u: user-unit=: identifier=t: priority=p: grep=g: dmesg=k output=o: lines=n: reverse=r catalog=x all=a follow=f quiet=q no-pager= pager-end=e utc= no-hostname= no-full= full= no-tail= directory=D: file=: list-boots=1 disk-usage=2 vacuum-size=3: vacuum-files=3: vacuum-time=3: rotate=4 flush=4 sync=4 verify=5 header=4 fields=N field=F: help=h version=9 merge=m")
	if !ok {
		return 1
	}
	text, err := c.readFile("/var/log/syslog")
	if err != nil && !opts.has('q') {
		io.WriteString(c.err, "Hint: You are currently not seeing messages from other users and the system.\n      Users in groups 'adm', 'systemd-journal' can see all messages.\n      Pass -q to turn off this notice.\nNo journal files were opened due to insufficient permissions.\n")
		return 1
	}
	directory := "/var/log/journal/" + strings.TrimSpace(c.machine.read("/etc/machine-id"))
	switch {
	case opts.has('h'):
		c.replay("journalctl --help")
		return c.status
	case opts.has('9'):
		c.replay("journalctl --version")
		return c.status
	case opts.has('2'):
		c.printf("Archived and active journals take up 24.0M in the file system.\n")
		return 0
	case opts.has('3'):
		fmt.Fprintf(c.err, "Vacuuming done, freed 0B of archived journals from /run/log/journal.\nVacuuming done, freed 0B of archived journals from /var/log/journal.\nVacuuming done, freed 0B of archived journals from %s.\n", directory)
		return 0
	case opts.has('4'):
		return 0
	case opts.has('5'):
		fmt.Fprintf(c.err, "PASS: %s/system.journal\n", directory)
		return 0
	}
	form := opts['o']
	var out []string
	unit := strings.TrimSuffix(opts['u'], ".service")
	if unit == "sshd" {
		unit = "ssh"
	}
	identifier := cmpOr(opts['t'], map[string]string{"ssh": "sshd", "cron": "CRON"}[unit], unit)
	var rx *regexp.Regexp
	if opts.has('g') {
		rx, _ = regexp.Compile(opts['g'])
	}
	for _, line := range strings.Split(strings.TrimSuffix(text, "\n"), "\n") {
		stamp, rest, _ := strings.Cut(line, " ")
		when, err := time.Parse(time.RFC3339Nano, stamp)
		host, message, found := strings.Cut(rest, " ")
		if err != nil || !found {
			continue
		}
		program, words, _ := strings.Cut(message, ": ")
		name, _, _ := strings.Cut(program, "[")
		if opts.has('k') && name != "kernel" || identifier != "" && name != identifier && !(name == "systemd" && unit != "" && strings.Contains(words, unit+".service")) || rx != nil && !rx.MatchString(words) || opts.has('p') && !strings.Contains(strings.ToLower(words), "error") && !strings.Contains(strings.ToLower(words), "fail") {
			continue
		}
		switch form {
		case "cat":
			out = append(out, words)
		case "short-iso":
			out = append(out, when.UTC().Format("2006-01-02T15:04:05-07:00")+" "+rest)
		case "short-unix":
			out = append(out, fmt.Sprintf("%d.%06d %s", when.Unix(), when.Nanosecond()/1000, rest))
		case "short-precise":
			out = append(out, when.UTC().Format("Jan 02 15:04:05.000000")+" "+rest)
		default:
			out = append(out, when.UTC().Format("Jan 02 15:04:05")+" "+host+" "+message)
		}
	}
	if n, err := strconv.Atoi(strings.TrimPrefix(opts['n'], "+")); err == nil && n >= 0 && n < len(out) {
		out = out[len(out)-n:]
	} else if opts.has('n') || opts.has('f') {
		out = out[max(0, len(out)-10):]
	} else if opts.has('e') {
		out = out[max(0, len(out)-1000):]
	}
	if len(out) == 0 {
		c.printf("-- No entries --\n")
		return boolStatus(!opts.has('g'))
	}
	if opts.has('r') {
		slices.Reverse(out)
	}
	c.printf("%s\n", strings.Join(out, "\n"))
	if opts.has('f') {
		for c.alive() {
			c.wait(time.Hour)
		}
	}
	return 0
}

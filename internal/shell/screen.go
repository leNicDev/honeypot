package shell

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"slices"
	"strings"
	"time"
	"unicode/utf8"
)

// What the full-screen programs share: keys, the screen and the text.

// press is a key.
type press struct {
	name string // of a special key; "paste" for text from the clipboard
	r    rune   // otherwise
	alt  bool
	text string // that was pasted
}

func (k press) ctrl(letter byte) bool { return k.name == "" && !k.alt && k.r == rune(letter&31) }

// keyboard reads keys in raw mode.
type keyboard struct {
	c     *call
	queue []press // comes first
	back  []byte
	noAlt bool // Esc and a letter are two keys
}

const maxPaste = 1 << 20

func (k *keyboard) waiting() bool {
	return len(k.queue) > 0 || len(k.back) > 0 || k.c.tty.pending() > 0
}

func (k *keyboard) byte() (byte, error) {
	if len(k.back) > 0 {
		b := k.back[0]
		k.back = k.back[1:]
		return b, nil
	}
	return k.c.tty.keyOrResize()
}

// more returns the next byte of a sequence, if there is one.
func (k *keyboard) more() (byte, bool) {
	if len(k.back) > 0 || k.c.tty.pending() > 0 {
		b, err := k.byte()
		return b, err == nil
	}
	stop := k.c.limitTime(40 * time.Millisecond)
	b, err := k.c.tty.key()
	stop()
	return b, err == nil
}

// next returns the next key. The error is errResized, or else the program has
// to end.
func (k *keyboard) next() (press, error) {
	for {
		if len(k.queue) > 0 {
			key := k.queue[0]
			k.queue = k.queue[1:]
			return key, nil
		}
		b, err := k.byte()
		if err != nil {
			return press{}, err
		}
		if b != 27 {
			return press{r: k.rune(b)}, nil
		}
		if key, ok := k.escape(); ok {
			if k.noAlt && key.alt { // Esc and then a letter
				k.back = append([]byte(string(key.r)), k.back...)
				key = press{name: "esc"}
			}
			return key, nil
		}
	}
}

func (k *keyboard) rune(b byte) rune {
	if b < utf8.RuneSelf {
		return rune(b)
	}
	seq := []byte{b}
	for !utf8.FullRune(seq) && len(seq) < 4 {
		b, ok := k.more()
		if !ok {
			break
		}
		seq = append(seq, b)
	}
	r, _ := utf8.DecodeRune(seq)
	return r
}

var keyNames = map[string]string{
	"A": "up", "B": "down", "C": "right", "D": "left", "H": "home", "F": "end", "P": "f1", "Q": "f2", "R": "f3", "S": "f4", "Z": "backtab",
	"1~": "home", "2~": "insert", "3~": "delete", "4~": "end", "5~": "pageup", "6~": "pagedown", "7~": "home", "8~": "end",
	"11~": "f1", "12~": "f2", "13~": "f3", "14~": "f4", "15~": "f5", "17~": "f6", "18~": "f7", "19~": "f8", "20~": "f9", "21~": "f10",
	"1;5C": "nextword", "1;5D": "previousword", "1;5A": "up", "1;5B": "down", "1;5H": "top", "1;5F": "bottom",
}

// escape reads the rest of a sequence that starts with Esc. Answers of the
// terminal to questions are not keys.
func (k *keyboard) escape() (press, bool) {
	b, ok := k.more()
	if !ok {
		return press{name: "esc"}, true
	}
	switch b {
	case '[', 'O':
		var seq []byte
		for len(seq) < 64 {
			next, ok := k.more()
			if !ok {
				if len(seq) == 0 {
					return press{r: rune(b), alt: true}, true
				}
				return press{}, false
			}
			seq = append(seq, next)
			if next == '[' && len(seq) == 1 { // the function keys of the Linux console
				continue
			}
			if next >= 0x40 && next < 0x7f {
				break
			}
		}
		if string(seq) == "200~" {
			return k.paste()
		}
		name := keyNames[string(seq)]
		return press{name: name}, name != ""
	case ']', 'P', '_', '^':
		last := byte(0)
		for range 4096 {
			next, ok := k.more()
			if !ok || next == 7 || last == 27 && next == '\\' {
				break
			}
			last = next
		}
		return press{}, false
	case 27:
		k.back = append([]byte{27}, k.back...)
		return press{name: "esc"}, true
	}
	return press{r: k.rune(b), alt: true}, true
}

func (k *keyboard) paste() (press, bool) {
	var text []byte
	for len(text) < maxPaste {
		b, err := k.byte()
		if err == errResized {
			continue
		}
		if err != nil {
			break
		}
		if text = append(text, b); strings.HasSuffix(string(text[max(0, len(text)-6):]), "\x1b[201~") {
			text = text[:len(text)-6]
			break
		}
	}
	clean := strings.ReplaceAll(strings.ReplaceAll(string(text), "\r\n", "\n"), "\r", "\n")
	return press{name: "paste", text: strings.ToValidUTF8(clean, "\uFFFD")}, true
}

// glyph is a cell of the screen.
type glyph struct {
	r     rune
	style string // of the SGR sequence
}

// canvas keeps what is shown, to send only what changes.
type canvas struct {
	c             *call
	width, height int
	shown, next   []glyph
	stale         bool   // the terminal shows something else
	reset         string // turns styles off
}

func (s *canvas) resize() {
	s.width, s.height = s.c.tty.size()
	s.width, s.height = max(s.width, 2), max(s.height, 2)
	s.shown = make([]glyph, s.width*s.height)
	s.next = make([]glyph, s.width*s.height)
	s.stale = true
}

func (s *canvas) clear() {
	for i := range s.next {
		s.next[i] = glyph{' ', ""}
	}
}

// put writes text and returns the column after it.
func (s *canvas) put(y, x int, text, style string) int {
	for _, r := range text {
		if x >= s.width {
			break
		}
		if y >= 0 && y < s.height && x >= 0 {
			s.next[y*s.width+x] = glyph{r, style}
		}
		x++
	}
	return x
}

// flush shows the next screen and places the cursor.
func (s *canvas) flush(cy, cx int) {
	var out strings.Builder
	out.WriteString("\x1b[?25l")
	if s.stale {
		out.WriteString(s.reset + "\x1b[H\x1b[2J")
		for i := range s.shown {
			s.shown[i] = glyph{' ', ""}
		}
		s.stale = false
	}
	style := ""
	set := func(to string) {
		if to == style {
			return
		}
		if style != "" {
			out.WriteString(s.reset)
		}
		if to != "" {
			out.WriteString("\x1b[" + to + "m")
		}
		style = to
	}
	blank := glyph{' ', ""}
	for y := range s.height {
		old, row := s.shown[y*s.width:(y+1)*s.width], s.next[y*s.width:(y+1)*s.width]
		from := 0
		for from < s.width && old[from] == row[from] {
			from++
		}
		if from == s.width {
			continue
		}
		to := s.width
		for old[to-1] == row[to-1] {
			to--
		}
		end := s.width // of the text in this row
		for end > 0 && row[end-1] == blank {
			end--
		}
		fmt.Fprintf(&out, "\x1b[%d;%dH", y+1, from+1)
		for x := from; x < min(to, max(end, from)); x++ {
			set(row[x].style)
			out.WriteRune(row[x].r)
		}
		if to > end {
			set("")
			out.WriteString("\x1b[K")
		}
		copy(old, row)
	}
	set("")
	fmt.Fprintf(&out, "\x1b[%d;%dH\x1b[?25h", cy+1, cx+1)
	io.WriteString(s.c.tty.conn, out.String())
}

// textChange can be taken back.
type textChange struct {
	kind           string
	at             int // the first line that differs
	before, after  []string
	y0, x0, y1, x1 int // the cursor
	when           time.Time
	number         int
}

// textBuffer is a text that is being edited. Its lines never change in place.
type textBuffer struct {
	lines      []string
	y, x       int // the cursor; x counts characters
	saved      []string
	modified   bool
	base       []string // before the change that goes on
	kind       string
	y0, x0     int
	lastY      int
	lastX      int
	done, gone []textChange
	number     int
}

const (
	maxEditLines = 200_000
	maxUndo      = 1000
)

// begin starts a change, or goes on with the last one if it is of the same
// kind at the same place.
func (b *textBuffer) begin(kind string, join bool) {
	if b.base != nil && join && b.kind == kind && b.y == b.lastY && b.x == b.lastX {
		return
	}
	b.commit()
	b.base, b.kind, b.y0, b.x0 = slices.Clone(b.lines), kind, b.y, b.x
}

// touched ends one step of a change.
func (b *textBuffer) touched() { b.modified, b.lastY, b.lastX = true, b.y, b.x }

func (b *textBuffer) commit() {
	base := b.base
	if b.base = nil; base == nil {
		return
	}
	from := 0
	for from < len(base) && from < len(b.lines) && base[from] == b.lines[from] {
		from++
	}
	to, end := len(base), len(b.lines)
	for to > from && end > from && base[to-1] == b.lines[end-1] {
		to, end = to-1, end-1
	}
	if from == to && from == end {
		return
	}
	b.number++
	b.done = append(b.done, textChange{b.kind, from, slices.Clone(base[from:to]), slices.Clone(b.lines[from:end]), b.y0, b.x0, b.y, b.x, time.Now(), b.number})
	if b.gone = nil; len(b.done) > maxUndo {
		b.done = b.done[1:]
	}
}

func (b *textBuffer) undo() (textChange, bool) {
	b.commit()
	n := len(b.done)
	if n == 0 {
		return textChange{}, false
	}
	ch := b.done[n-1]
	b.done, b.gone = b.done[:n-1], append(b.gone, ch)
	b.lines = slices.Concat(b.lines[:ch.at], ch.before, b.lines[ch.at+len(ch.after):])
	b.y, b.x = ch.y0, ch.x0
	b.modified = !slices.Equal(b.lines, b.saved)
	return ch, true
}

func (b *textBuffer) redo() (textChange, bool) {
	n := len(b.gone)
	if b.base != nil || n == 0 {
		return textChange{}, false
	}
	ch := b.gone[n-1]
	b.gone, b.done = b.gone[:n-1], append(b.done, ch)
	b.lines = slices.Concat(b.lines[:ch.at], ch.after, b.lines[ch.at+len(ch.before):])
	b.y, b.x = ch.y1, ch.x1
	b.modified = !slices.Equal(b.lines, b.saved)
	return ch, true
}

func (b *textBuffer) line() []rune { return []rune(b.lines[b.y]) }

// replace puts other lines in the place of some.
func (b *textBuffer) replace(from, to int, lines ...string) {
	b.lines = slices.Concat(b.lines[:from], lines, b.lines[to:])
	if len(b.lines) > maxEditLines {
		b.lines = b.lines[:maxEditLines]
	}
	if len(b.lines) == 0 {
		b.lines = []string{""}
	}
}

// insert types text at the cursor.
func (b *textBuffer) insert(text string) {
	line := b.line()
	b.x = min(b.x, len(line))
	head, tail := string(line[:b.x]), string(line[b.x:])
	parts := strings.Split(text, "\n")
	last := parts[len(parts)-1]
	x := len([]rune(last))
	if len(parts) == 1 {
		x += b.x
	}
	parts[0] = head + parts[0]
	parts[len(parts)-1] += tail
	b.replace(b.y, b.y+1, parts...)
	b.y, b.x = min(b.y+len(parts)-1, len(b.lines)-1), x
}

// cut removes the text from one place to another and returns it.
func (b *textBuffer) cut(y0, x0, y1, x1 int) string {
	first, last := []rune(b.lines[y0]), []rune(b.lines[y1])
	x0, x1 = min(x0, len(first)), min(x1, len(last))
	var text string
	if y0 == y1 {
		text = string(first[x0:max(x0, x1)])
	} else {
		text = string(first[x0:]) + "\n" + strings.Join(append(slices.Clone(b.lines[y0+1:y1]), ""), "\n") + string(last[:x1])
	}
	b.replace(y0, y1+1, string(first[:x0])+string(last[max(x1, map[bool]int{true: x0}[y0 == y1]):]))
	b.y, b.x = y0, x0
	return text
}

// drawn returns how a character looks at a column: tabs become spaces, and
// control characters readable.
func drawn(r rune, column int) string {
	switch {
	case r == '\t':
		return strings.Repeat(" ", 8-column%8)
	case r < ' ':
		return "^" + string(r+64)
	case r == 127:
		return "^?"
	}
	return string(r)
}

func columnOf(line []rune, x int) int {
	column := 0
	for _, r := range line[:min(x, len(line))] {
		column += len([]rune(drawn(r, column)))
	}
	return column
}

// indexAt returns the character that is at a column.
func indexAt(line []rune, column int) int {
	at := 0
	for i, r := range line {
		if at += len([]rune(drawn(r, at))); at > column {
			return i
		}
	}
	return len(line)
}

// write saves what was typed into an editor.
func (c *call) write(name string, data []byte) error {
	if err := c.save(name, data); err != nil {
		return err
	}
	if c.Uploaded != nil {
		sum := sha256.Sum256(data)
		c.Uploaded(c.abs(name), int64(len(data)), hex.EncodeToString(sum[:]))
	}
	return nil
}

// fullScreen prepares the terminal for a program that draws. It returns false
// without a terminal.
func (c *call) fullScreen() (leave func(), ok bool) {
	if c.tty == nil || !c.toTTY(c.out) {
		return nil, false
	}
	raw := c.tty.setRaw(true)
	c.tty.mu.Lock()
	c.tty.resized = false
	c.tty.mu.Unlock()
	return raw, true
}

// outside runs a command while a full-screen program waits.
func (c *call) outside(args []string, in io.Reader, out io.Writer) int {
	defer c.tty.setRaw(false)()
	sub := *c.Shell
	if in != nil {
		sub.in = in
	}
	if out != nil {
		sub.out, sub.err = out, out
	}
	ctx, cancel := context.WithCancel(c.ctx)
	defer cancel()
	defer c.tty.running(ctx, cancel)()
	sub.ctx = ctx
	return (&call{Shell: &sub, args: c.args, called: c.called, file: c.file}).runProgram(args, nil, 0, 0)
}

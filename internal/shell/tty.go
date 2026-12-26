package shell

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
	"sync"
)

// Keys with a meaning to the terminal.
const (
	keyInterrupt = 3  // Ctrl-C
	keyEOF       = 4  // Ctrl-D
	keyKill      = 21 // Ctrl-U
	keyWord      = 23 // Ctrl-W
	keySuspend   = 26 // Ctrl-Z
	keyEscape    = 27
	keyQuit      = 28 // Ctrl-\
	keyErase     = 127
)

const maxTypeAhead = 64 << 10

var errInterrupt = errors.New("interrupted")

// TTY is a terminal as programs see it. Like the one of the kernel, it echoes
// what is typed and lets a line be corrected, unless a program such as the
// shell at its prompt wants to do that itself. Its methods belong to the
// goroutine that runs the shell, except SetSize and Pump.
type TTY struct {
	conn    io.ReadWriter
	ctx     context.Context
	history history
	work    *throttle // of the shell; does not run while waiting for keys

	mu            sync.Mutex
	changed       chan struct{} // closed and replaced when anything below changes
	width, height int
	unsized       bool            // nobody has told the size, which counts as 0
	resized       bool            // since a full-screen program looked
	raw           bool            // keys are not interpreted
	echo          bool            // unless raw
	modes         map[string]bool // that differ from what stty calls sane
	speed         uint32
	keys          []byte   // typed, while raw
	line          []byte   // being typed
	lines         [][]byte // typed; an empty one is Ctrl-D
	closed        bool
	cancel        context.CancelFunc // stops the running command; nil at a prompt
	command       context.Context    // of the running command
	stopped       bool               // it was stopped with Ctrl-Z
	signal        int                // that a key sent
}

// NewTTY returns a terminal for conn. Pump must run in a goroutine.
func NewTTY(ctx context.Context, conn io.ReadWriter, width, height int) *TTY {
	t := &TTY{conn: conn, ctx: ctx, command: ctx, echo: true, changed: make(chan struct{})}
	t.SetSize(width, height)
	return t
}

func (t *TTY) wake() { // with t.mu held
	close(t.changed)
	t.changed = make(chan struct{})
}

// Pump takes in what is typed. It returns when conn fails or the terminal's
// context ends.
func (t *TTY) Pump() {
	defer func() {
		t.mu.Lock()
		defer t.mu.Unlock()
		t.closed = true
		t.wake()
	}()
	buf := make([]byte, 4096)
	for {
		n, err := t.conn.Read(buf)
		t.mu.Lock()
		t.feed(buf[:n])
		t.wake()
		for t.waiting() > maxTypeAhead && t.ctx.Err() == nil {
			changed := t.changed
			t.mu.Unlock()
			select {
			case <-changed:
			case <-t.ctx.Done():
			}
			t.mu.Lock()
		}
		t.mu.Unlock()
		if err != nil || t.ctx.Err() != nil {
			return
		}
	}
}

// waiting returns how much has been typed that nobody has read yet.
func (t *TTY) waiting() int {
	n := len(t.keys) + len(t.line)
	for _, line := range t.lines {
		n += len(line)
	}
	return n
}

// feed does what the kernel does with keys. t.mu is held.
func (t *TTY) feed(keys []byte) {
	if t.raw {
		if i := bytes.LastIndexByte(keys, keyInterrupt); i >= 0 && t.modeLocked("isig") {
			t.keys, keys = nil, keys[i:] // it also throws away what nobody has read
		}
		t.keys = append(t.keys, keys...)
		return
	}
	var echo []byte
	defer func() {
		if len(echo) > 0 {
			t.conn.Write(echo)
		}
	}()
	erase := func() {
		if n := len(t.line); n > 0 {
			for n--; n > 0 && t.line[n]&0xc0 == 0x80; n-- { // the rest of a UTF-8 character
			}
			wide := t.line[n] < ' '
			if t.line = t.line[:n]; t.echo {
				echo = append(echo, "\b \b"...)
				if wide {
					echo = append(echo, "\b \b"...)
				}
			}
		}
	}
	for _, key := range keys {
		switch key {
		case keyInterrupt, keyQuit, keySuspend:
			if t.cancel == nil || !t.modeLocked("isig") {
				t.line = append(t.line, key) // for the prompt that comes next
				continue
			}
			if t.echo {
				echo = append(echo, '^', key+'@')
			}
			t.line, t.lines = nil, nil
			t.stopped = key == keySuspend
			t.signal = map[byte]int{keyInterrupt: 2, keyQuit: 3, keySuspend: 20}[key]
			cancel := t.cancel
			t.cancel = nil
			cancel()
			continue
		case keyErase, '\b':
			erase()
			continue
		case keyKill:
			for len(t.line) > 0 {
				erase()
			}
			continue
		case keyWord:
			for len(t.line) > 0 && t.line[len(t.line)-1] == ' ' {
				erase()
			}
			for len(t.line) > 0 && t.line[len(t.line)-1] != ' ' {
				erase()
			}
			continue
		case keyEOF:
			t.lines = append(t.lines, t.line)
			t.line = nil
			continue
		case '\r', '\n':
			if t.echo {
				echo = append(echo, "\r\n"...)
			}
			t.lines = append(t.lines, append(t.line, '\n'))
			t.line = nil
			continue
		}
		t.line = append(t.line, key)
		switch {
		case !t.echo:
		case key < ' ' && key != '\t':
			echo = append(echo, '^', key+'@')
		default:
			echo = append(echo, key)
		}
	}
}

// setRaw chooses who interprets the keys. It returns a function that undoes
// this.
func (t *TTY) setRaw(raw bool) (restore func()) {
	t.mu.Lock()
	defer t.mu.Unlock()
	was := t.raw
	if was != raw {
		if t.raw = raw; raw {
			t.keys = append(append(t.keys, bytes.Join(t.lines, nil)...), t.line...)
			t.line, t.lines = nil, nil
		} else {
			keys, echo := t.keys, t.echo
			t.keys, t.echo = nil, false
			t.feed(keys)
			t.echo = echo
		}
	}
	return func() {
		if was != raw {
			t.setRaw(was)
		}
	}
}

func (t *TTY) setEcho(on bool) (was bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	was, t.echo = t.echo, on
	return was
}

// await blocks until something is there. t.mu is held.
func (t *TTY) await(ready func() bool) error {
	for !ready() {
		if t.closed {
			return io.EOF
		}
		changed, ctx := t.changed, t.command
		t.mu.Unlock()
		wait := func() {
			select {
			case <-changed:
			case <-ctx.Done():
			}
		}
		if t.work != nil {
			t.work.waiting(wait)
		} else {
			wait()
		}
		t.mu.Lock()
		if ctx.Err() != nil {
			return errInterrupt
		}
	}
	return nil
}

func (t *TTY) setCancel(cancel context.CancelFunc) (previous context.CancelFunc) {
	t.mu.Lock()
	defer t.mu.Unlock()
	previous, t.cancel = t.cancel, cancel
	return previous
}

// running makes Ctrl-C cancel a command until the returned function is called.
func (t *TTY) running(ctx context.Context, cancel context.CancelFunc) (done func()) {
	t.mu.Lock()
	defer t.mu.Unlock()
	previousCancel, previousCommand := t.cancel, t.command
	t.cancel, t.command, t.stopped, t.signal = cancel, ctx, false, 0
	return func() {
		t.mu.Lock()
		defer t.mu.Unlock()
		t.cancel, t.command = previousCancel, previousCommand
	}
}

// sent returns the signal that a key sent to the last command.
func (t *TTY) sent() (signal int) {
	t.mu.Lock()
	defer t.mu.Unlock()
	signal, t.signal = t.signal, 0
	return signal
}

// SetSize changes the window size.
func (t *TTY) SetSize(width, height int) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if width < 1 || width > 1000 {
		width = 80
	}
	if height < 1 || height > 1000 {
		height = 24
	}
	t.width, t.height, t.resized, t.unsized = width, height, true, false
	t.wake()
}

func (t *TTY) size() (width, height int) {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.width, t.height
}

// Write prints output, translating line ends.
func (t *TTY) Write(p []byte) (int, error) {
	text := p
	if t.mode("opost") {
		text = bytes.ReplaceAll(p, []byte("\n"), []byte("\r\n"))
	}
	if _, err := t.conn.Write(text); err != nil {
		return 0, err
	}
	return len(p), nil
}

// Read gives a command its standard input, line by line.
func (t *TTY) Read(p []byte) (int, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if len(p) == 0 {
		return 0, nil
	}
	if t.raw {
		if err := t.await(func() bool { return len(t.keys) > 0 }); err != nil {
			return 0, err
		}
		n := copy(p, t.keys)
		t.keys = t.keys[n:]
		t.wake()
		return n, nil
	}
	if err := t.await(func() bool { return len(t.lines) > 0 }); err != nil {
		return 0, err
	}
	n := copy(p, t.lines[0])
	if t.lines[0] = t.lines[0][n:]; len(t.lines[0]) == 0 {
		t.lines = t.lines[1:]
	}
	t.wake()
	if n == 0 {
		return 0, io.EOF
	}
	return n, nil
}

// readTyped reads a line that the kernel edits, without the line end.
func (t *TTY) readTyped() (string, error) {
	var line []byte
	buf := make([]byte, 4096)
	for {
		n, err := t.Read(buf)
		line = append(line, buf[:n]...)
		if text, ok := bytes.CutSuffix(line, []byte("\n")); ok {
			return string(text), nil
		}
		if err != nil {
			return string(line), err
		}
	}
}

// readHidden reads a line without showing it.
func (t *TTY) readHidden() (string, error) {
	defer t.setEcho(t.setEcho(false))
	return t.readTyped()
}

// ReadPassword asks for a line without showing it, and moves on to the next.
func (t *TTY) ReadPassword(prompt string) (string, error) {
	io.WriteString(t, prompt)
	line, err := t.readHidden()
	if err == nil {
		io.WriteString(t, "\n")
	}
	return line, err
}

// readKeys reads up to n characters without waiting for the end of the line.
func (t *TTY) readKeys(n int, silent bool) (string, error) {
	defer t.setRaw(true)()
	var line []byte
	for len(line) < n {
		key, err := t.key()
		if err != nil {
			return string(line), err
		}
		if key == '\r' || key == '\n' {
			if !silent {
				io.WriteString(t, "\n")
			}
			break
		}
		if key == keyInterrupt {
			return string(line), errInterrupt
		}
		if line = append(line, key); !silent {
			t.conn.Write([]byte{key})
		}
	}
	return string(line), nil
}

// key reads one byte in raw mode.
func (t *TTY) key() (byte, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if err := t.await(func() bool { return len(t.keys) > 0 }); err != nil {
		return 0, err
	}
	key := t.keys[0]
	if t.keys = t.keys[1:]; len(t.keys) == 0 {
		t.wake()
	}
	return key, nil
}

// history holds the command lines that the arrow keys bring back.
type history struct{ lines []string }

func (h *history) add(line string) {
	if line != "" {
		h.lines = append(h.lines[max(0, len(h.lines)-999):], line)
	}
}

// editor is the line editor of bash, which other programs use, too.
type editor struct {
	t                 *TTY
	prompt            string // its last line, as printed
	before            string // the lines above
	start             int    // width of the prompt
	line              []rune
	pos               int
	killed            []rune
	at                int // in the history
	edited            string
	bracket           bool // the terminal marks pasted text
	tabbed            bool // the last key was Tab
	killing, killNext bool // the last key cut something
	silent            bool // stty -echo
	mark              bool // what is inserted now comes from the clipboard
	pasted            int  // characters before the cursor that are shown as pasted

	// complete finishes the word before the cursor or lists the choices.
	complete func(line string, pos int) (string, int, []string)
}

// promptWidth returns what to print for a prompt and how wide that is. Parts
// between \x01 and \x02 take no space.
func promptWidth(prompt string) (text string, width int) {
	var b bytes.Buffer
	hidden := false
	for _, r := range prompt {
		switch {
		case r == 1:
			hidden = true
		case r == 2:
			hidden = false
		default:
			b.WriteRune(r)
			if !hidden && r >= ' ' {
				width++
			}
		}
	}
	return b.String(), width
}

// ReadLine prompts for a line that can be edited. It returns errInterrupt
// after Ctrl-C and io.EOF after Ctrl-D.
func (t *TTY) ReadLine(prompt string, bracket bool, complete func(line string, pos int) (string, int, []string)) (string, error) {
	defer t.setCancel(t.setCancel(nil))
	defer t.setRaw(true)()
	above := ""
	if i := lastNewline(prompt); i >= 0 {
		above, prompt = prompt[:i+1], prompt[i+1:]
	}
	above, _ = promptWidth(above)
	e := &editor{t: t, before: above, at: len(t.history.lines), bracket: bracket, complete: complete}
	e.prompt, e.start = promptWidth(prompt)
	if bracket {
		e.print("\x1b[?2004h")
	}
	io.WriteString(t, above)
	e.print(e.prompt)
	t.mu.Lock()
	e.silent = !t.echo
	t.mu.Unlock()
	line, err := e.run()
	silent := e.silent
	e.silent = false
	if bracket {
		switch err {
		case nil:
			if e.print("\x1b[?2004l\r"); silent {
				e.print("\r\n")
			}
		case errInterrupt:
			e.print("^C\x1b[?2004l\r\x1b[?2004h\x1b[?2004l\r\r\n")
		default:
			e.print("\x1b[?2004l\r")
		}
	} else if err == errInterrupt {
		e.print("^C\r\n")
	}
	return line, err
}

func lastNewline(s string) int { return bytes.LastIndexByte([]byte(s), '\n') }

func (e *editor) print(s string) {
	if !e.silent {
		e.t.conn.Write([]byte(s))
	}
}

func (e *editor) run() (string, error) {
	for {
		key, err := e.t.key()
		if err != nil {
			return "", err
		}
		tabbed := e.tabbed
		e.tabbed = false
		e.killing, e.killNext = e.killNext, false
		e.unmark()
		switch key {
		case '\r', '\n':
			return e.accept(), nil
		case keyInterrupt:
			return "", errInterrupt
		case keyEOF:
			if len(e.line) == 0 {
				return "", io.EOF
			}
			e.remove(e.pos, e.pos+1)
		case '\t':
			e.tab(tabbed)
		case 1: // Ctrl-A
			e.move(0)
		case 5: // Ctrl-E
			e.move(len(e.line))
		case 2: // Ctrl-B
			e.move(e.pos - 1)
		case 6: // Ctrl-F
			e.move(e.pos + 1)
		case 7: // Ctrl-G
			e.bell()
		case keyErase, '\b':
			if e.pos == 0 {
				e.bell()
			} else {
				e.remove(e.pos-1, e.pos)
			}
		case 11: // Ctrl-K
			e.kill(e.pos, len(e.line))
		case 12: // Ctrl-L
			e.print("\x1b[H\x1b[2J")
			e.show()
		case 14: // Ctrl-N
			e.recall(e.at + 1)
		case 16: // Ctrl-P
			e.recall(e.at - 1)
		case 18: // Ctrl-R
			if done, err := e.search(); err != nil || done {
				if err != nil {
					return "", err
				}
				return e.accept(), nil
			}
		case 20: // Ctrl-T
			if len(e.line) > 1 && e.pos > 0 {
				line, at := slices.Clone(e.line), min(e.pos, len(e.line)-1)
				line[at-1], line[at] = line[at], line[at-1]
				e.update(line, at+1)
			}
		case keyKill:
			e.kill(0, e.pos)
		case keyWord:
			at := e.pos
			for at > 0 && e.line[at-1] == ' ' {
				at--
			}
			for at > 0 && e.line[at-1] != ' ' {
				at--
			}
			e.kill(at, e.pos)
		case 25: // Ctrl-Y
			e.insert(e.killed)
		case 22: // Ctrl-V
			if key, err = e.t.key(); err != nil {
				return "", err
			}
			e.insert([]rune{rune(key)})
		case keyEscape:
			if err := e.escape(); err != nil {
				return "", err
			}
		default:
			if key < ' ' {
				continue
			}
			char := []byte{key}
			if key >= 0xc0 {
				for n := map[bool]int{true: 1}[key < 0xe0] + map[bool]int{true: 2}[key >= 0xe0 && key < 0xf0] + map[bool]int{true: 3}[key >= 0xf0]; n > 0; n-- {
					if key, err = e.t.key(); err != nil {
						return "", err
					}
					char = append(char, key)
				}
			}
			// What has arrived already is inserted at once.
			for e.t.typed() {
				if key, err = e.t.key(); err != nil {
					return "", err
				}
				char = append(char, key)
			}
			e.insert([]rune(string(char)))
		}
	}
}

var errResized = errors.New("the window has another size")

// keyOrResize is key for full-screen programs.
func (t *TTY) keyOrResize() (byte, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if err := t.await(func() bool { return t.resized || len(t.keys) > 0 }); err != nil {
		return 0, err
	}
	if t.resized {
		t.resized = false
		return 0, errResized
	}
	key := t.keys[0]
	if t.keys = t.keys[1:]; len(t.keys) == 0 {
		t.wake()
	}
	return key, nil
}

// unread puts a key back that was read too early.
func (t *TTY) unread(key byte) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.keys = slices.Insert(t.keys, 0, key)
	t.wake()
}

// pending returns the number of keys that are there already.
func (t *TTY) pending() int {
	t.mu.Lock()
	defer t.mu.Unlock()
	return len(t.keys)
}

// typed reports whether another letter is there already.
func (t *TTY) typed() bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	return len(t.keys) > 0 && t.keys[0] >= ' ' && t.keys[0] < keyErase
}

func (e *editor) accept() string {
	row, _ := e.place(e.line, e.pos)
	if last, _ := e.place(e.line, len(e.line)); last > row {
		e.move(len(e.line))
	}
	if row, column := e.place(e.line, len(e.line)); row > 0 && column == 0 && e.pos == len(e.line) {
		e.print("\x1b[A")
	}
	if !e.t.mode("opost") {
		e.print("\n")
		return string(e.line)
	}
	e.print("\r\n")
	return string(e.line)
}

func (e *editor) bell() { e.print("\a") }

func (e *editor) escape() error {
	key, err := e.t.key()
	if err != nil {
		return err
	}
	word := func(forward bool) int {
		at := e.pos
		letter := func(i int) bool {
			r := e.line[i]
			return r > 127 || r >= '0' && r <= '9' || r|0x20 >= 'a' && r|0x20 <= 'z'
		}
		if forward {
			for at < len(e.line) && !letter(at) {
				at++
			}
			for at < len(e.line) && letter(at) {
				at++
			}
			return at
		}
		for at > 0 && !letter(at-1) {
			at--
		}
		for at > 0 && letter(at-1) {
			at--
		}
		return at
	}
	switch key {
	case 'b':
		e.move(word(false))
	case 'f':
		e.move(word(true))
	case 'd':
		e.kill(e.pos, word(true))
	case keyErase:
		e.kill(word(false), e.pos)
	case '.', '_':
		if n := len(e.t.history.lines); n > 0 {
			if fields := bytes.Fields([]byte(e.t.history.lines[n-1])); len(fields) > 0 {
				e.insert([]rune(string(fields[len(fields)-1])))
			}
		}
	case '<':
		e.recall(0)
	case '>':
		e.recall(len(e.t.history.lines))
	case '[', 'O':
		var code []byte
		for {
			if key, err = e.t.key(); err != nil {
				return err
			}
			if key >= '@' && key <= '~' || len(code) > 16 {
				break
			}
			code = append(code, key)
		}
		switch command := string(code) + string(key); command {
		case "A":
			e.recall(e.at - 1)
		case "B":
			e.recall(e.at + 1)
		case "C":
			e.move(e.pos + 1)
		case "D":
			e.move(e.pos - 1)
		case "1;5C", "5C", "1;3C":
			e.move(word(true))
		case "1;5D", "5D", "1;3D":
			e.move(word(false))
		case "H", "1~", "7~":
			e.move(0)
		case "F", "4~", "8~":
			e.move(len(e.line))
		case "3~":
			e.remove(e.pos, e.pos+1)
		case "200~":
			return e.paste()
		}
	}
	return nil
}

// paste takes in text that the terminal marks as pasted. Line ends in it do
// not run anything.
func (e *editor) paste() error {
	var text []byte
	end := []byte("\x1b[201~")
	for !bytes.HasSuffix(text, end) && len(text) < maxTypeAhead {
		key, err := e.t.key()
		if err != nil {
			return err
		}
		text = append(text, key)
	}
	text = bytes.ReplaceAll(bytes.TrimSuffix(text, end), []byte("\r"), []byte("\n"))
	from := e.pos
	e.mark = true
	e.insert([]rune(string(text)))
	e.mark = false
	e.pasted = e.pos - from
	return nil
}

// unmark shows pasted text like the rest once another key is pressed.
func (e *editor) unmark() {
	if e.pasted == 0 {
		return
	}
	pos := e.pos
	from := pos - e.pasted
	e.pasted = 0
	e.goTo(e.place(e.line, from))
	e.pos = from
	e.print(screenText(e.line[from:], false))
	e.pos = len(e.line)
	e.goTo(e.place(e.line, pos))
	e.pos = pos
}

// screenText is how a part of the line is printed.
func screenText(line []rune, marked bool) string {
	var b bytes.Buffer
	if marked {
		b.WriteString("\x1b[7m")
	}
	for i, r := range line {
		switch {
		case r == '\n' && marked:
			b.WriteString("\x1b[27m\r\n\r")
			if marked = i+1 < len(line); marked {
				b.WriteString("\x1b[7m")
			}
		case r == '\n':
			b.WriteString("\r\n\r")
		case r < ' ':
			b.WriteString("^" + string(r+'@'))
		default:
			b.WriteRune(r)
		}
	}
	if marked {
		b.WriteString("\x1b[27m")
	}
	return b.String()
}

func (e *editor) insert(text []rune) {
	if len(e.line)+len(text) > maxInputBytes/4 {
		return
	}
	e.update(slices.Insert(slices.Clone(e.line), e.pos, text...), e.pos+len(text))
}

func (e *editor) remove(from, to int) {
	if to = min(to, len(e.line)); from >= to {
		return
	}
	pos := e.pos
	if pos > from {
		pos = max(from, pos-(to-from))
	}
	e.update(slices.Delete(slices.Clone(e.line), from, to), pos)
}

func (e *editor) kill(from, to int) {
	if to > from {
		switch cut := slices.Clone(e.line[from:to]); {
		case !e.killing:
			e.killed = cut
		case from < e.pos: // Ctrl-W twice keeps both words
			e.killed = append(cut, e.killed...)
		default:
			e.killed = append(e.killed, cut...)
		}
		e.killNext = true
		e.remove(from, to)
	}
}

// recall shows an entry of the history.
func (e *editor) recall(at int) {
	lines := e.t.history.lines
	if at < 0 || at > len(lines) {
		e.bell()
		return
	}
	if e.at == len(lines) {
		e.edited = string(e.line)
	}
	text := e.edited
	if e.at = at; at < len(lines) {
		text = lines[at]
	}
	e.update([]rune(text), len([]rune(text)))
}

// search is Ctrl-R. It reports whether the found line is to be run.
func (e *editor) search() (run bool, err error) {
	var pattern []rune
	at, found := len(e.t.history.lines), slices.Clone(e.line)
	failed := ""
	e.move(0)
	find := func(from int) {
		for i := min(from, len(e.t.history.lines)-1); i >= 0; i-- {
			if bytes.Contains([]byte(e.t.history.lines[i]), []byte(string(pattern))) {
				at, found, failed = i, []rune(e.t.history.lines[i]), ""
				return
			}
		}
		failed = "failed "
		e.bell()
	}
	place := func() int { // where the match is
		at := strings.LastIndex(string(found), string(pattern))
		return len([]rune(string(found)[:max(at, 0)]))
	}
	shown, cursor := "", 0
	show := func() {
		head := "(" + failed + "reverse-i-search)`" + string(pattern) + "': "
		text := head + string(found)
		at := len([]rune(head)) + place()
		if shown == "" {
			e.print("\r" + text + "\x1b[K" + strings.Repeat("\b", len([]rune(text))-at))
			shown, cursor = text, at
			return
		}
		old, now := []rune(shown), []rune(text)
		same := 0
		for same < len(old) && same < len(now) && old[same] == now[same] {
			same++
		}
		e.print(moveColumn(cursor, same))
		if from, to := at, at+len(pattern); failed == "" && len(pattern) > 0 && from >= same {
			e.print(string(now[same:from]) + "\x1b[7m" + string(now[from:to]) + "\x1b[27m" + string(now[to:]))
		} else {
			e.print(string(now[same:]))
		}
		if len(now) < len(old) {
			e.print("\x1b[K")
		}
		e.print(strings.Repeat("\b", len(now)-at))
		shown, cursor = text, at
	}
	leave := func(line []rune, pos int) {
		e.print("\r")
		if n := len([]rune(shown)) - e.start - len(line); n > 0 {
			e.print(fmt.Sprintf("\x1b[%dP", n))
		}
		e.print(e.prompt)
		e.line, e.pos, e.at = nil, 0, at
		e.update(line, pos)
	}
	original := slices.Clone(e.line)
	for {
		show()
		key, err := e.t.key()
		if err != nil {
			return false, err
		}
		switch {
		case key == 18:
			if len(pattern) > 0 {
				find(at - 1)
			}
		case key == keyErase || key == '\b':
			if len(pattern) > 0 {
				pattern = pattern[:len(pattern)-1]
				find(len(e.t.history.lines))
			}
		case key == keyInterrupt:
			return false, errInterrupt
		case key == 7:
			at = len(e.t.history.lines)
			leave(original, len(original))
			return false, nil
		case key == '\r' || key == '\n':
			leave(found, place())
			return true, nil
		case key < ' ':
			leave(found, place())
			if key == keyEscape { // most likely an arrow
				return false, e.escape()
			}
			return false, nil
		default:
			pattern = append(pattern, rune(key))
			find(at)
		}
	}
}

func (e *editor) tab(again bool) {
	if e.complete == nil {
		e.insert([]rune{'\t'})
		return
	}
	before := string(e.line[:e.pos])
	line, pos, choices := e.complete(string(e.line), len(before))
	if len(choices) == 0 {
		if line == string(e.line) {
			e.bell()
			return
		}
		e.update([]rune(line), len([]rune(line[:pos])))
		return
	}
	if e.tabbed = true; !again {
		e.bell()
		return
	}
	e.tabbed = false
	at := e.pos
	e.move(len(e.line))
	e.print("\r\n")
	if len(choices) >= 100 {
		e.print("Display all " + itoa(len(choices)) + " possibilities? (y or n)")
		for {
			key, err := e.t.key()
			if err != nil || key == 'n' || key == keyErase || key == keyInterrupt {
				e.print("\r\n")
				e.pos = at
				e.show()
				return
			}
			if key == 'y' || key == ' ' {
				e.print("\r\n")
				break
			}
		}
	}
	width, _ := e.t.size()
	io.WriteString(e.t, columns(choices, choices, width))
	e.pos = at
	e.show()
}

// columns lays out names like ls and the completion of bash, going down first.
// The texts are printed, the names count for the width.
func columns(names, texts []string, width int) string {
	longest := 0
	for _, name := range names {
		longest = max(longest, len([]rune(name)))
	}
	across := max(1, width/(longest+2))
	rows := (len(names) + across - 1) / across
	var b bytes.Buffer
	for row := range rows {
		for i := row; i < len(names); i += rows {
			b.WriteString(texts[i])
			if i+rows < len(names) {
				b.Write(bytes.Repeat([]byte(" "), longest+2-len([]rune(names[i]))))
			}
		}
		b.WriteByte('\n')
	}
	return b.String()
}

// show prints the prompt and the line again.
func (e *editor) show() {
	line, pos := e.line, e.pos
	e.print(e.prompt)
	e.line, e.pos = nil, 0
	e.update(line, pos)
}

// place returns where on the screen a character of the line is.
func (e *editor) place(line []rune, pos int) (row, column int) {
	width, _ := e.t.size()
	column = e.start
	for _, r := range line[:pos] {
		switch {
		case r == '\n':
			row, column = row+1, 0
			continue
		case r < ' ':
			column++
		}
		column++
		if column >= width {
			row, column = row+1, column-width
		}
	}
	return row, column
}

// moveColumn returns what moves the cursor within a row.
func moveColumn(from, to int) string {
	switch {
	case to < from && (to == 0 || to+1 < from-to):
		return "\r" + strings.Repeat("\x1b[C", to)
	case to < from:
		return strings.Repeat("\b", from-to)
	}
	return strings.Repeat("\x1b[C", to-from)
}

func (e *editor) goTo(row, column int) {
	fromRow, from := e.place(e.line, e.pos)
	var b bytes.Buffer
	if row < fromRow {
		b.Write(bytes.Repeat([]byte("\x1b[A"), fromRow-row))
	} else if row > fromRow {
		b.Write(bytes.Repeat([]byte("\n"), row-fromRow))
	}
	if row < fromRow && row == 0 && from > 0 && column == e.start && from < column {
		b.WriteString("\r" + e.prompt)
	} else {
		b.WriteString(moveColumn(from, column))
	}
	if b.Len() > 0 {
		e.print(b.String())
	}
}

func (e *editor) move(pos int) {
	if pos < 0 || pos > len(e.line) {
		e.bell()
		return
	}
	e.goTo(e.place(e.line, pos))
	e.pos = pos
}

// update changes the line on the screen, printing only what differs.
func (e *editor) update(line []rune, pos int) {
	same := 0
	for same < len(line) && same < len(e.line) && line[same] == e.line[same] {
		same++
	}
	if same < len(line) || same < len(e.line) {
		e.goTo(e.place(e.line, same))
		var b bytes.Buffer
		gone, rest := len(e.line)-len(line), len(line)
		plain := !strings.ContainsFunc(string(e.line)+string(line), func(r rune) bool { return r < ' ' }) && !e.mark
		if width, _ := e.t.size(); e.start+max(len(line), len(e.line)) >= width {
			plain = false
		}
		if plain && gone >= 0 {
			old := e.line
			for rest > same && old[rest-1+gone] == line[rest-1] {
				rest--
			}
		}
		switch {
		case plain && gone == 0 && rest < len(line):
			e.print(string(line[same:rest]))
			e.line, e.pos = line, rest
			e.goTo(e.place(line, pos))
			e.pos = pos
			return
		case plain && gone > 0 && rest == same && len(line)-rest >= gone:
			fmt.Fprintf(&b, "\x1b[%dP", gone)
			if len(line)-rest > gone {
				e.print(b.String())
				e.line, e.pos = line, same
				e.goTo(e.place(line, pos))
				e.pos = pos
				return
			}
		}
		if e.mark {
			at := same
			if pos >= same {
				at = pos
			}
			b.WriteString(screenText(line[same:at], true) + screenText(line[at:], false))
		} else {
			b.WriteString(screenText(line[same:], false))
		}
		oldRow, _ := e.place(e.line, len(e.line))
		row, column := e.place(line, len(line))
		if column == 0 && len(line) > same && line[len(line)-1] != '\n' {
			b.WriteString(" \r") // go on to the next line
		}
		if oldRow > row {
			b.WriteString("\x1b[J")
		} else if len(line) < len(e.line) && !bytes.HasPrefix(b.Bytes(), []byte("\x1b[")) {
			b.WriteString("\x1b[K")
		}
		e.print(b.String())
		e.line, e.pos = line, len(line)
	}
	e.goTo(e.place(line, pos))
	e.line, e.pos = line, pos
}

// nudge ends a read of keys as if the size had changed.
func (t *TTY) nudge() {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.resized = true
	t.wake()
}

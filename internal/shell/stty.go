package shell

import (
	"encoding/binary"
	"fmt"
	"slices"
	"strconv"
	"strings"
)

func init() { register(map[string]func(*call) int{"stty": stty}) }

// A ttyMode is a setting of the terminal as stty shows it. Only echo, opost
// and isig make a difference here.
type ttyMode struct {
	name   string
	sane   bool
	opcode byte // in the request of an SSH client
	word   int  // of the four that "stty -g" prints
	bit    uint32
	last   bool // on its line
}

var ttyModes = []ttyMode{
	{"parenb", false, 92, 2, 0o400, false}, {"parodd", false, 93, 2, 0o1000, false}, {"cmspar", false, 0, 2, 0o10000000000, false}, {"cs8", true, 0, 2, 0o60, false}, {"hupcl", false, 0, 2, 0o2000, false},
	{"cstopb", false, 0, 2, 0o100, false}, {"cread", true, 0, 2, 0o200, false}, {"clocal", false, 0, 2, 0o4000, false}, {"crtscts", false, 0, 2, 0o20000000000, true},
	{"ignbrk", false, 0, 0, 1, false}, {"brkint", false, 0, 0, 2, false}, {"ignpar", false, 30, 0, 4, false}, {"parmrk", false, 31, 0, 0o10, false}, {"inpck", false, 32, 0, 0o20, false}, {"istrip", false, 33, 0, 0o40, false},
	{"inlcr", false, 34, 0, 0o100, false}, {"igncr", false, 35, 0, 0o200, false}, {"icrnl", true, 36, 0, 0o400, false}, {"ixon", true, 38, 0, 0o2000, false}, {"ixoff", false, 40, 0, 0o10000, true},
	{"iuclc", false, 37, 0, 0o1000, false}, {"ixany", false, 39, 0, 0o4000, false}, {"imaxbel", false, 41, 0, 0o20000, false}, {"iutf8", false, 42, 0, 0o40000, true},
	{"opost", true, 70, 1, 1, false}, {"olcuc", false, 71, 1, 2, false}, {"ocrnl", false, 73, 1, 0o10, false}, {"onlcr", true, 72, 1, 4, false}, {"onocr", false, 74, 1, 0o20, false}, {"onlret", false, 75, 1, 0o40, false},
	{"ofill", false, 0, 1, 0o100, false}, {"ofdel", false, 0, 1, 0o200, false}, {"nl0", true, 0, 1, 0, false}, {"cr0", true, 0, 1, 0, false}, {"tab0", true, 0, 1, 0, false}, {"bs0", true, 0, 1, 0, false}, {"vt0", true, 0, 1, 0, false}, {"ff0", true, 0, 1, 0, true},
	{"isig", true, 50, 3, 1, false}, {"icanon", true, 51, 3, 2, false}, {"iexten", true, 59, 3, 0o100000, false}, {"echo", true, 53, 3, 0o10, false}, {"echoe", true, 54, 3, 0o20, false}, {"echok", true, 55, 3, 0o40, false},
	{"echonl", false, 56, 3, 0o100, false}, {"noflsh", false, 57, 3, 0o200, false}, {"xcase", false, 52, 3, 4, false}, {"tostop", false, 58, 3, 0o400, false}, {"echoprt", false, 0, 3, 0o2000, true},
	{"echoctl", true, 60, 3, 0o1000, false}, {"echoke", true, 61, 3, 0o4000, false}, {"flusho", false, 0, 3, 0o10000, false}, {"extproc", false, 0, 3, 0o200000, true},
}

// SetModes applies the modes that an SSH client asks for.
func (t *TTY) SetModes(encoded string) {
	for len(encoded) >= 5 && encoded[0] > 0 && encoded[0] < 160 {
		value := binary.BigEndian.Uint32([]byte(encoded[1:5]))
		for _, m := range ttyModes {
			if m.opcode == encoded[0] {
				t.setMode(m.name, value != 0)
			}
		}
		if encoded[0] == 129 {
			t.mu.Lock()
			t.speed = value
			t.mu.Unlock()
		}
		encoded = encoded[5:]
	}
}

func (t *TTY) setMode(name string, on bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.modes == nil {
		t.modes = map[string]bool{}
	}
	if t.modes[name] = on; name == "echo" {
		t.echo = on
	}
}

func (t *TTY) mode(name string) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.modeLocked(name)
}

func (t *TTY) modeLocked(name string) bool {
	if on, changed := t.modes[name]; changed {
		return on
	}
	i := slices.IndexFunc(ttyModes, func(m ttyMode) bool { return m.name == name })
	return i >= 0 && ttyModes[i].sane
}

func stty(c *call) int {
	args := c.args[1:]
	device := "'standard input'"
	terminal := c.tty != nil && c.fromTTY(c.in)
	all, save := false, false
	var settings []string
	for i := 0; i < len(args); i++ {
		switch arg := args[i]; {
		case arg == "-F" && i+1 < len(args), strings.HasPrefix(arg, "--file="), strings.HasPrefix(arg, "-F") && len(arg) > 2:
			if device = strings.TrimPrefix(strings.TrimPrefix(arg, "--file="), "-F"); device == "" {
				i++
				device = args[i]
			}
			if _, err := c.open(device); err != nil {
				return c.fail("%s: %s", device, err)
			}
			terminal = c.tty != nil && (device == "/dev/tty" || device == "/dev/"+c.terminal)
		case arg == "-a" || arg == "--all":
			all = true
		case arg == "-g" || arg == "--save":
			save = true
		case arg == "--help" || arg == "--version":
			c.replay("stty " + arg)
			return 0
		default:
			settings = append(settings, arg)
		}
	}
	valid := func(name string) bool {
		return slices.ContainsFunc(ttyModes, func(m ttyMode) bool { return m.name == name })
	}
	groups := map[string]string{
		"sane": "", "raw": "-ignbrk -brkint -ignpar -parmrk -inpck -istrip -inlcr -igncr -icrnl -ixon -ixoff -iuclc -ixany -imaxbel -opost -isig -icanon -xcase", "cooked": "brkint ignpar istrip icrnl ixon opost isig icanon",
		"-cooked": "raw", "-raw": "cooked", "cbreak": "-icanon", "-cbreak": "icanon", "nl": "-icrnl -onlcr", "-nl": "icrnl -inlcr -igncr onlcr -ocrnl -onlret", "ek": "", "evenp": "parenb -parodd", "pass8": "-parenb -istrip cs8", "crt": "echoe echoctl echoke", "dec": "echoe echoctl echoke -ixany",
	}
	keys := []string{"intr", "quit", "erase", "kill", "eof", "eol", "eol2", "swtch", "start", "stop", "susp", "rprnt", "werase", "lnext", "discard", "min", "time", "ispeed", "ospeed", "line"}
	for i := 0; i < len(settings); i++ {
		name := settings[i]
		_, group := groups[name]
		_, err := strconv.Atoi(name)
		switch {
		case group || valid(strings.TrimPrefix(name, "-")) || name == "size" || name == "speed" || err == nil || strings.Count(name, ":") > 20:
		case name == "rows" || name == "cols" || name == "columns" || slices.Contains(keys, name):
			if i++; i == len(settings) {
				return c.misuse("missing argument to '%s'", name)
			}
			if _, err := strconv.Atoi(settings[i]); err != nil && (name == "rows" || strings.HasPrefix(name, "col")) {
				return c.misuse("invalid integer argument: '%s'", settings[i])
			}
		default:
			return c.misuse("invalid argument '%s'", name)
		}
	}
	if !terminal {
		return c.fail("%s: Inappropriate ioctl for device", device)
	}
	t := c.tty
	t.mu.Lock()
	speed := t.speed
	t.mu.Unlock()
	if speed == 0 {
		speed = 38400
	}
	width, height := t.size()
	t.mu.Lock()
	if t.unsized {
		width, height = 0, 0
	}
	t.mu.Unlock()
	list := func(everything bool) {
		line := ""
		for _, m := range ttyModes {
			if on := t.mode(m.name); everything || on != saneMode(m) {
				line += map[bool]string{true: " ", false: " -"}[on] + m.name
			}
			if m.last && (line != "" && everything) || m.name == "extproc" && line != "" {
				c.printf("%s\n", line[1:])
				line = ""
			} else if m.name == "iutf8" && !everything && line != "" {
				c.printf("%s\n", line[1:])
				line = ""
			}
		}
	}
	if len(settings) == 0 {
		switch {
		case save:
			words := [4]uint32{0, 0, 0xf, 0}
			for _, m := range ttyModes {
				if t.mode(m.name) {
					words[m.word] |= m.bit
				}
			}
			c.printf("%x:%x:%x:%x:3:1c:7f:15:4:0:1:0:11:13:1a:0:12:f:17:16:0:0:0:0:0:0:0:0:0:0:0:0:0:0:0:0\n", words[0], words[1], words[2], words[3])
		case all:
			c.printf("speed %d baud; rows %d; columns %d; line = 0;\nintr = ^C; quit = ^\\; erase = ^?; kill = ^U; eof = ^D; eol = <undef>;\neol2 = <undef>; swtch = <undef>; start = ^Q; stop = ^S; susp = ^Z; rprnt = ^R;\nwerase = ^W; lnext = ^V; discard = ^O; min = 1; time = 0;\n", speed, height, width)
			list(true)
		default:
			c.printf("speed %d baud; line = 0;\n", speed)
			list(false)
		}
		return 0
	}
	var apply func(name string)
	apply = func(name string) {
		if members, ok := groups[name]; ok {
			if name == "sane" {
				for _, m := range ttyModes {
					t.setMode(m.name, saneMode(m))
				}
			}
			for member := range strings.FieldsSeq(members) {
				apply(member)
			}
			return
		}
		plain, off := strings.CutPrefix(name, "-")
		t.setMode(plain, !off)
	}
	for i := 0; i < len(settings); i++ {
		switch name := settings[i]; {
		case name == "size":
			c.printf("%d %d\n", height, width)
		case name == "speed":
			c.printf("%d\n", speed)
		case name == "rows" || name == "cols" || name == "columns":
			i++
			n, _ := strconv.Atoi(settings[i])
			if name == "rows" {
				height = n
			} else {
				width = n
			}
			t.SetSize(width, height)
		case slices.Contains(keys, name):
			i++
		case strings.Count(name, ":") > 20: // from stty -g
			words := strings.Split(name, ":")
			for _, m := range ttyModes {
				if n, err := strconv.ParseUint(words[m.word], 16, 32); err == nil && m.bit != 0 {
					t.setMode(m.name, uint32(n)&m.bit == m.bit)
				}
			}
		case strings.Trim(name, "0123456789") == "":
			t.mu.Lock()
			fmt.Sscan(name, &t.speed)
			t.mu.Unlock()
		default:
			apply(name)
		}
	}
	return 0
}

// saneMode is what stty expects, which is not all that a new terminal has.
func saneMode(m ttyMode) bool { return m.sane || m.name == "brkint" || m.name == "imaxbel" }

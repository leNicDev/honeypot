package shell

import (
	"bufio"
	"io"
	"iter"
	"strings"
)

// options holds parsed flags; a flag without a value maps to "".
type options map[byte]string

func (o options) has(flag byte) bool { _, ok := o[flag]; return ok }

// options parses GNU-style flags. short lists the accepted letters, with a
// colon after those that take a value; long maps names to letters, as in
// "all=a recursive=R". On failure it has printed an error.
func (c *call) options(short, long string) (opts options, args []string, ok bool) {
	opts = options{}
	rest := c.args[1:]
	for len(rest) > 0 {
		arg := rest[0]
		rest = rest[1:]
		switch {
		case arg == "--":
			return opts, append(args, rest...), true
		case strings.HasPrefix(arg, "--"):
			name, value, hasValue := strings.Cut(arg[2:], "=")
			if name == "help" {
				if !c.replay(c.args[0] + " --help") {
					c.help()
				}
				return nil, nil, false
			}
			if name == "version" {
				if !c.replay(c.args[0] + " --version") {
					c.printf("%s (GNU coreutils) 9.4\n", c.args[0])
				}
				return nil, nil, false
			}
			letter := byte(0)
			for pair := range strings.FieldsSeq(long) {
				full, l, _ := strings.Cut(pair, "=")
				if full == name {
					letter = cmpOr(l, "\x01")[0] // which has no meaning
					break
				}
				if letter == 0 && strings.HasPrefix(full, name) {
					letter = cmpOr(l, "\x01")[0] // which has no meaning
				}
			}
			if letter == 0 && c.args[0] == "rsync" {
				c.printfErr("rsync: %s: unknown option\n", arg)
				return nil, nil, false
			}
			if letter == 0 {
				c.fail("unrecognized option '%s'\nTry '%s --help' for more information.", arg, c.args[0])
				return nil, nil, false
			}
			if !hasValue && strings.Contains(short, string(letter)+":") && !strings.Contains(short, string(letter)+"::") && len(rest) > 0 {
				value, rest = rest[0], rest[1:]
			}
			opts[letter] = value
		case len(arg) > 1 && arg[0] == '-':
			for i := 1; i < len(arg); i++ {
				at := strings.IndexByte(short, arg[i])
				if at < 0 || arg[i] == ':' {
					c.fail("invalid option -- '%c'\nTry '%s --help' for more information.", arg[i], c.args[0])
					return nil, nil, false
				}
				if at+1 == len(short) || short[at+1] != ':' {
					opts[arg[i]] = ""
					continue
				}
				value := arg[i+1:]
				if value == "" && !strings.HasPrefix(short[at+1:], "::") { // these only take what is attached
					if len(rest) == 0 {
						c.fail("option requires an argument -- '%c'\nTry '%s --help' for more information.", arg[i], c.args[0])
						return nil, nil, false
					}
					value, rest = rest[0], rest[1:]
				}
				opts[arg[i]] = value
				break
			}
		default:
			args = append(args, arg)
		}
	}
	return opts, args, true
}

// help answers --help for programs whose own text is not in helpTexts.
func (c *call) help() {
	c.printf("Usage: %s [OPTION]... [FILE]...\n", c.args[0])
}

// each opens the named files, or standard input without any, and reports
// those it cannot read. It returns the exit status.
func (c *call) each(files []string, f func(name string, r io.Reader)) int {
	if len(files) == 0 {
		files = []string{"-"}
	}
	status := 0
	for _, name := range files {
		if !c.alive() {
			break
		}
		if name == "-" {
			f(name, c.in)
			continue
		}
		r, err := c.open(name)
		if err != nil {
			status = c.fail("%s: %s", name, err)
			continue
		}
		f(name, r)
	}
	return status
}

// copy copies until the end of the input, an error, or Ctrl-C.
func (c *call) copy(w io.Writer, r io.Reader) (int64, error) {
	buf := make([]byte, 32<<10)
	var total int64
	for {
		n, err := r.Read(buf)
		if c.fromTTY(r) {
			c.work.resume()
		}
		if n > 0 {
			written, werr := w.Write(buf[:n])
			total += int64(written)
			if werr != nil {
				return total, werr
			}
		}
		if err != nil || !c.alive() {
			return total, nil
		}
	}
}

// lines iterates over the lines of r without their newline. Overlong lines
// are split.
func (c *call) lines(r io.Reader) iter.Seq[string] {
	return func(yield func(string) bool) {
		buffered := bufio.NewReader(r)
		for n := 0; ; n++ {
			line, err := readLine(buffered)
			if c.fromTTY(r) {
				c.work.resume()
			}
			if err != nil || !yield(line) || n%64 == 0 && !c.alive() {
				return
			}
		}
	}
}

// slurp reads all lines, up to a total of 4 MiB.
func (c *call) slurp(r io.Reader) []string {
	var lines []string
	size := 0
	for line := range c.lines(r) {
		if size += len(line) + 16; size > 4<<20 {
			break
		}
		lines = append(lines, line)
	}
	return lines
}

// input opens a file, or the standard input for "-".
func (c *call) input(name string) (io.Reader, error) {
	if name == "-" {
		return c.in, nil
	}
	return c.open(name)
}

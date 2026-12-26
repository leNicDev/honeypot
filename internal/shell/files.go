package shell

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"fmt"
	"io"
	"strconv"
	"strings"
	"time"

	"honeypot/internal/vfs"
)

func cat(c *call) int {
	opts, files, ok := c.options("AbeEnstTuv", "show-all=A number-nonblank=b show-ends=E number=n squeeze-blank=s show-tabs=T show-nonprinting=v")
	if !ok {
		return 1
	}
	delete(opts, 'u')
	tabs := opts.has('A') || opts.has('T') || opts.has('t')
	ends := opts.has('A') || opts.has('E') || opts.has('e')
	visible := opts.has('A') || opts.has('v') || opts.has('e') || opts.has('t')
	n, blank, middle := 0, 0, false // middle: the last file did not end with a newline
	return c.each(files, func(_ string, r io.Reader) {
		if len(opts) == 0 {
			c.copy(c.out, r)
			return
		}
		in := bufio.NewReader(r)
		for c.alive() {
			part, err := in.ReadSlice('\n')
			if len(part) == 0 && err != nil {
				return
			}
			line, whole := bytes.CutSuffix(part, []byte("\n"))
			var out strings.Builder
			if !middle {
				if len(line) > 0 {
					blank = 0
				} else if blank++; blank > 1 && opts.has('s') {
					continue
				}
				if opts.has('b') && len(line) > 0 || opts.has('n') && !opts.has('b') {
					n++
					fmt.Fprintf(&out, "%6d\t", n)
				}
			}
			for _, b := range line {
				switch {
				case b == '\t':
					if tabs {
						out.WriteString("^I")
					} else {
						out.WriteByte(b)
					}
				case !visible:
					out.WriteByte(b)
				default:
					if b >= 128 {
						out.WriteString("M-")
						b -= 128
					}
					if b < 32 {
						out.Write([]byte{'^', b + 64})
					} else if b == 127 {
						out.WriteString("^?")
					} else {
						out.WriteByte(b)
					}
				}
			}
			if whole {
				if ends {
					out.WriteByte('$')
				}
				out.WriteByte('\n')
			}
			if _, err := io.WriteString(c.out, out.String()); err != nil {
				return
			}
			middle = !whole
		}
	})
}

func modeString(info vfs.Info) string {
	mode := []byte("-rwxrwxrwx")
	mode[0] = map[vfs.Kind]byte{vfs.File: '-', vfs.Dir: 'd', vfs.Symlink: 'l', vfs.Device: 'c', vfs.BlockDevice: 'b', vfs.Fifo: 'p', vfs.Socket: 's'}[info.Kind]
	for i := range 9 {
		if info.Perm&(1<<(8-i)) == 0 {
			mode[i+1] = '-'
		}
	}
	special := func(bit uint16, at int, set, unset byte) {
		if info.Perm&bit == 0 {
			return
		}
		if mode[at] == 'x' {
			mode[at] = set
		} else {
			mode[at] = unset
		}
	}
	special(0o4000, 3, 's', 'S')
	special(0o2000, 6, 's', 'S')
	special(0o1000, 9, 't', 'T')
	return string(mode)
}

func humanSize(n int64) string {
	if n < 1024 {
		return strconv.FormatInt(n, 10)
	}
	size, unit := float64(n), 0
	for size >= 1024 && unit < 6 {
		size /= 1024
		unit++
	}
	suffix := string("BKMGTPE"[unit])
	if size < 10 {
		return fmt.Sprintf("%.1f%s", size+0.049, suffix)
	}
	return fmt.Sprintf("%.0f%s", size+0.499, suffix)
}

// columns prints names like ls does: in columns on a terminal.
func (c *call) columns(names []string, single bool) {
	if len(names) == 0 {
		return
	}
	if c.tty == nil || c.out != io.Writer(c.tty) || single {
		c.printf("%s\n", strings.Join(names, "\n"))
		return
	}
	width, _ := c.tty.size()
	longest := 0
	total := 0
	for _, name := range names {
		longest = max(longest, len(name))
		total += len(name) + 2
	}
	if total <= width {
		c.printf("%s\n", strings.Join(names, "  "))
		return
	}
	perRow := max(1, width/(longest+2))
	rows := (len(names) + perRow - 1) / perRow
	for row := range rows {
		var line strings.Builder
		for i := row; i < len(names); i += rows {
			fmt.Fprintf(&line, "%-*s", longest+2, names[i])
		}
		c.printf("%s\n", strings.TrimRight(line.String(), " "))
	}
}

// parseSize reads a number with an optional unit such as 10M.
func parseSize(s string) (int64, error) {
	factor := int64(1)
	s = strings.TrimSuffix(s, "iB")
	if n := len(s); n > 1 {
		if i := strings.IndexByte("kMGT", s[n-1]); i >= 0 || s[n-1] == 'K' {
			factor = 1 << (10 * (max(i, 0) + 1))
			s = s[:n-1]
		}
	}
	n, err := strconv.ParseInt(s, 10, 64)
	if err != nil || n > 1<<50/factor || n < -1<<50/factor {
		return 0, strconv.ErrRange
	}
	return n * factor, nil
}

func touch(c *call) int {
	opts, files, ok := c.options("amcr:d:t:h", "reference=r date=d no-create=c time=T no-dereference=h")
	if !ok {
		return 1
	}
	if len(files) == 0 {
		return c.fail("missing file operand\nTry 'touch --help' for more information.")
	}
	when := time.Now()
	if ref := opts['r']; ref != "" {
		info, err := c.fs.Stat(c.cred(), c.abs(ref), true)
		if err != nil {
			return c.fail("failed to get attributes of '%s': %s", ref, err)
		}
		when = info.ModTime
	}
	if text, given := opts['d']; given {
		var valid bool
		if when, valid = parseDate(text, when); !valid {
			return c.fail("invalid date format ‘%s’", text)
		}
	} else if text, given := opts['t']; given {
		var valid bool
		if when, valid = parseStamp(text, when); !valid {
			return c.fail("invalid date format ‘%s’", text)
		}
	}
	status := 0
	for _, name := range files {
		_, err := c.fs.Stat(c.cred(), c.abs(name), true)
		if err != nil {
			if opts.has('c') {
				continue
			}
			err = c.fs.Create(c.cred(), c.abs(name), 0o666&^c.umask, false)
		}
		if err == nil && (!opts.has('a') || opts.has('m')) {
			err = c.fs.SetModTime(c.cred(), c.abs(name), when)
		}
		if err != nil {
			status = c.fail("cannot touch '%s': %s", name, err)
		}
	}
	return status
}

// parseStamp reads a time such as 202401020304.05.
func parseStamp(text string, now time.Time) (time.Time, bool) {
	digits, seconds, given := strings.Cut(text, ".")
	layout := map[int]string{8: "01021504", 10: "0601021504", 12: "200601021504"}[len(digits)]
	if layout == "" {
		return now, false
	}
	if given {
		layout += ".05"
		digits += "." + seconds
	}
	when, err := time.Parse(layout, digits)
	if err == nil && len(layout) < 11 && !strings.HasPrefix(layout, "06") {
		when = when.AddDate(now.UTC().Year(), 0, 0)
	}
	return when, err == nil
}

func mkdir(c *call) int {
	opts, dirs, ok := c.options("pvm:", "parents=p verbose=v mode=m")
	if !ok {
		return 1
	}
	if len(dirs) == 0 {
		return c.fail("missing operand\nTry 'mkdir --help' for more information.")
	}
	status := 0
	for _, dir := range dirs {
		var err error
		if opts.has('p') {
			err = c.makeAll(c.abs(dir))
		} else {
			err = c.fs.Mkdir(c.cred(), c.abs(dir), 0o777&^c.umask)
		}
		if err == nil && opts['m'] != "" {
			if mode, e := strconv.ParseUint(opts['m'], 8, 12); e == nil {
				err = c.fs.Chmod(c.cred(), c.abs(dir), uint16(mode))
			}
		}
		if err != nil {
			status = c.fail("cannot create directory ‘%s’: %s", dir, err)
		} else if opts.has('v') {
			c.printf("mkdir: created directory '%s'\n", dir)
		}
	}
	return status
}

func (sh *Shell) makeAll(dir string) error {
	for i := 1; i <= len(dir); i++ {
		if i < len(dir) && dir[i] != '/' {
			continue
		}
		if err := sh.fs.Mkdir(sh.cred(), dir[:i], 0o777&^sh.umask); err != nil && err != vfs.ErrExist {
			return err
		}
	}
	if info, err := sh.fs.Stat(sh.cred(), dir, true); err != nil || info.Kind != vfs.Dir {
		return vfs.ErrExist
	}
	return nil
}

func rmdir(c *call) int {
	_, dirs, ok := c.options("pv", "parents=p verbose=v")
	if !ok {
		return 1
	}
	status := 0
	for _, dir := range dirs {
		if err := c.fs.Remove(c.cred(), c.abs(dir), false, true); err != nil {
			status = c.fail("failed to remove '%s': %s", dir, err)
		}
	}
	return status
}

func (sh *Shell) isDir(name string) bool {
	info, err := sh.fs.Stat(sh.cred(), sh.abs(name), true)
	return err == nil && info.Kind == vfs.Dir
}

func (c *call) copyTree(from, to string, info vfs.Info, depth int) error {
	if !c.alive() || depth > 50 {
		return nil
	}
	if info.Kind == vfs.Dir {
		entries, err := c.fs.ReadDir(c.cred(), from) // before to exists, in case it is inside
		if err != nil {
			return err
		}
		if err := c.fs.Mkdir(c.cred(), to, info.Perm); err != nil && err != vfs.ErrExist {
			return err
		}
		for _, entry := range entries {
			if err := c.copyTree(from+"/"+entry.Name, to+"/"+entry.Name, entry, depth+1); err != nil {
				return err
			}
		}
		return nil
	}
	r, err := c.fs.Open(c.cred(), from)
	if err != nil {
		return err
	}
	if err := c.fs.Create(c.cred(), to, info.Perm, true); err != nil {
		return err
	}
	_, err = c.copy(&fileWriter{fs: c.fs, cred: c.cred(), path: to}, r)
	return err
}

// walk visits a file and, for a directory, everything below it.
func (c *call) walk(name string, visit func(name string, info vfs.Info, depth int) bool) error {
	info, err := c.fs.Stat(c.cred(), c.abs(name), false)
	if err != nil {
		return err
	}
	var recurse func(name string, info vfs.Info, depth int)
	recurse = func(name string, info vfs.Info, depth int) {
		if !c.alive() || !visit(name, info, depth) || info.Kind != vfs.Dir || depth > 100 {
			return
		}
		entries, err := c.fs.ReadDir(c.cred(), c.abs(name))
		if err != nil {
			c.fail("‘%s’: %s", name, err)
			return
		}
		for _, entry := range entries {
			recurse(strings.TrimSuffix(name, "/")+"/"+entry.Name, entry, depth+1)
		}
	}
	recurse(name, info, 0)
	return nil
}

func chmod(c *call) int {
	// Modes such as -x look like options.
	var mode string
	var files []string
	recursive := false
	for _, arg := range c.args[1:] {
		switch {
		case arg == "-R" || arg == "--recursive":
			recursive = true
		case arg == "-f" || arg == "-v" || arg == "-c" || arg == "--":
		case mode == "":
			mode = arg
		default:
			files = append(files, arg)
		}
	}
	if len(files) == 0 {
		if mode == "" {
			return c.fail("missing operand\nTry 'chmod --help' for more information.")
		}
		return c.fail("missing operand after ‘%s’\nTry 'chmod --help' for more information.", mode)
	}
	if _, ok := applyMode(mode, vfs.Info{}); !ok {
		return c.fail("invalid mode: ‘%s’\nTry 'chmod --help' for more information.", mode)
	}
	status := 0
	for _, file := range files {
		err := c.walk(file, func(name string, info vfs.Info, _ int) bool {
			perm, _ := applyMode(mode, info)
			if err := c.fs.Chmod(c.cred(), c.abs(name), perm); err != nil {
				status = c.fail("changing permissions of '%s': %s", name, err)
			}
			return recursive
		})
		if err != nil {
			status = c.fail("cannot access '%s': %s", file, err)
		}
	}
	return status
}

// applyMode computes new permissions from an octal or symbolic mode.
func applyMode(mode string, info vfs.Info) (uint16, bool) {
	if n, err := strconv.ParseUint(mode, 8, 12); err == nil {
		return uint16(n), true
	}
	perm := info.Perm
	for clause := range strings.SplitSeq(mode, ",") {
		at := strings.IndexAny(clause, "+-=")
		if at < 0 || strings.Trim(clause[:at], "ugoa") != "" {
			return 0, false
		}
		var who uint16
		for _, w := range clause[:at] {
			who |= map[rune]uint16{'u': 0o4700, 'g': 0o2070, 'o': 0o1007, 'a': 0o7777}[w]
		}
		if who == 0 {
			who = 0o7777
		}
		var bits uint16
		for _, p := range clause[at+1:] {
			switch p {
			case 'r':
				bits |= 0o444
			case 'w':
				bits |= 0o222
			case 'x':
				bits |= 0o111
			case 'X':
				if info.Kind == vfs.Dir || info.Perm&0o111 != 0 {
					bits |= 0o111
				}
			case 's':
				bits |= 0o6000
			case 't':
				bits |= 0o1000
			default:
				return 0, false
			}
		}
		switch clause[at] {
		case '+':
			perm |= bits & who
		case '-':
			perm &^= bits & who
		case '=':
			perm = perm&^who | bits&who
		}
	}
	return perm, true
}

func boolInt(b bool) int {
	if b {
		return 1
	}
	return 0
}

func tee(c *call) int {
	opts, files, ok := c.options("ai", "append=a")
	if !ok {
		return 1
	}
	writers := []io.Writer{c.out}
	status := 0
	for _, name := range files {
		w, err := c.create(name, opts.has('a'))
		if err != nil {
			status = c.fail("%s: %s", name, err)
			continue
		}
		writers = append(writers, w)
	}
	c.copy(io.MultiWriter(writers...), c.in)
	return status
}

// elfKind describes an executable the way file does.
func elfKind(data string) string {
	if len(data) < 52 {
		return "ELF"
	}
	class, order, orderName := "32-bit", binary.ByteOrder(binary.LittleEndian), "LSB"
	if data[4] == 2 {
		class = "64-bit"
	}
	if data[5] == 2 {
		order, orderName = binary.BigEndian, "MSB"
	}
	header := []byte(data[:52])
	kind := map[uint16]string{1: "relocatable", 2: "executable", 3: "shared object", 4: "core file"}[order.Uint16(header[16:])]
	linking := "statically linked"
	if at := strings.Index(data, "/lib"); at >= 0 && at < 4096 {
		if end := strings.IndexByte(data[at:], 0); end > 0 && end < 64 && strings.Contains(data[at:at+end], "/ld") {
			if linking = "dynamically linked, interpreter " + data[at:at+end]; kind == "shared object" {
				kind = "pie executable"
			}
		}
	}
	machine := map[uint16]string{2: "SPARC", 3: "Intel 80386", 4: "Motorola m68k, 68020", 8: "MIPS, MIPS-I", 20: "PowerPC or cisco 4500", 40: "ARM, EABI5", 42: "Renesas SH", 62: "x86-64", 183: "ARM aarch64", 243: "UCB RISC-V"}[order.Uint16(header[18:])]
	return fmt.Sprintf("ELF %s %s %s, %s, version 1 (SYSV), %s, stripped", class, orderName, cmpOr(kind, "unknown"), cmpOr(machine, "unknown arch"), linking)
}

func cmpCommand(c *call) int {
	opts, files, ok := c.options("sbl", "silent=s quiet=s print-bytes=b verbose=l")
	if !ok || len(files) == 0 {
		fmt.Fprintf(c.err, "cmp: missing operand after 'cmp'\ncmp: Try 'cmp --help' for more information.\n")
		return 2
	}
	if len(files) == 1 {
		files = append(files, "-")
	}
	var data [2]string
	for i, name := range files[:2] {
		var err error
		if name == "-" {
			var b buffer
			_, err = c.copy(&b, c.in)
			data[i] = string(b.data)
		} else {
			data[i], err = c.readFile(name)
		}
		if err != nil && data[i] == "" {
			return 1 + c.fail("%s: %s", name, err)
		}
	}
	a, b := data[0], data[1]
	if a == b {
		return 0
	}
	if opts.has('s') {
		return 1
	}
	for i := range min(len(a), len(b)) {
		if a[i] != b[i] {
			c.printf("%s %s differ: byte %d, line %d\n", files[0], files[1], i+1, strings.Count(a[:i], "\n")+1)
			return 1
		}
	}
	shorter := files[0]
	if len(b) < len(a) {
		shorter = files[1]
	}
	fmt.Fprintf(c.err, "cmp: EOF on %s after byte %d, line %d\n", shorter, min(len(a), len(b)), strings.Count(a[:min(len(a), len(b))], "\n"))
	return 1
}

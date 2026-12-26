package shell

import (
	"bufio"
	"encoding/base32"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"io"
	"math"
	"math/big"
	"math/rand/v2"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"honeypot/internal/vfs"
)

// The less common programs of coreutils and util-linux.

func init() {
	register(map[string]func(*call) int{
		"b2sum": checksum, "sha224sum": checksum, "sha384sum": checksum, "base32": baseCommand, "basenc": baseCommand, "cksum": cksum, "sum": cksum, "comm": comm, "csplit": succeed,
		"expand": expandTabs, "unexpand": expandTabs, "factor": factor, "fmt": wrapText, "fold": wrapText, "hostid": hostid, "install": installCommand, "join": joinCommand, "link": linkCommand,
		"logname": logname, "mkfifo": mknod, "mknod": mknod, "nl": nl, "numfmt": numfmt, "od": od, "hexdump": hexdump, "hd": hexdump, "xxd": xxd, "paste": paste, "pathchk": pathchk, "pinky": pinky, "pr": prCommand,
		"ptx": cat, "runcon": noSELinux, "chcon": noSELinux, "shuf": shuf, "split": split, "truncate": truncateCommand, "tsort": tsort, "vdir": ls, "dircolors": dircolors, "column": columnCommand,
		"look": look, "col": cat, "colrm": cat, "colcrt": cat, "logger": succeed, "flock": flock, "script": scriptCommand, "mountpoint": mountpoint, "namei": namei, "tput": tput, "getopt": getopt, "watch": watch,
		"uuidgen": uuidgen, "mcookie": uuidgen, "envsubst": envsubst, "iconv": iconv, "strings": stringsCommand, "fallocate": fallocate, "ul": cat, "xz": gzipCommand, "bzip2": gzipCommand,
	})
}

func (c *call) misuse(text string, args ...any) int {
	c.printfErr("%s: %s\nTry '%s --help' for more information.\n", c.called, fmt.Sprintf(text, args...), c.called)
	return 1
}

var base64Text = regexp.MustCompile(`^[A-Za-z0-9+/]*`)

func baseCommand(c *call) int {
	opts, files, ok := c.options("diw:", "decode=d ignore-garbage=i wrap=w base64=6 base64url=u base32=3 base32hex=x base16=h")
	if !ok {
		return 1
	}
	encode, decode := base32.StdEncoding.EncodeToString, base32.StdEncoding.DecodeString
	switch c.args[0] {
	case "base64":
		encode, decode = base64.StdEncoding.EncodeToString, base64.StdEncoding.DecodeString
	case "basenc":
		switch {
		case opts.has('6'):
			encode, decode = base64.StdEncoding.EncodeToString, base64.StdEncoding.DecodeString
		case opts.has('u'):
			encode, decode = base64.URLEncoding.EncodeToString, base64.URLEncoding.DecodeString
		case opts.has('3'):
		case opts.has('x'):
			encode, decode = base32.HexEncoding.EncodeToString, base32.HexEncoding.DecodeString
		case opts.has('h'):
			encode, decode = func(b []byte) string { return strings.ToUpper(hex.EncodeToString(b)) }, hex.DecodeString
		default:
			return c.misuse("missing encoding type")
		}
	}
	width := 76
	if opts.has('w') {
		var err error
		if width, err = strconv.Atoi(opts['w']); err != nil || width < 0 {
			return c.fail("invalid wrap size: ‘%s’", opts['w'])
		}
	}
	if len(files) > 1 {
		return c.misuse("extra operand ‘%s’", files[1])
	}
	if len(files) == 0 {
		files = []string{"-"}
	}
	r, err := c.input(files[0])
	if err != nil {
		return c.fail("%s: %s", files[0], err)
	}
	data, _ := io.ReadAll(io.LimitReader(r, diskQuota))
	if opts.has('d') {
		text := strings.Join(strings.Fields(string(data)), "")
		if opts.has('i') {
			text = regexp.MustCompile(`[^A-Za-z0-9+/=_-]`).ReplaceAllString(text, "")
		}
		out, err := decode(text)
		if c.args[0] == "base64" && err != nil {
			// Write what comes before the mistake. Missing padding is none.
			valid := base64Text.FindString(text)
			if len(valid) == len(text) && len(valid)%4 != 1 {
				err = nil
			}
			out, _ = base64.RawStdEncoding.DecodeString(valid[:len(valid)-boolInt(len(valid)%4 == 1)])
		}
		c.out.Write(out)
		if err != nil {
			return c.fail("invalid input")
		}
		return 0
	}
	text := encode(data)
	for width > 0 && len(text) > width && c.alive() {
		c.printf("%s\n", text[:width])
		text = text[width:]
	}
	c.printf("%s", text)
	if width > 0 && text != "" {
		c.printf("\n")
	}
	return 0
}

func cksum(c *call) int {
	opts, files, ok := c.options("a:rs", "algorithm=a sysv=s")
	if !ok {
		return 1
	}
	if a := opts['a']; a != "" && c.args[0] == "cksum" && strings.HasPrefix(a, "sha") || a == "md5" {
		return checksum(&call{Shell: c.Shell, args: append([]string{a + "sum", "--tag"}, files...), called: c.called, file: c.file})
	}
	named := len(files) > 0
	return c.each(files, func(name string, r io.Reader) {
		size := int64(0)
		crc, sum, plain := uint32(0), uint32(0), uint32(0)
		buf := make([]byte, 32<<10)
		update := func(b byte) {
			crc ^= uint32(b) << 24
			for range 8 {
				if crc&(1<<31) != 0 {
					crc = crc<<1 ^ 0x04C11DB7
				} else {
					crc <<= 1
				}
			}
		}
		for c.alive() {
			n, err := r.Read(buf)
			for _, b := range buf[:n] {
				if c.args[0] == "cksum" {
					update(b)
				}
				sum = (sum>>1 + (sum&1)<<15 + uint32(b)) & 0xFFFF
				plain += uint32(b)
			}
			size += int64(n)
			if err != nil {
				break
			}
		}
		suffix := ""
		if named {
			suffix = " " + name
		}
		switch {
		case c.args[0] == "cksum":
			for n := size; n > 0; n >>= 8 {
				update(byte(n))
			}
			c.printf("%d %d%s\n", ^crc, size, suffix)
		case opts.has('s'):
			s := plain&0xFFFF + plain>>16
			c.printf("%d %d%s\n", s&0xFFFF+s>>16, (size+511)/512, suffix)
		default:
			c.printf("%05d %5d%s\n", sum, (size+1023)/1024, suffix)
		}
	})
}

func comm(c *call) int {
	opts, files, ok := c.options("123z", "check-order=c nocheck-order=n total=t output-delimiter=d")
	if !ok {
		return 1
	}
	if len(files) != 2 {
		if len(files) == 0 {
			return c.misuse("missing operand")
		}
		return c.misuse("missing operand after ‘%s’", files[len(files)-1])
	}
	var lists [2][]string
	for i, name := range files {
		r, err := c.input(name)
		if err != nil {
			return c.fail("%s: %s", name, err)
		}
		lists[i] = c.allLines(r)
	}
	delimiter := "\t"
	if opts.has('d') {
		delimiter = opts['d']
	}
	column := func(n int, line string) {
		if opts.has(byte('0' + n)) {
			return
		}
		prefix := ""
		for i := 1; i < n; i++ {
			if !opts.has(byte('0' + i)) {
				prefix += delimiter
			}
		}
		c.printf("%s%s\n", prefix, line)
	}
	a, b := lists[0], lists[1]
	for (len(a) > 0 || len(b) > 0) && c.alive() {
		switch {
		case len(b) == 0 || len(a) > 0 && a[0] < b[0]:
			column(1, a[0])
			a = a[1:]
		case len(a) == 0 || a[0] > b[0]:
			column(2, b[0])
			b = b[1:]
		default:
			column(3, a[0])
			a, b = a[1:], b[1:]
		}
	}
	for i, list := range lists {
		if !slices.IsSorted(list) {
			return c.fail("file %d is not in sorted order\n%s: input is not in sorted order", i+1, c.called)
		}
	}
	return 0
}

// allLines reads lines into memory, up to a limit.
func (c *call) allLines(r io.Reader) []string {
	var lines []string
	size := 0
	for line := range c.lines(r) {
		if size += len(line) + 16; size > maxText {
			break
		}
		lines = append(lines, line)
	}
	return lines
}

const maxText = 8 << 20 // that a command keeps in memory

func expandTabs(c *call) int {
	opts, files, ok := c.options("it:a", "initial=i tabs=t all=a first-only=f")
	if !ok {
		return 1
	}
	width := 8
	if n, err := strconv.Atoi(opts['t']); err == nil && n > 0 {
		width = min(n, 1000)
	}
	return c.each(files, func(_ string, r io.Reader) {
		for line := range c.lines(r) {
			var b strings.Builder
			column := 0
			if c.args[0] == "expand" {
				for _, ch := range line {
					if ch == '\t' {
						n := width - column%width
						b.WriteString(strings.Repeat(" ", n))
						column += n
						continue
					}
					b.WriteRune(ch)
					column++
				}
			} else {
				rest := strings.TrimLeft(line, " \t")
				for _, ch := range line[:len(line)-len(rest)] {
					if ch == '\t' {
						column += width - column%width
					} else {
						column++
					}
				}
				b.WriteString(strings.Repeat("\t", column/width) + strings.Repeat(" ", column%width) + rest)
			}
			c.printf("%s\n", b.String())
		}
	})
}

func factor(c *call) int {
	status := 0
	show := func(word string) {
		n, ok := new(big.Int).SetString(word, 10)
		if !ok || n.Sign() < 0 || n.BitLen() > 200 {
			c.fail("‘%s’ is not a valid positive integer", word)
			status = 1
			return
		}
		c.printf("%s:", n)
		for p := int64(2); n.IsInt64() && p <= n.Int64()/p; p++ {
			for n.Int64()%p == 0 {
				c.printf(" %d", p)
				n.SetInt64(n.Int64() / p)
			}
			if p%(1<<20) == 0 && !c.alive() {
				return
			}
		}
		if n.Cmp(big.NewInt(1)) > 0 {
			c.printf(" %s", n)
		}
		c.printf("\n")
	}
	if len(c.args) > 1 {
		for _, word := range c.args[1:] {
			show(word)
		}
		return status
	}
	for line := range c.lines(c.in) {
		for word := range strings.FieldsSeq(line) {
			show(word)
		}
	}
	return status
}

// wrapText is fold and fmt.
func wrapText(c *call) int {
	c.shortWidth()
	opts, files, ok := c.options("bsw:cug:tp:", "bytes=b spaces=s width=w goal=g split-only=s uniform-spacing=u")
	if !ok {
		return 1
	}
	width := 80
	if c.args[0] == "fmt" {
		width = 75
	}
	if opts.has('w') {
		n, err := strconv.Atoi(opts['w'])
		if err != nil || n <= 0 {
			return c.fail("invalid number of columns: ‘%s’", opts['w'])
		}
		width = n
	}
	return c.each(files, func(_ string, r io.Reader) {
		if c.args[0] == "fmt" {
			var words []string
			flush := func() {
				line := ""
				for _, word := range words {
					if line != "" && len(line)+1+len(word) > width*93/100+2 {
						c.printf("%s\n", line)
						line = ""
					}
					line = strings.TrimPrefix(line+" "+word, " ")
				}
				if line != "" {
					c.printf("%s\n", line)
				}
				words = nil
			}
			for line := range c.lines(r) {
				if strings.TrimSpace(line) == "" {
					flush()
					c.printf("\n")
					continue
				}
				if words = append(words, strings.Fields(line)...); len(words) > 10000 {
					flush()
				}
			}
			flush()
			return
		}
		for line := range c.lines(r) {
			for len(line) > width && c.alive() {
				at := width
				if space := strings.LastIndexByte(line[:width], ' '); opts.has('s') && space >= 0 {
					at = space + 1
				}
				c.printf("%s\n", line[:at])
				line = line[at:]
			}
			c.printf("%s\n", line)
		}
	})
}

// shortWidth turns the old way to give a width, as in "fold -20", into -w.
func (c *call) shortWidth() {
	for i, arg := range c.args[1:] {
		if len(arg) > 1 && arg[0] == '-' && strings.Trim(arg[1:], "0123456789") == "" {
			c.args[i+1] = "-w" + arg[1:]
		}
	}
}

func hostid(c *call) int {
	ip := c.Server.Addr().Unmap()
	if ip.Is4() {
		b := ip.As4()
		c.printf("%02x%02x%02x%02x\n", b[1], b[0], b[3], b[2])
	} else {
		c.printf("007f0100\n")
	}
	return 0
}

func installCommand(c *call) int {
	opts, files, ok := c.options("bcCdDg:m:o:pst:TvS:Z", "directory=d mode=m owner=o group=g target-directory=t verbose=v strip=s preserve-timestamps=p compare=C backup=b")
	if !ok {
		return 1
	}
	mode := uint16(0o755)
	if opts.has('m') {
		info := vfs.Info{Perm: 0}
		m, ok := applyMode(opts['m'], info)
		if !ok {
			return c.fail("invalid mode ‘%s’", opts['m'])
		}
		mode = m
	}
	finish := func(name string) int {
		if err := c.fs.Chmod(c.cred(), c.abs(name), mode); err != nil {
			return c.fail("cannot change permissions of ‘%s’: %s", name, err)
		}
		uid, gid := -1, -1
		if u, ok := c.findUser(opts['o']); ok {
			uid = u.UID
		}
		if _, groups := c.accountFiles(); opts.has('g') {
			for _, g := range groups {
				if g.name == opts['g'] {
					gid = g.gid
				}
			}
		}
		if uid >= 0 || gid >= 0 {
			if err := c.fs.Chown(c.cred(), c.abs(name), uid, gid, true); err != nil {
				return c.fail("cannot change ownership of '%s': %s", name, err)
			}
		}
		return 0
	}
	if len(files) == 0 {
		return c.misuse("missing file operand")
	}
	status := 0
	if opts.has('d') {
		for _, dir := range files {
			if err := c.makeAll(c.abs(dir)); err != nil {
				status = c.fail("cannot create directory ‘%s’: %s", dir, err)
				continue
			}
			status = max(status, finish(dir))
		}
		return status
	}
	target := opts['t']
	if target == "" {
		if len(files) < 2 {
			return c.misuse("missing destination file operand after '%s'", files[0])
		}
		target, files = files[len(files)-1], files[:len(files)-1]
	}
	if opts.has('D') {
		c.makeAll(path.Dir(c.abs(target)))
	}
	info, err := c.fs.Stat(c.cred(), c.abs(target), true)
	inside := err == nil && info.Kind == vfs.Dir
	if len(files) > 1 && !inside {
		return c.fail("target '%s' is not a directory", target)
	}
	for _, file := range files {
		to := target
		if inside {
			to = strings.TrimSuffix(target, "/") + "/" + path.Base(file)
		}
		r, err := c.fs.Open(c.cred(), c.abs(file))
		if err != nil {
			status = c.fail("cannot stat '%s': %s", file, err)
			continue
		}
		c.fs.Remove(c.cred(), c.abs(to), false, false)
		out, err := c.create(to, false)
		if err == nil {
			_, err = c.copy(out, r)
		}
		if err != nil {
			status = c.fail("cannot create regular file '%s': %s", to, err)
			continue
		}
		status = max(status, finish(to))
		if opts.has('v') {
			c.printf("'%s' -> '%s'\n", file, to)
		}
	}
	return status
}

func joinCommand(c *call) int {
	opts, files, ok := c.options("1:2:j:t:a:v:o:e:i", "ignore-case=i")
	if !ok {
		return 1
	}
	if len(files) != 2 {
		return c.missingOperand(files)
	}
	field := func(flag byte) int {
		n, err := strconv.Atoi(cmpOr(opts[flag], opts['j'], "1"))
		if err != nil {
			n = 1
		}
		return n - 1
	}
	parts := func(line string) []string {
		if t := opts['t']; t != "" {
			return strings.Split(line, t)
		}
		return strings.Fields(line)
	}
	separator := cmpOr(opts['t'], " ")
	var tables [2][][]string
	for i, name := range files {
		r, err := c.input(name)
		if err != nil {
			return c.fail("%s: %s", name, err)
		}
		for _, line := range c.allLines(r) {
			tables[i] = append(tables[i], parts(line))
		}
	}
	key := func(row []string, n int) string {
		if n < 0 || n >= len(row) {
			return ""
		}
		return row[n]
	}
	without := func(row []string, n int) []string {
		if n < 0 || n >= len(row) {
			return row
		}
		return slices.Delete(slices.Clone(row), n, n+1)
	}
	right := map[string][][]string{}
	for _, row := range tables[1] {
		right[key(row, field('2'))] = append(right[key(row, field('2'))], row)
	}
	for _, row := range tables[0] {
		k := key(row, field('1'))
		if len(right[k]) == 0 && (opts['a'] == "1" || opts['v'] == "1") {
			c.printf("%s\n", strings.Join(append([]string{k}, without(row, field('1'))...), separator))
		}
		for _, other := range right[k] {
			if opts.has('v') || !c.alive() {
				break
			}
			if opts['o'] != "" {
				var out []string
				for spec := range strings.FieldsFuncSeq(opts['o'], func(r rune) bool { return r == ',' || r == ' ' }) {
					file, n, _ := strings.Cut(spec, ".")
					i, _ := strconv.Atoi(n)
					value := k
					if file == "1" {
						value = key(row, i-1)
					} else if file == "2" {
						value = key(other, i-1)
					}
					out = append(out, cmpOr(value, opts['e']))
				}
				c.printf("%s\n", strings.Join(out, separator))
				continue
			}
			c.printf("%s\n", strings.Join(append(append([]string{k}, without(row, field('1'))...), without(other, field('2'))...), separator))
		}
	}
	return 0
}

func linkCommand(c *call) int {
	if len(c.args) != 3 {
		return c.misuse("missing operand")
	}
	if err := c.fs.Link(c.cred(), c.abs(c.args[1]), c.abs(c.args[2])); err != nil {
		return c.fail("cannot create link '%s' to '%s': %s", c.args[2], c.args[1], err)
	}
	return 0
}

func logname(c *call) int {
	if c.terminal == "" {
		return c.fail("no login name")
	}
	c.printf("%s\n", c.User.Name)
	return 0
}

func mknod(c *call) int {
	opts, args, ok := c.options("m:Z", "mode=m")
	if !ok {
		return 1
	}
	perm := 0o666 &^ c.umask
	if opts.has('m') {
		m, ok := applyMode(opts['m'], vfs.Info{Perm: 0o666})
		if !ok {
			return c.fail("invalid mode")
		}
		perm = m
	}
	if len(args) == 0 {
		return c.misuse("missing operand")
	}
	status := 0
	if c.args[0] == "mkfifo" {
		for _, name := range args {
			if err := c.fs.Mknod(c.cred(), c.abs(name), vfs.Fifo, perm, [2]int{}); err != nil {
				status = c.fail("cannot create fifo '%s': %s", name, err)
			}
		}
		return status
	}
	kind := vfs.Fifo
	var dev [2]int
	if len(args) < 2 {
		return c.misuse("missing operand after ‘%s’", args[0])
	}
	if args[1] != "p" {
		if len(args) != 4 {
			return c.misuse("missing operand after ‘%s’\nSpecial files require major and minor device numbers.", args[len(args)-1])
		}
		if kind = vfs.Device; args[1] == "b" {
			kind = vfs.BlockDevice
		}
		dev[0], _ = strconv.Atoi(args[2])
		dev[1], _ = strconv.Atoi(args[3])
		if c.user.UID != 0 {
			return c.fail("%s: %s", args[0], vfs.ErrNotOwner)
		}
	}
	if err := c.fs.Mknod(c.cred(), c.abs(args[0]), kind, perm, dev); err != nil {
		return c.fail("%s: %s", args[0], err)
	}
	return 0
}

func nl(c *call) int {
	opts, files, ok := c.options("b:d:f:h:i:l:n:ps:v:w:", "body-numbering=b number-format=n number-separator=s starting-line-number=v line-increment=i number-width=w")
	if !ok {
		return 1
	}
	number := func(flag byte, otherwise int) int {
		if n, err := strconv.Atoi(opts[flag]); err == nil {
			return n
		}
		return otherwise
	}
	n, step, width := number('v', 1), number('i', 1), min(number('w', 6), 1000)
	separator := "\t"
	if opts.has('s') {
		separator = opts['s']
	}
	return c.each(files, func(_ string, r io.Reader) {
		for line := range c.lines(r) {
			if line == "" && opts['b'] != "a" || opts['b'] == "n" {
				c.printf("%s\n", strings.Repeat(" ", width+len(separator))+line)
				continue
			}
			format := map[string]string{"ln": "%-*d", "rz": "%0*d"}[opts['n']]
			c.printf(cmpOr(format, "%*d")+"%s%s\n", width, n, separator, line)
			n += step
		}
	})
}

func numfmt(c *call) int {
	opts, args, ok := c.options("d:z", "from=f to=t suffix=s padding=p field=F format=m delimiter=d round=r header=h grouping=g invalid=i to-unit=u from-unit=v")
	if !ok {
		return 1
	}
	status := 0
	convert := func(word string) string {
		text := strings.TrimSuffix(word, opts['s'])
		scale := 1.0
		if base := map[string]float64{"iec": 1024, "si": 1000, "auto": 1000, "iec-i": 1024}[opts['f']]; base > 0 && text != "" {
			if strings.HasSuffix(text, "i") {
				text, base = text[:len(text)-1], 1024
			}
			if at := strings.IndexByte("KMGTPE", text[len(text)-1]); at >= 0 {
				text, scale = text[:len(text)-1], math.Pow(base, float64(at+1))
			}
		}
		f, err := strconv.ParseFloat(text, 64)
		if err != nil {
			status = 2
			c.fail("invalid number: ‘%s’", word)
			return ""
		}
		f *= scale
		base := map[string]float64{"iec": 1024, "si": 1000, "iec-i": 1024}[opts['t']]
		unit := 0
		for base > 0 && math.Abs(f) >= base && unit < 6 {
			f /= base
			unit++
		}
		out := strconv.FormatFloat(f, 'f', -1, 64)
		if unit > 0 {
			if out = strconv.FormatFloat(math.Ceil(f*10)/10, 'f', 1, 64); f >= 9.95 {
				out = strconv.FormatFloat(math.Ceil(f), 'f', 0, 64)
			}
			out += string("KMGTPE"[unit-1])
			if opts['t'] == "iec-i" {
				out += "i"
			}
		}
		out += opts['s']
		if n, err := strconv.Atoi(opts['p']); err == nil {
			out = fmt.Sprintf("%*s", max(-1000, min(1000, n)), out)
		}
		return out
	}
	if len(args) > 0 {
		for _, word := range args {
			if text := convert(word); status == 0 {
				c.printf("%s\n", text)
			} else {
				break
			}
		}
		return status
	}
	field, _ := strconv.Atoi(cmpOr(opts['F'], "1"))
	for line := range c.lines(c.in) {
		words := strings.Fields(line)
		if field >= 1 && field <= len(words) {
			line = strings.Replace(line, words[field-1], convert(words[field-1]), 1)
		}
		c.printf("%s\n", line)
	}
	return status
}

func dotted(data []byte) string {
	text := slices.Clone(data)
	for i, ch := range text {
		if ch < ' ' || ch > '~' {
			text[i] = '.'
		}
	}
	return string(text)
}

func xxd(c *call) int {
	opts, files, ok := c.options("rpiuel:s:c:g:bEaC:o:", "revert=r postscript=p plain=p include=i uppercase=u")
	if !ok {
		return 1
	}
	in := c.in
	if len(files) > 0 && files[0] != "-" {
		r, err := c.input(files[0])
		if err != nil {
			c.printfErr("xxd: %s: %s\n", files[0], err)
			return 2
		}
		in = r
	}
	out := c.out
	if len(files) > 1 {
		w, err := c.create(files[1], false)
		if err != nil {
			c.printfErr("xxd: %s: %s\n", files[1], err)
			return 3
		}
		out = w
	}
	if opts.has('r') {
		for line := range c.lines(in) {
			if !opts.has('p') {
				if _, rest, ok := strings.Cut(line, ": "); ok {
					line, _, _ = strings.Cut(rest, "  ")
				}
			}
			var digits []byte
			for i := range len(line) {
				if isDigit(line[i], 16) {
					digits = append(digits, line[i])
				}
			}
			data := make([]byte, len(digits)/2)
			hex.Decode(data, digits[:len(data)*2])
			out.Write(data)
		}
		return 0
	}
	number := func(flag byte, otherwise int) int {
		if n, err := strconv.ParseInt(opts[flag], 0, 32); err == nil {
			return int(n)
		}
		return otherwise
	}
	perLine, group := number('c', 16), number('g', 2)
	switch {
	case opts.has('p'):
		perLine = number('c', 30)
	case opts.has('b'):
		perLine, group = number('c', 6), number('g', 1)
	case opts.has('i'):
		perLine = number('c', 12)
	}
	if opts.has('e') {
		group = number('g', 4)
	}
	perLine = max(1, min(perLine, 256))
	if group <= 0 {
		group = perLine
	}
	offset := number('s', 0)
	if offset > 0 {
		io.CopyN(io.Discard, in, int64(offset))
	}
	if opts.has('l') {
		in = io.LimitReader(in, int64(number('l', 0)))
	}
	r := bufio.NewReader(in)
	line := make([]byte, perLine)
	name := ""
	total := 0
	if opts.has('i') && len(files) > 0 {
		name = regexp.MustCompile(`[^A-Za-z0-9]`).ReplaceAllString(files[0], "_")
		fmt.Fprintf(out, "unsigned char %s[] = {\n", name)
	}
	for c.alive() {
		n, _ := io.ReadFull(r, line)
		if n == 0 {
			break
		}
		if opts.has('e') {
			var b strings.Builder
			for at := 0; at < perLine; at += group {
				for i := at + group - 1; i >= at; i-- {
					if i < n {
						fmt.Fprintf(&b, "%02x", line[i])
					} else {
						b.WriteString("  ")
					}
				}
				b.WriteByte(' ')
			}
			fmt.Fprintf(out, "%08x: %-*s  %s\n", offset, perLine*2+perLine/group, b.String(), dotted(line[:n]))
			offset += n
			continue
		}
		var b, text strings.Builder
		for i := range perLine {
			if i >= n {
				if !opts.has('p') && !opts.has('i') {
					b.WriteString(strings.Repeat(" ", 2+6*boolInt(opts.has('b'))+boolInt((i+1)%group == 0)))
				}
				continue
			}
			ch := line[i]
			switch {
			case opts.has('i'):
				if total+i > 0 {
					b.WriteString(map[bool]string{true: ",\n", false: ", "}[i == 0])
				}
				if i == 0 {
					b.WriteString("  ")
				}
				fmt.Fprintf(&b, "0x%02x", ch)
				continue
			case opts.has('b'):
				fmt.Fprintf(&b, "%08b", ch)
			case opts.has('u'):
				fmt.Fprintf(&b, "%02X", ch)
			default:
				fmt.Fprintf(&b, "%02x", ch)
			}
			if (i+1)%group == 0 && !opts.has('p') {
				b.WriteByte(' ')
			}
			if ch < ' ' || ch > '~' {
				ch = '.'
			}
			text.WriteByte(ch)
		}
		switch {
		case opts.has('i'):
			fmt.Fprintf(out, "%s", b.String())
		case opts.has('p'):
			fmt.Fprintf(out, "%s\n", b.String())
		default:
			fmt.Fprintf(out, "%08x: %s %s\n", offset, b.String(), text.String())
		}
		offset += n
		total += n
	}
	if opts.has('i') {
		fmt.Fprintf(out, "\n")
		if name != "" {
			fmt.Fprintf(out, "};\nunsigned int %s_len = %d;\n", name, total)
		}
	}
	return 0
}

func paste(c *call) int {
	opts, files, ok := c.options("sd:z", "serial=s delimiters=d")
	if !ok {
		return 1
	}
	delimiters := []rune("\t")
	if opts.has('d') {
		text, _ := unescapeEcho(opts['d'])
		delimiters = []rune(text)
	}
	between := func(i int) string {
		if len(delimiters) == 0 {
			return ""
		}
		return string(delimiters[i%len(delimiters)])
	}
	if len(files) == 0 {
		files = []string{"-"}
	}
	var lists [][]string
	stdin := -1
	for _, name := range files {
		if name == "-" && stdin >= 0 {
			lists = append(lists, nil)
			continue
		}
		r, err := c.input(name)
		if err != nil {
			return c.fail("%s: %s", name, err)
		}
		if name == "-" {
			stdin = len(lists)
		}
		lists = append(lists, c.allLines(r))
	}
	if dashes := len(slices.DeleteFunc(slices.Clone(files), func(s string) bool { return s != "-" })); dashes > 1 { // they take turns
		all := lists[stdin]
		turn := 0
		for i, name := range files {
			if name != "-" {
				continue
			}
			lists[i] = nil
			for at := turn; at < len(all); at += dashes {
				lists[i] = append(lists[i], all[at])
			}
			turn++
		}
	}
	if opts.has('s') {
		for _, list := range lists {
			var b strings.Builder
			for i, line := range list {
				if i > 0 {
					b.WriteString(between(i - 1))
				}
				b.WriteString(line)
			}
			c.printf("%s\n", b.String())
		}
		return 0
	}
	longest := 0
	for _, list := range lists {
		longest = max(longest, len(list))
	}
	for row := range longest {
		if !c.alive() {
			break
		}
		var b strings.Builder
		for i, list := range lists {
			if i > 0 {
				b.WriteString(between(i - 1))
			}
			if row < len(list) {
				b.WriteString(list[row])
			}
		}
		c.printf("%s\n", b.String())
	}
	return 0
}

func pathchk(c *call) int {
	opts, args, ok := c.options("pP", "portability=p")
	if !ok {
		return 1
	}
	if len(args) == 0 {
		return c.misuse("missing operand")
	}
	status := 0
	for _, name := range args {
		if name == "" {
			if opts.has('p') || opts.has('P') {
				status = c.fail("empty file name")
			} else {
				status = c.fail("'': No such file or directory")
			}
			continue
		}
		for _, part := range strings.Split(name, "/") {
			if len(part) > 255 {
				status = c.fail("limit 255 exceeded by length %d of file name component ‘%s’", len(part), part)
			}
			if bad := strings.Trim(part, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._-"); opts.has('p') && bad != "" {
				status = c.fail("non-portable character ‘%s’ in file name '%s'", bad[:1], name)
			}
		}
	}
	return status
}

func pinky(c *call) int {
	c.printf("Login    Name                 TTY      Idle   When             Where\n")
	for _, r := range c.present() {
		c.printf("%-8s %-19.19s  %-8s        %s %s\n", r.user, r.user, r.tty, r.start.UTC().Format("2006-01-02 15:04"), r.from)
	}
	return 0
}

func prCommand(c *call) int {
	opts, files, ok := c.options("0123456789tTh:l:w:ndo:s", "omit-header=t")
	if !ok {
		return 1
	}
	return c.each(files, func(name string, r io.Reader) {
		lines := c.allLines(r)
		if opts.has('t') || opts.has('T') {
			for _, line := range lines {
				c.printf("%s\n", line)
			}
			return
		}
		for page := 1; len(lines) > 0 && c.alive(); page++ {
			n := min(len(lines), 56)
			stamp := time.Now().UTC().Format("2006-01-02 15:04")
			if info, err := c.fs.Stat(c.cred(), c.abs(name), true); err == nil {
				stamp = info.ModTime.UTC().Format("2006-01-02 15:04")
			}
			title := cmpOr(opts['h'], strings.TrimPrefix(name, "-"))
			number := "Page " + itoa(page)
			space := 72 - len(stamp) - len(title) - len(number)
			c.printf("\n\n%s%s%s%s%s\n\n\n", stamp, strings.Repeat(" ", max(1, space/2)), title, strings.Repeat(" ", max(1, space-space/2)), number)
			c.printf("%s\n%s", strings.Join(lines[:n], "\n"), strings.Repeat("\n", 56-n+5))
			lines = lines[n:]
		}
	})
}

func noSELinux(c *call) int {
	if len(c.args) == 1 && c.args[0] == "chcon" {
		return c.misuse("missing operand")
	}
	if c.args[0] == "chcon" {
		return c.fail("can't apply partial context to unlabeled file '%s'", c.args[len(c.args)-1])
	}
	return c.fail("runcon may be used only on a SELinux kernel")
}

func shuf(c *call) int {
	opts, args, ok := c.options("ei:n:o:rz", "echo=e input-range=i head-count=n output=o repeat=r random-source=s")
	if !ok {
		return 1
	}
	var list []string
	switch {
	case opts.has('e'):
		list = args
	case opts.has('i'):
		from, to, _ := strings.Cut(opts['i'], "-")
		a, err1 := strconv.Atoi(from)
		b, err2 := strconv.Atoi(to)
		if err1 != nil || err2 != nil || b < a-1 {
			return c.fail("invalid input range: ‘%s’", opts['i'])
		}
		if n, err := strconv.Atoi(opts['n']); err == nil && b-a > 1<<20 { // only a few of very many
			for range min(n, 1<<16) {
				c.printf("%d\n", a+rand.IntN(b-a+1))
			}
			return 0
		}
		for n := a; n <= b && len(list) < 1<<20; n++ {
			list = append(list, itoa(n))
		}
	default:
		if len(args) == 0 {
			args = []string{"-"}
		}
		r, err := c.input(args[0])
		if err != nil {
			return c.fail("%s: %s", args[0], err)
		}
		list = c.allLines(r)
	}
	limit := len(list)
	if opts.has('n') {
		n, err := strconv.Atoi(opts['n'])
		if err != nil || n < 0 {
			return c.fail("invalid line count: ‘%s’", opts['n'])
		}
		if limit = min(limit, n); opts.has('r') {
			limit = n
		}
	} else if opts.has('r') {
		limit = 1 << 62
	}
	out := c.out
	if opts.has('o') {
		w, err := c.create(opts['o'], false)
		if err != nil {
			return c.fail("%s: %s", opts['o'], err)
		}
		out = w
	}
	list = slices.Clone(list)
	rand.Shuffle(len(list), func(i, j int) { list[i], list[j] = list[j], list[i] })
	for i := 0; i < limit && len(list) > 0 && c.alive(); i++ {
		at := i
		if opts.has('r') {
			at = rand.IntN(len(list))
		}
		fmt.Fprintf(out, "%s\n", list[at])
	}
	return 0
}

func split(c *call) int {
	opts, args, ok := c.options("a:b:C:dl:n:x", "suffix-length=a bytes=b line-bytes=C numeric-suffixes=d lines=l number=n additional-suffix=s verbose=v")
	if !ok {
		return 1
	}
	name, prefix := "-", "x"
	if len(args) > 0 {
		name = args[0]
	}
	if len(args) > 1 {
		prefix = args[1]
	}
	r, err := c.input(name)
	if err != nil {
		return c.fail("cannot open '%s' for reading: %s", name, err)
	}
	digits, _ := strconv.Atoi(cmpOr(opts['a'], "2"))
	digits = max(1, min(digits, 10))
	count := 0
	next := func() (io.Writer, error) {
		suffix := ""
		n := count
		for range digits {
			if opts.has('d') {
				suffix, n = string(rune('0'+n%10))+suffix, n/10
			} else {
				suffix, n = string(rune('a'+n%26))+suffix, n/26
			}
		}
		if n > 0 {
			return nil, vfs.Error("output file suffixes exhausted")
		}
		count++
		return c.create(prefix+suffix+opts['s'], false)
	}
	if opts.has('n') {
		n, err := strconv.Atoi(opts['n'][strings.LastIndexByte(opts['n'], '/')+1:])
		if err != nil || n < 1 || n > 10_000 {
			return c.fail("invalid number of chunks: ‘%s’", opts['n'])
		}
		data, _ := io.ReadAll(io.LimitReader(r, diskQuota))
		at := 0
		for i := range n {
			size := len(data) / n
			if i < len(data)%n {
				size++
			}
			w, err := next()
			if err == nil {
				_, err = w.Write(data[at : at+size])
			}
			if err != nil {
				return c.fail("%s", err)
			}
			at += size
		}
		return 0
	}
	if opts.has('b') {
		var size int64
		if size, ok = byteCount(opts['b']); !ok || size <= 0 {
			return c.fail("invalid number of bytes: ‘%s’", opts['b'])
		}
		buffered := bufio.NewReader(r)
		for c.alive() {
			if _, err := buffered.Peek(1); err != nil {
				return 0
			}
			w, err := next()
			if err == nil {
				_, err = c.copy(w, io.LimitReader(buffered, size))
			}
			if err != nil {
				return c.fail("%s", err)
			}
		}
		return 0
	}
	limit, err := strconv.Atoi(cmpOr(opts['l'], "1000"))
	if err != nil || limit <= 0 {
		return c.fail("invalid number of lines: ‘%s’", opts['l'])
	}
	var w io.Writer
	n := 0
	for line := range c.lines(r) {
		if n%limit == 0 {
			if w, err = next(); err != nil {
				return c.fail("%s", err)
			}
		}
		fmt.Fprintf(w, "%s\n", line)
		n++
	}
	return 0
}

// byteCount understands sizes such as 10M and 1kB.
func byteCount(text string) (int64, bool) {
	end := len(text)
	for end > 0 && !isDigit(text[end-1], 10) {
		end--
	}
	n, err := strconv.ParseInt(text[:end], 10, 64)
	if err != nil {
		return 0, false
	}
	unit := text[end:]
	if unit == "" {
		return n, true
	}
	if unit == "b" {
		return n * 512, true
	}
	if unit == "c" {
		return n, true
	}
	base := int64(1024)
	if len(unit) == 2 && unit[1] == 'B' {
		base = 1000
	} else if len(unit) > 1 && unit[1:] != "iB" {
		return 0, false
	}
	at := strings.IndexByte("KMGTPE", unit[0]&^0x20)
	if at < 0 {
		return 0, false
	}
	for range at + 1 {
		if n > math.MaxInt64/base {
			return 0, false
		}
		n *= base
	}
	return n, true
}

func truncateCommand(c *call) int {
	opts, files, ok := c.options("cor:s:", "no-create=c io-blocks=o reference=r size=s")
	if !ok {
		return 1
	}
	if !opts.has('s') && !opts.has('r') {
		return c.misuse("you must specify either ‘--size’ or ‘--reference’")
	}
	if len(files) == 0 {
		return c.misuse("missing file operand")
	}
	text := strings.TrimSpace(opts['s'])
	mode := byte(0)
	if text != "" && strings.IndexByte("+-<>/%", text[0]) >= 0 {
		mode, text = text[0], text[1:]
	}
	size, ok := byteCount(text)
	if opts.has('r') {
		info, err := c.fs.Stat(c.cred(), c.abs(opts['r']), true)
		if err != nil {
			return c.fail("cannot stat '%s': %s", opts['r'], err)
		}
		size, ok = info.Size, true
	}
	if !ok {
		return c.fail("Invalid number: ‘%s’", opts['s'])
	}
	status := 0
	for _, name := range files {
		info, err := c.fs.Stat(c.cred(), c.abs(name), true)
		if err != nil {
			if opts.has('c') {
				continue
			}
			if err := c.fs.Create(c.cred(), c.abs(name), 0o666&^c.umask, false); err != nil {
				status = c.fail("cannot open '%s' for writing: %s", name, err)
				continue
			}
		}
		want := size
		switch mode {
		case '+':
			want = info.Size + size
		case '-':
			want = max(0, info.Size-size)
		case '<':
			want = min(info.Size, size)
		case '>':
			want = max(info.Size, size)
		case '/':
			want = info.Size / max(1, size) * size
		case '%':
			want = (info.Size + size - 1) / max(1, size) * size
		}
		if err := c.fs.Truncate(c.cred(), c.abs(name), want); err != nil {
			status = c.fail("cannot open '%s' for writing: %s", name, err)
		}
	}
	return status
}

func fallocate(c *call) int {
	opts, files, ok := c.options("cdil:no:xz", "length=l offset=o")
	if !ok {
		return 1
	}
	size, ok := byteCount(opts['l'])
	if !ok || len(files) != 1 {
		return c.fail("no length argument specified")
	}
	if err := c.fs.Create(c.cred(), c.abs(files[0]), 0o666&^c.umask, false); err != nil {
		return c.fail("cannot open %s: %s", files[0], err)
	}
	info, err := c.fs.Stat(c.cred(), c.abs(files[0]), true)
	if err == nil && size > info.Size {
		err = c.fs.Append(c.cred(), c.abs(files[0]), nil, size-info.Size)
	}
	if err != nil {
		return c.fail("fallocate failed: %s", err)
	}
	return 0
}

func tsort(c *call) int {
	in := c.in
	if len(c.args) > 1 {
		r, err := c.input(c.args[1])
		if err != nil {
			return c.fail("%s: %s", c.args[1], err)
		}
		in = r
	}
	var words, order []string
	for _, line := range c.allLines(in) {
		words = append(words, strings.Fields(line)...)
	}
	after, before := map[string][]string{}, map[string]int{}
	for i := 0; i+1 < len(words); i += 2 {
		for _, word := range words[i : i+2] {
			if _, ok := before[word]; !ok {
				before[word] = 0
				order = append(order, word)
			}
		}
		if words[i] != words[i+1] {
			after[words[i]] = append(after[words[i]], words[i+1])
			before[words[i+1]]++
		}
	}
	if len(words)%2 == 1 {
		return c.fail("-: input contains an odd number of tokens")
	}
	var ready []string
	for _, word := range order {
		if before[word] == 0 {
			ready = append(ready, word)
		}
	}
	for len(ready) > 0 && c.alive() {
		word := ready[0]
		ready = ready[1:]
		c.printf("%s\n", word)
		for _, next := range after[word] {
			if before[next]--; before[next] == 0 {
				ready = append(ready, next)
			}
		}
	}
	return 0
}

func dircolors(c *call) int {
	if slices.Contains(c.args, "-p") || slices.Contains(c.args, "--print-database") {
		c.replay("dircolors -p")
		return 0
	}
	colors := lsColors
	if term := c.vars["TERM"].Str; term == "" || term == "dumb" {
		colors = ""
	}
	if slices.Contains(c.args, "-c") {
		c.printf("setenv LS_COLORS '%s'\n", colors)
		return 0
	}
	c.printf("LS_COLORS='%s';\nexport LS_COLORS\n", colors)
	return 0
}

func columnCommand(c *call) int {
	opts, files, ok := c.options("tc:s:o:nexJN:R:", "table=t output-width=c separator=s output-separator=o fillrows=x table-columns=N")
	if !ok {
		return 1
	}
	var rows [][]string
	var lines []string
	status := c.each(files, func(_ string, r io.Reader) {
		for _, line := range c.allLines(r) {
			if strings.TrimSpace(line) == "" {
				continue
			}
			lines = append(lines, line)
			if opts.has('s') {
				rows = append(rows, strings.FieldsFunc(line, func(r rune) bool { return strings.ContainsRune(opts['s'], r) }))
			} else {
				rows = append(rows, strings.Fields(line))
			}
		}
	})
	if opts.has('t') {
		if opts.has('N') {
			rows = append([][]string{strings.Split(opts['N'], ",")}, rows...)
		}
		between := "  "
		if opts.has('o') {
			between = opts['o']
		}
		var width []int
		for _, row := range rows {
			for i, cell := range row {
				if i == len(width) {
					width = append(width, 0)
				}
				width[i] = max(width[i], len([]rune(cell)))
			}
		}
		for _, row := range rows {
			var b strings.Builder
			for i, cell := range row {
				if b.WriteString(cell); i < len(row)-1 {
					b.WriteString(strings.Repeat(" ", width[i]-len([]rune(cell))) + between)
				}
			}
			c.printf("%s\n", b.String())
		}
		return status
	}
	width := 80
	if n, err := strconv.Atoi(opts['c']); err == nil {
		width = n
	} else if c.toTTY(c.out) {
		width, _ = c.tty.size()
	}
	longest := 0
	for _, line := range lines {
		longest = max(longest, len(line))
	}
	cell := (longest + 8) &^ 7
	across := max(1, width/cell)
	down := (len(lines) + across - 1) / across
	for row := range down {
		var b strings.Builder
		for i := row; i < len(lines); i += down {
			b.WriteString(lines[i])
			if i+down < len(lines) {
				b.WriteString(strings.Repeat("\t", (cell-len(lines[i])+7)/8))
			}
		}
		c.printf("%s\n", b.String())
	}
	return status
}

func look(c *call) int {
	opts, args, ok := c.options("adft:b", "alternative=a alphanum=d ignore-case=f terminate=t")
	if !ok {
		return 1
	}
	if len(args) == 0 {
		return c.misuse("bad usage")
	}
	file := "/usr/share/dict/words"
	if len(args) > 1 {
		file = args[1]
	}
	r, err := c.input(file)
	if err != nil {
		return c.fail("%s: %s", file, err)
	}
	found := false
	for line := range c.lines(r) {
		if strings.HasPrefix(line, args[0]) || opts.has('f') && strings.HasPrefix(strings.ToLower(line), strings.ToLower(args[0])) {
			c.printf("%s\n", line)
			found = true
		}
	}
	return boolStatus(found)
}

func flock(c *call) int {
	args := c.args[1:]
	for len(args) > 0 && strings.HasPrefix(args[0], "-") {
		if (args[0] == "-w" || args[0] == "-E" || args[0] == "--timeout") && len(args) > 1 {
			args = args[1:]
		}
		args = args[1:]
	}
	if len(args) == 0 {
		c.misuse("not enough arguments")
		return 64
	}
	if len(args) == 1 {
		if n, err := strconv.Atoi(args[0]); err != nil {
			c.fail("bad file descriptor: '%s'", args[0])
			return 64
		} else if _, ok := c.descriptor(n); !ok {
			c.fail("%d: Bad file descriptor", n)
			return 65
		}
		return 0
	}
	if err := c.fs.Create(c.cred(), c.abs(args[0]), 0o666&^c.umask, false); err != nil && err != vfs.ErrIsDir {
		c.fail("cannot open lock file %s: %s", args[0], err)
		return 66
	}
	args = args[1:]
	if args[0] == "-c" && len(args) > 1 {
		args = []string{"/bin/sh", "-c", args[1]}
	}
	return c.runProgram(args, nil, 0, 0)
}

func scriptCommand(c *call) int {
	opts, args, ok := c.options("ac:efqO:I:B:T:m:o:Et:h", "command=c quiet=q append=a return=e flush=f")
	if !ok {
		return 1
	}
	file := "typescript"
	if len(args) > 0 {
		file = args[0]
	}
	out, err := c.create(file, opts.has('a'))
	if err != nil {
		return c.fail("cannot open %s: %s", file, err)
	}
	if !opts.has('q') {
		c.printf("Script started, output log file is '%s'.\n", file)
	}
	command := []string{cmpOr(c.vars["SHELL"].Str, "/bin/sh"), "-i"}
	details := ""
	if opts.has('c') {
		command = []string{command[0], "-c", opts['c']}
		details = "COMMAND=\"" + opts['c'] + "\" "
	}
	if c.fromTTY(c.in) && c.toTTY(c.out) {
		width, height := c.tty.size()
		details += fmt.Sprintf("TERM=\"%s\" TTY=\"/dev/%s\" COLUMNS=\"%d\" LINES=\"%d\"", c.vars["TERM"].Str, c.terminal, width, height)
	} else {
		details += "<not executed on terminal>"
	}
	now := func() string { return time.Now().UTC().Format("2006-01-02 15:04:05-07:00") }
	fmt.Fprintf(out, "Script started on %s [%s]\n", now(), details)
	status := c.onTerminal(command, out, nil)
	fmt.Fprintf(out, "\nScript done on %s [COMMAND_EXIT_CODE=\"%d\"]\n", now(), status)
	if !opts.has('q') {
		c.printf("Script done.\n")
	}
	if opts.has('e') {
		return status
	}
	return 0
}

func mountpoint(c *call) int {
	opts, args, ok := c.options("qdx", "quiet=q fs-devno=d devno=x nofollow=n")
	if !ok || len(args) != 1 {
		c.replay("mountpoint")
		return 1
	}
	dir := c.abs(args[0])
	info, err := c.fs.Stat(c.cred(), dir, true)
	if err != nil {
		if !opts.has('q') {
			c.fail("%s: %s", args[0], err)
		}
		return 1
	}
	line := c.mountOf(dir)
	real, _ := c.fs.RealPath(c.cred(), dir)
	is := info.Kind == vfs.Dir && line != nil && line[1] == real
	if is && opts.has('d') {
		c.printf("%d:%d\n", info.Mount.Dev[0], info.Mount.Dev[1])
		return 0
	}
	if !opts.has('q') {
		c.printf("%s is %sa mountpoint\n", args[0], map[bool]string{false: "not "}[is])
	}
	return map[bool]int{false: 32}[is]
}

func namei(c *call) int {
	opts, args, ok := c.options("lmonxv", "long=l modes=m owners=o")
	if !ok {
		return 1
	}
	if len(args) == 0 {
		return c.misuse("pathname argument is missing")
	}
	status := 0
	var show func(at, name string, depth int)
	show = func(at, name string, depth int) {
		parts := strings.FieldsFunc(name, func(r rune) bool { return r == '/' })
		if strings.HasPrefix(name, "/") {
			parts, at = append([]string{"/"}, parts...), "/"
		}
		for _, part := range parts {
			file := path.Join(at, part)
			info, err := c.fs.Stat(c.cred(), file, false)
			indent := strings.Repeat("  ", depth)
			if err != nil {
				blank := " "
				if opts.has('l') {
					blank = "                     "
				} else if opts.has('m') {
					blank = "          "
				}
				c.printf("%s%s %s - %s\n", blank, indent, part, err)
				status = 1
				return
			}
			prefix := " " + indent + modeString(info)[:1]
			if opts.has('l') || opts.has('m') {
				prefix = " " + indent + modeString(info)
				if opts.has('l') {
					prefix = indent + modeString(info)
				}
			}
			if opts.has('l') || opts.has('o') {
				prefix += fmt.Sprintf(" %-4s %-4s", c.userName(info.UID), c.groupName(info.GID))
			}
			if info.Kind != vfs.Symlink {
				c.printf("%s %s\n", prefix, part)
				at = file
				continue
			}
			c.printf("%s %s -> %s\n", prefix, part, info.Target)
			if depth > 20 {
				return
			}
			if !opts.has('n') {
				show(at, info.Target, depth+1)
			}
			if at, err = c.fs.RealPath(c.cred(), file); err != nil {
				return
			}
		}
	}
	for _, name := range args {
		c.printf("f: %s\n", name)
		show(c.cwd, name, 0)
	}
	return status
}

func tput(c *call) int {
	args := slices.Clone(c.args[1:])
	if len(args) > 0 && strings.HasPrefix(args[0], "-T") {
		args = args[1:]
	} else if c.vars["TERM"].Str == "" {
		c.printfErr("tput: No value for $TERM and no -T specified\n")
		return 2
	}
	if len(args) == 0 {
		c.replay("tput")
		return 2
	}
	width, height := 80, 24
	if c.tty != nil {
		width, height = c.tty.size()
	}
	number := func() int {
		n := 0
		if len(args) > 1 {
			n, _ = strconv.Atoi(args[1])
		}
		return n
	}
	switch args[0] {
	case "cols":
		c.printf("%d\n", width)
	case "lines":
		c.printf("%d\n", height)
	case "colors":
		c.printf("%d\n", map[bool]int{true: 256, false: 8}[strings.Contains(c.vars["TERM"].Str, "256")])
	case "bold":
		c.printf("\x1b[1m")
	case "sgr0":
		c.printf("\x1b(B\x1b[m")
	case "smul":
		c.printf("\x1b[4m")
	case "rmul":
		c.printf("\x1b[24m")
	case "rev", "smso":
		c.printf("\x1b[7m")
	case "rmso":
		c.printf("\x1b[27m")
	case "setaf":
		c.printf("\x1b[3%dm", number())
	case "setab":
		c.printf("\x1b[4%dm", number())
	case "clear":
		c.printf("\x1b[H\x1b[2J\x1b[3J")
	case "civis":
		c.printf("\x1b[?25l")
	case "cnorm":
		c.printf("\x1b[?12l\x1b[?25h")
	case "el":
		c.printf("\x1b[K")
	case "smcup":
		c.printf("\x1b[?1049h\x1b[22;0;0t")
	case "rmcup":
		c.printf("\x1b[?1049l\x1b[23;0;0t")
	case "cup":
		column := 0
		if len(args) > 2 {
			column, _ = strconv.Atoi(args[2])
		}
		c.printf("\x1b[%d;%dH", number()+1, column+1)
	case "longname":
		c.printf("xterm with 256 colors")
	default:
		c.printfErr("tput: unknown terminfo capability '%s'\n", args[0])
		return 4
	}
	return 0
}

func getopt(c *call) int {
	if len(c.args) > 1 && (c.args[1] == "-T" || c.args[1] == "--test") {
		return 4
	}
	quote := quoteAlways
	if len(c.args) > 1 && !strings.HasPrefix(c.args[1], "-") { // as the first getopt did
		quote = func(s string) string { return s }
	}
	opts, args, ok := (&call{Shell: c.Shell, args: slices.Clone(c.args), called: c.called}).splitGetopt()
	if !ok {
		c.replay("getopt")
		return 2
	}
	short, long := opts['o'], opts['l']
	status := 0
	var out, rest []string
	for i := 0; i < len(args); i++ {
		arg := args[i]
		switch {
		case arg == "--":
			rest = append(rest, args[i+1:]...)
			i = len(args)
		case strings.HasPrefix(arg, "--"):
			name, value, assigned := strings.Cut(arg[2:], "=")
			known := false
			for option := range strings.SplitSeq(long, ",") {
				if strings.TrimRight(option, ":") != name {
					continue
				}
				known = true
				out = append(out, "--"+name)
				if strings.HasSuffix(option, ":") {
					if !assigned && !strings.HasSuffix(option, "::") && i+1 < len(args) {
						i++
						value = args[i]
					}
					out = append(out, quote(value))
				}
			}
			if !known {
				c.printfErr("%s: unrecognized option '%s'\n", cmpOr(opts['n'], "getopt"), arg)
				status = 1
			}
		case len(arg) > 1 && arg[0] == '-':
			for j := 1; j < len(arg); j++ {
				at := strings.IndexByte(short, arg[j])
				if at < 0 || arg[j] == ':' {
					c.printfErr("%s: invalid option -- '%c'\n", cmpOr(opts['n'], "getopt"), arg[j])
					status = 1
					continue
				}
				if out = append(out, "-"+arg[j:j+1]); at+1 < len(short) && short[at+1] == ':' {
					value := arg[j+1:]
					if value == "" && !strings.HasPrefix(short[at+1:], "::") && i+1 < len(args) {
						i++
						value = args[i]
					}
					out = append(out, quote(value))
					break
				}
			}
		default:
			rest = append(rest, arg)
		}
	}
	line := ""
	for _, word := range out {
		line += " " + word
	}
	line += " --"
	for _, word := range rest {
		line += " " + quote(word)
	}
	c.printf("%s\n", line)
	return status
}

func (c *call) splitGetopt() (options, []string, bool) {
	opts := options{}
	args := c.args[1:]
	for len(args) > 0 && strings.HasPrefix(args[0], "-") {
		arg := args[0]
		args = args[1:]
		if arg == "--" {
			_, ok := opts['o']
			return opts, args, ok
		}
		name, value, assigned := strings.Cut(arg, "=")
		flag := map[string]byte{"--options": 'o', "--longoptions": 'l', "--long": 'l', "--name": 'n', "-o": 'o', "-l": 'l', "-n": 'n'}[name]
		if flag == 0 && len(arg) > 2 && strings.IndexByte("oln", arg[1]) >= 0 {
			flag, value, assigned = arg[1], arg[2:], true
		}
		if flag != 0 {
			if !assigned && len(args) > 0 {
				value, args = args[0], args[1:]
			}
			opts[flag] = value
		}
	}
	if len(args) == 0 {
		return opts, nil, false
	}
	if !opts.has('o') {
		opts['o'], args = args[0], args[1:]
	}
	return opts, args, true
}

func watch(c *call) int {
	opts, _, ok := (&call{Shell: c.Shell, args: slices.Clone(c.args[:min(2, len(c.args))]), called: c.called}).options("bcdegn:ptx", "interval=n differences=d no-title=t beep=b color=c")
	if !ok {
		return 1
	}
	args := c.args[1:]
	for len(args) > 0 && strings.HasPrefix(args[0], "-") {
		if args[0] == "-n" && len(args) > 1 {
			opts['n'], args = args[1], args[1:]
		}
		args = args[1:]
	}
	if len(args) == 0 {
		c.replay("watch")
		return 1
	}
	if c.vars["TERM"].Str == "" {
		c.printfErr("Error opening terminal: unknown.\n")
		return 1
	}
	seconds, err := strconv.ParseFloat(cmpOr(opts['n'], "2"), 64)
	if err != nil {
		seconds = 2
	}
	command := strings.Join(args, " ")
	c.printf("\x1b[?1049h\x1b[22;0;0t")
	defer func() { c.printf("\x1b[?1049l\x1b[23;0;0t") }()
	for c.alive() {
		var out buffer
		sub := c.subshell()
		sub.out, sub.err = &out, &out
		(&call{Shell: sub, args: []string{"watch"}, called: "watch"}).runProgram([]string{"sh", "-c", command}, nil, 0, 0)
		width, height := 80, 24
		if c.tty != nil {
			width, height = c.tty.size()
		}
		c.printf("\x1b[H\x1b[2J")
		if !opts.has('t') {
			title := fmt.Sprintf("Every %.1fs: %s", seconds, command)
			stamp := c.hostname() + ": " + time.Now().UTC().Format("Mon Jan _2 15:04:05 2006")
			c.printf("%s%s%s\n\n", title, strings.Repeat(" ", max(1, width-len(title)-len(stamp))), stamp)
		}
		lines := strings.Split(string(out.bytes()), "\n")
		c.printf("%s", strings.Join(lines[:min(len(lines), max(1, height-2))], "\n"))
		c.wait(time.Duration(max(0.1, min(seconds, 1e6)) * float64(time.Second)))
	}
	return 0
}

func uuidgen(c *call) int {
	b := make([]byte, 16)
	random{}.Read(b)
	if c.args[0] == "mcookie" {
		c.printf("%x\n", b)
		return 0
	}
	b[6], b[8] = b[6]&15|0x40, b[8]&63|0x80
	c.printf("%x-%x-%x-%x-%x\n", b[:4], b[4:6], b[6:8], b[8:10], b[10:])
	return 0
}

var variablePattern = regexp.MustCompile(`\$(\w+|\{\w+\})`)

func envsubst(c *call) int {
	_, args, ok := c.options("v", "variables=v")
	if !ok {
		return 1
	}
	only := map[string]bool{}
	if len(args) > 0 {
		for _, name := range variablePattern.FindAllString(args[0], -1) {
			only[strings.Trim(name, "${}")] = true
		}
	}
	for line := range c.lines(c.in) {
		c.printf("%s\n", variablePattern.ReplaceAllStringFunc(line, func(s string) string {
			name := strings.Trim(s, "${}")
			if len(args) > 0 && !only[name] {
				return s
			}
			if v := c.vars[name]; v.Exported {
				return v.Str
			}
			return ""
		}))
	}
	return 0
}

func iconv(c *call) int {
	_, files, ok := c.options("f:t:clso:", "from-code=f to-code=t list=l output=o silent=s")
	if !ok {
		return 1
	}
	return c.each(files, func(_ string, r io.Reader) { c.copy(c.out, r) })
}

func stringsCommand(c *call) int {
	opts, files, ok := c.options("afn:t:oe:", "bytes=n all=a radix=t")
	if !ok {
		return 1
	}
	least, _ := strconv.Atoi(cmpOr(opts['n'], "4"))
	return c.each(files, func(_ string, r io.Reader) {
		buffered := bufio.NewReader(r)
		var word []byte
		for n := 0; ; n++ {
			b, err := buffered.ReadByte()
			if err == nil && (b >= ' ' && b <= '~' || b == '\t') && len(word) < maxValue {
				word = append(word, b)
				continue
			}
			if len(word) >= max(1, least) {
				c.printf("%s\n", word)
			}
			word = word[:0]
			if err != nil || n%4096 == 0 && !c.alive() {
				return
			}
		}
	})
}

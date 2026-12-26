package shell

import (
	"cmp"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/hex"
	"hash"
	"hash/maphash"
	"io"
	"slices"
	"strconv"
	"strings"
	"unicode"

	"golang.org/x/crypto/blake2b"

	"honeypot/internal/vfs"
)

type wordCounter struct {
	counts *[3]int
	inWord bool
}

func (w *wordCounter) Write(p []byte) (int, error) {
	for _, b := range p {
		space := b == ' ' || b >= 9 && b <= 13
		if b == '\n' {
			w.counts[0]++
		}
		if !space && !w.inWord {
			w.counts[1]++
		}
		w.inWord = !space
	}
	w.counts[2] += len(p)
	return len(p), nil
}

// basicRegexp translates a POSIX basic regular expression, where \( \| \+ are
// special and ( | + are not.
func basicRegexp(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		switch ch := s[i]; {
		case ch == '\\' && i+1 < len(s):
			i++
			if strings.IndexByte("(){}|+?", s[i]) >= 0 {
				b.WriteByte(s[i])
			} else {
				b.WriteByte('\\')
				b.WriteByte(s[i])
			}
		case ch == '[':
			end := bracketEnd(s, i)
			b.WriteString(s[i:end])
			i = end - 1
		case strings.IndexByte("(){}|+?", ch) >= 0, ch == '*' && (i == 0 || s[i-1] == '^'):
			b.WriteByte('\\')
			b.WriteByte(ch)
		default:
			b.WriteByte(ch)
		}
	}
	return b.String()
}

// bracketEnd returns the position after the bracket expression at s[i].
func bracketEnd(s string, i int) int {
	j := i + 1
	if j < len(s) && s[j] == '^' {
		j++
	}
	if j < len(s) && s[j] == ']' {
		j++
	}
	for j < len(s) && s[j] != ']' {
		if strings.HasPrefix(s[j:], "[:") {
			if end := strings.Index(s[j:], ":]"); end > 0 {
				j += end + 1
			}
		}
		j++
	}
	return min(j+1, len(s))
}

// leadingNumber reads a number like 1.5K at the start of s, or 0.
func leadingNumber(s string) float64 {
	s = strings.TrimLeft(s, " \t")
	end := 0
	for end < len(s) && (s[end] >= '0' && s[end] <= '9' || s[end] == '.' || end == 0 && (s[end] == '-' || s[end] == '+')) {
		end++
	}
	n, _ := strconv.ParseFloat(s[:end], 64)
	if end < len(s) && end > 0 {
		if unit := strings.IndexByte("KMGT", s[end]); unit >= 0 {
			for range unit + 1 {
				n *= 1024
			}
		}
	}
	return n
}

type filterWriter struct {
	w      io.Writer
	filter func([]byte) []byte
}

func (f filterWriter) Write(p []byte) (int, error) {
	if _, err := f.w.Write(f.filter(p)); err != nil {
		return 0, err
	}
	return len(p), nil
}

func reverseLines(c *call) int { // tac and rev
	_, files, ok := c.options("", "")
	if !ok {
		return 1
	}
	return c.each(files, func(_ string, r io.Reader) {
		lines := c.slurp(r)
		if c.args[0] == "tac" {
			slices.Reverse(lines)
		}
		for _, line := range lines {
			if c.args[0] == "rev" {
				runes := []rune(line)
				slices.Reverse(runes)
				line = string(runes)
			}
			c.printf("%s\n", line)
		}
	})
}

func yes(c *call) int {
	text := "y"
	if len(c.args) > 1 {
		text = strings.Join(c.args[1:], " ")
	}
	for c.alive() {
		if _, err := io.WriteString(c.out, strings.Repeat(text+"\n", max(1, 1024/(len(text)+1)))); err != nil {
			break
		}
	}
	return 1
}

var hashes = map[string]func() hash.Hash{"md5sum": newMD5, "sha1sum": sha1.New, "sha224sum": sha256.New224, "sha256sum": sha256.New, "sha384sum": sha512.New384, "sha512sum": sha512.New, "b2sum": func() hash.Hash {
	h, _ := blake2b.New512(nil)
	return h
}}

func checksum(c *call) int {
	opts, files, ok := c.options("bctwzl:", "check=c binary=b text=t tag=T zero=z status=S quiet=q ignore-missing=I warn=w strict=x length=l")
	if !ok {
		return 1
	}
	newHash := hashes[c.args[0]]
	if newHash == nil {
		return c.fail("unknown algorithm")
	}
	sum := func(r io.Reader) string {
		if f, ok := r.(*inputFile); ok && c.args[0] == "md5sum" {
			// Not only programs are made up.
			if real, err := c.fs.RealPath(vfs.Cred{}, f.path); err == nil {
				if info, err := c.fs.Stat(vfs.Cred{}, real, true); err == nil && info.Original {
					if listed := loadBaseImage().listedSum(real); listed != nil {
						return hex.EncodeToString(listed)
					}
				}
			}
		}
		h := newHash()
		c.copy(h, r)
		return hex.EncodeToString(h.Sum(nil))
	}
	name := strings.ToUpper(strings.TrimSuffix(c.args[0], "sum"))
	if name == "B2" {
		name = "BLAKE2b"
	}
	if opts.has('c') {
		bad, unreadable, malformed, checked := 0, 0, 0, 0
		status := c.each(files, func(list string, r io.Reader) {
			for line := range c.lines(r) {
				want, file, ok := strings.Cut(line, "  ")
				if !ok {
					want, file, ok = strings.Cut(line, " *")
				}
				if tagged, value, isTag := strings.Cut(line, ") = "); isTag {
					want, ok = value, true
					_, file, _ = strings.Cut(tagged, " (")
				}
				if !ok || len(want) != newHash().Size()*2 {
					malformed++
					continue
				}
				checked++
				f, err := c.open(file)
				if err != nil {
					if opts.has('I') {
						continue
					}
					c.fail("%s: %s", file, err)
					unreadable++
					if !opts.has('S') {
						c.printf("%s: FAILED open or read\n", file)
					}
					continue
				}
				good := strings.EqualFold(sum(f), want)
				if !good {
					bad++
				}
				if !opts.has('S') && (!good || !opts.has('q')) {
					c.printf("%s: %s\n", file, map[bool]string{true: "OK", false: "FAILED"}[good])
				}
			}
			if checked == 0 {
				c.fail("%s: no properly formatted checksum lines found", strings.Replace(list, "-", "'standard input'", 1))
			}
		})
		if opts.has('S') {
			return max(status, boolStatus(bad+unreadable == 0 && checked > 0))
		}
		warn := func(n int, one, many string) {
			if n == 1 {
				c.fail("WARNING: 1 %s", one)
			} else if n > 1 {
				c.fail("WARNING: %d %s", n, many)
			}
		}
		if checked > 0 {
			warn(malformed, "line is improperly formatted", "lines are improperly formatted")
			warn(unreadable, "listed file could not be read", "listed files could not be read")
			warn(bad, "computed checksum did NOT match", "computed checksums did NOT match")
		}
		return max(status, boolStatus(bad+unreadable == 0 && checked > 0))
	}
	return c.each(files, func(file string, r io.Reader) {
		value := sum(r)
		end := "\n"
		if opts.has('z') {
			end = "\x00"
		}
		switch {
		case opts.has('T'):
			c.printf("%s (%s) = %s%s", name, file, value, end)
		case opts.has('b'):
			c.printf("%s *%s%s", value, file, end)
		default:
			c.printf("%s  %s%s", value, file, end)
		}
	})
}

type sortKey struct {
	from, fromChar, to, toChar int
	flags                      string
}

func sortCommand(c *call) int {
	// -k may come more than once, which options does not keep.
	var keys []sortKey
	bad := "" // what is wrong with a key
	parse := func(text string) bool {
		var k sortKey
		start, end, ranged := strings.Cut(text, ",")
		part := func(text, where string) (field, char int, ok bool) {
			digits := strings.TrimRight(text, "bdfgiMhnRrV")
			k.flags += text[len(digits):]
			f, ch, hasChar := strings.Cut(digits, ".")
			field, err := strconv.Atoi(f)
			if err != nil {
				bad = "invalid number " + where + ": invalid count at start of ‘" + f + "’"
				return 0, 0, false
			}
			if hasChar {
				if char, err = strconv.Atoi(ch); err != nil {
					bad = "invalid number after '.': invalid count at start of ‘" + ch + "’"
					return 0, 0, false
				}
			}
			return field, char, true
		}
		var ok bool
		if k.from, k.fromChar, ok = part(start, "at field start"); !ok {
			return false
		}
		if k.from == 0 {
			bad = "field number is zero: invalid field specification ‘" + text + "’"
			return false
		}
		if ranged {
			if k.to, k.toChar, ok = part(end, "after ','"); !ok {
				return false
			}
		}
		keys = append(keys, k)
		return true
	}
	for i := 1; i < len(c.args); i++ {
		arg := c.args[i]
		if arg == "--" {
			break
		}
		text, ok := strings.CutPrefix(arg, "--key=")
		if !ok && len(arg) > 1 && arg[0] == '-' && arg[1] != '-' {
			at := strings.IndexAny(arg[1:], "ktoST") + 1
			if at == 0 {
				continue
			}
			if text, ok = arg[at+1:], arg[at] == 'k'; text == "" && i+1 < len(c.args) {
				i++
				text = c.args[i]
			}
		}
		if ok && !parse(text) {
			c.fail("%s", bad)
			return 2
		}
	}
	opts, files, ok := c.options("nrufk:t:hbVgMso:RcCzmdiS:T:", "numeric-sort=n reverse=r unique=u ignore-case=f key=k field-separator=t human-numeric-sort=h version-sort=V output=o random-sort=R check=c zero-terminated=z merge=m stable=s month-sort=M general-numeric-sort=g ignore-leading-blanks=b dictionary-order=d parallel=P buffer-size=S")
	if !ok {
		return 2
	}
	global := ""
	for _, flag := range "nrfhbVgMRd" {
		if opts.has(byte(flag)) {
			global += string(flag)
		}
	}
	if len(keys) == 0 {
		keys = []sortKey{{from: 1}}
	}
	for i := range keys {
		if keys[i].flags == "" {
			keys[i].flags = global
		}
	}
	if t := opts['t']; opts.has('t') && len(t) != 1 && t != `\0` {
		if t == "" {
			c.fail("empty tab")
		} else {
			c.fail("multi-character tab ‘%s’", t)
		}
		return 2
	}
	if size, ok := opts['S']; ok {
		if digits := strings.TrimLeft(size, "0123456789"); digits == size {
			c.fail("invalid -S argument '%s'", size)
			return 2
		} else if strings.Trim(digits, "%bkKmMgGtTPEZY") != "" {
			c.fail("invalid suffix in -S argument '%s'", size)
			return 2
		}
	}
	var lines []string
	status := 0
	for _, name := range files {
		if name == "-" {
			continue
		}
		_, err := c.open(name)
		if c.isDir(name) {
			c.fail("read failed: %s: %s", name, vfs.ErrIsDir)
			return 2
		} else if err != nil {
			c.fail("cannot read: %s: %s", name, err)
			return 2
		}
	}
	if c.each(files, func(_ string, r io.Reader) {
		if opts.has('z') {
			data, _ := io.ReadAll(io.LimitReader(r, 4<<20))
			lines = append(lines, strings.Split(strings.TrimSuffix(string(data), "\x00"), "\x00")...)
			return
		}
		lines = append(lines, c.slurp(r)...)
	}) != 0 {
		return 2
	}
	// Where the fields of a line are. Without -t they include the blanks before.
	bounds := func(line string) [][2]int {
		var list [][2]int
		if t := opts['t']; opts.has('t') {
			start := 0
			for i := range len(line) {
				if line[i] == t[0] {
					list = append(list, [2]int{start, i})
					start = i + 1
				}
			}
			return append(list, [2]int{start, len(line)})
		}
		for i := 0; i < len(line); {
			start := i
			for i < len(line) && (line[i] == ' ' || line[i] == '\t') {
				i++
			}
			for i < len(line) && line[i] != ' ' && line[i] != '\t' {
				i++
			}
			list = append(list, [2]int{start, i})
		}
		return list
	}
	extract := func(line string, k sortKey) string {
		if k.from == 1 && k.to == 0 && k.fromChar == 0 {
			return line
		}
		list := bounds(line)
		if k.from > len(list) {
			return ""
		}
		start := list[k.from-1][0]
		if k.fromChar > 0 {
			start += k.fromChar - 1
		}
		end := len(line)
		if k.to > 0 && k.to <= len(list) {
			if end = list[k.to-1][1]; k.toChar > 0 {
				end = min(len(line), list[k.to-1][0]+k.toChar)
			}
		}
		if start = min(start, len(line)); start > end {
			return ""
		}
		return line[start:end]
	}
	seed := maphash.MakeSeed()
	byKey := func(a, b string, k sortKey) int {
		x, y := extract(a, k), extract(b, k)
		result := 0
		if strings.ContainsAny(k.flags, "bnhgMV") {
			x, y = strings.TrimLeft(x, " \t"), strings.TrimLeft(y, " \t")
		}
		if strings.Contains(k.flags, "d") {
			keep := func(r rune) rune {
				if r == ' ' || r == '\t' || unicode.IsLetter(r) || unicode.IsDigit(r) {
					return r
				}
				return -1
			}
			x, y = strings.Map(keep, x), strings.Map(keep, y)
		}
		if strings.Contains(k.flags, "f") {
			x, y = strings.ToUpper(x), strings.ToUpper(y)
		}
		switch {
		case strings.Contains(k.flags, "R"):
			if x != y {
				result = cmp.Compare(maphash.String(seed, x), maphash.String(seed, y))
			}
		case strings.Contains(k.flags, "V"):
			result = compareVersions(x, y)
		case strings.Contains(k.flags, "M"):
			month := func(s string) int {
				return strings.Index("  JANFEBMARAPRMAYJUNJULAUGSEPOCTNOVDEC", strings.ToUpper(s[:min(3, len(s))]))
			}
			result = cmp.Compare(month(x+"   "), month(y+"   "))
		case strings.ContainsAny(k.flags, "nhg"):
			result = cmp.Compare(leadingNumber(x), leadingNumber(y))
		default:
			result = strings.Compare(x, y)
		}
		if strings.Contains(k.flags, "r") {
			result = -result
		}
		return result
	}
	compare := func(a, b string) int {
		for _, k := range keys {
			if n := byKey(a, b, k); n != 0 {
				return n
			}
		}
		return 0
	}
	last := func(a, b string) int { // decides between lines with equal keys
		n := compare(a, b)
		if n == 0 && !opts.has('u') && !opts.has('s') {
			if n = strings.Compare(a, b); opts.has('r') {
				n = -n
			}
		}
		return n
	}
	if opts.has('c') || opts.has('C') {
		for i := 1; i < len(lines); i++ {
			if n := last(lines[i-1], lines[i]); n > 0 || n == 0 && opts.has('u') {
				if opts.has('c') {
					c.printfErr("sort: %s:%d: disorder: %s\n", cmpOr(strings.Join(files, ""), "-"), i+1, lines[i])
				}
				return 1
			}
		}
		return 0
	}
	slices.SortStableFunc(lines, last)
	if opts.has('u') {
		lines = slices.CompactFunc(lines, func(a, b string) bool { return compare(a, b) == 0 })
	}
	out := c.out
	if opts.has('o') {
		w, err := c.create(opts['o'], false)
		if err != nil {
			c.fail("open failed: %s: %s", opts['o'], err)
			return 2
		}
		out = w
	}
	end := "\n"
	if opts.has('z') {
		end = "\x00"
	}
	for i, line := range lines {
		if io.WriteString(out, line+end); i%1024 == 0 && !c.alive() {
			break
		}
	}
	return status
}

// perlPattern turns what RE2 does not know at the edges of a pattern, which is
// where "grep -oP" has it, into a group around the rest.
func perlPattern(p string) (string, bool) {
	group := false
	closing := func(s string) int {
		depth := 0
		for i := 0; i < len(s); i++ {
			switch s[i] {
			case '\\':
				i++
			case '(':
				depth++
			case ')':
				if depth--; depth == 0 {
					return i
				}
			}
		}
		return -1
	}
	before, after := "", ""
	if strings.HasPrefix(p, "(?<=") {
		if end := closing(p); end > 0 {
			before, p, group = "(?:"+p[4:end]+")", p[end+1:], true
		}
	}
	if at := strings.LastIndex(p, `\K`); at >= 0 {
		before, p, group = before+"(?:"+p[:at]+")", p[at+2:], true
	}
	if at := strings.LastIndex(p, "(?="); at >= 0 && at+closing(p[at:])+1 == len(p) {
		after, p, group = "(?:"+p[at+3:len(p)-1]+")", p[:at], true
	}
	p = strings.NewReplacer("*+", "*", "++", "+", `\h`, `[ \t]`).Replace(p)
	if !group {
		return p, false
	}
	return before + "(?P<shown>" + p + ")" + after, true
}

package shell

import (
	"bufio"
	"encoding/binary"
	"fmt"
	"io"
	"math"
	"path"
	"slices"
	"strconv"
	"strings"
)

// od and hexdump.

type dumpInput struct {
	*bufio.Reader
	offset int64
	status int
	ok     bool
}

func (c *call) dumpInput(files []string, skip, limit string) dumpInput {
	size := func(text string) (int64, bool) {
		if text == "" {
			return 0, false
		}
		unit := int64(1)
		if at := strings.IndexByte("kmg", text[len(text)-1]|0x20); at >= 0 {
			text, unit = text[:len(text)-1], 1024<<(10*at)
		} else if text[len(text)-1] == 'b' && !strings.HasPrefix(text, "0x") {
			text, unit = text[:len(text)-1], 512
		}
		n, err := strconv.ParseInt(text, 0, 64)
		return n * unit, err == nil
	}
	in := dumpInput{ok: true}
	if len(files) == 0 {
		files = []string{"-"}
	}
	var readers []io.Reader
	for _, name := range files {
		r, err := c.input(name)
		if err != nil {
			in.status = c.fail("%s: %s", name, err)
			continue
		}
		readers = append(readers, r)
	}
	r := io.MultiReader(readers...)
	in.offset, _ = size(skip)
	io.CopyN(io.Discard, r, min(max(0, in.offset), 1<<30))
	if n, ok := size(limit); ok {
		r = io.LimitReader(r, n)
	}
	in.Reader, in.ok = bufio.NewReader(r), len(readers) > 0
	if !in.ok && c.args[0] == "hexdump" {
		c.fail("all input file arguments failed")
	}
	return in
}

type odFormat struct {
	kind  byte // d, u, o, x, c, a or f
	size  int
	width int
	text  bool // -t x1z
}

func (f *odFormat) measure() {
	switch f.kind {
	case 'x':
		f.width = 2 * f.size
	case 'o':
		f.width = map[int]int{1: 3, 2: 6, 4: 11, 8: 22}[f.size]
	case 'u':
		f.width = map[int]int{1: 3, 2: 5, 4: 10, 8: 20}[f.size]
	case 'd':
		f.width = map[int]int{1: 4, 2: 6, 4: 11, 8: 20}[f.size]
	case 'f':
		f.width = map[int]int{2: 15, 4: 15, 8: 24}[f.size]
	default:
		f.width = 3
	}
	f.width++ // the blank in front
}

var odNames = strings.Fields("nul soh stx etx eot enq ack bel bs ht nl vt ff cr so si dle dc1 dc2 dc3 dc4 nak syn etb can em sub esc fs gs rs us sp")

func escapeByte(ch byte) string {
	if at := strings.IndexByte("\x00\a\b\t\n\v\f\r", ch); at >= 0 {
		return `\` + string("0abtnvfr"[at])
	}
	if ch < ' ' || ch > '~' {
		return fmt.Sprintf("%03o", ch)
	}
	return string(rune(ch))
}

func (f *odFormat) cell(b []byte) string {
	whole := make([]byte, 8)
	copy(whole, b)
	n := binary.LittleEndian.Uint64(whole)
	switch f.kind {
	case 'x':
		return fmt.Sprintf("%0*x", 2*f.size, n)
	case 'o':
		return fmt.Sprintf("%0*o", f.width-1, n)
	case 'u':
		return strconv.FormatUint(n, 10)
	case 'd':
		return strconv.FormatInt(int64(n<<(64-8*f.size))>>(64-8*f.size), 10)
	case 'f':
		if f.size == 8 {
			return strconv.FormatFloat(math.Float64frombits(n), 'g', -1, 64)
		}
		return strconv.FormatFloat(float64(math.Float32frombits(uint32(n))), 'g', -1, 32)
	case 'a':
		switch ch := b[0] & 127; {
		case int(ch) < len(odNames):
			return odNames[ch]
		case ch == 127:
			return "del"
		default:
			return string(rune(ch))
		}
	}
	return escapeByte(b[0])
}

func printableText(b []byte) string {
	text := slices.Clone(b)
	for i, ch := range text {
		if ch < ' ' || ch > '~' {
			text[i] = '.'
		}
	}
	return string(text)
}

func od(c *call) int {
	opts, files, ok := c.options("A:t:N:j:w::vabcdfiloshxS:", "address-radix=A format=t read-bytes=N skip-bytes=j output-duplicates=v width=w strings=S endian=e:")
	if !ok {
		return 1
	}
	if radix := opts['A']; opts.has('A') && (radix == "" || strings.IndexByte("doxn", radix[0]) < 0) {
		return c.fail("invalid output address radix '%s'; it must be one character from [doxn]", radix)
	}
	// The formats in the order in which they were given.
	var formats []odFormat
	short := map[byte]odFormat{'a': {kind: 'a', size: 1}, 'b': {kind: 'o', size: 1}, 'c': {kind: 'c', size: 1}, 'd': {kind: 'u', size: 2}, 'f': {kind: 'f', size: 4}, 'i': {kind: 'd', size: 4}, 'l': {kind: 'd', size: 8}, 'o': {kind: 'o', size: 2}, 's': {kind: 'd', size: 2}, 'x': {kind: 'x', size: 2}, 'h': {kind: 'x', size: 2}}
	parse := func(all string) bool {
		for spec := all; spec != ""; {
			f := odFormat{kind: spec[0], size: 4}
			if strings.IndexByte("doxucaf", f.kind) < 0 {
				c.fail("invalid character '%c' in type string ‘%s’", f.kind, all)
				return false
			}
			if spec = spec[1:]; f.kind == 'c' || f.kind == 'a' {
				f.size = 1
			} else if f.kind == 'f' {
				f.size = 8
			}
			end := 0
			for end < len(spec) && isDigit(spec[end], 10) {
				end++
			}
			if n, err := strconv.Atoi(spec[:end]); err == nil {
				if f.size = n; n != 1 && n != 2 && n != 4 && n != 8 || f.kind == 'f' && n == 1 {
					what := "integral"
					if f.kind == 'f' {
						what = "floating point"
					}
					c.fail("invalid type string ‘%s’;\nthis system doesn't provide a %d-byte %s type", all, n, what)
					return false
				}
			}
			spec = spec[end:]
			if spec != "" && strings.IndexByte("CSILFD", spec[0]) >= 0 {
				f.size = map[byte]int{'C': 1, 'S': 2, 'I': 4, 'L': 8, 'F': 4, 'D': 8}[spec[0]]
				spec = spec[1:]
			}
			if strings.HasPrefix(spec, "z") {
				f.text, spec = true, spec[1:]
			}
			formats = append(formats, f)
		}
		return true
	}
	for args := c.args[1:]; len(args) > 0 && args[0] != "--"; args = args[1:] {
		arg := args[0]
		if value, ok := strings.CutPrefix(arg, "--format="); ok {
			if !parse(value) {
				return 1
			}
			continue
		}
		if len(arg) < 2 || arg[0] != '-' || arg[1] == '-' {
			continue
		}
	letters:
		for i := 1; i < len(arg); i++ {
			switch f, ok := short[arg[i]]; {
			case ok:
				formats = append(formats, f)
			case strings.IndexByte("AtNjS", arg[i]) >= 0:
				value := arg[i+1:]
				if value == "" && len(args) > 1 {
					args = args[1:]
					value = args[0]
				}
				if arg[i] == 't' && !parse(value) {
					return 1
				}
				break letters
			case arg[i] == 'w':
				break letters
			}
		}
	}
	if len(formats) == 0 {
		formats = []odFormat{{kind: 'o', size: 2}}
	}
	perLine := 16
	if opts.has('w') {
		if perLine = 32; opts['w'] != "" {
			perLine, _ = strconv.Atoi(opts['w'])
		}
		if perLine < 1 || perLine > 4096 {
			return c.fail("invalid -w argument '%s'", opts['w'])
		}
	}
	perByte := 0 // columns in 8 bytes of the widest format
	for i := range formats {
		formats[i].measure()
		perByte = max(perByte, formats[i].width*8/formats[i].size)
	}
	in := c.dumpInput(files, opts['j'], opts['N'])
	if !in.ok {
		return in.status
	}
	address := func(n int64) string {
		switch opts['A'] {
		case "x":
			return fmt.Sprintf("%06x", n)
		case "d":
			return fmt.Sprintf("%07d", n)
		case "n":
			return ""
		}
		return fmt.Sprintf("%07o", n)
	}
	out := bufio.NewWriterSize(c.out, 4096)
	defer out.Flush()
	previous, starred := []byte(nil), false
	line := make([]byte, perLine)
	offset := in.offset
	for c.alive() {
		n, _ := io.ReadFull(in, line)
		if n == 0 {
			break
		}
		if n == perLine && string(previous) == string(line) && !opts.has('v') {
			if !starred {
				out.WriteString("*\n")
			}
			starred = true
			offset += int64(n)
			continue
		}
		starred, previous = false, slices.Clone(line[:n])
		for i, f := range formats {
			start := address(offset)
			if i > 0 {
				start = strings.Repeat(" ", len(start))
			}
			out.WriteString(start)
			fields := (perLine + f.size - 1) / f.size
			pad := perByte*perLine/8 - fields*f.width
			for at, left, rest := 0, fields, pad; at < perLine; at, left = at+f.size, left-1 {
				next := pad * (left - 1) / fields
				width := rest - next + f.width
				rest = next
				if at < n {
					fmt.Fprintf(out, "%*s", width, f.cell(line[at:min(n, at+f.size)]))
				} else if f.text {
					fmt.Fprintf(out, "%*s", width, "")
				}
			}
			if f.text {
				fmt.Fprintf(out, "  >%s<", printableText(line[:n]))
			}
			out.WriteByte('\n')
		}
		offset += int64(n)
	}
	if opts['A'] != "n" {
		fmt.Fprintf(out, "%s\n", address(offset))
	}
	return in.status
}

// dumpUnit is a part of a hexdump format: 4/1 "%02x ".
type dumpUnit struct {
	repeat, size int
	pieces       []dumpPiece
}

type dumpPiece struct {
	text  string // printed as it is, unless the piece is a conversion
	shape verb
	kind  string // d, x, c, _c, _p, _u, _ad, _ax, _Ax and so on
	size  int
}

func (c *call) dumpFormat(text string) ([]dumpUnit, bool) {
	var units []dumpUnit
	rest := strings.TrimSpace(text)
	bad := func() ([]dumpUnit, bool) {
		c.fail("bad format {%s}", text)
		return nil, false
	}
	for rest != "" {
		u := dumpUnit{repeat: 1}
		number := func() int {
			end := 0
			for end < len(rest) && isDigit(rest[end], 10) {
				end++
			}
			n, _ := strconv.Atoi(rest[:end])
			rest = rest[end:]
			return min(n, 4096)
		}
		if isDigit(rest[0], 10) {
			u.repeat = number()
			rest = strings.TrimLeft(rest, " \t")
		}
		if strings.HasPrefix(rest, "/") {
			rest = strings.TrimLeft(rest[1:], " \t")
			u.size = number()
			rest = strings.TrimLeft(rest, " \t")
		}
		if !strings.HasPrefix(rest, `"`) {
			return bad()
		}
		end := 1
		for end < len(rest) && rest[end] != '"' {
			if rest[end] == '\\' {
				end++
			}
			end++
		}
		if end >= len(rest) {
			return bad()
		}
		format, _ := unescapeText(rest[1:end], formatEscapes)
		rest = strings.TrimSpace(rest[end+1:])
		for format != "" {
			at := strings.IndexByte(format, '%')
			if at < 0 || at+1 == len(format) {
				u.pieces = append(u.pieces, dumpPiece{text: format})
				break
			}
			if at > 0 {
				u.pieces = append(u.pieces, dumpPiece{text: format[:at]})
			}
			format = format[at+1:]
			if format[0] == '%' {
				u.pieces = append(u.pieces, dumpPiece{text: "%"})
				format = format[1:]
				continue
			}
			flags := 0
			for flags < len(format) && strings.IndexByte("-+ #0123456789.", format[flags]) >= 0 {
				flags++
			}
			if flags == len(format) {
				return bad()
			}
			piece := dumpPiece{kind: format[flags : flags+1]}
			after := format[flags+1:]
			letter := piece.kind
			if piece.kind == "_" {
				if after == "" {
					return bad()
				}
				piece.kind += after[:1]
				if after = after[1:]; strings.EqualFold(piece.kind, "_a") {
					if after == "" {
						return bad()
					}
					letter = after[:1]
					piece.kind, after = piece.kind+letter, after[1:]
				} else {
					letter = "s"
				}
			}
			shape, _, err := parseVerb(format[:flags]+letter, func() int { return 0 })
			if err != nil {
				return bad()
			}
			piece.shape, format = shape, after
			switch piece.kind {
			case "_ad", "_ax", "_ao", "_Ad", "_Ax", "_Ao":
			case "c", "_c", "_p", "_u":
				piece.size = 1
			case "d", "i", "o", "u", "x", "X":
				if piece.size = 4; u.size > 0 {
					piece.size = u.size
				}
			case "e", "E", "f", "g", "G":
				if piece.size = 8; u.size > 0 {
					piece.size = u.size
				}
			case "s":
				piece.size = max(1, u.size)
			default:
				c.fail("bad conversion character %%%s", piece.kind)
				return nil, false
			}
			u.pieces = append(u.pieces, piece)
		}
		units = append(units, u)
	}
	return units, true
}

func (u dumpUnit) bytes() int {
	n := 0
	for _, p := range u.pieces {
		n += p.size
	}
	return n
}

func hexdump(c *call) int {
	opts, files, ok := c.options("bcCdoxve:f:n:s:L", "one-byte-octal=b one-byte-char=c canonical=C two-bytes-decimal=d two-bytes-octal=o two-bytes-hex=x format=e format-file=f length=n skip=s no-squeezing=v")
	if !ok {
		return 1
	}
	const plain, wide = `"%07.7_ax " `, `"%07.7_ax " 8/2 `
	const end = "\n%07.7_Ax\n"
	known := map[byte][]string{
		'b': {plain + `16/1 "%03o " "\n"`}, 'c': {plain + `16/1 "%3_c " "\n"`}, 'd': {wide + `"  %05u " "\n"`}, 'o': {wide + `" %06o " "\n"`},
		'x': {wide + `"   %04x " "\n"`}, 'C': {`"%08.8_ax  " 8/1 "%02x " "  " 8/1 "%02x "`, `"  |" 16/1 "%_p" "|\n"`},
	}
	var formats [][]dumpUnit
	last := "" // the address at the end
	add := func(text string) bool {
		units, ok := c.dumpFormat(text)
		if ok {
			formats = append(formats, units)
		}
		return ok
	}
	if path.Base(c.called) == "hd" {
		last = "%08x\n"
		add(known['C'][0])
		add(known['C'][1])
	}
	for args := c.args[1:]; len(args) > 0 && args[0] != "--"; args = args[1:] {
		arg := args[0]
		name, value, _ := strings.Cut(arg, "=")
		if letter, ok := map[string]string{"--canonical": "C", "--one-byte-octal": "b", "--one-byte-char": "c", "--two-bytes-decimal": "d", "--two-bytes-octal": "o", "--two-bytes-hex": "x", "--format": "e"}[name]; ok {
			arg = "-" + letter + value
		}
		if len(arg) < 2 || arg[0] != '-' || arg[1] == '-' {
			continue
		}
	letters:
		for i := 1; i < len(arg); i++ {
			switch {
			case known[arg[i]] != nil:
				last = "%07x\n"
				if arg[i] == 'C' {
					last = "%08x\n"
				}
				for _, text := range known[arg[i]] {
					add(text)
				}
			case strings.IndexByte("efns", arg[i]) >= 0:
				value := arg[i+1:]
				if value == "" && len(args) > 1 {
					args = args[1:]
					value = args[0]
				}
				switch arg[i] {
				case 'e':
					if !add(value) {
						return 1
					}
				case 'f':
					text, err := c.readFile(value)
					if err != nil {
						return c.fail("can't read %s: %s", value, err)
					}
					for line := range strings.Lines(text) {
						if line = strings.TrimSpace(line); line != "" && line[0] != '#' && !add(line) {
							return 1
						}
					}
				}
				break letters
			}
		}
	}
	if len(formats) == 0 {
		last = "%07x\n"
		add(wide[:len(wide)-4] + `8/2 "%04x " "\n"`)
	}
	block := 1
	for _, units := range formats {
		n := 0
		for _, u := range units {
			n += u.repeat * u.bytes()
		}
		block = max(block, min(n, 1<<16))
	}
	in := c.dumpInput(files, opts['s'], opts['n'])
	if !in.ok {
		return in.status
	}
	// The last unit of a format is repeated until the block is full.
	for i, units := range formats {
		n := 0
		for _, u := range units {
			n += u.repeat * u.bytes()
		}
		if u := &units[len(units)-1]; u.bytes() > 0 && n < block {
			u.repeat += (block - n) / u.bytes()
		}
		formats[i] = units
	}
	out := bufio.NewWriterSize(c.out, 4096)
	defer out.Flush()
	offset := in.offset
	previous, starred := []byte(nil), false
	line := make([]byte, block)
	for c.alive() {
		clear(line)
		n, _ := io.ReadFull(in, line)
		if n == 0 {
			break
		}
		if n == block && string(previous) == string(line) && !opts.has('v') {
			if !starred {
				out.WriteString("*\n")
			}
			starred = true
			offset += int64(n)
			continue
		}
		starred, previous = false, slices.Clone(line[:n])
		for _, units := range formats {
			at := 0
			for _, u := range units {
				for round := range u.repeat {
					for i, p := range u.pieces {
						if p.kind == "" {
							// Blanks at the end are not printed the last time.
							text := p.text
							if i == len(u.pieces)-1 && round == u.repeat-1 && u.repeat > 1 {
								text = strings.TrimRight(text, " \t")
							}
							if at > n && i == len(u.pieces)-1 && u.bytes() > 0 {
								text = strings.Repeat(" ", len(text))
							}
							out.WriteString(text)
							continue
						}
						if p.size == 0 {
							if p.kind[1] == 'a' {
								out.WriteString(p.shape.integer(offset + int64(at)))
							}
							continue
						}
						if at >= n {
							if p.kind != "_p" {
								fmt.Fprintf(out, "%*s", max(p.shape.width, p.shape.prec), "")
							}
							at += p.size
							continue
						}
						out.WriteString(p.format(line[at:min(block, at+p.size)]))
						at += p.size
					}
				}
			}
		}
		offset += int64(n)
	}
	if last != "" && offset > in.offset {
		fmt.Fprintf(out, last, offset)
	}
	return in.status
}

func (p dumpPiece) format(b []byte) string {
	whole := make([]byte, 8)
	copy(whole, b)
	n := binary.LittleEndian.Uint64(whole)
	switch p.kind {
	case "_p":
		return p.shape.string(printableText(b[:1]))
	case "_c":
		return p.shape.string(escapeByte(b[0]))
	case "_u":
		if int(b[0]) < 32 {
			return p.shape.string(strings.NewReplacer("nl", "lf").Replace(odNames[b[0]]))
		}
		return p.shape.string(escapeByte(b[0]))
	case "c":
		return p.shape.string(string(b[:1]))
	case "s":
		text, _, _ := strings.Cut(string(b), "\x00")
		return p.shape.string(text)
	case "d", "i":
		shift := 64 - 8*len(b)
		return p.shape.integer(int64(n<<shift) >> shift)
	case "e", "E", "f", "g", "G":
		if len(b) == 4 {
			return p.shape.float(float64(math.Float32frombits(uint32(n))))
		}
		return p.shape.float(math.Float64frombits(n))
	}
	return p.shape.integer(int64(n))
}

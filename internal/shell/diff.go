package shell

import (
	"fmt"
	"io"
	"path"
	"slices"
	"strings"

	"honeypot/internal/vfs"
)

// diff and sdiff.

func init() {
	register(map[string]func(*call) int{"diff": diff, "sdiff": diff})
}

// edit is a changed range: lines a1 to a2 of the first file became lines b1 to
// b2 of the second.
type edit struct{ a1, a2, b1, b2 int }

// maxEdits bounds the work for files that have little in common.
const maxEdits = 1500

// edits finds the shortest way from a to b, with the algorithm of Myers.
func edits(a, b []string) []edit {
	start := 0
	for start < len(a) && start < len(b) && a[start] == b[start] {
		start++
	}
	n, m := len(a), len(b)
	for n > start && m > start && a[n-1] == b[m-1] {
		n, m = n-1, m-1
	}
	deleted, inserted := make([]bool, len(a)+1), make([]bool, len(b)+1)
	x, y := n-start, m-start
	limit := min(x+y, maxEdits)
	v := make([]int32, 2*limit+3)
	var steps [][]int32
	found := false
	for d := 0; d <= limit && !found; d++ {
		steps = append(steps, slices.Clone(v[limit+1-d:limit+2+d]))
		for k := -d; k <= d; k += 2 {
			var i int
			if k == -d || k != d && v[limit+1+k-1] < v[limit+1+k+1] {
				i = int(v[limit+1+k+1])
			} else {
				i = int(v[limit+1+k-1]) + 1
			}
			j := i - k
			for i < x && j < y && j >= 0 && a[start+i] == b[start+j] {
				i, j = i+1, j+1
			}
			v[limit+1+k] = int32(i)
			if i >= x && j >= y {
				found = true
				break
			}
		}
	}
	if found {
		i, j := x, y
		for d := len(steps) - 1; d > 0; d-- {
			before := func(k int) int { // the state that round d started with
				if k < -d || k > d {
					return -1
				}
				return int(steps[d][k+d])
			}
			k := i - j
			from := k - 1
			if k == -d || k != d && before(k-1) < before(k+1) {
				from = k + 1
			}
			i = before(from)
			j = i - from
			if from == k+1 {
				inserted[start+j] = true
			} else {
				deleted[start+i] = true
			}
		}
	} else {
		for i := start; i < n; i++ {
			deleted[i] = true
		}
		for j := start; j < m; j++ {
			inserted[j] = true
		}
	}
	slide(a, deleted)
	slide(b, inserted)
	var out []edit
	for i, j := 0, 0; i < len(a) || j < len(b); {
		if !(i < len(a) && deleted[i]) && !(j < len(b) && inserted[j]) {
			i, j = i+1, j+1
			continue
		}
		e := edit{a1: i, b1: j}
		for i < len(a) && deleted[i] {
			i++
		}
		for j < len(b) && inserted[j] {
			j++
		}
		e.a2, e.b2 = i, j
		out = append(out, e)
	}
	return out
}

// slide moves changes among equal lines as far down as possible, as GNU does.
func slide(lines []string, changed []bool) {
	for i := 0; i < len(lines); i++ {
		if !changed[i] {
			continue
		}
		end := i
		for end < len(lines) && changed[end] {
			end++
		}
		for end < len(lines) && !changed[end] && lines[i] == lines[end] {
			changed[i], changed[end] = false, true
			i++
			for end < len(lines) && changed[end] {
				end++
			}
		}
		i = end
	}
}

func diff(c *call) int {
	c = c.renamed(c.args[0])
	for i, arg := range c.args { // -u5 and -5 are old ways to write -U 5
		if digits := strings.TrimLeft(arg, "-uc"); i > 0 && strings.HasPrefix(arg, "-") && digits != "" && strings.Trim(digits, "0123456789") == "" {
			kind := "-U"
			if strings.Contains(arg, "c") {
				kind = "-C"
			}
			c.args[i] = kind + digits
		}
	}
	opts, files, ok := c.options("qsruNabBwiycptTeEU:C:W:x:X:I:L:do:lZ", "brief=q report-identical-files=s recursive=r unified=u new-file=N text=a ignore-space-change=b ignore-blank-lines=B ignore-all-space=w ignore-case=i side-by-side=y context=c exclude=x label=L suppress-common-lines=1 color=2 width=W minimal=d strip-trailing-cr=3 no-dereference=4 show-c-function=p expand-tabs=t ed=e")
	if !ok {
		return 2
	}
	if c.args[0] == "sdiff" {
		if opts.has('s') {
			opts['1'] = ""
			delete(opts, 's')
		}
		opts['y'] = ""
		if opts.has('w') && opts['w'] != "" {
			opts['W'] = opts['w']
		}
	}
	name := c.args[0]
	switch {
	case len(files) < 2:
		c.printfErr("%s: missing operand after '%s'\n%s: Try '%s --help' for more information.\n", name, c.args[len(c.args)-1], name, name)
		return 2
	case len(files) > 2:
		c.printfErr("%s: extra operand '%s'\n%s: Try '%s --help' for more information.\n", name, files[2], name, name)
		return 2
	}
	d := &differ{c: c, opts: opts, color: opts['2'] == "always"}
	from, to := c.isDir(files[0]), c.isDir(files[1])
	switch {
	case from && !to && files[1] != "-":
		files[0] = strings.TrimSuffix(files[0], "/") + "/" + path.Base(files[1])
	case to && !from && files[0] != "-":
		files[1] = strings.TrimSuffix(files[1], "/") + "/" + path.Base(files[0])
	case from && to:
		return d.directories(files[0], files[1], 0)
	}
	return d.files(files[0], files[1], "")
}

type differ struct {
	c     *call
	opts  options
	color bool
}

func (d *differ) directories(a, b string, depth int) int {
	c := d.c
	status := 0
	var lists [2][]vfs.Info
	for i, dir := range []string{a, b} {
		var err error
		if lists[i], err = c.fs.ReadDir(c.cred(), c.abs(dir)); err != nil {
			c.printfErr("diff: %s: %s\n", dir, err)
			return 2
		}
	}
	var names []string
	kinds := [2]map[string]vfs.Info{{}, {}}
	for i, list := range lists {
		for _, f := range list {
			if pattern := d.opts['x']; pattern != "" {
				if skip, _ := path.Match(pattern, f.Name); skip {
					continue
				}
			}
			kinds[i][f.Name] = f
			names = append(names, f.Name)
		}
	}
	slices.Sort(names)
	for _, name := range slices.Compact(names) {
		if !c.alive() || depth > 60 {
			break
		}
		left, inA := kinds[0][name]
		right, inB := kinds[1][name]
		from, to := strings.TrimSuffix(a, "/")+"/"+name, strings.TrimSuffix(b, "/")+"/"+name
		switch {
		case (!inA || !inB) && !d.opts.has('N'):
			dir := a
			if !inA {
				dir = b
			}
			c.printf("Only in %s: %s\n", dir, name)
			status = max(status, 1)
		case left.Kind == vfs.Dir && right.Kind == vfs.Dir && inA && inB:
			if d.opts.has('r') {
				status = max(status, d.directories(from, to, depth+1))
			} else {
				c.printf("Common subdirectories: %s and %s\n", from, to)
			}
		case left.Kind == vfs.Dir && inA && inB:
			c.printf("File %s is a directory while file %s is a regular file\n", from, to)
			status = max(status, 1)
		case right.Kind == vfs.Dir && inA && inB:
			c.printf("File %s is a regular file while file %s is a directory\n", from, to)
			status = max(status, 1)
		default:
			var options []string
			for _, arg := range c.args[1:] {
				if strings.HasPrefix(arg, "-") {
					options = append(options, arg)
				}
			}
			status = max(status, d.files(from, to, strings.Join(append(append([]string{"diff"}, options...), from, to), " ")+"\n"))
		}
	}
	return status
}

func (d *differ) files(from, to, title string) int {
	c, opts := d.c, d.opts
	var data [2]string
	failed := false
	for i, name := range []string{from, to} {
		if name == "-" {
			b, _ := io.ReadAll(io.LimitReader(c.in, maxValue))
			data[i] = string(b)
			continue
		}
		var err error
		if data[i], err = c.readFile(name); err != nil && !opts.has('N') {
			c.printfErr("%s: %s: %s\n", c.args[0], name, err)
			failed = true
		}
	}
	if failed {
		return 2
	}
	same := data[0] == data[1]
	if !same && strings.ContainsRune(data[0][:min(len(data[0]), 32768)]+data[1][:min(len(data[1]), 32768)], 0) && !opts.has('a') {
		if opts.has('q') {
			c.printf("Files %s and %s differ\n", from, to)
			return 1
		}
		c.printf("%sBinary files %s and %s differ\n", title, from, to)
		return 1
	}
	var lines, shown [2][]string
	for i := range data {
		shown[i] = strings.SplitAfter(data[i], "\n")
		if n := len(shown[i]); shown[i][n-1] == "" {
			shown[i] = shown[i][:n-1]
		}
		lines[i] = shown[i]
		if opts.has('b') || opts.has('w') || opts.has('i') || opts.has('3') || opts.has('Z') {
			lines[i] = make([]string, len(shown[i]))
			for j, line := range shown[i] {
				switch {
				case opts.has('w'):
					line = strings.Join(strings.Fields(line), "")
				case opts.has('b'):
					if strings.TrimLeft(line, " \t") != line {
						line = " " + strings.Join(strings.Fields(line), " ")
					} else {
						line = strings.Join(strings.Fields(line), " ")
					}
				case opts.has('Z'), opts.has('3'):
					line = strings.TrimRight(line, " \t\r\n")
				}
				if opts.has('i') {
					line = strings.ToLower(line)
				}
				lines[i][j] = line
			}
		}
	}
	changes := edits(lines[0], lines[1])
	if opts.has('B') {
		blank := func(lines []string) bool {
			return !slices.ContainsFunc(lines, func(s string) bool { return strings.TrimSpace(s) != "" })
		}
		changes = slices.DeleteFunc(changes, func(e edit) bool {
			return blank(shown[0][e.a1:e.a2]) && blank(shown[1][e.b1:e.b2])
		})
	}
	if len(changes) == 0 {
		if opts.has('s') {
			c.printf("Files %s and %s are identical\n", from, to)
		}
		if opts.has('y') && !opts.has('1') {
			d.sideBySide(shown, nil)
		}
		return 0
	}
	if opts.has('q') {
		c.printf("Files %s and %s differ\n", from, to)
		return 1
	}
	c.printf("%s", title)
	switch {
	case opts.has('u') || opts.has('U'):
		d.context(from, to, shown, changes, atLeast(opts['U'], 3), true)
	case opts.has('c') || opts.has('C'):
		d.context(from, to, shown, changes, atLeast(opts['C'], 3), false)
	case opts.has('y'):
		d.sideBySide(shown, changes)
	default:
		for _, e := range changes {
			op := "c"
			if e.a1 == e.a2 {
				op = "a"
			} else if e.b1 == e.b2 {
				op = "d"
			}
			span := func(from, to int) string {
				if to-from > 1 {
					return itoa(from+1) + "," + itoa(to)
				}
				return itoa(max(to, from))
			}
			c.printf("%s\n", d.painted("36", span(e.a1, e.a2)+op+span(e.b1, e.b2)))
			for _, line := range shown[0][e.a1:e.a2] {
				d.line("< ", line)
			}
			if op == "c" {
				c.printf("---\n")
			}
			for _, line := range shown[1][e.b1:e.b2] {
				d.line("> ", line)
			}
		}
	}
	return 1
}

// atLeast reads the value of an option.
func atLeast(text string, otherwise int) int {
	n := 0
	if _, err := fmt.Sscan(text, &n); err != nil || n < 0 {
		return otherwise
	}
	return min(n, 1<<20)
}

func (d *differ) painted(code, text string) string {
	if !d.color {
		return text
	}
	return "\x1b[" + code + "m" + text + "\x1b[0m"
}

func (d *differ) line(mark, line string) {
	if strings.HasSuffix(line, "\n") {
		if code := map[byte]string{'<': "31", '-': "31", '>': "32", '+': "32"}[mark[0]]; d.color && code != "" {
			d.c.printf("\x1b[%sm%s%s\x1b[0m\n", code, mark, strings.TrimSuffix(line, "\n"))
			return
		}
		d.c.printf("%s%s", mark, line)
	} else {
		d.c.printf("%s%s\n\\ No newline at end of file\n", mark, line)
	}
}

func (d *differ) context(from, to string, lines [2][]string, changes []edit, around int, unified bool) {
	c := d.c
	marks := [2]string{"***", "---"}
	if unified {
		marks = [2]string{"---", "+++"}
	}
	for i, name := range []string{from, to} {
		when := c.start
		if info, err := c.fs.Stat(c.cred(), c.abs(name), true); err == nil && name != "-" {
			when = info.ModTime
		}
		if label := d.opts['L']; label != "" && i == 0 {
			c.printf("%s %s\n", marks[i], label)
			continue
		}
		c.printf("%s\n", d.painted("1", fmt.Sprintf("%s %s\t%s", marks[i], name, when.UTC().Format("2006-01-02 15:04:05.000000000 -0700"))))
	}
	a, b := lines[0], lines[1]
	for len(changes) > 0 && c.alive() {
		n := 1
		for n < len(changes) && changes[n].a1-changes[n-1].a2 <= 2*around {
			n++
		}
		group := changes[:n]
		changes = changes[n:]
		first, last := group[0], group[n-1]
		before := min(around, first.a1)
		after := min(around, len(a)-last.a2)
		a1, a2, b1, b2 := first.a1-before, last.a2+after, first.b1-before, last.b2+after
		if unified {
			span := func(from, to int) string {
				switch to - from {
				case 0:
					return itoa(from) + ",0"
				case 1:
					return itoa(from + 1)
				}
				return itoa(from+1) + "," + itoa(to-from)
			}
			c.printf("%s\n", d.painted("36", fmt.Sprintf("@@ -%s +%s @@", span(a1, a2), span(b1, b2))))
			at := a1
			for _, e := range group {
				for ; at < e.a1; at++ {
					d.line(" ", a[at])
				}
				for ; at < e.a2; at++ {
					d.line("-", a[at])
				}
				for _, line := range b[e.b1:e.b2] {
					d.line("+", line)
				}
			}
			for ; at < a2; at++ {
				d.line(" ", a[at])
			}
			continue
		}
		c.printf("***************\n")
		span := func(from, to int) string {
			if to-from <= 1 {
				return itoa(to)
			}
			return itoa(from+1) + "," + itoa(to)
		}
		side := func(lines []string, from, to int, mark string, of func(e edit) (int, int, bool)) {
			if !slices.ContainsFunc(group, func(e edit) bool { x, y, _ := of(e); return y > x }) {
				return
			}
			for at := from; at < to; at++ {
				sign := "  "
				for _, e := range group {
					if x, y, both := of(e); at >= x && at < y {
						if sign = mark; both {
							sign = "! "
						}
					}
				}
				d.line(sign, lines[at])
			}
		}
		c.printf("*** %s ****\n", span(a1, a2))
		side(a, a1, a2, "- ", func(e edit) (int, int, bool) { return e.a1, e.a2, e.b2 > e.b1 })
		c.printf("--- %s ----\n", span(b1, b2))
		side(b, b1, b2, "+ ", func(e edit) (int, int, bool) { return e.b1, e.b2, e.a2 > e.a1 })
	}
}

func (d *differ) sideBySide(lines [2][]string, changes []edit) {
	width := max(atLeast(d.opts['W'], 130), 3)
	// The right half starts at a tab stop.
	right := (width/2 + 4) / 8 * 8
	if right >= width {
		right = width
	}
	half := max(min(right-3, width-right), 0)
	pad := func(col, to int) string {
		var b strings.Builder
		for next := (col/8 + 1) * 8; next <= to; next = (col/8 + 1) * 8 {
			b.WriteByte('\t')
			col = next
		}
		return b.String() + strings.Repeat(" ", max(to-col, 0))
	}
	fit := func(s string, room int) (string, int) {
		s = strings.TrimSuffix(s, "\n")
		col := 0
		for i, r := range s {
			next := col + 1
			if r == '\t' {
				next = (col/8 + 1) * 8
			}
			if next > room {
				return s[:i], col
			}
			col = next
		}
		return s, col
	}
	row := func(left string, sign byte, other string) {
		text, col := fit(left, half)
		second, n := fit(other, half)
		if sign == ' ' {
			if n > 0 {
				text += pad(col, right) + second
			}
			d.c.printf("%s\n", text)
			return
		}
		text += pad(col, right-2) + string(sign)
		if sign != '<' && n > 0 {
			text += "\t" + second
		}
		d.c.printf("%s\n", text)
	}
	at := 0
	common := func(to int) {
		for ; at < to; at++ {
			if !d.opts.has('1') {
				row(lines[0][at], ' ', lines[0][at])
			}
		}
	}
	for _, e := range changes {
		common(e.a1)
		i, j := e.a1, e.b1
		for ; i < e.a2 && j < e.b2; i, j = i+1, j+1 {
			row(lines[0][i], '|', lines[1][j])
		}
		for ; i < e.a2; i++ {
			row(lines[0][i], '<', "")
		}
		for ; j < e.b2; j++ {
			row("", '>', lines[1][j])
		}
		at = e.a2
	}
	common(len(lines[0]))
}

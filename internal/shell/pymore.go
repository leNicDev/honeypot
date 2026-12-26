package shell

import (
	"bytes"
	"compress/flate"
	"compress/gzip"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"hash/adler32"
	"hash/crc32"
	"io"
	"maps"
	"math"
	"math/big"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"honeypot/internal/vfs"
)

// More of the Python library, and how its interpreter is started.

// pyLibrary has the source of the modules that are written in Python.
var pyLibrary = func() map[string]string {
	library := map[string]string{}
	for _, part := range strings.Split("\n"+string(readFile("pylib.txt")), "\n#: ")[1:] {
		name, src, _ := strings.Cut(part, "\n")
		library[name] = src + "\n"
	}
	return library
}()

var pyParsed sync.Map // the syntax trees of pyLibrary, by module

func pyLibraryBody(name string) []*pyNode {
	if body, ok := pyParsed.Load(name); ok {
		return body.([]*pyNode)
	}
	body := pyParse(pyLibrary[name])
	pyParsed.Store(name, body)
	return body
}

// pyDocs are the doc strings of the built-in functions and types.
var pyDocs = func() map[string]any {
	docs := map[string]any{}
	if err := json.Unmarshal(readFile("pydocs.json"), &docs); err != nil {
		panic(err)
	}
	return docs
}()

var pyAttributes = func() map[string]string {
	names := map[string]string{}
	for line := range strings.Lines(string(readFile("pydirs.txt"))) {
		kind, list, _ := strings.Cut(strings.TrimSpace(line), "\t")
		names[kind] = list
	}
	return names
}()

// pyDirs lists the attributes that values of a type have.
func pyDirs(v any) string {
	kind := pyTypeName(v)
	if o, ok := v.(*pyObject); ok {
		if b := o.class.builtin(); b != "" {
			return pyAttributes[b]
		}
		return pyAttributes["object"]
	}
	if list, ok := pyAttributes[kind]; ok {
		return list
	}
	return pyAttributes["object"]
}

// stream is a file object that is written with write or read from r. The
// other result makes it forget what it has read ahead.
func (p *python) stream(name string, convert func(string) any, write func(string) error, r io.Reader) (o *pyObject, forget func()) {
	var rest []byte // read already
	ended := false
	unsupported := func(what string) {
		p.throw(&pyObject{class: pyExceptions["UnsupportedOperation"], attrs: map[string]any{"args": pyTuple{what}, "filename": nil}})
	}
	open := func() {
		if o.attrs["closed"] == true {
			p.raise("ValueError", "I/O operation on closed file.")
		}
	}
	fill := func(want int) {
		if open(); r == nil {
			unsupported("not readable")
		}
		part := make([]byte, 4096)
		for !ended && (want < 0 || len(rest) < want) {
			p.tick()
			n, err := r.Read(part)
			p.alloc(n)
			if rest = append(rest, part[:n]...); len(rest) > maxPyObject {
				p.raise("MemoryError", "")
			}
			ended = err != nil
		}
	}
	line := func() (string, bool) {
		for {
			if i := bytes.IndexByte(rest, '\n'); i >= 0 {
				s := string(rest[:i+1])
				rest = rest[i+1:]
				return s, true
			}
			if ended {
				s := string(rest)
				rest = nil
				return s, s != ""
			}
			fill(len(rest) + 1)
		}
	}
	nothing := pyFn(func([]any, pyKwargs) any { return nil })
	o = p.native("_io.TextIOWrapper", map[string]any{
		"name": name, "closed": false, "errors": "strict", "newlines": nil,
		"write": pyFn(func(args []any, _ pyKwargs) any {
			p.need(args, 1)
			if open(); write == nil {
				unsupported("not writable")
			}
			s, isText := args[0].(string)
			if _, text := convert("").(string); text != isText {
				if text {
					p.raise("TypeError", "write() argument must be str, not %s", pyTypeName(args[0]))
				}
				p.raise("TypeError", "a bytes-like object is required, not '%s'", pyTypeName(args[0]))
			}
			if !isText {
				s = p.text(args[0])
			}
			if err := write(s); err != nil {
				p.osError(err, "")
			}
			if isText {
				return pyInt(runeCount(s))
			}
			return pyInt(len(s))
		}),
		"writelines": pyFn(func(args []any, _ pyKwargs) any {
			p.need(args, 1)
			p.each(args[0], func(v any) bool { p.call(o.attrs["write"], []any{v}, nil); return true })
			return nil
		}),
		"read": pyFn(func(args []any, _ pyKwargs) any {
			want := -1
			if len(args) > 0 && args[0] != nil {
				want = p.int(args[0])
			}
			if fill(want); want < 0 || want > len(rest) {
				want = len(rest)
			}
			s := string(rest[:want])
			rest = rest[want:]
			return convert(s)
		}),
		"readline": pyFn(func([]any, pyKwargs) any { open(); s, _ := line(); return convert(s) }),
		"readlines": pyFn(func([]any, pyKwargs) any {
			result := &pyList{}
			for s, ok := line(); ok; s, ok = line() {
				p.alloc(64)
				result.items = append(result.items, convert(s))
			}
			return result
		}),
		"close": pyFn(func([]any, pyKwargs) any { o.attrs["closed"] = true; return nil }),
		"flush": nothing, "reconfigure": nothing,
		"fileno":    pyFn(func([]any, pyKwargs) any { return pyInt(3) }),
		"isatty":    pyFn(func([]any, pyKwargs) any { return false }),
		"readable":  pyFn(func([]any, pyKwargs) any { return r != nil }),
		"writable":  pyFn(func([]any, pyKwargs) any { return write != nil }),
		"seekable":  pyFn(func([]any, pyKwargs) any { return o.attrs["seek"] != nil }),
		"__enter__": pyFn(func([]any, pyKwargs) any { open(); return o }),
		"__exit__":  pyFn(func([]any, pyKwargs) any { o.attrs["closed"] = true; return nil }),
		"  lines":   func() (any, bool) { open(); s, more := line(); return convert(s), more },
		"  left":    func() int { return len(rest) },
	})
	o.attrs["read1"] = o.attrs["read"]
	return o, func() { rest, ended = nil, false }
}

func (p *python) file(name string, convert func(string) any, write func(string) error, r io.Reader) *pyObject {
	o, _ := p.stream(name, convert, write, r)
	return o
}

// environment is what programs that a script runs find in theirs.
func (p *python) environment(sub *Shell, given any) {
	var d *pyDict
	if v, ok := plain(given).(*pyDict); ok {
		d = v
	} else if m := p.modules["os"]; m != nil {
		d, _ = plain(m.attrs["environ"]).(*pyDict)
	}
	if d == nil {
		return
	}
	wanted := map[string]string{}
	for i, key := range d.keys {
		if value, ok := d.vals[i].(string); ok {
			wanted[p.str(key)] = value
		}
	}
	for _, name := range sub.exported() {
		if _, ok := wanted[name]; !ok {
			delete(sub.vars, name)
		}
	}
	for name, value := range wanted {
		if sub.vars[name].String() != value && len(name) < 1000 {
			sub.export(name, value)
		}
	}
}

// signals lets handlers run.
type pySignals struct {
	handlers map[int]any
	alarm    time.Time
	every    time.Duration
}

func (p *python) deliver(signal int) {
	handler := p.signals.handlers[signal]
	if f, ok := handler.(*big.Int); ok {
		if f.Sign() > 0 { // ignored
			return
		}
		handler = nil
	}
	if handler == nil {
		p.stdout = nil
		p.c.signal.Store(int32(signal))
		panic(pyExit{128 + signal})
	}
	p.call(handler, []any{pyInt(signal), nil}, nil)
}

// rest lets time pass, up to the next alarm.
func (p *python) wakeUp() <-chan struct{} {
	if p.awaits {
		return p.woken
	}
	return nil
}

func (p *python) rest(d time.Duration) {
	until := time.Now().Add(d)
	for {
		at := p.signals.alarm
		if at.IsZero() || at.After(until) {
			if d = time.Until(until); d > 0 {
				p.fork.spend(d)
				p.c.waitFor(d, p.wakeUp())
			}
			break
		}
		if d = time.Until(at); d > 0 && p.c.waitFor(d, p.wakeUp()) {
			break
		}
		if p.signals.alarm = (time.Time{}); p.signals.every > 0 {
			p.signals.alarm = time.Now().Add(p.signals.every)
		}
		p.steps = 64
		p.tick()
		p.deliver(14)
	}
	p.steps = 64
	p.tick()
}

func pyDigits(p *python, v any) *big.Int {
	i, ok := pyInteger(v)
	if !ok {
		p.throw(&pyObject{class: pyExceptions["StructError"], attrs: map[string]any{"args": pyTuple{"required argument is not an integer"}}})
	}
	return i
}

type pyField struct {
	code  byte
	count int
	size  int
}

// layout reads a format of the module struct.
func (p *python) layout(v any) (fields []pyField, order binary.ByteOrder, size int) {
	format := p.text(v)
	order = binary.LittleEndian
	native := true
	if format != "" && strings.IndexByte("@=<>!", format[0]) >= 0 {
		native = format[0] == '@'
		if format[0] == '>' || format[0] == '!' {
			order = binary.BigEndian
		}
		format = format[1:]
	}
	fail := func(text string) {
		p.throw(&pyObject{class: pyExceptions["StructError"], attrs: map[string]any{"args": pyTuple{text}}})
	}
	sizes := map[byte]int{'x': 1, 'c': 1, 'b': 1, 'B': 1, '?': 1, 'h': 2, 'H': 2, 'i': 4, 'I': 4, 'l': 4, 'L': 4, 'q': 8, 'Q': 8, 'n': 8, 'N': 8, 'P': 8, 'e': 2, 'f': 4, 'd': 8, 's': 1, 'p': 1}
	count := -1
	for i := 0; i < len(format); i++ {
		ch := format[i]
		switch {
		case ch >= '0' && ch <= '9':
			if count = max(count, 0)*10 + int(ch-'0'); count > maxPyObject {
				fail("total struct size too long")
			}
			continue
		case ch == ' ' || ch == '\n' || ch == '\t':
			continue
		}
		n := sizes[ch]
		if n == 0 {
			fail("bad char in struct format")
		}
		if native && (ch == 'l' || ch == 'L') {
			n = 8
		}
		if count < 0 {
			count = 1
		}
		if native && size%n != 0 {
			pad := n - size%n
			fields, size = append(fields, pyField{'x', pad, 1}), size+pad
		}
		fields = append(fields, pyField{ch, count, n})
		if size += n * count; size > maxPyObject {
			fail("total struct size too long")
		}
		count = -1
	}
	return fields, order, size
}

func pyStruct(p *python, m map[string]any) {
	fail := func(format string, args ...any) {
		p.throw(&pyObject{class: pyExceptions["StructError"], attrs: map[string]any{"args": pyTuple{fmt.Sprintf(format, args...)}}})
	}
	pack := func(format any, values []any) pyBytes {
		fields, order, size := p.layout(format)
		p.alloc(size)
		want := 0
		for _, f := range fields {
			switch f.code {
			case 'x':
			case 's', 'p':
				want++
			default:
				want += f.count
			}
		}
		if want != len(values) {
			fail("pack expected %d items for packing (got %d)", want, len(values))
		}
		out := make([]byte, 0, size)
		put := func(v uint64, n int) {
			var b [8]byte
			if order == binary.ByteOrder(binary.LittleEndian) {
				binary.LittleEndian.PutUint64(b[:], v)
				out = append(out, b[:n]...)
			} else {
				binary.BigEndian.PutUint64(b[:], v)
				out = append(out, b[8-n:]...)
			}
		}
		for _, f := range fields {
			if f.code == 'x' {
				out = append(out, make([]byte, f.count)...)
				continue
			}
			if f.code == 's' || f.code == 'p' {
				b, ok := plainBytes(values[0])
				if !ok {
					fail("argument for 's' must be a bytes object")
				}
				values = values[1:]
				part := make([]byte, f.count)
				copy(part, b)
				out = append(out, part...)
				continue
			}
			for range f.count {
				v := values[0]
				values = values[1:]
				switch f.code {
				case 'c':
					b, ok := plainBytes(v)
					if !ok || len(b) != 1 {
						fail("char format requires a bytes object of length 1")
					}
					out = append(out, b...)
				case '?':
					put(uint64(boolInt(p.truth(v))), 1)
				case 'f', 'd', 'e':
					x, ok := pyFloat(v)
					if !ok {
						fail("required argument is not a float")
					}
					if f.code == 'd' {
						put(math.Float64bits(x), 8)
					} else {
						put(uint64(math.Float32bits(float32(x))), 4)
					}
				default:
					i := pyDigits(p, v)
					bits := uint(f.size * 8)
					low, high := new(big.Int), new(big.Int).Lsh(big.NewInt(1), bits)
					if f.code >= 'a' {
						high.Rsh(high, 1)
						low.Neg(high)
					}
					if i.Cmp(low) < 0 || i.Cmp(high) >= 0 {
						if high.Sub(high, big.NewInt(1)); f.size == 8 {
							fail("argument out of range")
						}
						fail("'%c' format requires %s <= number <= %s", f.code, low, high)
					}
					put(new(big.Int).And(i, new(big.Int).SetUint64(math.MaxUint64)).Uint64(), f.size)
				}
			}
		}
		return pyBytes(out)
	}
	unpack := func(format any, data string) pyTuple {
		fields, order, _ := p.layout(format)
		result := pyTuple{}
		for _, f := range fields {
			if f.code == 'x' {
				data = data[f.count:]
				continue
			}
			if f.code == 's' || f.code == 'p' {
				result, data = append(result, pyBytes(data[:f.count])), data[f.count:]
				continue
			}
			for range f.count {
				p.alloc(32)
				part := []byte(data[:f.size])
				data = data[f.size:]
				b := make([]byte, 8)
				var u uint64
				if order == binary.ByteOrder(binary.LittleEndian) {
					copy(b, part)
					u = binary.LittleEndian.Uint64(b)
				} else {
					copy(b[8-len(part):], part)
					u = binary.BigEndian.Uint64(b)
				}
				switch {
				case f.code == 'c':
					result = append(result, pyBytes(part))
				case f.code == '?':
					result = append(result, u != 0)
				case f.code == 'd':
					result = append(result, math.Float64frombits(u))
				case f.code == 'f' || f.code == 'e':
					result = append(result, float64(math.Float32frombits(uint32(u))))
				case f.code >= 'a':
					shift := 64 - 8*f.size
					result = append(result, big.NewInt(int64(u<<shift)>>shift))
				default:
					result = append(result, new(big.Int).SetUint64(u))
				}
			}
		}
		return result
	}
	from := func(format, source any, at int) any {
		b, ok := plainBytes(source)
		if !ok {
			p.raise("TypeError", "a bytes-like object is required, not '%s'", pyTypeName(source))
		}
		_, _, size := p.layout(format)
		if at < 0 {
			if len(b) != size {
				fail("unpack requires a buffer of %d bytes", size)
			}
			at = 0
		}
		if at+size > len(b) {
			fail("unpack_from requires a buffer of at least %d bytes for unpacking %d bytes at offset %d (actual buffer size is %d)", at+size, size, at, len(b))
		}
		return unpack(format, b[at:at+size])
	}
	functions := func(m map[string]any, format func(args []any) (any, []any)) {
		m["pack"] = pyFn(func(args []any, _ pyKwargs) any { f, args := format(args); return pack(f, args) })
		m["unpack"] = pyFn(func(args []any, _ pyKwargs) any {
			f, args := format(args)
			p.need(args, 1)
			return from(f, args[0], -1)
		})
		m["unpack_from"] = pyFn(func(args []any, kw pyKwargs) any {
			f, args := format(args)
			p.need(args, 1)
			return from(f, args[0], p.int(arg(args, kw, 1, "offset", pyInt(0))))
		})
		m["pack_into"] = pyFn(func(args []any, _ pyKwargs) any {
			f, args := format(args)
			p.need(args, 2)
			a, ok := args[0].(*pyArray)
			at := p.int(args[1])
			data := pack(f, args[2:])
			if !ok || at < 0 || at+len(data) > len(a.data) {
				fail("pack_into requires a buffer of at least %d bytes", at+len(data))
			}
			copy(a.data[at:], data)
			return nil
		})
		m["iter_unpack"] = pyFn(func(args []any, _ pyKwargs) any {
			f, args := format(args)
			p.need(args, 1)
			b, _ := plainBytes(args[0])
			_, _, size := p.layout(f)
			if size == 0 || len(b)%size != 0 {
				fail("iterative unpacking requires a buffer of a multiple of %d bytes", size)
			}
			return lazily(func() (any, bool) {
				if b == "" {
					return nil, false
				}
				part := b[:size]
				b = b[size:]
				return unpack(f, part), true
			})
		})
	}
	functions(m, func(args []any) (any, []any) { p.need(args, 1); return args[0], args[1:] })
	m["calcsize"] = pyFn(func(args []any, _ pyKwargs) any { p.need(args, 1); _, _, size := p.layout(args[0]); return pyInt(size) })
	m["error"] = pyExceptions["StructError"]
	m["Struct"] = pyFn(func(args []any, _ pyKwargs) any {
		p.need(args, 1)
		_, _, size := p.layout(args[0])
		attrs := map[string]any{"format": args[0], "size": pyInt(size)}
		functions(attrs, func(with []any) (any, []any) { return args[0], with })
		return p.native("_struct.Struct", attrs)
	})
}

func plainBytes(v any) (string, bool) {
	b, ok := plain(v).(pyBytes)
	return string(b), ok
}

var pyHashes = map[string]struct {
	sum         func(b []byte) []byte
	size, block int
}{
	"md5":    {md5Sum, 16, 64},
	"sha1":   {func(b []byte) []byte { s := sha1.Sum(b); return s[:] }, 20, 64},
	"sha224": {func(b []byte) []byte { s := sha256.Sum224(b); return s[:] }, 28, 64},
	"sha256": {func(b []byte) []byte { s := sha256.Sum256(b); return s[:] }, 32, 64},
	"sha384": {func(b []byte) []byte { s := sha512.Sum384(b); return s[:] }, 48, 128},
	"sha512": {func(b []byte) []byte { s := sha512.Sum512(b); return s[:] }, 64, 128},
}

func pyHashlib(p *python, m map[string]any) {
	data := func(args []any) string {
		if len(args) == 0 {
			return ""
		}
		b, ok := plainBytes(args[0])
		if !ok {
			if _, text := args[0].(string); text {
				p.raise("TypeError", "Strings must be encoded before hashing")
			}
			p.raise("TypeError", "object supporting the buffer API required")
		}
		return b
	}
	var hash func(name, content string) any
	hash = func(name, content string) any {
		kind := pyHashes[name]
		sum := func() []byte { return kind.sum([]byte(content)) }
		return p.native("_hashlib.HASH", map[string]any{"name": name, "  repr": fmt.Sprintf("<%s _hashlib.HASH object @ %s>", name, pyAddress(&kind)), "digest_size": pyInt(kind.size), "block_size": pyInt(kind.block),
			"update": pyFn(func(args []any, _ pyKwargs) any {
				p.need(args, 1)
				more := data(args)
				p.alloc(len(content) + len(more))
				content += more
				return nil
			}),
			"copy":      pyFn(func([]any, pyKwargs) any { return hash(name, content) }),
			"digest":    pyFn(func([]any, pyKwargs) any { return pyBytes(sum()) }),
			"hexdigest": pyFn(func([]any, pyKwargs) any { return hex.EncodeToString(sum()) })})
	}
	names := &pyDict{set: true}
	for name := range pyHashes {
		p.put(names, name, nil)
		m[name] = pyFn(func(args []any, _ pyKwargs) any { return hash(name, data(args)) })
	}
	m["algorithms_available"], m["algorithms_guaranteed"] = names, names
	m["new"] = pyFn(func(args []any, kw pyKwargs) any {
		p.need(args, 1)
		name := strings.ToLower(p.string(args[0]))
		if _, ok := pyHashes[name]; !ok {
			p.raise("ValueError", "unsupported hash type %s", name)
		}
		return hash(name, data(args[1:]))
	})
	m["file_digest"] = pyFn(func(args []any, _ pyKwargs) any {
		p.need(args, 2)
		return hash(p.string(args[1]), p.text(p.call(p.attr(args[0], "read"), nil, nil)))
	})
	m["pbkdf2_hmac"] = pyFn(func(args []any, _ pyKwargs) any { panic(pyUnsupported{"pbkdf2_hmac"}) })
}

// Dates.

func (p *python) timeOf(v any) time.Time {
	if v == nil {
		return time.Now().UTC()
	}
	t, ok := plain(v).(pyTuple)
	if !ok {
		p.raise("TypeError", "Tuple or struct_time argument required")
	}
	if len(t) < 6 {
		p.raise("TypeError", "function takes exactly 9 arguments (%d given)", len(t))
	}
	return time.Date(p.int(t[0]), time.Month(p.int(t[1])), p.int(t[2]), p.int(t[3]), p.int(t[4]), p.int(t[5]), 0, time.UTC)
}

func (p *python) structTime(t time.Time) any {
	return p.record("time.struct_time", []string{"tm_year", "tm_mon", "tm_mday", "tm_hour", "tm_min", "tm_sec", "tm_wday", "tm_yday", "tm_isdst"},
		pyInt(t.Year()), pyInt(int(t.Month())), pyInt(t.Day()), pyInt(t.Hour()), pyInt(t.Minute()), pyInt(t.Second()), pyInt((int(t.Weekday())+6)%7), pyInt(t.YearDay()), pyInt(0))
}

func pyMoreTime(p *python, m map[string]any) {
	at := func(args []any) time.Time {
		if len(args) == 0 || args[0] == nil {
			return time.Now().UTC()
		}
		f, ok := pyFloat(args[0])
		if !ok {
			p.raise("TypeError", "'%s' object cannot be interpreted as an integer", pyTypeName(args[0]))
		}
		return time.Unix(int64(math.Floor(f)), 0).UTC()
	}
	const ctime = "Mon Jan _2 15:04:05 2006"
	m["gmtime"] = pyFn(func(args []any, _ pyKwargs) any { return p.structTime(at(args)) })
	m["localtime"] = m["gmtime"]
	m["mktime"] = pyFn(func(args []any, _ pyKwargs) any { p.need(args, 1); return float64(p.timeOf(args[0]).Unix()) })
	m["ctime"] = pyFn(func(args []any, _ pyKwargs) any { return at(args).Format(ctime) })
	m["asctime"] = pyFn(func(args []any, _ pyKwargs) any { return p.timeOf(append(args, nil)[0]).Format(ctime) })
	m["strftime"] = pyFn(func(args []any, _ pyKwargs) any {
		p.need(args, 1)
		return p.strftime(p.string(args[0]), p.timeOf(append(args, nil)[1]))
	})
	m["struct_time"] = pyFn(func(args []any, _ pyKwargs) any { p.need(args, 1); return p.structTime(p.timeOf(args[0])) })
	m["tzset"] = pyFn(func([]any, pyKwargs) any { return nil })
	m["daylight"], m["altzone"] = pyInt(0), pyInt(0)
	m["perf_counter_ns"] = pyFn(func([]any, pyKwargs) any { return big.NewInt(p.c.uptime().Nanoseconds()) })
	m["monotonic_ns"], m["process_time_ns"] = m["perf_counter_ns"], m["perf_counter_ns"]
	parse := func(args []any) time.Time {
		p.need(args, 2)
		text, format := p.string(args[0]), p.string(args[1])
		var layout strings.Builder
		layouts := map[byte]string{'Y': "2006", 'm': "1", 'd': "2", 'H': "15", 'M': "4", 'S': "5", 'y': "06", 'b': "Jan", 'h': "Jan", 'B': "January", 'a': "Mon", 'A': "Monday", 'I': "3", 'p': "PM", 'j': "002",
			'Z': "MST", 'z': "-0700", 'T': "15:4:5", 'D': "1/2/06", 'F': "2006-1-2", 'c': "Mon Jan 2 15:4:5 2006", 'x': "1/2/06", 'X': "15:4:5", '%': "%"}
		for i := 0; i < len(format); i++ {
			if format[i] != '%' || i+1 == len(format) {
				layout.WriteByte(format[i])
				continue
			}
			i++
			switch {
			case format[i] == 'f': // taken after the seconds without being asked
				s := strings.TrimSuffix(layout.String(), ".")
				layout.Reset()
				layout.WriteString(s)
			case layouts[format[i]] == "":
				p.raise("ValueError", "'%c' is a bad directive in format '%s'", format[i], format)
			default:
				layout.WriteString(layouts[format[i]])
			}
		}
		t, err := time.Parse(strings.Join(strings.Fields(layout.String()), " "), strings.Join(strings.Fields(text), " "))
		if err != nil {
			if strings.Contains(err.Error(), "extra text") {
				p.raise("ValueError", "unconverted data remains: %s", strings.Trim(err.Error()[strings.LastIndex(err.Error(), "extra text: ")+12:], `"`))
			}
			p.raise("ValueError", "time data %s does not match format %s", p.repr(text), p.repr(format))
		}
		if t.Year() == 0 {
			t = t.AddDate(1900, 0, 0)
		}
		return t
	}
	m["strptime"] = pyFn(func(args []any, _ pyKwargs) any {
		if len(args) == 1 {
			args = append(args, "%a %b %d %H:%M:%S %Y")
		}
		return p.structTime(parse(args))
	})
	m["_strptime"] = pyFn(func(args []any, _ pyKwargs) any {
		t := parse(args)
		return pyTuple{pyInt(t.Year()), pyInt(int(t.Month())), pyInt(t.Day()), pyInt(t.Hour()), pyInt(t.Minute()), pyInt(t.Second()), pyInt(t.Nanosecond() / 1000)}
	})
	m["sleep"] = pyFn(func(args []any, _ pyKwargs) any {
		p.need(args, 1)
		f, ok := pyFloat(args[0])
		if !ok {
			p.raise("TypeError", "'%s' object cannot be interpreted as an integer", pyTypeName(args[0]))
		}
		if f < 0 {
			p.raise("ValueError", "sleep length must be non-negative")
		}
		d := time.Duration(min(f, 1e6) * float64(time.Second))
		if p.fork.replaying() {
			return nil
		}
		if d == 0 {
			p.tick()
			return nil
		}
		p.pause(func() bool { return false }, time.Now().Add(d))
		return nil
	})
}

func (p *python) sizeOf(v any) int {
	switch v := v.(type) {
	case nil:
		return 16
	case bool, float64:
		return 24 + 4*boolInt(v == true || v == false)
	case string:
		size := 49 + len(v)
		for _, r := range v {
			if r > 127 {
				return 58 + 2*runeCount(v)
			}
		}
		return size
	case pyBytes:
		return 33 + len(v)
	case *big.Int:
		return 24 + 4*max(1, (v.BitLen()+29)/30)
	case pyTuple:
		return 40 + 8*len(v)
	case *pyList:
		return 56 + 8*((len(v.items)+1)/2*2)
	case *pyDict:
		if v.set {
			return 216
		} else if len(v.keys) == 0 {
			return 64
		}
		return 184
	case *pyFunc:
		return 160
	}
	return 48
}

func init() {
	nothing := pyFn(func([]any, pyKwargs) any { return nil })
	extend := func(name string, fill func(p *python, m map[string]any)) {
		before := pyModules[name]
		pyModules[name] = func(p *python, m map[string]any) {
			if before != nil {
				before(p, m)
			}
			fill(p, m)
		}
	}
	for _, name := range []string{"datetime", "threading", "urllib.parse"} {
		delete(pyModules, name)
	}
	pyModules["struct"] = pyStruct
	pyModules["hashlib"] = pyHashlib
	extend("time", pyMoreTime)
	extend("socket", pyMoreSocket)
	extend("os", pyMoreOS)
	extend("sys", func(p *python, m map[string]any) {
		m["version_info"] = p.record("sys.version_info", []string{"major", "minor", "micro", "releaselevel", "serial"}, pyInt(3), pyInt(12), pyInt(3), "final", pyInt(0))
		m["flags"] = p.record("sys.flags", []string{"debug", "inspect", "interactive", "optimize", "dont_write_bytecode", "no_user_site", "no_site", "ignore_environment", "verbose", "bytes_warning", "quiet", "hash_randomization", "isolated", "dev_mode", "utf8_mode", "warn_default_encoding", "safe_path", "int_max_str_digits"},
			pyInt(0), pyInt(0), pyInt(0), pyInt(0), pyInt(0), pyInt(0), pyInt(0), pyInt(0), pyInt(0), pyInt(0), pyInt(0), pyInt(1), pyInt(0), false, pyInt(0), pyInt(0), false, pyInt(4300))
		m["float_info"] = p.record("sys.float_info", []string{"max", "max_exp", "max_10_exp", "min", "min_exp", "min_10_exp", "dig", "mant_dig", "epsilon", "radix", "rounds"},
			math.MaxFloat64, pyInt(1024), pyInt(308), 2.2250738585072014e-308, pyInt(-1021), pyInt(-307), pyInt(15), pyInt(53), 2.220446049250313e-16, pyInt(2), pyInt(1))
		m["implementation"] = p.native("types.SimpleNamespace", map[string]any{"name": "cpython", "cache_tag": "cpython-312", "version": m["version_info"], "hexversion": pyInt(0x030c03f0), "_multiarch": "x86_64-linux-gnu",
			"  repr": "namespace(name='cpython', cache_tag='cpython-312', version=" + p.repr(m["version_info"]) + ", hexversion=51119088, _multiarch='x86_64-linux-gnu')"})
		m["maxunicode"], m["copyright"], m["exec_prefix"], m["base_prefix"], m["base_exec_prefix"], m["api_version"], m["float_repr_style"] = pyInt(0x10ffff), "Copyright (c) 2001-2023 Python Software Foundation.", "/usr", "/usr", "/usr", pyInt(1013), "short"
		m["dont_write_bytecode"], m["warnoptions"], m["ps1"], m["ps2"], m["pycache_prefix"], m["platlibdir"] = false, &pyList{}, ">>> ", "... ", nil, "lib"
		m["getsizeof"] = pyFn(func(args []any, _ pyKwargs) any { p.need(args, 1); return pyInt(p.sizeOf(args[0])) })
		m["getrefcount"] = pyFn(func([]any, pyKwargs) any { return pyInt(2) })
		m["intern"] = pyFn(func(args []any, _ pyKwargs) any { p.need(args, 1); return args[0] })
		m["getswitchinterval"] = pyFn(func([]any, pyKwargs) any { return 0.005 })
		m["is_finalizing"] = pyFn(func([]any, pyKwargs) any { return false })
		m["_getframe"] = pyFn(func(args []any, _ pyKwargs) any {
			f := p.frame()
			return p.native("frame", map[string]any{"f_lineno": pyInt(f.line), "f_globals": p.namespace(f.globals), "f_locals": p.namespace(f.vars), "f_back": nil,
				"f_code": p.native("code", map[string]any{"co_name": f.name, "co_filename": cmpOr(f.file, p.script)})})
		})
		m["exception"] = pyFn(func([]any, pyKwargs) any {
			if e := p.handled(); e != nil {
				return e
			}
			return nil
		})
		m["excepthook"], m["displayhook"], m["audit"], m["addaudithook"] = nothing, nothing, nothing, nothing
		if p.source != nil {
			dir := path.Dir(path.Clean(p.c.abs(p.script)))
			m["path"].(*pyList).items[0] = dir
		} else if len(p.argv) > 0 && p.argv[0] != "-c" && p.argv[0] != "" && p.argv[0] != "-" {
			m["path"].(*pyList).items[0] = p.c.cwd
		}
		stderr := m["stderr"].(*pyObject)
		for _, name := range []string{"stdin", "stdout", "stderr"} {
			o := m[name].(*pyObject)
			mode := "w"
			if name == "stdin" {
				mode = "r"
			}
			o.attrs["encoding"], o.attrs["mode"] = "utf-8", mode
			o.attrs["  repr"] = fmt.Sprintf("<_io.TextIOWrapper name='<%s>' mode='%s' encoding='utf-8'>", name, mode)
		}
		raw := func(s string) any { return pyBytes(s) }
		stderr.attrs["buffer"] = p.file("<stderr>", raw, func(s string) error { p.complain(s); return nil }, nil)
		stdout := m["stdout"].(*pyObject)
		buffer := p.file("<stdout>", raw, func(s string) error { p.write(s); return nil }, nil)
		buffer.attrs["flush"] = stdout.attrs["flush"]
		stdout.attrs["buffer"] = buffer
		for _, name := range []string{"stdin", "stdout", "stderr"} {
			m["__"+name+"__"] = m[name]
		}
		modules := &pyDict{}
		for _, name := range slices.Sorted(maps.Keys(p.modules)) {
			p.put(modules, name, p.modules[name])
		}
		for _, name := range strings.Fields("_frozen_importlib _imp _thread _warnings _weakref _io marshal posix _frozen_importlib_external time zipimport _codecs codecs encodings.aliases encodings encodings.utf_8 _signal _abc abc io _stat stat _collections_abc genericpath posixpath os.path os _sitebuiltins apport_python_hook sitecustomize site") {
			if p.modules[name] == nil {
				p.put(modules, name, &pyModule{name: name, attrs: map[string]any{"__name__": name}})
			}
		}
		main := &pyModule{name: "__main__", attrs: p.globals}
		p.modules["__main__"] = main
		p.put(modules, "__main__", main)
		m["modules"] = modules
	})
	extend("subprocess", func(p *python, m map[string]any) {
		m["Popen"] = &pyClass{name: "Popen", module: "subprocess", native: true, attrs: map[string]any{}, make: func(args []any, kw pyKwargs) any { return p.popen(args, kw) }}
		m["list2cmdline"] = pyFn(func(args []any, _ pyKwargs) any { p.need(args, 1); return p.join(" ", args[0]) })
	})
	extend("signal", func(p *python, m map[string]any) {
		pyConst(m, map[string]int{"SIGTRAP": 5, "SIGABRT": 6, "SIGBUS": 7, "SIGFPE": 8, "SIGSEGV": 11, "SIGILL": 4, "SIGUSR2": 12, "SIGCONT": 18, "SIGSTOP": 19, "SIGTSTP": 20, "SIGTTIN": 21, "SIGTTOU": 22, "SIGWINCH": 28, "SIGIO": 29, "SIGSYS": 31, "ITIMER_REAL": 0, "SIG_BLOCK": 0, "SIG_UNBLOCK": 1, "SIG_SETMASK": 2, "NSIG": 65})
		if p.signals.handlers == nil {
			p.signals.handlers = map[int]any{}
		}
		m["signal"] = pyFn(func(args []any, _ pyKwargs) any {
			p.need(args, 2)
			n := p.int(args[0])
			if n < 1 || n > 64 {
				p.raise("ValueError", "signal number out of range")
			}
			if n == 9 || n == 19 {
				p.osError(vfs.Error("Invalid argument"), "")
			}
			before := p.signals.handlers[n]
			if p.signals.handlers[n] = args[1]; before == nil {
				return pyInt(0)
			}
			return before
		})
		m["getsignal"] = pyFn(func(args []any, _ pyKwargs) any {
			p.need(args, 1)
			if h := p.signals.handlers[p.int(args[0])]; h != nil {
				return h
			}
			return pyInt(0)
		})
		set := func(d, every float64) any {
			left := time.Until(p.signals.alarm).Seconds()
			p.signals.alarm, p.signals.every = time.Time{}, 0
			if d > 0 {
				p.signals.alarm = time.Now().Add(time.Duration(min(d, 1e6) * float64(time.Second)))
				p.signals.every = time.Duration(min(max(every, 0), 1e6) * float64(time.Second))
			}
			return max(0, left)
		}
		m["alarm"] = pyFn(func(args []any, _ pyKwargs) any {
			p.need(args, 1)
			return pyInt(int(math.Ceil(set(float64(p.int(args[0])), 0).(float64))))
		})
		m["setitimer"] = pyFn(func(args []any, _ pyKwargs) any {
			p.need(args, 2)
			f, _ := pyFloat(args[1])
			every, _ := pyFloat(append(args, pyInt(0))[2])
			return pyTuple{set(f, every), 0.0}
		})
		m["pause"] = pyFn(func([]any, pyKwargs) any {
			p.pause(func() bool { return false }, time.Now().Add(1e6*time.Second))
			return nil
		})
		m["raise_signal"] = pyFn(func(args []any, _ pyKwargs) any { p.need(args, 1); p.deliver(p.int(args[0])); return nil })
		m["strsignal"] = pyFn(func(args []any, _ pyKwargs) any {
			p.need(args, 1)
			return map[int]string{1: "Hangup", 2: "Interrupt", 9: "Killed", 14: "Alarm clock", 15: "Terminated"}[p.int(args[0])]
		})
		m["siginterrupt"], m["pthread_sigmask"], m["set_wakeup_fd"] = nothing, nothing, nothing
	})
	extend("threading", func(p *python, m map[string]any) {
		m["_start"] = pyFn(func(args []any, _ pyKwargs) any {
			p.need(args, 4)
			t := p.startThread(p.str(args[0]), p.truth(args[1]), func() { p.call(args[2], nil, nil) }, args[3])
			_ = t
			return nil
		})
		m["_wait"] = pyFn(func(args []any, _ pyKwargs) any {
			p.need(args, 1)
			until := time.Time{}
			if t := append(args, nil)[1]; t != nil {
				f, _ := pyFloat(t)
				until = time.Now().Add(time.Duration(min(max(f, 0), 1e6) * float64(time.Second)))
			}
			return p.pause(func() bool { return p.truth(p.call(args[0], nil, nil)) }, until)
		})
		m["_current"] = pyFn(func([]any, pyKwargs) any {
			if t := p.threads.current; t != nil {
				return t.object
			}
			return nil
		})
		m["_alive"] = pyFn(func([]any, pyKwargs) any {
			l := &pyList{}
			for _, t := range p.threads.list {
				l.items = append(l.items, t.object)
			}
			return l
		})
		m["excepthook"], m["settrace"], m["stack_size"] = nothing, nothing, nothing
	})
	extend("_thread", func(p *python, m map[string]any) {
		m["start_new_thread"] = pyFn(func(args []any, _ pyKwargs) any {
			p.need(args, 2)
			p.startThread("Thread", true, func() { p.call(args[0], p.items(args[1]), nil) }, nil)
			return pyInt(140000000000000)
		})
	})
	extend("asyncio", func(p *python, m map[string]any) {
		m["_await"] = pyFn(func(args []any, _ pyKwargs) any { p.need(args, 1); return p.await(args[0]) })
	})
	extend("http.client", func(p *python, m map[string]any) {
		m["_http"] = pyFn(func(args []any, _ pyKwargs) any {
			p.need(args, 1)
			target := p.string(args[0])
			u, port := parseURL(target)
			if u == nil {
				p.raise("ValueError", "invalid URL")
			}
			ip := p.resolve(u.Hostname())
			if err := p.c.unavailable(u, ip, port, 0); err != nil {
				p.osError(err, "")
			}
			return p.response(p.c.fetch(u, elfName(path.Base(u.Path))), target)
		})
	})
	extend("errno", func(p *python, m map[string]any) {
		codes := &pyDict{}
		for n, e := range pyErrors {
			if e.name != "" {
				m[e.name] = pyInt(n)
				p.put(codes, pyInt(n), e.name)
			}
		}
		m["errorcode"], m["EWOULDBLOCK"] = codes, pyInt(11)
	})
	extend("zlib", func(p *python, m map[string]any) {
		m["error"] = pyExceptions["ZlibError"]
		decompress := m["decompress"]
		m["decompress"] = pyFn(func(args []any, kw pyKwargs) any {
			p.need(args, 1)
			b := p.text(args[0])
			if wbits, ok := arg(args, kw, 1, "wbits", nil).(*big.Int); ok && (wbits.Int64() > 15 || wbits.Int64() < 0) {
				if wbits.Int64() > 15 && strings.HasPrefix(b, "\x1f\x8b") {
					return p.call(p.importModule("gzip").attrs["decompress"], args[:1], nil)
				}
				return p.inflate(newDeflate(b))
			}
			if len(b) < 2 || (int(b[0])<<8+int(b[1]))%31 != 0 || b[0]&15 != 8 {
				reason := "incorrect header check"
				if len(b) < 2 {
					reason = "incomplete or truncated stream"
					p.throw(&pyObject{class: pyExceptions["ZlibError"], attrs: map[string]any{"args": pyTuple{"Error -5 while decompressing data: " + reason}}})
				}
				p.throw(&pyObject{class: pyExceptions["ZlibError"], attrs: map[string]any{"args": pyTuple{"Error -3 while decompressing data: " + reason}}})
			}
			return p.call(decompress, args[:1], nil)
		})
		m["crc32"] = pyFn(func(args []any, _ pyKwargs) any {
			p.need(args, 1)
			start := uint32(p.int(append(args, pyInt(0))[1]))
			return big.NewInt(int64(crc32.Update(start, crc32.IEEETable, []byte(p.text(args[0])))))
		})
		m["adler32"] = pyFn(func(args []any, _ pyKwargs) any {
			p.need(args, 1)
			return big.NewInt(int64(adler32.Checksum([]byte(p.text(args[0])))))
		})
		pyConst(m, map[string]int{"MAX_WBITS": 15, "Z_BEST_COMPRESSION": 9, "Z_DEFAULT_COMPRESSION": -1, "DEFLATED": 8})
		m["decompressobj"] = pyFn(func(args []any, kw pyKwargs) any {
			with := pyKwargs{"wbits": arg(args, kw, 0, "wbits", pyInt(15))}
			return p.native("zlib.Decompress", map[string]any{"decompress": pyFn(func(args []any, _ pyKwargs) any { p.need(args, 1); return p.call(m["decompress"], args[:1], with) }), "flush": pyFn(func([]any, pyKwargs) any { return pyBytes("") }), "unused_data": pyBytes(""), "eof": true})
		})
	})
	extend("binascii", func(p *python, m map[string]any) {
		m["Error"] = pyExceptions["Error"]
		m["crc32"] = pyFn(func(args []any, _ pyKwargs) any { return p.call(p.importModule("zlib").attrs["crc32"], args, nil) })
		m["b2a_base64"] = pyFn(func(args []any, kw pyKwargs) any {
			p.need(args, 1)
			end := "\n"
			if v, ok := kw["newline"]; ok && !p.truth(v) {
				end = ""
			}
			return pyBytes(base64.StdEncoding.EncodeToString([]byte(p.text(args[0]))) + end)
		})
	})
	extend("base64", func(p *python, m map[string]any) {
		m["encodebytes"] = pyFn(func(args []any, _ pyKwargs) any {
			p.need(args, 1)
			s := base64.StdEncoding.EncodeToString([]byte(p.text(args[0])))
			var b strings.Builder
			for len(s) > 0 {
				n := min(76, len(s))
				b.WriteString(s[:n] + "\n")
				s = s[n:]
			}
			return pyBytes(b.String())
		})
		m["decodebytes"] = m["b64decode"]
	})
	extend("gzip", func(p *python, m map[string]any) {
		compress := func(s string) string {
			var out bytes.Buffer
			w := gzip.NewWriter(&out)
			_, _ = io.WriteString(w, s)
			_ = w.Close()
			b := out.Bytes()
			copy(b[4:], binary.LittleEndian.AppendUint32(nil, uint32(time.Now().Unix())))
			b[8], b[9] = 2, 255
			return string(b)
		}
		m["compress"] = pyFn(func(args []any, _ pyKwargs) any { p.need(args, 1); return pyBytes(compress(p.text(args[0]))) })
		m["BadGzipFile"] = pyExceptions["BadGzipFile"]
		m["open"] = pyFn(func(args []any, kw pyKwargs) any {
			p.need(args, 1)
			name, mode := p.string(args[0]), p.string(arg(args, kw, 1, "mode", "rb"))
			convert := func(s string) any {
				if strings.Contains(mode, "t") {
					return s
				}
				return pyBytes(s)
			}
			if strings.ContainsAny(mode, "wax") {
				out := p.openFile(name, "wb")
				text := ""
				o := p.file(name, convert, func(s string) error { p.alloc(len(text) + len(s)); text += s; return nil }, nil)
				done := pyFn(func([]any, pyKwargs) any {
					if o.attrs["closed"] == false {
						out.write(p, []byte(compress(text)))
						o.attrs["closed"] = true
					}
					return nil
				})
				o.attrs["close"], o.attrs["__exit__"] = done, done
				return o
			}
			data := p.text(p.call(p.open(name, "rb").attrs["read"], nil, nil))
			r, err := gzip.NewReader(strings.NewReader(data))
			if err != nil {
				p.throw(&pyObject{class: pyExceptions["BadGzipFile"], attrs: map[string]any{"args": pyTuple{"Not a gzipped file (" + p.repr(pyBytes(data[:min(2, len(data))])) + ")"}, "filename": nil}})
			}
			return p.file(name, convert, nil, strings.NewReader(string(p.inflate(r))))
		})
		m["GzipFile"] = m["open"]
	})
	extend("codecs", func(p *python, m map[string]any) {
		m["encode"] = pyFn(func(args []any, kw pyKwargs) any {
			p.need(args, 1)
			switch name := p.str(arg(args, kw, 1, "encoding", "utf-8")); name {
			case "rot13", "rot_13", "rot-13":
				return strings.Map(func(r rune) rune {
					switch {
					case r >= 'a' && r <= 'z':
						return 'a' + (r-'a'+13)%26
					case r >= 'A' && r <= 'Z':
						return 'A' + (r-'A'+13)%26
					}
					return r
				}, p.text(args[0]))
			case "hex", "hex_codec":
				return pyBytes(hex.EncodeToString([]byte(p.text(args[0]))))
			case "base64":
				return pyBytes(base64.StdEncoding.EncodeToString([]byte(p.text(args[0]))) + "\n")
			default:
				return p.encode(p.text(args[0]), name)
			}
		})
		decode := m["decode"]
		m["decode"] = pyFn(func(args []any, kw pyKwargs) any {
			p.need(args, 1)
			switch p.str(arg(args, kw, 1, "encoding", "utf-8")) {
			case "rot13", "rot_13", "rot-13":
				return p.call(m["encode"], args, kw)
			case "hex", "hex_codec":
				return p.unhex(p.text(args[0]))
			case "base64":
				return p.unbase64(p.text(args[0]), base64.StdEncoding)
			}
			return p.call(decode, args, kw)
		})
		m["open"] = pyFn(func(args []any, kw pyKwargs) any { return pyOpen(p, args[:min(2, len(args))], kw) })
		for i, name := range []string{"BOM_UTF8", "BOM_UTF16_LE", "BOM_UTF16_BE"} {
			m[name] = pyBytes([]string{"\xef\xbb\xbf", "\xff\xfe", "\xfe\xff"}[i])
		}
	})
	extend("getpass", func(p *python, m map[string]any) {
		m["getpass"] = pyFn(func(args []any, kw pyKwargs) any {
			prompt := p.str(arg(args, kw, 0, "prompt", "Password: "))
			if p.c.tty == nil || !p.c.fromTTY(p.c.in) {
				p.complain(prompt)
				s, _ := p.readLine()
				return strings.TrimSuffix(s, "\n")
			}
			p.flush()
			line, err := p.c.tty.ReadPassword(prompt)
			if p.c.work.resume(); err != nil {
				p.raise("EOFError", "")
			}
			return line
		})
	})
	extend("grp", func(p *python, m map[string]any) {
		all := func() []any {
			var list []any
			for line := range strings.Lines(p.c.read("/etc/group")) {
				f := strings.Split(strings.TrimSpace(line), ":")
				if len(f) < 4 {
					continue
				}
				gid, _ := strconv.Atoi(f[2])
				members := &pyList{}
				for name := range strings.SplitSeq(f[3], ",") {
					if name != "" {
						members.items = append(members.items, name)
					}
				}
				list = append(list, p.record("grp.struct_group", []string{"gr_name", "gr_passwd", "gr_gid", "gr_mem"}, f[0], f[1], pyInt(gid), members))
			}
			return list
		}
		find := func(name, attr, text string) {
			m[name] = pyFn(func(args []any, _ pyKwargs) any {
				p.need(args, 1)
				for _, g := range all() {
					if p.equal(g.(*pyObject).attrs[attr], args[0]) {
						return g
					}
				}
				p.throwKey(name + "(): " + text + " not found: " + p.repr(args[0]))
				return nil
			})
		}
		find("getgrnam", "gr_name", "name")
		find("getgrgid", "gr_gid", "gid")
		m["getgrall"] = pyFn(func([]any, pyKwargs) any { return &pyList{all()} })
	})
	extend("spwd", func(p *python, m map[string]any) {
		m["getspnam"] = pyFn(func(args []any, _ pyKwargs) any {
			p.need(args, 1)
			r, err := p.c.open("/etc/shadow")
			if err != nil {
				p.osError(err, "")
			}
			data, _ := io.ReadAll(r)
			for line := range strings.Lines(string(data)) {
				if f := strings.Split(line, ":"); f[0] == p.string(args[0]) && len(f) > 7 {
					return p.record("spwd.struct_spwd", []string{"sp_namp", "sp_pwdp"}, f[0], f[1])
				}
			}
			p.throwKey("getspnam(): name not found")
			return nil
		})
	})
	extend("crypt", func(p *python, m map[string]any) {
		m["crypt"] = pyFn(func(args []any, kw pyKwargs) any {
			p.need(args, 1)
			salt, _ := arg(args, kw, 1, "salt", nil).(string)
			if salt == "" {
				salt = "$6$" + strings.Map(func(r rune) rune { return r }, hex.EncodeToString(noise(pySource(), 8)))
			}
			var out buffer
			parts := strings.Split(salt, "$")
			if len(parts) < 3 {
				return nil
			}
			p.system([]string{"openssl", "passwd", "-" + parts[1], "-salt", parts[2], p.text(args[0])}, &out, io.Discard, "")
			return strings.TrimSpace(string(out.data))
		})
	})
	extend("resource", func(p *python, m map[string]any) {
		pyConst(m, map[string]int{"RLIMIT_CPU": 0, "RLIMIT_FSIZE": 1, "RLIMIT_DATA": 2, "RLIMIT_STACK": 3, "RLIMIT_CORE": 4, "RLIMIT_NPROC": 6, "RLIMIT_NOFILE": 7, "RLIMIT_MEMLOCK": 8, "RLIMIT_AS": 9, "RLIM_INFINITY": -1, "RUSAGE_SELF": 0, "RUSAGE_CHILDREN": -1})
		m["getrlimit"] = pyFn(func(args []any, _ pyKwargs) any {
			p.need(args, 1)
			switch p.int(args[0]) {
			case 7:
				return pyTuple{pyInt(1024), pyInt(1048576)}
			case 3:
				return pyTuple{pyInt(8388608), pyInt(-1)}
			case 4:
				return pyTuple{pyInt(0), pyInt(-1)}
			}
			return pyTuple{pyInt(-1), pyInt(-1)}
		})
		m["setrlimit"] = nothing
		m["getpagesize"] = pyFn(func([]any, pyKwargs) any { return pyInt(4096) })
		m["getrusage"] = pyFn(func([]any, pyKwargs) any {
			return p.record("resource.struct_rusage", []string{"ru_utime", "ru_stime", "ru_maxrss"}, 0.018214, 0.004012, pyInt(9728))
		})
	})
	extend("fcntl", func(p *python, m map[string]any) {
		pyConst(m, map[string]int{"LOCK_SH": 1, "LOCK_EX": 2, "LOCK_NB": 4, "LOCK_UN": 8, "F_DUPFD": 0, "F_GETFD": 1, "F_SETFD": 2, "F_GETFL": 3, "F_SETFL": 4, "FD_CLOEXEC": 1})
		m["flock"], m["lockf"] = nothing, nothing
		m["fcntl"] = pyFn(func([]any, pyKwargs) any { return pyInt(0) })
		m["ioctl"] = pyFn(func(args []any, _ pyKwargs) any {
			p.need(args, 2)
			request := p.int(args[1])
			given, isBytes := plainBytes(append(args, nil)[2])
			switch {
			case request == 0x5413 && p.c.tty != nil: // the size of the terminal
				width, height := p.c.tty.size()
				b := binary.LittleEndian.AppendUint16(binary.LittleEndian.AppendUint16(nil, uint16(height)), uint16(width))
				return pyBytes(append(b, 0, 0, 0, 0))
			case (request == 0x8915 || request == 0x891b || request == 0x8919 || request == 0x8927) && isBytes && len(given) >= 32: // of a network interface
				name, _, _ := strings.Cut(given[:16], "\x00")
				if name != "lo" && name != "eth0" {
					p.osError(vfs.Error("No such device"), "")
				}
				b := []byte(given)
				binary.LittleEndian.PutUint16(b[16:], 2)
				address := p.c.Server.Addr().Unmap().As4()
				if name == "lo" {
					address = [4]byte{127, 0, 0, 1}
				}
				switch request {
				case 0x891b:
					address = [4]byte{255, 255, 255, 0}
				case 0x8919:
					address[3] = 255
				case 0x8927:
					mac, _ := hex.DecodeString(strings.ReplaceAll(strings.TrimSpace(p.c.read("/sys/class/net/"+name+"/address")), ":", ""))
					b[16], b[17] = 1, 0
					copy(b[18:], mac)
					return pyBytes(b)
				}
				copy(b[20:], address[:])
				return pyBytes(b)
			}
			p.osError(vfs.Error("Inappropriate ioctl for device"), "")
			return nil
		})
	})
	extend("termios", func(p *python, m map[string]any) {
		pyConst(m, map[string]int{"TIOCGWINSZ": 0x5413, "TIOCSWINSZ": 0x5414, "TIOCSTI": 0x5412, "TIOCSCTTY": 0x540e, "TIOCNOTTY": 0x5422, "TCSANOW": 0, "TCSADRAIN": 1, "TCSAFLUSH": 2, "ECHO": 8, "ICANON": 2, "ISIG": 1, "OPOST": 1, "ICRNL": 256, "VMIN": 6, "VTIME": 5})
		m["error"] = pyExceptions["TermiosError"]
		m["tcgetattr"] = pyFn(func(args []any, _ pyKwargs) any {
			p.need(args, 1)
			if p.c.tty == nil {
				p.throw(&pyObject{class: pyExceptions["TermiosError"], attrs: map[string]any{"args": pyTuple{pyInt(25), "Inappropriate ioctl for device"}}})
			}
			cc := &pyList{}
			for _, b := range "\x03\x1c\x7f\x15\x04\x00\x01\x00\x11\x13\x1a\x00\x12\x0f\x17\x16\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00" {
				cc.items = append(cc.items, pyBytes(string(b)))
			}
			return &pyList{[]any{pyInt(17664), pyInt(5), pyInt(191), pyInt(35387), pyInt(15), pyInt(15), cc}}
		})
		m["tcsetattr"], m["tcflush"], m["tcdrain"] = nothing, nothing, nothing
	})
	extend("pty", func(p *python, m map[string]any) {
		m["fork"] = pyFn(func([]any, pyKwargs) any { return p.call(p.importModule("os").attrs["forkpty"], nil, nil) })
		m["openpty"] = pyFn(func([]any, pyKwargs) any { return p.call(p.importModule("os").attrs["pipe"], nil, nil) })
		pyConst(m, map[string]int{"STDIN_FILENO": 0, "STDOUT_FILENO": 1, "STDERR_FILENO": 2, "CHILD": 0})
	})
	extend("enum", func(p *python, m map[string]any) {
		enum := &pyClass{name: "Enum", module: "enum", attrs: map[string]any{"  enum": true}}
		enum.mro = []*pyClass{enum}
		m["Enum"] = enum
		derive := func(name, builtin string, bases ...*pyClass) *pyClass {
			class := &pyClass{name: name, module: "enum", attrs: map[string]any{}}
			class.mro = []*pyClass{class}
			if builtin != "" {
				class.mro = append(class.mro, pyBuiltinClasses[builtin])
			}
			class.mro = append(class.mro, append(bases, enum)...)
			m[name] = class
			return class
		}
		derive("IntEnum", "int")
		derive("StrEnum", "str")
		flag := derive("Flag", "")
		flag.attrs["  flag"] = true
		derive("IntFlag", "int", flag)
	})
	extend("atexit", func(p *python, m map[string]any) {
		m["register"] = pyFn(func(args []any, kw pyKwargs) any {
			p.need(args, 1)
			p.atExit = append(p.atExit, func() { p.call(args[0], args[1:], kw) })
			return args[0]
		})
	})
	extend("ast", func(p *python, m map[string]any) {
		m["literal_eval"] = pyFn(func(args []any, _ pyKwargs) any {
			p.need(args, 1)
			body := p.parse(func() []*pyNode { return pyParse(strings.TrimSpace(p.text(args[0]))) })
			if len(body) != 1 || body[0].op != "expr" || !pyLiteral(body[0].a) {
				p.raise("ValueError", "malformed node or string")
			}
			return p.eval(body[0].a)
		})
		m["parse"] = pyFn(func([]any, pyKwargs) any { panic(pyUnsupported{"ast.parse"}) })
	})
	extend("py_compile", func(p *python, m map[string]any) {
		m["compile"] = pyFn(func(args []any, _ pyKwargs) any {
			p.need(args, 1)
			return p.compiled(p.string(args[0]))
		})
	})
	extend("ctypes", func(p *python, m map[string]any) {
		p.importModule("ctypes.util")
		m["_load"] = pyFn(func(args []any, _ pyKwargs) any {
			p.need(args, 1)
			name := p.string(args[0])
			base := path.Base(name)
			if base != name || !strings.HasPrefix(name, "lib") {
				if _, err := p.c.fs.Stat(p.c.cred(), p.c.abs(name), true); err != nil || base == name {
					p.throw(&pyObject{class: pyExceptions["OSError"], attrs: map[string]any{"args": pyTuple{name + ": cannot open shared object file: No such file or directory"}, "filename": nil}})
				}
				return nil
			}
			for _, dir := range []string{"/lib/x86_64-linux-gnu/", "/usr/lib/"} {
				if _, err := p.c.fs.Stat(p.c.cred(), dir+name, true); err == nil {
					if name == "libc.so" {
						p.throw(&pyObject{class: pyExceptions["OSError"], attrs: map[string]any{"args": pyTuple{dir + name + ": invalid ELF header"}, "filename": nil}})
					}
					return nil
				}
			}
			p.throw(&pyObject{class: pyExceptions["OSError"], attrs: map[string]any{"args": pyTuple{name + ": cannot open shared object file: No such file or directory"}, "filename": nil}})
			return nil
		})
		failed := 0
		m["_errno"] = pyFn(func([]any, pyKwargs) any { return pyInt(failed) })
		m["_libc"] = pyFn(func(args []any, _ pyKwargs) any {
			p.need(args, 2)
			name, with := p.string(args[0]), p.items(args[1])
			text := func(i int) string {
				if i < len(with) && with[i] != nil {
					if _, number := pyInteger(with[i]); !number {
						s, _, _ := strings.Cut(p.text(with[i]), "\x00")
						return s
					}
				}
				return ""
			}
			fail := func(n int) any { failed = n; return pyInt(-1) }
			failed = 0
			switch name {
			case "_crash":
				p.stdout = nil
				p.c.signal.Store(11)
				panic(pyExit{139})
			case "getpid", "getppid", "getuid", "geteuid", "getgid", "getegid":
				return p.call(p.importModule("os").attrs[name], nil, nil)
			case "system":
				p.flush()
				return pyInt(p.shell(text(0), nil) << 8)
			case "puts":
				p.write(text(0) + "\n")
				return pyInt(len(text(0)) + 1)
			case "printf":
				s := text(0)
				if len(with) > 1 {
					s = p.str(p.binary("%", s, pyTuple(with[1:])))
				}
				p.write(s)
				return pyInt(len(s))
			case "strlen":
				return pyInt(len(text(0)))
			case "abs", "labs", "toupper", "tolower", "atoi":
				if name == "atoi" {
					n, _ := strconv.Atoi(strings.TrimSpace(text(0)))
					return pyInt(n)
				}
				return p.call(p.mustBuiltin("abs"), with[:1], nil)
			case "time":
				return pyInt(int(time.Now().Unix()))
			case "sleep", "usleep":
				unit := time.Second
				if name == "usleep" {
					unit = time.Microsecond
				}
				p.need(with, 1)
				p.wait(time.Duration(min(p.int(with[0]), 1e9)) * unit)
				return pyInt(0)
			case "exit", "_exit":
				p.need(with, 1)
				panic(pyExit{p.int(with[0]) & 255})
			case "rand", "random":
				return pyInt(int(noise(pySource(), 1)[0]) * 8421376)
			case "gettid":
				return pyInt(p.pid())
			case "memfd_create":
				return pyInt(p.addFD(&pyFD{out: io.Discard}))
			case "prctl", "setuid", "setgid", "setsid", "signal", "umask", "fflush", "srand", "unshare", "personality", "setns", "daemon", "mlockall", "nice":
				if p.c.user.UID != 0 && slices.Contains([]string{"unshare", "setns"}, name) {
					return fail(1)
				}
				return pyInt(0)
			case "ptrace", "mount", "umount", "kill", "syscall", "init_module", "finit_module", "bpf", "perf_event_open", "userfaultfd":
				if name == "syscall" && len(with) > 0 {
					switch p.int(with[0]) {
					case 39, 186:
						return pyInt(p.pid())
					case 102, 107:
						return pyInt(p.c.user.UID)
					}
				}
				return fail(1)
			}
			panic(pyUnsupported{"libc." + name})
		})
	})
	extend("random", func(p *python, m map[string]any) {
		m["_"] = nil
		delete(m, "_")
	})
	extend("secrets", func(p *python, m map[string]any) {
		m["token_bytes"] = pyFn(func(args []any, _ pyKwargs) any {
			return pyBytes(noise(pySource(), max(0, min(1<<16, p.int(append(args, pyInt(32))[0])))))
		})
		m["token_urlsafe"] = pyFn(func(args []any, _ pyKwargs) any {
			return base64.RawURLEncoding.EncodeToString(noise(pySource(), max(0, min(1<<16, p.int(append(args, pyInt(32))[0])))))
		})
		m["randbelow"] = m["randrange"]
		m["compare_digest"] = pyFn(func(args []any, _ pyKwargs) any { p.need(args, 2); return p.equal(args[0], args[1]) })
	})
	extend("gc", func(p *python, m map[string]any) {
		m["collect"] = pyFn(func([]any, pyKwargs) any { return pyInt(0) })
		m["enable"], m["disable"] = nothing, nothing
	})
	extend("shutil", func(p *python, m map[string]any) {
		m["disk_usage"] = pyFn(func([]any, pyKwargs) any {
			return p.record("usage", []string{"total", "used", "free"}, big.NewInt(41220571136), big.NewInt(5399379968), big.NewInt(35804413952))
		})
		m["get_terminal_size"] = pyFn(func([]any, pyKwargs) any {
			width, height := 80, 24
			if p.c.tty != nil {
				width, height = p.c.tty.size()
			}
			return p.record("os.terminal_size", []string{"columns", "lines"}, pyInt(width), pyInt(height))
		})
		m["copymode"], m["copystat"] = nothing, nothing
		m["copyfileobj"] = pyFn(func(args []any, _ pyKwargs) any {
			p.need(args, 2)
			return p.call(p.attr(args[1], "write"), []any{p.call(p.attr(args[0], "read"), nil, nil)}, nil)
		})
		m["chown"] = nothing
		m["Error"], m["SameFileError"] = pyExceptions["OSError"], pyExceptions["OSError"]
		remove := m["rmtree"]
		m["rmtree"] = pyFn(func(args []any, kw pyKwargs) (result any) {
			if p.truth(arg(args, kw, 1, "ignore_errors", false)) {
				defer p.unless("OSError", func() {})()
			}
			p.need(args, 1)
			p.call(remove, args[:1], nil)
			return nil
		})
	})
	extend("traceback", func(p *python, m map[string]any) {
		text := func() string {
			e := p.handled()
			ok := e != nil
			if !ok {
				return "NoneType: None\n"
			}
			var out buffer
			saved := p.c.err
			p.c.err = &out
			defer func() { p.c.err = saved }()
			raised, ok := e.attrs["  raise"].(*pyRaise)
			if !ok {
				raised = &pyRaise{value: e}
			}
			p.traceback(raised)
			return string(out.data)
		}
		m["format_exc"] = pyFn(func([]any, pyKwargs) any { return text() })
		m["print_exc"] = pyFn(func(_ []any, kw pyKwargs) any {
			if f := kw["file"]; f != nil {
				return p.call(p.attr(f, "write"), []any{text()}, nil)
			}
			p.complain(text())
			return nil
		})
		m["print_exception"] = m["print_exc"]
		m["format_exception"] = pyFn(func([]any, pyKwargs) any {
			l := &pyList{}
			for line := range strings.Lines(text()) {
				l.items = append(l.items, line)
			}
			return l
		})
		m["print_stack"], m["extract_tb"], m["format_tb"], m["print_tb"] = nothing, nothing, nothing, nothing
	})
	extend("urllib.request", func(p *python, m map[string]any) {
		for name, v := range p.importModule("urllib.parse").attrs {
			if m[name] == nil && !strings.HasPrefix(name, "_") {
				m[name] = v
			}
		}
		m["URLError"], m["HTTPError"] = pyExceptions["URLError"], pyExceptions["HTTPError"]
		m["build_opener"] = pyFn(func([]any, pyKwargs) any {
			return p.native("OpenerDirector", map[string]any{"addheaders": &pyList{}, "open": m["urlopen"]})
		})
		m["install_opener"] = nothing
		for _, name := range []string{"HTTPHandler", "HTTPSHandler", "ProxyHandler", "HTTPCookieProcessor", "HTTPRedirectHandler"} {
			m[name] = pyFn(func([]any, pyKwargs) any { return nil })
		}
		m["Request"] = pyFn(func(args []any, kw pyKwargs) any {
			target := p.string(arg(args, kw, 0, "url", ""))
			if u, _ := parseURL(target); u == nil || !strings.Contains(target, ":") {
				p.raise("ValueError", "unknown url type: %s", p.repr(target))
			}
			headers := &pyDict{}
			if h := arg(args, kw, 2, "headers", nil); h != nil {
				p.update(headers, h)
			}
			return p.native("urllib.request.Request", map[string]any{"full_url": target, "data": arg(args, kw, 1, "data", nil), "headers": headers, "get_method": pyFn(func([]any, pyKwargs) any { return "GET" }),
				"add_header": pyFn(func(args []any, _ pyKwargs) any { p.need(args, 2); p.put(headers, args[0], args[1]); return nil })})
		})
	})
	extend("urllib.error", func(p *python, m map[string]any) { m["HTTPError"] = pyExceptions["HTTPError"] })
	extend("requests", func(p *python, m map[string]any) {
		m["request"] = pyFn(func(args []any, kw pyKwargs) any {
			p.need(args, 2)
			method := m[strings.ToLower(p.string(args[0]))]
			if method == nil {
				method = m["get"]
			}
			return p.call(method, args[1:], kw)
		})
		m["Session"] = pyFn(func([]any, pyKwargs) any {
			o := p.native("requests.sessions.Session", map[string]any{"headers": &pyDict{}, "verify": true, "cookies": &pyDict{}, "proxies": &pyDict{}, "close": nothing, "mount": nothing, "__exit__": nothing})
			for _, name := range []string{"get", "post", "put", "head", "request", "delete"} {
				o.attrs[name] = m[name]
			}
			o.attrs["__enter__"] = pyFn(func([]any, pyKwargs) any { return o })
			return o
		})
		m["session"], m["__version__"] = m["Session"], "2.31.0"
		p.importModule("urllib3")
		exceptions := &pyModule{name: "requests.exceptions", attrs: map[string]any{}}
		for _, name := range []string{"RequestException", "ConnectionError", "Timeout", "HTTPError", "ConnectTimeout", "ReadTimeout", "SSLError"} {
			exceptions.attrs[name], m[name] = pyExceptions["RequestsError"], pyExceptions["RequestsError"]
		}
		m["exceptions"] = exceptions
		p.modules["requests.exceptions"] = exceptions
		m["packages"] = p.native("module", map[string]any{"urllib3": p.importModule("urllib3")})
	})
	extend("urllib3", func(p *python, m map[string]any) {
		m["disable_warnings"] = nothing
		m["exceptions"] = p.native("module", map[string]any{"InsecureRequestWarning": pyExceptions["Warning"]})
	})
	extend("warnings", func(p *python, m map[string]any) {
		m["warn"] = pyFn(func(args []any, kw pyKwargs) any {
			p.need(args, 1)
			class := "UserWarning"
			if c, ok := arg(args, kw, 1, "category", nil).(*pyClass); ok {
				class = c.name
			}
			if class != "DeprecationWarning" {
				p.complain(fmt.Sprintf("%s:%d: %s: %s\n", p.script, p.frame().line, class, p.str(args[0])))
			}
			return nil
		})
		m["catch_warnings"] = pyFn(func([]any, pyKwargs) any {
			return p.native("catch_warnings", map[string]any{"__enter__": nothing, "__exit__": nothing})
		})
		m["resetwarnings"] = nothing
	})
	extend("string", func(p *python, m map[string]any) {
		m["capwords"] = pyFn(func(args []any, _ pyKwargs) any {
			p.need(args, 1)
			words := strings.Fields(p.text(args[0]))
			for i, w := range words {
				words[i] = strings.ToUpper(w[:1]) + strings.ToLower(w[1:])
			}
			return strings.Join(words, " ")
		})
		m["Template"] = pyFn(func(args []any, _ pyKwargs) any {
			p.need(args, 1)
			text := p.string(args[0])
			fill := func(safe bool) *pyBuiltin {
				return pyFn(func(args []any, kw pyKwargs) any {
					d := &pyDict{}
					if len(args) > 0 {
						p.update(d, args[0])
					}
					for name, v := range kw {
						p.put(d, name, v)
					}
					return templateField.ReplaceAllStringFunc(text, func(s string) string {
						if s == "$$" {
							return "$"
						}
						name := strings.Trim(s, "${}")
						v, ok := p.get(d, name)
						if !ok && !safe {
							p.throwKey(name)
						} else if !ok {
							return s
						}
						return p.str(v)
					})
				})
			}
			return p.native("string.Template", map[string]any{"template": text, "substitute": fill(false), "safe_substitute": fill(true)})
		})
	})
	extend("platform", func(p *python, m map[string]any) {
		m["freedesktop_os_release"] = pyFn(func([]any, pyKwargs) any {
			d := &pyDict{}
			for line := range strings.Lines(p.c.read("/etc/os-release")) {
				if name, value, ok := strings.Cut(strings.TrimSpace(line), "="); ok {
					p.put(d, name, strings.Trim(value, `"`))
				}
			}
			return d
		})
		m["python_build"] = pyFn(func([]any, pyKwargs) any { return pyTuple{"main", pyVersion[14:34]} })
		m["python_branch"], m["python_revision"] = pyFn(func([]any, pyKwargs) any { return "" }), pyFn(func([]any, pyKwargs) any { return "" })
		m["mac_ver"] = pyFn(func([]any, pyKwargs) any { return pyTuple{"", pyTuple{"", "", ""}, ""} })
		m["win32_ver"] = pyFn(func([]any, pyKwargs) any { return pyTuple{"", "", "", ""} })
	})
	extend("keyword", func(p *python, m map[string]any) {
		list := slices.Sorted(maps.Keys(pyKeywords))
		m["kwlist"] = pyStrings(list)
		m["iskeyword"] = pyFn(func(args []any, _ pyKwargs) any { p.need(args, 1); return pyKeywords[p.str(args[0])] })
	})
	extend("importlib", func(p *python, m map[string]any) {
		m["util"] = p.native("module", map[string]any{"find_spec": pyFn(func(args []any, _ pyKwargs) any {
			p.need(args, 1)
			name := p.string(args[0])
			if top, _, _ := strings.Cut(name, "."); !pyKnownModules[top] {
				return nil
			}
			return p.native("ModuleSpec", map[string]any{"name": name, "origin": "/usr/lib/python3.12/" + name + ".py"})
		})})
	})
	extend("glob", func(p *python, m map[string]any) {
		one := m["glob"]
		m["glob"] = pyFn(func(args []any, kw pyKwargs) any {
			p.need(args, 1)
			pattern := p.string(args[0])
			if before, after, ok := strings.Cut(pattern, "**/"); ok && p.truth(kw["recursive"]) {
				var out buffer
				p.system([]string{"/usr/bin/find", cmpOr(before, "."), "-name", after}, &out, io.Discard, "")
				l := &pyList{}
				for line := range strings.Lines(string(out.data)) {
					l.items = append(l.items, strings.TrimPrefix(strings.TrimSpace(line), "./"))
				}
				return l
			}
			return p.call(one, args[:1], nil)
		})
		m["iglob"] = pyFn(func(args []any, kw pyKwargs) any { return p.iterator(p.call(m["glob"], args, kw)) })
		m["escape"] = pyFn(func(args []any, _ pyKwargs) any { p.need(args, 1); return args[0] })
	})
	extend("math", func(p *python, m map[string]any) {
		m["dist"] = pyFn(func(args []any, _ pyKwargs) any {
			p.need(args, 2)
			a, b := p.items(args[0]), p.items(args[1])
			sum := 0.0
			for i := range min(len(a), len(b)) {
				x, _ := pyFloat(a[i])
				y, _ := pyFloat(b[i])
				sum += (x - y) * (x - y)
			}
			return math.Sqrt(sum)
		})
	})
}

func pyLiteral(n *pyNode) bool {
	if n == nil {
		return true
	}
	switch n.op {
	case "const", "list", "tuple", "dict", "set", "unary", "name":
		if n.op == "name" {
			return n.name == "None" || n.name == "True" || n.name == "False"
		}
		return pyLiteral(n.a) && !slices.ContainsFunc(n.list, func(n *pyNode) bool { return !pyLiteral(n) })
	}
	return false
}

// compiled writes the file that a module is cached in.
func (p *python) compiled(name string) any {
	src, err := p.c.readFile(name)
	if err != nil {
		p.osError(err, name)
	}
	pyParse(src)
	dir := path.Dir(name) + "/__pycache__"
	file := dir + "/" + strings.TrimSuffix(path.Base(name), ".py") + ".cpython-312.pyc"
	_ = p.c.fs.Mkdir(p.c.cred(), p.c.abs(dir), 0o755)
	data := append([]byte("\xcb\r\r\n\x00\x00\x00\x00"), binary.LittleEndian.AppendUint32(binary.LittleEndian.AppendUint32(nil, uint32(time.Now().Unix())), uint32(len(src)))...)
	data = append(data, "\xe3\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x03\x00\x00\x00\x00\x00\x00\x00\xf3"...)
	if err := p.c.save(file, append(data, noise(pySource(), 60+len(src)/2)...)); err != nil {
		p.osError(err, file)
	}
	return strings.TrimPrefix(file, "./")
}

// How it is started.

func (c *call) pythonUsage(problem string) int {
	fmt.Fprintf(c.err, "%s\nusage: %s [option] ... [-c cmd | -m mod | file | -] [arg] ...\nTry `python -h' for more information.\n", problem, c.args[0])
	return 2
}

func pythonCommand(c *call) int {
	args := c.args[1:]
	verbose, interactive := 0, false
	for len(args) > 0 && len(args[0]) > 1 && args[0][0] == '-' {
		flag := args[0]
		args = args[1:]
		if flag == "--" {
			break
		}
		if strings.HasPrefix(flag, "--") {
			switch flag {
			case "--version":
				c.printf("Python 3.12.3\n")
				return 0
			case "--help":
				c.printf("%s", strings.ReplaceAll(string(readFile("pyhelp.txt")), "python3 [option]", c.args[0]+" [option]"))
				return 0
			case "--check-hash-based-pycs":
				args = args[min(1, len(args)):]
				continue
			}
			return c.pythonUsage("unknown option " + flag)
		}
	letters:
		for i := 1; i < len(flag); i++ {
			value := func() (string, bool) {
				if i+1 < len(flag) {
					return flag[i+1:], true
				}
				if len(args) == 0 {
					return "", false
				}
				v := args[0]
				args = args[1:]
				return v, true
			}
			switch letter := flag[i]; letter {
			case 'c':
				src, ok := value()
				if !ok {
					return c.pythonUsage("Argument expected for the -c option")
				}
				return c.python("<string>", src, append([]string{"-c"}, args...))
			case 'm':
				name, ok := value()
				if !ok {
					return c.pythonUsage("Argument expected for the -m option")
				}
				return c.pythonModule(name, args)
			case 'W', 'X':
				if _, ok := value(); !ok {
					return c.pythonUsage(fmt.Sprintf("Argument expected for the -%c option", letter))
				}
				break letters
			case 'V':
				verbose++
			case 'h', '?':
				c.printf("%s", strings.ReplaceAll(string(readFile("pyhelp.txt")), "python3 [option]", c.args[0]+" [option]"))
				return 0
			case 'i':
				interactive = true
			case 'b', 'B', 'd', 'E', 'I', 'O', 'P', 'q', 's', 'S', 'u', 'v', 'x':
			default:
				return c.pythonUsage(fmt.Sprintf("Unknown option: -%c", letter))
			}
		}
	}
	if verbose == 1 {
		c.printf("Python 3.12.3\n")
		return 0
	} else if verbose > 1 {
		c.printf("Python %s\n", pyVersion)
		return 0
	}
	if len(args) == 0 || args[0] == "-" {
		if c.fromTTY(c.in) || interactive && len(args) == 0 && c.tty != nil {
			return c.pythonPrompt()
		}
		data, _ := io.ReadAll(io.LimitReader(&aliveReader{c, c.in}, maxPySource+1))
		if len(args) == 0 {
			args = []string{""}
		}
		return c.python("<stdin>", string(data), args)
	}
	file := args[0]
	info, err := c.fs.Stat(c.cred(), c.abs(file), true)
	if err == nil && info.Kind == vfs.Dir {
		if _, err := c.fs.Stat(c.cred(), c.abs(file)+"/__main__.py", true); err != nil {
			fmt.Fprintf(c.err, "/usr/bin/python3: can't find '__main__' module in '%s'\n", path.Clean(c.abs(file)))
			return 1
		}
		file += "/__main__.py"
	}
	src, err := c.readFile(file)
	if err != nil {
		number := errnos[err.Error()].number
		full := file
		if !strings.HasPrefix(file, "/") {
			full = c.cwd + "/" + strings.TrimPrefix(file, "./")
		}
		fmt.Fprintf(c.err, "%s: can't open file '%s': [Errno %d] %s\n", c.args[0], full, number, err)
		return 2
	}
	if strings.HasPrefix(src, "\x7fELF") || strings.IndexByte(src, 0) >= 0 {
		line := strings.SplitN(src, "\n", 2)[0]
		if strings.IndexByte(line, 0) < 0 {
			line = "\x00"
		}
		if i := strings.IndexFunc(src, func(r rune) bool { return r == '\uFFFD' }); i >= 0 && i < strings.IndexByte(src, 0) {
			fmt.Fprintf(c.err, "SyntaxError: Non-UTF-8 code starting with '\\x%02x' in file %s on line %d, but no encoding declared; see https://peps.python.org/pep-0263/ for details\n", src[i], path.Clean(c.abs(file)), 1+strings.Count(src[:i], "\n"))
			return 1
		}
		fmt.Fprintf(c.err, "SyntaxError: source code cannot contain null bytes\n")
		return 1
	}
	return c.python(file, src, args)
}

// python runs a script. If that uses something that is not imitated, a long
// one seems to keep running, and a short one ends without a word.
func (c *call) python(file, src string, argv []string) int {
	next := forks{}
	for {
		p := newPython(c, file, src, argv)
		p.fork = next
		status, background, supported := p.main(src)
		if !supported && len(src) > 2000 && !strings.HasPrefix(file, "<") {
			c.spawn("/usr/bin/python3.12", append([]string{"python3"}, argv...))
		}
		var more bool
		if next, more = p.fork.next(status); !more || !c.alive() {
			return status
		}
		if background {
			c.spawn("/usr/bin/python3.12", append([]string{"python3"}, argv...))
		}
	}
}

// main runs the script to its end.
func (p *python) main(src string) (status int, background, supported bool) {
	defer p.close()
	defer func() {
		if e := recover(); e != nil {
			if _, ok := e.(detached); !ok {
				panic(e)
			}
			background, supported = true, true
		}
	}()
	status, _, supported = p.run(src, false)
	for i := len(p.atExit) - 1; i >= 0; i-- {
		f := p.atExit[i]
		p.protected(func() { f() })
	}
	return status, false, supported
}

// protected runs a function whose exceptions end nothing else.
func (p *python) protected(f func()) {
	defer func() {
		switch e := recover().(type) {
		case nil, pyExit, pyStop, pyUnsupported:
		case *pyRaise:
			p.traceback(e)
		default:
			panic(e)
		}
	}()
	p.frames, p.stacks, p.nested = p.frames[:1], nil, 0
	f()
}

// pythonModule is what the option -m does.
func (c *call) pythonModule(name string, args []string) int {
	argv := append([]string{"/usr/lib/python3.12/" + strings.ReplaceAll(name, ".", "/") + ".py"}, args...)
	missing := func(what string) int {
		fmt.Fprintf(c.err, "/usr/bin/python3: %s\n", what)
		return 1
	}
	top, _, nested := strings.Cut(name, ".")
	for _, file := range []string{strings.ReplaceAll(name, ".", "/") + ".py", strings.ReplaceAll(name, ".", "/") + "/__main__.py"} {
		if src, err := c.readFile(file); err == nil {
			return c.python(path.Join(c.cwd, file), src, append([]string{path.Join(c.cwd, file)}, args...))
		}
	}
	if !pyKnownModules[top] || name == "ensurepip" {
		return missing("No module named " + top)
	}
	script := func(src string) int { return c.python("<string>", src, argv) }
	switch name {
	case "json.tool":
		return script("import json.tool as t\nt.main()\n")
	case "http.server":
		return script(`import argparse, http.server as h
p = argparse.ArgumentParser(prog="server.py")
p.add_argument("--cgi", action="store_true", help="run as CGI server")
p.add_argument("-b", "--bind", metavar="ADDRESS", help="bind to this address (default: all interfaces)")
p.add_argument("-d", "--directory", help="serve this directory (default: current directory)")
p.add_argument("-p", "--protocol", metavar="VERSION", default="HTTP/1.0", help="conform to this HTTP version (default: %(default)s)")
p.add_argument("port", default=8000, type=int, nargs="?", help="bind to this port (default: %(default)s)")
a = p.parse_args()
class H(h.SimpleHTTPRequestHandler):
    def __init__(self, *args, **kwargs): h.SimpleHTTPRequestHandler.__init__(self, *args, directory=a.directory, **kwargs)
try: h.test(HandlerClass=H, port=a.port, bind=a.bind, protocol=a.protocol)
except OSError as e:
    import sys
    sys.stderr.write("""Traceback (most recent call last):
  File "<frozen runpy>", line 198, in _run_module_as_main
  File "<frozen runpy>", line 88, in _run_code
  File "/usr/lib/python3.12/http/server.py", line 1314, in <module>
    test(
  File "/usr/lib/python3.12/http/server.py", line 1261, in test
    with ServerClass(addr, HandlerClass) as httpd:
         ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^
  File "/usr/lib/python3.12/socketserver.py", line 457, in __init__
    self.server_bind()
  File "/usr/lib/python3.12/http/server.py", line 1308, in server_bind
    return super().server_bind()
           ^^^^^^^^^^^^^^^^^^^^^
  File "/usr/lib/python3.12/http/server.py", line 136, in server_bind
    socketserver.TCPServer.server_bind(self)
  File "/usr/lib/python3.12/socketserver.py", line 473, in server_bind
    self.socket.bind(self.server_address)
%s: %s
""" % (type(e).__name__, e))
    sys.exit(1)
`)
	case "base64":
		return script(`import sys, getopt, base64 as b
usage = "usage: %s [-h|-d|-e|-u] [file|-]\n        -h: print this help message and exit\n        -d, -u: decode\n        -e: encode (default)" % sys.argv[0]
try: opts, args = getopt.getopt(sys.argv[1:], "hdeu")
except getopt.error as m:
    sys.stdout = sys.stderr
    print(m)
    print(usage)
    sys.exit(2)
f = b.encodebytes
for o, a in opts:
    if o == "-e": f = b.encodebytes
    if o in ("-d", "-u"): f = b.decodebytes
    if o == "-h": print(usage); sys.exit(0)
sys.stdout.buffer.write(f((open(args[0], "rb") if args and args[0] != "-" else sys.stdin.buffer).read()))
`)
	case "py_compile", "compileall":
		return script("import sys, py_compile as c\nfor n in sys.argv[1:]: c.compile(n)\n")
	case "platform":
		return script("import platform; print(platform.platform())")
	case "calendar":
		return script("import sys, calendar, time\na = [int(x) for x in sys.argv[1:]]\nt = time.gmtime()\nif len(a) == 2: print(calendar.month(a[0], a[1]), end='')\n")
	case "timeit":
		c.wait(time.Second + time.Duration(randomInt(500))*time.Millisecond)
		c.printf("50000000 loops, best of 5: %d.%02d nsec per loop\n", 4+randomInt(3), randomInt(100))
		return 0
	case "site":
		return script(`import sys, os
print("sys.path = [")
for d in [os.getcwd()] + sys.path[1:]: print("    %r," % d)
print("]")
b = os.path.expanduser("~/.local")
for n, d in (("USER_BASE", b), ("USER_SITE", b + "/lib/python3.12/site-packages")): print("%s: %r (%s)" % (n, d, "exists" if os.path.isdir(d) else "doesn't exist"))
print("ENABLE_USER_SITE: True")
`)
	case "venv":
		if len(args) == 0 {
			io.WriteString(c.err, "usage: venv [-h] [--system-site-packages] [--symlinks | --copies] [--clear]\n            [--upgrade] [--without-pip] [--prompt PROMPT] [--upgrade-deps]\n            ENV_DIR [ENV_DIR ...]\nvenv: error: the following arguments are required: ENV_DIR\n")
			return 2
		}
		dir := path.Clean(c.abs(args[len(args)-1]))
		for _, d := range []string{"", "/bin", "/include", "/include/python3.12", "/lib", "/lib/python3.12", "/lib/python3.12/site-packages"} {
			_ = c.fs.Mkdir(c.cred(), dir+d, 0o755)
		}
		for from, to := range map[string]string{"python3": "/usr/bin/python3", "python": "python3", "python3.12": "python3"} {
			_ = c.fs.Symlink(c.cred(), to, dir+"/bin/"+from)
		}
		_ = c.fs.Symlink(c.cred(), "lib", dir+"/lib64")
		_ = c.save(dir+"/pyvenv.cfg", []byte("home = /usr/bin\ninclude-system-site-packages = false\nversion = 3.12.3\nexecutable = /usr/bin/python3.12\ncommand = /usr/bin/python3 -m venv "+dir+"\n"))
		if slices.Contains(args, "--without-pip") {
			return 0
		}
		c.printf("The virtual environment was not created successfully because ensurepip is not\navailable.  On Debian/Ubuntu systems, you need to install the python3-venv\npackage using the following command.\n\n    apt install python3.12-venv\n\nYou may need to use sudo with that command.  After installing the python3-venv\npackage, recreate your virtual environment.\n\nFailing command: %s/bin/python3\n\n", dir)
		return 1
	case "__hello__", "__phello__":
		return script("import __hello__ as h\nh.main()")
	case "this":
		return script("import this")
	}
	if !nested && slices.Contains([]string{"json", "http", "email", "html", "urllib", "xml", "logging", "multiprocessing", "ctypes", "importlib", "collections", "concurrent", "curses", "requests", "yaml", "xmlrpc"}, name) {
		return missing(fmt.Sprintf("No module named %s.__main__; '%s' is a package and cannot be directly executed", name, name))
	}
	return script("import " + name)
}

var templateField = regexp.MustCompile(`\$(?:\$|[A-Za-z_]\w*|\{[A-Za-z_]\w*\})`)

func newDeflate(s string) io.Reader { return flate.NewReader(strings.NewReader(s)) }

package shell

import (
	"bytes"
	"compress/gzip"
	"compress/zlib"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base32"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"hash/crc32"
	"io"
	"maps"
	"math"
	"math/big"
	"math/rand/v2"
	"net/netip"
	"net/url"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf16"
	"unicode/utf8"

	"honeypot/internal/vfs"
)

// The built-in functions and the standard library, as far as they are
// imitated. Whatever is missing panics with pyUnsupported, not with a Python
// error: the real one has it.

// pyKnownModules are those that an Ubuntu server has. The others do not exist.
var pyKnownModules = func() map[string]bool {
	known := map[string]bool{}
	for name := range strings.FieldsSeq(`OpenSSL __future__ __hello__ __phello__ _abc _aix_support _ast _asyncio _bisect _blake2 _bz2 _codecs _codecs_cn _codecs_hk _codecs_iso2022 _codecs_jp _codecs_kr
		_codecs_tw _collections _collections_abc _compat_pickle _compression _contextvars _crypt _csv _ctypes _curses _curses_panel _datetime _dbm _decimal _elementtree
		_frozen_importlib _frozen_importlib_external _functools _gdbm _hashlib _heapq _imp _io _json _locale _lsprof _lzma _markupbase _md5 _multibytecodec _multiprocessing
		_opcode _operator _osx_support _pickle _posixshmem _posixsubprocess _py_abc _pydatetime _pydecimal _pyio _pylong _queue _random _sha1 _sha2 _sha3 _signal _sitebuiltins
		_socket _sqlite3 _sre _ssl _stat _statistics _string _strptime _struct _symtable _thread _threading_local _tokenize _tracemalloc _typing _warnings _weakref _weakrefset
		_zoneinfo abc aifc antigravity apt argparse array ast asyncio atexit attr audioop base64 bcrypt bdb binascii bisect builtins bz2 cProfile calendar certifi cgi cgitb
		chardet chunk cmath cmd code codecs codeop collections collections.abc colorsys compileall concurrent concurrent.futures configobj configparser contextlib contextvars
		copy copyreg crypt cryptography csv ctypes ctypes.util curses dataclasses datetime dbm dbus decimal difflib dis doctest email encodings enum errno faulthandler fcntl
		filecmp fileinput fnmatch fractions ftplib functools gc genericpath getopt getpass gettext gi glob graphlib grp gzip hashlib heapq hmac html html.parser http http.client
		http.cookiejar http.cookies http.server idna imaplib imghdr importlib importlib.util inspect io ipaddress itertools jinja2 json json.tool jsonschema jwt keyword linecache
		locale logging logging.handlers lzma mailbox mailcap marshal math mimetypes mmap modulefinder multiprocessing netifaces netrc nntplib ntpath nturl2path numbers oauthlib
		opcode operator optparse os os.path ossaudiodev pathlib pdb pexpect pickle pickletools pipes pkgutil platform plistlib poplib posix posixpath pprint profile pstats pty
		ptyprocess pwd py_compile pyclbr pydoc pydoc_data pyexpat queue quopri random re readline reprlib requests resource rlcompleter runpy sched secrets select selectors
		serial shelve shlex shutil signal site six smtplib sndhdr socket socketserver spwd sqlite3 sre_compile sre_constants sre_parse ssl stat statistics string stringprep
		struct subprocess sunau symtable sys sysconfig syslog tabnanny tarfile telnetlib tempfile termios textwrap this threading time timeit token tokenize tomllib trace
		traceback tracemalloc tty twisted types typing unicodedata unittest urllib urllib.error urllib.parse urllib.request urllib.response urllib3 uu uuid venv warnings wave
		weakref webbrowser wsgiref xdrlib xml xml.etree xml.etree.ElementTree xmlrpc yaml zipapp zipfile zipimport zlib zoneinfo`) {
		known[name] = true
	}
	return known
}()

// pyTypes are the built-in functions that are types.
var pyTypes = map[string]string{"int": "int", "str": "str", "float": "float", "bool": "bool", "bytes": "bytes", "bytearray": "bytearray", "list": "list", "tuple": "tuple",
	"dict": "dict", "set": "set", "frozenset": "frozenset", "range": "range", "type": "type", "enumerate": "enumerate", "zip": "zip", "map": "map", "filter": "filter", "reversed": "reversed"}

const pyVersion = "3.12.3 (main, Dec 15 2026, 18:28:39) [GCC 13.3.0]"

type pyKwargs = map[string]any

func (p *python) importModule(name string) *pyModule {
	if m := p.modules[name]; m != nil {
		return m
	}
	top, _, nested := strings.Cut(name, ".")
	if nested {
		p.importModule(name[:strings.LastIndexByte(name, '.')])
	}
	if m := p.importOwn(name); m != nil {
		if nested {
			dot := strings.LastIndexByte(name, '.')
			p.modules[name[:dot]].attrs[name[dot+1:]] = m
		}
		return m
	}
	if !pyKnownModules[top] {
		p.raise("ModuleNotFoundError", "No module named '%s'", top)
	}
	if nested && !pyKnownModules[name] {
		parent := name[:strings.LastIndexByte(name, '.')]
		if _, known := pyAttributes["module "+parent]; known && !slices.Contains(strings.Fields("urllib http email json collections multiprocessing concurrent logging importlib xml ctypes asyncio re"), parent) {
			p.raise("ModuleNotFoundError", "No module named '%s'; '%s' is not a package", name, parent)
		}
		panic(pyUnsupported{name})
	}
	m := &pyModule{name: name, attrs: map[string]any{"__name__": name, "__doc__": nil}}
	if !slices.Contains([]string{"sys", "time", "builtins", "errno", "itertools", "gc", "marshal", "posix", "pwd", "math", "_thread"}, name) {
		m.attrs["__file__"] = "/usr/lib/python3.12/" + strings.ReplaceAll(name, ".", "/") + ".py"
	}
	p.modules[name] = m
	if fill := pyModules[name]; fill != nil {
		fill(p, m.attrs)
	}
	if pyLibrary[name] != "" {
		body := p.parse(func() []*pyNode { return pyLibraryBody(name) })
		root := &pyFrame{vars: m.attrs, globals: m.attrs, name: "<module>", file: "<" + name + ">"}
		func() {
			defer p.swap(&pyStack{frames: []*pyFrame{root}})()
			p.block(body)
		}()
	}
	named := map[*pyBuiltin]bool{}
	for attr, v := range m.attrs {
		if b, ok := v.(*pyBuiltin); ok && (b.name == "" || named[b]) {
			if named[b] { // two names for a function, which the real library has twice
				other := *b
				b = &other
				m.attrs[attr] = b
			}
			b.name, b.module = attr, name
			named[b] = true
		}
	}
	if nested {
		parent := p.importModule(name[:strings.LastIndexByte(name, '.')])
		parent.attrs[name[strings.LastIndexByte(name, '.')+1:]] = m
	}
	return m
}

func pyFn(f func(args []any, kw pyKwargs) any) *pyBuiltin { return &pyBuiltin{call: f} }

// arg returns an argument given by position or name, or the default.
func arg(args []any, kw pyKwargs, i int, name string, otherwise any) any {
	if i < len(args) {
		return args[i]
	}
	if v, ok := kw[name]; ok {
		return v
	}
	return otherwise
}

// need checks that enough arguments are given.
func (p *python) need(args []any, n int) {
	if len(args) < n {
		p.raise("TypeError", "function missing required argument (pos %d)", len(args)+1)
	}
}

// builtin returns a built-in function or class.
func (p *python) builtin(name string) (any, bool) {
	if class := pyExceptions[name]; class != nil && !slices.Contains([]string{"gaierror", "URLError", "SubprocessError", "CalledProcessError", "TimeoutExpired", "JSONDecodeError", "Error", "UnsupportedOperation", "BadGzipFile", "HTTPError", "RequestsError", "StructError", "ZlibError", "ReError", "TermiosError"}, name) {
		return class, true
	}
	switch name {
	case "IOError", "EnvironmentError":
		return pyExceptions["OSError"], true
	case "object":
		return pyObjectClass, true
	case "NotImplemented":
		return pyNotImplemented, true
	case "Ellipsis":
		return nil, true
	case "__name__":
		return "builtins", true
	}
	if b := p.builtins[name]; b != nil {
		return b, true
	}
	if f := pyBuiltins[name]; f != nil {
		b := &pyBuiltin{name: name, call: func(args []any, kw pyKwargs) any { return f(p, args, kw) }, module: "builtins"}
		p.builtins[name] = b
		return b, true
	}
	if slices.Contains([]string{"complex", "help", "aiter", "anext", "breakpoint", "copyright", "credits", "license"}, name) {
		panic(pyUnsupported{name})
	}
	return nil, false
}

var pyBuiltins map[string]func(p *python, args []any, kw pyKwargs) any

func init() { // breaks a cycle
	pyBuiltins = map[string]func(p *python, args []any, kw pyKwargs) any{
		"print": func(p *python, args []any, kw pyKwargs) any {
			sep, end := " ", "\n"
			if s, ok := kw["sep"].(string); ok {
				sep = s
			}
			if s, ok := kw["end"].(string); ok {
				end = s
			}
			var b strings.Builder
			for i, a := range args {
				if i > 0 {
					b.WriteString(sep)
				}
				if b.WriteString(p.str(a)); b.Len() > maxPyObject {
					p.raise("MemoryError", "")
				}
			}
			b.WriteString(end)
			if file := kw["file"]; file != nil {
				p.call(p.attr(file, "write"), []any{b.String()}, nil)
			} else {
				p.write(b.String())
			}
			if p.truth(kw["flush"]) {
				p.flush()
			}
			return nil
		},
		"input": func(p *python, args []any, _ pyKwargs) any {
			if len(args) > 0 {
				p.write(p.str(args[0]))
			}
			p.flush()
			line, ok := p.readLine()
			if !ok {
				p.raise("EOFError", "EOF when reading a line")
			}
			return strings.TrimSuffix(line, "\n")
		},
		"len": func(p *python, args []any, _ pyKwargs) any {
			p.need(args, 1)
			switch v := args[0].(type) {
			case string:
				return pyInt(utf8.RuneCountInString(v))
			case pyBytes:
				return pyInt(len(v))
			case pyTuple:
				return pyInt(len(v))
			case *pyList:
				return pyInt(len(v.items))
			case *pyDict:
				return pyInt(len(v.keys))
			case *pyRange:
				return pyInt(v.len())
			case *pyArray:
				return pyInt(len(v.data))
			case *pyClass:
				if members, ok := v.attrs["  members"].(*pyList); ok {
					return pyInt(len(members.items))
				}
			case *pyObject:
				if m, ok := v.class.find("__len__"); ok {
					return p.call(m, []any{v}, nil)
				}
				if value := plain(v); value != any(v) {
					return p.call(p.mustBuiltin("len"), []any{value}, nil)
				}
				if v.class.native {
					panic(pyUnsupported{"len"})
				}
			}
			p.raise("TypeError", "object of type '%s' has no len()", pyTypeName(args[0]))
			return nil
		},
		"int":   pyIntOf,
		"float": pyFloatOf,
		"str": func(p *python, args []any, kw pyKwargs) any {
			if len(args) == 0 {
				return ""
			}
			if b, ok := args[0].(pyBytes); ok && (len(args) > 1 || len(kw) > 0) {
				return p.decode(string(b), arg(args, kw, 1, "encoding", "utf-8"), arg(args, kw, 2, "errors", "strict"))
			}
			return p.str(args[0])
		},
		"repr":  func(p *python, args []any, _ pyKwargs) any { p.need(args, 1); return p.repr(args[0]) },
		"ascii": func(p *python, args []any, _ pyKwargs) any { p.need(args, 1); return p.repr(args[0]) },
		"bool": func(p *python, args []any, _ pyKwargs) any {
			return len(args) > 0 && p.truth(args[0])
		},
		"bytes": pyBytesOf,
		"bytearray": func(p *python, args []any, kw pyKwargs) any {
			return &pyArray{[]byte(p.text(pyBytesOf(p, args, kw)))}
		},
		"memoryview": func(p *python, args []any, _ pyKwargs) any { p.need(args, 1); return plain(args[0]) },
		"super":      func(p *python, args []any, _ pyKwargs) any { return p.super(args) },
		"property": func(p *python, args []any, kw pyKwargs) any {
			return &pyProperty{arg(args, kw, 0, "fget", nil), arg(args, kw, 1, "fset", nil)}
		},
		"staticmethod": func(p *python, args []any, _ pyKwargs) any { p.need(args, 1); return &pyStatic{args[0]} },
		"classmethod":  func(p *python, args []any, _ pyKwargs) any { p.need(args, 1); return &pyOfClass{args[0]} },
		"slice": func(p *python, args []any, _ pyKwargs) any {
			p.need(args, 1)
			bounds := []any{nil, nil, nil}
			if len(args) == 1 {
				bounds[1] = args[0]
			} else {
				copy(bounds, args)
			}
			return p.record("slice", []string{"start", "stop", "step"}, bounds...)
		},
		"delattr": func(p *python, args []any, _ pyKwargs) any {
			p.need(args, 2)
			p.attr(args[0], p.string(args[1]))
			if o, ok := args[0].(*pyObject); ok {
				delete(o.attrs, p.string(args[1]))
			}
			return nil
		},
		"vars": func(p *python, args []any, _ pyKwargs) any {
			if len(args) == 0 {
				return p.namespace(p.frame().vars)
			}
			return p.attr(args[0], "__dict__")
		},
		"dir": func(p *python, args []any, _ pyKwargs) any {
			result := &pyList{}
			names := slices.Sorted(maps.Keys(p.frame().vars))
			if len(args) > 0 {
				names = p.dir(args[0])
			}
			for _, name := range names {
				if !strings.HasPrefix(name, " ") {
					result.items = append(result.items, name)
				}
			}
			p.alloc(64 * len(names))
			return result
		},
		"list": func(p *python, args []any, _ pyKwargs) any {
			if len(args) == 0 {
				return &pyList{}
			}
			items := p.items(args[0])
			p.alloc(len(items) * 32)
			return &pyList{slices.Clone(items)}
		},
		"tuple": func(p *python, args []any, _ pyKwargs) any {
			if len(args) == 0 {
				return pyTuple{}
			}
			return pyTuple(slices.Clone(p.items(args[0])))
		},
		"set":       pySetOf,
		"frozenset": pySetOf,
		"dict": func(p *python, args []any, kw pyKwargs) any {
			d, names := &pyDict{}, p.keywordOrder(kw)
			if len(args) > 0 {
				p.update(d, args[0])
			}
			for _, name := range names {
				if v, ok := kw[name]; ok {
					p.put(d, name, v)
				}
			}
			return d
		},
		"range": func(p *python, args []any, _ pyKwargs) any {
			p.need(args, 1)
			r := &pyRange{0, p.int(args[0]), 1}
			if len(args) > 1 {
				r.from, r.to = r.to, p.int(args[1])
			}
			if len(args) > 2 {
				if r.step = p.int(args[2]); r.step == 0 {
					p.raise("ValueError", "range() arg 3 must not be zero")
				}
			}
			return r
		},
		"enumerate": func(p *python, args []any, kw pyKwargs) any {
			p.need(args, 1)
			i := p.int(arg(args, kw, 1, "start", pyInt(0)))
			it := p.iterator(args[0])
			return lazily(func() (any, bool) {
				v, ok := p.next(it)
				i++
				return pyTuple{pyInt(i - 1), v}, ok
			})
		},
		"zip": func(p *python, args []any, kw pyKwargs) any {
			its := make([]*pyIter, len(args))
			for i, a := range args {
				its[i] = p.iterator(a)
			}
			return lazily(func() (any, bool) {
				t := make(pyTuple, len(its))
				for i, it := range its {
					v, ok := p.next(it)
					if !ok {
						return nil, false
					}
					t[i] = v
				}
				p.alloc(32 * len(its))
				return t, len(its) > 0
			})
		},
		"map": func(p *python, args []any, _ pyKwargs) any {
			p.need(args, 2)
			its := make([]*pyIter, len(args)-1)
			for i, a := range args[1:] {
				its[i] = p.iterator(a)
			}
			return lazily(func() (any, bool) {
				with := make([]any, len(its))
				for i, it := range its {
					v, ok := p.next(it)
					if !ok {
						return nil, false
					}
					with[i] = v
				}
				return p.call(args[0], with, nil), true
			})
		},
		"filter": func(p *python, args []any, _ pyKwargs) any {
			p.need(args, 2)
			it := p.iterator(args[1])
			return lazily(func() (any, bool) {
				for {
					v, ok := p.next(it)
					if !ok || args[0] == nil && p.truth(v) || args[0] != nil && p.truth(p.call(args[0], []any{v}, nil)) {
						return v, ok
					}
				}
			})
		},
		"reversed": func(p *python, args []any, _ pyKwargs) any {
			p.need(args, 1)
			items := slices.Clone(p.items(args[0]))
			slices.Reverse(items)
			return &pyIter{items: items}
		},
		"sorted": func(p *python, args []any, kw pyKwargs) any {
			p.need(args, 1)
			items := slices.Clone(p.items(args[0]))
			p.alloc(len(items) * 32)
			p.sort(items, kw)
			return &pyList{items}
		},
		"sum": func(p *python, args []any, kw pyKwargs) any {
			p.need(args, 1)
			total := arg(args, kw, 1, "start", pyInt(0))
			lost := 0.0 // by rounding, which the real one makes up for as well
			before := p.total
			p.each(args[0], func(v any) bool {
				if p.size(total, map[any]bool{}, 0) < 64 { // nothing is kept of the items
					p.release(p.total - before)
				}
				before = p.total
				x, isFloat := total.(float64)
				if y, ok := pyFloat(v); ok && isFloat {
					t := x + y
					if math.Abs(x) >= math.Abs(y) {
						lost += (x - t) + y
					} else {
						lost += (y - t) + x
					}
					total = t
					return true
				}
				total = p.binary("+", total, v)
				return true
			})
			if x, ok := total.(float64); ok && !math.IsNaN(lost) && !math.IsInf(lost, 0) {
				return x + lost
			}
			return total
		},
		"min": func(p *python, args []any, kw pyKwargs) any { return p.extreme(args, kw, "<") },
		"max": func(p *python, args []any, kw pyKwargs) any { return p.extreme(args, kw, ">") },
		"any": func(p *python, args []any, _ pyKwargs) any {
			p.need(args, 1)
			return !p.each(args[0], func(v any) bool { return !p.truth(v) })
		},
		"all": func(p *python, args []any, _ pyKwargs) any {
			p.need(args, 1)
			return p.each(args[0], func(v any) bool { return p.truth(v) })
		},
		"abs": func(p *python, args []any, _ pyKwargs) any {
			p.need(args, 1)
			if i, ok := pyInteger(args[0]); ok {
				return new(big.Int).Abs(i)
			}
			if f, ok := args[0].(float64); ok {
				return math.Abs(f)
			}
			p.raise("TypeError", "bad operand type for abs(): '%s'", pyTypeName(args[0]))
			return nil
		},
		"round": func(p *python, args []any, kw pyKwargs) any {
			p.need(args, 1)
			if _, ok := pyInteger(args[0]); ok {
				return args[0]
			}
			f, number := pyFloat(args[0])
			if !number {
				if o, ok := args[0].(*pyObject); ok {
					if m, ok := o.class.find("__round__"); ok {
						return p.call(p.bind(m, o, o.class), args[1:], kw)
					}
				}
				p.raise("TypeError", "type %s doesn't define __round__ method", pyTypeName(args[0]))
			}
			digits := arg(args, kw, 1, "ndigits", nil)
			if digits == nil {
				i, _ := big.NewFloat(math.RoundToEven(f)).Int(nil)
				return i
			}
			rounded, _ := strconv.ParseFloat(strconv.FormatFloat(f, 'f', max(0, min(30, p.int(digits))), 64), 64)
			return rounded
		},
		"pow": func(p *python, args []any, _ pyKwargs) any {
			p.need(args, 2)
			if len(args) < 3 {
				return p.binary("**", args[0], args[1])
			}
			x, ok1 := pyInteger(args[0])
			y, ok2 := pyInteger(args[1])
			m, ok3 := pyInteger(args[2])
			if !ok1 || !ok2 || !ok3 || m.Sign() == 0 || m.BitLen() > 8192 || y.BitLen() > 8192 {
				panic(pyUnsupported{"pow"})
			}
			z := new(big.Int).Exp(x, y, m)
			if z == nil {
				p.raise("ValueError", "base is not invertible for the given modulus")
			}
			return z
		},
		"divmod": func(p *python, args []any, _ pyKwargs) any {
			p.need(args, 2)
			return pyTuple{p.binary("//", args[0], args[1]), p.binary("%", args[0], args[1])}
		},
		"ord": func(p *python, args []any, _ pyKwargs) any {
			p.need(args, 1)
			r := []rune(p.text(args[0]))
			if len(r) != 1 {
				p.raise("TypeError", "ord() expected a character, but string of length %d found", len(r))
			}
			return pyInt(int(r[0]))
		},
		"chr": func(p *python, args []any, _ pyKwargs) any {
			p.need(args, 1)
			i := p.int(args[0])
			if i < 0 || i > unicode.MaxRune {
				p.raise("ValueError", "chr() arg not in range(0x110000)")
			}
			return string(rune(i))
		},
		"hex": func(p *python, args []any, _ pyKwargs) any { p.need(args, 1); return p.format(args[0], "#x") },
		"oct": func(p *python, args []any, _ pyKwargs) any { p.need(args, 1); return p.format(args[0], "#o") },
		"bin": func(p *python, args []any, _ pyKwargs) any { p.need(args, 1); return p.format(args[0], "#b") },
		"format": func(p *python, args []any, kw pyKwargs) any {
			p.need(args, 1)
			return p.format(args[0], p.string(arg(args, kw, 1, "", "")))
		},
		"id": func(p *python, args []any, _ pyKwargs) any {
			p.need(args, 1)
			return pyID(args[0])
		},
		"hash": func(p *python, args []any, _ pyKwargs) any {
			p.need(args, 1)
			if i, ok := pyInteger(args[0]); ok && i.BitLen() < 61 {
				return i
			}
			sum := sha256.Sum256([]byte(itoa(p.c.pid) + p.key(args[0])))
			return new(big.Int).SetBytes(sum[:7])
		},
		"type": func(p *python, args []any, _ pyKwargs) any {
			if len(args) == 3 {
				attrs := map[string]any{}
				if d, ok := plain(args[2]).(*pyDict); ok {
					for i, key := range d.keys {
						attrs[p.str(key)] = d.vals[i]
					}
				}
				class := &pyClass{name: p.string(args[0])}
				p.derive(class, p.items(args[1]), attrs)
				for _, v := range attrs {
					if f, ok := v.(*pyFunc); ok && f.owner == nil {
						f.owner = class
					}
				}
				return class
			}
			p.need(args, 1)
			if o, ok := args[0].(*pyObject); ok {
				return o.class
			}
			if f, ok := p.builtin(pyTypeName(args[0])); ok {
				return f
			}
			return &pyClass{name: pyTypeName(args[0]), native: true}
		},
		"isinstance": func(p *python, args []any, _ pyKwargs) any {
			p.need(args, 2)
			types := []any{args[1]}
			if t, ok := args[1].(pyTuple); ok {
				types = t
			}
			for _, t := range types {
				switch t.(type) {
				case string, *big.Int, *pyList, float64, *pyDict, pyBytes:
					p.raise("TypeError", "isinstance() arg 2 must be a type, a tuple of types, or a union")
				}
				if o, ok := args[0].(*pyObject); ok {
					if b, ok := t.(*pyBuiltin); ok && (o.class.builtin() == b.name || b.name == "tuple" && o.attrs["  tuple"] != nil) {
						return true
					}
				}
				switch t := t.(type) {
				case *pyClass:
					if o, ok := args[0].(*pyObject); ok && o.class.isA(t) || t == pyObjectClass {
						return true
					}
					if name := t.name; t.native && (name == pyTypeName(args[0])) {
						return true
					}
				case *pyTuple:
				case *pyBuiltin:
					if name := pyTypeName(args[0]); t.name == name || t.name == "int" && name == "bool" {
						return true
					}
				}
			}
			return false
		},
		"issubclass": func(p *python, args []any, _ pyKwargs) any {
			p.need(args, 2)
			types := []any{args[1]}
			if t, ok := args[1].(pyTuple); ok {
				types = t
			}
			return slices.ContainsFunc(types, func(t any) bool {
				a, isClass := args[0].(*pyClass)
				if b, ok := args[0].(*pyBuiltin); ok && pyBuiltinClasses[b.name] != nil {
					a, isClass = pyBuiltinClasses[b.name], true
				}
				if !isClass {
					p.raise("TypeError", "issubclass() arg 1 must be a class")
				}
				switch t := t.(type) {
				case *pyClass:
					return a.isA(t)
				case *pyBuiltin:
					return a.builtin() == t.name || a.name == "bool" && t.name == "int"
				}
				return false
			})
		},
		"callable": func(p *python, args []any, _ pyKwargs) any {
			p.need(args, 1)
			switch v := args[0].(type) {
			case *pyFunc, *pyBuiltin, *pyMethod, *pyClass:
				return true
			case *pyObject:
				_, ok := v.class.find("__call__")
				return ok
			}
			return false
		},
		"getattr": func(p *python, args []any, _ pyKwargs) any {
			p.need(args, 2)
			if len(args) > 2 && !p.hasAttr(args[0], p.string(args[1])) {
				return args[2]
			}
			return p.attr(args[0], p.string(args[1]))
		},
		"hasattr": func(p *python, args []any, _ pyKwargs) any {
			p.need(args, 2)
			return p.hasAttr(args[0], p.string(args[1]))
		},
		"setattr": func(p *python, args []any, _ pyKwargs) any {
			p.need(args, 3)
			p.assignAttr(args[0], p.string(args[1]), args[2])
			return nil
		},
		"iter": func(p *python, args []any, _ pyKwargs) any {
			p.need(args, 1)
			if len(args) > 1 {
				return lazily(func() (any, bool) {
					v := p.call(args[0], nil, nil)
					return v, !p.equal(v, args[1])
				})
			}
			return p.iterator(args[0])
		},
		"next": func(p *python, args []any, _ pyKwargs) any {
			p.need(args, 1)
			switch it := args[0].(type) {
			case *pyIter:
				if v, ok := p.next(it); ok {
					return v
				}
				if len(args) < 2 {
					p.stopIteration(it)
				}
				return args[1]
			case *pyObject:
				if m, ok := it.class.find("__next__"); ok {
					if len(args) > 1 {
						if v, ok := p.untilStop(func() any { return p.call(m, []any{it}, nil) }); ok {
							return v
						}
						return args[1]
					}
					return p.call(m, []any{it}, nil)
				}
			}
			p.raise("TypeError", "'%s' object is not an iterator", pyTypeName(args[0]))
			return nil
		},
		"open": pyOpen,
		"exec": func(p *python, args []any, _ pyKwargs) any {
			p.need(args, 1)
			p.evaluate(p.text(args[0]), args, false)
			return nil
		},
		"eval": func(p *python, args []any, _ pyKwargs) any {
			p.need(args, 1)
			return p.evaluate(p.text(args[0]), args, true)
		},
		"compile": func(p *python, args []any, _ pyKwargs) any { p.need(args, 1); return p.text(args[0]) },
		"globals": func(p *python, _ []any, _ pyKwargs) any { return p.namespace(p.frame().globals) },
		"locals":  func(p *python, _ []any, _ pyKwargs) any { return p.namespace(p.frame().vars) },
		"exit":    func(p *python, args []any, _ pyKwargs) any { p.exit(args); return nil },
		"quit":    func(p *python, args []any, _ pyKwargs) any { p.exit(args); return nil },
		"__import__": func(p *python, args []any, _ pyKwargs) any {
			p.need(args, 1)
			top, _, _ := strings.Cut(p.string(args[0]), ".")
			p.importModule(p.string(args[0]))
			return p.importModule(top)
		},
	}
}

// evaluate is exec and eval.
func (p *python) evaluate(src string, args []any, expression bool) any {
	f := p.frame()
	vars := f.vars
	if len(args) > 1 {
		d, ok := args[1].(*pyDict)
		if !ok {
			p.raise("TypeError", "globals must be a dict, not %s", pyTypeName(args[1]))
		}
		vars = map[string]any{}
		for i, key := range d.keys {
			vars[p.str(key)] = d.vals[i]
		}
	}
	if p.nested > maxPyNested/4 || len(p.frames) >= maxPyDepth {
		p.raise("RecursionError", "maximum recursion depth exceeded")
	}
	p.alloc(len(src) * 20)
	inner := &pyFrame{vars: vars, globals: f.globals, name: "<module>", parent: f.parent}
	if len(args) > 1 {
		inner.globals = vars
	}
	if expression {
		n := p.parse(func() []*pyNode { return []*pyNode{pyParseExpr(src)} })[0]
		p.frames = append(p.frames, inner)
		v := p.eval(n)
		p.frames = p.frames[:len(p.frames)-1]
		return v
	}
	body := p.parse(func() []*pyNode { return pyParse(src) })
	p.frames = append(p.frames, inner)
	p.block(body)
	p.frames = p.frames[:len(p.frames)-1]
	return nil
}

// parse turns the errors of the parser into exceptions.
func (p *python) parse(f func() []*pyNode) []*pyNode {
	defer func() {
		switch e := recover().(type) {
		case nil:
		case pySyntax:
			p.raise("SyntaxError", "%s (<string>, line %d)", e.message, e.line)
		default:
			panic(e)
		}
	}()
	return f()
}

func (p *python) namespace(vars map[string]any) *pyDict {
	d := &pyDict{}
	for _, name := range slices.Sorted(maps.Keys(vars)) {
		if !strings.HasPrefix(name, " ") {
			p.put(d, name, vars[name])
		}
	}
	return d
}

func (p *python) gather(source any, f func(any) any) *pyIter {
	result := &pyIter{}
	p.each(source, func(v any) bool {
		p.alloc(64)
		result.items = append(result.items, f(v))
		return true
	})
	return result
}

func (p *python) sort(items []any, kw pyKwargs) {
	keys := items
	if key := kw["key"]; key != nil {
		keys = make([]any, len(items))
		for i, v := range items {
			keys[i] = p.call(key, []any{v}, nil)
		}
	}
	at := make([]int, len(items))
	for i := range at {
		at[i] = i
	}
	reverse := p.truth(kw["reverse"])
	slices.SortStableFunc(at, func(i, j int) int {
		n := p.order("<", keys[i], keys[j])
		if n == 2 {
			n = 0
		}
		if reverse {
			return -n
		}
		return n
	})
	sorted := make([]any, len(items))
	for i, from := range at {
		sorted[i] = items[from]
	}
	copy(items, sorted)
}

func (p *python) extreme(args []any, kw pyKwargs, op string) any {
	p.need(args, 1)
	source := any(pyTuple(args))
	if len(args) == 1 {
		source = args[0]
	}
	var best, bestKey any
	found := false
	p.each(source, func(v any) bool {
		key := v
		if f := kw["key"]; f != nil {
			key = p.call(f, []any{v}, nil)
		}
		if !found || p.compare(op, key, bestKey) {
			best, bestKey, found = v, key, true
		}
		return true
	})
	if !found {
		if v, ok := kw["default"]; ok {
			return v
		}
		p.raise("ValueError", "%s() iterable argument is empty", map[string]string{"<": "min", ">": "max"}[op])
	}
	return best
}

func pyIntOf(p *python, args []any, kw pyKwargs) any {
	if len(args) == 0 {
		return pyInt(0)
	}
	switch v := args[0].(type) {
	case float64:
		if math.IsNaN(v) || math.IsInf(v, 0) {
			p.raise("OverflowError", "cannot convert float infinity to integer")
		}
		i, _ := big.NewFloat(math.Trunc(v)).Int(nil)
		return i
	case string, pyBytes:
		base := p.int(arg(args, kw, 1, "base", pyInt(10)))
		text := strings.ToLower(strings.TrimSpace(p.text(v)))
		if len(text) > 4300 {
			p.raise("ValueError", "Exceeds the limit (4300 digits) for integer string conversion: value has %d digits; use sys.set_int_max_str_digits() to increase the limit", len(text))
		}
		digits := strings.ReplaceAll(text, "_", "")
		if prefix := map[int]string{16: "0x", 8: "0o", 2: "0b"}[base]; prefix != "" {
			digits = strings.Replace(digits, prefix, "", 1)
		}
		if base == 0 || base >= 2 && base <= 36 {
			if i, ok := new(big.Int).SetString(digits, base); ok && !strings.HasPrefix(text, "_") {
				return i
			}
		}
		p.raise("ValueError", "invalid literal for int() with base %d: %s", base, p.repr(v))
	}
	i, ok := pyInteger(args[0])
	if !ok {
		p.raise("TypeError", "int() argument must be a string, a bytes-like object or a real number, not '%s'", pyTypeName(args[0]))
	}
	return i
}

func pyFloatOf(p *python, args []any, _ pyKwargs) any {
	if len(args) == 0 {
		return 0.0
	}
	if s, ok := args[0].(string); ok {
		f, err := strconv.ParseFloat(strings.TrimSpace(s), 64)
		if err != nil && !strings.Contains(err.Error(), "range") || strings.ContainsAny(s, "xXpP") {
			p.raise("ValueError", "could not convert string to float: %s", p.repr(s))
		}
		return f
	}
	f, ok := pyFloat(args[0])
	if !ok {
		p.raise("TypeError", "float() argument must be a string or a real number, not '%s'", pyTypeName(args[0]))
	}
	return f
}

func pyBytesOf(p *python, args []any, kw pyKwargs) any {
	if len(args) == 0 {
		return pyBytes("")
	}
	switch v := args[0].(type) {
	case pyBytes:
		return v
	case string:
		if len(args) < 2 && len(kw) == 0 {
			p.raise("TypeError", "string argument without an encoding")
		}
		return p.encode(v, arg(args, kw, 1, "encoding", "utf-8"))
	case *big.Int:
		return pyBytes(p.repeat("\x00", p.int(v)))
	}
	items := p.items(args[0])
	data := make([]byte, len(items))
	for i, v := range items {
		n := p.int(v)
		if n < 0 || n > 255 {
			p.raise("ValueError", "bytes must be in range(0, 256)")
		}
		data[i] = byte(n)
	}
	return pyBytes(data)
}

func pySetOf(p *python, args []any, _ pyKwargs) any {
	d := &pyDict{set: true}
	if len(args) > 0 {
		p.each(args[0], func(v any) bool { p.put(d, v, nil); return true })
	}
	return d
}

func (p *python) update(d *pyDict, source any) {
	source = plain(source)
	if o, ok := source.(*pyObject); ok && !d.set {
		if keys, ok := o.class.find("keys"); ok {
			p.each(p.call(p.bind(keys, o, o.class), nil, nil), func(key any) bool { p.put(d, key, p.index(o, key)); return true })
			return
		}
	}
	if other, ok := source.(*pyDict); ok && !d.set {
		for i, key := range other.keys {
			p.put(d, key, other.vals[i])
		}
		return
	}
	p.each(source, func(v any) bool {
		if d.set {
			p.put(d, v, nil)
			return true
		}
		pair := p.items(v)
		if len(pair) != 2 {
			p.raise("ValueError", "dictionary update sequence element #0 has length %d; 2 is required", len(pair))
		}
		p.put(d, pair[0], pair[1])
		return true
	})
}

func (p *python) codec(name any) string {
	short := strings.NewReplacer("_", "", "-", "", " ", "").Replace(strings.ToLower(p.str(name)))
	if !slices.Contains(pyEncodings, short) {
		p.raise("LookupError", "unknown encoding: %s", p.str(name))
	}
	return short
}

var pyEncodings = strings.Fields(`037 1026 1125 1140 1250 1251 1252 1253 1254 1255 1256 1257 1258 273 424 437 500 646 775 850 852 855 857 858 860 861 862 863 864 865 866 869 8859 932 936 949 950 ansi
	ansix3.41968 ansix3.41986 ansix341968 arabic ascii asmo708 base64 base64codec big5 big5hkscs big5tw bz2 bz2codec chinese cp037 cp1026 cp1051 cp1125 cp1140 cp1250 cp1251
	cp1252 cp1253 cp1254 cp1255 cp1256 cp1257 cp1258 cp1361 cp154 cp273 cp367 cp424 cp437 cp500 cp65001 cp775 cp819 cp850 cp852 cp855 cp857 cp858 cp860 cp861 cp862 cp863
	cp864 cp865 cp866 cp866u cp869 cp932 cp936 cp949 cp950 cpgr cpis csHPRoman8 csascii csbig5 csibm037 csibm1026 csibm273 csibm424 csibm500 csibm855 csibm857 csibm858
	csibm860 csibm861 csibm863 csibm864 csibm865 csibm866 csibm869 csiso2022jp csiso2022kr csiso58gb231280 csisolatin1 csisolatin2 csisolatin3 csisolatin4 csisolatin5
	csisolatin6 csisolatinarabic csisolatincyrillic csisolatingreek csisolatinhebrew cskoi8r cspc775baltic cspc850multilingual cspc862latinhebrew cspc8codepage437 cspcp852
	csptcp154 csshiftjis cyrillic cyrillicasian dbcs ebcdiccpbe ebcdiccpca ebcdiccpch ebcdiccphe ebcdiccpnl ebcdiccpus ebcdiccpwt ecma114 ecma118 elot928 euccn eucgb2312cn
	eucjis2004 eucjisx0213 eucjp euckr gb18030 gb180302000 gb2312 gb23121980 gb231280 gbk greek greek8 hebrew hex hexcodec hkscs hproman8 hz hzgb hzgb2312 ibm037 ibm039
	ibm1026 ibm1051 ibm1125 ibm1140 ibm273 ibm367 ibm424 ibm437 ibm500 ibm775 ibm819 ibm850 ibm852 ibm855 ibm857 ibm858 ibm860 ibm861 ibm862 ibm863 ibm864 ibm865 ibm866
	ibm869 iso2022jp iso2022jp1 iso2022jp2 iso2022jp2004 iso2022jp3 iso2022jpext iso2022kr iso646.irv1991 iso646us iso8859 iso88591 iso885910 iso8859101992 iso885911
	iso8859112001 iso885911987 iso885913 iso885914 iso8859141998 iso885915 iso885916 iso8859162001 iso88592 iso885921987 iso88593 iso885931988 iso88594 iso885941988 iso88595
	iso885951988 iso88596 iso885961987 iso88597 iso885971987 iso88598 iso885981988 iso88599 iso885991989 isoceltic isoir100 isoir101 isoir109 isoir110 isoir126 isoir127
	isoir138 isoir144 isoir148 isoir157 isoir166 isoir199 isoir226 isoir58 isoir6 jisx0213 johab koi8r korean ksc5601 ksc56011987 ksx1001 kz1048 l1 l10 l2 l3 l4 l5 l6 l7 l8
	l9 latin latin1 latin10 latin2 latin3 latin4 latin5 latin6 latin7 latin8 latin9 maccenteuro maccentraleurope maccyrillic macgreek maciceland macintosh maclatin2 macroman
	macturkish mbcs ms1361 ms932 ms936 ms949 ms950 mskanji pt154 ptcp154 quopri quopricodec quotedprintable r8 rk1048 roman8 rot13 ruscii shiftjis shiftjis2004 shiftjisx0213
	sjis sjis2004 sjisx0213 strk10482002 thai tis620 tis6200 tis62025290 tis62025291 u16 u32 u7 u8 uhc ujis unicode11utf7 unicodebigunmarked unicodelittleunmarked us usascii
	utf utf16 utf16be utf16le utf32 utf32be utf32le utf7 utf8 utf8ucs2 utf8ucs4 uu uucodec windows1250 windows1251 windows1252 windows1253 windows1254 windows1255 windows1256
	windows1257 windows1258 xmacjapanese xmackorean xmacsimpchinese xmactradchinese zip zlib zlibcodec`)

func (p *python) encode(s string, encoding any) pyBytes {
	switch p.codec(encoding) {
	case "utf8":
		return pyBytes(s)
	case "ascii", "latin1", "iso88591":
		limit := rune(256)
		if p.codec(encoding) == "ascii" {
			limit = 128
		}
		data := make([]byte, 0, len(s))
		for i, r := range s {
			if r >= limit {
				p.raise("UnicodeEncodeError", "'%s' codec can't encode character '\\u%04x' in position %d: ordinal not in range(%d)", p.str(encoding), r, i, limit)
			}
			data = append(data, byte(r))
		}
		return pyBytes(data)
	}
	panic(pyUnsupported{"encoding"})
}

func (p *python) decode(s string, encoding, errors any) any {
	p.alloc(len(s))
	switch p.codec(encoding) {
	case "utf8", "ascii":
		if !utf8.ValidString(s) {
			switch errors {
			case "ignore":
				return strings.ToValidUTF8(s, "")
			case "replace":
				return strings.ToValidUTF8(s, "\uFFFD")
			}
			at := 0
			for at < len(s) {
				r, size := utf8.DecodeRuneInString(s[at:])
				if r == utf8.RuneError && size == 1 {
					break
				}
				at += size
			}
			p.raise("UnicodeDecodeError", "'utf-8' codec can't decode byte 0x%02x in position %d: invalid start byte", s[at], at)
		}
		return s
	case "latin1", "iso88591":
		runes := make([]rune, len(s))
		for i := range len(s) {
			runes[i] = rune(s[i])
		}
		return string(runes)
	case "hex":
		return p.unhex(s)
	case "base64":
		return p.unbase64(s, base64.StdEncoding)
	case "rot13":
		return strings.Map(func(r rune) rune {
			switch {
			case r >= 'a' && r <= 'z':
				return 'a' + (r-'a'+13)%26
			case r >= 'A' && r <= 'Z':
				return 'A' + (r-'A'+13)%26
			}
			return r
		}, s)
	}
	panic(pyUnsupported{"encoding"})
}

func (p *python) unhex(s string) pyBytes {
	data, err := hex.DecodeString(strings.Join(strings.Fields(s), ""))
	if err != nil {
		p.raise("ValueError", "non-hexadecimal number found in fromhex() arg")
	}
	return pyBytes(data)
}

func (p *python) unbase64(s string, encoding *base64.Encoding) pyBytes {
	padding := strings.Count(s, "=")
	s = strings.Map(func(r rune) rune {
		if r < 128 && isAlnum(byte(r)) || strings.ContainsRune("+/-_", r) {
			return r
		}
		return -1
	}, s)
	if len(s)%4 == 1 {
		p.raise("Error", "Invalid base64-encoded string: number of data characters (%d) cannot be 1 more than a multiple of 4", len(s))
	}
	data, err := encoding.WithPadding(base64.NoPadding).DecodeString(s)
	if err != nil || len(s)%4 != 0 && padding < 4-len(s)%4 {
		p.raise("Error", "Incorrect padding")
	}
	p.alloc(len(data))
	return pyBytes(data)
}

// readLine reads from standard input.
func (p *python) readLine() (string, bool) {
	if p.c.fromTTY(p.c.in) {
		line, err := p.c.tty.ReadLine("", false, nil)
		p.c.work.resume()
		if err != nil {
			return "", false
		}
		return line + "\n", true
	}
	var line []byte
	one := make([]byte, 1)
	for len(line) < maxPyObject {
		if n, err := p.c.in.Read(one); n == 0 && err != nil {
			return string(line), len(line) > 0
		} else if n == 0 {
			continue
		}
		p.tick()
		if line = append(line, one[0]); one[0] == '\n' {
			break
		}
	}
	return string(line), true
}

// native makes an object of a class that is not written in Python.
func (p *python) native(class string, attrs map[string]any) *pyObject {
	p.alloc(512)
	for name, v := range attrs {
		if b, ok := v.(*pyBuiltin); ok && b.name == "" {
			b.name = name
		}
	}
	return &pyObject{class: &pyClass{name: class, native: true}, attrs: attrs}
}

func (p *python) hasAttr(o any, name string) (ok bool) {
	depth := len(p.frames)
	defer func() {
		if e := recover(); e != nil {
			if raised, isRaise := e.(*pyRaise); !isRaise || raised.value.class.name != "AttributeError" {
				panic(e)
			}
			p.frames = p.frames[:depth]
			ok = false
		}
	}()
	p.attr(o, name)
	return true
}

func (p *python) attr(o any, name string) any {
	bind := func(f func(args []any, kw pyKwargs) any) any { return &pyBuiltin{name: name, call: f} }
	switch o := o.(type) {
	case *pyModule:
		if v, ok := o.attrs[name]; ok {
			return v
		}
		if name == "__dict__" {
			return p.namespace(o.attrs)
		}
		if list, known := pyAttributes["module "+o.name]; pyKnownModules[o.name+"."+name] || o.file != "" || known && !slices.Contains(strings.Fields(list), name) {
			p.noAttribute(o, name, "module '%s' has no attribute '%s'", o.name, name)
		}
		panic(pyUnsupported{o.name + "." + name})
	case *pyClass:
		if v, ok := o.find(name); ok {
			return p.bind(v, nil, o)
		}
		switch name {
		case "__name__", "__qualname__":
			return o.name
		case "__module__":
			return cmpOr(o.module, "builtins")
		case "__doc__":
			return nil
		case "__dict__":
			return p.namespace(o.attrs)
		case "__bases__", "__mro__", "mro":
			line := pyTuple{}
			for _, c := range o.ancestors() {
				line = append(line, c)
			}
			if o != pyObjectClass {
				line = append(line, pyObjectClass)
			}
			if name == "mro" {
				return bind(func([]any, pyKwargs) any { return &pyList{line} })
			} else if name == "__bases__" {
				return line[min(1, len(line)-1):min(2, len(line))]
			}
			return line
		case "__class__":
			return p.mustBuiltin("type")
		case "__new__":
			return bind(func(args []any, kw pyKwargs) any {
				p.need(args, 1)
				class, _ := args[0].(*pyClass)
				return p.call(p.superAttr(&pySuper{class, class}, "__new__"), args, kw)
			})
		}
		if strings.HasPrefix(name, "__") && !o.native {
			return bind(func(args []any, kw pyKwargs) any {
				p.need(args, 1)
				if object, ok := args[0].(*pyObject); ok {
					return p.call(p.superAttr(&pySuper{o, object}, name), args[1:], kw)
				}
				return nil
			})
		}
		if o.native || pyExceptions[o.name] == o {
			panic(pyUnsupported{name})
		}
		p.noAttribute(o, name, "type object '%s' has no attribute '%s'", o.name, name)
	case *pyObject:
		own, inClass := o.class.find(name)
		if property, ok := own.(*pyProperty); ok {
			return p.bind(property, o, o.class)
		}
		if v, ok := o.attrs[name]; ok {
			return v
		}
		if inClass {
			return p.bind(own, o, o.class)
		}
		switch name {
		case "__class__":
			return o.class
		case "__dict__":
			return p.attributes(o)
		case "__doc__", "__cause__", "__context__", "__traceback__":
			return nil
		case "__module__":
			return cmpOr(o.class.module, "builtins")
		case "with_traceback":
			return bind(func([]any, pyKwargs) any { return o })
		case "add_note":
			return bind(func([]any, pyKwargs) any { return nil })
		}
		if value := plain(o); value != any(o) {
			if o.class.builtin() != "" || !p.hasAttr(value, name) {
				return p.attr(value, name)
			}
			return p.attr(value, name)
		}
		if m, ok := o.class.find("__getattr__"); ok {
			return p.call(m, []any{o, name}, nil)
		}
		if f := p.dunder(o, name); f != nil && !o.class.native {
			return bind(f)
		}
		if o.class.native {
			if strings.HasPrefix(o.class.name, "_io.") {
				p.noAttribute(o, name, "'%s' object has no attribute '%s'", o.class.name, name)
			}
			panic(pyUnsupported{o.class.name + "." + name})
		}
		p.noAttribute(o, name, "'%s' object has no attribute '%s'", o.class.name, name)
	case *pySuper:
		return p.superAttr(o, name)
	case *pyProperty:
		if name == "setter" || name == "getter" || name == "deleter" {
			return bind(func(args []any, _ pyKwargs) any {
				p.need(args, 1)
				changed := *o
				if name == "setter" {
					changed.set = args[0]
				} else if name == "getter" {
					changed.get = args[0]
				}
				return &changed
			})
		}
	case *pyIter:
		if f := p.iterMethod(o, name); f != nil {
			return bind(f)
		}
	case *pyArray:
		if f := p.arrayMethod(o, name); f != nil {
			return bind(f)
		}
		return p.attr(pyBytes(o.data), name)
	case *pyMethod:
		switch name {
		case "__self__":
			return o.self
		case "__func__":
			return o.f
		}
		return p.attr(o.f, name)
	case *pyFunc:
		if v, ok := o.attrs[name]; ok {
			return v
		}
		switch name {
		case "__qualname__":
			return pyQualified(o)
		case "__name__":
			return o.name
		case "__module__":
			return o.scope.globals["__name__"]
		case "__doc__":
			if len(o.body) > 0 && o.body[0].op == "expr" && o.body[0].a.op == "const" {
				if text, ok := o.body[0].a.value.(string); ok {
					return text
				}
			}
			return nil
		case "__dict__":
			return p.namespace(o.attrs)
		case "__call__":
			return o
		case "__defaults__":
			t := pyTuple{}
			for i, param := range o.params {
				if param.a != nil {
					t = append(t, o.defaults[i])
				}
			}
			return t
		case "__code__":
			names := pyTuple{}
			for _, param := range o.params {
				names = append(names, param.name)
			}
			return p.native("code", map[string]any{"co_argcount": pyInt(len(names)), "co_varnames": names, "co_name": o.name})
		case "__get__":
			return bind(func(args []any, _ pyKwargs) any { p.need(args, 1); return &pyMethod{args[0], o} })
		}
		p.noAttribute(o, name, "'function' object has no attribute '%s'", name)
	case *pyBuiltin:
		switch o.name + "." + name {
		case "bytes.fromhex", "bytearray.fromhex":
			return bind(func(args []any, _ pyKwargs) any { p.need(args, 1); return p.unhex(p.string(args[0])) })
		case "int.from_bytes":
			return bind(func(args []any, kw pyKwargs) any {
				p.need(args, 1)
				data := []byte(p.text(args[0]))
				if arg(args, kw, 1, "byteorder", "big") == "little" {
					slices.Reverse(data)
				}
				return new(big.Int).SetBytes(data)
			})
		case "str.join":
			return bind(func(args []any, _ pyKwargs) any { p.need(args, 2); return p.join(p.string(args[0]), args[1]) })
		}
		switch name {
		case "__new__":
			return bind(func(args []any, kw pyKwargs) any {
				p.need(args, 1)
				class, ok := args[0].(*pyClass)
				if !ok {
					return p.call(o, args[1:], kw)
				}
				return &pyObject{class: class, attrs: map[string]any{"  value": p.call(o, args[1:], kw)}}
			})
		case "__qualname__":
			return pyQualified(o)
		case "__name__":
			return o.name
		case "__module__":
			return "builtins"
		case "__doc__":
			return pyDocs[o.name]
		case "fromkeys":
			return bind(func(args []any, _ pyKwargs) any {
				p.need(args, 1)
				d := &pyDict{}
				p.each(args[0], func(key any) bool { p.put(d, key, append(args, nil)[1]); return true })
				return d
			})
		case "maketrans":
			return p.attr("", name)
		}
		if _, isType := pyTypes[o.name]; isType {
			return bind(func(args []any, kw pyKwargs) any { // str.upper and the like
				p.need(args, 1)
				if f := p.dunder(plain(args[0]), name); f != nil {
					return f(args[1:], kw)
				}
				if object, ok := args[0].(*pyObject); ok && name == "__init__" {
					object.attrs["  value"] = p.call(o, args[1:], kw)
					return nil
				}
				return p.call(p.attr(args[0], name), args[1:], kw)
			})
		}
		panic(pyUnsupported{o.name + "." + name})
	case string:
		if f := pyStringMethods[name]; f != nil {
			return bind(func(args []any, kw pyKwargs) any { return f(p, o, args, kw) })
		}
	case pyBytes:
		switch name {
		case "decode":
			return bind(func(args []any, kw pyKwargs) any {
				return p.decode(string(o), arg(args, kw, 0, "encoding", "utf-8"), arg(args, kw, 1, "errors", "strict"))
			})
		case "hex":
			return bind(func([]any, pyKwargs) any { p.alloc(2 * len(o)); return hex.EncodeToString([]byte(o)) })
		case "join":
			return bind(func(args []any, _ pyKwargs) any { p.need(args, 1); return pyBytes(p.join(string(o), args[0])) })
		case "encode", "format", "isidentifier":
			p.noAttribute(o, name, "'bytes' object has no attribute '%s'", name)
		}
		if f := pyStringMethods[name]; f != nil {
			return bind(func(args []any, kw pyKwargs) any { return pyAsBytes(f(p, string(o), args, kw)) })
		}
	case *pyList:
		if f := p.listMethod(o, name); f != nil {
			return bind(f)
		}
	case *pyDict:
		if f := p.dictMethod(o, name); f != nil {
			return bind(f)
		}
	case pyTuple:
		if name == "index" || name == "count" {
			return bind(p.listMethod(&pyList{o}, name))
		}
	case *big.Int:
		switch name {
		case "bit_length":
			return bind(func([]any, pyKwargs) any { return pyInt(o.BitLen()) })
		case "to_bytes":
			return bind(func(args []any, kw pyKwargs) any {
				size := p.int(arg(args, kw, 0, "length", pyInt(1)))
				if size < 0 || size > maxPyBits || o.Sign() < 0 || o.BitLen() > size*8 {
					p.raise("OverflowError", "int too big to convert")
				}
				data := o.FillBytes(make([]byte, size))
				if arg(args, kw, 1, "byteorder", "big") == "little" {
					slices.Reverse(data)
				}
				return pyBytes(data)
			})
		}
	case float64:
		if name == "is_integer" {
			return bind(func([]any, pyKwargs) any { return o == math.Trunc(o) })
		}
	}
	switch name {
	case "__class__":
		return p.call(p.mustBuiltin("type"), []any{o}, nil)
	case "__doc__":
		return pyDocs[pyTypeName(o)]
	case "real", "numerator":
		return o
	case "imag":
		return pyInt(0)
	case "denominator":
		return pyInt(1)
	case "__init_subclass__", "__reduce_ex__", "__reduce__", "__subclasshook__":
		panic(pyUnsupported{name})
	}
	if f := p.dunder(o, name); f != nil {
		return bind(f)
	}
	if name == "as_integer_ratio" || name == "conjugate" {
		panic(pyUnsupported{name})
	}
	if d, ok := o.(*pyDict); ok && d.set {
		switch name {
		case "issubset", "issuperset", "isdisjoint":
			return bind(func(args []any, _ pyKwargs) any {
				p.need(args, 1)
				other := pySetOf(p, args, nil).(*pyDict)
				switch name {
				case "issubset":
					return p.subset("<=", d, other)
				case "issuperset":
					return p.subset(">=", d, other)
				}
				return len(p.binary("&", d, other).(*pyDict).keys) == 0
			})
		case "difference_update", "intersection_update":
			return bind(func(args []any, _ pyKwargs) any {
				p.need(args, 1)
				*d = *p.binary(map[string]string{"difference_update": "-", "intersection_update": "&"}[name], d, pySetOf(p, args, nil)).(*pyDict)
				return nil
			})
		}
	} else if ok && name == "popitem" {
		return bind(func([]any, pyKwargs) any {
			if len(d.keys) == 0 {
				p.raise("KeyError", "popitem(): dictionary is empty")
			}
			key := d.keys[len(d.keys)-1]
			v, _ := p.pop(d, key)
			return pyTuple{key, v}
		})
	}
	p.noAttribute(o, name, "'%s' object has no attribute '%s'", pyTypeName(o), name)
	return nil
}

// pyAsBytes converts the result of a string method.
func pyAsBytes(v any) any {
	switch v := v.(type) {
	case string:
		return pyBytes(v)
	case *pyList:
		for i := range v.items {
			v.items[i] = pyAsBytes(v.items[i])
		}
	case pyTuple:
		for i := range v {
			v[i] = pyAsBytes(v[i])
		}
	}
	return v
}

func (p *python) join(sep string, source any) string {
	items := p.items(source)
	parts := make([]string, len(items))
	size := 0
	for i, v := range items {
		s, ok := v.(string)
		if b, isBytes := v.(pyBytes); isBytes {
			s, ok = string(b), true
		}
		if !ok {
			p.raise("TypeError", "sequence item %d: expected str instance, %s found", i, pyTypeName(v))
		}
		parts[i] = s
		if size += len(s) + len(sep); size > maxPyObject {
			p.raise("MemoryError", "")
		}
	}
	p.alloc(size)
	return strings.Join(parts, sep)
}

func pyStrings(parts []string) *pyList {
	items := make([]any, len(parts))
	for i, s := range parts {
		items[i] = s
	}
	return &pyList{items}
}

var pyStringMethods map[string]func(p *python, s string, args []any, kw pyKwargs) any

func init() {
	simple := func(f func(s string) string) func(*python, string, []any, pyKwargs) any {
		return func(p *python, s string, _ []any, _ pyKwargs) any { p.alloc(len(s)); return f(s) }
	}
	check := func(f func(r rune) bool) func(*python, string, []any, pyKwargs) any {
		return func(_ *python, s string, _ []any, _ pyKwargs) any {
			return s != "" && strings.IndexFunc(s, func(r rune) bool { return !f(r) }) < 0
		}
	}
	strip := func(left, right bool) func(*python, string, []any, pyKwargs) any {
		return func(p *python, s string, args []any, _ pyKwargs) any {
			cut := " \t\n\r\v\f"
			if len(args) > 0 && args[0] != nil {
				cut = p.text(args[0])
			}
			if left {
				s = strings.TrimLeft(s, cut)
			}
			if right {
				s = strings.TrimRight(s, cut)
			}
			return s
		}
	}
	affix := func(f func(s, affix string) bool) func(*python, string, []any, pyKwargs) any {
		return func(p *python, s string, args []any, _ pyKwargs) any {
			p.need(args, 1)
			if t, ok := args[0].(pyTuple); ok {
				return slices.ContainsFunc(t, func(v any) bool { return f(s, p.text(v)) })
			}
			return f(s, p.text(args[0]))
		}
	}
	find := func(f func(s, sub string) int, must bool) func(*python, string, []any, pyKwargs) any {
		return func(p *python, s string, args []any, _ pyKwargs) any {
			p.need(args, 1)
			from := 0
			if len(args) > 1 {
				if from = p.int(args[1]); from < 0 || from > len(s) || len(args) > 2 {
					panic(pyUnsupported{"find"})
				}
			}
			i := f(s[from:], p.text(args[0]))
			if i < 0 {
				if must {
					p.raise("ValueError", "substring not found")
				}
				return pyInt(-1)
			}
			return pyInt(utf8.RuneCountInString(s[:from+i]))
		}
	}
	justify := func(align string) func(*python, string, []any, pyKwargs) any {
		return func(p *python, s string, args []any, _ pyKwargs) any {
			p.need(args, 1)
			fill := " "
			if len(args) > 1 {
				fill = p.text(args[1])
			}
			missing := p.int(args[0]) - utf8.RuneCountInString(s)
			if missing <= 0 {
				return s
			}
			switch align {
			case "<":
				return s + p.repeat(fill, missing)
			case ">":
				return p.repeat(fill, missing) + s
			}
			left := missing/2 + missing&p.int(args[0])&1
			return p.repeat(fill, left) + s + p.repeat(fill, missing-left)
		}
	}
	split := func(p *python, s string, args []any, kw pyKwargs, last bool) any {
		sep, limit := arg(args, kw, 0, "sep", nil), p.int(arg(args, kw, 1, "maxsplit", pyInt(-1)))
		var parts []string
		switch {
		case sep == nil && limit < 0:
			parts = strings.Fields(s)
		case sep == nil:
			if last {
				panic(pyUnsupported{"rsplit"})
			}
			for s = strings.TrimLeft(s, " \t\n\r\v\f"); s != "" && limit > 0; limit-- {
				i := strings.IndexAny(s, " \t\n\r\v\f")
				if i < 0 {
					break
				}
				parts = append(parts, s[:i])
				s = strings.TrimLeft(s[i:], " \t\n\r\v\f")
			}
			if s != "" {
				parts = append(parts, s)
			}
		case p.text(sep) == "":
			p.raise("ValueError", "empty separator")
		default:
			by := p.text(sep)
			p.alloc((strings.Count(s, by) + 1) * 32)
			if parts = strings.Split(s, by); limit >= 0 && len(parts) > limit+1 {
				if last {
					cut := len(parts) - limit
					parts = append([]string{strings.Join(parts[:cut], by)}, parts[cut:]...)
				} else {
					parts = strings.SplitN(s, by, limit+1)
				}
			}
		}
		p.alloc(len(parts) * 32)
		return pyStrings(parts)
	}
	partition := func(last bool) func(*python, string, []any, pyKwargs) any {
		return func(p *python, s string, args []any, _ pyKwargs) any {
			p.need(args, 1)
			sep := p.text(args[0])
			i := strings.Index(s, sep)
			if last {
				i = strings.LastIndex(s, sep)
			}
			switch {
			case i >= 0:
				return pyTuple{s[:i], sep, s[i+len(sep):]}
			case last:
				return pyTuple{"", "", s}
			}
			return pyTuple{s, "", ""}
		}
	}
	pyStringMethods = map[string]func(p *python, s string, args []any, kw pyKwargs) any{
		"upper": simple(strings.ToUpper), "lower": simple(strings.ToLower), "casefold": simple(strings.ToLower),
		"capitalize": simple(func(s string) string {
			_, size := utf8.DecodeRuneInString(s)
			return strings.ToUpper(s[:size]) + strings.ToLower(s[size:])
		}),
		"swapcase": simple(func(s string) string {
			return strings.Map(func(r rune) rune {
				if unicode.IsUpper(r) {
					return unicode.ToLower(r)
				}
				return unicode.ToUpper(r)
			}, s)
		}),
		"strip": strip(true, true), "lstrip": strip(true, false), "rstrip": strip(false, true),
		"startswith": affix(strings.HasPrefix), "endswith": affix(strings.HasSuffix),
		"find": find(strings.Index, false), "rfind": find(strings.LastIndex, false), "index": find(strings.Index, true), "rindex": find(strings.LastIndex, true),
		"isdigit": check(unicode.IsDigit), "isnumeric": check(unicode.IsDigit), "isalpha": check(unicode.IsLetter), "isspace": check(unicode.IsSpace),
		"isalnum": check(func(r rune) bool { return unicode.IsLetter(r) || unicode.IsDigit(r) }),
		"isupper": func(_ *python, s string, _ []any, _ pyKwargs) any {
			return s == strings.ToUpper(s) && s != strings.ToLower(s)
		},
		"islower": func(_ *python, s string, _ []any, _ pyKwargs) any {
			return s == strings.ToLower(s) && s != strings.ToUpper(s)
		},
		"ljust": justify("<"), "rjust": justify(">"), "center": justify("^"),
		"zfill": func(p *python, s string, args []any, _ pyKwargs) any {
			p.need(args, 1)
			sign := ""
			if s != "" && (s[0] == '-' || s[0] == '+') {
				sign, s = s[:1], s[1:]
			}
			return sign + p.repeat("0", p.int(args[0])-len(sign)-len(s)) + s
		},
		"split":     func(p *python, s string, args []any, kw pyKwargs) any { return split(p, s, args, kw, false) },
		"rsplit":    func(p *python, s string, args []any, kw pyKwargs) any { return split(p, s, args, kw, true) },
		"partition": partition(false), "rpartition": partition(true),
		"splitlines": func(p *python, s string, _ []any, _ pyKwargs) any {
			p.alloc(strings.Count(s, "\n") * 32)
			parts := strings.Split(strings.ReplaceAll(s, "\r\n", "\n"), "\n")
			if parts[len(parts)-1] == "" {
				parts = parts[:len(parts)-1]
			}
			return pyStrings(parts)
		},
		"title": simple(func(s string) string {
			before := ' '
			return strings.Map(func(r rune) rune {
				last := before
				if before = r; unicode.IsLetter(last) {
					return unicode.ToLower(r)
				}
				return unicode.ToUpper(r)
			}, s)
		}),
		"isdecimal": check(unicode.IsDigit),
		"isascii": func(_ *python, s string, _ []any, _ pyKwargs) any {
			return !strings.ContainsFunc(s, func(r rune) bool { return r > 127 })
		},
		"isprintable": func(_ *python, s string, _ []any, _ pyKwargs) any {
			return !strings.ContainsFunc(s, func(r rune) bool { return !unicode.IsPrint(r) })
		},
		"istitle": func(_ *python, s string, _ []any, _ pyKwargs) any {
			return s != "" && s == strings.Title(strings.ToLower(s)) //nolint:staticcheck
		},
		"isidentifier": func(_ *python, s string, _ []any, _ pyKwargs) any {
			return s != "" && !unicode.IsDigit(rune(s[0])) && !strings.ContainsFunc(s, func(r rune) bool { return r != '_' && !unicode.IsLetter(r) && !unicode.IsDigit(r) })
		},
		"removeprefix": func(p *python, s string, args []any, _ pyKwargs) any {
			p.need(args, 1)
			return strings.TrimPrefix(s, p.text(args[0]))
		},
		"removesuffix": func(p *python, s string, args []any, _ pyKwargs) any {
			p.need(args, 1)
			return strings.TrimSuffix(s, p.text(args[0]))
		},
		"expandtabs": func(p *python, s string, args []any, kw pyKwargs) any {
			size := max(1, p.int(arg(args, kw, 0, "tabsize", pyInt(8))))
			var b strings.Builder
			column := 0
			for _, r := range s {
				if r == '\t' {
					n := size - column%size
					b.WriteString(p.repeat(" ", n))
					column += n
					continue
				}
				if column++; r == '\n' {
					column = 0
				}
				b.WriteRune(r)
			}
			return b.String()
		},
		"maketrans": func(p *python, _ string, args []any, _ pyKwargs) any {
			p.need(args, 1)
			d := &pyDict{}
			if source, ok := args[0].(*pyDict); ok {
				for i, key := range source.keys {
					if s, ok := key.(string); ok {
						key = pyInt(int([]rune(s + "\x00")[0]))
					}
					p.put(d, key, source.vals[i])
				}
				return d
			}
			p.need(args, 2)
			from, to := []rune(p.text(args[0])), []rune(p.text(args[1]))
			if len(from) != len(to) {
				p.raise("ValueError", "the first two maketrans arguments must have equal length")
			}
			for i, r := range from {
				p.put(d, pyInt(int(r)), pyInt(int(to[i])))
			}
			if len(args) > 2 {
				for _, r := range p.text(args[2]) {
					p.put(d, pyInt(int(r)), nil)
				}
			}
			return d
		},
		"translate": func(p *python, s string, args []any, _ pyKwargs) any {
			p.need(args, 1)
			var b strings.Builder
			for _, r := range s {
				v, ok := p.get(args[0].(*pyDict), pyInt(int(r)))
				switch v := v.(type) {
				case nil:
					if !ok {
						b.WriteRune(r)
					}
				case *big.Int:
					b.WriteRune(rune(v.Int64()))
				default:
					b.WriteString(p.str(v))
				}
			}
			return b.String()
		},
		"join": func(p *python, s string, args []any, _ pyKwargs) any { p.need(args, 1); return p.join(s, args[0]) },
		"replace": func(p *python, s string, args []any, _ pyKwargs) any {
			p.need(args, 2)
			old, by, n := p.text(args[0]), p.text(args[1]), -1
			if len(args) > 2 {
				n = p.int(args[2])
			}
			if size := len(s) + (strings.Count(s, old)+1)*max(0, len(by)-len(old)); size > maxPyObject {
				p.raise("MemoryError", "")
			} else {
				p.alloc(size)
			}
			return strings.Replace(s, old, by, n)
		},
		"count": func(p *python, s string, args []any, _ pyKwargs) any {
			p.need(args, 1)
			return pyInt(strings.Count(s, p.text(args[0])))
		},
		"encode": func(p *python, s string, args []any, kw pyKwargs) any {
			return p.encode(s, arg(args, kw, 0, "encoding", "utf-8"))
		},
		"format": func(p *python, s string, args []any, kw pyKwargs) any { return p.formatFields(s, args, kw) },
	}
}

// formatFields is str.format.
func (p *python) formatFields(s string, args []any, kw pyKwargs) string {
	var b strings.Builder
	next := 0
	for i := 0; i < len(s); i++ {
		if s[i] != '{' && s[i] != '}' {
			b.WriteByte(s[i])
			continue
		}
		if i+1 < len(s) && s[i+1] == s[i] {
			b.WriteByte(s[i])
			i++
			continue
		}
		end := strings.IndexByte(s[i:], '}')
		if s[i] == '}' || end < 0 {
			p.raise("ValueError", "Single '%c' encountered in format string", s[i])
		}
		field := s[i+1 : i+end]
		if strings.Contains(field, "{") {
			panic(pyUnsupported{"nested format"})
		}
		i += end
		field, spec, _ := strings.Cut(field, ":")
		field, conversion, _ := strings.Cut(field, "!")
		name := field
		if at := strings.IndexAny(field, ".["); at >= 0 {
			name = field[:at]
		}
		var v any
		n, err := strconv.Atoi(name)
		if name == "" {
			n, err = next, nil
			next++
		}
		if err == nil {
			if n < 0 || n >= len(args) {
				p.raise("IndexError", "Replacement index %d out of range for positional args tuple", n)
			}
			v = args[n]
		} else {
			var ok bool
			if v, ok = kw[name]; !ok {
				p.throwKey(name)
			}
		}
		for rest := field[len(name):]; rest != ""; {
			if rest[0] == '.' {
				stop := len(rest)
				if at := strings.IndexAny(rest[1:], ".["); at >= 0 {
					stop = at + 1
				}
				v, rest = p.attr(v, rest[1:stop]), rest[stop:]
				continue
			}
			key, after, ok := strings.Cut(rest[1:], "]")
			if !ok {
				p.raise("ValueError", "Missing ']' in format string")
			}
			if n, err := strconv.Atoi(key); err == nil {
				v = p.index(v, pyInt(n))
			} else {
				v = p.index(v, key)
			}
			rest = after
		}
		if conversion == "r" {
			v = p.repr(v)
		}
		if b.WriteString(p.format(v, spec)); b.Len() > maxPyObject {
			p.raise("MemoryError", "")
		}
	}
	p.alloc(b.Len())
	return b.String()
}

func (p *python) listMethod(l *pyList, name string) func(args []any, kw pyKwargs) any {
	switch name {
	case "append":
		return func(args []any, _ pyKwargs) any {
			p.need(args, 1)
			p.alloc(32)
			l.items = append(l.items, args[0])
			return nil
		}
	case "extend":
		return func(args []any, _ pyKwargs) any {
			p.need(args, 1)
			items := p.items(args[0])
			p.alloc(len(items) * 32)
			l.items = append(l.items, items...)
			return nil
		}
	case "insert":
		return func(args []any, _ pyKwargs) any {
			p.need(args, 2)
			i := p.int(args[0])
			if i < 0 {
				i += len(l.items)
			}
			p.alloc(32)
			p.steps += len(l.items) / 256
			l.items = slices.Insert(l.items, max(0, min(i, len(l.items))), args[1])
			return nil
		}
	case "pop":
		return func(args []any, _ pyKwargs) any {
			if len(l.items) == 0 {
				p.raise("IndexError", "pop from empty list")
			}
			i := len(l.items) - 1
			if len(args) > 0 {
				i = p.position(args[0], len(l.items), "pop")
			}
			v := l.items[i]
			p.steps += (len(l.items) - i) / 256
			l.items = slices.Delete(l.items, i, i+1)
			return v
		}
	case "index", "remove":
		return func(args []any, _ pyKwargs) any {
			p.need(args, 1)
			i := slices.IndexFunc(l.items, func(v any) bool { return p.equal(v, args[0]) })
			if i < 0 && name == "remove" {
				p.raise("ValueError", "list.remove(x): x not in list")
			} else if i < 0 {
				p.raise("ValueError", "%s is not in list", p.repr(args[0]))
			}
			if name == "index" {
				return pyInt(i)
			}
			l.items = slices.Delete(l.items, i, i+1)
			return nil
		}
	case "count":
		return func(args []any, _ pyKwargs) any {
			p.need(args, 1)
			n := 0
			for _, v := range l.items {
				if p.equal(v, args[0]) {
					n++
				}
			}
			return pyInt(n)
		}
	case "sort":
		return func(_ []any, kw pyKwargs) any { p.sort(l.items, kw); return nil }
	case "reverse":
		return func([]any, pyKwargs) any { slices.Reverse(l.items); return nil }
	case "clear":
		return func([]any, pyKwargs) any { l.items = nil; return nil }
	case "copy":
		return func([]any, pyKwargs) any { p.alloc(len(l.items) * 32); return &pyList{slices.Clone(l.items)} }
	}
	return nil
}

func (p *python) dictMethod(d *pyDict, name string) func(args []any, kw pyKwargs) any {
	view := func(items []any) any { p.alloc(len(items) * 32); return &pyList{slices.Clone(items)} }
	switch name {
	case "update":
		return func(args []any, kw pyKwargs) any {
			for _, a := range args {
				p.update(d, a)
			}
			for _, key := range slices.Sorted(maps.Keys(kw)) {
				p.put(d, key, kw[key])
			}
			return nil
		}
	case "clear":
		return func([]any, pyKwargs) any { d.index, d.keys, d.vals = nil, nil, nil; return nil }
	case "copy":
		return func([]any, pyKwargs) any {
			result := &pyDict{set: d.set}
			p.update(result, d)
			return result
		}
	case "pop":
		return func(args []any, _ pyKwargs) any {
			if d.set {
				if len(d.keys) == 0 {
					p.raise("KeyError", "pop from an empty set")
				}
				key := d.keys[0]
				p.pop(d, key)
				return key
			}
			p.need(args, 1)
			v, ok := p.pop(d, args[0])
			if !ok {
				if len(args) > 1 {
					return args[1]
				}
				p.throwKey(args[0])
			}
			return v
		}
	}
	if d.set {
		switch name {
		case "add":
			return func(args []any, _ pyKwargs) any { p.need(args, 1); p.put(d, args[0], nil); return nil }
		case "discard", "remove":
			return func(args []any, _ pyKwargs) any {
				p.need(args, 1)
				if _, ok := p.pop(d, args[0]); !ok && name == "remove" {
					p.throwKey(args[0])
				}
				return nil
			}
		case "union", "intersection", "difference", "symmetric_difference":
			op := map[string]string{"union": "|", "intersection": "&", "difference": "-", "symmetric_difference": "^"}[name]
			return func(args []any, _ pyKwargs) any {
				var result any = d
				for _, a := range args {
					result = p.binary(op, result, pySetOf(p, []any{a}, nil))
				}
				return result
			}
		}
		return nil
	}
	switch name {
	case "keys":
		return func([]any, pyKwargs) any { return view(d.keys) }
	case "values":
		return func([]any, pyKwargs) any { return view(d.vals) }
	case "items":
		return func([]any, pyKwargs) any {
			p.alloc(len(d.keys) * 64)
			items := make([]any, len(d.keys))
			for i, key := range d.keys {
				items[i] = pyTuple{key, d.vals[i]}
			}
			return &pyList{items}
		}
	case "get", "setdefault":
		return func(args []any, _ pyKwargs) any {
			p.need(args, 1)
			v, ok := p.get(d, args[0])
			if !ok {
				if len(args) > 1 {
					v = args[1]
				}
				if name == "setdefault" {
					p.put(d, args[0], v)
				}
			}
			return v
		}
	}
	return nil
}

// Files.

func pyOpen(p *python, args []any, kw pyKwargs) any {
	p.need(args, 1)
	name, mode := p.string(args[0]), p.string(arg(args, kw, 1, "mode", "r"))
	return p.open(name, mode)
}

// Other programs.

// system runs a command line, or a program if words are given.
func (p *python) system(words []string, out, errOut io.Writer, in string) int {
	return p.runWith(words, out, errOut, in, nil)
}

func (p *python) runWith(words []string, out, errOut io.Writer, in string, env any) int {
	if p.fork.replaying() {
		saved, _ := p.fork.recorded(func() any { return nil }).(pyRan)
		if out != nil {
			_, _ = io.WriteString(out, saved.out)
		}
		if errOut != nil {
			_, _ = io.WriteString(errOut, saved.err)
		}
		return saved.status
	}
	var saved pyRan
	keep := func(w io.Writer, text *string) io.Writer {
		if w == nil {
			return nil
		}
		return writerFunc(func(b []byte) (int, error) {
			if len(*text) < maxPyObject {
				*text += string(b)
			}
			return w.Write(b)
		})
	}
	out, errOut = keep(out, &saved.out), keep(errOut, &saved.err)
	defer func() { p.fork.recorded(func() any { return saved }) }()
	sub := p.c.subshell()
	sub.interactive = false
	p.environment(sub, env)
	for n, fd := range p.fds { // that the script has put in place of its own
		var stream io.ReadWriter = pyStream{p, fd}
		switch {
		case n == 0:
			sub.in = stream
			if fd.conn != nil {
				sub.in = fd.conn
			}
		case n == 1 && out == nil:
			sub.out = stream
		case n == 2 && errOut == nil:
			sub.err = stream
		}
	}
	if out != nil {
		sub.out = out
	}
	if errOut != nil {
		sub.err = errOut
	}
	if in != "" {
		sub.in = strings.NewReader(in)
	}
	if len(words) == 0 || words[0] == "" {
		return 0
	}
	if _, status, message := sub.lookup(words[0]); status != 0 {
		class := vfs.ErrNotExist
		if message == "Permission denied" {
			class = vfs.ErrPermission
		}
		p.osError(class, words[0])
	}
	sub.run(words)
	saved.status = sub.status
	return sub.status
}

type pyRan struct {
	out, err string
	status   int
}

// pyStream lets other programs use a file of the script.
type pyStream struct {
	p  *python
	fd *pyFD
}

func (s pyStream) Read(b []byte) (int, error) {
	data := s.fd.read(s.p, len(b))
	if len(data) == 0 {
		return 0, io.EOF
	}
	return copy(b, data), nil
}

func (s pyStream) Write(b []byte) (int, error) { s.fd.write(s.p, b); return len(b), nil }

func (p *python) shell(command string, out io.Writer) int {
	return p.system([]string{"sh", "-c", command}, out, nil, "")
}

// command converts what subprocess functions take.
func (p *python) command(v any, kw pyKwargs) []string {
	if s, ok := v.(string); ok {
		if p.truth(kw["shell"]) {
			return []string{"/bin/sh", "-c", s}
		}
		return []string{s}
	}
	var words []string
	for _, item := range p.items(v) {
		words = append(words, p.text(item))
	}
	if p.truth(kw["shell"]) && len(words) > 0 {
		return []string{"/bin/sh", "-c", words[0]}
	}
	return words
}

const (
	pyPipe   = -1
	pyStdout = -2
	pyNull   = -3
	pyFile   = -4
)

// process runs a program to its end the way kw says.
func (p *python) process(args []any, kw pyKwargs) (words []string, status int, out, errOut any) {
	p.need(args, 1)
	words = p.command(args[0], kw)
	kind := func(name string) int {
		if i, ok := kw[name].(*big.Int); ok {
			return p.int(i)
		} else if kw[name] != nil {
			return pyFile
		}
		if p.truth(kw["capture_output"]) {
			return pyPipe
		}
		return 0
	}
	var stdout, stderr buffer
	var outTo, errTo io.Writer
	switch kind("stdout") {
	case pyPipe:
		outTo = &stdout
	case pyNull:
		outTo = io.Discard
	case pyFile:
		outTo = pyStream{p, p.fd(kw["stdout"])}
	case 0:
	default:
		outTo = pyStream{p, p.fd(kw["stdout"])}
	}
	switch kind("stderr") {
	case pyPipe:
		errTo = &stderr
	case pyNull:
		errTo = io.Discard
	case pyFile:
		errTo = pyStream{p, p.fd(kw["stderr"])}
	case pyStdout:
		if errTo = outTo; errTo == nil {
			errTo = p.c.out
		}
	}
	input := ""
	if v := kw["input"]; v != nil {
		input = p.text(v)
	} else if v := kw["stdin"]; v != nil && kind("stdin") == pyFile {
		input = string(p.fd(v).read(p, maxPyObject))
	}
	if dir, ok := kw["cwd"].(string); ok {
		old := p.c.cwd
		p.c.cwd = p.c.abs(dir)
		defer func() { p.c.cwd = old }()
	}
	p.flushFor(outTo)
	status = p.runWith(words, outTo, errTo, input, kw["env"])
	p.alloc(len(stdout.data) + len(stderr.data))
	text := func(b []byte) any {
		if p.truth(kw["text"]) || p.truth(kw["universal_newlines"]) || kw["encoding"] != nil {
			return strings.ToValidUTF8(string(b), "\uFFFD")
		}
		return pyBytes(b)
	}
	if outTo == io.Writer(&stdout) {
		out = text(stdout.data)
	}
	if errTo == io.Writer(&stderr) {
		errOut = text(stderr.data)
	}
	return words, status, out, errOut
}

func (p *python) checkStatus(words []string, status int, out, errOut any) {
	if status != 0 {
		p.throw(&pyObject{class: pyExceptions["CalledProcessError"], attrs: map[string]any{
			"args": pyTuple{pyInt(status), pyStrings(words)}, "returncode": pyInt(status), "output": out, "stdout": out, "stderr": errOut, "cmd": pyStrings(words),
			"  str": fmt.Sprintf("Command '%s' returned non-zero exit status %d.", p.str(pyCommandText(words)), status),
		}})
	}
}

func pyCommandText(words []string) any {
	if len(words) == 3 && words[0] == "/bin/sh" {
		return words[2]
	}
	return pyStrings(words)
}

func (p *python) flushFor(out io.Writer) {
	if _, file := out.(pyStream); file {
		p.flush()
	}
}

// The modules.

var pyModules map[string]func(p *python, m map[string]any)

func pyConst(m map[string]any, values map[string]int) {
	for name, v := range values {
		m[name] = pyInt(v)
	}
}

func init() {
	nothing := func([]any, pyKwargs) any { return nil }
	pyModules = map[string]func(p *python, m map[string]any){
		"os": pyOS,
		"os.path": func(p *python, m map[string]any) {
			maps.Copy(m, p.pathFunctions())
		},
		"sys": func(p *python, m map[string]any) {
			argv := &pyList{}
			for _, a := range p.argv {
				argv.items = append(argv.items, a)
			}
			m["argv"], m["executable"], m["platform"], m["byteorder"], m["maxsize"] = argv, "/usr/bin/python3", "linux", "little", big.NewInt(math.MaxInt64)
			m["version"], m["prefix"], m["hexversion"] = pyVersion, "/usr", pyInt(0x030c03f0)
			m["path"] = pyStrings([]string{"", "/usr/lib/python312.zip", "/usr/lib/python3.12", "/usr/lib/python3.12/lib-dynload", "/usr/local/lib/python3.12/dist-packages", "/usr/lib/python3/dist-packages"})
			m["version_info"] = &pyObject{class: &pyClass{name: "sys.version_info", native: true}, attrs: map[string]any{
				"major": pyInt(3), "minor": pyInt(12), "micro": pyInt(3),
				"  repr":  "sys.version_info(major=3, minor=12, micro=3, releaselevel='final', serial=0)",
				"  tuple": pyTuple{pyInt(3), pyInt(12), pyInt(3), "final", pyInt(0)},
			}}
			m["exit"] = pyFn(func(args []any, _ pyKwargs) any { p.exit(args); return nil })
			m["getrecursionlimit"] = pyFn(func([]any, pyKwargs) any { return pyInt(1000) })
			m["setrecursionlimit"], m["settrace"], m["setprofile"] = pyFn(nothing), pyFn(nothing), pyFn(nothing)
			m["gettrace"] = pyFn(nothing)
			m["getdefaultencoding"] = pyFn(func([]any, pyKwargs) any { return "utf-8" })
			m["getfilesystemencoding"] = m["getdefaultencoding"]
			m["exc_info"] = pyFn(func([]any, pyKwargs) any {
				if e := p.handled(); e != nil {
					return pyTuple{e.class, e, nil}
				}
				return pyTuple{nil, nil, nil}
			})
			text := func(s string) any { return s }
			raw := func(s string) any { return pyBytes(s) }
			stdout := p.file("<stdout>", text, func(s string) error { p.write(s); return nil }, nil)
			stderr := p.file("<stderr>", text, func(s string) error { p.complain(s); return nil }, nil)
			stdin := p.file("<stdin>", text, nil, p.c.in)
			stdin.attrs["readline"] = pyFn(func([]any, pyKwargs) any { p.flush(); s, _ := p.readLine(); return s })
			stdin.attrs["buffer"] = p.file("<stdin>", raw, nil, p.c.in)
			stdout.attrs["flush"] = pyFn(func([]any, pyKwargs) any { p.flush(); return nil })
			stdout.attrs["buffer"] = stdout
			for fd, file := range []*pyObject{stdin, stdout, stderr} {
				file.attrs["fileno"] = pyFn(func([]any, pyKwargs) any { return pyInt(fd) })
				file.attrs["isatty"] = pyFn(func([]any, pyKwargs) any { return p.c.tty != nil })
			}
			m["stdin"], m["stdout"], m["stderr"] = stdin, stdout, stderr
			m["modules"] = &pyDict{}
		},
		"platform": func(p *python, m map[string]any) {
			for name, value := range map[string]string{"system": "Linux", "node": p.c.Host.Hostname, "release": kernel, "version": kernelVersion, "machine": "x86_64", "processor": "x86_64",
				"python_version": "3.12.3", "platform": "Linux-" + kernel + "-x86_64-with-glibc2.39", "python_implementation": "CPython", "python_compiler": "GCC 13.3.0"} {
				m[name] = pyFn(func([]any, pyKwargs) any { return value })
			}
			m["architecture"] = pyFn(func([]any, pyKwargs) any { return pyTuple{"64bit", "ELF"} })
			m["libc_ver"] = pyFn(func([]any, pyKwargs) any { return pyTuple{"glibc", "2.39"} })
			m["python_version_tuple"] = pyFn(func([]any, pyKwargs) any { return pyTuple{"3", "12", "3"} })
			m["uname"] = pyFn(func([]any, pyKwargs) any {
				return p.record("uname_result", []string{"system", "node", "release", "version", "machine"}, "Linux", p.c.Host.Hostname, kernel, kernelVersion, "x86_64")
			})
		},
		"subprocess": func(p *python, m map[string]any) {
			pyConst(m, map[string]int{"PIPE": pyPipe, "STDOUT": pyStdout, "DEVNULL": pyNull})
			for _, name := range []string{"CalledProcessError", "TimeoutExpired", "SubprocessError"} {
				m[name] = pyExceptions[name]
			}
			m["call"] = pyFn(func(args []any, kw pyKwargs) any { _, status, _, _ := p.process(args, kw); return pyInt(status) })
			m["check_call"] = pyFn(func(args []any, kw pyKwargs) any {
				words, status, out, errOut := p.process(args, kw)
				p.checkStatus(words, status, out, errOut)
				return pyInt(0)
			})
			m["check_output"] = pyFn(func(args []any, kw pyKwargs) any {
				kw = maps.Clone(kw)
				if kw == nil {
					kw = pyKwargs{}
				}
				kw["stdout"] = pyInt(pyPipe)
				words, status, out, errOut := p.process(args, kw)
				p.checkStatus(words, status, out, errOut)
				return out
			})
			m["run"] = pyFn(func(args []any, kw pyKwargs) any {
				words, status, out, errOut := p.process(args, kw)
				if p.truth(kw["check"]) {
					p.checkStatus(words, status, out, errOut)
				}
				text := fmt.Sprintf("CompletedProcess(args=%s, returncode=%d", p.repr(args[0]), status)
				if out != nil {
					text += ", stdout=" + p.repr(out)
				}
				if errOut != nil {
					text += ", stderr=" + p.repr(errOut)
				}
				return p.native("CompletedProcess", map[string]any{"args": args[0], "returncode": pyInt(status), "stdout": out, "stderr": errOut,
					"check_returncode": pyFn(func([]any, pyKwargs) any { p.checkStatus(words, status, out, errOut); return nil }),
					"  repr":           text + ")"})
			})
			m["getstatusoutput"] = pyFn(func(args []any, _ pyKwargs) any {
				p.need(args, 1)
				_, status, out, _ := p.process(args, pyKwargs{"shell": true, "stdout": pyInt(pyPipe), "stderr": pyInt(pyStdout), "text": true})
				return pyTuple{pyInt(status), strings.TrimSuffix(out.(string), "\n")}
			})
			m["getoutput"] = pyFn(func(args []any, _ pyKwargs) any {
				p.need(args, 1)
				_, _, out, _ := p.process(args, pyKwargs{"shell": true, "stdout": pyInt(pyPipe), "stderr": pyInt(pyStdout), "text": true})
				return strings.TrimSuffix(out.(string), "\n")
			})
			m["Popen"] = pyFn(func(args []any, kw pyKwargs) any {
				if kw["stdin"] != nil && kw["stdin"] != any(nil) {
					if i, ok := kw["stdin"].(*big.Int); ok && i.Int64() == pyPipe {
						panic(pyUnsupported{"stdin"})
					}
				}
				_, status, out, errOut := p.process(args, kw)
				reader := func(v any) any {
					switch v := v.(type) {
					case string:
						return p.file("<fdopen>", func(s string) any { return s }, nil, strings.NewReader(v))
					case pyBytes:
						return p.file("<fdopen>", func(s string) any { return pyBytes(s) }, nil, strings.NewReader(string(v)))
					}
					return nil
				}
				wait := pyFn(func([]any, pyKwargs) any { return pyInt(status) })
				var o *pyObject
				o = p.native("Popen", map[string]any{"returncode": pyInt(status), "pid": pyInt(p.c.Host.nextPID()), "stdout": reader(out), "stderr": reader(errOut), "stdin": nil,
					"wait": wait, "poll": wait, "kill": pyFn(nothing), "terminate": pyFn(nothing),
					"communicate": pyFn(func([]any, pyKwargs) any { return pyTuple{out, errOut} }),
					"__enter__":   pyFn(func([]any, pyKwargs) any { return o }), "__exit__": pyFn(nothing)})
				return o
			})
		},
		"pty": func(p *python, m map[string]any) {
			m["spawn"] = pyFn(func(args []any, _ pyKwargs) any {
				p.need(args, 1)
				p.flush()
				words := p.command(args[0], nil)
				if p.fork.replaying() || len(words) == 0 {
					return pyInt(p.system(words, nil, nil, "") << 8)
				}
				if _, status, _ := p.c.lookup(words[0]); status != 0 {
					return pyInt(256) // the child reports the error
				}
				status := p.c.onTerminal(words, nil, func(sub *Shell) {
					sub.interactive = false
					p.environment(sub, nil)
				})
				p.fork.recorded(func() any { return pyRan{status: status} })
				return pyInt(status << 8)
			})
		},
		"time": func(p *python, m map[string]any) {
			m["time"] = pyFn(func([]any, pyKwargs) any { return float64(time.Now().UnixMicro()) / 1e6 })
			m["time_ns"] = pyFn(func([]any, pyKwargs) any { return big.NewInt(time.Now().UnixNano()) })
			clock := pyFn(func([]any, pyKwargs) any { return float64(p.c.uptime().Microseconds()) / 1e6 })
			m["monotonic"], m["perf_counter"], m["process_time"] = clock, clock, clock
			m["sleep"] = pyFn(func(args []any, _ pyKwargs) any {
				p.need(args, 1)
				f, ok := pyFloat(args[0])
				if !ok || f < 0 {
					p.raise("ValueError", "sleep length must be non-negative")
				}
				p.c.wait(time.Duration(min(f, 1e6) * float64(time.Second)))
				p.steps = 64
				p.tick()
				return nil
			})
			m["strftime"] = pyFn(func(args []any, _ pyKwargs) any {
				p.need(args, 1)
				return p.strftime(p.string(args[0]), time.Now().UTC())
			})
			m["ctime"] = pyFn(func([]any, pyKwargs) any { return time.Now().UTC().Format("Mon Jan _2 15:04:05 2006") })
			m["asctime"] = m["ctime"]
			m["tzname"] = pyTuple{"UTC", "UTC"}
			m["timezone"] = pyInt(0)
		},
		"datetime": func(p *python, m map[string]any) {
			var make func(t time.Time) *pyObject
			make = func(t time.Time) *pyObject {
				attrs := map[string]any{"  str": t.Format("2006-01-02 15:04:05.000000"),
					"  repr": fmt.Sprintf("datetime.datetime(%d, %d, %d, %d, %d, %d, %d)", t.Year(), t.Month(), t.Day(), t.Hour(), t.Minute(), t.Second(), t.Nanosecond()/1000)}
				pyConst(attrs, map[string]int{"year": t.Year(), "month": int(t.Month()), "day": t.Day(), "hour": t.Hour(), "minute": t.Minute(), "second": t.Second(), "microsecond": t.Nanosecond() / 1000})
				attrs["strftime"] = pyFn(func(args []any, _ pyKwargs) any { p.need(args, 1); return p.strftime(p.string(args[0]), t) })
				attrs["isoformat"] = pyFn(func([]any, pyKwargs) any { return t.Format("2006-01-02T15:04:05.000000") })
				attrs["timestamp"] = pyFn(func([]any, pyKwargs) any { return float64(t.UnixMicro()) / 1e6 })
				return p.native("datetime.datetime", attrs)
			}
			now := pyFn(func([]any, pyKwargs) any { return make(time.Now().UTC()) })
			m["datetime"] = &pyClass{name: "datetime.datetime", native: true, attrs: map[string]any{"now": now, "utcnow": now, "today": now}}
		},
		"random": pyRandom,
		"secrets": func(p *python, m map[string]any) {
			pyRandom(p, m)
			m["token_hex"] = pyFn(func(args []any, kw pyKwargs) any {
				return hex.EncodeToString(noise(pySource(), max(0, min(1<<16, p.int(arg(args, kw, 0, "nbytes", pyInt(32)))))))
			})
		},
		"math": pyMath,
		"string": func(_ *python, m map[string]any) {
			const lower, digits = "abcdefghijklmnopqrstuvwxyz", "0123456789"
			m["ascii_lowercase"], m["ascii_uppercase"], m["ascii_letters"], m["digits"] = lower, strings.ToUpper(lower), lower+strings.ToUpper(lower), digits
			m["hexdigits"], m["octdigits"], m["whitespace"] = digits+"abcdefABCDEF", digits[:8], " \t\n\r\v\f"
			m["punctuation"] = "!\"#$%&'()*+,-./:;<=>?@[\\]^_`{|}~"
			m["printable"] = digits + lower + strings.ToUpper(lower) + m["punctuation"].(string) + " \t\n\r\v\f"
		},
		"base64": func(p *python, m map[string]any) {
			pair := func(suffix string, encode func(string) string, decode func(string) pyBytes) {
				m[suffix+"encode"] = pyFn(func(args []any, _ pyKwargs) any {
					p.need(args, 1)
					if _, ok := args[0].(pyBytes); !ok {
						p.raise("TypeError", "a bytes-like object is required, not '%s'", pyTypeName(args[0]))
					}
					s := encode(p.text(args[0]))
					p.alloc(len(s))
					return pyBytes(s)
				})
				m[suffix+"decode"] = pyFn(func(args []any, _ pyKwargs) any { p.need(args, 1); return decode(p.text(args[0])) })
			}
			standard := func(s string) pyBytes { return p.unbase64(s, base64.StdEncoding) }
			toStandard := func(s string) string { return base64.StdEncoding.EncodeToString([]byte(s)) }
			pair("b64", toStandard, standard)
			pair("standard_b64", toStandard, standard)
			pair("urlsafe_b64", func(s string) string { return base64.URLEncoding.EncodeToString([]byte(s)) }, func(s string) pyBytes { return p.unbase64(s, base64.URLEncoding) })
			pair("b16", func(s string) string { return strings.ToUpper(hex.EncodeToString([]byte(s))) }, p.unhex)
			pair("b32", func(s string) string { return base32.StdEncoding.EncodeToString([]byte(s)) }, func(s string) pyBytes {
				data, err := base32.StdEncoding.DecodeString(s)
				if err != nil {
					p.raise("ValueError", "Incorrect padding")
				}
				return pyBytes(data)
			})
		},
		"binascii": func(p *python, m map[string]any) {
			m["hexlify"] = pyFn(func(args []any, _ pyKwargs) any {
				p.need(args, 1)
				return pyBytes(hex.EncodeToString([]byte(p.text(args[0]))))
			})
			m["unhexlify"] = pyFn(func(args []any, _ pyKwargs) any { p.need(args, 1); return p.unhex(p.text(args[0])) })
			m["b2a_hex"], m["a2b_hex"] = m["hexlify"], m["unhexlify"]
			m["a2b_base64"] = pyFn(func(args []any, _ pyKwargs) any {
				p.need(args, 1)
				return p.unbase64(p.text(args[0]), base64.StdEncoding)
			})
		},
		"codecs": func(p *python, m map[string]any) {
			m["decode"] = pyFn(func(args []any, kw pyKwargs) any {
				p.need(args, 1)
				return p.decode(p.text(args[0]), arg(args, kw, 1, "encoding", "utf-8"), "strict")
			})
		},
		"zlib": func(p *python, m map[string]any) {
			m["decompress"] = pyFn(func(args []any, _ pyKwargs) any {
				p.need(args, 1)
				r, err := zlib.NewReader(strings.NewReader(p.text(args[0])))
				if err != nil {
					panic(pyUnsupported{"zlib error"})
				}
				return p.inflate(r)
			})
			m["compress"] = pyFn(func(args []any, _ pyKwargs) any {
				p.need(args, 1)
				var out bytes.Buffer
				w := zlib.NewWriter(&out)
				_, _ = io.WriteString(w, p.text(args[0]))
				_ = w.Close()
				return pyBytes(out.String())
			})
		},
		"gzip": func(p *python, m map[string]any) {
			m["decompress"] = pyFn(func(args []any, _ pyKwargs) any {
				p.need(args, 1)
				r, err := gzip.NewReader(strings.NewReader(p.text(args[0])))
				if err != nil {
					panic(pyUnsupported{"gzip error"})
				}
				return p.inflate(r)
			})
		},
		"hashlib": func(p *python, m map[string]any) {
			for name, sum := range map[string]func(b []byte) []byte{
				"md5":    md5Sum,
				"sha1":   func(b []byte) []byte { s := sha1.Sum(b); return s[:] },
				"sha256": func(b []byte) []byte { s := sha256.Sum256(b); return s[:] },
				"sha512": func(b []byte) []byte { s := sha512.Sum512(b); return s[:] },
			} {
				m[name] = pyFn(func(args []any, _ pyKwargs) any {
					data := func(args []any) string {
						if len(args) == 0 {
							return ""
						}
						b, ok := args[0].(pyBytes)
						if !ok {
							p.raise("TypeError", "Strings must be encoded before hashing")
						}
						return string(b)
					}
					var o *pyObject
					o = p.native("_hashlib.HASH", map[string]any{"name": name, "  data": pyBytes(data(args)),
						"update": pyFn(func(args []any, _ pyKwargs) any {
							o.attrs["  data"] = p.binary("+", o.attrs["  data"], pyBytes(data(args)))
							return nil
						}),
						"digest":    pyFn(func([]any, pyKwargs) any { return pyBytes(sum([]byte(o.attrs["  data"].(pyBytes)))) }),
						"hexdigest": pyFn(func([]any, pyKwargs) any { return hex.EncodeToString(sum([]byte(o.attrs["  data"].(pyBytes)))) })})
					return o
				})
			}
		},
		"json": func(p *python, m map[string]any) {
			m["JSONDecodeError"] = pyExceptions["JSONDecodeError"]
			m["dumps"] = pyFn(func(args []any, kw pyKwargs) any {
				p.need(args, 1)
				style := pyJSON{item: ", ", colon: ": ", sort: p.truth(kw["sort_keys"]), fallback: kw["default"]}
				if v, ok := kw["ensure_ascii"]; ok && !p.truth(v) {
					style.raw = true
				}
				line := ""
				if i := kw["indent"]; i != nil {
					style.item, line = ",", "\n"
					if text, ok := i.(string); ok {
						style.indent = text
					} else {
						style.indent = strings.Repeat(" ", max(0, min(16, p.int(i))))
					}
				}
				if v := kw["separators"]; v != nil {
					style.item, style.colon = p.string(p.index(v, pyInt(0))), p.string(p.index(v, pyInt(1)))
				}
				var b strings.Builder
				p.toJSON(&b, args[0], style, line, 0)
				p.alloc(b.Len())
				return b.String()
			})
			m["loads"] = pyFn(func(args []any, _ pyKwargs) any { p.need(args, 1); return p.fromJSON(p.text(args[0])) })
			m["load"] = pyFn(func(args []any, _ pyKwargs) any {
				p.need(args, 1)
				return p.fromJSON(p.text(p.call(p.attr(args[0], "read"), nil, nil)))
			})
			m["dump"] = pyFn(func(args []any, kw pyKwargs) any {
				p.need(args, 2)
				return p.call(p.attr(args[1], "write"), []any{p.call(m["dumps"], args[:1], kw)}, nil)
			})
		},
		"re":     pyRegexp,
		"socket": pySocket,
		"urllib.request": func(p *python, m map[string]any) {
			m["urlopen"] = pyFn(func(args []any, kw pyKwargs) any {
				p.need(args, 1)
				kw = pyKwargs{"data": kw["data"]}
				kw["data"] = arg(args, kw, 1, "data", nil)
				r, u := p.download(args[0], kw, "Python-urllib/3.12", true, false)
				return p.response(r, u.String())
			})
			m["urlretrieve"] = pyFn(func(args []any, kw pyKwargs) any {
				p.need(args, 1)
				r, _ := p.download(args[0], pyKwargs{}, "Python-urllib/3.12", true, true)
				name, ok := arg(args, kw, 1, "filename", nil).(string)
				if !ok {
					name = "/tmp/tmp" + hex.EncodeToString(noise(pySource(), 4))
				}
				if err := p.c.save(name, r.body); err != nil {
					p.osError(err, name)
				}
				return pyTuple{name, nil}
			})
			m["Request"] = pyFn(func(args []any, kw pyKwargs) any {
				return p.native("Request", map[string]any{"full_url": arg(args, kw, 0, "url", ""), "add_header": pyFn(nothing)})
			})
		},
		"urllib.error": func(_ *python, m map[string]any) {
			m["URLError"], m["HTTPError"] = pyExceptions["URLError"], pyExceptions["URLError"]
		},
		"urllib.parse": func(p *python, m map[string]any) {
			m["quote"] = pyFn(func(args []any, _ pyKwargs) any {
				p.need(args, 1)
				return strings.ReplaceAll(strings.ReplaceAll(url.QueryEscape(p.text(args[0])), "+", "%20"), "%2F", "/")
			})
			m["unquote"] = pyFn(func(args []any, _ pyKwargs) any {
				p.need(args, 1)
				s, err := url.PathUnescape(p.text(args[0]))
				if err != nil {
					return args[0]
				}
				return s
			})
		},
		"requests": func(p *python, m map[string]any) {
			for _, name := range []string{"get", "post", "head", "put", "delete", "options", "patch"} {
				m[name] = pyFn(func(args []any, kw pyKwargs) any {
					copied := pyKwargs{"method": strings.ToUpper(name)}
					maps.Copy(copied, kw)
					if second := map[string]string{"get": "params", "post": "data", "put": "data", "patch": "data"}[name]; second != "" && len(args) > 1 {
						copied[second] = args[1]
					}
					r, u := p.download(arg(args, kw, 0, "url", nil), copied, "python-requests/2.31.0", false, false)
					return p.response(r, u.String())
				})
			}
		},
		"threading": func(p *python, m map[string]any) {
			m["Thread"] = pyFn(func(args []any, kw pyKwargs) any {
				target := arg(args, kw, 1, "target", nil)
				done := pyFn(nothing)
				return p.native("Thread", map[string]any{"daemon": kw["daemon"], "join": done, "setDaemon": done, "is_alive": pyFn(func([]any, pyKwargs) any { return false }),
					"start": pyFn(func([]any, pyKwargs) any {
						var with []any
						if a := kw["args"]; a != nil {
							with = p.items(a)
						}
						if target != nil {
							p.call(target, with, nil)
						}
						return nil
					})})
			})
			m["active_count"] = pyFn(func([]any, pyKwargs) any { return pyInt(1) })
		},
		"signal": func(_ *python, m map[string]any) {
			m["signal"], m["alarm"] = pyFn(nothing), pyFn(func([]any, pyKwargs) any { return pyInt(0) })
			pyConst(m, map[string]int{"SIGHUP": 1, "SIGINT": 2, "SIGQUIT": 3, "SIGKILL": 9, "SIGUSR1": 10, "SIGPIPE": 13, "SIGALRM": 14, "SIGTERM": 15, "SIGCHLD": 17, "SIG_DFL": 0, "SIG_IGN": 1})
		},
		"getpass": func(p *python, m map[string]any) {
			m["getuser"] = pyFn(func([]any, pyKwargs) any { return p.c.user.Name })
		},
		"pwd": func(p *python, m map[string]any) {
			record := func(u User) any {
				return p.record("pwd.struct_passwd", []string{"pw_name", "pw_passwd", "pw_uid", "pw_gid", "pw_gecos", "pw_dir", "pw_shell"}, u.Name, "x", pyInt(u.UID), pyInt(u.GID), u.Gecos, u.Home, u.Shell)
			}
			m["getpwnam"] = pyFn(func(args []any, _ pyKwargs) any {
				p.need(args, 1)
				u, ok := p.c.findUser(p.string(args[0]))
				if !ok {
					p.raise("KeyError", "getpwnam(): name not found: '%s'", p.string(args[0]))
				}
				return record(u)
			})
			m["getpwuid"] = pyFn(func(args []any, _ pyKwargs) any {
				p.need(args, 1)
				u, ok := p.c.findUser(p.c.userName(p.int(args[0])))
				if !ok {
					p.raise("KeyError", "getpwuid(): uid not found: %d", p.int(args[0]))
				}
				return record(u)
			})
			m["getpwall"] = pyFn(func([]any, pyKwargs) any {
				result := &pyList{}
				for _, u := range p.c.users() {
					result.items = append(result.items, record(u))
				}
				return result
			})
		},
		"shutil": func(p *python, m map[string]any) {
			m["which"] = pyFn(func(args []any, _ pyKwargs) any {
				p.need(args, 1)
				if file, status, _ := p.c.lookup(p.string(args[0])); status == 0 {
					return path.Clean(file)
				}
				return nil
			})
			tool := func(words ...string) *pyBuiltin {
				return pyFn(func(args []any, _ pyKwargs) any {
					all := slices.Clone(words)
					for _, a := range args {
						all = append(all, p.text(a))
					}
					var complaint buffer
					if p.system(all, nil, &complaint, "") != 0 {
						p.osError(vfs.ErrNotExist, p.text(args[0]))
					}
					return args[len(args)-1]
				})
			}
			m["copy"], m["copyfile"], m["copy2"], m["copytree"], m["move"], m["rmtree"] = tool("cp"), tool("cp"), tool("cp", "-p"), tool("cp", "-r"), tool("mv"), tool("rm", "-r")
		},
		"glob": func(p *python, m map[string]any) {
			m["glob"] = pyFn(func(args []any, _ pyKwargs) any {
				p.need(args, 1)
				var out buffer
				p.system([]string{"/bin/sh", "-c", "for f in " + strings.Map(func(r rune) rune {
					if strings.ContainsRune(" ;&|<>()$`\\\"'\n", r) {
						return '?'
					}
					return r
				}, p.string(args[0])) + "; do [ -e \"$f\" ] && echo \"$f\"; done"}, &out, nil, "")
				return pyStrings(strings.Split(strings.TrimSuffix(string(out.data), "\n"), "\n")[min(1, 1-min(1, len(out.data))):])
			})
		},
		"traceback": func(p *python, m map[string]any) {
			m["print_exc"] = pyFn(func([]any, pyKwargs) any {
				if e := p.handled(); e != nil {
					p.traceback(&pyRaise{e, []pyCallSite{{p.frame().line, p.frame().name, p.script, p.frame().at}}, ""})
				}
				return nil
			})
		},
		"errno": func(_ *python, m map[string]any) {
			pyConst(m, map[string]int{"EPERM": 1, "ENOENT": 2, "EACCES": 13, "EEXIST": 17, "ECONNREFUSED": 111})
		},
		"warnings": func(_ *python, m map[string]any) {
			m["filterwarnings"], m["simplefilter"] = pyFn(nothing), pyFn(nothing)
		},
	}
}

// record is a named tuple.
func (p *python) record(class string, names []string, values ...any) *pyObject {
	attrs := map[string]any{"  tuple": pyTuple(values)}
	var text []string
	for i, name := range names {
		attrs[name] = values[i]
		text = append(text, name+"="+p.repr(values[i]))
	}
	attrs["  repr"] = class + "(" + strings.Join(text, ", ") + ")"
	return p.native(class, attrs)
}

func (p *python) inflate(r io.Reader) pyBytes {
	data, err := io.ReadAll(io.LimitReader(r, maxPyObject))
	if err != nil {
		panic(pyUnsupported{"compressed data"})
	}
	p.alloc(len(data))
	return pyBytes(data)
}

func (p *python) strftime(format string, t time.Time) string {
	text := strftime(strings.ReplaceAll(format, "%f", fmt.Sprintf("%06d", t.Nanosecond()/1000)), t)
	p.alloc(len(text))
	return text
}

func pySource() *rand.Rand { return rand.New(rand.NewPCG(rand.Uint64(), rand.Uint64())) }

func pyRandom(p *python, m map[string]any) {
	below := func(n int) int {
		if n <= 0 {
			p.raise("IndexError", "Cannot choose from an empty sequence")
		}
		return rand.IntN(n)
	}
	m["random"] = pyFn(func([]any, pyKwargs) any { return rand.Float64() })
	m["uniform"] = pyFn(func(args []any, _ pyKwargs) any {
		p.need(args, 2)
		a, _ := pyFloat(args[0])
		b, _ := pyFloat(args[1])
		return a + (b-a)*rand.Float64()
	})
	m["randint"] = pyFn(func(args []any, _ pyKwargs) any {
		p.need(args, 2)
		a, b := p.int(args[0]), p.int(args[1])
		if a > b {
			p.raise("ValueError", "empty range for randrange() (%d, %d, %d)", a, b+1, b+1-a)
		}
		return pyInt(a + below(b-a+1))
	})
	m["randrange"] = pyFn(func(args []any, _ pyKwargs) any {
		p.need(args, 1)
		a, b := 0, p.int(args[0])
		if len(args) > 1 {
			a, b = b, p.int(args[1])
		}
		if a >= b {
			p.raise("ValueError", "empty range for randrange()")
		}
		return pyInt(a + below(b-a))
	})
	pick := func(v any) any { return p.index(v, pyInt(below(p.int(pyBuiltins["len"](p, []any{v}, nil))))) }
	m["choice"] = pyFn(func(args []any, _ pyKwargs) any { p.need(args, 1); return pick(args[0]) })
	m["choices"] = pyFn(func(args []any, kw pyKwargs) any {
		p.need(args, 1)
		result := &pyList{}
		for range max(0, p.int(arg(nil, kw, 0, "k", pyInt(1)))) {
			p.tick()
			p.alloc(32)
			result.items = append(result.items, pick(args[0]))
		}
		return result
	})
	m["shuffle"] = pyFn(func(args []any, _ pyKwargs) any {
		p.need(args, 1)
		if l, ok := args[0].(*pyList); ok {
			rand.Shuffle(len(l.items), func(i, j int) { l.items[i], l.items[j] = l.items[j], l.items[i] })
		}
		return nil
	})
	m["sample"] = pyFn(func(args []any, kw pyKwargs) any {
		p.need(args, 1)
		items := slices.Clone(p.items(args[0]))
		n := p.int(arg(args, kw, 1, "k", pyInt(0)))
		if n < 0 || n > len(items) {
			p.raise("ValueError", "Sample larger than population or is negative")
		}
		p.alloc(len(items) * 32)
		rand.Shuffle(len(items), func(i, j int) { items[i], items[j] = items[j], items[i] })
		return &pyList{items[:n]}
	})
	m["seed"] = pyFn(func([]any, pyKwargs) any { return nil }) // the numbers that follow differ from the real ones
	m["getrandbits"] = pyFn(func(args []any, _ pyKwargs) any {
		p.need(args, 1)
		bits := max(0, min(maxPyBits, p.int(args[0])))
		i := new(big.Int).SetBytes(noise(pySource(), bits/8+1))
		return i.Rsh(i, uint(8-bits%8))
	})
}

func pyMath(p *python, m map[string]any) {
	m["pi"], m["e"], m["inf"], m["nan"], m["tau"] = math.Pi, math.E, math.Inf(1), math.NaN(), 2*math.Pi
	number := func(v any) float64 {
		f, ok := pyFloat(v)
		if !ok {
			p.raise("TypeError", "must be real number, not %s", pyTypeName(v))
		}
		return f
	}
	for name, f := range map[string]func(float64) float64{"sqrt": math.Sqrt, "sin": math.Sin, "cos": math.Cos, "tan": math.Tan, "exp": math.Exp, "log2": math.Log2, "log10": math.Log10,
		"fabs": math.Abs, "atan": math.Atan, "asin": math.Asin, "acos": math.Acos, "log": math.Log} {
		m[name] = pyFn(func(args []any, _ pyKwargs) any {
			p.need(args, 1)
			x := number(args[0])
			y := f(x)
			if math.IsNaN(y) && !math.IsNaN(x) || math.IsInf(y, 0) && !math.IsInf(x, 0) {
				p.raise("ValueError", "math domain error")
			}
			if name == "log" && len(args) > 1 {
				y /= math.Log(number(args[1]))
			}
			return y
		})
	}
	for name, f := range map[string]func(float64) float64{"floor": math.Floor, "ceil": math.Ceil, "trunc": math.Trunc} {
		m[name] = pyFn(func(args []any, _ pyKwargs) any {
			p.need(args, 1)
			if _, ok := pyInteger(args[0]); ok {
				return args[0]
			}
			return pyIntOf(p, []any{f(number(args[0]))}, nil)
		})
	}
	m["pow"] = pyFn(func(args []any, _ pyKwargs) any {
		p.need(args, 2)
		return p.floats("**", number(args[0]), number(args[1]))
	})
	m["gcd"] = pyFn(func(args []any, _ pyKwargs) any {
		z := new(big.Int)
		for _, a := range args {
			i, ok := pyInteger(a)
			if !ok {
				p.int(a)
			}
			z.GCD(nil, nil, z, new(big.Int).Abs(i))
		}
		return z
	})
	m["factorial"] = pyFn(func(args []any, _ pyKwargs) any {
		p.need(args, 1)
		n := p.int(args[0])
		if n < 0 {
			p.raise("ValueError", "factorial() not defined for negative values")
		}
		if n > 8000 {
			panic(pyUnsupported{"huge number"})
		}
		p.steps += n
		return new(big.Int).MulRange(1, int64(n))
	})
	m["isqrt"] = pyFn(func(args []any, _ pyKwargs) any {
		p.need(args, 1)
		i, ok := pyInteger(args[0])
		if !ok || i.Sign() < 0 {
			p.raise("ValueError", "isqrt() argument must be nonnegative")
		}
		return new(big.Int).Sqrt(i)
	})
}

type pyJSON struct {
	indent, item, colon string
	sort, raw           bool
	fallback            any
}

func (p *python) toJSON(b *strings.Builder, v any, style pyJSON, line string, depth int) {
	p.tick()
	if depth > 200 || b.Len() > maxPyObject {
		p.raise("ValueError", "Circular reference detected")
	}
	next := line
	if line != "" {
		next = line + style.indent
	}
	list := func(open, close string, n int, item func(i int)) {
		b.WriteString(open)
		for i := range n {
			if i > 0 {
				b.WriteString(style.item)
			}
			b.WriteString(next)
			item(i)
		}
		if n > 0 {
			b.WriteString(line)
		}
		b.WriteString(close)
	}
	switch v := plain(v).(type) {
	case nil:
		b.WriteString("null")
	case bool:
		b.WriteString(strconv.FormatBool(v))
	case *big.Int, float64:
		b.WriteString(pyJSONNumber(p.repr(v)))
	case string:
		b.WriteByte('"')
		for _, r := range v {
			switch {
			case r == '"' || r == '\\':
				b.WriteByte('\\')
				b.WriteRune(r)
			case r == '\n':
				b.WriteString(`\n`)
			case r == '\t':
				b.WriteString(`\t`)
			case r == '\r':
				b.WriteString(`\r`)
			case r == '\b':
				b.WriteString(`\b`)
			case r == '\f':
				b.WriteString(`\f`)
			case r < 32 || r > 126 && r < 0x10000 && !style.raw:
				fmt.Fprintf(b, `\u%04x`, r)
			case r >= 0x10000 && !style.raw:
				high, low := utf16.EncodeRune(r)
				fmt.Fprintf(b, `\u%04x\u%04x`, high, low)
			default:
				b.WriteRune(r)
			}
		}
		b.WriteByte('"')
	case pyTuple:
		list("[", "]", len(v), func(i int) { p.toJSON(b, v[i], style, next, depth+1) })
	case *pyList:
		list("[", "]", len(v.items), func(i int) { p.toJSON(b, v.items[i], style, next, depth+1) })
	case *pyDict:
		if v.set {
			p.raise("TypeError", "Object of type set is not JSON serializable")
		}
		order := make([]int, len(v.keys))
		for i := range order {
			order[i] = i
		}
		if style.sort {
			slices.SortStableFunc(order, func(a, b int) int { return p.order("<", v.keys[a], v.keys[b]) })
		}
		list("{", "}", len(v.keys), func(i int) {
			i = order[i]
			var name string
			switch key := v.keys[i].(type) {
			case string:
				name = key
			case bool:
				name = strconv.FormatBool(key)
			case nil:
				name = "null"
			case pyTuple, pyBytes:
				p.raise("TypeError", "keys must be str, int, float, bool or None, not %s", pyTypeName(key))
			default:
				name = p.str(key)
			}
			p.toJSON(b, name, style, next, depth+1)
			b.WriteString(style.colon)
			p.toJSON(b, v.vals[i], style, next, depth+1)
		})
	default:
		if style.fallback != nil {
			p.toJSON(b, p.call(style.fallback, []any{v}, nil), style, next, depth+1)
			return
		}
		p.raise("TypeError", "Object of type %s is not JSON serializable", pyTypeName(v))
	}
}

func pyJSONNumber(s string) string {
	if n, ok := map[string]string{"inf": "Infinity", "-inf": "-Infinity", "nan": "NaN"}[s]; ok {
		return n
	}
	return s
}

func (p *python) fromJSON(s string) any {
	p.alloc(len(s) * 4)
	d := json.NewDecoder(strings.NewReader(s))
	d.UseNumber()
	fail := func() {
		at := min(int(d.InputOffset()), len(s))
		for at < len(s) && strings.IndexByte(" \t\n,:", s[at]) >= 0 {
			at++
		}
		what := "Expecting value"
		if strings.HasSuffix(strings.TrimSpace(s[:at]), "{") {
			what = "Expecting property name enclosed in double quotes"
		}
		p.raise("JSONDecodeError", "%s: line %d column %d (char %d)", what, strings.Count(s[:at], "\n")+1, at-strings.LastIndexByte(s[:at], '\n'), at)
	}
	var value func(depth int) any
	value = func(depth int) any {
		t, err := d.Token()
		if err != nil || depth > 200 {
			fail()
		}
		switch t := t.(type) {
		case json.Number:
			if i, ok := new(big.Int).SetString(t.String(), 10); ok && len(t) < 4300 {
				return i
			}
			f, _ := t.Float64()
			return f
		case json.Delim:
			if t == '[' {
				l := &pyList{}
				for d.More() {
					p.alloc(32)
					l.items = append(l.items, value(depth+1))
				}
				if _, err := d.Token(); err != nil {
					fail()
				}
				return l
			}
			m := &pyDict{}
			for d.More() {
				key := value(depth + 1)
				p.put(m, key, value(depth+1))
			}
			if _, err := d.Token(); err != nil {
				fail()
			}
			return m
		default:
			return t
		}
	}
	v := value(0)
	if d.More() {
		p.raise("JSONDecodeError", "Extra data: line 1 column %d (char %d)", d.InputOffset()+1, d.InputOffset())
	}
	return v
}

var pyReference = regexp.MustCompile(`\\(?:\d+|g<\w+>|[ntr\\])`)

func pyRegexp(p *python, m map[string]any) {
	pyConst(m, map[string]int{"I": 2, "IGNORECASE": 2, "M": 8, "MULTILINE": 8, "S": 16, "DOTALL": 16, "X": 64, "VERBOSE": 64, "A": 256, "ASCII": 256, "U": 32, "UNICODE": 32})
	m["error"] = pyExceptions["ReError"]
	m["purge"] = pyFn(func([]any, pyKwargs) any { return nil })
	compile := func(v any, flags any) *regexp.Regexp {
		if o, ok := v.(*pyObject); ok {
			v = o.attrs["  pattern"]
		}
		pattern := p.text(v)
		prefix := ""
		if f := p.int(flags); f != 0 {
			for bit, letter := range map[int]string{2: "i", 8: "m", 16: "s"} {
				if f&bit != 0 {
					prefix += letter
				}
			}
			prefix = "(?" + prefix + ")"
		}
		if len(pattern) > 1000 {
			panic(pyUnsupported{"long pattern"})
		}
		pattern = strings.ReplaceAll(pattern, `\Z`, `\z`)
		re, err := regexp.Compile(prefix + pattern)
		if err != nil {
			if strings.HasPrefix(err.Error(), "error parsing regexp: missing closing )") || strings.Contains(err.Error(), "unterminated") {
				p.throw(&pyObject{class: pyExceptions["ReError"], attrs: map[string]any{"args": pyTuple{"missing ), unterminated subpattern at position " + itoa(max(0, strings.LastIndexByte(pattern, '(')))}}})
			}
			panic(pyUnsupported{"pattern"})
		}
		return re
	}
	group := func(s string, at []int, i int, isBytes bool) any {
		if at[2*i] < 0 {
			return nil
		}
		if isBytes {
			return pyBytes(s[at[2*i]:at[2*i+1]])
		}
		return s[at[2*i]:at[2*i+1]]
	}
	expand := func(re *regexp.Regexp, by, s string, at []int) string {
		return pyReference.ReplaceAllStringFunc(by, func(r string) string {
			switch r {
			case `\n`:
				return "\n"
			case `\t`:
				return "\t"
			case `\r`:
				return "\r"
			case `\\`:
				return `\`
			}
			name := strings.TrimSuffix(strings.TrimPrefix(r[1:], "g<"), ">")
			i, err := strconv.Atoi(name)
			if err != nil {
				i = re.SubexpIndex(name)
			}
			if i < 0 || i >= len(at)/2 {
				p.throw(&pyObject{class: pyExceptions["ReError"], attrs: map[string]any{"args": pyTuple{fmt.Sprintf("invalid group reference %s at position 1", name)}}})
			}
			if at[2*i] < 0 {
				return ""
			}
			return s[at[2*i]:at[2*i+1]]
		})
	}
	match := func(re *regexp.Regexp, v any, at []int) any {
		if at == nil {
			return nil
		}
		s := p.text(v)
		_, isBytes := v.(pyBytes)
		groups := pyTuple{}
		for i := 1; i < len(at)/2; i++ {
			groups = append(groups, group(s, at, i, isBytes))
		}
		count := func(at int) int { // characters
			if isBytes || at < 0 {
				return at
			}
			return utf8.RuneCountInString(s[:at])
		}
		which := func(args []any) int {
			if len(args) == 0 {
				return 0
			}
			i := 0
			if name, ok := args[0].(string); ok {
				i = re.SubexpIndex(name)
			} else {
				i = p.int(args[0])
			}
			if i < 0 || i >= len(at)/2 {
				p.raise("IndexError", "no such group")
			}
			return i
		}
		var o *pyObject
		o = p.native("re.Match", map[string]any{
			"group": pyFn(func(args []any, _ pyKwargs) any {
				if len(args) == 0 {
					return group(s, at, 0, isBytes)
				}
				var all pyTuple
				for _, a := range args {
					i := 0
					if name, ok := a.(string); ok {
						i = re.SubexpIndex(name)
					} else {
						i = p.int(a)
					}
					if i < 0 || i >= len(at)/2 {
						p.raise("IndexError", "no such group")
					}
					all = append(all, group(s, at, i, isBytes))
				}
				if len(all) == 1 {
					return all[0]
				}
				return all
			}),
			"groups": pyFn(func(args []any, _ pyKwargs) any {
				if len(args) == 0 {
					return groups
				}
				t := slices.Clone(groups)
				for i, v := range t {
					if v == nil {
						t[i] = args[0]
					}
				}
				return t
			}),
			"groupdict": pyFn(func([]any, pyKwargs) any {
				d := &pyDict{}
				for i, name := range re.SubexpNames() {
					if name != "" {
						p.put(d, name, group(s, at, i, isBytes))
					}
				}
				return d
			}),
			"start": pyFn(func(args []any, _ pyKwargs) any { return pyInt(count(at[2*which(args)])) }),
			"end":   pyFn(func(args []any, _ pyKwargs) any { return pyInt(count(at[2*which(args)+1])) }),
			"span": pyFn(func(args []any, _ pyKwargs) any {
				i := which(args)
				return pyTuple{pyInt(count(at[2*i])), pyInt(count(at[2*i+1]))}
			}),
			"expand":    pyFn(func(args []any, _ pyKwargs) any { p.need(args, 1); return expand(re, p.text(args[0]), s, at) }),
			"string":    v,
			"lastindex": pyInt(len(at)/2 - 1), "pos": pyInt(0), "endpos": pyInt(count(len(s))),
			"__getitem__": pyFn(func(args []any, _ pyKwargs) any { return p.call(o.attrs["group"], args, nil) }),
			"  repr":      fmt.Sprintf("<re.Match object; span=(%d, %d), match=%s>", count(at[0]), count(at[1]), p.repr(group(s, at, 0, isBytes))),
		})
		return o
	}
	functions := func(pattern any, m map[string]any) {
		// With a compiled pattern, the arguments start with the string.
		take := func(args []any, n int) (*regexp.Regexp, []any) {
			if pattern != nil {
				p.need(args, n-1)
				return compile(pattern, pyInt(0)), args
			}
			p.need(args, n)
			flags := any(pyInt(0))
			if len(args) > n && n == 2 {
				flags = args[n]
			}
			return compile(args[0], flags), args[1:]
		}
		m["search"] = pyFn(func(args []any, _ pyKwargs) any {
			re, args := take(args, 2)
			return match(re, args[0], re.FindStringSubmatchIndex(p.text(args[0])))
		})
		anchored := func(end string) *pyBuiltin {
			return pyFn(func(args []any, _ pyKwargs) any {
				re, args := take(args, 2)
				re = regexp.MustCompile(`\A(?:` + re.String() + `)` + end)
				return match(re, args[0], re.FindStringSubmatchIndex(p.text(args[0])))
			})
		}
		m["match"], m["fullmatch"] = anchored(""), anchored(`\z`)
		m["findall"] = pyFn(func(args []any, _ pyKwargs) any {
			re, args := take(args, 2)
			s := p.text(args[0])
			_, isBytes := args[0].(pyBytes)
			result := &pyList{}
			for _, at := range re.FindAllStringSubmatchIndex(s, 100_000) {
				p.alloc(64)
				switch n := len(at) / 2; n {
				case 1, 2:
					v := group(s, at, n-1, isBytes)
					if v == nil {
						v = ""
					}
					result.items = append(result.items, v)
				default:
					t := pyTuple{}
					for i := 1; i < n; i++ {
						v := group(s, at, i, isBytes)
						if v == nil {
							v = ""
						}
						t = append(t, v)
					}
					result.items = append(result.items, t)
				}
			}
			return result
		})
		m["finditer"] = pyFn(func(args []any, _ pyKwargs) any {
			re, args := take(args, 2)
			all := re.FindAllStringSubmatchIndex(p.text(args[0]), 100_000)
			p.alloc(len(all) * 64)
			i := 0
			return lazily(func() (any, bool) {
				if i++; i > len(all) {
					return nil, false
				}
				return match(re, args[0], all[i-1]), true
			})
		})
		m["split"] = pyFn(func(args []any, kw pyKwargs) any {
			re, args := take(args, 2)
			s := p.text(args[0])
			_, isBytes := args[0].(pyBytes)
			limit := 100_000
			if n := arg(args, kw, 1, "maxsplit", nil); n != nil && p.int(n) > 0 {
				limit = p.int(n)
			}
			result, from := &pyList{}, 0
			for _, at := range re.FindAllStringSubmatchIndex(s, limit) {
				p.alloc(64)
				result.items = append(result.items, group(s, []int{from, at[0]}, 0, isBytes))
				for i := 1; i < len(at)/2; i++ {
					result.items = append(result.items, group(s, at, i, isBytes))
				}
				from = at[1]
			}
			result.items = append(result.items, group(s, []int{from, len(s)}, 0, isBytes))
			return result
		})
		replace := func(args []any, kw pyKwargs) (any, int) {
			re, args := take(args, 3)
			s := p.text(args[1])
			_, isBytes := args[1].(pyBytes)
			limit := -1
			if n := arg(args, kw, 2, "count", nil); n != nil && p.int(n) > 0 {
				limit = p.int(n)
			}
			var b strings.Builder
			from, n := 0, 0
			for _, at := range re.FindAllStringSubmatchIndex(s, limit) {
				b.WriteString(s[from:at[0]])
				from = at[1]
				n++
				var by string
				switch f := args[0].(type) {
				case string:
					by = expand(re, f, s, at)
				case pyBytes:
					by = expand(re, string(f), s, at)
				default:
					by = p.text(p.call(f, []any{match(re, args[1], at)}, nil))
				}
				if b.WriteString(by); b.Len() > maxPyObject {
					p.raise("MemoryError", "")
				}
			}
			b.WriteString(s[from:])
			p.alloc(b.Len())
			if isBytes {
				return pyBytes(b.String()), n
			}
			return b.String(), n
		}
		m["sub"] = pyFn(func(args []any, kw pyKwargs) any { v, _ := replace(args, kw); return v })
		m["subn"] = pyFn(func(args []any, kw pyKwargs) any { v, n := replace(args, kw); return pyTuple{v, pyInt(n)} })
	}
	functions(nil, m)
	m["escape"] = pyFn(func(args []any, _ pyKwargs) any { p.need(args, 1); return regexp.QuoteMeta(p.text(args[0])) })
	m["compile"] = pyFn(func(args []any, kw pyKwargs) any {
		p.need(args, 1)
		if o, ok := args[0].(*pyObject); ok && o.attrs["findall"] != nil {
			return o
		}
		flags := arg(args, kw, 1, "flags", pyInt(0))
		re := compile(args[0], flags)
		attrs := map[string]any{}
		functions(re.String(), attrs)
		groups := &pyDict{}
		for i, name := range re.SubexpNames() {
			if name != "" {
				p.put(groups, name, pyInt(i))
			}
		}
		names := ""
		for _, flag := range []struct {
			bit  int
			name string
		}{{2, "IGNORECASE"}, {8, "MULTILINE"}, {16, "DOTALL"}} {
			if p.int(flags)&flag.bit != 0 {
				names += "|re." + flag.name
			}
		}
		text := "re.compile(" + p.repr(args[0])
		if names != "" {
			text += ", " + names[1:]
		}
		attrs["pattern"], attrs["  pattern"], attrs["  repr"], attrs["flags"], attrs["groups"], attrs["groupindex"] = args[0], re.String(), text+")", pyInt(p.int(flags)|32), pyInt(re.NumSubexp()), groups
		return p.native("re.Pattern", attrs)
	})
}

// The network.

func (p *python) resolve(host string) netip.Addr {
	ip, ok := p.c.lookupHost(host)
	if !ok {
		p.throw(&pyObject{class: pyExceptions["gaierror"], attrs: map[string]any{"args": pyTuple{pyInt(-2), "Name or service not known"}, "errno": pyInt(-2), "filename": nil}})
	}
	return ip
}

// download loads a page for urllib, which is strict about errors, or requests.
func (p *python) download(target any, options pyKwargs, agent string, strict, toFile bool) (*response, *url.URL) {
	if o, ok := target.(*pyObject); ok && o.attrs["full_url"] != nil {
		target = o.attrs["full_url"]
		options["headers"] = o.attrs["headers"]
		if options["data"] == nil {
			options["data"] = o.attrs["data"]
		}
	}
	text := p.string(target)
	u, _ := parseURL(text)
	if u == nil || !strings.Contains(text, "://") {
		p.raise("ValueError", "unknown url type: %s", p.repr(text))
	}
	if u.Scheme != "http" && u.Scheme != "https" && u.Scheme != "ftp" {
		panic(pyUnsupported{"scheme"})
	}
	unreachable := func(reason string) {
		cause := &pyObject{class: pyExceptions["OSError"], attrs: map[string]any{"filename": nil, "args": pyTuple{reason}}}
		if number, message, ok := strings.Cut(strings.TrimPrefix(reason, "[Errno "), "] "); ok {
			i, _ := strconv.Atoi(number)
			cause.attrs["args"], cause.attrs["errno"], cause.attrs["strerror"] = pyTuple{pyInt(i), message}, pyInt(i), message
			if i == -2 {
				cause.class = pyExceptions["gaierror"]
			} else if known, ok := errnos[message]; ok {
				cause.class = pyExceptions[known.class]
			}
		}
		p.throw(&pyObject{class: pyExceptions["URLError"], attrs: map[string]any{"args": pyTuple{cause}, "reason": cause, "  https": u.Scheme == "https", "  str": "<urlopen error " + reason + ">"}})
	}
	if u.Path == "" {
		u.Path = "/"
	}
	q := &webRequest{url: u, agent: agent, client: agent, method: "GET", toFile: toFile || elfName(path.Base(u.Path))}
	form := func(v any) string {
		if d, ok := v.(*pyDict); ok {
			values := url.Values{}
			for _, k := range p.items(d) {
				item, _ := p.get(d, k)
				values.Set(p.str(k), p.str(item))
			}
			return values.Encode()
		}
		return p.text(v)
	}
	if v := options["method"]; v != nil {
		q.method = p.string(v)
	}
	if v := options["params"]; v != nil {
		u.RawQuery = strings.Trim(u.RawQuery+"&"+form(v), "&")
	}
	kind := "application/x-www-form-urlencoded"
	if v := options["data"]; v != nil {
		q.data = form(v)
	} else if v := options["json"]; v != nil {
		q.data, kind = p.string(p.call(p.importModule("json").attrs["dumps"], []any{v}, nil)), "application/json"
	}
	if q.data != "" {
		if strict {
			q.method = "POST"
		}
		q.headers = append(q.headers, [2]string{"Content-Length", itoa(len(q.data))}, [2]string{"Content-Type", kind})
	}
	if d, ok := options["headers"].(*pyDict); ok {
		for _, k := range p.items(d) {
			item, _ := p.get(d, k)
			if name, value := p.str(k), p.str(item); strings.EqualFold(name, "User-Agent") {
				q.agent = value
			} else {
				q.headers = append(q.headers, [2]string{name, value})
			}
		}
	}
	limit := time.Duration(0)
	switch v := options["timeout"].(type) {
	case float64:
		limit = time.Duration(min(max(v, 0), 1e6) * float64(time.Second))
	case *big.Int:
		limit = time.Duration(min(max(v.Int64(), 0), 1e6)) * time.Second
	}
	for range 10 {
		_, port := parseURL(q.url.String())
		ip, ok := p.c.lookupHost(q.url.Hostname())
		if !ok {
			unreachable("[Errno -2] Name or service not known")
		}
		if err := p.c.unavailable(q.url, ip, port, limit); err != nil {
			if err == errTimedOut && limit > 0 {
				unreachable("timed out")
			}
			unreachable(fmt.Sprintf("[Errno %d] %s", errnos[err.Error()].number, err))
		}
		r := p.c.request(q)
		next := r.next(q)
		if next == nil {
			if strict && r.status >= 400 {
				o := p.response(r, q.url.String())
				reason := cmpOr(r.reason, statusTexts[r.status])
				o.class = pyExceptions["HTTPError"]
				o.attrs["args"], o.attrs["code"], o.attrs["msg"], o.attrs["filename"], o.attrs["  str"] = pyTuple{}, pyInt(r.status), reason, q.url.String(), fmt.Sprintf("HTTP Error %d: %s", r.status, reason)
				p.throw(o)
			}
			return r, q.url
		}
		q = next
	}
	return p.c.request(q), q.url
}

// response is what urlopen and requests return.
func (p *python) response(r *response, target any) *pyObject {
	o := p.file("<response>", func(s string) any { return pyBytes(s) }, nil, bytes.NewReader(r.body))
	p.alloc(len(r.body))
	text := strings.ToValidUTF8(string(r.body), "\uFFFD")
	status := pyInt(r.status)
	o.class = &pyClass{name: "http.client.HTTPResponse", native: true}
	headers := &pyDict{}
	for i, line := range strings.Split(strings.TrimSpace(r.headers(false)), "\r\n") {
		if name, value, ok := strings.Cut(line, ": "); ok && i > 0 {
			p.put(headers, name, value)
		}
	}
	for name, v := range map[string]any{"status": status, "code": status, "status_code": status, "reason": cmpOr(r.reason, statusTexts[r.status]), "ok": r.status < 400, "url": target, "headers": headers,
		"text": text, "content": pyBytes(r.body),
		"getcode": pyFn(func([]any, pyKwargs) any { return status }), "raise_for_status": pyFn(func([]any, pyKwargs) any {
			if r.status >= 400 {
				side := "Client"
				if r.status >= 500 {
					side = "Server"
				}
				p.raise("RequestsError", "%d %s Error: %s for url: %s", r.status, side, cmpOr(r.reason, statusTexts[r.status]), p.str(target))
			}
			return nil
		}),
		"json": pyFn(func([]any, pyKwargs) any { return p.fromJSON(text) }), "geturl": pyFn(func([]any, pyKwargs) any { return target }), "info": pyFn(func([]any, pyKwargs) any { return headers }),
		"getheader": pyFn(func(args []any, kw pyKwargs) any {
			p.need(args, 1)
			for _, k := range p.items(headers) {
				if strings.EqualFold(p.str(k), p.str(args[0])) {
					v, _ := p.get(headers, k)
					return v
				}
			}
			return arg(args, kw, 1, "default", nil)
		})} {
		o.attrs[name] = v
	}
	return o
}

func pySocket(p *python, m map[string]any) {
	pyConst(m, map[string]int{"AF_INET": 2, "AF_INET6": 10, "AF_UNIX": 1, "AF_PACKET": 17, "SOCK_STREAM": 1, "SOCK_DGRAM": 2, "SOCK_RAW": 3, "SOL_SOCKET": 1, "SO_REUSEADDR": 2,
		"IPPROTO_TCP": 6, "IPPROTO_UDP": 17, "IPPROTO_ICMP": 1, "SHUT_RDWR": 2})
	m["timeout"], m["error"], m["gaierror"] = pyExceptions["TimeoutError"], pyExceptions["OSError"], pyExceptions["gaierror"]
	nothing := pyFn(func([]any, pyKwargs) any { return nil })
	m["setdefaulttimeout"] = nothing
	m["gethostname"] = pyFn(func([]any, pyKwargs) any { return p.c.Host.Hostname })
	m["getfqdn"] = m["gethostname"]
	m["gethostbyname"] = pyFn(func(args []any, _ pyKwargs) any { p.need(args, 1); return p.resolve(p.string(args[0])).String() })
	m["inet_aton"] = pyFn(func(args []any, _ pyKwargs) any {
		p.need(args, 1)
		ip, err := netip.ParseAddr(p.string(args[0]))
		if err != nil || !ip.Is4() {
			p.raise("OSError", "illegal IP address string passed to inet_aton")
		}
		return pyBytes(ip.AsSlice())
	})
	// Like everything but web clients, sockets do not get through.
	connect := func(address any) error {
		pair := p.items(address)
		if len(pair) < 2 {
			p.raise("TypeError", "AF_INET address must be tuple, not %s", pyTypeName(address))
		}
		ip := p.resolve(p.string(pair[0]))
		err := p.c.connect(ip, itoa(p.int(pair[1])))
		if err == nil {
			p.c.wait(10 * time.Second)
			err = errTimedOut
		}
		return err
	}
	socket := pyFn(func(args []any, kw pyKwargs) any {
		datagram := len(args) > 1 && p.int(args[1]) == 2
		connected := func(address any) error {
			if datagram { // needs no answer
				p.resolve(p.string(p.index(address, pyInt(0))))
				return nil
			}
			return connect(address)
		}
		silent := pyFn(func([]any, pyKwargs) any {
			p.c.wait(10 * time.Second)
			p.throw(&pyObject{class: pyExceptions["TimeoutError"], attrs: map[string]any{"args": pyTuple{"timed out"}, "filename": nil}})
			return nil
		})
		sent := pyFn(func(args []any, _ pyKwargs) any { p.need(args, 1); return pyInt(len(p.text(args[0]))) })
		var o *pyObject
		o = p.native("socket.socket", map[string]any{
			"connect": pyFn(func(args []any, _ pyKwargs) any {
				p.need(args, 1)
				if err := connected(args[0]); err != nil {
					p.osError(err, "")
				}
				return nil
			}),
			"connect_ex": pyFn(func(args []any, _ pyKwargs) any {
				p.need(args, 1)
				if err := connected(args[0]); err != nil {
					return pyInt(errnos[err.Error()].number)
				}
				return pyInt(0)
			}),
			"settimeout": nothing, "setsockopt": nothing, "setblocking": nothing, "close": nothing, "shutdown": nothing, "bind": nothing, "listen": nothing,
			"send": sent, "sendto": sent, "sendall": nothing, "recv": silent, "recvfrom": silent, "accept": silent,
			"fileno": pyFn(func([]any, pyKwargs) any { return pyInt(3) }),
			"getsockname": pyFn(func([]any, pyKwargs) any {
				return pyTuple{p.c.Server.Addr().Unmap().String(), pyInt(32768 + rand.IntN(28000))}
			}),
			"__enter__": pyFn(func([]any, pyKwargs) any { return o }), "__exit__": nothing,
		})
		return o
	})
	m["socket"] = socket
	m["create_connection"] = pyFn(func(args []any, _ pyKwargs) any {
		p.need(args, 1)
		o := p.call(socket, nil, nil)
		p.call(p.attr(o, "connect"), args[:1], nil)
		return o
	})
}

func (p *python) pathFunctions() map[string]any {
	stat := func(args []any, follow bool) (vfs.Info, error) {
		p.need(args, 1)
		return p.c.fs.Stat(p.c.cred(), p.c.abs(p.text(args[0])), follow)
	}
	test := func(f func(info vfs.Info) bool, follow bool) *pyBuiltin {
		return pyFn(func(args []any, _ pyKwargs) any {
			info, err := stat(args, follow)
			return err == nil && f(info)
		})
	}
	return map[string]any{
		"sep":    "/",
		"exists": test(func(vfs.Info) bool { return true }, true),
		"isfile": test(func(i vfs.Info) bool { return i.Kind == vfs.File }, true),
		"isdir":  test(func(i vfs.Info) bool { return i.Kind == vfs.Dir }, true),
		"islink": test(func(i vfs.Info) bool { return i.Kind == vfs.Symlink }, false),
		"getsize": pyFn(func(args []any, _ pyKwargs) any {
			info, err := stat(args, true)
			if err != nil {
				p.osError(err, p.text(args[0]))
			}
			return big.NewInt(info.Size)
		}),
		"join": pyFn(func(args []any, _ pyKwargs) any {
			p.need(args, 1)
			result := ""
			for i, a := range args {
				part := p.string(a)
				switch {
				case i == 0 || strings.HasPrefix(part, "/"):
					result = part
				case result == "" || strings.HasSuffix(result, "/"):
					result += part
				default:
					result += "/" + part
				}
				if len(result) > 1<<16 {
					p.raise("MemoryError", "")
				}
			}
			return result
		}),
		"basename": pyFn(func(args []any, _ pyKwargs) any {
			p.need(args, 1)
			s := p.string(args[0])
			return s[strings.LastIndexByte(s, '/')+1:]
		}),
		"dirname": pyFn(func(args []any, _ pyKwargs) any {
			p.need(args, 1)
			s := p.string(args[0])
			dir := s[:strings.LastIndexByte(s, '/')+1]
			if trimmed := strings.TrimRight(dir, "/"); trimmed != "" {
				return trimmed
			}
			return dir
		}),
		"abspath": pyFn(func(args []any, _ pyKwargs) any { p.need(args, 1); return path.Clean(p.c.abs(p.string(args[0]))) }),
		"realpath": pyFn(func(args []any, _ pyKwargs) any {
			p.need(args, 1)
			if real, err := p.c.fs.RealPath(p.c.cred(), p.c.abs(p.string(args[0]))); err == nil {
				return real
			}
			return path.Clean(p.c.abs(p.string(args[0])))
		}),
		"expanduser": pyFn(func(args []any, _ pyKwargs) any {
			p.need(args, 1)
			s := p.string(args[0])
			if s == "~" || strings.HasPrefix(s, "~/") {
				return cmpOr(p.c.vars["HOME"].String(), p.c.user.Home) + s[1:]
			}
			return s
		}),
		"splitext": pyFn(func(args []any, _ pyKwargs) any {
			p.need(args, 1)
			s := p.string(args[0])
			extension := path.Ext(s)
			return pyTuple{strings.TrimSuffix(s, extension), extension}
		}),
	}
}

func pyOS(p *python, m map[string]any) {
	m["name"], m["sep"], m["linesep"], m["devnull"], m["curdir"], m["pathsep"] = "posix", "/", "\n", "/dev/null", ".", ":"
	pyConst(m, map[string]int{"O_RDONLY": 0, "O_WRONLY": 1, "O_RDWR": 2, "O_CREAT": 64, "F_OK": 0, "X_OK": 1, "W_OK": 2, "R_OK": 4, "WNOHANG": 1})
	m["path"] = p.importModule("os.path")
	nothing := pyFn(func([]any, pyKwargs) any { return nil })
	number := func(f func() int) *pyBuiltin { return pyFn(func([]any, pyKwargs) any { return pyInt(f()) }) }
	uid := number(func() int { return p.c.user.UID })
	gid := number(func() int { return p.c.user.GID })
	m["getuid"], m["geteuid"], m["getgid"], m["getegid"] = uid, uid, gid, gid
	m["getpid"], m["getppid"] = number(func() int { return p.c.pid + 1 }), number(func() int { return p.c.pid })
	m["cpu_count"], m["umask"] = number(func() int { return cpus }), number(func() int { return 0o22 })
	m["setsid"] = nothing
	for _, name := range []string{"setuid", "setgid", "nice", "sync"} {
		m[name] = nothing
	}
	m["system"] = pyFn(func(args []any, _ pyKwargs) any { p.need(args, 1); return pyInt(p.shell(p.text(args[0]), nil) << 8) })
	m["popen"] = pyFn(func(args []any, _ pyKwargs) any {
		p.need(args, 1)
		var out buffer
		p.shell(p.text(args[0]), &out)
		p.alloc(len(out.data))
		return p.file("<fdopen>", func(s string) any { return strings.ToValidUTF8(s, "\uFFFD") }, nil, bytes.NewReader(out.data))
	})
	replace := func(words []string) any {
		if len(words) > 0 {
			if _, status, _ := p.c.lookup(words[0]); status != 0 {
				p.osError(map[bool]error{true: vfs.ErrPermission, false: vfs.ErrNotExist}[status == 126], "")
			}
		}
		p.stdout = nil // lost with the process
		p.exit(pyTuple{pyInt(p.system(words, nil, nil, ""))})
		return nil
	}
	words := func(args []any) []string { // the program and then all arguments, with its name
		p.need(args, 2)
		result := []string{p.text(args[0])}
		for _, a := range args[2:] {
			if s, ok := a.(string); ok {
				result = append(result, s)
			}
		}
		return result
	}
	for _, name := range []string{"execl", "execlp", "execle"} {
		m[name] = pyFn(func(args []any, _ pyKwargs) any { return replace(words(args)) })
	}
	for _, name := range []string{"execv", "execvp", "execve"} {
		m[name] = pyFn(func(args []any, _ pyKwargs) any {
			p.need(args, 2)
			return replace(words(append([]any{args[0]}, p.items(args[1])...)))
		})
	}
	environment := &pyDict{}
	for _, name := range p.c.exported() {
		p.put(environment, name, p.c.vars[name].String())
	}
	m["environ"] = p.native("environ", map[string]any{"  value": environment, "  repr": func() string { return "environ(" + p.repr(environment) + ")" }})
	m["getenv"] = pyFn(func(args []any, kw pyKwargs) any {
		p.need(args, 1)
		if v, ok := p.get(environment, args[0]); ok {
			return v
		}
		return arg(args, kw, 1, "default", nil)
	})
	m["putenv"] = pyFn(func(args []any, _ pyKwargs) any { p.need(args, 2); p.put(environment, args[0], args[1]); return nil })
	m["getcwd"] = pyFn(func([]any, pyKwargs) any { return path.Clean(p.c.cwd) })
	m["getlogin"] = pyFn(func([]any, pyKwargs) any { return p.c.User.Name })
	m["uname"] = pyFn(func([]any, pyKwargs) any {
		return p.record("posix.uname_result", []string{"sysname", "nodename", "release", "version", "machine"}, "Linux", p.c.Host.Hostname, kernel, kernelVersion, "x86_64")
	})
	m["getloadavg"] = pyFn(func([]any, pyKwargs) any { l := p.c.Host.load(); return pyTuple{l[0], l[1], l[2]} })
	m["urandom"] = pyFn(func(args []any, _ pyKwargs) any {
		p.need(args, 1)
		n := p.int(args[0])
		if n < 0 || n > maxPyObject {
			p.raise("ValueError", "negative argument not allowed")
		}
		p.alloc(n)
		return pyBytes(noise(pySource(), n))
	})
	file := func(f func(name string, args []any, kw pyKwargs) error) *pyBuiltin {
		return pyFn(func(args []any, kw pyKwargs) any {
			p.need(args, 1)
			name := p.text(args[0])
			if err := f(p.c.abs(name), args, kw); err != nil {
				p.osError(err, name)
			}
			return nil
		})
	}
	cred := p.c.cred()
	m["chdir"] = file(func(name string, _ []any, _ pyKwargs) error {
		info, err := p.c.fs.Stat(cred, name, true)
		if err == nil && info.Kind != vfs.Dir {
			err = vfs.ErrNotDir
		}
		if err == nil {
			p.c.cwd, err = p.c.fs.RealPath(cred, name)
		}
		return err
	})
	m["mkdir"] = file(func(name string, _ []any, _ pyKwargs) error { return p.c.fs.Mkdir(cred, name, 0o755) })
	m["makedirs"] = file(func(name string, args []any, kw pyKwargs) error {
		err := error(nil)
		for i, r := range name + "/" {
			if r == '/' && i > 0 {
				if err = p.c.fs.Mkdir(cred, name[:i], 0o755); err != nil && err != vfs.ErrExist {
					return err
				}
			}
		}
		if p.truth(arg(args, kw, 2, "exist_ok", false)) {
			return nil
		}
		return err
	})
	m["remove"] = file(func(name string, _ []any, _ pyKwargs) error { return p.c.fs.Remove(cred, name, false, false) })
	m["unlink"] = m["remove"]
	m["rmdir"] = file(func(name string, _ []any, _ pyKwargs) error { return p.c.fs.Remove(cred, name, false, true) })
	m["rename"] = file(func(name string, args []any, _ pyKwargs) error {
		p.need(args, 2)
		err := p.c.fs.Rename(cred, name, p.c.abs(p.text(args[1])))
		if err != nil {
			p.second = p.text(args[1])
		}
		return err
	})
	m["chmod"] = file(func(name string, args []any, _ pyKwargs) error {
		p.need(args, 2)
		return p.c.fs.Chmod(cred, name, uint16(p.int(args[1])&0o7777))
	})
	m["access"] = pyFn(func(args []any, _ pyKwargs) any {
		p.need(args, 2)
		name := p.c.abs(p.text(args[0]))
		_, err := p.c.fs.Stat(cred, name, true)
		mode := p.int(args[1]) & 7
		for bit := 1; bit <= 4 && err == nil; bit <<= 1 {
			if mode&bit != 0 && !p.c.fs.Allowed(cred, name, uint16(bit)) {
				return false
			}
		}
		return err == nil
	})
	m["listdir"] = pyFn(func(args []any, kw pyKwargs) any {
		name := p.string(arg(args, kw, 0, "path", "."))
		infos, err := p.c.fs.ReadDir(cred, p.c.abs(name))
		if err != nil {
			p.osError(err, name)
		}
		p.alloc(len(infos) * 64)
		result := &pyList{}
		for _, info := range diskOrder(infos) {
			result.items = append(result.items, info.Name)
		}
		return result
	})
	var walk func(name string, depth int, result *pyIter)
	walk = func(name string, depth int, result *pyIter) {
		p.tick()
		infos, err := p.c.fs.ReadDir(cred, p.c.abs(name))
		if err != nil || depth > 100 {
			return
		}
		p.alloc(len(infos)*64 + 128)
		dirs, files := &pyList{}, &pyList{}
		for _, info := range diskOrder(infos) {
			if info.Kind == vfs.Dir {
				dirs.items = append(dirs.items, info.Name)
			} else {
				files.items = append(files.items, info.Name)
			}
		}
		result.items = append(result.items, pyTuple{name, dirs, files})
		for _, dir := range dirs.items {
			walk(strings.TrimSuffix(name, "/")+"/"+dir.(string), depth+1, result)
		}
	}
	m["walk"] = pyFn(func(args []any, _ pyKwargs) any {
		p.need(args, 1)
		result := &pyIter{}
		walk(p.string(args[0]), 0, result)
		return result
	})
	m["stat"] = pyFn(func(args []any, _ pyKwargs) any {
		p.need(args, 1)
		info, err := p.c.fs.Stat(cred, p.c.abs(p.text(args[0])), true)
		if err != nil {
			p.osError(err, p.text(args[0]))
		}
		mode := map[vfs.Kind]int{vfs.File: 0o100000, vfs.Dir: 0o40000, vfs.Device: 0o20000}[info.Kind] | int(info.Perm)
		return p.record("os.stat_result", []string{"st_mode", "st_uid", "st_gid", "st_size", "st_mtime"}, pyInt(mode), pyInt(info.UID), pyInt(info.GID), big.NewInt(info.Size), float64(info.ModTime.Unix()))
	})
	m["kill"] = pyFn(func(args []any, _ pyKwargs) any {
		p.need(args, 2)
		if p.system([]string{"/usr/bin/kill", "-" + itoa(p.int(args[1])), itoa(p.int(args[0]))}, io.Discard, io.Discard, "") != 0 {
			p.osError(errors.New("No such process"), "")
		}
		return nil
	})
}

func (p *python) arrayMethod(a *pyArray, name string) func(args []any, kw pyKwargs) any {
	switch name {
	case "append":
		return func(args []any, _ pyKwargs) any {
			p.need(args, 1)
			p.alloc(1)
			a.data = append(a.data, byte(p.int(args[0])))
			return nil
		}
	case "extend":
		return func(args []any, _ pyKwargs) any {
			p.need(args, 1)
			more := p.text(pyBytesOf(p, args, nil))
			p.alloc(len(more))
			a.data = append(a.data, more...)
			return nil
		}
	case "clear":
		return func([]any, pyKwargs) any { a.data = nil; return nil }
	case "copy":
		return func([]any, pyKwargs) any { p.alloc(len(a.data)); return &pyArray{slices.Clone(a.data)} }
	case "reverse":
		return func([]any, pyKwargs) any { slices.Reverse(a.data); return nil }
	case "pop":
		return func(args []any, kw pyKwargs) any {
			i := p.position(arg(args, kw, 0, "index", pyInt(-1)), len(a.data), "pop")
			v := a.data[i]
			a.data = slices.Delete(a.data, i, i+1)
			return pyInt(int(v))
		}
	case "insert":
		return func(args []any, _ pyKwargs) any {
			p.need(args, 2)
			i := min(max(p.int(args[0]), 0), len(a.data))
			p.alloc(1)
			a.data = slices.Insert(a.data, i, byte(p.int(args[1])))
			return nil
		}
	}
	return nil
}

// pyID is the address that an object seems to have.
func pyID(v any) *big.Int {
	switch v := v.(type) {
	case nil:
		return pyInt(10733888)
	case bool:
		return pyInt(10733920 - 32*boolInt(v))
	case *big.Int:
		if v.IsInt64() && v.Int64() >= -5 && v.Int64() <= 256 {
			return pyInt(11754856 + 32*int(v.Int64()))
		}
	case string, float64, pyBytes, pyTuple:
		sum := crc32.ChecksumIEEE([]byte(fmt.Sprint(v)))
		return pyInt(0x7f0000000000 | int(sum)<<4)
	}
	i, _ := new(big.Int).SetString(pyAddress(v), 0)
	return i
}

// dir returns the names of a value's attributes.
func (p *python) dir(v any) []string {
	names := map[string]any{}
	if m, ok := v.(*pyModule); ok {
		if list, ok := pyAttributes["module "+m.name]; ok {
			return strings.Fields(list)
		}
		maps.Copy(names, m.attrs)
		return slices.Sorted(maps.Keys(names))
	}
	for name := range strings.FieldsSeq(pyDirs(v)) {
		names[name] = nil
	}
	switch o := v.(type) {
	case *pyObject:
		maps.Copy(names, o.attrs)
		for _, c := range o.class.ancestors() {
			maps.Copy(names, c.attrs)
		}
	case *pyClass:
		for _, c := range o.ancestors() {
			maps.Copy(names, c.attrs)
		}
	}
	return slices.Sorted(maps.Keys(names))
}

func pyQualified(v any) string {
	switch v := v.(type) {
	case *pyFunc:
		return v.qualified
	case *pyMethod:
		return v.f.qualified
	case *pyBuiltin:
		return v.name
	}
	return ""
}

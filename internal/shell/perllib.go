package shell

import (
	"crypto/sha1"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"io"
	"math"
	"math/big"
	"net/netip"
	"path"
	"slices"
	"strconv"
	"strings"
	"time"

	"honeypot/internal/vfs"
)

// The functions that Perl has itself, and those of its common modules.

var plInc = []string{
	"/etc/perl", "/usr/local/lib/x86_64-linux-gnu/perl/5.38.2", "/usr/local/share/perl/5.38.2", "/usr/lib/x86_64-linux-gnu/perl5/5.38", "/usr/share/perl5",
	"/usr/lib/x86_64-linux-gnu/perl-base", "/usr/lib/x86_64-linux-gnu/perl/5.38", "/usr/share/perl/5.38", "/usr/local/lib/site_perl",
}

// plModules are the modules that are installed.
var plModules = func() map[string]bool {
	known := map[string]bool{}
	for name := range strings.FieldsSeq(string(readFile("perlmods.txt"))) {
		known[name] = true
	}
	return known
}()

// plExports are the functions that modules bring along, or offer.
var plExports = func() map[string][]string {
	exports := map[string][]string{}
	for module, names := range map[string]string{
		"POSIX":        "floor ceil fmod pow strftime mktime setsid dup dup2 getpid getppid getuid geteuid getgid getegid uname ttyname ctime asctime isatty strtol strtod toupper tolower INT_MAX INT_MIN UINT_MAX LONG_MAX LONG_MIN DBL_MAX WNOHANG WUNTRACED EXIT_SUCCESS EXIT_FAILURE SIGINT SIGTERM SIGKILL SIGHUP SIGCHLD SIGALRM SIGPIPE SIGQUIT SIGUSR1 SIGUSR2 WIFEXITED WEXITSTATUS WIFSIGNALED WTERMSIG access nice pause _exit perror strerror errno EINTR EAGAIN ECONNREFUSED EINPROGRESS EWOULDBLOCK O_RDONLY O_WRONLY O_RDWR O_CREAT O_TRUNC O_APPEND O_NONBLOCK",
		"List::Util":   "sum sum0 max min first reduce shuffle uniq uniqnum any all none notall maxstr minstr product pairs pairkeys pairvalues",
		"Scalar::Util": "blessed reftype looks_like_number refaddr weaken dualvar", "Data::Dumper": "Dumper", "Time::HiRes": "sleep usleep time gettimeofday tv_interval",
		"Socket":         "inet_aton inet_ntoa sockaddr_in pack_sockaddr_in unpack_sockaddr_in PF_INET AF_INET AF_INET6 PF_INET6 AF_UNIX PF_UNIX SOCK_STREAM SOCK_DGRAM SOCK_RAW SOL_SOCKET SO_REUSEADDR SO_BROADCAST SO_KEEPALIVE SO_RCVTIMEO SO_SNDTIMEO SO_ERROR SOMAXCONN INADDR_ANY INADDR_LOOPBACK INADDR_BROADCAST IPPROTO_TCP IPPROTO_UDP IPPROTO_ICMP IPPROTO_IP IPPROTO_RAW IP_HDRINCL TCP_NODELAY MSG_DONTWAIT MSG_NOSIGNAL MSG_PEEK SHUT_RDWR SHUT_RD SHUT_WR inet_pton inet_ntop CRLF",
		"File::Basename": "basename dirname fileparse", "File::Copy": "copy move cp mv", "File::Path": "mkpath rmtree make_path remove_tree", "File::Temp": "tempfile tempdir", "File::Find": "find finddepth",
		"Cwd": "getcwd cwd abs_path realpath", "MIME::Base64": "encode_base64 decode_base64", "Digest::MD5": "md5 md5_hex md5_base64", "Digest::SHA": "sha1 sha1_hex sha256 sha256_hex sha512 sha512_hex",
		"Getopt::Long": "GetOptions", "Getopt::Std": "getopts getopt", "JSON::PP": "encode_json decode_json", "Sys::Hostname": "hostname", "Carp": "croak confess carp cluck", "Encode": "encode decode encode_utf8 decode_utf8",
		"Fcntl": "LOCK_EX LOCK_SH LOCK_NB LOCK_UN F_GETFL F_SETFL F_GETFD F_SETFD FD_CLOEXEC O_RDONLY O_WRONLY O_RDWR O_CREAT O_EXCL O_TRUNC O_APPEND O_NONBLOCK SEEK_SET SEEK_CUR SEEK_END", "Errno": "EINTR EAGAIN ECONNREFUSED EINPROGRESS EWOULDBLOCK ENOENT EACCES EPERM EEXIST",
		"Time::Local": "timelocal timegm", "Term::ANSIColor": "colored color", "IPC::Open3": "open3", "IPC::Open2": "open2", "HTTP::Tiny": "", "constant": "",
	} {
		exports[module] = strings.Fields(names)
	}
	return exports
}()

var plNumbers = map[string]int64{
	"INT_MAX": math.MaxInt32, "INT_MIN": math.MinInt32, "UINT_MAX": math.MaxUint32, "LONG_MAX": math.MaxInt64, "LONG_MIN": math.MinInt64, "WNOHANG": 1, "WUNTRACED": 2, "EXIT_SUCCESS": 0, "EXIT_FAILURE": 1,
	"SIGHUP": 1, "SIGINT": 2, "SIGQUIT": 3, "SIGKILL": 9, "SIGUSR1": 10, "SIGUSR2": 12, "SIGPIPE": 13, "SIGALRM": 14, "SIGTERM": 15, "SIGCHLD": 17,
	"ENOENT": 2, "EPERM": 1, "EINTR": 4, "EAGAIN": 11, "EWOULDBLOCK": 11, "EACCES": 13, "EEXIST": 17, "ECONNREFUSED": 111, "EINPROGRESS": 115,
	"PF_INET": 2, "AF_INET": 2, "AF_INET6": 10, "PF_INET6": 10, "AF_UNIX": 1, "PF_UNIX": 1, "SOCK_STREAM": 1, "SOCK_DGRAM": 2, "SOCK_RAW": 3, "SOL_SOCKET": 1, "SO_REUSEADDR": 2, "SO_ERROR": 4, "SO_BROADCAST": 6, "SO_KEEPALIVE": 9, "SO_RCVTIMEO": 20, "SO_SNDTIMEO": 21,
	"SOMAXCONN": 4096, "IPPROTO_IP": 0, "IPPROTO_ICMP": 1, "IPPROTO_TCP": 6, "IPPROTO_UDP": 17, "IPPROTO_RAW": 255, "IP_HDRINCL": 3, "TCP_NODELAY": 1, "MSG_PEEK": 2, "MSG_DONTWAIT": 64, "MSG_NOSIGNAL": 16384, "SHUT_RD": 0, "SHUT_WR": 1, "SHUT_RDWR": 2,
	"LOCK_SH": 1, "LOCK_EX": 2, "LOCK_NB": 4, "LOCK_UN": 8, "F_GETFD": 1, "F_SETFD": 2, "F_GETFL": 3, "F_SETFL": 4, "FD_CLOEXEC": 1, "O_RDONLY": 0, "O_WRONLY": 1, "O_RDWR": 2, "O_CREAT": 64, "O_EXCL": 128, "O_TRUNC": 512, "O_APPEND": 1024, "O_NONBLOCK": 2048,
	"SEEK_SET": 0, "SEEK_CUR": 1, "SEEK_END": 2,
}

func plConfig(name string) string {
	switch name {
	case "version":
		return "version='5.38.2';"
	case "archname":
		return "archname='x86_64-linux-gnu-thread-multi';"
	case "osname":
		return "osname='linux';"
	}
	for line := range strings.Lines(string(readFile("perlconfig.txt"))) {
		if key, v, ok := strings.Cut(strings.TrimSpace(line), "="); ok && strings.TrimSpace(key) == name {
			return name + "='" + strings.Trim(v, "'") + "';"
		}
	}
	return name + "='UNKNOWN';"
}

// Modules.

func (p *perl) use(n *plNode) {
	if n.op == "no" || n.value == "done" {
		return
	}
	n.value = "done"
	name := n.name
	if p.pack = cmpOr(n.label, p.pack); name == "" {
		return
	}
	var args []any
	for _, item := range n.list {
		args = append(args, p.values(item)...)
	}
	switch name {
	case "strict", "warnings", "utf8", "feature", "vars", "integer", "bytes", "locale", "diagnostics", "open", "bigint", "autodie", "mro", "sigtrap", "less", "sort", "threads", "if", "encoding", "experimental", "subs":
		if name == "bigint" || name == "threads" || name == "integer" && false {
			p.unsupported("use " + name)
		}
		if name == "warnings" {
			p.warn = true
		}
		if name == "vars" {
			for _, v := range args {
				if s := p.str(v); s != "" {
					if len(s) < 2 || strings.IndexByte("$@%", s[0]) < 0 {
						p.p.complain(fmt.Sprintf("'%s' is not a valid variable name at %s line %d.\n", s, p.file, p.line))
						panic(plSyntax{fmt.Sprintf("BEGIN failed--compilation aborted at %s line %d.\n", p.file, p.line), -1})
					}
					p.scope.declare(s, map[byte]func() any{'$': func() any { return p.scalarVar(p.global(s[1:])) }, '@': func() any { return p.arrayVar(p.global(s[1:])) }, '%': func() any { return p.hashVar(p.global(s[1:])) }}[s[0]]())
				}
			}
		}
		return
	case "lib":
		inc := p.arrayVar("INC")
		for i, v := range args {
			inc.items = slices.Insert(inc.items, i, &plScalar{v: v})
		}
		return
	case "constant":
		p.constants(args)
		return
	case "parent", "base":
		isa := p.arrayVar(p.isa(p.pack))
		load := true
		for _, v := range args {
			class := p.str(v)
			if class == "-norequire" {
				load = false
				continue
			}
			if load && !p.knownClass(class) {
				p.require(strings.ReplaceAll(class, "::", "/") + ".pm")
			}
			isa.items = append(isa.items, &plScalar{v: class})
		}
		return
	case "overload":
		table := p.hashVar(p.pack + "::  overload")
		for i := 0; i+1 < len(args); i += 2 {
			p.entry(table, p.str(args[i])).v = args[i+1]
		}
		return
	}
	func() {
		defer func() {
			if died, ok := recover().(*plDie); ok {
				text := "BEGIN failed--compilation aborted"
				if p.line > 0 {
					text += " at " + p.file + " line " + itoa(p.line)
				}
				panic(&plDie{p.str(died.v) + text + ".\n"})
			} else if e := recover(); e != nil {
				panic(e)
			}
		}()
		p.require(strings.ReplaceAll(name, "::", "/") + ".pm")
	}()
	// Functions of a module that is written in Perl.
	if exports := append(p.arrayVar(name+"::EXPORT").items, p.arrayVar(name+"::EXPORT_OK").items...); len(exports) > 0 {
		for _, s := range exports {
			f := strings.TrimPrefix(p.str(s.v), "&")
			if code := p.subs[name+"::"+f]; code != nil && (len(args) == 0 || slices.Contains(args, any(f)) || slices.Contains(args, any("&"+f)) || strings.HasPrefix(p.str(args[0]), ":")) {
				p.subs[p.pack+"::"+f] = code
			}
		}
	}
}

func (p *perl) constants(args []any) {
	if len(args) == 0 {
		return
	}
	set := func(name string, values []any) {
		p.subs[p.pack+"::"+name] = &plCode{name: p.pack + "::" + name, native: func(_ []*plScalar, want bool) []any {
			if !want && len(values) > 1 {
				return values[len(values)-1:]
			}
			return values
		}}
		p.parser.subs[name] = true
	}
	if h, ok := args[0].(*plHash); ok {
		for name, v := range h.vals {
			set(name, []any{v.v})
		}
		return
	}
	set(p.str(args[0]), args[1:])
}

// require loads a file once.
func (p *perl) require(file string) any {
	module := strings.ReplaceAll(strings.TrimSuffix(file, ".pm"), "/", "::")
	inc := p.hashVar("INC")
	if inc.vals[file] != nil {
		return int64(1)
	}
	var dirs []string
	for _, s := range p.arrayVar("INC").items {
		dirs = append(dirs, p.str(s.v))
	}
	if plModules[module] {
		if _, known := plExports[module]; !known && !plQuiet[module] {
			p.unsupported("module " + module)
		}
		p.loaded[module] = true
		if module == "IO::Socket" || module == "IO" {
			for _, name := range []string{"IO::Socket", "IO::Socket::INET", "IO::Handle", "IO::File", "IO::Select", "Socket"} {
				p.loaded[name] = true
			}
		}
		if module == "Config" {
			for name, v := range map[string]string{"version": "5.38.2", "archname": "x86_64-linux-gnu-thread-multi", "osname": "linux", "perlpath": "/usr/bin/perl", "useithreads": "define", "ivsize": "8", "path_sep": ":", "cc": "x86_64-linux-gnu-gcc", "sig_name": "ZERO HUP INT QUIT ILL TRAP ABRT BUS FPE KILL USR1 SEGV USR2 PIPE ALRM TERM STKFLT CHLD CONT STOP TSTP TTIN TTOU URG XCPU XFSZ VTALRM PROF WINCH IO PWR SYS"} {
				p.entry(p.hashVar("Config"), name).v = v
			}
		}
		p.entry(inc, file).v = "/usr/share/perl/5.38/" + file
		return int64(1)
	}
	if strings.HasPrefix(file, "/") || strings.HasPrefix(file, "./") || strings.HasPrefix(file, "../") {
		dirs = []string{""}
	}
	for _, dir := range dirs {
		if slices.Contains(plInc, dir) {
			continue
		}
		name := file
		if dir != "" {
			name = dir + "/" + file
		}
		if _, err := p.c.readFile(p.c.abs(name)); err != nil {
			continue
		}
		p.entry(inc, file).v = name
		p.loaded[module] = true
		scope, pack := p.scope, p.pack
		p.scope, p.pack = &plScope{}, "main"
		v := p.first(p.doFile(name, false))
		p.scope, p.pack = scope, pack
		if !p.truth(v) {
			p.die("%s did not return a true value", file)
		}
		return v
	}
	p.scalarVar("!").v = plErrno(2)
	if dirs[0] == "" {
		p.die("Can't locate %s", file)
	}
	hint := ""
	if strings.HasSuffix(file, ".pm") {
		hint = " (you may need to install the " + module + " module)"
	}
	p.die("Can't locate %s in @INC%s (@INC entries checked: %s)", file, hint, strings.Join(dirs, " "))
	return nil
}

// plQuiet are modules that need no functions of their own here.
var plQuiet = func() map[string]bool {
	quiet := map[string]bool{}
	for name := range strings.FieldsSeq("IO::Socket IO::Socket::INET IO::Handle IO::File IO::Select IO::Pipe IO Exporter FindBin FileHandle English Env Symbol SelectSaver Config Tie::Hash Tie::Array DynaLoader XSLoader AutoLoader File::Spec File::Spec::Functions Benchmark Text::Wrap Text::ParseWords Storable Math::Trig User::pwent Net::hostent Math::BigInt Time::Piece strict warnings utf8 vars lib overload integer bytes feature") {
		quiet[name] = true
	}
	return quiet
}()

// Files.

func (p *perl) handle(name string) *plHandle {
	h := p.handles[name]
	if h == nil {
		p.p.alloc(256)
		h = &plHandle{name: name}
		switch name {
		case "STDOUT":
			h.std = 1
		case "STDERR":
			h.std = 2
		}
		p.handles[name] = h
	}
	return h
}

// handleOf returns the file that an argument names.
func (p *perl) handleOf(n *plNode, create bool) *plHandle {
	switch n.op {
	case "handle", "glob", "bareword":
		return p.handle(n.name)
	case "user":
		if len(n.list) == 0 && p.sub(n.name) == nil {
			return p.handle(n.name)
		}
	case "list":
		if len(n.list) == 1 {
			return p.handleOf(n.list[0], create)
		}
	case "do":
		if len(n.body) == 1 {
			return p.handleOf(n.body[0], create)
		}
	case "\\":
		return p.handleOf(n.list[0], create)
	}
	if create && (n.op == "my" || n.op == "scalar" || n.op == "local" || n.op == "helem" || n.op == "elem") {
		s := p.place(n)
		h, _ := s.v.(*plHandle)
		if h == nil {
			if name, ok := s.v.(string); ok && name != "" {
				return p.handle(name)
			}
			p.p.alloc(256)
			h = &plHandle{name: "$fh"}
			if inner := p.declared(n); inner.op == "scalar" {
				h.name = "$" + inner.name
			}
			s.v = h
		}
		return h
	}
	return p.toHandle(p.scalar(n))
}

func (p *perl) toHandle(v any) *plHandle {
	switch v := v.(type) {
	case *plHandle:
		return v
	case *plScalar:
		return p.toHandle(v.v)
	case *plHash:
		if s := v.vals["  handle"]; s != nil {
			return p.toHandle(s.v)
		}
	case string:
		if v != "" {
			return p.handle(strings.TrimPrefix(strings.TrimPrefix(v, "*"), "main::"))
		}
	}
	p.die("Bad filehandle: %s", p.str(v))
	return nil
}

func (p *perl) source(n *plNode) *plHandle {
	if len(n.list) > 0 {
		return p.handleOf(n.list[0], false)
	}
	return p.handle(n.name)
}

func (h *plHandle) readable() bool {
	return h.fd != nil || h.name == "STDIN" || len(h.buffer) > 0 || h.ended
}

// fill reads more and reports whether there was any.
func (p *perl) fill(h *plHandle) bool {
	if h.ended || h.target != nil {
		return false
	}
	fd := h.fd
	if fd == nil {
		if h.name != "STDIN" {
			p.scalarVar("!").v = plErrno(9)
			return false
		}
		p.p.flush()
		fd = p.p.fd(pyInt(0))
	}
	var data []byte
	if !p.try(func() { data = fd.read(p.p, 65536) }) || len(data) == 0 {
		h.ended = fd.conn != nil || fd.name == "" && h.name != "STDIN"
		return false
	}
	p.p.steps = 64
	p.p.tick()
	p.p.alloc(len(data))
	h.buffer = append(h.buffer, data...)
	return true
}

func (p *perl) readline(h *plHandle) (line string, ok bool) {
	if h.name == "ARGV" && h.fd == nil {
		return p.readArguments()
	}
	defer func() {
		if ok {
			h.line++
			p.last = h
		}
	}()
	separator := p.scalarVar("/").v
	paragraphs := false
	by := p.str(separator)
	if size, isRef := separator.(*plScalar); isRef {
		n := int(p.integer(size.v))
		for len(h.buffer) < n && p.fill(h) {
		}
		n = min(n, len(h.buffer))
		line, h.buffer = string(h.buffer[:n]), h.buffer[n:]
		return line, n > 0
	}
	if separator != nil && by == "" {
		paragraphs, by = true, "\n\n"
		for {
			for len(h.buffer) > 0 && h.buffer[0] == '\n' {
				h.buffer = h.buffer[1:]
			}
			if len(h.buffer) > 0 || !p.fill(h) {
				break
			}
		}
	}
	from := 0
	for {
		if separator != nil {
			if i := strings.Index(string(h.buffer[from:]), by); i >= 0 {
				end := from + i + len(by)
				line, h.buffer = string(h.buffer[:end]), h.buffer[end:]
				for paragraphs && len(h.buffer) > 0 && h.buffer[0] == '\n' {
					h.buffer = h.buffer[1:]
				}
				return line, true
			}
			from = max(0, len(h.buffer)-len(by))
		}
		if len(h.buffer) > maxPyObject {
			p.p.raise("MemoryError", "")
		}
		if !p.fill(h) {
			break
		}
	}
	line, h.buffer = string(h.buffer), nil
	return line, line != ""
}

// readArguments reads the files that are named as arguments, or the input.
func (p *perl) readArguments() (string, bool) {
	argv := p.handle("ARGV")
	for {
		if p.argv == nil {
			files := p.arrayVar("ARGV")
			if len(files.items) == 0 {
				if argv.status == 1 {
					argv.status = 0
					return "", false
				}
				argv.status = 1
				p.scalarVar("ARGV").v = "-"
				p.argv = p.handle("STDIN")
			} else {
				argv.status = 1
				name := p.str(files.items[0].v)
				files.items = files.items[1:]
				p.scalarVar("ARGV").v = name
				if name == "-" {
					p.argv = p.handle("STDIN")
				} else {
					h := &plHandle{name: ""}
					if !p.try(func() { h.fd = p.p.openFile(name, "r") }) {
						if p.integer(p.scalarVar("!").v) == 21 {
							continue // reading a directory gives nothing
						}
						where := " at " + p.file + " line " + itoa(p.line)
						if p.loop && argv.line == 0 {
							where = ""
						}
						if argv.line > 0 {
							where += ", <> line " + strconv.FormatInt(argv.line, 10)
						}
						p.p.flush()
						p.p.complain("Can't open " + name + ": " + p.str(p.scalarVar("!").v) + where + ".\n")
						continue
					}
					p.argv = h
					if p.inPlace != nil {
						p.replacing(name)
					}
				}
			}
		}
		before := p.last
		line, ok := p.readline(p.argv)
		if ok {
			argv.line++
			argv.name = "ARGV"
			p.last = &plHandle{name: "", line: argv.line}
			return line, true
		}
		p.last = before
		p.argv = nil
		p.replaced()
	}
}

// replacing sends the output into the file that is read, for -i.
func (p *perl) replacing(name string) {
	if *p.inPlace != "" {
		if old, err := p.c.readFile(p.c.abs(name)); err == nil {
			p.try(func() { p.p.openFile(name+*p.inPlace, "w").write(p.p, []byte(old)) })
		}
	}
	p.output = &plHandle{name: name, target: &plScalar{v: ""}, status: 1}
}

func (p *perl) replaced() {
	if out := p.output; out != nil && out.target != nil && out.status == 1 {
		p.output = nil
		p.try(func() { p.p.openFile(out.name, "w").write(p.p, []byte(p.str(out.target.v))) })
	}
}

func (p *perl) print(h *plHandle, s string) bool {
	if h == nil {
		if h = p.output; h == nil {
			h = p.handle("STDOUT")
		}
	}
	switch {
	case h.command != nil:
		p.p.alloc(len(s))
		h.buffer = append(h.buffer, s...)
	case h.target != nil:
		text := p.str(h.target.v)
		if len(text)+len(s) > maxPyObject {
			p.p.raise("MemoryError", "")
		}
		p.p.alloc(len(text) + len(s))
		h.target.v = text + s
	case h.std == 1:
		p.p.emit(s)
		if p.truth(p.scalarVar("|").v) {
			p.p.flush()
		}
	case h.std == 2:
		p.p.complain(s)
	case h.fd != nil:
		return p.try(func() { h.fd.write(p.p, []byte(s)) })
	default:
		p.scalarVar("!").v = plErrno(9)
		if p.warn {
			p.warning("print() on " + map[bool]string{true: "closed", false: "unopened"}[h.ended] + " filehandle " + h.name + p.where())
		}
		return false
	}
	return true
}

// open does what the function open does.
func (p *perl) open(h *plHandle, mode string, words []string, target any, plain bool) bool {
	mode, layer, _ := strings.Cut(strings.TrimSpace(mode), ":")
	_ = layer
	mode = strings.TrimSpace(mode)
	name := ""
	if plain { // both in one
		text := mode
		if layer != "" {
			text += ":" + layer
		}
		switch {
		case strings.HasPrefix(text, "|"):
			mode, words = "|-", []string{strings.TrimSpace(text[1:])}
		case strings.HasSuffix(text, "|"):
			mode, words = "-|", []string{strings.TrimSpace(strings.TrimSuffix(text, "|"))}
		default:
			mode = "<"
			for _, m := range []string{"+>>", "+<", "+>", ">>", ">&=", ">&", "<&=", "<&", ">", "<"} {
				if rest, ok := strings.CutPrefix(text, m); ok {
					mode, text = m, strings.TrimSpace(rest)
					break
				}
			}
			words = []string{text}
		}
	}
	if len(words) > 0 {
		name = words[0]
	}
	std, title := h.std, h.name
	p.close(h)
	*h = plHandle{name: title, std: 0}
	attach := func(fd *pyFD) {
		h.fd = fd
		switch title {
		case "STDIN":
			p.p.fds = p.withFD(0, fd)
			h.fd = nil
		case "STDOUT":
			p.p.flush()
			p.p.fds = p.withFD(1, fd)
			h.fd, h.std = nil, 1
		case "STDERR":
			p.p.fds = p.withFD(2, fd)
			h.fd, h.std = nil, 2
		default:
			p.p.addFD(fd)
		}
	}
	switch mode {
	case "<", ">", ">>", "+<", "+>", "+>>":
		if s, ok := target.(*plScalar); ok {
			if mode == "<" {
				h.buffer, h.ended = []byte(p.str(s.v)), true
				return true
			}
			if h.target = s; mode != ">>" {
				s.v = ""
			}
			return true
		}
		if name == "-" {
			if mode == "<" {
				h.name = "STDIN"
			} else {
				h.std = 1
			}
			return true
		}
		if !p.try(func() {
			attach(p.p.openFile(name, map[string]string{"<": "r", ">": "w", ">>": "a", "+<": "r+", "+>": "w+", "+>>": "a+"}[mode]))
		}) {
			h.std = std
			if mode == "<" && p.integer(p.scalarVar("!").v) == 21 {
				h.ended = true // a directory can be opened, but not read
				return true
			}
			return false
		}
		return true
	case ">&", "<&", ">&=", "<&=":
		var other *plHandle
		if v, ok := target.(*plHandle); ok {
			other = v
		} else if number, err := strconv.Atoi(name); err == nil {
			switch {
			case number < 3:
				other = p.handle([]string{"STDIN", "STDOUT", "STDERR"}[number])
			case p.p.fds[number] != nil:
				other = &plHandle{fd: p.p.fds[number]}
			default:
				p.scalarVar("!").v = plErrno(9)
				return false
			}
		} else {
			other = p.handle(strings.TrimPrefix(name, "*"))
		}
		switch {
		case other == h:
			h.std = std
		case other.fd != nil:
			attach(other.fd)
		case other.std > 0:
			p.p.flush()
			fd := p.p.fds[other.std]
			if fd == nil {
				fd = &pyFD{out: map[int]io.Writer{1: p.c.out, 2: p.c.err}[other.std]}
			}
			attach(fd)
		case other.name == "STDIN":
			attach(p.p.fd(pyInt(0)))
		default:
			p.scalarVar("!").v = plErrno(9)
			return false
		}
		return true
	case "-|":
		if len(words) == 1 && words[0] == "-" {
			p.unsupported("forking open")
		}
		var out strings.Builder
		status, ok := p.run(words, &out)
		h.buffer, h.ended, h.status = []byte(out.String()), true, status
		p.scalarVar("?").v = int64(0)
		return ok
	case "|-":
		if len(words) == 1 && words[0] == "-" {
			p.unsupported("forking open")
		}
		h.command = words
		return true
	}
	p.die("Unknown open() mode '%s'", mode)
	return false
}

func (p *perl) withFD(n int, fd *pyFD) map[int]*pyFD {
	if p.p.fds == nil {
		p.p.fds = map[int]*pyFD{}
	}
	p.p.fds[n] = fd
	return p.p.fds
}

func (p *perl) finish(h *plHandle) {
	words := h.command
	h.command = nil
	p.p.flush()
	status := 0
	if !p.try(func() {
		status = p.p.runWith(p.words(words), nil, nil, cmpOr(string(h.buffer), "\x00"), p.environment())
	}) {
		status = 255
	}
	h.buffer = nil
	h.status = status << 8
}

func (p *perl) close(h *plHandle) bool {
	if h.name == "ARGV" {
		h.line = 0
		return true
	}
	if h.command != nil {
		p.finish(h)
		p.scalarVar("?").v = int64(h.status)
		return h.status == 0
	}
	if h.fd == nil && h.std == 0 && !h.ended && h.target == nil && h.name != "STDIN" {
		p.scalarVar("!").v = plErrno(9)
		return false
	}
	if h.std == 1 {
		p.p.flush()
	}
	if h.status != 0 {
		p.scalarVar("?").v = int64(h.status)
	}
	if h.socket != nil {
		p.try(func() { p.p.call(h.socket.attrs["close"], nil, nil) })
	} else if h.fd != nil {
		shared := 0
		for n, fd := range p.p.fds {
			if fd == h.fd {
				if shared++; n > 2 {
					delete(p.p.fds, n)
				}
			}
		}
		if shared <= 1 && !p.p.fork.replaying() {
			h.fd.close()
		}
	}
	ok := h.status == 0
	h.fd, h.socket, h.std, h.target, h.ended, h.buffer, h.line, h.status = nil, nil, 0, nil, false, nil, 0, 0
	return ok
}

func (p *perl) eof(h *plHandle) bool {
	if h.name == "ARGV" && h.fd == nil {
		if h = p.argv; h == nil {
			return len(p.arrayVar("ARGV").items) == 0
		}
	}
	return len(h.buffer) == 0 && !p.fill(h)
}

// Other programs.

// words returns what to run for one string or a list.
func (p *perl) words(words []string) []string {
	if len(words) != 1 {
		return words
	}
	if strings.ContainsAny(words[0], "$&*(){}[]'\";\\|?<>~`\n") || plAssigned(words[0]) {
		return []string{"sh", "-c", words[0]}
	}
	return strings.Fields(words[0])
}

func plAssigned(s string) bool {
	word, _, _ := strings.Cut(strings.TrimSpace(s), " ")
	return strings.Contains(word, "=")
}

func (p *perl) run(words []string, out io.Writer) (status int, ok bool) {
	p.p.flush()
	program := p.words(words)
	if len(program) == 0 {
		return 0, true
	}
	ok = p.try(func() { status = p.p.runWith(program, out, nil, "", p.environment()) << 8 })
	p.p.steps = 64
	p.p.tick()
	if !ok {
		status = -1
		if p.warn {
			p.warning("Can't exec \"" + program[0] + "\": " + p.str(p.scalarVar("!").v) + p.where())
		}
	}
	p.scalarVar("?").v = int64(status)
	return status, ok
}

func (p *perl) capture(command string) string {
	var out strings.Builder
	p.run([]string{command}, &limitedWriter{&out, maxPyObject})
	p.p.alloc(out.Len())
	return out.String()
}

func (p *perl) exec(n *plNode) plFlow { return p.execute(n) }

func (p *perl) replaceProcess(words []string) {
	p.p.flush()
	program := p.words(words)
	if len(program) == 0 {
		return
	}
	status := 0
	if !p.try(func() { status = p.p.runWith(program, nil, nil, "", p.environment()) }) {
		if p.warn {
			p.warning("Can't exec \"" + program[0] + "\": " + p.str(p.scalarVar("!").v) + p.where())
		}
		return
	}
	p.ends = nil
	panic(pyExit{status})
}

func (p *perl) warning(text string) {
	if s := p.hashVar("SIG").vals["__WARN__"]; s != nil {
		if code, ok := s.v.(*plCode); ok {
			p.callSub(code, []*plScalar{{v: text}}, false)
			return
		}
	}
	p.p.flush()
	p.p.complain(text)
}

func (p *perl) glob(pattern string) []any {
	var names []any
	for word := range strings.FieldsSeq(pattern) {
		found := p.c.glob(word)
		if len(found) == 0 && !strings.ContainsAny(word, "*?[") {
			found = []string{word}
		}
		for _, name := range found {
			names = append(names, name)
		}
	}
	return names
}

func (p *perl) fileTest(n *plNode) any {
	if n.list[0].op == "handle" {
		h := p.handle(n.list[0].name)
		if n.name == "t" {
			switch h.name {
			case "STDIN":
				return plBool(p.p.fds[0] == nil && p.c.fromTTY(p.c.in))
			case "STDOUT":
				return plBool(p.p.fds[1] == nil && p.c.toTTY(p.c.out))
			case "STDERR":
				return plBool(p.p.fds[2] == nil && p.c.toTTY(p.c.err))
			}
		}
		return ""
	}
	var v any = p.tested
	if n.list[0].name != "_" || n.list[0].op == "scalar" {
		v = p.scalar(n.list[0])
	}
	if h, ok := v.(*plHandle); ok {
		if h.fd == nil || h.fd.name == "" {
			return plBool(n.name == "S" && h.socket != nil || n.name == "p" && h.command != nil)
		}
		v = h.fd.name
	}
	name := p.str(v)
	p.tested = name
	info, err := p.c.fs.Stat(p.c.cred(), p.c.abs(name), n.name != "l")
	if name == "" || err != nil {
		number := 2
		if err != nil {
			number = errnos[err.Error()].number
		}
		p.scalarVar("!").v = plErrno(number)
		return nil
	}
	age := func(t time.Time) any { return float64(time.Since(t).Seconds()) / 86400 }
	allowed := func(bit int) any {
		return plBool(p.c.fs.Allowed(p.c.cred(), p.c.abs(name), uint16(bit)))
	}
	switch n.name {
	case "e":
		return int64(1)
	case "f":
		return plBool(info.Kind == vfs.File)
	case "d":
		return plBool(info.Kind == vfs.Dir)
	case "l":
		return plBool(info.Kind == vfs.Symlink)
	case "s":
		if info.Size == 0 {
			return ""
		}
		return info.Size
	case "z":
		return plBool(info.Size == 0)
	case "r", "R":
		return allowed(4)
	case "w", "W":
		return allowed(2)
	case "x", "X":
		return allowed(1)
	case "o", "O":
		return plBool(info.UID == p.c.user.UID)
	case "u":
		return plBool(info.Perm&0o4000 != 0)
	case "g":
		return plBool(info.Perm&0o2000 != 0)
	case "k":
		return plBool(info.Perm&0o1000 != 0)
	case "M", "C":
		return age(info.ModTime)
	case "A":
		return age(info.ModTime)
	case "T", "B":
		text, _ := p.c.readFile(p.c.abs(name))
		return plBool(strings.Contains(text[:min(len(text), 512)], "\x00") == (n.name == "B"))
	}
	return ""
}

// Regular expressions.

func (p *perl) compile(re *plPattern) *plRegex {
	return p.expression(p.patternText(re), re.flags)
}

func (p *perl) patternText(re *plPattern) any { return p.scalar(re.text) }

func (p *perl) expression(text any, flags string) *plRegex {
	kept := ""
	for _, f := range "msixn" {
		if strings.ContainsRune(flags, f) {
			kept += string(f)
		}
	}
	if r, ok := text.(*plRegex); ok && kept == "" {
		return r
	}
	src := p.str(text)
	key := kept + "/" + src
	if r := p.regexps[key]; r != nil {
		return r
	}
	e, problem := btCompile(src, kept)
	if problem != "" {
		p.die("%s", problem)
	}
	if len(p.regexps) > 500 {
		clear(p.regexps)
	}
	p.p.alloc(len(src) * 16)
	r := &plRegex{text: "(?^" + kept + ":" + src + ")", re: e}
	p.regexps[key] = r
	return r
}

// step counts the work of matching.
func (p *perl) step() {
	p.p.tick()
}

func (p *perl) find(re *btExpr, s string, from int) []int {
	if from > len(s) {
		return nil
	}
	return re.match(s, from, p.step)
}

func (p *perl) found(re *btExpr, s string, at []int) {
	p.subject, p.matched, p.names = s, at, re.names
	starts, ends := &plArray{}, &plArray{}
	for i := 0; i < len(at); i += 2 {
		if at[i] < 0 {
			starts.items, ends.items = append(starts.items, &plScalar{}), append(ends.items, &plScalar{})
			continue
		}
		starts.items, ends.items = append(starts.items, &plScalar{v: int64(at[i])}), append(ends.items, &plScalar{v: int64(at[i+1])})
	}
	p.arrays["-"], p.arrays["+"] = starts, ends
}

func (p *perl) matchTarget(n *plNode) *plScalar {
	if len(n.list) > 0 {
		return p.place(n.list[0])
	}
	return p.place(&plNode{op: "scalar", name: "_", line: n.line})
}

func (p *perl) match(n *plNode, want bool) []any {
	target := p.matchTarget(n)
	re := p.compile(n.re).re
	s := p.str(target.v)
	if !strings.Contains(n.re.flags, "g") {
		at := p.find(re, s, 0)
		if at == nil {
			if want {
				return nil
			}
			return []any{""}
		}
		p.found(re, s, at)
		if !want || re.groups == 1 {
			return []any{int64(1)}
		}
		var groups []any
		for i := 1; i < re.groups; i++ {
			groups = append(groups, p.group(i))
		}
		return groups
	}
	from := max(0, target.pos-1)
	if !want {
		at := p.find(re, s, from)
		if at != nil && at[0] == at[1] && at[1] == from && target.pos > 0 && n.value == at[1] {
			at = p.find(re, s, from+1)
		}
		if at == nil {
			if !strings.Contains(n.re.flags, "c") {
				target.pos = 0
			}
			n.value = nil
			return []any{""}
		}
		p.found(re, s, at)
		target.pos = at[1] + 1
		if n.value = nil; at[0] == at[1] {
			n.value = at[1]
		}
		return []any{int64(1)}
	}
	var out []any
	empty := -1
	for {
		p.p.tick()
		at := p.find(re, s, from)
		if at != nil && at[0] == at[1] && at[1] == empty {
			at = p.find(re, s, from+1)
		}
		if at == nil {
			break
		}
		p.found(re, s, at)
		p.p.alloc(64)
		if re.groups == 1 {
			out = append(out, p.group(0))
		}
		for i := 1; i < re.groups; i++ {
			out = append(out, p.group(i))
		}
		if from = at[1]; at[0] == at[1] {
			empty = at[1]
		}
	}
	target.pos = 0
	return out
}

func (p *perl) substitute(n *plNode) any {
	target := p.matchTarget(n)
	re := p.compile(n.re).re
	s := p.str(target.v)
	var b strings.Builder
	count, from, copied, empty := int64(0), 0, 0, -1
	for {
		p.p.tick()
		at := p.find(re, s, from)
		if at != nil && at[0] == at[1] && at[1] == empty {
			at = p.find(re, s, from+1)
		}
		if at == nil {
			break
		}
		p.found(re, s, at)
		count++
		b.WriteString(s[copied:at[0]])
		b.WriteString(p.str(p.scalar(n.re.with)))
		if b.Len() > maxPyObject {
			p.p.raise("MemoryError", "")
		}
		copied, from, empty = at[1], at[1], at[1]
		if !strings.Contains(n.re.flags, "g") {
			break
		}
	}
	b.WriteString(s[copied:])
	if strings.Contains(n.re.flags, "r") {
		return b.String()
	}
	if count == 0 {
		return ""
	}
	p.p.alloc(b.Len())
	target.v, target.pos = b.String(), 0
	if len(n.list) > 0 && (n.list[0].op == "elem" || n.list[0].op == "helem" || n.list[0].op == "call") {
		p.store(n.list[0], target.v)
	}
	return count
}

func (p *perl) translate(n *plNode) any {
	target := p.matchTarget(n)
	sets := n.value.([2]string)
	from, to := []rune(sets[0]), []rune(sets[1])
	complement, remove, squeeze := strings.Contains(n.name, "c"), strings.Contains(n.name, "d"), strings.Contains(n.name, "s")
	if len(to) == 0 && !remove {
		to = from
		if complement {
			to = nil
		}
	}
	s := p.str(target.v)
	var b strings.Builder
	count := int64(0)
	last := rune(-1)
	for i := range len(s) {
		c := rune(s[i])
		at := slices.Index(from, c)
		if complement {
			if at >= 0 {
				at = -1
			} else {
				at = len(from) + 1<<20
			}
		}
		if at < 0 {
			b.WriteByte(byte(c))
			last = -1
			continue
		}
		count++
		out := c
		switch {
		case at < len(to):
			out = to[at]
		case remove:
			continue
		case len(to) > 0:
			out = to[len(to)-1]
		}
		if squeeze && out == last {
			continue
		}
		last = out
		if out < 256 {
			b.WriteByte(byte(out))
		} else {
			b.WriteRune(out)
		}
	}
	if strings.Contains(n.name, "r") {
		return b.String()
	}
	if b.String() != s {
		target.v = b.String()
	}
	return count
}

func (p *perl) split(n *plNode) []any {
	limit := int64(0)
	s := p.scalarVar("_").v
	if len(n.list) > 1 {
		s = p.scalar(n.list[1])
	}
	if len(n.list) > 2 {
		limit = p.integer(p.scalar(n.list[2]))
	}
	text := p.str(s)
	var re *btExpr
	words := len(n.list) == 0
	if !words {
		switch by := n.list[0]; by.op {
		case "match":
			re = p.compile(by.re).re
			if by.re.text.value == "^" {
				re = p.expression("^", "m").re
			}
		default:
			v := p.scalar(by)
			if v == " " {
				words = true
			} else {
				re = p.expression(v, "").re
			}
		}
	}
	if words {
		text = strings.TrimLeft(text, " \t\n\r\f\v")
		re = p.expression(`\s+`, "").re
	}
	if text == "" {
		return nil
	}
	var out []any
	from, start := 0, 0
	for limit <= 0 || int64(len(out)) < limit-1 {
		p.p.tick()
		at := p.find(re, text, from)
		if at != nil && at[1] == at[0] {
			if at[0] == start || at[0] == 0 {
				at = p.find(re, text, max(from, start)+1)
				if at != nil && at[0] < start {
					at = nil
				}
			}
			if at != nil && at[0] >= len(text) {
				at = nil
			}
		}
		if at == nil {
			break
		}
		p.p.alloc(64)
		if !(at[0] == 0 && at[1] == 0) {
			out = append(out, text[start:at[0]])
			for i := 1; i < re.groups; i++ {
				if at[2*i] < 0 {
					out = append(out, nil)
				} else {
					out = append(out, text[at[2*i]:at[2*i+1]])
				}
			}
		}
		start, from = at[1], at[1]
	}
	out = append(out, text[start:])
	if limit == 0 {
		for len(out) > 0 && (out[len(out)-1] == nil || out[len(out)-1] == "") {
			out = out[:len(out)-1]
		}
	}
	return out
}

// Text.

func (p *perl) sprintf(args []any) string {
	if len(args) == 0 {
		return ""
	}
	format := p.str(args[0])
	all := args[1:]
	args = all
	next := func() any {
		if len(args) == 0 {
			return nil
		}
		v := args[0]
		args = args[1:]
		return v
	}
	var b strings.Builder
	for i := 0; i < len(format); i++ {
		if format[i] != '%' {
			b.WriteByte(format[i])
			continue
		}
		start := i
		i++
		flags := ""
		if end := i; end < len(format) {
			for end < len(format) && format[end] >= '0' && format[end] <= '9' {
				end++
			}
			if end > i && end < len(format) && format[end] == '$' {
				if at, _ := strconv.Atoi(format[i:end]); at > 0 && at <= len(all) {
					args = append([]any{all[at-1]}, args...)
				}
				i = end + 1
			}
		}
		for i < len(format) && strings.IndexByte("-+ 0#", format[i]) >= 0 {
			flags += format[i : i+1]
			i++
		}
		vector := false
		if i < len(format) && format[i] == 'v' {
			vector = true
			i++
		}
		size := func() (int, bool) {
			if i < len(format) && format[i] == '*' {
				i++
				return int(max(-10000, min(10000, p.integer(next())))), true
			}
			from := i
			for i < len(format) && format[i] >= '0' && format[i] <= '9' {
				i++
			}
			n, err := strconv.Atoi(format[from:i])
			return min(n, 10000), err == nil
		}
		width, wide := size()
		if width < 0 {
			flags += "-"
			width = -width
		}
		precision, precise := 0, false
		if i < len(format) && format[i] == '.' {
			i++
			precision, _ = size()
			precise = precision >= 0
		}
		for i < len(format) && strings.IndexByte("hlqLVzt", format[i]) >= 0 {
			i++
		}
		if i >= len(format) {
			b.WriteString(format[start:])
			break
		}
		spec := "%" + flags
		if wide {
			spec += itoa(width)
		}
		if precise {
			spec += "." + itoa(precision)
		}
		switch verb := format[i]; verb {
		case '%':
			b.WriteByte('%')
		case 'c':
			b.WriteString(plPad(plChar(p.integer(next())), flags, width))
		case 's':
			s := p.str(next())
			if precise && precision < len(s) {
				s = s[:precision]
			}
			b.WriteString(plPad(s, flags, width))
		case 'd', 'i', 'u', 'D', 'U':
			v := next()
			if vector {
				var parts []string
				for _, c := range []byte(p.str(v)) {
					parts = append(parts, itoa(int(c)))
				}
				b.WriteString(plPad(strings.Join(parts, "."), flags, width))
				break
			}
			if f, ok := p.num(v).(float64); ok && (math.IsInf(f, 0) || f != f) {
				b.WriteString(plPad(plFloat(f), strings.ReplaceAll(flags, "0", ""), width))
				break
			}
			if verb == 'u' || verb == 'U' {
				fmt.Fprintf(&b, spec+"d", p.bits(v))
				break
			}
			fmt.Fprintf(&b, spec+"d", p.integer(v))
		case 'x', 'X', 'o', 'b', 'B':
			u := p.bits(next())
			if u == 0 {
				spec = strings.Replace(spec, "#", "", 1)
			}
			if verb == 'B' {
				verb = 'b'
			}
			fmt.Fprintf(&b, spec+string(verb), u)
		case 'e', 'E', 'f', 'F', 'g', 'G':
			f := p.float(next())
			if math.IsInf(f, 0) || f != f {
				b.WriteString(plPad(plFloat(f), strings.ReplaceAll(flags, "0", ""), width))
				break
			}
			if (verb == 'g' || verb == 'G') && !precise {
				spec += ".6"
			}
			fmt.Fprintf(&b, spec+string(verb), f)
		default:
			b.WriteString(format[start : i+1])
		}
		if b.Len() > maxPyObject {
			p.p.raise("MemoryError", "")
		}
	}
	p.p.alloc(b.Len())
	return b.String()
}

func plPad(s, flags string, width int) string {
	n := width - len(s)
	if n <= 0 {
		return s
	}
	switch {
	case strings.Contains(flags, "-"):
		return s + strings.Repeat(" ", n)
	case strings.Contains(flags, "0"):
		return strings.Repeat("0", n) + s
	}
	return strings.Repeat(" ", n) + s
}

func plChar(i int64) string {
	if i >= 0 && i < 256 {
		return string([]byte{byte(i)})
	}
	return string(rune(i))
}

func (p *perl) substr(s string, args []any) (from, to int, ok bool) {
	at := p.integer(args[0])
	size := int64(len(s))
	if at < 0 {
		if at += size; at < 0 {
			at = 0
		}
	}
	if at > size {
		return 0, 0, false
	}
	end := size
	if len(args) > 1 && args[1] != nil {
		if n := p.integer(args[1]); n < 0 {
			end = max(at, size+n)
		} else if n < size-at {
			end = at + n
		}
	}
	return int(at), int(end), true
}

func (p *perl) assignSubstr(n *plNode, v string) {
	var args []any
	for _, item := range n.list[1:] {
		args = append(args, p.scalar(item))
	}
	target := p.place(n.list[0])
	s := p.str(target.v)
	from, to, ok := p.substr(s, args)
	if !ok {
		p.die("substr outside of string")
	}
	p.p.alloc(len(s) + len(v))
	target.v = s[:from] + v + s[to:]
}

var plSizes = map[byte]int{'c': 1, 'C': 1, 'n': 2, 'v': 2, 's': 2, 'S': 2, 'N': 4, 'V': 4, 'l': 4, 'L': 4, 'i': 4, 'I': 4, 'q': 8, 'Q': 8, 'j': 8, 'J': 8}

func plOrder(c byte, big bool) binary.ByteOrder {
	if c == 'n' || c == 'N' || big {
		return binary.BigEndian
	}
	return binary.LittleEndian
}

type plField struct {
	c     byte
	big   bool
	count int // -1 for *
	given bool
	sum   int
}

func (p *perl) template(s string) []plField {
	var fields []plField
	for i := 0; i < len(s); {
		f := plField{count: 1}
		if s[i] == ' ' || s[i] == '\n' || s[i] == '\t' {
			i++
			continue
		}
		if s[i] == '%' {
			i++
			from := i
			for i < len(s) && s[i] >= '0' && s[i] <= '9' {
				i++
			}
			f.sum, _ = strconv.Atoi(cmpOr(s[from:i], "16"))
			if i >= len(s) {
				break
			}
		}
		f.c = s[i]
		if strings.IndexByte("aAZbBhHcCnNvVsSlLiIqQjJxXUwfd", f.c) < 0 {
			p.unsupported("pack " + s)
		}
		i++
		for i < len(s) && strings.IndexByte("<>!", s[i]) >= 0 {
			f.big = f.big || s[i] == '>'
			i++
		}
		if i < len(s) && s[i] == '*' {
			f.count, f.given = -1, true
			i++
		} else {
			from := i
			if i < len(s) && s[i] == '[' {
				i++
				from++
			}
			for i < len(s) && s[i] >= '0' && s[i] <= '9' {
				i++
			}
			if i > from {
				f.count, _ = strconv.Atoi(s[from:i])
				f.count, f.given = min(f.count, maxPyObject), true
			}
			if i < len(s) && s[i] == ']' {
				i++
			}
		}
		if i < len(s) && s[i] == '/' {
			p.unsupported("pack " + s)
		}
		fields = append(fields, f)
	}
	return fields
}

func (p *perl) packed(args []any) string {
	var out []byte
	if len(args) == 0 {
		return ""
	}
	fields := p.template(p.str(args[0]))
	args = args[1:]
	next := func() any {
		if len(args) == 0 {
			return nil
		}
		v := args[0]
		args = args[1:]
		return v
	}
	for _, f := range fields {
		p.p.alloc(max(f.count, 1))
		switch f.c {
		case 'a', 'A', 'Z':
			s := p.str(next())
			n := f.count
			if n < 0 {
				if n = len(s); f.c == 'Z' {
					n++
				}
			}
			fill := byte(0)
			if f.c == 'A' {
				fill = ' '
			}
			if len(s) > n {
				s = s[:n]
				if f.c == 'Z' && n > 0 {
					s = s[:n-1]
				}
			}
			out = append(out, s...)
			for range n - len(s) {
				out = append(out, fill)
			}
		case 'H', 'h', 'b', 'B':
			s := p.str(next())
			if f.count >= 0 && f.count < len(s) {
				s = s[:f.count]
			}
			per, base := 2, 16
			if f.c|32 == 'b' {
				per, base = 8, 2
			}
			for len(s) > 0 {
				part := s[:min(per, len(s))]
				s = s[len(part):]
				part += strings.Repeat("0", per-len(part))
				if f.c == 'h' || f.c == 'b' {
					r := []byte(part)
					slices.Reverse(r)
					part = string(r)
				}
				v, _ := strconv.ParseUint(part, base, 8)
				out = append(out, byte(v))
			}
		case 'x':
			out = append(out, make([]byte, max(f.count, 0))...)
		case 'X':
			out = out[:max(0, len(out)-max(f.count, 0))]
		default:
			n := f.count
			if n < 0 {
				n = len(args)
			}
			for range n {
				v := next()
				switch f.c {
				case 'U':
					out = append(out, string(rune(p.integer(v)))...)
				case 'w':
					u := p.bits(v)
					part := []byte{byte(u & 127)}
					for u >>= 7; u > 0; u >>= 7 {
						part = append([]byte{byte(u&127) | 128}, part...)
					}
					out = append(out, part...)
				case 'f':
					out = binary.LittleEndian.AppendUint32(out, math.Float32bits(float32(p.float(v))))
				case 'd':
					out = binary.LittleEndian.AppendUint64(out, math.Float64bits(p.float(v)))
				default:
					size := plSizes[f.c]
					var b [8]byte
					if plOrder(f.c, f.big) == binary.BigEndian {
						binary.BigEndian.PutUint64(b[:], p.bits(v))
						out = append(out, b[8-size:]...)
					} else {
						binary.LittleEndian.PutUint64(b[:], p.bits(v))
						out = append(out, b[:size]...)
					}
				}
			}
		}
		if len(out) > maxPyObject {
			p.p.raise("MemoryError", "")
		}
	}
	return string(out)
}

func (p *perl) unpack(template, s string) []any {
	var out []any
	at := 0
	for _, f := range p.template(template) {
		first := len(out)
		switch f.c {
		case 'a', 'A', 'Z':
			n := len(s) - at
			if f.count >= 0 {
				n = min(n, f.count)
			}
			text := s[at : at+n]
			at += n
			switch f.c {
			case 'A':
				text = strings.TrimRight(text, " \x00\n\t\r")
			case 'Z':
				before, _, found := strings.Cut(text, "\x00")
				if f.count < 0 && found {
					at -= n - len(before) - 1
				}
				text = before
			}
			out = append(out, text)
		case 'H', 'h', 'b', 'B':
			per := 2
			if f.c|32 == 'b' {
				per = 8
			}
			digits := f.count
			if digits < 0 || digits > (len(s)-at)*per {
				digits = (len(s) - at) * per
			}
			var b strings.Builder
			for b.Len() < digits {
				part := fmt.Sprintf(map[int]string{2: "%02x", 8: "%08b"}[per], s[at])
				at++
				if f.c == 'h' || f.c == 'b' {
					r := []byte(part)
					slices.Reverse(r)
					part = string(r)
				}
				b.WriteString(part)
			}
			p.p.alloc(b.Len())
			out = append(out, b.String()[:digits])
		case 'x':
			at = min(len(s), at+max(f.count, 0))
		case 'X':
			at = max(0, at-max(f.count, 0))
		case 'U', 'w', 'f', 'd':
			p.unsupported("unpack " + template)
		default:
			size := plSizes[f.c]
			for n := f.count; n != 0 && at+size <= len(s); n-- {
				p.p.alloc(32)
				var u uint64
				for i := range size {
					if plOrder(f.c, f.big) == binary.BigEndian {
						u = u<<8 | uint64(s[at+i])
					} else {
						u |= uint64(s[at+i]) << (8 * i)
					}
				}
				at += size
				if strings.IndexByte("cslijq", f.c) >= 0 {
					shift := 64 - 8*size
					out = append(out, int64(u<<shift)>>shift)
				} else {
					out = append(out, p.unsigned(u))
				}
			}
		}
		if f.sum > 0 {
			total := uint64(0)
			for _, v := range out[first:] {
				if f.c == 'b' || f.c == 'B' {
					total += uint64(strings.Count(p.str(v), "1"))
				} else {
					total += p.bits(v)
				}
			}
			if f.sum < 64 {
				total &= 1<<f.sum - 1
			}
			out = append(out[:first], p.unsigned(total))
		}
	}
	return out
}

func (p *perl) clock(v any) time.Time {
	if v == nil {
		return time.Now()
	}
	return time.Unix(p.integer(v), 0)
}

func plTimeFields(t time.Time) []any {
	var out []any
	for _, n := range []int{t.Second(), t.Minute(), t.Hour(), t.Day(), int(t.Month()) - 1, t.Year() - 1900, int(t.Weekday()), t.YearDay() - 1, 0} {
		out = append(out, int64(n))
	}
	return out
}

// python returns what a function of the other interpreter returned.
func (p *perl) native(v any) any {
	switch v := plain(v).(type) {
	case *big.Int:
		return v.Int64()
	case pyBytes:
		return string(v)
	case string, float64, nil:
		return v
	case bool:
		return plBool(v)
	}
	p.unsupported("value")
	return nil
}

func (p *perl) reversed(s string) string {
	b := []byte(s)
	slices.Reverse(b)
	return string(b)
}

// Functions.

func (p *perl) builtin(n *plNode, want bool) []any {
	one := func(v any) []any { return []any{v} }
	yes := func(b bool) []any { return []any{plBool(b)} }
	saved := make([]any, 4)
	var known [4]bool
	arg := func(i int) any {
		if i < len(n.list) && !known[i] {
			saved[i], known[i] = p.scalar(n.list[i]), true
		}
		return saved[i]
	}
	subject := func() any {
		if len(n.list) == 0 {
			return p.place(&plNode{op: "scalar", name: "_"}).v
		}
		return arg(0)
	}
	list := func(from int) []any {
		var all []any
		for _, item := range n.list[min(from, len(n.list)):] {
			all = append(all, p.values(item)...)
		}
		return all
	}
	str := func(i int) string { return p.str(arg(i)) }
	texts := func() []string {
		values := list(0)
		if len(n.list) == 0 {
			values = []any{p.scalarVar("_").v}
		}
		out := make([]string, len(values))
		for i, v := range values {
			out[i] = p.str(v)
		}
		return out
	}
	each := func(f func(name string) bool) []any { // counts what worked
		count := int64(0)
		for _, name := range texts() {
			if f(name) {
				count++
			}
		}
		return one(count)
	}
	osCall := func(name string, args ...any) bool { _, ok := p.os(name, args...); return ok }
	output := func() *plHandle {
		if len(n.body) == 0 {
			return nil
		}
		return p.handleOf(n.body[0], false)
	}

	switch n.name {
	case "print", "say":
		values := list(0)
		if len(n.list) == 0 {
			values = one(p.place(&plNode{op: "scalar", name: "_"}).v)
		}
		text := p.join(p.str(p.scalarVar(",").v), values)
		if n.name == "say" {
			text += "\n"
		}
		return yes(p.print(output(), text+p.str(p.scalarVar("\\").v)))
	case "printf":
		return yes(p.print(output(), p.sprintf(list(0))))
	case "sprintf":
		return one(p.sprintf(list(0)))
	case "die":
		p.line = n.line
		values := list(0)
		if len(values) == 1 && plRefType(values[0]) != "" {
			panic(&plDie{values[0]})
		}
		text := p.join("", values)
		if text == "" {
			text = "Died"
			if before, ok := p.scalarVar("@").v.(string); ok && before != "" {
				text = before + "\t...propagated"
			}
		}
		if !strings.HasSuffix(text, "\n") {
			text += p.where()
		}
		if s := p.hashVar("SIG").vals["__DIE__"]; s != nil {
			if code, ok := s.v.(*plCode); ok {
				s.v = nil
				p.callSub(code, []*plScalar{{v: text}}, false)
				s.v = code
			}
		}
		panic(&plDie{text})
	case "warn":
		p.line = n.line
		text := p.join("", list(0))
		if text == "" {
			text = "Warning: something's wrong"
		}
		if !strings.HasSuffix(text, "\n") {
			text += p.where()
		}
		p.warning(text)
		return one(int64(1))
	case "exit":
		status := 0
		if len(n.list) > 0 {
			status = int(p.integer(arg(0))) & 255
		}
		panic(pyExit{status})

	// Text.
	case "length":
		v := subject()
		if v == nil {
			return one(nil)
		}
		return one(int64(len(p.str(v))))
	case "uc":
		return one(strings.ToUpper(p.str(subject())))
	case "lc", "fc":
		return one(strings.ToLower(p.str(subject())))
	case "ucfirst":
		return one(plCase("u", p.str(subject())))
	case "lcfirst":
		return one(plCase("l", p.str(subject())))
	case "quotemeta":
		return one(plQuoteMeta(p.str(subject())))
	case "chr":
		return one(plChar(p.integer(subject())))
	case "ord":
		s := p.str(subject())
		if s == "" {
			return one(int64(0))
		}
		return one(int64(s[0]))
	case "index", "rindex":
		s, sub := str(0), str(1)
		if n.name == "index" {
			from := int(max(0, min(int64(len(s)), p.integer(arg(2)))))
			at := strings.Index(s[from:], sub)
			if at >= 0 {
				at += from
			}
			return one(int64(at))
		}
		if len(n.list) > 2 {
			s = s[:max(0, min(int64(len(s)), p.integer(arg(2))+int64(len(sub))))]
		}
		return one(int64(strings.LastIndex(s, sub)))
	case "substr":
		var args []any
		for i := 1; i < min(3, len(n.list)); i++ {
			args = append(args, p.scalar(n.list[i]))
		}
		s := p.str(p.scalar(n.list[0]))
		from, to, ok := p.substr(s, args)
		if !ok {
			return one(nil)
		}
		if len(n.list) > 3 {
			p.assignSubstr(&plNode{list: n.list[:3]}, p.str(p.scalar(n.list[3])))
		}
		return one(s[from:to])
	case "join":
		values := list(0)
		if len(values) == 0 {
			return one("")
		}
		return one(p.join(p.str(values[0]), values[1:]))
	case "split":
		parts := p.split(n)
		if !want {
			return one(int64(len(parts)))
		}
		return parts
	case "reverse":
		values := list(0)
		if want {
			slices.Reverse(values)
			return values
		}
		if len(n.list) == 0 {
			values = one(p.scalarVar("_").v)
		}
		return one(p.reversed(p.join("", values)))
	case "chomp", "chop":
		items := []*plScalar{}
		if len(n.list) == 0 {
			items = append(items, p.place(&plNode{op: "scalar", name: "_"}))
		}
		for _, item := range n.list {
			if item.op == "=" {
				p.values(item)
				item = p.declared(item.list[0])
			}
			items = append(items, p.aliases(item)...)
		}
		removed := int64(0)
		for _, s := range items {
			text := p.str(s.v)
			if n.name == "chop" {
				if text != "" {
					s.v = text[:len(text)-1]
				}
				continue
			}
			by := p.str(p.scalarVar("/").v)
			if by != "" && strings.HasSuffix(text, by) {
				s.v = strings.TrimSuffix(text, by)
				removed += int64(len(by))
			}
		}
		return one(removed)
	case "pack":
		return one(p.packed(list(0)))
	case "unpack":
		s := p.scalarVar("_").v
		if len(n.list) > 1 {
			s = arg(1)
		}
		v := p.unpack(str(0), p.str(s))
		if !want && len(v) > 1 {
			return v[:1]
		}
		return v
	case "vec":
		s, at, bits := str(0), p.integer(arg(1)), p.integer(arg(2))
		if bits <= 0 || bits > 32 || at < 0 {
			p.die("Illegal number of bits in vec")
		}
		if bits < 8 {
			if i := at * bits / 8; i < int64(len(s)) {
				return one(int64(s[i]) >> (at * bits % 8) & (1<<bits - 1))
			}
			return one(int64(0))
		}
		value := int64(0)
		for i := at * bits / 8; i < (at+1)*bits/8 && i < int64(len(s)); i++ {
			value = value<<8 | int64(s[i])
		}
		return one(value)
	case "crypt":
		return one(p.native(p.p.call(p.p.importModule("crypt").attrs["crypt"], []any{str(0), str(1)}, nil)))

	// Numbers.
	case "int":
		switch v := p.num(subject()).(type) {
		case float64:
			if math.Abs(v) < 1<<63 {
				return one(int64(v))
			}
			return one(v)
		default:
			return one(v)
		}
	case "abs":
		v := p.num(subject())
		if p.float(v) < 0 {
			return one(p.arithmetic("-", int64(0), v))
		}
		return one(v)
	case "sqrt":
		f := p.float(subject())
		if f < 0 {
			p.die("Can't take sqrt of %s", plFloat(f))
		}
		return one(math.Sqrt(f))
	case "log":
		f := p.float(subject())
		if f <= 0 {
			p.die("Can't take log of %s", plFloat(f))
		}
		return one(math.Log(f))
	case "sin":
		return one(math.Sin(p.float(subject())))
	case "cos":
		return one(math.Cos(p.float(subject())))
	case "exp":
		return one(math.Exp(p.float(subject())))
	case "atan2":
		return one(math.Atan2(p.float(arg(0)), p.float(arg(1))))
	case "hex", "oct":
		s := strings.ToLower(strings.ReplaceAll(strings.TrimSpace(p.str(subject())), "_", ""))
		base := 8
		if n.name == "hex" {
			base = 16
		}
		if rest, ok := strings.CutPrefix(s, "0x"); ok {
			s, base = rest, 16
		} else if rest, ok := strings.CutPrefix(s, "x"); ok {
			s, base = rest, 16
		} else if rest, ok := strings.CutPrefix(s, "0b"); ok && n.name == "oct" {
			s, base = rest, 2
		} else if rest, ok := strings.CutPrefix(s, "0o"); ok {
			s, base = rest, 8
		}
		end := 0
		for end < len(s) {
			if d, err := strconv.ParseUint(s[end:end+1], 16, 8); err != nil || int(d) >= base {
				break
			}
			end++
		}
		u, _ := strconv.ParseUint(s[:end], base, 64)
		return one(p.unsigned(u))
	case "rand":
		limit := p.float(arg(0))
		if limit == 0 {
			limit = 1
		}
		return one(p.random.Float64() * limit)
	case "srand":
		seed := int64(p.seed >> 33)
		if len(n.list) > 0 {
			seed = p.integer(arg(0))
		}
		p.random = newPerlRandom(uint64(seed))
		return one(seed)

	// Lists and hashes.
	case "defined":
		item := &plNode{op: "scalar", name: "_"}
		if len(n.list) > 0 {
			item = n.list[0]
		}
		switch item.op {
		case "callref":
			if item.value == "bare" && item.list[0].op == "code" {
				code := p.sub(item.list[0].name)
				return yes(code != nil && (code.body != nil || code.native != nil || code.scope != nil))
			}
		case "array", "deref@":
			return yes(len(p.array(item).items) > 0)
		case "hashvar":
			return yes(len(p.hash(item).vals) > 0)
		}
		return yes(p.scalar(item) != nil)
	case "undef":
		if len(n.list) > 0 {
			switch item := n.list[0]; item.op {
			case "array", "deref@":
				p.array(item).items = nil
			case "hashvar", "deref%":
				p.hash(item).vals = map[string]*plScalar{}
			default:
				p.place(item).v = nil
			}
		}
		return one(nil)
	case "scalar":
		return one(p.scalar(n.list[0]))
	case "ref":
		v := subject()
		return one(cmpOr(plBless(v), plRefType(v)))
	case "bless":
		class := p.pack
		if len(n.list) > 1 {
			class = str(1)
		}
		switch v := arg(0).(type) {
		case *plHash:
			v.bless = class
		case *plArray:
			v.bless = class
		case *plScalar:
			v.bless = class
		case *plCode:
			v.bless = class
		default:
			p.die("Can't bless non-reference value")
		}
		return one(arg(0))
	case "push", "unshift":
		a := p.array(n.list[0])
		values := list(1)
		p.p.alloc(80 * len(values))
		items := make([]*plScalar, len(values))
		for i, v := range values {
			items[i] = &plScalar{v: v}
		}
		if n.name == "push" {
			a.items = append(a.items, items...)
		} else {
			a.items = append(items, a.items...)
		}
		return one(int64(len(a.items)))
	case "shift", "pop":
		var a *plArray
		switch {
		case len(n.list) > 0:
			a = p.array(n.list[0])
		case len(p.callers) > 0:
			a = p.arrayVar("_")
		default:
			a = p.arrayVar("ARGV")
		}
		if len(a.items) == 0 {
			return one(nil)
		}
		var s *plScalar
		if n.name == "shift" {
			s, a.items = a.items[0], a.items[1:]
		} else {
			s, a.items = a.items[len(a.items)-1], a.items[:len(a.items)-1]
		}
		if s == nil {
			return one(nil)
		}
		return one(s.v)
	case "splice":
		a := p.array(n.list[0])
		size := int64(len(a.items))
		from, count := int64(0), size
		if len(n.list) > 1 {
			if from = p.integer(arg2(p, n, 1)); from < 0 {
				from += size
			}
		}
		from = max(0, min(size, from))
		if count = size - from; len(n.list) > 2 {
			if c := p.integer(arg2(p, n, 2)); c < 0 {
				count = max(0, count+c)
			} else {
				count = min(count, c)
			}
		}
		var items []*plScalar
		for _, v := range list(3) {
			p.p.alloc(80)
			items = append(items, &plScalar{v: v})
		}
		out := p.scalars2values(a.items[from : from+count])
		a.items = slices.Concat(a.items[:from], items, a.items[from+count:])
		if !want {
			return one(p.first(out))
		}
		return out
	case "keys", "values", "each":
		if item := n.list[0]; item.op == "array" || item.op == "deref@" {
			a := p.array(item)
			if !want {
				return one(int64(len(a.items)))
			}
			if n.name == "values" {
				return p.scalars2values(a.items)
			}
			return p.sequence(int64(0), int64(len(a.items)-1))
		}
		h := p.hash(n.list[0])
		if n.name == "each" {
			if h.each == nil {
				h.each = append(p.keys(h), "")
			}
			for len(h.each) > 1 {
				key := h.each[0]
				h.each = h.each[1:]
				if s := h.vals[key]; s != nil {
					return []any{key, s.v}[:1+boolInt(want)]
				}
			}
			h.each = nil
			if want {
				return nil
			}
			return one(nil)
		}
		if h.each = nil; !want {
			return one(int64(len(h.vals)))
		}
		var out []any
		for _, key := range p.keys(h) {
			if n.name == "keys" {
				out = append(out, key)
			} else {
				out = append(out, h.vals[key].v)
			}
		}
		return out
	case "exists", "delete":
		item := n.list[0]
		remove := n.name == "delete"
		if item.op == "local" {
			item = item.list[0]
		}
		switch item.op {
		case "helem":
			h, key := p.hash(item.list[0]), p.subscript(item.list[1])
			s := h.vals[key]
			if !remove {
				return yes(s != nil)
			}
			delete(h.vals, key)
			if s == nil {
				return one(nil)
			}
			return one(s.v)
		case "elem":
			a := p.array(item.list[0])
			at := a.at(p.integer(p.scalar(item.list[1])))
			in := at >= 0 && at < int64(len(a.items)) && a.items[at] != nil
			if !remove {
				return yes(in)
			}
			if !in {
				return one(nil)
			}
			v := a.items[at].v
			if a.items[at] = nil; at == int64(len(a.items)-1) {
				a.items = a.items[:at]
			}
			return one(v)
		case "hslice":
			h := p.hash(item.list[0])
			var out []any
			for _, key := range p.values(item.list[1]) {
				if s := h.vals[p.str(key)]; s != nil {
					out = append(out, s.v)
				} else {
					out = append(out, nil)
				}
				delete(h.vals, p.str(key))
			}
			return out
		case "callref":
			return yes(item.list[0].op == "code" && p.sub(item.list[0].name) != nil)
		}
		p.unsupported(n.name)
	case "wantarray":
		if len(p.callers) == 0 {
			return one(nil)
		}
		if p.callers[len(p.callers)-1].void {
			return one(nil)
		}
		return one(int64(boolInt(p.want)))
	case "caller":
		depth := int(p.integer(arg(0)))
		if depth >= len(p.callers) {
			if want {
				return nil
			}
			return one(nil)
		}
		c := p.callers[len(p.callers)-1-depth]
		if !want {
			return one(c.pack)
		}
		return []any{c.pack, p.file, int64(c.line), c.sub}[:3+boolInt(len(n.list) > 0)]
	case "pos":
		s := p.matchTarget(n)
		if s.pos == 0 {
			return one(nil)
		}
		return one(int64(s.pos - 1))
	case "study", "lock", "formline", "syscall", "ioctl", "fcntl", "flock", "setpgrp":
		if n.name == "syscall" {
			return one(p.syscall(p.integer(p.scalar(n.list[0]))))
		}
		return one("0 but true")

	// Files.
	case "open":
		h := p.handleOf(n.list[0], true)
		var words []string
		var target any
		values := []any{}
		for _, item := range n.list[min(2, len(n.list)):] {
			if item.op == "handle" || item.op == "glob" {
				values = append(values, p.handle(item.name))
				continue
			}
			values = append(values, p.values(item)...)
		}
		if len(values) > 0 {
			target = values[0]
		}
		for _, v := range values {
			words = append(words, p.str(v))
		}
		if len(n.list) < 2 {
			p.unsupported("open")
		}
		return yes(p.open(h, str(1), words, target, len(n.list) == 2))
	case "sysopen":
		h := p.handleOf(n.list[0], true)
		flags := p.integer(p.scalar(n.list[2]))
		mode := []string{"r", "w", "r+", "r"}[flags&3]
		if flags&3 == 1 && flags&512 == 0 {
			mode = "a"
		}
		if flags&128 != 0 {
			mode = "x"
		}
		name := p.str(p.scalar(n.list[1]))
		return yes(p.try(func() {
			h.fd = p.p.openFile(name, mode)
			p.p.addFD(h.fd)
		}))
	case "close":
		h := p.handle("STDOUT")
		if len(n.list) > 0 {
			h = p.handleOf(n.list[0], false)
		}
		return yes(p.close(h))
	case "binmode", "chroot":
		return one(int64(1))
	case "fileno":
		h := p.handleOf(n.list[0], false)
		switch {
		case h.std > 0:
			return one(int64(h.std))
		case h.name == "STDIN":
			return one(int64(0))
		}
		for number, fd := range p.p.fds {
			if fd == h.fd && h.fd != nil && number > 2 {
				return one(int64(number))
			}
		}
		return one(nil)
	case "eof":
		if len(n.list) == 0 {
			if p.argv != nil {
				return yes(p.eof(p.argv))
			}
			if p.last != nil {
				return yes(p.eof(p.last))
			}
			return one(int64(1))
		}
		return yes(p.eof(p.handleOf(n.list[0], false)))
	case "readline":
		h := p.handle("ARGV")
		if len(n.list) > 0 {
			h = p.handleOf(n.list[0], false)
		}
		if !want {
			line, ok := p.readline(h)
			if !ok {
				return one(nil)
			}
			return one(line)
		}
		var lines []any
		for {
			line, ok := p.readline(h)
			if !ok {
				return lines
			}
			p.p.alloc(len(line) + 32)
			lines = append(lines, line)
		}
	case "getc":
		h := p.handle("STDIN")
		if len(n.list) > 0 {
			h = p.handleOf(n.list[0], false)
		}
		if len(h.buffer) == 0 && !p.fill(h) {
			return one(nil)
		}
		c := string(h.buffer[:1])
		h.buffer = h.buffer[1:]
		return one(c)
	case "read", "sysread", "recv":
		h := p.handleOf(n.list[0], false)
		target := p.place(n.list[1])
		size := int(max(0, min(maxPyObject, p.integer(p.scalar(n.list[2])))))
		for len(h.buffer) < size && (n.name == "read" || len(h.buffer) == 0) && p.fill(h) {
		}
		size = min(size, len(h.buffer))
		data := string(h.buffer[:size])
		h.buffer = h.buffer[size:]
		if n.name != "recv" && len(n.list) > 3 {
			offset := int(p.integer(p.scalar(n.list[3])))
			text := p.str(target.v)
			text += strings.Repeat("\x00", max(0, min(maxPyObject, offset)-len(text)))
			data = text[:max(0, min(offset, len(text)))] + data
		}
		p.p.alloc(len(data))
		target.v = data
		if n.name == "recv" {
			return one("")
		}
		return one(int64(size))
	case "syswrite", "send":
		h := p.handleOf(n.list[0], false)
		data := str(1)
		if n.name == "syswrite" && len(n.list) > 2 {
			from := int(max(0, min(int64(len(data)), p.integer(arg(3)))))
			data = data[from:]
			data = data[:max(0, min(int64(len(data)), p.integer(arg(2))))]
		}
		if h.std == 1 {
			p.p.flush()
		}
		if h.socket != nil && h.fd == nil { // a datagram
			return one(int64(len(data)))
		}
		if !p.print(h, data) {
			return one(nil)
		}
		if h.std == 1 {
			p.p.flush()
		}
		return one(int64(len(data)))
	case "seek", "sysseek":
		h := p.handleOf(n.list[0], false)
		at, whence := p.integer(p.scalar(n.list[1])), p.integer(p.scalar(n.list[2]))
		if h.fd == nil || h.fd.name == "" {
			return one("")
		}
		switch whence {
		case 1:
			at += h.fd.pos - int64(len(h.buffer))
		case 2:
			if info, err := p.c.fs.Stat(p.c.cred(), h.fd.name, true); err == nil {
				at += info.Size
			}
		}
		h.buffer, h.fd.pos = nil, max(0, at)
		return one(int64(1))
	case "tell":
		if len(n.list) == 0 {
			return one(int64(-1))
		}
		h := p.handleOf(n.list[0], false)
		if h.fd == nil {
			return one(int64(-1))
		}
		return one(h.fd.pos - int64(len(h.buffer)))
	case "truncate":
		v := p.scalar(n.list[0])
		if h, ok := v.(*plHandle); ok && h.fd != nil {
			v = h.fd.name
		}
		return yes(osCall("truncate", p.str(v), pyInt(int(p.integer(arg2(p, n, 1))))))
	case "select":
		if len(n.list) >= 4 {
			seconds := p.scalar(n.list[3])
			if seconds == nil {
				p.p.rest(time.Hour)
			} else {
				p.p.flush()
				p.p.rest(time.Duration(min(p.float(seconds), 1e8) * float64(time.Second)))
			}
			return one(int64(0))
		}
		before := p.output
		if before == nil {
			before = p.handle("STDOUT")
		}
		if len(n.list) > 0 {
			if p.output = p.handleOf(n.list[0], false); p.output.std == 1 {
				p.output = nil
			}
		}
		return one(before)
	case "unlink":
		return each(func(name string) bool { return osCall("unlink", name) })
	case "rename":
		return yes(osCall("rename", str(0), str(1)))
	case "link", "symlink":
		return yes(osCall(n.name, str(0), str(1)))
	case "readlink":
		v, ok := p.os("readlink", p.str(subject()))
		if !ok {
			return one(nil)
		}
		return one(p.native(v))
	case "mkdir":
		mode := 0o777
		if len(n.list) > 1 {
			mode = int(p.integer(arg(1)))
		}
		return yes(osCall("mkdir", p.str(subject()), pyInt(mode)))
	case "rmdir":
		return yes(osCall("rmdir", p.str(subject())))
	case "chdir":
		to := p.str(p.entryValue("ENV", "HOME"))
		if len(n.list) > 0 {
			to = str(0)
		}
		return yes(osCall("chdir", to))
	case "umask":
		if len(n.list) == 0 {
			return one(int64(p.c.umask))
		}
		v, _ := p.os("umask", pyInt(int(p.integer(arg(0)))))
		return one(p.native(v))
	case "chmod", "chown", "utime":
		values := list(0)
		first := 1 + boolInt(n.name != "chmod")
		count := int64(0)
		for _, name := range values[min(first, len(values)):] {
			ok := false
			switch n.name {
			case "chmod":
				ok = osCall("chmod", p.str(name), pyInt(int(p.integer(values[0]))))
			case "chown":
				ok = osCall("chown", p.str(name), pyInt(int(p.integer(values[0]))), pyInt(int(p.integer(values[1]))))
			case "utime":
				times := any(nil)
				if values[0] != nil {
					times = pyTuple{pyInt(int(p.integer(values[0]))), pyInt(int(p.integer(values[1])))}
				}
				ok = osCall("utime", p.str(name), times)
			}
			count += int64(boolInt(ok))
		}
		return one(count)
	case "stat", "lstat":
		var name string
		if len(n.list) > 0 && n.list[0].op != "handle" {
			v := arg(0)
			if h, ok := v.(*plHandle); ok && h.fd != nil {
				v = h.fd.name
			}
			name = p.str(v)
		} else {
			name = p.str(subject())
		}
		info, err := p.c.fs.Stat(p.c.cred(), p.c.abs(name), n.name == "stat")
		if err != nil {
			p.scalarVar("!").v = plErrno(errnos[err.Error()].number)
			if want {
				return nil
			}
			return one("")
		}
		if !want {
			return one(int64(1))
		}
		s := p.p.stat(info).(*pyObject)
		get := func(name string) any { return p.native(s.attrs[name]) }
		return []any{get("st_dev"), get("st_ino"), get("st_mode"), get("st_nlink"), get("st_uid"), get("st_gid"), int64(0), get("st_size"), info.ModTime.Unix(), info.ModTime.Unix(), info.ModTime.Unix(), int64(4096), (info.Size + 511) / 512}
	case "opendir":
		h := p.handleOf(n.list[0], true)
		v, ok := p.os("listdir", str(1))
		if !ok {
			return one("")
		}
		h.dir = []string{".", ".."}
		p.p.each(v, func(item any) bool { h.dir = append(h.dir, p.str(p.native(item))); return true })
		return one(int64(1))
	case "readdir":
		h := p.handleOf(n.list[0], false)
		if want {
			var out []any
			for _, name := range h.dir {
				out = append(out, name)
			}
			h.dir = nil
			return out
		}
		if len(h.dir) == 0 {
			return one(nil)
		}
		name := h.dir[0]
		h.dir = h.dir[1:]
		return one(name)
	case "closedir", "rewinddir":
		p.handleOf(n.list[0], false).dir = nil
		return one(int64(1))
	case "glob":
		return p.glob(p.str(subject()))
	case "require":
		if len(n.list) == 0 {
			p.die("Missing or undefined argument to require")
		}
		if _, isText := n.list[0].value.(string); n.list[0].op == "const" && !isText {
			return one(int64(1))
		}
		if item := n.list[0]; item.op == "bareword" || item.op == "const" && !strings.ContainsAny(p.str(item.value), "./") {
			return one(p.require(strings.ReplaceAll(p.str(item.value), "::", "/") + ".pm"))
		}
		return one(p.require(str(0)))

	// Processes.
	case "system", "exec":
		var words []string
		for _, v := range list(0) {
			words = append(words, p.str(v))
		}
		if n.name == "exec" {
			p.replaceProcess(words)
			return one("")
		}
		status, _ := p.run(words, nil)
		return one(int64(status))
	case "fork":
		p.p.flush()
		v, ok := p.os("fork")
		if !ok {
			return one(nil)
		}
		return one(p.native(v))
	case "wait", "waitpid":
		var v any
		ok := false
		if n.name == "wait" {
			v, ok = p.os("wait")
		} else {
			v, ok = p.os("waitpid", pyInt(int(p.integer(arg(0)))), pyInt(0))
		}
		pair, isPair := v.(pyTuple)
		if !ok || !isPair {
			p.scalarVar("?").v = int64(-1)
			return one(int64(-1))
		}
		p.scalarVar("?").v = p.native(pair[1])
		return one(p.native(pair[0]))
	case "kill":
		values := list(0)
		if len(values) == 0 {
			return one(int64(0))
		}
		name := strings.TrimPrefix(p.str(values[0]), "SIG")
		signal, err := strconv.Atoi(name)
		if err != nil {
			signal = plSignals[strings.TrimPrefix(name, "-")]
		}
		count := int64(0)
		for _, v := range values[1:] {
			pid := int(p.integer(v))
			if pid == p.p.pid() && signal != 0 {
				p.signalled(signal)
				count++
				continue
			}
			p.p.flush()
			count += int64(boolInt(osCall("kill", pyInt(pid), pyInt(max(signal, -signal)))))
		}
		return one(count)
	case "getppid":
		v, _ := p.os("getppid")
		return one(p.native(v))
	case "getpgrp":
		return one(int64(p.p.pid()))
	case "sleep":
		p.p.flush()
		if len(n.list) == 0 {
			p.sleep(float64(time.Hour*24*365) / 1e9)
		}
		seconds := p.integer(arg(0))
		p.sleep(float64(seconds))
		return one(seconds)
	case "alarm":
		left := int64(0)
		if at := p.p.signals.alarm; !at.IsZero() {
			left = int64(time.Until(at).Seconds() + 1)
		}
		if seconds := p.float(subject()); seconds > 0 {
			p.p.signals.alarm = time.Now().Add(time.Duration(seconds * float64(time.Second)))
			p.p.call(p.p.importModule("signal").attrs["signal"], []any{pyInt(14), pyFn(func([]any, pyKwargs) any { p.signalled(14); return nil })}, nil)
		} else {
			p.p.signals.alarm = time.Time{}
		}
		return one(left)
	case "time":
		return one(time.Now().Unix())
	case "times":
		return []any{0.02, 0.0, 0.0, 0.0}
	case "localtime", "gmtime":
		t := p.clock(arg(0)).In(time.UTC)
		if n.name == "gmtime" {
			t = t.UTC()
		}
		if !want {
			return one(t.Format("Mon Jan _2 15:04:05 2006"))
		}
		return plTimeFields(t)
	case "getlogin":
		return one(p.c.user.Name)
	case "getpwnam", "getpwuid", "getpwent", "getgrnam", "getgrgid":
		return p.account(n.name, arg(0), want)
	case "endpwent", "setpwent":
		return one(int64(1))
	case "local":
		return one(nil)
	case "socket", "connect", "bind", "listen", "accept", "shutdown", "setsockopt", "getsockopt", "getsockname", "getpeername", "socketpair", "pipe", "gethostbyname", "getprotobyname", "getservbyname":
		return p.network(n, arg, want)
	}
	p.unsupported(n.name)
	return nil
}

func arg2(p *perl, n *plNode, i int) any { return p.scalar(n.list[i]) }

func (p *perl) entryValue(hash, key string) any {
	if s := p.hashVar(hash).vals[key]; s != nil {
		return s.v
	}
	return nil
}

func (p *perl) sleep(seconds float64) {
	p.p.flush()
	p.p.rest(time.Duration(max(0, min(seconds, 1e8)) * float64(time.Second)))
}

var plSignals = map[string]int{"HUP": 1, "INT": 2, "QUIT": 3, "KILL": 9, "USR1": 10, "USR2": 12, "PIPE": 13, "ALRM": 14, "TERM": 15, "CHLD": 17, "CONT": 18, "STOP": 19, "TSTP": 20, "WINCH": 28, "ZERO": 0}

// signalled does what the script wants to happen on a signal.
func (p *perl) signalled(number int) {
	for name, n := range plSignals {
		if n != number {
			continue
		}
		s := p.hashVar("SIG").vals[name]
		if s == nil || number == 9 {
			break
		}
		if code, ok := s.v.(*plCode); ok {
			p.callSub(code, []*plScalar{{v: name}}, false)
			return
		}
		switch text := p.str(s.v); text {
		case "IGNORE":
			return
		case "", "DEFAULT":
		default:
			if code := p.sub(text); code != nil {
				p.callSub(code, []*plScalar{{v: name}}, false)
				return
			}
		}
	}
	p.p.flush()
	p.ends = nil
	p.c.signal.Store(int32(number))
	panic(pyExit{128 + number})
}

func (p *perl) account(function string, v any, want bool) []any {
	file, key := "/etc/passwd", 0
	if strings.HasPrefix(function, "getgr") {
		file = "/etc/group"
	}
	if strings.HasSuffix(function, "id") {
		key = 2
	}
	text, _ := p.c.readFile(file)
	for line := range strings.Lines(text) {
		f := strings.Split(strings.TrimSpace(line), ":")
		if function == "getpwent" {
			seen := p.scalarVar("  getpwent")
			if at := p.integer(seen.v); at >= int64(strings.Count(text, "\n")) {
				seen.v = nil
				return nil
			} else {
				f = strings.Split(strings.Split(text, "\n")[at], ":")
				seen.v = at + 1
			}
		} else if len(f) < 4 || f[key] != p.str(v) {
			continue
		}
		if file == "/etc/group" {
			if !want {
				return []any{f[2-key]}
			}
			return []any{f[0], "x", plNumber(f[2]), strings.ReplaceAll(f[3], ",", " ")}
		}
		if !want {
			if function == "getpwent" {
				return []any{f[0]}
			}
			return []any{f[2-key]}
		}
		password := "x"
		if p.c.user.UID == 0 {
			shadow, _ := p.c.readFile("/etc/shadow")
			for line := range strings.Lines(shadow) {
				if s := strings.Split(line, ":"); s[0] == f[0] && len(s) > 1 {
					password = s[1]
				}
			}
		}
		return []any{f[0], password, plNumber(f[2]), plNumber(f[3]), "", "", f[4], f[5], f[6]}
	}
	if want {
		return nil
	}
	return []any{nil}
}

// Sockets.

func plAddress(ip netip.Addr, port int) string {
	b := ip.As4()
	return string([]byte{2, 0, byte(port >> 8), byte(port), b[0], b[1], b[2], b[3], 0, 0, 0, 0, 0, 0, 0, 0})
}

func (p *perl) unpackAddress(s string) (string, int) {
	if len(s) < 8 {
		p.die("Bad arg length for Socket::unpack_sockaddr_in, length is %d, should be 16", len(s))
	}
	return netip.AddrFrom4([4]byte([]byte(s[4:8]))).String(), int(s[2])<<8 | int(s[3])
}

func (p *perl) packAddress(v any) any {
	pair, ok := v.(pyTuple)
	if !ok || len(pair) < 2 {
		return nil
	}
	ip, err := netip.ParseAddr(p.str(p.native(pair[0])))
	if err != nil || !ip.Is4() {
		return nil
	}
	return plAddress(ip, int(p.integer(p.native(pair[1]))))
}

func (p *perl) openSocket(h *plHandle, family, kind, proto int) bool {
	return p.try(func() {
		h.socket = p.p.newSocket(family, kind, proto)
	})
}

// connected takes over the connection of a socket.
func (p *perl) connected(h *plHandle) {
	number := p.p.fileno(h.socket)
	h.fd = p.p.fds[number]
}

func (p *perl) socketCall(h *plHandle, name string, args ...any) (v any, ok bool) {
	if h.socket == nil {
		p.scalarVar("!").v = plErrno(9)
		return nil, false
	}
	ok = p.try(func() { v = p.p.call(h.socket.attrs[name], args, nil) })
	return v, ok
}

func (p *perl) network(n *plNode, arg func(int) any, want bool) []any {
	yes := func(b bool) []any { return []any{plBool(b)} }
	switch n.name {
	case "gethostbyname":
		ip, ok := p.c.lookupHost(p.str(arg(0)))
		if !ok {
			if want {
				return nil
			}
			return []any{nil}
		}
		b := ip.As4()
		if !want {
			return []any{string(b[:])}
		}
		return []any{p.str(arg(0)), "", int64(2), int64(4), string(b[:])}
	case "getprotobyname":
		number := map[string]int64{"icmp": 1, "tcp": 6, "udp": 17}[p.str(arg(0))]
		if !want {
			return []any{number}
		}
		return []any{arg(0), strings.ToUpper(p.str(arg(0))), number}
	case "getservbyname":
		number := map[string]int64{"http": 80, "https": 443, "ssh": 22, "ftp": 21, "smtp": 25, "domain": 53, "telnet": 23, "irc": 6667}[p.str(arg(0))]
		if !want {
			return []any{number}
		}
		return []any{arg(0), "", number, arg(1)}
	case "pipe":
		first, second := p.handleOf(n.list[0], true), p.handleOf(n.list[1], true)
		v, ok := p.os("pipe")
		pair, isPair := v.(pyTuple)
		if !ok || !isPair {
			return yes(false)
		}
		first.fd, second.fd = p.p.fd(pair[0]), p.p.fd(pair[1])
		return yes(true)
	case "socketpair":
		a, b := p.p.socketPair()
		first, second := p.handleOf(n.list[0], true), p.handleOf(n.list[1], true)
		first.fd, second.fd = &pyFD{conn: a}, &pyFD{conn: b}
		p.p.addFD(first.fd)
		p.p.addFD(second.fd)
		return yes(true)
	}
	h := p.handleOf(n.list[0], n.name == "socket" || n.name == "accept")
	number := func(i int) int { return int(p.integer(p.scalar(n.list[i]))) }
	switch n.name {
	case "socket":
		proto := 0
		if len(n.list) > 3 {
			proto = number(3)
		}
		return yes(p.openSocket(h, number(1), number(2), proto))
	case "connect", "bind":
		host, port := p.unpackAddress(p.str(p.scalar(n.list[1])))
		_, ok := p.socketCall(h, n.name, pyTuple{host, pyInt(port)})
		if ok && n.name == "connect" {
			p.connected(h)
		}
		return yes(ok)
	case "listen":
		_, ok := p.socketCall(h, "listen", pyInt(5))
		return yes(ok)
	case "accept":
		v, ok := p.socketCall(p.handleOf(n.list[1], false), "accept")
		pair, isPair := v.(pyTuple)
		if !ok || !isPair {
			return yes(false)
		}
		h.socket, _ = pair[0].(*pyObject)
		p.connected(h)
		return []any{p.packAddress(pair[1])}
	case "shutdown":
		_, ok := p.socketCall(h, "shutdown", pyInt(number(1)))
		return yes(ok)
	case "getsockname", "getpeername":
		v, ok := p.socketCall(h, n.name)
		if !ok {
			return []any{nil}
		}
		return []any{p.packAddress(v)}
	case "getsockopt":
		return []any{"\x00\x00\x00\x00"}
	}
	return yes(h.socket != nil)
}

// connect is what IO::Socket::INET->new does.
func (p *perl) connect(args []*plScalar) any {
	options := map[string]any{}
	if len(args) == 1 {
		options["PeerAddr"] = args[0].v
	}
	for i := 0; i+1 < len(args); i += 2 {
		options[p.str(args[i].v)] = args[i+1].v
	}
	peer := cmpOr(p.str(options["PeerAddr"]), p.str(options["PeerHost"]))
	local := cmpOr(p.str(options["LocalAddr"]), p.str(options["LocalHost"]))
	port := func(host *string, name string) int {
		text := p.str(options[name])
		if before, after, ok := strings.Cut(*host, ":"); ok && text == "" {
			*host, text = before, after
		}
		number, err := strconv.Atoi(strings.TrimRight(strings.SplitN(text, "(", 2)[0], ")"))
		if err != nil && text != "" {
			number = map[string]int{"http": 80, "https": 443, "ssh": 22, "ftp": 21, "smtp": 25, "domain": 53, "telnet": 23, "irc": 6667, "ircd": 6667}[text]
		}
		return number
	}
	peerPort, localPort := port(&peer, "PeerPort"), port(&local, "LocalPort")
	kind := 1
	if strings.EqualFold(p.str(options["Proto"]), "udp") || p.integer(options["Type"]) == 2 {
		kind = 2
	}
	h := &plHandle{name: "GEN0"}
	failure := p.scalarVar("@")
	fail := func() any {
		text := p.str(p.scalarVar("!").v)
		failure.v = "IO::Socket::INET: " + map[bool]string{true: "connect: ", false: "bind: "}[peer != ""] + text
		return nil
	}
	if !p.openSocket(h, 2, kind, 0) {
		return fail()
	}
	if local != "" || localPort > 0 || options["Listen"] != nil {
		if _, ok := p.socketCall(h, "bind", pyTuple{cmpOr(local, "0.0.0.0"), pyInt(localPort)}); !ok {
			return fail()
		}
	}
	if options["Listen"] != nil {
		if _, ok := p.socketCall(h, "listen", pyInt(5)); !ok {
			return fail()
		}
		return h
	}
	if peer == "" {
		return h
	}
	if _, ok := p.c.lookupHost(peer); !ok {
		p.scalarVar("!").v = plErrno(22)
		failure.v = "IO::Socket::INET: Bad hostname '" + peer + "'"
		return nil
	}
	if timeout := p.float(options["Timeout"]); timeout > 0 {
		p.socketCall(h, "settimeout", timeout)
	}
	if _, ok := p.socketCall(h, "connect", pyTuple{peer, pyInt(peerPort)}); !ok {
		p.socketCall(h, "close")
		return fail()
	}
	p.socketCall(h, "settimeout", nil)
	if kind == 1 {
		p.connected(h)
	}
	return h
}

func (p *perl) handleMethod(h *plHandle, name string, args []*plScalar, want bool) []any {
	value := func(i int) any {
		if i < len(args) {
			return args[i].v
		}
		return nil
	}
	call := func(function string, before ...*plNode) []any {
		n := &plNode{op: "call", name: function, line: p.line, list: before}
		for _, a := range args {
			n.list = append(n.list, &plNode{op: "alias", value: a})
		}
		return p.builtin(n, want)
	}
	self := &plNode{op: "const", value: h}
	switch name {
	case "print", "say", "printf":
		n := &plNode{op: "call", name: name, line: p.line, body: []*plNode{self}}
		for _, a := range args {
			n.list = append(n.list, &plNode{op: "const", value: a.v})
		}
		return p.builtin(n, want)
	case "getline":
		line, ok := p.readline(h)
		if !ok {
			return []any{nil}
		}
		return []any{line}
	case "getlines":
		return p.values(&plNode{op: "readline", list: []*plNode{self}})
	case "close", "eof", "read", "sysread", "syswrite", "recv", "send", "fileno", "binmode", "seek", "tell", "truncate", "listen", "getc", "stat":
		return call(name, self)
	case "autoflush", "blocking", "timeout", "sockopt", "setsockopt", "flush", "sync", "untaint", "clearerr", "format_write", "setpos":
		if h.std == 1 {
			p.p.flush()
			if name == "autoflush" && (len(args) == 0 || p.truth(value(0))) {
				p.scalarVar("|").v = int64(1)
			}
		}
		return []any{int64(1)}
	case "opened", "connected":
		return []any{plBool(h.fd != nil || h.std > 0 || h.name == "STDIN")}
	case "error":
		return []any{int64(0)}
	case "input_line_number":
		return []any{h.line}
	case "shutdown":
		how := 2
		if len(args) > 0 {
			how = int(p.integer(value(0)))
		}
		_, ok := p.socketCall(h, "shutdown", pyInt(how))
		return []any{plBool(ok)}
	case "accept":
		v, ok := p.socketCall(h, "accept")
		pair, isPair := v.(pyTuple)
		if !ok || !isPair {
			return []any{nil}
		}
		client := &plHandle{name: "GEN1"}
		client.socket, _ = pair[0].(*pyObject)
		p.connected(client)
		return []any{client}
	case "peerhost", "peerport", "sockhost", "sockport", "peeraddr", "sockaddr":
		function := "getsockname"
		if strings.HasPrefix(name, "peer") {
			function = "getpeername"
		}
		v, ok := p.socketCall(h, function)
		pair, isPair := v.(pyTuple)
		if !ok || !isPair {
			return []any{nil}
		}
		if strings.HasSuffix(name, "port") {
			return []any{p.native(pair[1])}
		}
		return []any{p.native(pair[0])}
	case "isa", "can":
		return []any{int64(1)}
	}
	p.unsupported("method " + name + " of files")
	return nil
}

func (p *perl) native2(f func(args []any) any) *plCode {
	return &plCode{name: "main::__ANON__", native: func(args []*plScalar, _ bool) []any { return []any{f(p.scalars2values(args))} }}
}

// nativeMethod calls a method of a class that comes with Perl.
func (p *perl) nativeMethod(class, name string, args []*plScalar, want bool) ([]any, bool) {
	one := func(v any) ([]any, bool) { return []any{v}, true }
	object, _ := args[0].v.(*plHash)
	field := func(key string) *plScalar { return p.entry(object, key) }
	arg := func(i int) any {
		if i < len(args) {
			return args[i].v
		}
		return nil
	}
	switch class {
	case "IO::Socket::INET", "IO::Socket":
		if name == "new" && p.loaded[class] {
			return one(p.connect(args[1:]))
		}
	case "IO::File", "FileHandle", "IO::Handle":
		if name == "new" && p.loaded[class] {
			h := &plHandle{name: "GEN0"}
			if len(args) > 1 {
				mode := p.str(arg(2))
				file := p.str(arg(1))
				if mode == "" {
					if !p.open(h, file, nil, nil, true) {
						return one(nil)
					}
				} else if !p.open(h, cmpOr(map[string]string{"r": "<", "w": ">", "a": ">>", "r+": "+<", "w+": "+>"}[mode], mode), []string{file}, nil, false) {
					return one(nil)
				}
			}
			return one(h)
		}
	case "IO::Select":
		if !p.loaded[class] {
			break
		}
		if name == "new" {
			h := &plHash{vals: map[string]*plScalar{}, bless: class}
			a := &plArray{}
			for _, s := range args[1:] {
				a.items = append(a.items, &plScalar{v: s.v})
			}
			p.entry(h, "list").v = a
			return one(h)
		}
		a, _ := field("list").v.(*plArray)
		switch name {
		case "add":
			for _, s := range args[1:] {
				a.items = append(a.items, &plScalar{v: s.v})
			}
			return one(int64(len(args) - 1))
		case "remove":
			a.items = slices.DeleteFunc(a.items, func(s *plScalar) bool {
				return slices.ContainsFunc(args[1:], func(b *plScalar) bool { return b.v == s.v })
			})
			return one(int64(1))
		case "count":
			return one(int64(len(a.items)))
		case "handles":
			return p.scalars2values(a.items), true
		case "can_write":
			return p.scalars2values(a.items), true
		case "can_read":
			until := time.Time{}
			if len(args) > 1 && arg(1) != nil {
				until = time.Now().Add(time.Duration(min(1e8, p.float(arg(1))) * float64(time.Second)))
			}
			var out []any
			p.p.flush()
			p.p.pause(func() bool {
				out = nil
				for _, s := range a.items {
					h := p.toHandle(s.v)
					ready := len(h.buffer) > 0 || h.fd != nil && h.fd.conn == nil || h.name == "STDIN"
					if h.fd != nil && h.fd.conn != nil {
						h.fd.conn.mu.Lock()
						ready = ready || len(h.fd.conn.received) > 0 || h.fd.conn.over()
						h.fd.conn.mu.Unlock()
					} else if h.socket != nil {
						ready = p.p.truth(p.p.call(h.socket.attrs["_ready"], nil, nil))
					}
					if ready {
						out = append(out, h)
					}
				}
				return len(out) > 0
			}, until)
			return out, true
		}
	case "HTTP::Tiny":
		if !p.loaded[class] {
			break
		}
		switch name {
		case "new":
			return one(&plHash{vals: map[string]*plScalar{}, bless: class})
		case "get", "mirror", "head":
			return one(p.httpGet(p.str(arg(1))))
		}
	case "File::Spec":
		if p.loaded[class] {
			switch name {
			case "catfile", "catdir":
				var parts []string
				for _, s := range args[1:] {
					parts = append(parts, p.str(s.v))
				}
				return one(path.Clean(strings.Join(parts, "/")))
			case "tmpdir":
				return one("/tmp")
			case "rel2abs":
				return one(p.c.abs(p.str(arg(1))))
			case "curdir":
				return one(".")
			case "rootdir":
				return one("/")
			case "devnull":
				return one("/dev/null")
			}
		}
	case "JSON::PP", "Digest::MD5", "Digest::SHA":
		if !p.loaded[class] {
			break
		}
		if name == "new" {
			h := &plHash{vals: map[string]*plScalar{}, bless: class}
			p.entry(h, "data").v = ""
			p.entry(h, "kind").v = "sha" + cmpOr(p.str(arg(1)), "1")
			if class == "Digest::MD5" {
				p.entry(h, "kind").v = "md5"
			}
			return one(h)
		}
		if object == nil {
			break
		}
		switch name {
		case "add":
			s := field("data")
			for _, a := range args[1:] {
				s.v = p.str(s.v) + p.str(a.v)
			}
			return one(object)
		case "addfile":
			h := p.toHandle(arg(1))
			for p.fill(h) {
			}
			field("data").v = p.str(field("data").v) + string(h.buffer)
			h.buffer = nil
			return one(object)
		case "hexdigest", "digest", "b64digest":
			sum := plDigest(p.str(field("kind").v), p.str(field("data").v))
			field("data").v = ""
			return one(map[string]string{"hexdigest": hex.EncodeToString([]byte(sum)), "digest": sum, "b64digest": base64.RawStdEncoding.EncodeToString([]byte(sum))}[name])
		case "pretty", "canonical", "utf8", "allow_nonref", "relaxed", "indent", "space_before", "space_after", "allow_blessed", "convert_blessed":
			field(name).v = int64(1)
			return one(object)
		case "encode":
			var b strings.Builder
			p.json(&b, arg(1), p.truth(field("canonical").v), p.truth(field("pretty").v) || p.truth(field("indent").v), 0)
			if p.truth(field("pretty").v) {
				b.WriteString("\n")
			}
			return one(b.String())
		case "decode":
			return one(p.fromJSON(p.str(arg(1))))
		}
	case "Data::Dumper":
		if name == "Dump" {
			values, _ := arg(1).(*plArray)
			var b strings.Builder
			names, _ := arg(2).(*plArray)
			if values != nil {
				for i, s := range values.items {
					title := "VAR" + itoa(i+1)
					if names != nil && i < len(names.items) {
						title = strings.TrimPrefix(p.str(names.items[i].v), "$")
					}
					b.WriteString(p.dump(s.v, title))
				}
			}
			return one(b.String())
		}
	}
	return nil, false
}

func plDigest(kind, s string) string {
	switch kind {
	case "md5":
		return string(md5Sum([]byte(s)))
	case "sha256":
		b := sha256.Sum256([]byte(s))
		return string(b[:])
	case "sha512":
		b := sha512.Sum512([]byte(s))
		return string(b[:])
	}
	b := sha1.Sum([]byte(s))
	return string(b[:])
}

// httpGet loads a page the way HTTP::Tiny does.
func (p *perl) httpGet(address string) any {
	h := &plHash{vals: map[string]*plScalar{}}
	set := func(key string, v any) { p.entry(h, key).v = v }
	set("url", address)
	if strings.HasPrefix(address, "https:") { // needs a module that is missing
		set("success", "")
		set("status", int64(599))
		set("reason", "Internal Exception")
		text := "IO::Socket::SSL 1.42 must be installed for https support\nNet::SSLeay 1.49 must be installed for https support\n"
		set("content", text)
		headers := &plHash{vals: map[string]*plScalar{}}
		p.entry(headers, "content-type").v, p.entry(headers, "content-length").v = "text/plain", int64(len(text))
		set("headers", headers)
		return h
	}
	var out, errOut strings.Builder
	status := 0
	p.try(func() {
		status = p.p.runWith([]string{"curl", "-sL", "-w", "\n%{http_code}", address}, &out, &errOut, "", p.environment())
	})
	content, code, _ := cutLast(out.String(), "\n")
	number := p.integer(code)
	if status != 0 {
		number, content = 599, "Could not connect to '"+address+"'\n"
	}
	set("status", number)
	set("content", content)
	set("success", plBool(number >= 200 && number < 300))
	set("reason", cmpOr(statusTexts[int(number)], "Internal Exception"))
	return h
}

// library calls a function of a module, if it is one.
func (p *perl) library(n *plNode, want bool) ([]any, bool) {
	module, name, full := cutLast(n.name, "::")
	if !full {
		name = n.name
		found := ""
		for m := range p.loaded {
			if slices.Contains(plExports[m], name) && (found == "" || m < found) {
				found = m
			}
		}
		if module = found; module == "" {
			return nil, false
		}
	} else if module != "Socket" && module != "POSIX" && !p.loaded[module] || !slices.Contains(plExports[module], name) {
		return nil, false
	}
	one := func(v any) ([]any, bool) { return []any{v}, true }
	if number, ok := plNumbers[name]; ok {
		return one(number)
	}
	switch module + " " + name {
	case "List::Util first", "List::Util any", "List::Util all", "List::Util none", "List::Util notall", "List::Util reduce":
		return p.listFunction(n, name)
	case "File::Find find", "File::Find finddepth":
		p.findFiles(n)
		return nil, true
	}
	var args []any
	var places []*plScalar
	for _, item := range n.list {
		places = append(places, p.aliases(item)...)
	}
	args = p.scalars2values(places)
	arg := func(i int) any {
		if i < len(args) {
			return args[i]
		}
		return nil
	}
	str := func(i int) string { return p.str(arg(i)) }
	switch name {
	case "floor":
		return one(plWhole(math.Floor(p.float(arg(0)))))
	case "ceil":
		return one(plWhole(math.Ceil(p.float(arg(0)))))
	case "fmod":
		return one(math.Mod(p.float(arg(0)), p.float(arg(1))))
	case "pow":
		return one(math.Pow(p.float(arg(0)), p.float(arg(1))))
	case "DBL_MAX":
		return one(math.MaxFloat64)
	case "toupper":
		return one(strings.ToUpper(str(0)))
	case "tolower":
		return one(strings.ToLower(str(0)))
	case "strftime":
		t := time.Date(int(p.integer(arg(6)))+1900, time.Month(p.integer(arg(5))+1), int(p.integer(arg(4))), int(p.integer(arg(3))), int(p.integer(arg(2))), int(p.integer(arg(1))), 0, time.UTC)
		return one(strftime(str(0), t))
	case "mktime", "timelocal", "timegm":
		zone := time.UTC
		if name == "timegm" {
			zone = time.UTC
		}
		year := int(p.integer(arg(5)))
		if year < 1000 {
			year += 1900
		}
		return one(time.Date(year, time.Month(p.integer(arg(4))+1), int(p.integer(arg(3))), int(p.integer(arg(2))), int(p.integer(arg(1))), int(p.integer(arg(0))), 0, zone).Unix())
	case "ctime":
		return one(p.clock(arg(0)).In(time.UTC).Format("Mon Jan _2 15:04:05 2006\n"))
	case "setsid":
		return one(int64(p.p.pid()))
	case "getpid":
		return one(int64(p.p.pid()))
	case "getppid":
		v, _ := p.os("getppid")
		return one(p.native(v))
	case "getuid", "geteuid":
		return one(int64(p.c.user.UID))
	case "getgid", "getegid":
		return one(int64(p.c.user.GID))
	case "uname":
		v, _ := p.os("uname")
		var out []any
		p.p.each(v, func(item any) bool { out = append(out, p.native(item)); return true })
		return out, true
	case "isatty":
		return one(p.fileTest(&plNode{op: "filetest", name: "t", list: []*plNode{{op: "handle", name: map[int64]string{0: "STDIN", 1: "STDOUT", 2: "STDERR"}[p.integer(arg(0))]}}}))
	case "dup2":
		from, to := int(p.integer(arg(0))), int(p.integer(arg(1)))
		_, ok := p.os("dup2", pyInt(from), pyInt(to))
		return one(plBool(ok))
	case "_exit":
		p.p.stdout, p.ends = nil, nil
		panic(pyExit{int(p.integer(arg(0))) & 255})
	case "strerror":
		return one(pyErrorText(int(p.integer(arg(0)))))
	case "errno":
		return one(p.integer(p.scalarVar("!").v))
	case "WIFEXITED":
		return one(plBool(p.integer(arg(0))&127 == 0))
	case "WEXITSTATUS":
		return one(p.integer(arg(0)) >> 8 & 255)
	case "WIFSIGNALED":
		return one(plBool(p.integer(arg(0))&127 != 0))
	case "WTERMSIG":
		return one(p.integer(arg(0)) & 127)
	case "strtol":
		base := int(p.integer(arg(1)))
		if base == 0 {
			base = 10
		}
		v, _ := strconv.ParseInt(strings.TrimPrefix(strings.ToLower(str(0)), "0x"), base, 64)
		return one(v)
	case "nice", "pause", "perror", "access", "ttyname", "asctime", "strtod", "dup":
		if name == "nice" {
			return one("0 but true")
		}
	case "sum", "sum0", "product":
		if len(args) == 0 && name == "sum" {
			return one(nil)
		}
		total, op := any(int64(0)), "+"
		if name == "product" {
			total, op = int64(1), "*"
		}
		for _, v := range args {
			total = p.arithmetic(op, total, v)
		}
		return one(total)
	case "max", "min", "maxstr", "minstr":
		if len(args) == 0 {
			return one(nil)
		}
		best := args[0]
		for _, v := range args[1:] {
			less := p.float(v) < p.float(best)
			if strings.HasSuffix(name, "str") {
				less = p.str(v) < p.str(best)
			}
			equal := !strings.HasSuffix(name, "str") && p.float(v) == p.float(best) || strings.HasSuffix(name, "str") && p.str(v) == p.str(best)
			if !equal && less == strings.HasPrefix(name, "min") {
				best = v
			}
		}
		if strings.HasSuffix(name, "str") {
			return one(best)
		}
		return one(p.num(best))
	case "shuffle":
		p.random.Shuffle(len(args), func(i, j int) { args[i], args[j] = args[j], args[i] })
		return args, true
	case "uniq", "uniqnum":
		seen := map[string]bool{}
		var out []any
		for _, v := range args {
			if key := p.str(v); !seen[key] {
				seen[key] = true
				out = append(out, v)
			}
		}
		if !want {
			return one(int64(len(out)))
		}
		return out, true
	case "pairkeys", "pairvalues", "pairs":
		var out []any
		for i := 0; i < len(args); i += 2 {
			switch name {
			case "pairkeys":
				out = append(out, args[i])
			case "pairvalues":
				out = append(out, arg(i+1))
			default:
				out = append(out, &plArray{items: []*plScalar{{v: args[i]}, {v: arg(i + 1)}}})
			}
		}
		return out, true
	case "blessed":
		if class := plBless(arg(0)); class != "" {
			return one(class)
		}
		return one(nil)
	case "reftype":
		if kind := plRefType(arg(0)); kind != "" {
			return one(kind)
		}
		return one(nil)
	case "looks_like_number":
		switch v := arg(0).(type) {
		case int64, float64:
			return one(int64(1))
		case string:
			return one(plBool(plLooksNumber.MatchString(v)))
		}
		return one("")
	case "refaddr":
		return one(p.num(arg(0)))
	case "weaken":
		return nil, true
	case "Dumper":
		var b strings.Builder
		for i, v := range args {
			b.WriteString(p.dump(v, "VAR"+itoa(i+1)))
		}
		return one(b.String())
	case "sleep":
		p.sleep(p.float(arg(0)))
		return one(p.float(arg(0)))
	case "usleep":
		p.sleep(p.float(arg(0)) / 1e6)
		return one(p.float(arg(0)))
	case "time":
		return one(float64(time.Now().UnixMicro()) / 1e6)
	case "gettimeofday":
		now := time.Now()
		if !want {
			return one(float64(now.UnixMicro()) / 1e6)
		}
		return []any{now.Unix(), int64(now.Nanosecond() / 1000)}, true
	case "tv_interval":
		at := func(v any) float64 {
			if a, ok := v.(*plArray); ok && len(a.items) > 1 {
				return p.float(a.items[0].v) + p.float(a.items[1].v)/1e6
			}
			return float64(time.Now().UnixMicro()) / 1e6
		}
		return one(at(arg(1)) - at(arg(0)))
	case "inet_aton":
		ip, ok := p.c.lookupHost(str(0))
		if !ok || !ip.Is4() {
			return one(nil)
		}
		b := ip.As4()
		return one(string(b[:]))
	case "inet_ntoa":
		if len(str(0)) != 4 {
			p.die("Bad arg length for Socket::inet_ntoa, length is %d, should be 4", len(str(0)))
		}
		return one(netip.AddrFrom4([4]byte([]byte(str(0)))).String())
	case "inet_pton":
		ip, err := netip.ParseAddr(str(1))
		if err != nil {
			return one(nil)
		}
		return one(string(ip.AsSlice()))
	case "inet_ntop":
		ip, _ := netip.AddrFromSlice([]byte(str(1)))
		return one(ip.String())
	case "sockaddr_in", "pack_sockaddr_in":
		if len(args) == 1 {
			host, port := p.unpackAddress(str(0))
			b := netip.MustParseAddr(host).As4()
			return []any{int64(port), string(b[:])}, true
		}
		b := str(1)
		if len(b) != 4 {
			if arg(1) == nil {
				p.die("Undefined address in Socket::pack_sockaddr_in")
			}
			p.die("Bad arg length for Socket::pack_sockaddr_in, length is %d, should be 4", len(b))
		}
		return one(plAddress(netip.AddrFrom4([4]byte([]byte(b))), int(p.integer(arg(0)))))
	case "unpack_sockaddr_in":
		host, port := p.unpackAddress(str(0))
		b := netip.MustParseAddr(host).As4()
		return []any{int64(port), string(b[:])}, true
	case "INADDR_ANY":
		return one("\x00\x00\x00\x00")
	case "INADDR_LOOPBACK":
		return one("\x7f\x00\x00\x01")
	case "INADDR_BROADCAST":
		return one("\xff\xff\xff\xff")
	case "CRLF":
		return one("\r\n")
	case "basename":
		base := path.Base(cmpOr(str(0), "."))
		for _, v := range args[min(1, len(args)):] {
			if s := strings.TrimSuffix(base, p.str(v)); s != "" {
				base = s
			}
		}
		return one(base)
	case "dirname":
		return one(path.Dir(strings.TrimRight(str(0), "/") + map[bool]string{true: "/", false: ""}[strings.Trim(str(0), "/") == ""]))
	case "fileparse":
		dir, base := path.Split(str(0))
		suffix := ""
		for _, v := range args[min(1, len(args)):] {
			if at := p.find(p.expression("(?:"+p.str(p.patternOf(v))+")$", "").re, base, 0); at != nil {
				base, suffix = base[:at[0]], base[at[0]:]
				break
			}
		}
		return []any{base, cmpOr(dir, "./"), suffix}, true
	case "copy", "cp", "move", "mv":
		from, to := str(0), str(1)
		if info, err := p.c.fs.Stat(p.c.cred(), p.c.abs(to), true); err == nil && info.Kind == vfs.Dir {
			to += "/" + path.Base(from)
		}
		if name == "move" || name == "mv" {
			_, ok := p.os("rename", from, to)
			return one(plBool(ok))
		}
		return one(plBool(p.try(func() {
			source := p.p.openFile(from, "r")
			target := p.p.openFile(to, "w")
			for {
				data := source.read(p.p, 1<<20)
				if len(data) == 0 {
					break
				}
				target.write(p.p, data)
			}
		})))
	case "mkpath", "make_path":
		count := int64(0)
		for _, v := range args {
			if _, ok := v.(*plHash); !ok {
				if _, ok := p.os("makedirs", p.str(v)); ok {
					count++
				}
			}
		}
		return one(count)
	case "rmtree", "remove_tree":
		for _, v := range args {
			if _, ok := v.(*plHash); !ok {
				p.try(func() { p.p.runWith([]string{"rm", "-rf", p.str(v)}, nil, io.Discard, "", nil) })
			}
		}
		return one(int64(len(args)))
	case "tempfile", "tempdir":
		file := "/tmp/"
		for range 10 {
			file += string("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"[p.random.IntN(62)])
		}
		if name == "tempdir" {
			p.os("mkdir", file, pyInt(0o700))
			return one(file)
		}
		h := &plHandle{name: "$fh"}
		if !p.open(h, "+>", []string{file}, nil, false) {
			p.die("Error in tempfile() using template /tmp/XXXXXXXXXX: Could not create temp file %s: %s", file, p.str(p.scalarVar("!").v))
		}
		p.os("chmod", file, pyInt(0o600))
		return []any{h, file}[:1+boolInt(want)], true
	case "getcwd", "cwd":
		return one(p.c.cwd)
	case "abs_path", "realpath":
		v, ok := p.os("readlink", cmpOr(str(0), "."))
		_ = v
		_ = ok
		file := p.p.importModule("os").attrs["path"]
		if m, ok := file.(*pyModule); ok {
			return one(p.native(p.p.call(m.attrs["realpath"], []any{cmpOr(str(0), ".")}, nil)))
		}
		return one(p.c.abs(str(0)))
	case "encode_base64":
		text := base64.StdEncoding.EncodeToString([]byte(str(0)))
		end := "\n"
		if len(args) > 1 {
			end = str(1)
		}
		var b strings.Builder
		for len(text) > 0 {
			n := min(76, len(text))
			b.WriteString(text[:n] + end)
			text = text[n:]
		}
		return one(b.String())
	case "decode_base64":
		var clean []byte
		for _, c := range []byte(str(0)) {
			if c == '=' {
				break
			}
			if isAlnum(c) || c == '+' || c == '/' {
				clean = append(clean, c)
			}
		}
		if len(clean)%4 == 1 {
			clean = clean[:len(clean)-1]
		}
		out, _ := base64.RawStdEncoding.DecodeString(string(clean))
		return one(string(out))
	case "md5", "sha1", "sha256", "sha512", "md5_hex", "sha1_hex", "sha256_hex", "sha512_hex", "md5_base64":
		kind, form, _ := strings.Cut(name, "_")
		sum := plDigest(kind, p.join("", args))
		switch form {
		case "hex":
			sum = hex.EncodeToString([]byte(sum))
		case "base64":
			sum = base64.RawStdEncoding.EncodeToString([]byte(sum))
		}
		return one(sum)
	case "open3", "open2":
		first := 3
		if name == "open2" {
			first = 2
		}
		var words []string
		for _, v := range args[min(first, len(args)):] {
			words = append(words, p.str(v))
		}
		var out, errOut strings.Builder
		var status int
		ok := p.try(func() {
			status = p.p.runWith(p.words(words), &out, &errOut, "\x00", p.environment()) << 8
		})
		if !ok {
			p.die("open3: exec of %s failed: %s", strings.Join(words, " "), p.str(p.scalarVar("!").v))
		}
		text, failure := out.String(), errOut.String()
		put := func(i int, h *plHandle) {
			if i < len(places) {
				if old, ok := places[i].v.(*plHandle); ok {
					*old = *h
				} else {
					places[i].v = h
				}
			}
		}
		input, output := 0, 1
		if name == "open2" {
			input, output = 1, 0
		}
		if first == 3 && p.truth(arg(2)) {
			put(2, &plHandle{name: "GEN2", buffer: []byte(failure), ended: true})
		} else if first == 3 {
			text += failure
		} else {
			p.p.complain(failure)
		}
		put(input, &plHandle{name: "GEN0", target: &plScalar{v: ""}})
		put(output, &plHandle{name: "GEN1", buffer: []byte(text), ended: true})
		pid := p.c.Host.nextPID()
		p.p.fork.children = append(slices.Clone(p.p.fork.children), forkedChild{pid, status >> 8})
		return one(int64(pid))
	case "hostname":
		return one(p.c.hostname())
	case "croak", "confess":
		line := p.line
		if len(p.callers) > 0 {
			p.line = p.callers[len(p.callers)-1].line
		}
		text := p.join("", args)
		if len(args) == 1 && plRefType(args[0]) != "" {
			panic(&plDie{args[0]})
		}
		if !strings.HasSuffix(text, "\n") {
			text += p.where()
		}
		p.line = line
		panic(&plDie{text})
	case "carp", "cluck":
		if len(p.callers) > 0 {
			p.line = p.callers[len(p.callers)-1].line
		}
		p.warning(p.join("", args) + p.where())
		return one(int64(1))
	case "encode", "decode":
		return one(str(1))
	case "encode_utf8", "decode_utf8":
		return one(str(0))
	case "encode_json":
		var b strings.Builder
		p.json(&b, arg(0), false, false, 0)
		return one(b.String())
	case "decode_json":
		return one(p.fromJSON(str(0)))
	case "GetOptions":
		return one(plBool(p.longOptions(args)))
	case "getopts", "getopt":
		return one(plBool(p.shortOptions(str(0), arg(1))))
	case "color", "colored":
		codes := map[string]string{"reset": "0", "bold": "1", "dark": "2", "underline": "4", "blink": "5", "reverse": "7", "black": "30", "red": "31", "green": "32", "yellow": "33", "blue": "34", "magenta": "35", "cyan": "36", "white": "37",
			"bright_red": "91", "bright_green": "92", "bright_yellow": "93", "bright_blue": "94", "on_red": "41", "on_green": "42", "on_blue": "44"}
		style := func(s string) string {
			var out []string
			for word := range strings.FieldsSeq(strings.ReplaceAll(s, ",", " ")) {
				out = append(out, codes[word])
			}
			return "\x1b[" + strings.Join(out, ";") + "m"
		}
		if name == "color" {
			return one(style(p.join(" ", args)))
		}
		if a, ok := arg(0).(*plArray); ok {
			return one(style(p.join(" ", p.scalars2values(a.items))) + p.join("", args[1:]) + "\x1b[0m")
		}
		return one(style(p.join(" ", args[min(1, len(args)):])) + str(0) + "\x1b[0m")
	}
	p.unsupported(module + "::" + name)
	return nil, false
}

func plWhole(f float64) any {
	if math.Abs(f) < 1<<53 {
		return int64(f)
	}
	return f
}

func (p *perl) patternOf(v any) any {
	if r, ok := v.(*plRegex); ok {
		return r.text
	}
	return v
}

// listFunction calls those of List::Util that take a block.
func (p *perl) listFunction(n *plNode, name string) ([]any, bool) {
	if len(n.list) == 0 {
		p.unsupported(name)
	}
	var items []*plScalar
	for _, item := range n.list[1:] {
		items = append(items, p.aliases(item)...)
	}
	code := p.code(p.scalar(n.list[0]))
	if name == "reduce" {
		if len(items) == 0 {
			return []any{nil}, true
		}
		a, b := p.scalars["a"], p.scalars["b"]
		defer func() { p.scalars["a"], p.scalars["b"] = a, b }()
		x, y := &plScalar{v: items[0].v}, &plScalar{}
		p.scalars["a"], p.scalars["b"] = x, y
		for _, item := range items[1:] {
			y.v = item.v
			x.v = p.first(p.callSub(code, nil, false))
		}
		return []any{x.v}, true
	}
	before := p.scalars["_"]
	defer func() { p.scalars["_"] = before }()
	for _, item := range items {
		p.scalars["_"] = item
		found := p.truth(p.first(p.callSub(code, nil, false)))
		switch {
		case name == "first" && found:
			return []any{item.v}, true
		case name == "any" && found, name == "notall" && !found:
			return []any{int64(1)}, true
		case name == "all" && !found, name == "none" && found:
			return []any{""}, true
		}
	}
	if name == "first" {
		return []any{nil}, true
	}
	return []any{plBool(name == "all" || name == "none")}, true
}

func (p *perl) findFiles(n *plNode) {
	wanted := p.scalar(n.list[0])
	stay := false
	if h, ok := wanted.(*plHash); ok {
		if s := h.vals["no_chdir"]; s != nil {
			stay = p.truth(s.v)
		}
		wanted = p.entry(h, "wanted").v
	}
	code := p.code(wanted)
	dir, name := p.scalarVar("File::Find::dir"), p.scalarVar("File::Find::name")
	before := p.scalars["_"]
	cwd := p.c.cwd
	defer func() { p.scalars["_"], p.c.cwd = before, cwd }()
	var walk func(file string, top bool)
	walk = func(file string, top bool) {
		p.p.tick()
		info, err := p.c.fs.Stat(p.c.cred(), under(cwd, file), false)
		if err != nil {
			return
		}
		name.v = file
		dir.v = path.Dir(file)
		short := path.Base(file)
		if top {
			dir.v, short = file, "."
		}
		if !stay {
			p.c.cwd = under(cwd, p.str(dir.v))
		} else {
			short = file
		}
		p.scalars["_"] = &plScalar{v: short}
		p.callSub(code, nil, false)
		p.c.cwd = cwd
		if info.Kind != vfs.Dir {
			return
		}
		v, ok := p.os("listdir", file)
		if !ok {
			return
		}
		p.p.each(v, func(item any) bool { walk(strings.TrimSuffix(file, "/")+"/"+p.str(p.native(item)), false); return true })
	}
	for _, item := range n.list[1:] {
		for _, v := range p.values(item) {
			walk(p.str(v), true)
		}
	}
}

// under returns the full name of a file in a directory.
func under(dir, file string) string {
	if strings.HasPrefix(file, "/") {
		return file
	}
	return path.Clean(dir + "/" + file)
}

// setOption stores an option where the script wants it.
func (p *perl) setOption(to any, name string, v any, kind byte) {
	switch to := to.(type) {
	case *plScalar:
		if kind == '+' {
			v = p.arithmetic("+", to.v, int64(1))
		}
		to.v = v
	case *plArray:
		to.items = append(to.items, &plScalar{v: v})
	case *plHash:
		key, value, _ := strings.Cut(p.str(v), "=")
		p.entry(to, key).v = value
	case *plCode:
		p.callSub(to, []*plScalar{{v: name}, {v: v}}, false)
	}
}

func (p *perl) longOptions(args []any) bool {
	var into *plHash
	if h, ok := args[0].(*plHash); ok && len(args) > 0 {
		into, args = h, args[1:]
	}
	type option struct {
		name string
		to   any
		kind string
	}
	options := map[string]option{}
	for i := 0; i < len(args); i++ {
		spec := p.str(args[i])
		names, kind := spec, ""
		if at := strings.IndexAny(spec, "=:!+"); at >= 0 {
			names, kind = spec[:at], spec[at:]
		}
		first, _, _ := strings.Cut(names, "|")
		o := option{name: first, kind: kind}
		if i+1 < len(args) && plRefType(args[i+1]) != "" {
			o.to = args[i+1]
			i++
		} else if into != nil {
			o.to = p.entry(into, first)
			delete(into.vals, first)
			target := &plScalar{}
			o.to = &plCode{native: func(a []*plScalar, _ bool) []any { target.v = a[1].v; p.entry(into, first).v = a[1].v; return nil }}
		}
		for name := range strings.SplitSeq(names, "|") {
			options[name] = o
		}
	}
	argv := p.arrayVar("ARGV")
	var rest []*plScalar
	ok := true
	for i := 0; i < len(argv.items); i++ {
		text := p.str(argv.items[i].v)
		if text == "--" {
			rest = append(rest, argv.items[i+1:]...)
			break
		}
		if len(text) < 2 || text[0] != '-' {
			rest = append(rest, argv.items[i])
			continue
		}
		name, value, given := strings.Cut(strings.TrimLeft(text, "-"), "=")
		o, known := options[name]
		if !known {
			var matches []string
			for full := range options {
				if strings.HasPrefix(full, name) {
					matches = append(matches, full)
				}
			}
			if len(matches) == 1 {
				o, known = options[matches[0]], true
			}
		}
		if base, no := strings.CutPrefix(name, "no"); !known && no && options[strings.TrimPrefix(base, "-")].kind == "!" {
			o = options[strings.TrimPrefix(base, "-")]
			p.setOption(o.to, o.name, int64(0), '!')
			continue
		}
		if !known {
			p.warning("Unknown option: " + strings.ToLower(name) + "\n")
			ok = false
			continue
		}
		if !strings.HasPrefix(o.kind, "=") && !strings.HasPrefix(o.kind, ":") {
			p.setOption(o.to, o.name, int64(1), cmpOr(o.kind, " ")[0])
			continue
		}
		if !given {
			if i+1 >= len(argv.items) {
				p.warning("Option " + name + " requires an argument\n")
				ok = false
				continue
			}
			i++
			value = p.str(argv.items[i].v)
		}
		if strings.HasPrefix(o.kind[1:], "i") && !plInteger(value) {
			p.warning("Value \"" + value + "\" invalid for option " + name + " (number expected)\n")
			ok = false
			continue
		}
		if strings.HasPrefix(o.kind[1:], "i") {
			p.setOption(o.to, o.name, plNumber(value), ' ')
			continue
		}
		p.setOption(o.to, o.name, value, ' ')
	}
	argv.items = rest
	return ok
}

func plInteger(s string) bool { _, err := strconv.Atoi(s); return err == nil }

func (p *perl) shortOptions(spec string, to any) bool {
	into, _ := to.(*plHash)
	set := func(c string, v any) {
		if into != nil {
			p.entry(into, c).v = v
		} else {
			p.scalarVar(p.global("opt_" + c)).v = v
		}
	}
	argv := p.arrayVar("ARGV")
	ok := true
	for len(argv.items) > 0 {
		text := p.str(argv.items[0].v)
		if len(text) < 2 || text[0] != '-' {
			break
		}
		if argv.items = argv.items[1:]; text == "--" {
			break
		}
		for i := 1; i < len(text); i++ {
			c := text[i : i+1]
			at := strings.Index(spec, c)
			if at < 0 || c == ":" {
				p.warning("Unknown option: " + c + "\n")
				ok = false
				continue
			}
			if at+1 < len(spec) && spec[at+1] == ':' {
				value := text[i+1:]
				if value == "" && len(argv.items) > 0 {
					value = p.str(argv.items[0].v)
					argv.items = argv.items[1:]
				}
				set(c, value)
				break
			}
			set(c, int64(1))
		}
	}
	return ok
}

// dump writes a value like Data::Dumper.
func (p *perl) dump(v any, title string) string {
	option := func(name string, otherwise int64) int64 {
		if s := p.scalars["Data::Dumper::"+name]; s != nil && s.v != nil {
			return p.integer(s.v)
		}
		return otherwise
	}
	indent, terse, sorted := option("Indent", 2), option("Terse", 0) != 0, option("Sortkeys", 0) != 0
	var b strings.Builder
	var write func(v any, column, depth int)
	line := func(column, depth int) {
		switch indent {
		case 0:
		case 1:
			b.WriteString("\n" + strings.Repeat("  ", depth))
		default:
			b.WriteString("\n" + strings.Repeat(" ", column))
		}
	}
	quote := func(s string) string {
		return "'" + strings.NewReplacer(`\`, `\\`, "'", `\'`).Replace(s) + "'"
	}
	write = func(v any, column, depth int) {
		if p.p.tick(); depth > 200 || b.Len() > maxPyObject {
			p.p.raise("MemoryError", "")
		}
		class := plBless(v)
		if _, isRegex := v.(*plRegex); isRegex {
			class = ""
		}
		if class != "" {
			b.WriteString("bless( ")
			column += 7
		}
		switch v := v.(type) {
		case nil:
			b.WriteString("undef")
		case int64:
			if v > 999999999 || v < -999999999 {
				b.WriteString("'" + p.str(v) + "'")
			} else {
				b.WriteString(p.str(v))
			}
		case *plArray:
			if len(v.items) == 0 {
				b.WriteString("[]")
				break
			}
			b.WriteString("[")
			for i, item := range v.items {
				if i > 0 {
					b.WriteString(",")
				}
				line(column+2, depth+1)
				var value any
				if item != nil {
					value = item.v
				}
				write(value, column+2, depth+1)
			}
			line(column, depth)
			b.WriteString("]")
		case *plHash:
			if len(v.vals) == 0 {
				b.WriteString("{}")
				break
			}
			b.WriteString("{")
			keys := p.keys(v)
			if sorted {
				slices.Sort(keys)
			}
			for i, key := range keys {
				if i > 0 {
					b.WriteString(",")
				}
				line(column+2, depth+1)
				b.WriteString(quote(key) + " => ")
				write(v.vals[key].v, column+2+len(quote(key))+4, depth+1)
			}
			line(column, depth)
			b.WriteString("}")
		case *plScalar:
			b.WriteString("\\")
			write(v.v, column+2, depth+1)
		case *plCode:
			b.WriteString(`sub { "DUMMY" }`)
		case *plRegex:
			b.WriteString("qr/" + strings.TrimSuffix(strings.SplitN(v.text, ":", 2)[1], ")") + "/")
		default:
			text := p.str(v)
			if plShort.MatchString(text) && v != "" {
				if _, isText := v.(string); isText {
					b.WriteString("'" + text + "'")
					break
				}
			}
			b.WriteString(quote(text))
		}
		if class != "" {
			b.WriteString(", " + quote(class) + " )")
		}
	}
	column := 0
	if !terse {
		b.WriteString("$" + title + " = ")
		column = len(title) + 4
	}
	write(v, column, 0)
	if !terse {
		b.WriteString(";")
	}
	if indent > 0 || !terse && indent == 0 && false {
		b.WriteString("\n")
	}
	return b.String()
}

func (p *perl) json(b *strings.Builder, v any, sorted, pretty bool, depth int) {
	if p.p.tick(); depth > 500 || b.Len() > maxPyObject {
		p.p.raise("MemoryError", "")
	}
	line := func(depth int) {
		if pretty {
			b.WriteString("\n" + strings.Repeat("   ", depth))
		}
	}
	switch v := v.(type) {
	case nil:
		b.WriteString("null")
	case int64, float64:
		b.WriteString(p.str(v))
	case *plArray:
		b.WriteString("[")
		for i, item := range v.items {
			if i > 0 {
				b.WriteString(",")
			}
			line(depth + 1)
			p.json(b, item.v, sorted, pretty, depth+1)
		}
		if len(v.items) > 0 {
			line(depth)
		}
		b.WriteString("]")
	case *plHash:
		b.WriteString("{")
		keys := p.keys(v)
		if sorted {
			slices.Sort(keys)
		}
		for i, key := range keys {
			if i > 0 {
				b.WriteString(",")
			}
			line(depth + 1)
			b.WriteString(plQuote(key) + map[bool]string{true: " : ", false: ":"}[pretty])
			p.json(b, v.vals[key].v, sorted, pretty, depth+1)
		}
		if len(keys) > 0 {
			line(depth)
		}
		b.WriteString("}")
	case *plScalar:
		b.WriteString(map[bool]string{true: "true", false: "false"}[p.truth(v.v)])
	default:
		b.WriteString(plQuote(p.str(v)))
	}
}

func plQuote(s string) string {
	var b strings.Builder
	b.WriteByte('"')
	for i := range len(s) {
		switch c := s[i]; {
		case c == '"' || c == '\\':
			b.WriteString(`\` + string(c))
		case c == '\n':
			b.WriteString(`\n`)
		case c == '\r':
			b.WriteString(`\r`)
		case c == '\t':
			b.WriteString(`\t`)
		case c < 32:
			fmt.Fprintf(&b, `\u%04x`, c)
		default:
			b.WriteByte(c)
		}
	}
	b.WriteByte('"')
	return b.String()
}

// fromJSON uses the module json of the other interpreter.
func (p *perl) fromJSON(s string) any {
	var v any
	func() {
		defer func() {
			if raised, ok := recover().(*pyRaise); ok {
				if raised.value.class.name == "MemoryError" {
					panic(raised)
				}
				p.die("malformed JSON string, neither tag, array, object, number, string or atom, at character offset 0 (before \"%.40s\")", cmpOr(s, "(end of string)"))
			} else if e := recover(); e != nil {
				panic(e)
			}
		}()
		v = p.p.call(p.p.importModule("json").attrs["loads"], []any{s}, nil)
	}()
	var convert func(v any) any
	convert = func(v any) any {
		switch v := plain(v).(type) {
		case *pyDict:
			h := &plHash{vals: map[string]*plScalar{}}
			for i, key := range v.keys {
				p.entry(h, p.p.str(key)).v = convert(v.vals[i])
			}
			return h
		case *pyList:
			a := &plArray{}
			for _, item := range v.items {
				p.p.alloc(64)
				a.items = append(a.items, &plScalar{v: convert(item)})
			}
			return a
		case bool:
			return int64(boolInt(v))
		default:
			return p.native(v)
		}
	}
	return convert(v)
}

// syscall answers the calls that need no memory.
func (p *perl) syscall(number int64) any {
	osCall := func(name string) any {
		v, _ := p.os(name)
		return p.native(v)
	}
	switch number {
	case 39, 186:
		return osCall("getpid")
	case 110:
		return osCall("getppid")
	case 102, 107:
		return int64(p.p.c.user.UID)
	case 104, 108:
		return int64(p.p.c.user.GID)
	case 201:
		return time.Now().Unix()
	case 24, 162, 34:
		return int64(0)
	}
	p.scalarVar("!").v = plErrno(14)
	return int64(-1)
}

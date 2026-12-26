package shell

import (
	"archive/tar"
	"bufio"
	"bytes"
	"cmp"
	"compress/bzip2"
	"compress/gzip"
	"crypto/rand"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"hash"
	"io"
	"path"
	"slices"
	"strconv"
	"strings"
	"time"

	"honeypot/internal/vfs"
)

// binaryKind says what happens when a file that is not one of the fake
// programs is run: "" if it would start, otherwise the shell's complaint.
func (sh *Shell) binaryKind(data []byte, size int64) (complaint string, status int) {
	const formatError = "cannot execute binary file: Exec format error"
	le := binary.LittleEndian
	if len(data) < 52 || data[5] != 1 || data[4] != 1 && data[4] != 2 || data[4] == 2 && len(data) < 64 {
		return formatError, 126
	}
	// x86-64 also runs 32-bit x86.
	wide := data[4] == 2
	machine, kind := le.Uint16(data[18:]), le.Uint16(data[16:])
	if kind != 2 && kind != 3 || wide && machine != 62 || !wide && machine != 3 {
		return formatError, 126
	}
	offset, entry, count := uint64(le.Uint32(data[28:])), uint64(le.Uint16(data[42:])), uint64(le.Uint16(data[44:]))
	want := uint64(32)
	if wide {
		offset, entry, count, want = le.Uint64(data[32:]), uint64(le.Uint16(data[54:])), uint64(le.Uint16(data[56:])), 56
	}
	if entry != want || count == 0 || offset > uint64(size) || offset+count*entry > uint64(size) {
		return formatError, 126
	}
	cut := false // whether a part that is to be loaded is not there
	for i := range count {
		at := offset + i*entry
		if at+entry > uint64(len(data)) {
			break
		}
		header := data[at:]
		if le.Uint32(header) == 1 {
			start, length := uint64(le.Uint32(header[4:])), uint64(le.Uint32(header[16:]))
			if wide {
				start, length = le.Uint64(header[8:]), le.Uint64(header[32:])
			}
			cut = cut || start > uint64(size) || length > uint64(size)-start
		}
		if le.Uint32(header) != 3 { // PT_INTERP: the dynamic loader
			continue
		}
		start, length := uint64(le.Uint32(header[4:])), uint64(le.Uint32(header[16:]))
		if wide {
			start, length = le.Uint64(header[8:]), le.Uint64(header[32:])
		}
		if start > uint64(len(data)) || length > 256 || start+length > uint64(len(data)) {
			break
		}
		loader := strings.TrimRight(string(data[start:start+length]), "\x00")
		if _, err := sh.fs.Stat(sh.cred(), sh.abs(loader), true); err != nil {
			return "cannot execute: required file not found", 127
		}
	}
	if cut {
		return "", 139
	}
	return "", 0
}

func openssl(c *call) int {
	const version = "OpenSSL 3.0.13 30 Jan 2024 (Library: OpenSSL 3.0.13 30 Jan 2024)"
	if len(c.args) == 1 {
		c.printf("help:\n\nStandard commands\nasn1parse         ca                ciphers           cms               \ncrl               dgst              enc               genrsa            \npasswd            rand              req               rsa               \ns_client          s_server          speed             version           \nx509              \n")
		return 0
	}
	command := c.args[1]
	flags := map[string]string{}
	var args []string
	for i := 2; i < len(c.args); i++ {
		arg := c.args[i]
		if !strings.HasPrefix(arg, "-") || len(arg) < 2 {
			args = append(args, arg)
			continue
		}
		flag, value := strings.TrimLeft(arg, "-"), ""
		if slices.Contains([]string{"in", "out", "salt", "connect", "k", "K", "iv", "pass", "servername"}, flag) && i+1 < len(c.args) {
			i++
			value = c.args[i]
		}
		flags[flag] = value
	}
	has := func(flag string) bool { _, ok := flags[flag]; return ok }
	in, out := c.in, c.out
	if name := flags["in"]; name != "" {
		r, err := c.open(name)
		if err != nil {
			fmt.Fprintf(c.err, "Can't open \"%s\" for reading, %s\n", name, err)
			return 1
		}
		in = r
	}
	if name := flags["out"]; name != "" {
		w, err := c.create(name, false)
		if err != nil {
			fmt.Fprintf(c.err, "Can't open \"%s\" for writing, %s\n", name, err)
			return 1
		}
		out = w
	}

	digests := map[string]struct {
		title string
		hash  func() hash.Hash
	}{"md5": {"MD5", newMD5}, "sha1": {"SHA1", sha1.New}, "sha256": {"SHA2-256", sha256.New}, "sha512": {"SHA2-512", sha512.New}}
	if _, direct := digests[command]; direct || command == "dgst" {
		name := command
		if command == "dgst" {
			name = "sha256"
			for d := range digests {
				if has(d) {
					name = d
				}
			}
		}
		if len(args) == 0 {
			args = []string{"-"}
		}
		return c.each(args, func(file string, r io.Reader) {
			h := digests[name].hash()
			c.copy(h, r)
			if file == "-" {
				file = "stdin"
			}
			fmt.Fprintf(out, "%s(%s)= %x\n", digests[name].title, file, h.Sum(nil))
		})
	}

	switch command {
	case "version", "-v", "--version":
		c.printf("%s\n", version)
	case "passwd":
		scheme := "1"
		for _, s := range []string{"apr1", "5", "6"} {
			if has(s) {
				scheme = s
			}
		}
		if len(args) == 0 {
			if has("stdin") {
				args = c.slurp(in)
			} else {
				first, err := c.askLine("Password: ", true)
				if second, _ := c.askLine("Verifying - Password: ", true); err != nil || first != second {
					io.WriteString(c.err, "Verify failure\n")
					return 1
				}
				args = []string{first}
			}
		}
		for _, password := range args {
			salt := flags["salt"]
			if salt == "" {
				random := make([]byte, 16)
				rand.Read(random)
				salt = cryptText(random)
			}
			fmt.Fprintln(out, hashPassword(scheme, password[:min(len(password), 256)], salt))
			if !c.alive() {
				break
			}
		}
	case "rand":
		n := 0
		if len(args) > 0 {
			n, _ = strconv.Atoi(args[0])
		}
		data := make([]byte, min(max(n, 0), maxValue))
		rand.Read(data)
		switch {
		case has("hex"):
			fmt.Fprintln(out, hex.EncodeToString(data))
		case has("base64"):
			fmt.Fprintln(out, base64.StdEncoding.EncodeToString(data))
		default:
			out.Write(data)
		}
	case "base64", "enc":
		if command == "enc" && !has("base64") && !has("a") {
			io.Copy(io.Discard, io.LimitReader(in, 1<<20))
			c.work.resume()
			if has("d") {
				io.WriteString(c.err, "bad magic number\n")
			}
			return boolInt(has("d"))
		}
		sub := &call{Shell: c.subshell(), args: []string{"base64"}}
		sub.in, sub.out = in, out
		if has("d") {
			sub.args = append(sub.args, "-d", "-i")
		} else if has("A") {
			sub.args = append(sub.args, "-w0")
		} else {
			sub.args = append(sub.args, "-w64")
		}
		return baseCommand(sub)
	case "s_client":
		c.wait(3 * time.Second)
		io.WriteString(c.err, "4097D5F2A97F0000:error:80000071:system library:BIO_connect:No route to host:../crypto/bio/bio_sock2.c:114:calling connect()\nconnect:errno=113\n")
		return 1
	case "genrsa", "req", "rsa", "x509", "ciphers", "speed", "ca", "crl", "genpkey", "pkey", "ecparam", "s_server":
	default:
		fmt.Fprintf(c.err, "Invalid command '%s'; type \"help\" for a list.\n", command)
		return 1
	}
	return 0
}

// maxUnpacked limits how much a compressed file is unpacked to, so that a
// small file cannot keep the sensor busy.
const maxUnpacked = 256 << 20

// decompress detects the compression of r.
func decompress(r io.Reader) (io.Reader, error) {
	buffered := bufio.NewReader(r)
	magic, _ := buffered.Peek(3)
	var unpacked io.Reader = buffered
	switch {
	case bytes.HasPrefix(magic, []byte("\x1f\x8b")):
		z, err := gzip.NewReader(buffered)
		if err != nil {
			return nil, err
		}
		unpacked = z
	case bytes.HasPrefix(magic, []byte("BZh")):
		unpacked = bzip2.NewReader(buffered)
	}
	return io.LimitReader(unpacked, maxUnpacked), nil
}

func tarCommand(c *call) int {
	const giveUp = "Error is not recoverable: exiting now"
	var mode byte
	compress, verbose := false, false
	file, strip := "-", 0
	var names []string
	args := c.args[1:]
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		args = append([]string{"-" + args[0]}, args[1:]...) // the old form: tar xzf
	}
	value := func() string {
		if len(args) == 0 {
			return ""
		}
		v := args[0]
		args = args[1:]
		return v
	}
	base := c.cwd
	for len(args) > 0 {
		arg := value()
		if long, found := strings.CutPrefix(arg, "--"); found {
			name, v, _ := strings.Cut(long, "=")
			switch name {
			case "extract", "get":
				mode = 'x'
			case "create":
				mode = 'c'
			case "list":
				mode = 't'
			case "gzip":
				compress = true
			case "verbose":
				verbose = true
			case "file":
				file = v
			case "directory":
				base = c.abs(v)
			case "strip-components":
				strip, _ = strconv.Atoi(v)
			}
			continue
		}
		if len(arg) < 2 || arg[0] != '-' {
			names = append(names, arg)
			continue
		}
		for _, flag := range []byte(arg[1:]) {
			switch flag {
			case 'x', 'c', 't':
				mode = flag
			case 'z':
				compress = true
			case 'v':
				verbose = true
			case 'f':
				file = value()
			case 'C':
				if base = c.abs(value()); !c.isDir(base) {
					c.fail("%s: Cannot open: %s", base, vfs.ErrNotExist)
					c.fail(giveUp)
					return 2
				}
			case 'X', 'T', 'b':
				value()
			}
		}
	}
	switch mode {
	case 0:
		c.fail("You must specify one of the '-Acdtrux', '--delete' or '--test-label' options\nTry 'tar --help' or 'tar --usage' for more information.")
		return 2
	case 'c':
		return c.tarCreate(file, base, names, compress, verbose)
	}

	var r io.Reader = c.in
	if file != "-" {
		var err error
		if r, err = c.open(file); err != nil {
			c.fail("%s: Cannot open: %s", file, err)
			c.fail(giveUp)
			return 2
		}
	}
	unpacked, err := decompress(r)
	if err != nil {
		io.WriteString(c.err, "\ngzip: stdin: not in gzip format\n")
		c.fail("Child returned status 1")
		c.fail(giveUp)
		return 2
	}
	archive := tar.NewReader(unpacked)
	status := 0
	for count := 0; c.alive(); count++ {
		header, err := archive.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			if count == 0 {
				c.fail("This does not look like a tar archive")
				c.fail("Exiting with failure status due to previous errors")
			} else {
				c.fail("Unexpected EOF in archive")
				c.fail(giveUp)
			}
			return 2
		}
		name := strings.TrimLeft(header.Name, "/")
		if len(names) > 0 && !slices.ContainsFunc(names, func(want string) bool {
			want = strings.TrimSuffix(want, "/")
			return name == want || strings.HasPrefix(name, want+"/")
		}) {
			continue
		}
		if mode == 't' {
			if verbose {
				info := vfs.Info{Perm: uint16(header.Mode & 0o7777), Kind: map[byte]vfs.Kind{tar.TypeDir: vfs.Dir, tar.TypeSymlink: vfs.Symlink}[header.Typeflag]}
				c.printf("%s %s/%s %9d %s ", modeString(info), cmpOr(header.Uname, itoa(header.Uid)), cmpOr(header.Gname, itoa(header.Gid)), header.Size, header.ModTime.UTC().Format("2006-01-02 15:04"))
			}
			c.printf("%s\n", header.Name)
			continue
		}
		if verbose {
			c.printf("%s\n", header.Name)
		}
		parts := strings.Split(name, "/")
		if slices.Contains(parts, "..") {
			status = 2
			c.fail("%s: Member name contains '..'", header.Name)
			continue
		}
		target := base + "/" + strings.Join(parts[min(max(strip, 0), len(parts)):], "/")
		if err := c.unpack(header, archive, base, target); err != nil {
			status = 2
			c.fail("%s: Cannot open: %s", header.Name, err)
			if err == vfs.ErrNoSpace {
				break
			}
		}
	}
	if status != 0 {
		c.fail("Exiting with failure status due to previous errors")
	}
	return status
}

func cmpOr(options ...string) string { return cmp.Or(options...) }

func (c *call) unpack(header *tar.Header, r io.Reader, base, target string) error {
	if path.Clean(target) == path.Clean(base) {
		return nil
	}
	parent := path.Dir(path.Clean(target))
	if header.Typeflag == tar.TypeDir {
		parent = path.Clean(target)
	}
	if err := c.makeAll(parent); err != nil {
		return err
	}
	perm := uint16(header.Mode & 0o7777)
	switch header.Typeflag {
	case tar.TypeDir:
		return c.fs.Chmod(c.cred(), target, perm)
	case tar.TypeSymlink:
		c.fs.Remove(c.cred(), target, false, false)
		return c.fs.Symlink(c.cred(), header.Linkname, target)
	case tar.TypeLink:
		from := base + "/" + header.Linkname
		info, err := c.fs.Stat(c.cred(), from, true)
		if err != nil {
			return err
		}
		return c.copyTree(from, target, info, 0)
	case tar.TypeReg:
		c.fs.Remove(c.cred(), target, false, false)
		if err := c.fs.Create(c.cred(), target, perm, true); err != nil {
			return err
		}
		if _, err := c.copy(&fileWriter{fs: c.fs, cred: c.cred(), path: target}, r); err != nil {
			return err
		}
		return c.fs.SetModTime(c.cred(), target, header.ModTime)
	}
	return nil
}

func (c *call) tarCreate(file, base string, names []string, compress, verbose bool) int {
	if len(names) == 0 {
		c.fail("Cowardly refusing to create an empty archive\nTry 'tar --help' or 'tar --usage' for more information.")
		return 2
	}
	out := c.out
	if file != "-" {
		w, err := c.create(file, false)
		if err != nil {
			c.fail("%s: Cannot open: %s", file, err)
			c.fail("Error is not recoverable: exiting now")
			return 2
		}
		out = w
	}
	if compress {
		z := gzip.NewWriter(out)
		defer z.Close()
		out = z
	}
	archive := tar.NewWriter(out)
	defer archive.Close()
	status := 0
	cwd := c.cwd
	c.cwd = base
	defer func() { c.cwd = cwd }()
	for _, name := range names {
		err := c.walk(name, func(name string, info vfs.Info, _ int) bool {
			header := &tar.Header{Name: strings.TrimLeft(name, "/"), Mode: int64(info.Perm), Uid: info.UID, Gid: info.GID,
				Uname: c.userName(info.UID), Gname: c.groupName(info.GID), ModTime: info.ModTime.Truncate(time.Second), Typeflag: tar.TypeReg}
			var data []byte
			switch info.Kind {
			case vfs.Dir:
				header.Typeflag = tar.TypeDir
				header.Name += "/"
			case vfs.Symlink:
				header.Typeflag, header.Linkname = tar.TypeSymlink, info.Target
			case vfs.Device:
				return true
			default:
				r, err := c.fs.Open(c.cred(), c.abs(name))
				if err != nil {
					status = 2
					c.fail("%s: Cannot open: %s", name, err)
					return true
				}
				data, _ = io.ReadAll(io.LimitReader(r, diskQuota))
				header.Size = int64(len(data))
			}
			if verbose {
				c.printf("%s\n", name)
			}
			if archive.WriteHeader(header) != nil {
				return false
			}
			_, err := archive.Write(data)
			return err == nil
		})
		if err != nil {
			status = 2
			c.fail("%s: Cannot stat: %s", name, err)
		}
	}
	return status
}

// byteCounter only counts what is written to it.
type byteCounter int64

func (n *byteCounter) Write(p []byte) (int, error) {
	*n += byteCounter(len(p))
	return len(p), nil
}

func gzipCommand(c *call) int {
	opts, files, ok := c.options("cdkfnqvltrNS:123456789", "stdout=c to-stdout=c decompress=d uncompress=d keep=k force=f best=9 fast=1 list=l test=t recursive=r verbose=v quiet=q name=N no-name=n suffix=S")
	if !ok {
		return 1
	}
	unpack := opts.has('d') || c.args[0] != "gzip"
	toStdout := opts.has('c') || c.args[0] == "zcat"
	status := 0
	convert := func(name string, r io.Reader, w io.Writer) bool {
		if !unpack {
			z := gzip.NewWriter(w)
			c.copy(z, r)
			return z.Close() == nil
		}
		buffered := bufio.NewReader(r)
		if magic, _ := buffered.Peek(2); string(magic) != "\x1f\x8b" {
			fmt.Fprintf(c.err, "\ngzip: %s: not in gzip format\n", name)
			return false
		}
		z, err := decompress(buffered)
		if err == nil {
			_, err = io.Copy(w, &aliveReader{c, z})
		}
		if err != nil {
			fmt.Fprintf(c.err, "\ngzip: %s: unexpected end of file\n", name)
			return false
		}
		return true
	}
	if len(files) == 0 && opts.has('t') {
		return boolStatus(func() bool { unpack = true; return convert("stdin", c.in, io.Discard) }())
	}
	if len(files) == 0 {
		if !unpack && !opts.has('f') && !opts.has('l') && !opts.has('t') && c.toTTY(c.out) {
			c.printfErr("gzip: compressed data not written to a terminal. Use -f to force compression.\nFor help, type: gzip -h\n")
			return 1
		}
		return boolStatus(convert("stdin", c.in, c.out))
	}
	if opts.has('l') || opts.has('t') || c.args[0] != "gzip" {
		unpack = true
	}
	heading := false
	for _, name := range files {
		info, err := c.fs.Stat(c.cred(), c.abs(name), true)
		if err == vfs.ErrNotExist && unpack && path.Ext(name) != ".gz" {
			name += ".gz"
			info, err = c.fs.Stat(c.cred(), c.abs(name), true)
		}
		if err == nil && info.Kind == vfs.Dir {
			c.printfErr("gzip: %s is a directory -- ignored\n", name)
			status = 2
			continue
		}
		var r io.Reader
		if err == nil {
			r, err = c.open(name)
		}
		if err == nil && (opts.has('l') || opts.has('t')) {
			data, _ := io.ReadAll(io.LimitReader(r, diskQuota))
			var out byteCounter
			if !convert(name, bytes.NewReader(data), &out) {
				status = 1
				continue
			}
			if opts.has('t') {
				if opts.has('v') {
					c.printfErr("%s:\t OK\n", name)
				}
				continue
			}
			if !heading {
				if heading = true; opts.has('v') {
					c.printf("method  crc     date  time  ")
				}
				c.printf("%19s %19s  ratio uncompressed_name\n", "compressed", "uncompressed")
			}
			if opts.has('v') {
				crc := uint32(0)
				if len(data) > 8 {
					crc = binary.LittleEndian.Uint32(data[len(data)-8:])
				}
				c.printf("defla %08x %s ", crc, info.ModTime.UTC().Format("Jan _2 15:04"))
			}
			ratio := 0.0
			if out > 0 {
				ratio = 100 * (float64(out) - float64(len(data)-18-len(path.Base(name))+2)) / float64(out)
			}
			c.printf("%19d %19d %5.1f%% %s\n", len(data), out, ratio, strings.TrimSuffix(name, ".gz"))
			continue
		}
		if err != nil {
			status = 1
			fmt.Fprintf(c.err, "gzip: %s: %s\n", name, err)
			continue
		}
		if toStdout {
			if !convert(name, r, c.out) {
				status = 1
			}
			continue
		}
		target := name + ".gz"
		if unpack {
			trimmed, found := strings.CutSuffix(name, ".gz")
			if tgz, isTGZ := strings.CutSuffix(name, ".tgz"); isTGZ {
				trimmed, found = tgz+".tar", true
			}
			if !found {
				fmt.Fprintf(c.err, "gzip: %s: unknown suffix -- ignored\n", name)
				status = 2
				continue
			}
			target = trimmed
		} else if strings.HasSuffix(name, ".gz") {
			fmt.Fprintf(c.err, "gzip: %s already has .gz suffix -- unchanged\n", name)
			status = 2
			continue
		}
		if _, err := c.fs.Stat(c.cred(), c.abs(target), false); err == nil && !opts.has('f') {
			if !c.fromTTY(c.in) {
				fmt.Fprintf(c.err, "gzip: %s already exists;\tnot overwritten\n", target)
				status = 2
				continue
			}
			fmt.Fprintf(c.err, "gzip: %s already exists; do you wish to overwrite (y or n)? ", target)
			if answer, _ := readLine(bufio.NewReaderSize(oneByOne{c.in}, 16)); !strings.HasPrefix(strings.ToLower(answer), "y") {
				fmt.Fprintf(c.err, "\tnot overwritten\n")
				status = 2
				continue
			}
		}
		w, err := c.create(target, false)
		if err != nil {
			status = 1
			fmt.Fprintf(c.err, "gzip: %s: %s\n", target, err)
			continue
		}
		if !convert(name, r, w) {
			status = 1
			c.fs.Remove(c.cred(), c.abs(target), false, false)
		} else if !opts.has('k') {
			c.fs.Remove(c.cred(), c.abs(name), false, false)
		}
	}
	return status
}

// aliveReader stops with the command that reads from it.
type aliveReader struct {
	c *call
	r io.Reader
}

func (a *aliveReader) Read(p []byte) (int, error) {
	if !a.c.alive() {
		return 0, errInterrupt
	}
	return a.r.Read(p)
}

// Packages.

// Python without a script. The interpreters are in python.go and perl.go.

func (c *call) pythonPrompt() int {
	c.printf("Python %s on linux\nType \"help\", \"copyright\", \"credits\" or \"license\" for more information.\n", pyVersion)
	p := newPython(c, "<stdin>", "", []string{""})
	defer p.close()
	block := ""
	for {
		prompt := ">>> "
		if block != "" {
			prompt = "... "
		}
		line, err := c.tty.ReadLine(prompt, strings.HasPrefix(c.vars["TERM"].Str, "xterm"), nil)
		c.work.resume()
		switch {
		case errors.Is(err, errInterrupt):
			c.printf("KeyboardInterrupt\n")
			if c.ctx.Err() != nil {
				return 130
			}
			block = ""
			continue
		case err != nil:
			c.printf("\n")
			return 0
		}
		c.Record(line, true)
		c.tty.history.add(line)
		block += line + "\n"
		if len(block) < maxPySource && pyIncomplete(block, line) {
			continue
		}
		status, exits, _ := p.run(block, true)
		if exits {
			return status
		}
		if block = ""; !c.alive() {
			return 130
		}
	}
}

// pyIncomplete reports whether the prompt waits for more lines.
func pyIncomplete(block, last string) (incomplete bool) {
	if strings.TrimSpace(block) == "" {
		return false
	}
	defer func() {
		if e, ok := recover().(pySyntax); ok {
			incomplete = strings.Contains(e.message, "was never closed") || strings.Contains(e.message, "unterminated triple")
		}
	}()
	pyTokens(block)
	first := strings.TrimSpace(strings.SplitN(block, "\n", 2)[0])
	return strings.TrimSpace(last) != "" && (strings.HasSuffix(first, ":") || strings.HasPrefix(first, "@"))
}

// Smaller programs.

func detectVirt(c *call) int {
	c.printf("kvm\n")
	return 0
}

func dmidecode(c *call) int {
	if c.user.UID != 0 {
		c.printf("# dmidecode 3.5\n")
		io.WriteString(c.err, "/sys/firmware/dmi/tables/smbios_entry_point: Permission denied\nCan't read memory from /dev/mem\n")
		return 1
	}
	if len(c.args) == 3 && c.args[1] == "-s" {
		c.printf("%s\n", cmpOr(map[string]string{"system-manufacturer": "QEMU", "system-product-name": "KVM", "processor-version": cpuModel, "bios-vendor": "SeaBIOS"}[c.args[2]], "Not Specified"))
		return 0
	}
	c.printf("# dmidecode 3.5\nGetting SMBIOS data from sysfs.\nSMBIOS 2.8 present.\n11 structures occupying 542 bytes.\nTable at 0x000F5AF0.\n\nHandle 0x0000, DMI type 0, 24 bytes\nBIOS Information\n\tVendor: SeaBIOS\n\tVersion: 1.16.2-debian-1.16.2-1\n\tRelease Date: 04/01/2014\n\nHandle 0x0100, DMI type 1, 27 bytes\nSystem Information\n\tManufacturer: QEMU\n\tProduct Name: KVM\n\tVersion: pc-i440fx-8.1\n\nHandle 0x0400, DMI type 4, 42 bytes\nProcessor Information\n\tManufacturer: QEMU\n\tVersion: %s\n\tCore Count: %d\n\nHandle 0x7F00, DMI type 127, 4 bytes\nEnd Of Table\n\n", cpuModel, cpus)
	return 0
}

func sshdCommand(c *call) int {
	switch {
	case slices.Contains(c.args, "-V"):
		io.WriteString(c.err, opensshVersion+"\n")
	case slices.Contains(c.args, "-t") || slices.Contains(c.args, "-T"):
	default:
		io.WriteString(c.err, "sshd re-exec requires execution with an absolute path\n")
		return 1
	}
	return 0
}

const opensshVersion = "OpenSSH_9.6p1 Ubuntu-3ubuntu13.20, OpenSSL 3.0.13 30 Jan 2024"

func snap(c *call) int {
	c.printf("No snaps are installed yet. Try 'snap install hello-world'.\n")
	return 0
}

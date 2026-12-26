package shell

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"embed"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"path"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"honeypot/internal/vfs"
)

// The files of a real Ubuntu 24.04 server, taken from a container:
//
//	files.gz     every file with its mode, owner, size, date and package
//	texts.gz     contents of configuration files and scripts
//	packages.gz  installed packages
//	runs.gz      what programs print without arguments, and for --help and --version
//	help.gz      the help texts of bash
//	status.gz    the database of dpkg
//	available.gz packages that apt can install, with what they depend on
//	more.bin     contents of more files, see contents.go
//	lesshelp.txt, nanohelp.txt  the help screens of less and nano
//	py*, perl*   messages, help and modules of Python 3.12 and Perl 5.38
//	proc.gz      files in /proc and /sys that are the same on all machines
//
//go:embed image
var imageFiles embed.FS

func readImage(name string) []byte {
	file, err := imageFiles.Open("image/" + name + ".gz")
	if err != nil {
		panic(err)
	}
	r, err := gzip.NewReader(file)
	if err != nil {
		panic(err)
	}
	data, err := io.ReadAll(r)
	if err != nil {
		panic(err)
	}
	return data
}

// baseImage is the filesystem that all fake hosts have in common.
type baseImage struct {
	fs       *vfs.FS
	programs map[string]string // names by build ID
	packages map[string]string // package of a file
	paths    map[string]string // of the programs, by build ID
}

var loadBaseImage = sync.OnceValue(func() *baseImage {
	texts := map[string]string{}
	for data := readImage("texts"); len(data) > 0; {
		head, rest, _ := bytes.Cut(data, []byte("\n"))
		name, length, _ := strings.Cut(string(head), "\t")
		n, _ := strconv.Atoi(length)
		texts[name], data = string(rest[:n]), rest[n:]
	}
	base := &baseImage{fs: vfs.New(), programs: map[string]string{}, packages: map[string]string{}, paths: map[string]string{}}
	base.fs.Put("/", vfs.Info{Kind: vfs.Dir, Perm: 0o755}, "")
	packed := openPackedFiles()
	previous, owner := "", ""
	for line := range strings.Lines(string(readImage("files"))) {
		// Kind and mode, UID, GID, size, date, length shared with the path
		// before, rest of the path, link target, package.
		f := strings.Split(strings.TrimSuffix(line, "\n"), "\t")
		number := func(s string) int {
			n, _ := strconv.Atoi(s)
			return n
		}
		name := previous[:number(f[5])] + f[6]
		previous = name
		if f[8] != "=" {
			owner = f[8]
		}
		if owner != "" && f[0][0] != 'd' {
			base.packages[name] = owner
		}
		perm, _ := strconv.ParseUint(f[0][1:], 8, 16)
		info := vfs.Info{Perm: uint16(perm), UID: number(f[1]), GID: number(f[2]), Size: int64(number(f[3])), Target: f[7]}
		if f[4] != "" {
			info.ModTime = time.Unix(int64(number(f[4])), 0)
		}
		switch f[0][0] {
		case 'd':
			info.Kind = vfs.Dir
			base.fs.Put(name, info, "")
		case 'l':
			info.Kind = vfs.Symlink
			base.fs.Put(name, info, "")
		default:
			if text, ok := texts[name]; ok || info.Size == 0 {
				info.Size = int64(len(text))
				base.fs.Put(name, info, text)
			} else if f, ok := packed.files[name]; ok {
				info.Size = int64(f.size)
				base.fs.PutSource(name, info, func() vfs.Reader { return packed.open(f) })
			} else {
				base.program(base.fs, name, info)
			}
		}
	}
	base.putStatus()
	base.putKernel()
	return base
})

// putKernel adds the parts of /proc and /sys that all machines share.
func (b *baseImage) putKernel() {
	for data := readImage("proc"); len(data) > 0; {
		head, rest, _ := bytes.Cut(data, []byte("\n"))
		f := strings.Split(string(head), "\t")
		n, _ := strconv.Atoi(f[2])
		text := rest[:n:n]
		data = rest[n:]
		perm, _ := strconv.ParseUint(f[1], 8, 16)
		if name, isDir := strings.CutSuffix(f[0], "/"); isDir {
			b.fs.Put(name, vfs.Info{Kind: vfs.Dir, Perm: uint16(perm)}, "")
		} else {
			b.fs.PutGenerated(name, vfs.Info{Perm: uint16(perm)}, func() []byte { return text })
		}
	}
}

// putStatus writes the database of installed packages.
func (b *baseImage) putStatus() {
	b.fs.Put("/var/lib/dpkg/status", vfs.Info{Perm: 0o644}, statusFile()[1:])
}

// program adds a file whose contents only have to look right.
func (b *baseImage) program(fs *vfs.FS, name string, info vfs.Info) {
	head := ""
	kind := fillText
	switch extension := path.Ext(name); {
	case strings.HasPrefix(name, "/usr/bin/"), strings.HasPrefix(name, "/usr/sbin/"), strings.Contains(name, ".so"), extension == ".ko",
		strings.HasPrefix(name, "/usr/lib") && extension == "" && info.Perm&0o111 != 0:
		if fs == b.fs {
			id := string(programID(path.Base(name)))
			b.programs[id] = path.Base(name)
			if _, known := b.paths[id]; !known {
				b.paths[id] = name
			}
		}
		kind = fillProgram
	case extension == ".gz":
		head, kind = "\x1f\x8b\x08\x00\x00\x00\x00\x00\x02\x03", fillRandom
	case extension == ".zst":
		head, kind = "\x28\xb5\x2f\xfd\xa4", fillRandom
	case extension == ".pyc":
		head, kind = "\xcb\x0d\x0d\x0a\x00\x00\x00\x00", fillRandom
	case strings.HasPrefix(name, "/boot/initrd"):
		head, kind = "07070100000001000041ED000000000000000000000002", fillRandom
	case strings.HasPrefix(name, "/boot/vmlinuz"):
		head, kind = "MZ\xea\x07\x00\xc0\x07\x8c\xc8\x8e\xd8\x8e\xc0\x8e\xd0\x31\xe4\xfb\xfc\xbe", fillRandom
	case extension == ".cache" || extension == ".db" || extension == ".dat" || extension == ".mo" || extension == ".bin":
		kind = fillRandom
	}
	sum := keyedContent(name)
	seed, size := binary.LittleEndian.Uint64(sum[:]), info.Size
	fs.PutSource(name, info, func() vfs.Reader {
		if kind == fillProgram {
			return elfFiller(name, programID(path.Base(name)), size, seed)
		}
		f := &filler{head: head, kind: kind, seed: seed, size: size}
		if kind == fillText {
			f.comment = path.Ext(name) == ".py" || path.Ext(name) == ".pm" || path.Ext(name) == ".pl" || path.Ext(name) == ".conf"
		}
		return f
	})
}

type fillKind uint8

const (
	fillRandom fillKind = iota
	fillProgram
	fillText
)

const fillBlock = 4096

// filler makes up the contents of a file, the same ones every time.
type filler struct {
	head    string
	patches []overlay
	words   [2]int64 // where in a program text may be
	kind    fillKind
	comment bool
	seed    uint64
	size    int64
	pos     int64
	at      int64 // the block that is ready, plus 1
	block   [fillBlock]byte
}

var (
	fillWords   = strings.Fields("the of to and is in for that this be it as not with are or by from on if can an will file which when option value name set used any data function program default list string number use system only may directory key user must all return first length these version than each buffer output input")
	fillStrings = []string{"GLIBC_2.2.5", "GLIBC_2.3.4", "GLIBC_2.4", "GLIBC_2.14", "GLIBC_2.33", "GLIBC_2.34", "GLIBC_2.38", "libc.so.6", "__libc_start_main", "__stack_chk_fail", "__cxa_finalize", "/usr/share/locale", "usage: %s [options]", "out of memory", "%s: %s", ".text", ".rodata", ".eh_frame", "GCC: (Ubuntu 13.3.0-6ubuntu2~24.04) 13.3.0"}
)

func (f *filler) fill(block int64) {
	if f.at == block+1 {
		return
	}
	f.at = block + 1
	state := f.seed + uint64(block)*0x9e3779b97f4a7c15
	next := func() uint64 { // SplitMix64
		state += 0x9e3779b97f4a7c15
		z := state
		z = (z ^ z>>30) * 0xbf58476d1ce4e5b9
		z = (z ^ z>>27) * 0x94d049bb133111eb
		return z ^ z>>31
	}
	b := f.block[:]
	if f.kind == fillText {
		text := make([]byte, 0, fillBlock+100)
		for len(text) < fillBlock {
			if f.comment {
				text = append(text, "# "...)
			}
			for n := 5 + next()%8; n > 0; n-- {
				text = append(append(text, fillWords[next()%uint64(len(fillWords))]...), ' ')
			}
			text[len(text)-1] = '\n'
		}
		copy(b, text)
		b[fillBlock-1] = '\n'
	} else {
		for i := 0; i < fillBlock; i += 8 {
			v := next()
			if f.kind == fillProgram && v&3 == 0 {
				v = 0
			}
			binary.LittleEndian.PutUint64(b[i:], v)
		}
		if start := block * fillBlock; f.kind == fillProgram && start >= f.words[0] && start+fillBlock <= f.words[1] {
			for at := 100 + int(next()%200); at < fillBlock-100; at += 300 + int(next()%900) {
				s := fillStrings[next()%uint64(len(fillStrings))]
				b[at-1] = 0
				copy(b[at:], s)
				b[at+len(s)] = 0
			}
		}
	}
	if block == 0 {
		copy(b, f.head)
	}
	for _, p := range f.patches {
		if offset := p.at - block*fillBlock; offset < 0 && -offset < int64(len(p.data)) {
			copy(b, p.data[-offset:])
		} else if offset >= 0 && offset < fillBlock {
			copy(b[offset:], p.data)
		}
	}
}

func (f *filler) ReadAt(p []byte, pos int64) (int, error) {
	n := 0
	for n < len(p) && pos >= 0 && pos < f.size {
		f.fill(pos / fillBlock)
		part := f.block[pos%fillBlock:]
		part = part[:min(int64(len(part)), f.size-pos)]
		done := copy(p[n:], part)
		n += done
		pos += int64(done)
	}
	if n < len(p) {
		return n, io.EOF
	}
	return n, nil
}

func (f *filler) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	n, _ := f.ReadAt(p, f.pos)
	if f.pos += int64(n); n == 0 {
		return 0, io.EOF
	}
	return n, nil
}

type debPackage struct{ name, version, arch, size, priority, summary, section string }

var packages = sync.OnceValue(func() []debPackage {
	var list []debPackage
	scanner := bufio.NewScanner(bytes.NewReader(readImage("packages")))
	for scanner.Scan() {
		if f := strings.SplitN(scanner.Text(), "\t", 6); len(f) == 6 {
			p := debPackage{f[0], f[1], f[2], f[3], f[4], f[5], ""}
			if control := p.control(); strings.Contains(control, "\nMulti-Arch: same\n") {
				p.name += ":" + p.arch
			}
			list = append(list, p)
		}
	}
	return list
})

// recording is what a real program printed.
type recording struct {
	out, err string
	status   int
}

// recordings are found by the command line.
var recordings = sync.OnceValue(func() map[string]recording {
	var list [][5]any
	if err := json.Unmarshal(readImage("runs"), &list); err != nil {
		panic(err)
	}
	all := make(map[string]recording, len(list))
	for _, r := range list {
		name, args := r[0].(string), r[1].(string)
		if args != "" {
			name += " " + args
		}
		all[name] = recording{r[2].(string), r[3].(string), int(r[4].(float64))}
	}
	return all
})

// blank stands in recordings for what depends on the machine or the time. The
// programs were recorded on another one.
var blank = regexp.MustCompile("\x01(t:[^\x01]+|blocks|cwd|disk|free|h|ip|k|m|mac|mem|n|net|p|pk|tty|u|uid|up|ups|v)\x01")

// fillIn puts in what holds for this machine now.
func (c *call) fillIn(text string) string {
	if !strings.Contains(text, "\x01") {
		return text
	}
	return blank.ReplaceAllStringFunc(text, func(found string) string {
		name := strings.Trim(found, "\x01")
		if layout, ok := strings.CutPrefix(name, "t:"); ok {
			return time.Now().UTC().Format(layout)
		}
		up := c.Host.uptime()
		days, hours, minutes := int(up.Hours())/24, int(up.Hours())%24, int(up.Minutes())%60
		switch name {
		case "blocks", "disk":
			for _, d := range c.disks() {
				if d.at != "/" {
					continue
				}
				if name == "blocks" {
					return strconv.FormatInt(d.avail/4, 10)
				}
				return fmt.Sprintf("%s / %s (%d%%)", humanSize(d.used*1024), humanSize(d.total*1024), (d.used*100+d.used+d.avail-1)/(d.used+d.avail))
			}
			return ""
		case "free":
			return fmt.Sprintf("%.1fG", float64(c.Host.memory().free)/(1<<20))
		case "cwd":
			return c.cwd
		case "h":
			return c.hostname()
		case "ip":
			return c.ownPrefix().Addr().String()
		case "net":
			return c.ownPrefix().Masked().String()
		case "k":
			return kernel
		case "v":
			return kernelVersion
		case "m":
			return c.Host.boot.UTC().Format("2006-01-02 15:04:05.000000000")
		case "mac":
			return c.Host.macAddress()
		case "mem":
			return fmt.Sprintf("%dMiB / %dMiB", c.Host.memory().used()/1024, memTotal/1024)
		case "n":
			return c.user.Name
		case "uid":
			return itoa(c.user.UID)
		case "p":
			return itoa(c.self)
		case "pk":
			return itoa(len(c.installed()))
		case "tty":
			return "/dev/" + cmpOr(c.terminal, "pts/0")
		case "u":
			return strings.Repeat("-", len(c.user.Name+"@"+c.hostname()))
		case "up":
			parts := []string{}
			for _, part := range []struct {
				n    int
				unit string
			}{{days, "day"}, {hours, "hour"}, {minutes, "min"}} {
				if part.n > 0 {
					parts = append(parts, itoa(part.n)+" "+part.unit+map[bool]string{true: "s"}[part.n > 1])
				}
			}
			return strings.Join(parts, ", ")
		default: // ups
			text := fmt.Sprintf("%dh %dm", hours, minutes)
			if days > 0 {
				text = itoa(days) + "d " + text
			}
			return text
		}
	})
}

// replay prints what a real program did.
func (c *call) replay(command string) bool {
	r, ok := recordings()[command]
	if ok {
		io.WriteString(c.out, c.fillIn(r.out))
		io.WriteString(c.err, c.fillIn(r.err))
		c.status = r.status
	}
	return ok
}

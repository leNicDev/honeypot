package shell

import (
	"bytes"
	"crypto/md5"
	"encoding/binary"
	"encoding/hex"
	"hash"
	"io"
	"path"
	"strings"
	"sync"

	"honeypot/internal/vfs"
)

// Made-up programs have headers that readelf and disassemblers accept, in case
// somebody copies one to another machine. The build ID, which is always at the
// same place, tells which command to run, wherever a file has been copied to.
const (
	interpreter   = "/lib64/ld-linux-x86-64.so.2"
	noteAt        = 0x368
	buildNote     = "\x04\x00\x00\x00\x14\x00\x00\x00\x03\x00\x00\x00GNU\x00"
	buildIDAt     = noteAt + len(buildNote)
	programHeader = buildIDAt + 20 // what must be read of a file to find it
)

// identity returns the build ID of a made-up program from the start of the
// file, or "".
func identity(data []byte) string {
	if len(data) < programHeader || string(data[:4]) != "\x7fELF" || string(data[noteAt:buildIDAt]) != buildNote {
		return ""
	}
	return string(data[buildIDAt:programHeader])
}

// overlay is a part of a made-up file that is not random.
type overlay struct {
	at   int64
	data []byte
}

var elfSymbols = strings.Fields("__libc_start_main __cxa_finalize __cxa_atexit abort __errno_location strncmp exit fwrite getenv dcgettext strlen __stack_chk_fail printf __overflow strrchr lseek memset close memcmp fputs_unlocked calloc strcmp malloc realloc __printf_chk memcpy free setlocale getopt_long bindtextdomain open read write error fflush textdomain memmove __fprintf_chk strchr ferror_unlocked nl_langinfo")

type elfSection struct {
	name       string
	kind       uint32
	flags      uint64
	at, size   int64
	link, info uint32
	align      uint64
	entry      uint64
}

// elfFile lays out a program or library of a size. text is what strings shows
// of it besides the names of functions.
func elfFile(id []byte, size int64, libs []string, text string) (patches []overlay, noise [2]int64) {
	le := binary.LittleEndian
	put := func(fields ...any) []byte {
		var b bytes.Buffer
		for _, field := range fields {
			_ = binary.Write(&b, le, field)
		}
		return b.Bytes()
	}
	add := func(at int64, data []byte) { patches = append(patches, overlay{at, data}) }

	names := "\x00.interp\x00.note.gnu.property\x00.note.gnu.build-id\x00.note.ABI-tag\x00.dynsym\x00.dynstr\x00.init\x00.text\x00.fini\x00.rodata\x00.eh_frame\x00.init_array\x00.fini_array\x00.dynamic\x00.got\x00.data\x00.bss\x00.comment\x00.shstrtab\x00"
	const sections = 20
	headers := size - sections*64
	namesAt := headers - int64(len(names)+7)&^7
	comment := "GCC: (Ubuntu 13.3.0-6ubuntu2~24.04) 13.3.0\x00"
	commentAt := namesAt - int64(len(comment)+7)&^7
	if commentAt < 0x2400 { // too small for all this, such as an object file
		head := make([]byte, programHeader)
		copy(head, put([]byte("\x7fELF\x02\x01\x01\x00\x00\x00\x00\x00\x00\x00\x00\x00"), uint16(1), uint16(62), uint32(1), uint64(0), uint64(0), uint64(0), uint32(0), uint16(64), uint16(0), uint16(0), uint16(64), uint16(0), uint16(0)))
		copy(head[noteAt:], buildNote+string(id))
		add(0, head)
		return patches, [2]int64{int64(programHeader), size}
	}

	big := size > 1<<16
	count, textAt, dataSize := 12, int64(0x1000), int64(0x250)
	if big {
		count, textAt, dataSize = len(elfSymbols), 0x2000, 0x1300
	}
	// The names of libraries and functions.
	dynstr := "\x00"
	name := func(s string) uint32 {
		at := len(dynstr)
		dynstr += s + "\x00"
		return uint32(at)
	}
	var needed []uint32
	for _, lib := range libs {
		needed = append(needed, name(lib))
	}
	dynsym := make([]byte, 24)
	for _, symbol := range elfSymbols[:count] {
		dynsym = append(dynsym, put(name(symbol), uint8(0x12), uint8(0), uint16(0), uint64(0), uint64(0))...)
	}
	symAt := int64(0x3b0)
	strAt := symAt + int64(len(dynsym))

	dataAt := (commentAt - dataSize) &^ 7
	constAt := (textAt + (dataAt-textAt)*3/5) &^ 4095
	frameAt := (constAt + (dataAt-constAt)*4/5) &^ 7
	shift := int64(0x1000)
	dynamicAt := dataAt + 16
	dynamic := []byte{}
	for _, lib := range needed {
		dynamic = append(dynamic, put(uint64(1), uint64(lib))...)
	}
	dynamic = append(dynamic, put(uint64(12), textAt, uint64(5), strAt, uint64(6), symAt, uint64(10), uint64(len(dynstr)), uint64(11), uint64(24), uint64(21), uint64(0), uint64(30), uint64(8), uint64(0x6ffffffb), uint64(0x08000001), uint64(0), uint64(0))...)
	gotAt := dynamicAt + int64(len(dynamic))
	globalAt := gotAt + 0x40
	codeEnd := constAt - 0x20

	segment := func(kind, flags uint32, at, address, length, memory int64, align uint64) []byte {
		return put(kind, flags, at, address, address, length, memory, align)
	}
	var program []byte
	const segments = 11
	for _, s := range [][]byte{
		segment(6, 4, 64, 64, segments*56, segments*56, 8),
		segment(3, 4, 0x318, 0x318, int64(len(interpreter)+1), int64(len(interpreter)+1), 1),
		segment(1, 4, 0, 0, strAt+int64(len(dynstr)), strAt+int64(len(dynstr)), 4096),
		segment(1, 5, textAt, textAt, codeEnd+13-textAt, codeEnd+13-textAt, 4096),
		segment(1, 4, constAt, constAt, dataAt-constAt, dataAt-constAt, 4096),
		segment(1, 6, dataAt, dataAt+shift, commentAt-dataAt, commentAt-dataAt+0x1298, 4096),
		segment(2, 6, dynamicAt, dynamicAt+shift, int64(len(dynamic)), int64(len(dynamic)), 8),
		segment(4, 4, 0x338, 0x338, 0x30, 0x30, 8),
		segment(4, 4, noteAt, noteAt, 0x44, 0x44, 4),
		segment(0x6474e551, 6, 0, 0, 0, 0, 16),
		segment(0x6474e552, 4, dataAt, dataAt+shift, globalAt-dataAt, globalAt-dataAt, 1),
	} {
		program = append(program, s...)
	}

	head := make([]byte, strAt)
	copy(head, put([]byte("\x7fELF\x02\x01\x01\x00\x00\x00\x00\x00\x00\x00\x00\x00"), uint16(3), uint16(62), uint32(1), textAt+0x40, uint64(64), headers, uint32(0), uint16(64), uint16(56), uint16(segments), uint16(64), uint16(sections), uint16(sections-1)))
	copy(head[64:], program)
	copy(head[0x318:], interpreter)
	copy(head[0x338:], "\x04\x00\x00\x00\x20\x00\x00\x00\x05\x00\x00\x00GNU\x00\x02\x00\x00\xc0\x04\x00\x00\x00\x03\x00\x00\x00\x00\x00\x00\x00\x02\x80\x00\xc0\x04\x00\x00\x00\x01\x00\x00\x00")
	copy(head[noteAt:], buildNote+string(id))
	copy(head[0x38c:], "\x04\x00\x00\x00\x10\x00\x00\x00\x01\x00\x00\x00GNU\x00\x00\x00\x00\x00\x03\x00\x00\x00\x02\x00\x00\x00")
	copy(head[symAt:], dynsym)
	add(0, append(append(head, dynstr...), make([]byte, max(0, textAt-strAt-int64(len(dynstr))))...))

	const start = "\xf3\x0f\x1e\xfa\x31\xed\x49\x89\xd1\x5e\x48\x89\xe2\x48\x83\xe4\xf0\x50\x54\x45\x31\xc0\x31\xc9\x48\x8d\x3d"
	initial := "\xf3\x0f\x1e\xfa\x48\x83\xec\x08\x48\x8b\x05" + string(put(uint32(gotAt+shift-textAt-15))) + "\x48\x85\xc0\x74\x02\xff\xd0\x48\x83\xc4\x08\xc3"
	add(textAt, append([]byte(initial), make([]byte, 0x40-len(initial))...))
	add(textAt+0x40, []byte(start))
	add(codeEnd, append([]byte("\xf3\x0f\x1e\xfa\x48\x83\xec\x08\x48\x83\xc4\x08\xc3"), make([]byte, 0x20-13)...))
	if room := frameAt - constAt - 8; room > 0 {
		constants := "\x01\x00\x02\x00\x00\x00\x00\x00" + strings.ReplaceAll(text, "\n", "\n\x00")
		add(constAt, []byte(constants[:min(int64(len(constants)), room)]))
	}
	add(dataAt, put(textAt+0x120, textAt+0xe0))
	add(dynamicAt, dynamic)
	add(gotAt, make([]byte, commentAt-gotAt))
	add(commentAt, append([]byte(comment), make([]byte, namesAt-commentAt-int64(len(comment)))...))
	add(namesAt, append([]byte(names), make([]byte, headers-namesAt-int64(len(names)))...))

	const alloc, write, code = 2, 1, 4
	table := make([]byte, 64)
	for _, s := range []elfSection{
		{".interp", 1, alloc, 0x318, int64(len(interpreter) + 1), 0, 0, 1, 0},
		{".note.gnu.property", 7, alloc, 0x338, 0x30, 0, 0, 8, 0},
		{".note.gnu.build-id", 7, alloc, noteAt, 0x24, 0, 0, 4, 0},
		{".note.ABI-tag", 7, alloc, 0x38c, 0x20, 0, 0, 4, 0},
		{".dynsym", 11, alloc, symAt, int64(len(dynsym)), 6, 1, 8, 24},
		{".dynstr", 3, alloc, strAt, int64(len(dynstr)), 0, 0, 1, 0},
		{".init", 1, alloc | code, textAt, 0x1b, 0, 0, 4, 0},
		{".text", 1, alloc | code, textAt + 0x40, codeEnd - textAt - 0x40, 0, 0, 16, 0},
		{".fini", 1, alloc | code, codeEnd, 13, 0, 0, 4, 0},
		{".rodata", 1, alloc, constAt, frameAt - constAt, 0, 0, 32, 0},
		{".eh_frame", 1, alloc, frameAt, dataAt - frameAt, 0, 0, 8, 0},
		{".init_array", 14, alloc | write, dataAt, 8, 0, 0, 8, 8},
		{".fini_array", 15, alloc | write, dataAt + 8, 8, 0, 0, 8, 8},
		{".dynamic", 6, alloc | write, dynamicAt, int64(len(dynamic)), 6, 0, 8, 16},
		{".got", 1, alloc | write, gotAt, 0x40, 0, 0, 8, 8},
		{".data", 1, alloc | write, globalAt, commentAt - globalAt, 0, 0, 32, 0},
		{".bss", 8, alloc | write, commentAt, 0x1298, 0, 0, 32, 0},
		{".comment", 1, 0x30, commentAt, int64(len(comment)), 0, 0, 1, 1},
		{".shstrtab", 3, 0, namesAt, int64(len(names)), 0, 0, 1, 0},
	} {
		address := s.at
		switch {
		case s.flags&alloc == 0:
			address = 0
		case s.flags&write != 0:
			address += shift
		}
		table = append(table, put(uint32(strings.Index(names, "\x00"+s.name+"\x00")+1), s.kind, s.flags, address, s.at, s.size, s.link, s.info, s.align, s.entry)...)
	}
	add(headers, table)
	return patches, [2]int64{constAt, frameAt}
}

// elfFiller makes up a program or library.
func elfFiller(name string, id []byte, size int64, seed uint64) *filler {
	base := path.Base(name)
	text := ""
	if r, ok := recordings()[base+" --help"]; ok {
		text += r.out
	}
	if r, ok := recordings()[base+" --version"]; ok {
		text += r.out
	}
	f := &filler{kind: fillProgram, seed: seed, size: size}
	f.patches, f.words = elfFile(id, size, strings.Fields(cmpOr(libraries[base], "libc.so.6")), text)
	return f
}

// packageMD5 is the MD5 hash, except that the made-up files of packages, and
// copies of them, have the one that is in the lists of dpkg.
type packageMD5 struct {
	hash.Hash
	head []byte
	size int64
}

func newMD5() hash.Hash { return &packageMD5{Hash: md5.New()} }

func (h *packageMD5) Write(b []byte) (int, error) {
	if room := programHeader - len(h.head); room > 0 {
		h.head = append(h.head, b[:min(room, len(b))]...)
	}
	h.size += int64(len(b))
	return h.Hash.Write(b)
}

func (h *packageMD5) Sum(b []byte) []byte {
	sum := h.Hash.Sum(nil)
	base := loadBaseImage()
	if name, ok := base.paths[identity(h.head)]; ok {
		if info, err := base.fs.Stat(vfs.Cred{}, name, true); err == nil && info.Size == h.size && string(base.madeUpSum(name)) == string(sum) {
			if listed := base.listedSum(name); listed != nil {
				sum = listed
			}
		}
	}
	return append(b, sum...)
}

func md5Sum(data []byte) []byte {
	h := newMD5()
	h.Write(data)
	return h.Sum(nil)
}

var madeUpSums sync.Map // by path

// madeUpSum returns the MD5 sum of what we have for a file.
func (b *baseImage) madeUpSum(name string) []byte {
	if sum, ok := madeUpSums.Load(name); ok {
		return sum.([]byte)
	}
	r, err := b.fs.Open(vfs.Cred{}, name)
	if err != nil {
		return nil
	}
	h := md5.New()
	_, _ = io.Copy(h, r)
	sum := h.Sum(nil)
	madeUpSums.Store(name, sum)
	return sum
}

// listedSum returns the MD5 sum of a file that its package has.
func (b *baseImage) listedSum(name string) []byte {
	for _, suffix := range []string{"", ":amd64"} {
		r, err := b.fs.Open(vfs.Cred{}, "/var/lib/dpkg/info/"+strings.TrimSuffix(b.packages[name], ":amd64")+suffix+".md5sums")
		if err != nil {
			continue
		}
		list, _ := io.ReadAll(r)
		for line := range strings.Lines(string(list)) {
			sum, file, _ := strings.Cut(strings.TrimSpace(line), "  ")
			if file == name[1:] || "usr/"+file == name[1:] {
				if raw, err := hex.DecodeString(sum); err == nil {
					return raw
				}
			}
		}
	}
	return nil
}

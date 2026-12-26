package shell

import (
	"bytes"
	"compress/flate"
	"encoding/binary"
	"io"
	"strconv"
	"strings"
	"sync"

	"honeypot/internal/vfs"
)

// image/more.bin has the contents of files that are only unpacked when
// somebody reads them: compressed blocks of many files each, after a list of
// the files.

type packedFile struct {
	block, start, size int
}

type packedFiles struct {
	files  map[string]packedFile
	data   []byte
	blocks []packedBlock

	mu     sync.Mutex
	recent []*unpackedBlock
}

type packedBlock struct{ start, length, size int }

type unpackedBlock struct {
	number int
	data   []byte
}

func openPackedFiles() *packedFiles {
	data, err := imageFiles.ReadFile("image/more.bin")
	if err != nil {
		panic(err)
	}
	number := func(at int) int { return int(binary.LittleEndian.Uint32(data[at:])) }
	p := &packedFiles{files: map[string]packedFile{}, data: data}
	names, at := number(0), 8+8*number(4)
	start := at + names
	for i := range number(4) {
		b := packedBlock{start, number(8 + 8*i), number(12 + 8*i)}
		p.blocks = append(p.blocks, b)
		start += b.length
	}
	list, err := io.ReadAll(flate.NewReader(bytes.NewReader(data[at : at+names])))
	if err != nil {
		panic(err)
	}
	for line := range strings.Lines(string(list)) {
		f := strings.Split(strings.TrimSuffix(line, "\n"), "\t")
		var n [3]int
		for i := range n {
			n[i], _ = strconv.Atoi(f[i+1])
		}
		p.files[f[0]] = packedFile{n[0], n[1], n[2]}
	}
	return p
}

// block unpacks a block, or takes it from the few that were used last.
func (p *packedFiles) block(number int) []byte {
	p.mu.Lock()
	defer p.mu.Unlock()
	for i, b := range p.recent {
		if b.number == number {
			copy(p.recent[1:i+1], p.recent[:i])
			p.recent[0] = b
			return b.data
		}
	}
	b := p.blocks[number]
	data := make([]byte, b.size)
	if _, err := io.ReadFull(flate.NewReader(bytes.NewReader(p.data[b.start:b.start+b.length])), data); err != nil {
		panic(err)
	}
	p.recent = append([]*unpackedBlock{{number, data}}, p.recent[:min(len(p.recent), 15)]...)
	return data
}

func (p *packedFiles) open(f packedFile) vfs.Reader {
	return bytes.NewReader(p.block(f.block)[f.start : f.start+f.size])
}

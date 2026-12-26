// Not part of golang.org/x/crypto, see README.md.

package ssh

import (
	"bytes"
	"compress/zlib"
	"errors"
	"io"
	"sync/atomic"
)

// compressionDelayed starts after the client has logged in.
const compressionDelayed = "zlib@openssh.com"

// compressedCipher adds compression to a packetCipher that is used in one
// direction.
type compressedCipher struct {
	packetCipher
	loggedIn *atomic.Bool

	out     bytes.Buffer
	deflate *zlib.Writer
	inflate inflater
}

func (c *compressedCipher) writeCipherPacket(seqNum uint32, w io.Writer, rand io.Reader, packet []byte) error {
	if !c.loggedIn.Load() {
		if packet[0] == msgUserAuthSuccess {
			c.loggedIn.Store(true)
		}
		return c.packetCipher.writeCipherPacket(seqNum, w, rand, packet)
	}
	c.out.Reset()
	if c.deflate == nil {
		c.deflate, _ = zlib.NewWriterLevel(&c.out, zlib.BestSpeed)
	}
	if _, err := c.deflate.Write(packet); err != nil {
		return err
	}
	if err := c.deflate.Flush(); err != nil {
		return err
	}
	return c.packetCipher.writeCipherPacket(seqNum, w, rand, c.out.Bytes())
}

func (c *compressedCipher) readCipherPacket(seqNum uint32, r io.Reader) ([]byte, error) {
	packet, err := c.packetCipher.readCipherPacket(seqNum, r)
	if err != nil || !c.loggedIn.Load() {
		return packet, err
	}
	return c.inflate.packet(packet)
}

// inflater decompresses a zlib stream that arrives in packets. compress/flate
// cannot do that: it holds back output until a full flush, but SSH clients do
// partial ones.
type inflater struct {
	in      []byte // not decoded yet
	pos     uint   // in bits
	short   bool   // ran out of input
	started bool
	block   bool // inside a compressed block, with these codes
	lengths huffman
	dists   huffman
	window  []byte
}

const (
	inflateWindow = 32 << 10
	inflateRest   = 8 // bytes that a flush may leave undecoded
)

var errInflate = errors.New("ssh: invalid compressed data")

// packet decompresses one packet.
func (z *inflater) packet(data []byte) ([]byte, error) {
	z.in = append(z.in, data...)
	if !z.started {
		if len(z.in) < 2 || z.in[0]&15 != 8 || z.in[1]&32 != 0 || (int(z.in[0])<<8+int(z.in[1]))%31 != 0 {
			return nil, errInflate
		}
		z.started, z.pos = true, 16
	}
	old := len(z.window)
	for {
		// A step that lacks input is undone and repeated with the next packet.
		mark := z.pos
		z.short = false
		if !z.step() {
			return nil, errInflate
		}
		if z.short {
			z.pos = mark
			break
		}
		if len(z.window)-old > maxPacket {
			return nil, errInflate
		}
	}
	z.in = append(z.in[:0], z.in[z.pos/8:]...)
	z.pos %= 8
	if len(z.in) > inflateRest {
		return nil, errInflate
	}
	out := bytes.Clone(z.window[old:])
	if n := len(z.window) - inflateWindow; n > 0 {
		z.window = append(z.window[:0], z.window[n:]...)
	}
	return out, nil
}

func (z *inflater) bits(n uint) int {
	if z.pos+n > uint(len(z.in))*8 {
		z.short = true
		return 0
	}
	v := 0
	for i := range n {
		v |= int(z.in[z.pos/8]>>(z.pos%8)&1) << i
		z.pos++
	}
	return v
}

// step decodes the start of a block, or one symbol. It reports whether the
// data is valid.
func (z *inflater) step() bool {
	if !z.block {
		if z.bits(1) == 1 && !z.short {
			return false // SSH streams do not end
		}
		switch kind := z.bits(2); {
		case z.short:
			return true
		case kind == 0:
			z.pos = (z.pos + 7) &^ 7
			n, inverse := z.bits(16), z.bits(16)
			if z.short {
				return true
			}
			start := z.pos / 8
			if n != inverse^0xffff {
				return false
			}
			if start+uint(n) > uint(len(z.in)) {
				z.short = true
				return true
			}
			z.window = append(z.window, z.in[start:start+uint(n)]...)
			z.pos += uint(n) * 8
		case kind == 1:
			z.lengths, z.dists, z.block = fixedLengths, fixedDists, true
		case kind == 2:
			return z.readCodes()
		default:
			return false
		}
		return true
	}

	symbol, ok := z.lengths.decode(z)
	switch {
	case z.short:
		return true
	case !ok || symbol > 285:
		return false
	case symbol < 256:
		z.window = append(z.window, byte(symbol))
		return true
	case symbol == 256:
		z.block = false
		return true
	}
	length := symbol - 257
	switch {
	case length == 28:
		length = 258
	case length < 8:
		length += 3
	default:
		extra := uint(length/4 - 1)
		length = (4+length%4)<<extra + 3 + z.bits(extra)
	}
	dist, ok := z.dists.decode(z)
	if z.short {
		return true
	}
	if !ok || dist > 29 {
		return false
	}
	if dist > 3 {
		extra := uint(dist/2 - 1)
		dist = (2+dist%2)<<extra + z.bits(extra)
	}
	if dist++; z.short {
		return true
	}
	if dist > len(z.window) {
		return false
	}
	for range length {
		z.window = append(z.window, z.window[len(z.window)-dist])
	}
	return true
}

// readCodes reads the codes at the start of a dynamic block.
func (z *inflater) readCodes() bool {
	lengths, dists, codes := z.bits(5)+257, z.bits(5)+1, z.bits(4)+4
	var sizes [320]byte
	for i := range codes {
		sizes[[]byte{16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15}[i]] = byte(z.bits(3))
	}
	if z.short {
		return true
	}
	if lengths > 286 || dists > 30 {
		return false
	}
	code := newHuffman(sizes[:19])
	clear(sizes[:])
	for i := 0; i < lengths+dists; {
		symbol, ok := code.decode(z)
		if z.short {
			return true
		}
		if !ok {
			return false
		}
		size, repeat := byte(symbol), 1
		switch symbol {
		case 16:
			if i == 0 {
				return false
			}
			size, repeat = sizes[i-1], 3+z.bits(2)
		case 17:
			size, repeat = 0, 3+z.bits(3)
		case 18:
			size, repeat = 0, 11+z.bits(7)
		}
		if z.short {
			return true
		}
		if i+repeat > lengths+dists {
			return false
		}
		for range repeat {
			sizes[i] = size
			i++
		}
	}
	z.lengths, z.dists, z.block = newHuffman(sizes[:lengths]), newHuffman(sizes[lengths:lengths+dists]), true
	return true
}

// huffman is a canonical code: how many codes there are of each size, and
// their symbols in order.
type huffman struct {
	count   [16]int
	symbols []int
}

func newHuffman(sizes []byte) huffman {
	var h huffman
	for size := byte(1); size < 16; size++ {
		for symbol, s := range sizes {
			if s == size {
				h.count[size]++
				h.symbols = append(h.symbols, symbol)
			}
		}
	}
	return h
}

func (h *huffman) decode(z *inflater) (int, bool) {
	code, first, index := 0, 0, 0
	for size := 1; size < 16; size++ {
		code |= z.bits(1)
		if z.short {
			return 0, false
		}
		count := h.count[size]
		if code < first+count {
			if code < first || index+code-first >= len(h.symbols) {
				return 0, false
			}
			return h.symbols[index+code-first], true
		}
		index, first = index+count, (first+count)<<1
		code <<= 1
	}
	return 0, false
}

var fixedLengths, fixedDists = func() (huffman, huffman) {
	var sizes [288]byte
	for i := range sizes {
		switch {
		case i < 144, i >= 280:
			sizes[i] = 8
		case i < 256:
			sizes[i] = 9
		default:
			sizes[i] = 7
		}
	}
	return newHuffman(sizes[:]), newHuffman(bytes.Repeat([]byte{5}, 30))
}()

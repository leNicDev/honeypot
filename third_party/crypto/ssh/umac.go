// Not part of golang.org/x/crypto, see README.md.

package ssh

import (
	"crypto/aes"
	"crypto/cipher"
	"encoding/binary"
	"hash"
	"math/bits"
)

// The MACs that OpenSSH prefers.
const (
	UMAC64       = "umac-64@openssh.com"
	UMAC128      = "umac-128@openssh.com"
	UMAC64ETM    = "umac-64-etm@openssh.com"
	UMAC128ETM   = "umac-128-etm@openssh.com"
	HMACSHA1ETM  = "hmac-sha1-etm@openssh.com"
	umacBlock    = 1024
	umacKeySize  = 16
	umacPrime64  = 1<<64 - 59
	umacPrime36  = 1<<36 - 5
	umacPolyMask = 0x01ffffff01ffffff
)

// umac computes the MAC of RFC 4418. As a hash.Hash it gets the packet's
// sequence number, which serves as the nonce, in the first four bytes.
type umac struct {
	size int // 8 or 16
	pad  cipher.Block
	l1   []uint32
	l2   []uint64
	l3a  []uint64
	l3b  []uint32
	data []byte
}

func newUMAC(size int) func(key []byte) hash.Hash {
	return func(key []byte) hash.Hash {
		block, err := aes.NewCipher(key)
		if err != nil {
			panic(err)
		}
		derive := func(index byte, n int) []byte {
			var out []byte
			for i := byte(1); len(out) < n; i++ {
				b := make([]byte, 16)
				b[7], b[15] = index, i
				// More than 255 blocks are never needed: the largest key has 67.
				block.Encrypt(b, b)
				out = append(out, b...)
			}
			return out[:n]
		}
		u := &umac{size: size}
		if u.pad, err = aes.NewCipher(derive(0, 16)); err != nil {
			panic(err)
		}
		rounds := size / 4
		be := binary.BigEndian
		for k := derive(1, umacBlock+(rounds-1)*16); len(k) > 0; k = k[4:] {
			u.l1 = append(u.l1, be.Uint32(k))
		}
		for k := derive(2, rounds*24); len(k) > 0; k = k[24:] {
			u.l2 = append(u.l2, be.Uint64(k)&umacPolyMask)
		}
		for k := derive(3, rounds*64); len(k) > 0; k = k[8:] {
			u.l3a = append(u.l3a, be.Uint64(k)%umacPrime36)
		}
		for k := derive(4, rounds*4); len(k) > 0; k = k[4:] {
			u.l3b = append(u.l3b, be.Uint32(k))
		}
		return u
	}
}

func (u *umac) Write(p []byte) (int, error) {
	u.data = append(u.data, p...)
	return len(p), nil
}

func (u *umac) Reset()         { u.data = u.data[:0] }
func (u *umac) Size() int      { return u.size }
func (u *umac) BlockSize() int { return umacBlock }

func (u *umac) Sum(in []byte) []byte {
	var nonce [8]byte
	copy(nonce[4:], u.data)
	return u.sum(in, nonce, u.data[4:])
}

func (u *umac) sum(in []byte, nonce [8]byte, msg []byte) []byte {
	var pad [16]byte
	copy(pad[:], nonce[:])
	half := 0
	if u.size == 8 { // each block of the pad serves two nonces
		half = int(nonce[7]&1) * 8
		pad[7] &^= 1
	}
	u.pad.Encrypt(pad[:], pad[:])
	for i := range u.size / 4 {
		word := binary.BigEndian.Uint32(pad[half+4*i:]) ^ u.hash(i, msg)
		in = binary.BigEndian.AppendUint32(in, word)
	}
	return in
}

// hash is one of the independent universal hashes that make up the tag.
func (u *umac) hash(round int, msg []byte) uint32 {
	key := u.l1[4*round:]
	var y, first uint64
	y = 1
	blocks := 0
	for {
		n := min(len(msg), umacBlock)
		v := umacNH(key, msg[:n])
		if msg = msg[n:]; blocks == 0 {
			first = v
		}
		if blocks++; blocks > 1 || len(msg) > 0 {
			y = umacPoly(u.l2[round], y, v)
		}
		if len(msg) == 0 {
			break
		}
	}
	if blocks == 1 {
		y = first
	}
	var sum uint64
	for i := range 4 { // the upper 64 bits of the input are always 0
		sum += y >> (48 - 16*i) & 0xffff * u.l3a[8*round+4+i] % umacPrime36
	}
	return uint32(sum%umacPrime36) ^ u.l3b[round]
}

func umacNH(key []uint32, msg []byte) uint64 {
	sum := uint64(len(msg)) * 8
	for first := true; first || len(msg) > 0; first = false {
		var m [32]byte
		msg = msg[copy(m[:], msg):]
		for i := range 4 {
			a := binary.LittleEndian.Uint32(m[4*i:]) + key[i]
			b := binary.LittleEndian.Uint32(m[4*i+16:]) + key[i+4]
			sum += uint64(a) * uint64(b)
		}
		key = key[8:]
	}
	return sum
}

func umacPoly(key, y, m uint64) uint64 {
	if m >= 1<<64-1<<32 {
		y = umacMulAdd(key, y, umacPrime64-1)
		m -= 59
	}
	return umacMulAdd(key, y, m)
}

// umacMulAdd returns a*b+c modulo umacPrime64.
func umacMulAdd(a, b, c uint64) uint64 {
	hi, lo := bits.Mul64(a, b)
	lo, carry := bits.Add64(lo, c, 0)
	_, rem := bits.Div64((hi+carry)%umacPrime64, lo, umacPrime64)
	return rem
}

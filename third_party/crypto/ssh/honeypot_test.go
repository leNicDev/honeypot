// Not part of golang.org/x/crypto, see README.md.

package ssh

import (
	"bytes"
	"compress/zlib"
	"encoding/hex"
	"math/rand/v2"
	"strings"
	"testing"
)

// The test vectors of RFC 4418.
func TestUMAC(t *testing.T) {
	for _, tt := range []struct {
		message string
		want    string
	}{
		{"", "6E155FAD26900BE1"},
		{"aaa", "44B5CB542F220104"},
		{strings.Repeat("a", 1<<10), "26BF2F5D60118BD9"},
		{strings.Repeat("a", 1<<15), "27F8EF643B0D118D"},
	} {
		u := newUMAC(8)([]byte("abcdefghijklmnop")).(*umac)
		got := strings.ToUpper(hex.EncodeToString(u.sum(nil, [8]byte([]byte("bcdefghi")), []byte(tt.message))))
		if got != tt.want {
			t.Errorf("%d bytes: %s, want %s", len(tt.message), got, tt.want)
		}
	}
}

func TestSNTRUPEncoding(t *testing.T) {
	for _, m := range []uint32{sntrupQ, (sntrupQ + 2) / 3} {
		moduli := sntrupModuli(m)
		in := make([]uint32, sntrupP)
		for i := range in {
			in[i] = rand.Uint32N(m)
		}
		encoded := sntrupEncode(in, moduli)
		if want := map[uint32]int{sntrupQ: sntrupPublicKeySize, 1531: 1007}[m]; len(encoded) != want {
			t.Errorf("modulus %d: %d bytes, want %d", m, len(encoded), want)
		}
		for i, v := range sntrupDecode(encoded, moduli) {
			if v != in[i] {
				t.Fatalf("modulus %d: number %d is %d, want %d", m, i, v, in[i])
			}
		}
	}
}

func TestInflate(t *testing.T) {
	for level := zlib.HuffmanOnly; level <= zlib.BestCompression; level++ {
		var z inflater
		var stream bytes.Buffer
		w, err := zlib.NewWriterLevel(&stream, level)
		if err != nil {
			t.Fatal(err)
		}
		for i := range 200 {
			want := make([]byte, rand.IntN(40000)+1)
			for j := range want {
				want[j] = byte(rand.IntN(1 + i))
			}
			stream.Reset()
			w.Write(want)
			w.Flush()
			got, err := z.packet(stream.Bytes())
			if err != nil || !bytes.Equal(got, want) {
				t.Fatalf("level %d, packet %d: %v, %d bytes of %d", level, i, err, len(got), len(want))
			}
		}
	}
}

func FuzzInflate(f *testing.F) {
	f.Add([]byte("\x78\x9c\x4a\x04\x00"), []byte("\x02"))
	f.Fuzz(func(t *testing.T, a, b []byte) {
		var z inflater
		for _, p := range [][]byte{append([]byte{0x78, 0x9c}, a...), b, a} {
			out, err := z.packet(p)
			if err != nil {
				return
			}
			if len(out) > maxPacket+300 || len(z.window) > inflateWindow {
				t.Fatal("too much output")
			}
		}
	})
}

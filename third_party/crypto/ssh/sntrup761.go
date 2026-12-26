// Not part of golang.org/x/crypto, see README.md.

package ssh

import (
	"crypto"
	"crypto/sha512"
	"errors"
	"fmt"
	"io"

	"golang.org/x/crypto/curve25519"
)

// KeyExchangeSNTRUP761X25519 is OpenSSH's default from 9.0 to 9.8.
const KeyExchangeSNTRUP761X25519 = "sntrup761x25519-sha512@openssh.com"

// Streamlined NTRU Prime with the parameters of sntrup761. Only encapsulation,
// the server's half, is implemented.
const (
	sntrupP = 761
	sntrupQ = 4591
	sntrupW = 286

	sntrupPublicKeySize  = 1158
	sntrupCiphertextSize = 1007 + 32
)

func sntrupHash(prefix byte, parts ...[]byte) []byte {
	h := sha512.New()
	h.Write([]byte{prefix})
	for _, p := range parts {
		h.Write(p)
	}
	return h.Sum(nil)[:32]
}

// sntrupEncode packs numbers r[i] < m[i].
func sntrupEncode(r, m []uint32) []byte {
	var out []byte
	for len(r) > 1 {
		var r2, m2 []uint32
		for i := 0; i+1 < len(r); i += 2 {
			v, n := r[i]+r[i+1]*m[i], m[i]*m[i+1]
			for n >= 16384 {
				out = append(out, byte(v))
				v, n = v>>8, (n+255)>>8
			}
			r2, m2 = append(r2, v), append(m2, n)
		}
		if len(r)%2 == 1 {
			r2, m2 = append(r2, r[len(r)-1]), append(m2, m[len(m)-1])
		}
		r, m = r2, m2
	}
	for v, n := r[0], m[0]; n > 1; v, n = v>>8, (n+255)>>8 {
		out = append(out, byte(v))
	}
	return out
}

// sntrupDecode is the reverse of sntrupEncode. s must be long enough.
func sntrupDecode(s []byte, m []uint32) []uint32 {
	if len(m) == 1 {
		switch {
		case m[0] == 1:
			return []uint32{0}
		case m[0] <= 256:
			return []uint32{uint32(s[0]) % m[0]}
		}
		return []uint32{(uint32(s[0]) + uint32(s[1])<<8) % m[0]}
	}
	half := len(m) / 2
	bottomR, bottomT := make([]uint32, half), make([]uint32, half)
	var m2 []uint32
	for i := range half {
		n := m[2*i] * m[2*i+1]
		switch {
		case n > 256*16383:
			bottomT[i], bottomR[i] = 65536, uint32(s[0])+uint32(s[1])<<8
			s = s[2:]
			n = ((n+255)>>8 + 255) >> 8
		case n >= 16384:
			bottomT[i], bottomR[i] = 256, uint32(s[0])
			s = s[1:]
			n = (n + 255) >> 8
		default:
			bottomT[i] = 1
		}
		m2 = append(m2, n)
	}
	if len(m)%2 == 1 {
		m2 = append(m2, m[len(m)-1])
	}
	r2 := sntrupDecode(s, m2)
	out := make([]uint32, 0, len(m))
	for i := range half {
		r := bottomR[i] + bottomT[i]*r2[i]
		out = append(out, r%m[2*i], r/m[2*i]%m[2*i+1])
	}
	if len(m)%2 == 1 {
		out = append(out, r2[half])
	}
	return out
}

func sntrupModuli(m uint32) []uint32 {
	out := make([]uint32, sntrupP)
	for i := range out {
		out[i] = m
	}
	return out
}

// sntrupEncapsulate returns a fresh shared secret and its encryption.
func sntrupEncapsulate(rand io.Reader, publicKey []byte) (ciphertext, secret []byte, err error) {
	if len(publicKey) != sntrupPublicKeySize {
		return nil, nil, errors.New("ssh: sntrup761 public key has wrong length")
	}
	// r has sntrupW coefficients of 1 or -1 at random places.
	var r [sntrupP]int32
	var seed [4 * sntrupP]byte
	if _, err := io.ReadFull(rand, seed[:]); err != nil {
		return nil, nil, err
	}
	number := func(i int) uint32 {
		return uint32(seed[4*i]) | uint32(seed[4*i+1])<<8 | uint32(seed[4*i+2])<<16 | uint32(seed[4*i+3])<<24
	}
	for i := range sntrupW {
		r[i] = int32(number(i)&1)*2 - 1
	}
	for i := sntrupP - 1; i > 0; i-- {
		j := number(i) >> 1 % uint32(i+1)
		r[i], r[j] = r[j], r[i]
	}
	small := make([]byte, (sntrupP+3)/4)
	for i, v := range r {
		small[i/4] |= byte(v+1) << (2 * (i % 4))
	}

	// c = h*r in Z[x]/(q, x^p - x - 1), rounded to multiples of 3.
	h := sntrupDecode(publicKey, sntrupModuli(sntrupQ))
	var product [2*sntrupP - 1]int32
	for i, a := range r {
		if a == 0 {
			continue
		}
		for j, b := range h {
			product[i+j] += a * (int32(b) - sntrupQ/2)
		}
	}
	for i := len(product) - 1; i >= sntrupP; i-- {
		product[i-sntrupP] += product[i]
		product[i-sntrupP+1] += product[i]
	}
	rounded := make([]uint32, sntrupP)
	for i := range rounded {
		v := (product[i]%sntrupQ + sntrupQ + sntrupQ/2) % sntrupQ // now 0 stands for -q/2
		rounded[i] = uint32(v+1) / 3
	}
	ciphertext = sntrupEncode(rounded, sntrupModuli((sntrupQ+2)/3))
	hashed := sntrupHash(3, small)
	ciphertext = append(ciphertext, sntrupHash(2, hashed, sntrupHash(4, publicKey))...)
	return ciphertext, sntrupHash(1, hashed, ciphertext), nil
}

type sntrup761WithCurve25519sha512 struct{}

func (*sntrup761WithCurve25519sha512) Client(packetConn, io.Reader, *handshakeMagics) (*kexResult, error) {
	return nil, errors.New("ssh: sntrup761x25519-sha512 is only implemented for servers")
}

func (*sntrup761WithCurve25519sha512) Server(c packetConn, rand io.Reader, magics *handshakeMagics, priv AlgorithmSigner, algo string) (*kexResult, error) {
	packet, err := c.readPacket()
	if err != nil {
		return nil, err
	}
	var kexInit kexECDHInitMsg
	if err = Unmarshal(packet, &kexInit); err != nil {
		return nil, err
	}
	if len(kexInit.ClientPubKey) != sntrupPublicKeySize+32 {
		return nil, errors.New("ssh: peer's sntrup761/curve25519 public value has wrong length")
	}
	ciphertext, sntrupSecret, err := sntrupEncapsulate(rand, kexInit.ClientPubKey[:sntrupPublicKeySize])
	if err != nil {
		return nil, err
	}
	var pair curve25519KeyPair
	if err := pair.generate(rand); err != nil {
		return nil, err
	}
	curveSecret, err := curve25519.X25519(pair.priv[:], kexInit.ClientPubKey[sntrupPublicKeySize:])
	if err != nil {
		return nil, fmt.Errorf("ssh: peer's sntrup761/curve25519 public value is not valid: %w", err)
	}
	public := append(ciphertext, pair.pub[:]...)
	secret := sha512.Sum512(append(sntrupSecret, curveSecret...))

	hostKeyBytes := priv.PublicKey().Marshal()
	h := sha512.New()
	magics.write(h)
	writeString(h, hostKeyBytes)
	writeString(h, kexInit.ClientPubKey)
	writeString(h, public)
	K := make([]byte, stringLength(len(secret)))
	marshalString(K, secret[:])
	h.Write(K)
	H := h.Sum(nil)

	sig, err := signAndMarshal(priv, rand, H, algo)
	if err != nil {
		return nil, err
	}
	if err := c.writePacket(Marshal(&kexECDHReplyMsg{EphemeralPubKey: public, HostKey: hostKeyBytes, Signature: sig})); err != nil {
		return nil, err
	}
	return &kexResult{H: H, K: K, HostKey: hostKeyBytes, Signature: sig, Hash: crypto.SHA512}, nil
}

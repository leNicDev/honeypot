package shell

import (
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"sync/atomic"
	"time"
)

// Installation is what one installation of the honeypot does not share with
// any other. Everything that the fake machine makes up depends on it: the
// source code is public, so whoever could calculate a made-up address or
// machine ID from it would recognise the honeypot.
type Installation struct {
	Secret  [32]byte
	Created time.Time // the fake machine is a few days older; zero for the default
}

// keyed returns a random-looking number that stays the same for a text.
func keyed(secret *[32]byte, text string) [32]byte {
	return sha256.Sum256(append(secret[:len(secret):len(secret)], text...))
}

func (h *Host) keyed(text string) [32]byte { return keyed(&h.secret, text) }

// share returns a number from 0 to n-1 that stays the same for a text.
func (h *Host) share(text string, n int64) int64 {
	b := h.keyed(text)
	return int64(binary.BigEndian.Uint64(b[:]) % uint64(n))
}

// uuid derives a UUID from a text.
func (h *Host) uuid(text string) string { return uuid(h.keyed(text)) }

func uuid(b [32]byte) string {
	b[6], b[8] = b[6]&15|0x40, b[8]&63|0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[:4], b[4:6], b[6:8], b[8:10], b[10:16])
}

// efiID is the volume ID of the EFI partition, as blkid prints it.
func (h *Host) efiID() string {
	b := h.keyed("efi")
	return fmt.Sprintf("%02X%02X-%02X%02X", b[0], b[1], b[2], b[3])
}

// macAddress is the address of a network card of QEMU, and gatewayMAC that of
// the bridge it is connected to.
func (h *Host) macAddress() string {
	b := h.keyed("mac")
	return fmt.Sprintf("52:54:00:%02x:%02x:%02x", b[0], b[1], b[2])
}

func (h *Host) gatewayMAC() string {
	b := h.keyed("gateway")
	return fmt.Sprintf("fe:54:00:%02x:%02x:%02x", b[0], b[1], b[2])
}

// contentSecret is for the contents of made-up files, which all hosts of a
// process have in common. The first host sets it.
var contentSecret atomic.Pointer[[32]byte]

func keyedContent(text string) [32]byte {
	secret := contentSecret.Load()
	if secret == nil { // only in tests that have no host
		contentSecret.CompareAndSwap(nil, new([32]byte))
		secret = contentSecret.Load()
	}
	return keyed(secret, text)
}

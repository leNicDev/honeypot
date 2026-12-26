package ssh

import (
	"bytes"
	"crypto/md5"
	"encoding/binary"
	"encoding/hex"
	"net"
	"strconv"
	"strings"
	"sync"

	gossh "golang.org/x/crypto/ssh"

	"honeypot/internal/event"
)

const (
	maxVersionLine  = 255   // recorded
	maxKexPacket    = 35000 // the largest packet RFC 4253 requires support for
	maxAlgorithmLog = 4096
)

// sniffer watches the unencrypted start of a connection for the client's
// version and algorithm lists, which the SSH library does not expose. It
// reports them once: as soon as they are complete, or from finish.
type sniffer struct {
	net.Conn
	report func(event.SSH)

	mu   sync.Mutex // the library reads from a goroutine of its own
	buf  []byte
	info event.SSH
	done bool
}

func (s *sniffer) Read(p []byte) (int, error) {
	n, err := s.Conn.Read(p)
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.done {
		return n, err
	}
	s.buf = append(s.buf, p[:n]...)
	if !s.parse() {
		return n, err
	}
	s.finishLocked()
	return n, err
}

// finish reports what is known when the connection ends early.
func (s *sniffer) finish() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.finishLocked()
}

func (s *sniffer) finishLocked() {
	if s.done {
		return
	}
	s.done = true
	if s.info == (event.SSH{}) && len(s.buf) > 0 {
		s.setVersion(s.buf)
	}
	s.buf = nil
	if s.info != (event.SSH{}) {
		s.report(s.info)
	}
}

// parse examines the buffer and returns true when there is nothing left to
// learn from the connection.
func (s *sniffer) parse() bool {
	if s.info.ClientVersion == "" {
		line, rest, found := bytes.Cut(s.buf, []byte("\n"))
		if !found && len(line) < maxVersionLine {
			return false
		}
		s.setVersion(line)
		if !found || s.info.InvalidBanner != "" {
			return true
		}
		s.buf = rest
	}

	// Binary packet: length (4 bytes), padding length (1), payload, padding.
	if len(s.buf) < 5 {
		return false
	}
	length, padding := int(binary.BigEndian.Uint32(s.buf)), int(s.buf[4])
	if length > maxKexPacket || length < padding+1 {
		return true
	}
	if len(s.buf) < 4+length {
		return false
	}
	if algorithms, ok := hasshAlgorithms(s.buf[5 : 4+length-padding]); ok {
		sum := md5.Sum([]byte(algorithms))
		s.info.Hassh = hex.EncodeToString(sum[:])
		s.info.HasshAlgorithms = truncate(algorithms, maxAlgorithmLog)
	}
	return true
}

func (s *sniffer) setVersion(line []byte) {
	text := truncate(strings.TrimSuffix(string(line), "\r"), maxVersionLine)
	if strings.HasPrefix(text, "SSH-") {
		s.info.ClientVersion = text
		return
	}
	if text == "" {
		text = "\n"
	}
	// Often a binary protocol: escape it, so no byte is lost in the JSON.
	quoted := strconv.QuoteToASCII(text)
	s.info.InvalidBanner = quoted[1 : len(quoted)-1]
}

// kexInit is the SSH_MSG_KEXINIT message of RFC 4253, section 7.1.
type kexInit struct {
	Cookie                  [16]byte `sshtype:"20"`
	KexAlgos                []string
	ServerHostKeyAlgos      []string
	CiphersClientServer     []string
	CiphersServerClient     []string
	MACsClientServer        []string
	MACsServerClient        []string
	CompressionClientServer []string
	CompressionServerClient []string
	LanguagesClientServer   []string
	LanguagesServerClient   []string
	FirstKexFollows         bool
	Reserved                uint32
}

// hasshAlgorithms returns the text whose MD5 is the client's HASSH
// fingerprint, see https://github.com/salesforce/hassh.
func hasshAlgorithms(payload []byte) (string, bool) {
	var msg kexInit
	if err := gossh.Unmarshal(payload, &msg); err != nil {
		return "", false
	}
	return strings.Join([]string{
		strings.Join(msg.KexAlgos, ","),
		strings.Join(msg.CiphersClientServer, ","),
		strings.Join(msg.MACsClientServer, ","),
		strings.Join(msg.CompressionClientServer, ","),
	}, ";"), true
}

func truncate(s string, limit int) string {
	return s[:min(len(s), limit)]
}

// Not part of golang.org/x/crypto, see README.md.

package ssh

import (
	"bytes"
	"compress/gzip"
	"crypto"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1"
	_ "embed"
	"errors"
	"fmt"
	"hash"
	"io"
	"math/big"
	mathbits "math/bits"
	mathrand "math/rand/v2"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

// KeyExchangeDH18SHA512 uses an 8192-bit group.
const KeyExchangeDH18SHA512 = "diffie-hellman-group18-sha512"

const (
	methodHostBound = "publickey-hostbound-v00@openssh.com"
	maxVersionLine  = 8192 // OpenSSH's SSH_MAX_BANNER_LEN
)

func init() {
	kexAlgoMap[KeyExchangeSNTRUP761X25519] = &sntrup761WithCurve25519sha512{}
	p, _ := new(big.Int).SetString(oakleyGroup18, 16)
	kexAlgoMap[KeyExchangeDH18SHA512] = &dhGroup{g: big.NewInt(2), p: p, pMinus1: new(big.Int).Sub(p, bigOne), hashFunc: crypto.SHA512}

	sha1MAC := func(key []byte) hash.Hash { return hmac.New(sha1.New, key) }
	macModes[HMACSHA1ETM] = &macMode{20, true, sha1MAC}
	macModes[UMAC64] = &macMode{umacKeySize, false, newUMAC(8)}
	macModes[UMAC128] = &macMode{umacKeySize, false, newUMAC(16)}
	macModes[UMAC64ETM] = &macMode{umacKeySize, true, newUMAC(8)}
	macModes[UMAC128ETM] = &macMode{umacKeySize, true, newUMAC(16)}
}

// serverCompressions is what a server offers.
var serverCompressions = []string{compressionNone, compressionDelayed}

// shortExponent returns a private Diffie-Hellman key of 512 bits: twice the
// strength of the hash, as in OpenSSH. With the large groups a full-size one
// takes a noticeable part of a second.
func shortExponent(randSource io.Reader) (*big.Int, error) {
	x, err := rand.Int(randSource, new(big.Int).Lsh(bigOne, 511))
	if err != nil {
		return nil, err
	}
	return x.SetBit(x, 511, 1), nil
}

// exchangeServerVersions sends the server's version line and reads the
// client's, answering bad ones like OpenSSH.
func exchangeServerVersions(rw io.ReadWriter, version []byte) ([]byte, error) {
	if _, err := rw.Write(append(bytes.Clone(version), '\r', '\n')); err != nil {
		return nil, err
	}
	refuse := func(text string) ([]byte, error) {
		io.WriteString(rw, text) // in two parts, so that they travel like OpenSSH's
		io.WriteString(rw, "\r\n")
		return nil, errors.New("ssh: " + text)
	}
	const invalid = "Invalid SSH identification string."
	var line []byte
	carriageReturn := false
	for b := make([]byte, 1); ; {
		if _, err := io.ReadFull(rw, b); err != nil {
			return nil, err
		}
		if b[0] == '\n' {
			break
		}
		if b[0] == 0 || carriageReturn || len(line) >= maxVersionLine {
			return refuse(invalid)
		}
		if carriageReturn = b[0] == '\r'; !carriageReturn {
			line = append(line, b[0])
		}
	}
	var major, minor int
	var software string
	rest, ok := strings.CutPrefix(string(line), "SSH-")
	if ok {
		numbers, name, found := strings.Cut(rest, "-")
		_, err := fmt.Sscanf(numbers, "%d.%d", &major, &minor)
		software, ok = name, found && err == nil && name != ""
	}
	if !ok || software == "" {
		return refuse(invalid)
	}
	if major != 2 && (major != 1 || minor != 99) {
		return refuse("Protocol major versions differ.")
	}
	return line, nil
}

// serverExtensions is the message in which OpenSSH 9.6 lists its extensions.
// The one sent during authentication has only the first.
func serverExtensions(algorithms []string, all bool) []byte {
	pairs := []string{"server-sig-algs", strings.Join(algorithms, ",")}
	if all {
		pairs = append(pairs, "publickey-hostbound@openssh.com", "0", "ping@openssh.com", "0")
	}
	msg := &extInfoMsg{NumExtensions: uint32(len(pairs) / 2)}
	for _, s := range pairs {
		msg.Payload = appendString(msg.Payload, s)
	}
	return Marshal(msg)
}

// extensions reads a client's list of extensions.
func (t *handshakeTransport) extensions(packet []byte) error {
	count, rest, ok := parseUint32(packet[1:])
	if !ok || count >= 1024 {
		return errShortRead
	}
	for range count {
		var name, value []byte
		if name, rest, ok = parseString(rest); ok {
			value, rest, ok = parseString(rest)
		}
		if !ok {
			return errShortRead
		}
		if string(name) == "ext-info-in-auth@openssh.com" && string(value) == "0" {
			t.extInfoInAuth.Store(true)
		}
	}
	return nil
}

// unknownChannel has what OpenSSH says before it hangs up on a message for a
// channel that does not exist. It ignores the messages without a text.
var unknownChannel = map[byte]string{
	msgChannelData:         "data packet referred to nonexistent channel %d",
	msgChannelExtendedData: "extended data packet referred to nonexistent channel %d",
	msgChannelEOF:          "ieof packet referred to nonexistent channel %d",
	msgChannelClose:        "oclose packet referred to nonexistent channel %d",
	msgChannelOpenConfirm:  "open confirmation packet referred to nonexistent channel %d",
	msgChannelOpenFailure:  "open failure packet referred to nonexistent channel %d",
	msgChannelRequest:      "server_input_channel_req: unknown channel %d",
	msgChannelWindowAdjust: "",
	msgChannelSuccess:      "",
	msgChannelFailure:      "",
}

func (c *connection) disconnect(text string) {
	c.transport.writePacket(Marshal(&disconnectMsg{Reason: 2, Message: text}))
}

// Disconnect tells the client why and closes the connection.
func Disconnect(conn Conn, text string) {
	if c := own(conn); c != nil {
		c.disconnect(text)
	}
	conn.Close()
}

// SendDebug sends a message that clients show when they are verbose.
func SendDebug(conn Conn, text string) {
	if c := own(conn); c != nil {
		_ = c.transport.writePacket(Marshal(&debugMsg{Message: text}))
	}
}

func own(conn Conn) *connection {
	if server, ok := conn.(*ServerConn); ok {
		conn = server.Conn
	}
	c, _ := conn.(*connection)
	return c
}

type debugMsg struct {
	Display  bool `sshtype:"4"`
	Message  string
	Language string
}

// expected reports whether OpenSSH handles a message at this point.
func (t *handshakeTransport) expected(kind byte) bool {
	t.mu.Lock()
	loggedIn := t.userAuthComplete
	t.mu.Unlock()
	switch {
	case t.sessionID == nil, kind == msgIgnore, kind == msgUnimplemented, kind == msgDebug, kind == msgNewKeys:
		return true
	case loggedIn:
		return kind >= msgGlobalRequest && kind <= msgRequestFailure || kind >= msgChannelOpen && kind <= msgChannelFailure
	}
	return kind == msgServiceRequest || kind == msgUserAuthRequest || kind == msgExtInfo
}

// answer handles messages that OpenSSH deals with below authentication and
// channels. It reports whether p was one.
func (t *handshakeTransport) answer(p []byte) (done bool, err error) {
	if len(t.hostKeys) == 0 || t.sessionID == nil {
		return false, nil
	}
	switch {
	case p[0] == msgPing:
		data, _, ok := parseString(p[1:])
		if !ok {
			return false, errShortRead
		}
		pong := Marshal(&pongMsg{string(data)})
		t.mu.Lock()
		waits := !t.userAuthComplete
		if waits && len(t.unflushed) < maxPendingPackets {
			t.unflushed = append(t.unflushed, pong)
		}
		t.mu.Unlock()
		if !waits {
			t.reply(pong)
		}
	case p[0] == msgPong, p[0] == msgUnimplemented:
	case !t.expected(p[0]):
		if conn, ok := t.conn.(*transport); ok {
			t.reply(Marshal(&unimplementedMsg{conn.reader.seqNum - 1}))
		}
	case p[0] == msgExtInfo:
		return true, t.extensions(p)
	default:
		return false, nil
	}
	return true, nil
}

type unimplementedMsg struct {
	Sequence uint32 `sshtype:"3"`
}

// kexConn is what the server's side of a key exchange reads from. Like OpenSSH
// it answers messages that do not belong there, instead of hanging up.
type kexConn struct {
	keyingTransport
	t        *handshakeTransport
	expected byte // the next message; 0 for the client
}

func (c *kexConn) readPacket() ([]byte, error) {
	for {
		p, err := c.keyingTransport.readPacket()
		if err != nil || c.expected == 0 || p[0] == c.expected {
			return p, err
		}
		if err := c.t.unexpected(p, c.writePacket); err != nil {
			return nil, err
		}
	}
}

func (c *kexConn) writePacket(p []byte) error {
	if p[0] == msgKexDHGexGroup && c.expected == msgKexDHGexRequest {
		c.expected = msgKexDHGexInit
	}
	return c.keyingTransport.writePacket(p)
}

// unexpected deals with a message that has no place in a key exchange. An
// error ends the connection.
func (t *handshakeTransport) unexpected(p []byte, write func([]byte) error) error {
	conn, ok := t.conn.(*transport)
	if !ok {
		return errors.New("ssh: unexpected message during a key exchange")
	}
	hangUp := func(text string) error {
		write(Marshal(&disconnectMsg{Reason: 2, Message: text}))
		return errors.New("ssh: " + text)
	}
	sequence := conn.reader.seqNum - 1
	kind := p[0]
	switch {
	case kind == 0:
		return hangUp("Invalid ssh2 packet type: 0")
	case kind < msgUserAuthRequest && t.strictMode && t.sessionID == nil:
		return hangUp(fmt.Sprintf("strict KEX violation: unexpected packet type %d (seqnr %d)", kind, sequence))
	case kind == msgIgnore, kind == msgUnimplemented, kind == msgDebug:
		return nil
	case kind < msgUserAuthRequest:
		return write(Marshal(&unimplementedMsg{sequence}))
	case t.strictMode && t.sessionID == nil:
	case kind == msgPing:
		data, _, ok := parseString(p[1:])
		if !ok {
			return errShortRead
		}
		t.mu.Lock() // the answer waits for the new keys
		defer t.mu.Unlock()
		if len(t.pendingPackets) < maxPendingPackets {
			t.pendingPackets = append(t.pendingPackets, Marshal(&pongMsg{string(data)}))
		}
		return nil
	case kind == msgPong:
		return nil
	}
	return fmt.Errorf("ssh: unexpected message %d during a key exchange", kind)
}

// validDebug reports whether a debug message has the parts it needs.
func validDebug(p []byte) bool {
	if len(p) < 2 {
		return false
	}
	_, rest, ok := parseString(p[2:])
	if ok {
		_, _, ok = parseString(rest)
	}
	return ok
}

// weakPublicValue is OpenSSH's check that a client's public value has at least
// 4 bits set.
func weakPublicValue(x *big.Int) bool {
	bits := 0
	for _, b := range x.Bytes() {
		bits += mathbits.OnesCount8(b)
	}
	return bits < 4
}

// replyBeforeKex sends a packet once the server's first message is out.
func (t *handshakeTransport) replyBeforeKex(packet []byte) error {
	t.mu.Lock()
	defer t.mu.Unlock()
	for t.sentInitMsg == nil && t.writeError == nil {
		t.mu.Unlock()
		time.Sleep(time.Millisecond)
		t.mu.Lock()
	}
	if t.writeError != nil {
		return t.writeError
	}
	return t.pushPacket(packet)
}

//go:embed moduli.gz
var compressedModuli []byte

// Moduli returns Ubuntu's /etc/ssh/moduli.
var Moduli = sync.OnceValue(func() []byte {
	r, err := gzip.NewReader(bytes.NewReader(compressedModuli))
	if err != nil {
		panic(err)
	}
	data, err := io.ReadAll(r)
	if err != nil {
		panic(err)
	}
	return data
})

var moduliGroups = sync.OnceValue(func() (groups []dhKEXGroup) {
	for line := range strings.Lines(string(Moduli())) {
		fields := strings.Fields(line)
		if len(fields) != 7 || fields[1] != "2" {
			continue
		}
		size, _ := strconv.Atoi(fields[4])
		g, _ := strconv.Atoi(fields[5])
		groups = append(groups, dhKEXGroup{size: size + 1, g: int64(g), hex: fields[6]})
	}
	return groups
})

// chooseDH picks one of the groups in /etc/ssh/moduli like OpenSSH.
func chooseDH(req kexDHGexRequestMsg) (p, g *big.Int, err error) {
	low, high := int(max(req.MinBits, 2048)), int(min(req.MaxBits, 8192))
	want := int(min(max(req.PreferredBits, 2048), 8192))
	if high < low || want < low || high < want || req.MaxBits < req.MinBits || req.PreferredBits < req.MinBits || req.MaxBits < req.PreferredBits {
		return nil, nil, errors.New("ssh: DH GEX request out of range")
	}
	best := 0
	var fitting []dhKEXGroup
	for _, group := range moduliGroups() {
		if group.size < low || group.size > high {
			continue
		}
		if group.size > want && group.size < best || group.size > best && best < want {
			best, fitting = group.size, nil
		}
		if group.size == best {
			fitting = append(fitting, group)
		}
	}
	if best == 0 {
		return kexAlgoMap[KeyExchangeDH14SHA256].(*dhGroup).p, big.NewInt(2), nil
	}
	group := fitting[mathrand.IntN(len(fitting))]
	p, _ = new(big.Int).SetString(group.hex, 16)
	return p, big.NewInt(group.g), nil
}

// reply sends a packet from the reading side. That must not wait for a key
// exchange, which needs the reading side to go on, so then it is left out.
func (t *handshakeTransport) reply(packet []byte) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.writeError == nil && t.sentInitMsg == nil {
		if err := t.pushPacket(packet); err != nil {
			t.writeError = err
			t.writeCond.Broadcast()
		}
	}
}

// OpenWindow lets the client send data on a session channel. OpenSSH accepts
// such a channel with a window of 0, and opens it for the shell or command.
func (ch *channel) OpenWindow() error {
	return ch.sendMessage(windowAdjustMsg{AdditionalBytes: channelWindowSize})
}

// ProveHostKeys answers a client's hostkeys-prove-00@openssh.com request.
func ProveHostKeys(keys []Signer, sessionID, request []byte) ([]byte, error) {
	var answer []byte
	for len(request) > 0 {
		blob, rest, ok := parseString(request)
		if !ok {
			return nil, errShortRead
		}
		request = rest
		i := slices.IndexFunc(keys, func(k Signer) bool { return bytes.Equal(k.PublicKey().Marshal(), blob) })
		if i < 0 {
			return nil, errors.New("ssh: unknown host key")
		}
		data := Marshal(struct {
			Name          string
			Session, Blob []byte
		}{"hostkeys-prove-00@openssh.com", sessionID, blob})
		algorithm := keys[i].PublicKey().Type()
		if algorithm == KeyAlgoRSA {
			algorithm = KeyAlgoRSASHA512
		}
		signature, err := keys[i].(AlgorithmSigner).SignWithAlgorithm(rand.Reader, data, algorithm)
		if err != nil {
			return nil, err
		}
		answer = appendString(answer, string(Marshal(signature)))
	}
	return answer, nil
}

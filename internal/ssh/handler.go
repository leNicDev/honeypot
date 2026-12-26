// Package ssh is the SSH honeypot service. It imitates an OpenSSH server and
// records who connects, with which software and credentials, and what they do
// in the fake shell behind it.
package ssh

import (
	"context"
	"errors"
	"math/rand/v2"
	"net/netip"
	"strings"
	"time"

	gossh "golang.org/x/crypto/ssh"

	"honeypot/internal/event"
	"honeypot/internal/service"
	"honeypot/internal/shell"
)

const (
	loginGrace     = 2 * time.Minute // OpenSSH's LoginGraceTime
	maxAuthTries   = 6               // OpenSSH's MaxAuthTries
	maxUserLog     = 256
	maxPasswordLog = 1024 // OpenSSH accepts no longer ones
)

var errDenied = errors.New("permission denied")

// The algorithms of OpenSSH 9.6 in its order. The library adds the older name
// of curve25519-sha256 and the markers for protocol extensions.
var algorithms = gossh.Config{
	KeyExchanges: []string{
		gossh.KeyExchangeSNTRUP761X25519,
		gossh.KeyExchangeCurve25519,
		gossh.KeyExchangeECDHP256,
		gossh.KeyExchangeECDHP384,
		gossh.KeyExchangeECDHP521,
		gossh.KeyExchangeDHGEXSHA256,
		gossh.KeyExchangeDH16SHA512,
		gossh.KeyExchangeDH18SHA512,
		gossh.KeyExchangeDH14SHA256,
	},
	Ciphers: []string{
		gossh.CipherChaCha20Poly1305,
		gossh.CipherAES128CTR,
		gossh.CipherAES192CTR,
		gossh.CipherAES256CTR,
		gossh.CipherAES128GCM,
		gossh.CipherAES256GCM,
	},
	MACs: []string{
		gossh.UMAC64ETM,
		gossh.UMAC128ETM,
		gossh.HMACSHA256ETM,
		gossh.HMACSHA512ETM,
		gossh.HMACSHA1ETM,
		gossh.UMAC64,
		gossh.UMAC128,
		gossh.HMACSHA256,
		gossh.HMACSHA512,
		gossh.HMACSHA1,
	},
}

var loginKeyAlgorithms = []string{
	gossh.KeyAlgoED25519, gossh.KeyAlgoECDSA256, gossh.KeyAlgoECDSA384, gossh.KeyAlgoECDSA521,
	gossh.KeyAlgoSKED25519, gossh.KeyAlgoSKECDSA256, gossh.KeyAlgoRSASHA512, gossh.KeyAlgoRSASHA256,
}

// Options configures the SSH service.
type Options struct {
	HostKeyDir    string
	ServerVersion string
	Hostname      string            // of the machine to imitate
	PublicIP      string            // of this server, if clients see another one than it does
	Accounts      map[string]string // logins that succeed, user to password
	MaxFiles      int64             // bytes of memory for the files of all clients; 0 for the default
}

// Handler implements service.Handler.
type Handler struct {
	opts     Options
	hostKeys []gossh.Signer
	host     *shell.Host
	// failDelay is how long to wait before refusing a password.
	failDelay func() time.Duration
}

// New loads the host keys and the secret of this installation, creating them
// on first use.
func New(opts Options) (*Handler, error) {
	keys, err := loadHostKeys(opts.HostKeyDir)
	if err != nil {
		return nil, err
	}
	installation, err := loadInstallation(opts.HostKeyDir)
	if err != nil {
		return nil, err
	}
	host := shell.NewHost(opts.Hostname, installation, opts.Accounts)
	if opts.MaxFiles > 0 {
		host.LimitFiles(opts.MaxFiles)
	}
	if opts.PublicIP != "" {
		if host.PublicIP, err = netip.ParseAddr(opts.PublicIP); err != nil {
			return nil, err
		}
	}
	for _, key := range keys {
		name := map[string]string{gossh.KeyAlgoRSA: "rsa", gossh.KeyAlgoECDSA256: "ecdsa", gossh.KeyAlgoED25519: "ed25519"}[key.PublicKey().Type()]
		line := strings.TrimSpace(string(gossh.MarshalAuthorizedKey(key.PublicKey()))) + " root@" + opts.Hostname + "\n"
		host.PutFile("/etc/ssh/ssh_host_"+name+"_key.pub", 0o644, line)
	}
	host.PutFile("/etc/ssh/moduli", 0o644, string(gossh.Moduli()))
	return &Handler{opts: opts, hostKeys: keys, host: host, failDelay: pamDelay}, nil
}

// pamDelay imitates PAM, which waits 2 seconds give or take 25% after a wrong
// password. A server that refuses instantly stands out.
func pamDelay() time.Duration {
	return 1500*time.Millisecond + rand.N(time.Second)
}

func (*Handler) Name() string { return "ssh" }

// Handle implements service.Handler.
func (h *Handler) Handle(ctx context.Context, s *service.Session) {
	s.SetNoDelay(false) // until a session starts, like OpenSSH
	conn := &sniffer{Conn: s.Conn, report: func(info event.SSH) {
		s.Emit(event.Event{
			Meta:     event.Meta{Action: event.SSHClient},
			Honeypot: event.Honeypot{SSH: &info},
		})
	}}
	defer conn.finish()

	grace := time.AfterFunc(loginGrace, func() { s.Conn.Close() })
	defer grace.Stop()
	method := ""
	client, channels, requests, err := gossh.NewServerConn(conn, h.serverConfig(ctx, s, &method))
	if err != nil {
		return // the login attempts are already on record
	}
	grace.Stop()
	defer client.Close()
	// OpenSSH tells clients all its host keys, so that they can learn new ones.
	var keys []byte
	for _, key := range h.hostKeys {
		keys = append(keys, gossh.Marshal(struct{ Blob []byte }{key.PublicKey().Marshal()})...)
	}
	if _, _, err := client.SendRequest("hostkeys-00@openssh.com", false, keys); err != nil {
		return
	}
	h.serve(ctx, s, client, method, channels, requests)
}

// serverConfig also stores how the client logged in, the way auth.log puts it.
func (h *Handler) serverConfig(ctx context.Context, s *service.Session, method *string) *gossh.ServerConfig {
	attempt := func(user string, auth event.Auth, outcome string) {
		s.Emit(event.Event{
			Meta:     event.Meta{Action: event.AuthAttempt, Outcome: outcome},
			User:     event.User{Name: truncate(user, maxUserLog)},
			Honeypot: event.Honeypot{Auth: &auth},
		})
	}
	client := s.Source().Addr()
	config := &gossh.ServerConfig{
		Config:                  algorithms,
		PublicKeyAuthAlgorithms: loginKeyAlgorithms,
		ServerVersion:           h.opts.ServerVersion,
		MaxAuthTries:            maxAuthTries,
		PasswordCallback: func(c gossh.ConnMetadata, password []byte) (*gossh.Permissions, error) {
			auth := event.Auth{Method: "password", Password: new(truncate(string(password), maxPasswordLog))}
			if h.host.CheckPassword(client, c.User(), string(password)) {
				*method = "password"
				attempt(c.User(), auth, event.Success)
				return nil, nil
			}
			attempt(c.User(), auth, event.Failure)
			select {
			case <-time.After(h.failDelay()):
			case <-ctx.Done():
			}
			return nil, errDenied
		},
		PublicKeyCallback: func(c gossh.ConnMetadata, key gossh.PublicKey) (*gossh.Permissions, error) {
			if h.host.CheckKey(client, c.User(), key.Marshal()) {
				return nil, nil // recorded once the client proves that it has the key
			}
			attempt(c.User(), keyAuth(key), event.Failure)
			return nil, errDenied
		},
		VerifiedPublicKeyCallback: func(c gossh.ConnMetadata, key gossh.PublicKey, _ *gossh.Permissions, _ string) (*gossh.Permissions, error) {
			auth := keyAuth(key)
			*method = "publickey " + keyNames[key.Type()] + " " + auth.KeyFingerprint
			attempt(c.User(), auth, event.Success)
			return nil, nil
		},
	}
	for _, key := range h.hostKeys {
		config.AddHostKey(key)
	}
	return config
}

func keyAuth(key gossh.PublicKey) event.Auth {
	return event.Auth{Method: "publickey", KeyType: key.Type(), KeyFingerprint: gossh.FingerprintSHA256(key)}
}

// keyNames is what sshd calls the types in its log.
var keyNames = map[string]string{
	gossh.KeyAlgoRSA: "RSA", gossh.KeyAlgoED25519: "ED25519",
	gossh.KeyAlgoECDSA256: "ECDSA", gossh.KeyAlgoECDSA384: "ECDSA", gossh.KeyAlgoECDSA521: "ECDSA",
	gossh.KeyAlgoSKED25519: "ED25519-SK", gossh.KeyAlgoSKECDSA256: "ECDSA-SK",
}

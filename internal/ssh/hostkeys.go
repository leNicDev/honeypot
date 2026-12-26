package ssh

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"encoding/pem"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"

	gossh "golang.org/x/crypto/ssh"
)

// hostKeyTypes are the keys a stock OpenSSH server has, in the order it
// offers them.
var hostKeyTypes = []struct {
	file     string
	generate func() (crypto.PrivateKey, error)
}{
	{"ssh_host_rsa_key", func() (crypto.PrivateKey, error) { return rsa.GenerateKey(rand.Reader, 3072) }},
	{"ssh_host_ecdsa_key", func() (crypto.PrivateKey, error) { return ecdsa.GenerateKey(elliptic.P256(), rand.Reader) }},
	{"ssh_host_ed25519_key", func() (crypto.PrivateKey, error) {
		_, key, err := ed25519.GenerateKey(rand.Reader)
		return key, err
	}},
}

// loadHostKeys reads the host keys from dir and creates the missing ones.
func loadHostKeys(dir string) ([]gossh.Signer, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("create host key directory: %w", err)
	}
	var signers []gossh.Signer
	for _, kind := range hostKeyTypes {
		path := filepath.Join(dir, kind.file)
		data, err := os.ReadFile(path)
		if errors.Is(err, fs.ErrNotExist) {
			data, err = createHostKey(path, kind.generate)
		}
		if err != nil {
			return nil, fmt.Errorf("host key: %w", err)
		}
		signer, err := gossh.ParsePrivateKey(data)
		if err != nil {
			return nil, fmt.Errorf("host key %s: %w", path, err)
		}
		if signer.PublicKey().Type() == gossh.KeyAlgoRSA {
			// Leave out ssh-rsa (SHA-1), as OpenSSH does.
			signer, err = gossh.NewSignerWithAlgorithms(signer.(gossh.AlgorithmSigner),
				[]string{gossh.KeyAlgoRSASHA512, gossh.KeyAlgoRSASHA256})
			if err != nil {
				return nil, fmt.Errorf("host key %s: %w", path, err)
			}
		}
		signers = append(signers, signer)
	}
	return signers, nil
}

func createHostKey(path string, generate func() (crypto.PrivateKey, error)) ([]byte, error) {
	key, err := generate()
	if err != nil {
		return nil, err
	}
	block, err := gossh.MarshalPrivateKey(key, "")
	if err != nil {
		return nil, err
	}
	data := pem.EncodeToMemory(block)
	return data, writeOnce(path, data)
}

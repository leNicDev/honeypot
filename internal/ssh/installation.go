package ssh

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"time"

	"honeypot/internal/shell"
)

// loadInstallation reads the secret of this installation from the directory of
// the host keys, and creates it on first use. See shell.Installation.
func loadInstallation(dir string) (shell.Installation, error) {
	path := filepath.Join(dir, "installation")
	data, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		var secret [32]byte
		rand.Read(secret[:])
		data = fmt.Appendf(nil, "%x %s\n", secret, time.Now().UTC().Format(time.RFC3339))
		err = writeOnce(path, data)
	}
	if err != nil {
		return shell.Installation{}, fmt.Errorf("installation: %w", err)
	}
	var in shell.Installation
	secret, created, _ := strings.Cut(strings.TrimSpace(string(data)), " ")
	key, err := hex.DecodeString(secret)
	if err == nil && len(key) != len(in.Secret) {
		err = fmt.Errorf("the secret has %d bytes, not %d", len(key), len(in.Secret))
	}
	if err == nil {
		in.Created, err = time.Parse(time.RFC3339, created)
	}
	if err != nil {
		return shell.Installation{}, fmt.Errorf("installation %s: %w", path, err)
	}
	copy(in.Secret[:], key)
	return in, nil
}

// writeOnce renames a new file into place, so that a crash cannot leave half
// of it behind.
func writeOnce(path string, data []byte) error {
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

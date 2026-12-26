package ssh

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestInstallation(t *testing.T) {
	dir := t.TempDir()
	first, err := loadInstallation(dir)
	if err != nil {
		t.Fatal(err)
	}
	if again, err := loadInstallation(dir); err != nil || again.Secret != first.Secret || again.Created.Unix() != first.Created.Unix() {
		t.Errorf("a restart changes it: %v %v %v", first, again, err)
	}
	if other, err := loadInstallation(t.TempDir()); err != nil || other.Secret == first.Secret {
		t.Errorf("two installations are the same: %v", err)
	}
	for _, broken := range []string{"", "abcd 2026-12-26T00:00:00Z", strings.Repeat("ab", 32), strings.Repeat("xy", 32) + " 2026-12-26T00:00:00Z"} {
		if err := os.WriteFile(filepath.Join(dir, "installation"), []byte(broken), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := loadInstallation(dir); err == nil {
			t.Errorf("%q is accepted", broken)
		}
	}
}

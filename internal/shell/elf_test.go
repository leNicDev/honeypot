package shell

import (
	"bytes"
	"debug/elf"
	"io"
	"slices"
	"testing"

	"honeypot/internal/vfs"
)

// Somebody may copy a program to another machine and look into it.
func TestProgramsAreELF(t *testing.T) {
	base := loadBaseImage()
	for name, needed := range map[string]string{"/usr/bin/ls": "libselinux.so.1", "/usr/bin/true": "libc.so.6", "/usr/sbin/sshd": "libcrypto.so.3", "/usr/bin/python3.12": "libexpat.so.1"} {
		r, err := base.fs.Open(vfs.Cred{}, name)
		if err != nil {
			t.Fatal(name, err)
		}
		data, _ := io.ReadAll(r)
		f, err := elf.NewFile(bytes.NewReader(data))
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		libs, err := f.ImportedLibraries()
		if err != nil || !slices.Contains(libs, needed) || !slices.Contains(libs, "libc.so.6") {
			t.Errorf("%s needs %q, %v", name, libs, err)
		}
		symbols, err := f.DynamicSymbols()
		if err != nil || len(symbols) < 5 {
			t.Errorf("%s has %d symbols, %v", name, len(symbols), err)
		}
		for i, s := range f.Sections {
			if s.Type != elf.SHT_NOBITS && s.Offset+s.FileSize > uint64(len(data)) {
				t.Errorf("%s: section %s ends after the file", name, s.Name)
			}
			if i > 1 && s.Offset < f.Sections[i-1].Offset {
				t.Errorf("%s: section %s is out of order", name, s.Name)
			}
		}
		for _, p := range f.Progs {
			if p.Off+p.Filesz > uint64(len(data)) {
				t.Errorf("%s: a segment ends after the file", name)
			}
		}
	}
}

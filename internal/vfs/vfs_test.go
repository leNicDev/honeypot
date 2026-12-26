package vfs

import (
	"io"
	"strings"
	"testing"
)

var (
	root = Cred{}
	user = Cred{UID: 1000, GID: 1000}
)

func image() *FS {
	f := New()
	f.Put("/etc/passwd", Info{Perm: 0o644}, "root")
	f.Put("/etc/shadow", Info{Perm: 0o600}, "secret")
	f.Put("/root", Info{Kind: Dir, Perm: 0o700}, "")
	f.Put("/root/x", Info{Perm: 0o644}, "x")
	f.Put("/tmp", Info{Kind: Dir, Perm: 0o1777}, "")
	f.Put("/bin", Info{Kind: Symlink, Target: "usr/bin"}, "")
	f.Put("/usr/bin/ls", Info{Perm: 0o755, Size: 100}, "\x7fELF")
	f.Put("/loop", Info{Kind: Symlink, Target: "loop"}, "")
	return f
}

func read(t *testing.T, f *FS, path string) string {
	t.Helper()
	r, err := f.Open(root, path)
	if err != nil {
		t.Fatalf("open %s: %v", path, err)
	}
	data, _ := io.ReadAll(r)
	return string(data)
}

func want(t *testing.T, got, want error) {
	t.Helper()
	if got != want {
		t.Errorf("got error %v, want %v", got, want)
	}
}

func TestForksAreIndependent(t *testing.T) {
	base := image()
	a, b := base.Fork(1<<20), base.Fork(1<<20)
	want(t, a.Append(root, "/etc/passwd", []byte("+a"), 0), nil)
	want(t, a.Remove(root, "/usr", true, false), nil)
	want(t, b.Create(root, "/etc/passwd", 0, true), nil)
	want(t, b.Append(root, "/etc/passwd", []byte("b"), 0), nil)
	want(t, b.Chmod(root, "/bin/ls", 0), nil)
	if x, y, z := read(t, a, "/etc/passwd"), read(t, b, "/etc/passwd"), read(t, base, "/etc/passwd"); x != "root+a" || y != "b" || z != "root" {
		t.Errorf("a=%q b=%q base=%q", x, y, z)
	}
	if info, err := base.Stat(root, "/bin/ls", true); err != nil || info.Perm != 0o755 || info.Size != 100 {
		t.Errorf("base changed: %+v, %v", info, err)
	}
}

func TestPermissions(t *testing.T) {
	f := image().Fork(1 << 20)
	_, err := f.Open(user, "/etc/shadow")
	want(t, err, ErrPermission)
	_, err = f.Open(user, "/root/x")
	want(t, err, ErrPermission)
	want(t, f.Create(user, "/etc/x", 0o644, true), ErrPermission)
	want(t, f.Create(user, "/tmp/x", 0o644, true), nil)
	want(t, f.Create(root, "/tmp/y", 0o644, true), nil)
	want(t, f.Remove(user, "/tmp/y", false, false), ErrNotOwner)
	want(t, f.Remove(user, "/tmp/x", false, false), nil)
	want(t, f.Chmod(user, "/etc/passwd", 0o777), ErrNotOwner)
	want(t, f.Chown(user, "/etc/passwd", 1000, -1, true), ErrNotOwner)
}

func TestPaths(t *testing.T) {
	f := image().Fork(1 << 20)
	for path, real := range map[string]string{"/bin/ls": "/usr/bin/ls", "/../../etc/./passwd": "/etc/passwd", "/bin/../bin//": "/usr/bin", "/new": "/new"} {
		if got, err := f.RealPath(root, path); got != real || err != nil {
			t.Errorf("%s is %s, %v; want %s", path, got, err, real)
		}
	}
	for path, wanted := range map[string]error{
		"/loop": ErrLoop, "/etc/passwd/x": ErrNotDir, "/no/x": ErrNotExist, "/no": ErrNotExist,
		"/" + strings.Repeat("a", 300): ErrNameTooLong, strings.Repeat("/a", 3000): ErrNameTooLong,
	} {
		_, err := f.Stat(root, path, true)
		want(t, err, wanted)
	}
}

func TestRemoveAndRename(t *testing.T) {
	f := image().Fork(1 << 20)
	want(t, f.Remove(root, "/usr", false, true), ErrNotEmpty)
	want(t, f.Remove(root, "/usr", false, false), ErrIsDir)
	want(t, f.Remove(root, "/", true, false), ErrNotOwner)
	want(t, f.Remove(root, "/bin", false, false), nil) // the link, not its target
	want(t, f.Rename(root, "/usr", "/usr/bin/x"), ErrInvalid)
	want(t, f.Rename(root, "/usr", "/opt"), nil)
	want(t, f.Rename(root, "/etc/passwd", "/opt/bin/ls"), nil)
	if got := read(t, f, "/opt/bin/ls"); got != "root" {
		t.Errorf("got %q", got)
	}
}

func TestQuota(t *testing.T) {
	f := image().Fork(20_000)
	want(t, f.Create(root, "/tmp/a", 0o644, true), nil)
	want(t, f.Append(root, "/tmp/a", nil, 1<<40), nil) // zeros are free
	want(t, f.Append(root, "/tmp/a", []byte("x"), 0), nil)
	if info, _ := f.Stat(root, "/tmp/a", true); info.Size != 1<<40+1 {
		t.Error(info.Size)
	}
	for range 1000 { // rewriting and deleting give the space back
		want(t, f.Create(root, "/tmp/b", 0o644, true), nil)
		want(t, f.Append(root, "/tmp/b", make([]byte, 5000), 0), nil)
		want(t, f.Create(root, "/tmp/b", 0o644, true), nil)
		want(t, f.Append(root, "/tmp/b", make([]byte, 5000), 0), nil)
		want(t, f.Remove(root, "/tmp/b", false, false), nil)
	}
	var err error
	for i := 0; i < 100 && err == nil; i++ {
		err = f.Mkdir(root, "/tmp/"+strings.Repeat("d", i+1), 0o755)
	}
	want(t, err, ErrNoSpace)
}

package vfs

import "testing"

func TestAttach(t *testing.T) {
	image := New()
	image.Put("/mnt/a", Info{Kind: Dir, Perm: 0o755}, "")
	image.Put("/mnt/b", Info{Kind: Dir, Perm: 0o755}, "")
	image.Put("/mnt/a/old", Info{Perm: 0o644}, "old")
	f := image.Fork(1 << 20)
	root := Cred{}
	content := func(name string) string {
		r, err := f.Open(root, name)
		if err != nil {
			return err.Error()
		}
		b := make([]byte, 100)
		n, _ := r.Read(b)
		return string(b[:n])
	}
	write := func(name, text string) error {
		if err := f.Create(root, name, 0o644, true); err != nil {
			return err
		}
		return f.Append(root, name, []byte(text), 0)
	}
	check := func(got, want string) {
		t.Helper()
		if got != want {
			t.Fatalf("got %q, want %q", got, want)
		}
	}
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	must(f.Attach("/mnt/a", "", Mount{Kind: Memory, Size: 8192}, 0o1777, 0, 0))
	check(content("/mnt/a/old"), ErrNotExist.Error())
	must(write("/mnt/a/x", "one"))
	if err := f.Append(root, "/mnt/a/x", nil, 10000); err != ErrNoSpace {
		t.Fatal(err)
	}
	must(f.Attach("/mnt/b", "/mnt/a", Mount{}, 0, 0, 0))
	must(write("/mnt/b/x", "two"))
	check(content("/mnt/a/x"), "two")
	must(f.Attach("/mnt/a", "", Mount{Kind: Memory, ReadOnly: true}, 0o755, 0, 0))
	if err := write("/mnt/a/y", ""); err != ErrReadOnly {
		t.Fatal(err)
	}
	f.Remount("/mnt/a", func(m *Mount) { m.ReadOnly = false })
	must(write("/mnt/a/y", "why"))
	if err := f.Remove(root, "/mnt/a", true, false); err != ErrBusy {
		t.Fatal(err)
	}
	if err := f.Rename(root, "/mnt/b", "/mnt/c"); err != ErrBusy {
		t.Fatal(err)
	}
	for range 2 {
		if !f.Detach("/mnt/a") {
			t.Fatal("not mounted")
		}
	}
	check(content("/mnt/a/old"), "old")
	check(content("/mnt/b/x"), "two")
	if !f.Detach("/mnt/b") || f.Detach("/mnt/b") {
		t.Fatal("wrong count")
	}
	// A directory inside itself must not go on forever.
	must(f.Attach("/mnt/b", "/mnt", Mount{}, 0, 0, 0))
	must(write("/mnt/a/z", "zz"))
	check(content("/mnt/b/a/old"), "old")
	f.Allocated("/")
	check(content("/mnt/b/b/a/old"), ErrNotExist.Error())
	if _, err := image.Stat(root, "/mnt/a/z", true); err != ErrNotExist {
		t.Fatal("the image changed")
	}
}

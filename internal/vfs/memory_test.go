package vfs

import (
	"bytes"
	"fmt"
	"io"
	"math/rand/v2"
	"runtime"
	"strings"
	"testing"
	"time"
)

func noise(n int) []byte {
	r := rand.NewChaCha8([32]byte{1})
	data := make([]byte, n)
	r.Read(data)
	return data
}

func all(t *testing.T, f *FS, path string) []byte {
	t.Helper()
	r, err := f.Open(root, path)
	if err != nil {
		t.Fatal(err)
	}
	data, err := io.ReadAll(r)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

// A file beyond the quota has the right size and contents that look like it.
func TestBeyondQuota(t *testing.T) {
	const quota = 400_000
	f := image().Fork(quota)
	data := noise(1_000_000)
	want(t, f.Create(root, "/tmp/a", 0o644, true), nil)
	for at := 0; at < len(data); at += 1000 {
		want(t, f.Append(root, "/tmp/a", data[at:at+1000], 0), nil)
	}
	got := all(t, f, "/tmp/a")
	if len(got) != len(data) || !bytes.Equal(got[:200_000], data[:200_000]) || !bytes.Equal(got, all(t, f, "/tmp/a")) {
		t.Fatal(len(got))
	}
	if n := bytes.Count(got[500_000:], []byte{0}); n > 4000 {
		t.Errorf("%d zeros", n)
	}
	r, _ := f.Open(root, "/tmp/a")
	for _, at := range []int{0, 299_000, 299_999, 300_001, 777_777, 999_990} {
		part := make([]byte, 5000)
		n, _ := r.ReadAt(part, int64(at))
		if !bytes.Equal(part[:n], got[at:min(at+5000, len(got))]) {
			t.Errorf("at %d", at)
		}
	}
	if n := f.Allocated("/tmp"); n < 1_000_000 || n > 1_010_000 {
		t.Error(n)
	}

	// Small files are still kept, and so is a change to what is there.
	want(t, f.Create(root, "/tmp/b", 0o644, true), nil)
	want(t, f.Append(root, "/tmp/b", []byte("#!/bin/sh\n"), 0), nil)
	if got := read(t, f, "/tmp/b"); got != "#!/bin/sh\n" {
		t.Errorf("%q", got)
	}
	want(t, f.WriteAt(root, "/tmp/a", []byte("here"), 10), nil)
	want(t, f.WriteAt(root, "/tmp/a", []byte("gone"), 900_000), nil)
	want(t, f.WriteAt(root, "/tmp/a", make([]byte, 50), 999_980), nil)
	if got := all(t, f, "/tmp/a"); len(got) != 1_000_030 || string(got[10:14]) != "here" {
		t.Error(len(got), string(got[10:14]))
	}
	want(t, f.Truncate(root, "/tmp/a", 600_000), nil)
	if cut := all(t, f, "/tmp/a"); !bytes.Equal(cut[20:], got[20:600_000]) {
		t.Error("the rest has changed")
	}
	want(t, f.Truncate(root, "/tmp/a", 700_000), nil)
	if long := all(t, f, "/tmp/a"); !bytes.Equal(long[600_000:], make([]byte, 100_000)) {
		t.Error("no zeros")
	}
	want(t, f.Truncate(root, "/tmp/a", 5), nil)
	if got := all(t, f, "/tmp/a"); !bytes.Equal(got, data[:5]) {
		t.Errorf("%q", got)
	}
	heap() // so that the readers are gone
	if used := f.Used(); used > quota/2 {
		t.Error(used)
	}
}

// Whatever is done over and over, the memory in use matches what is counted.
func TestMemoryIsCounted(t *testing.T) {
	if testing.Short() {
		t.Skip()
	}
	const quota = 32 << 20
	base := New()
	for i := range 20_000 {
		base.Put(fmt.Sprintf("/usr/d%d/f%d", i/50, i), Info{Perm: 0o755}, "contents")
	}
	base.Put("/tmp", Info{Kind: Dir, Perm: 0o1777}, "")
	base.Put("/mnt/a", Info{Kind: Dir, Perm: 0o755}, "")
	base.Put("/mnt/b", Info{Kind: Dir, Perm: 0o755}, "")
	block, name, target := noise(1<<20), strings.Repeat("n", 230), strings.Repeat("t", 4000)
	var kept []Reader
	attacks := []struct {
		name  string
		steps int
		step  func(f *FS, i int)
	}{
		{"one file", 200, func(f *FS, i int) {
			f.Create(root, "/tmp/x", 0o644, false)
			f.Append(root, "/tmp/x", block, 0)
		}},
		{"small files", 150_000, func(f *FS, i int) {
			path := fmt.Sprint("/tmp/", i)
			f.Create(root, path, 0o644, true)
			f.Append(root, path, block[:100], 0)
		}},
		{"names", 100_000, func(f *FS, i int) { f.Create(root, fmt.Sprint("/tmp/", name, i), 0o644, true) }},
		{"directories", 100_000, func(f *FS, i int) { f.Mkdir(root, fmt.Sprint("/tmp/", i), 0o755) }},
		{"symlinks", 100_000, func(f *FS, i int) { f.Symlink(root, target+fmt.Sprint(i), fmt.Sprint("/tmp/", i)) }},
		{"links", 100_000, func(f *FS, i int) {
			f.Create(root, "/tmp/x", 0o644, false)
			f.Link(root, "/tmp/x", fmt.Sprint("/tmp/", name, i))
		}},
		{"renaming", 100_000, func(f *FS, i int) {
			f.Create(root, fmt.Sprint("/tmp/", i), 0o644, true)
			f.Rename(root, fmt.Sprint("/tmp/", i), fmt.Sprint("/tmp/", name, i))
		}},
		{"open and deleted", 100, func(f *FS, i int) {
			for j := range 8 {
				f.Create(root, "/tmp/x", 0o644, j == 0)
				f.Append(root, "/tmp/x", block, 0)
			}
			if r, err := f.Open(root, "/tmp/x"); err == nil {
				kept = append(kept, r)
			}
			if i%2 == 0 {
				f.Remove(root, "/tmp/x", false, false)
			}
		}},
		{"open and growing", 200, func(f *FS, i int) {
			f.Create(root, "/tmp/x", 0o644, false)
			f.Append(root, "/tmp/x", block, 0)
			if r, err := f.Open(root, "/tmp/x"); err == nil {
				kept = append(kept, r)
			}
		}},
		{"changing the image", 20_000, func(f *FS, i int) { f.Chmod(root, fmt.Sprintf("/usr/d%d/f%d", i/50, i), 0o700) }},
		{"changing, deleting, filling", 200_000, func(f *FS, i int) {
			if i < 20_000 {
				f.Chmod(root, fmt.Sprintf("/usr/d%d/f%d", i/50, i), 0o700)
			} else {
				f.Remove(root, "/usr", true, false)
				f.Create(root, fmt.Sprint("/tmp/", i), 0o644, true)
			}
		}},
		{"mounting", 60, func(f *FS, i int) {
			f.Attach("/mnt/a", "", Mount{Kind: Memory}, 0o755, 0, 0)
			if i%2 == 0 {
				f.Attach("/mnt/b", "/mnt/a", Mount{}, 0, 0, 0)
			}
			f.Create(root, "/mnt/a/x", 0o644, true)
			for range 4 {
				f.Append(root, "/mnt/a/x", block, 0)
			}
			f.Detach("/mnt/a")
		}},
	}
	for _, a := range attacks {
		kept = nil
		before := heap()
		pool := NewPool(1<<30, 1000)
		f := base.Fork(quota)
		f.Pool = pool
		for i := range a.steps {
			a.step(f, i)
		}
		real, counted := heap()-before, f.Used()
		t.Logf("%-28s real %5.1f MiB, counted %5.1f MiB", a.name, float64(real)/(1<<20), float64(counted)/(1<<20))
		if real > counted*5/4+1<<20 || counted > 80<<20 {
			t.Errorf("%s: %d bytes in use, %d counted", a.name, real, counted)
		}
		if pool.Used() != counted {
			t.Errorf("%s: the pool has %d, not %d", a.name, pool.Used(), counted)
		}
		runtime.KeepAlive(kept)
		f.Discard()
		if pool.Used() != 0 {
			t.Errorf("%s: %d are never given back", a.name, pool.Used())
		}
	}
	runtime.KeepAlive(base)
}

func heap() int64 {
	for range 3 {
		runtime.GC()
		time.Sleep(5 * time.Millisecond) // for the cleanups
	}
	var m runtime.MemStats
	runtime.ReadMemStats(&m)
	return int64(m.HeapAlloc)
}

// Deleted contents count for as long as somebody reads them.
func TestReadersHold(t *testing.T) {
	f := image().Fork(1 << 20)
	write := func() {
		want(t, f.Create(root, "/tmp/a", 0o644, true), nil)
		want(t, f.Append(root, "/tmp/a", noise(500_000), 0), nil)
	}
	write()
	r, err := f.Open(root, "/tmp/a")
	want(t, err, nil)
	want(t, f.Remove(root, "/tmp/a", false, false), nil)
	heap()
	if f.Used() < 500_000 {
		t.Error(f.Used())
	}
	if data, _ := io.ReadAll(r); !bytes.Equal(data, noise(500_000)) {
		t.Error("the reader sees something else")
	}
	runtime.KeepAlive(r)
	r = nil
	for i := 0; f.Used() > 100_000; i++ {
		if heap(); i > 100 {
			t.Fatal(f.Used())
		}
	}
}

// Many attackers together stay within the pool, and leave room for a new one.
func TestPool(t *testing.T) {
	pool := NewPool(64<<20, 100)
	base := image()
	block := noise(1 << 20)
	var attackers []*FS
	for range 40 {
		f := base.Fork(32 << 20)
		f.Pool = pool
		attackers = append(attackers, f)
		want(t, f.Create(root, "/tmp/a", 0o644, true), nil)
		for range 30 {
			want(t, f.Append(root, "/tmp/a", block, 0), nil)
		}
		if info, _ := f.Stat(root, "/tmp/a", true); info.Size != 30<<20 {
			t.Fatal(info.Size)
		}
	}
	if used := pool.Used(); used < 40<<20 || used > 64<<20 {
		t.Errorf("%d bytes used", used)
	}
	f := base.Fork(32 << 20)
	f.Pool = pool
	want(t, f.Create(root, "/tmp/new", 0o755, true), nil)
	want(t, f.Append(root, "/tmp/new", []byte("small"), 0), nil)
	want(t, f.Chmod(root, "/etc/passwd", 0o600), nil)
	if got := read(t, f, "/tmp/new"); got != "small" {
		t.Errorf("%q", got)
	}
	for _, f := range append(attackers, f) {
		f.Discard()
	}
	if pool.Used() != 0 {
		t.Error(pool.Used())
	}
}

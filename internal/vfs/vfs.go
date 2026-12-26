// Package vfs is an in-memory Unix filesystem. A prepared image is shared by
// all sessions; each works on a Fork, which copies only what it changes.
package vfs

import (
	"bytes"
	"io"
	"maps"
	"slices"
	"strings"
	"sync"
	"time"
)

// Error is a filesystem error, worded like the C library does.
type Error string

func (e Error) Error() string { return string(e) }

const (
	ErrNotExist    Error = "No such file or directory"
	ErrExist       Error = "File exists"
	ErrNotDir      Error = "Not a directory"
	ErrIsDir       Error = "Is a directory"
	ErrNotEmpty    Error = "Directory not empty"
	ErrPermission  Error = "Permission denied"
	ErrNotOwner    Error = "Operation not permitted"
	ErrNoSpace     Error = "No space left on device"
	ErrLoop        Error = "Too many levels of symbolic links"
	ErrNameTooLong Error = "File name too long"
	ErrInvalid     Error = "Invalid argument"
	ErrBusy        Error = "Device or resource busy"
	ErrReadOnly    Error = "Read-only file system"
	ErrIO          Error = "Input/output error"
	ErrCrossDevice Error = "Invalid cross-device link"
)

const (
	maxPath     = 4096
	maxName     = 255
	maxSymlinks = 40
)

type Kind uint8

const (
	File Kind = iota
	Dir
	Symlink
	Device // a character device
	BlockDevice
	Fifo
	Socket
)

// Special reports whether a file of this kind has no contents of its own.
func (k Kind) Special() bool { return k >= Device }

// Mount is a filesystem below a directory. The virtual ones only allow what
// the kernel does.
type Mount struct {
	Kind MountKind
	Dev  [2]int // device number, major and minor

	ReadOnly, NoExec bool
	Size             int64 // that its files may take, if limited
}

type MountKind uint8

const (
	Disk MountKind = iota
	Memory
	Proc
	Sys
)

// Cred is the user on whose behalf an operation runs. UID 0 may do anything.
type Cred struct {
	UID, GID int
	Groups   []int // besides GID
}

// Info describes a file.
type Info struct {
	Name     string
	Kind     Kind
	Perm     uint16 // including setuid, setgid and sticky bits
	UID, GID int
	Size     int64
	ModTime  time.Time
	Target   string // of a symlink
	Links    int
	Rdev     [2]int // which device it is, for a device
	// Changed is when anything about the file changed, Born when it was made.
	Accessed, Changed, Born time.Time
	Inode                   uint64
	Mount                   Mount
	Flags                   uint32 // as shown by lsattr
	Original                bool   // still as in the image that the FS was forked from
	Holes                   int64  // how much of Size takes no space
}

// Flags of a file.
const (
	Immutable  uint32 = 0x10
	AppendOnly uint32 = 0x20
)

type node struct {
	kind     Kind
	perm     uint16
	uid, gid int
	mtime    time.Time
	data     []byte
	repeats  int64 // how many bytes after data were not kept, see memory.go
	size     int64 // at least len(data) + repeats; the rest reads as zeros
	holes    int64 // how much of size takes no space on the disk
	target   string
	children map[string]*node
	covers   map[string][]*node // what the children were before something was mounted there
	generate func() []byte      // contents computed on every read
	source   func() Reader      // contents of a large file, made up while reading
	owner    *FS                // the only FS that may modify this node

	cost, stored int64 // counted for the node and for data
	house        bool  // counted as the host's own
	lease        *lease

	inode               uint64
	links               int // names beyond the first
	rdev                [2]int
	flags               uint32
	mount               *Mount // on a directory where a filesystem is mounted
	atime, ctime, btime time.Time
}

// FS is a filesystem. Its methods take absolute paths and are safe for
// concurrent use.
type FS struct {
	mu    sync.Mutex
	root  *node
	quota int64
	used  int64  // of the quota
	house int64  // by the host itself
	held  int64  // by files that are gone, but still being read
	binds bool   // whether a directory was ever mounted at a second place
	inode uint64 // the last one given out
	// Pool is the memory shared with others, if limited. It must be set before
	// anything is changed.
	Pool *Pool
	// Installed is when files were made that do not say so themselves.
	Installed time.Time
	// Capacity limits what files seem to take in all, including zeros.
	Capacity int64
	seeming  int64 // at least that much, as of now
	Owner    any   // whoever uses this, for contents that are computed
}

// New returns an empty filesystem without a size limit.
func New() *FS {
	f := &FS{quota: 1 << 62}
	f.root = &node{kind: Dir, perm: 0o755, children: map[string]*node{}, owner: f, inode: 2, mount: &Mount{}}
	f.inode = 11
	return f
}

// Fork returns an independent copy that can grow by quota bytes. f must not
// be modified afterwards.
func (f *FS) Fork(quota int64) *FS {
	return &FS{root: f.root, quota: quota, inode: f.inode, Installed: f.Installed}
}

// Allocated returns how much space the files at and below a path seem to take
// that were made or changed since the fork, without other filesystems.
func (f *FS) Allocated(path string) int64 {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.allocated(path)
}

func (f *FS) allocated(path string) int64 {
	_, n, err := f.find(Cred{}, path, true)
	if err != nil {
		return 0
	}
	var sum func(n *node) int64
	sum = func(n *node) int64 {
		if n.owner != f || n.kind != Dir {
			if n.owner != f || n.kind != File || n.generate != nil {
				return 0
			}
			return (n.size - n.holes + 4095) &^ 4095
		}
		total := int64(0)
		for name, child := range n.children {
			if child.mount == nil && len(n.covers[name]) == 0 {
				total += sum(child)
			}
		}
		return total
	}
	return sum(n)
}

// nextInode spreads the numbers a bit, as a used disk does.
func (f *FS) nextInode() uint64 {
	f.inode += 1 + f.inode*7919%5
	return f.inode
}

// mountAt returns the filesystem that a canonical path is on.
func (f *FS) mountAt(canon []string) Mount {
	n := f.root
	mount := Mount{}
	if n.mount != nil {
		mount = *n.mount
	}
	for _, name := range canon {
		if n = n.children[name]; n == nil {
			break
		}
		if n.mount != nil {
			mount = *n.mount
		}
	}
	return mount
}

func (f *FS) infoAt(canon []string, n *node) Info {
	name := "/"
	if len(canon) > 0 {
		name = canon[len(canon)-1]
	}
	return f.info(n, name, f.mountAt(canon))
}

func (n *node) allows(c Cred, bit uint16) bool {
	switch {
	case c.UID == 0:
		return bit != 1 || n.kind == Dir || n.perm&0o111 != 0
	case c.UID == n.uid:
		bit <<= 6
	case c.GID == n.gid || slices.Contains(c.Groups, n.gid):
		bit <<= 3
	}
	return n.perm&bit != 0
}

func (f *FS) info(n *node, name string, mount Mount) Info {
	if n.mount != nil {
		mount = *n.mount
	}
	info := Info{Name: name, Kind: n.kind, Perm: n.perm, UID: n.uid, GID: n.gid, Size: n.size, ModTime: n.mtime,
		Target: n.target, Links: 1 + n.links, Rdev: n.rdev, Accessed: n.atime, Changed: n.ctime, Born: n.btime,
		Inode: n.inode, Mount: mount, Flags: n.flags, Original: n.owner != f, Holes: n.holes}
	if info.ModTime.IsZero() {
		info.ModTime = f.Installed
		if mount.Kind >= Proc { // files appear there when somebody looks
			info.ModTime = time.Now()
		}
	}
	latest := func(a, b time.Time) time.Time {
		if a.After(b) {
			return a
		}
		return b
	}
	if info.Changed.IsZero() {
		info.Changed = latest(info.ModTime, f.Installed)
	}
	if info.Accessed.IsZero() {
		info.Accessed = info.ModTime
	}
	if info.Born.IsZero() {
		info.Born = info.ModTime
		if n.owner != f && !f.Installed.IsZero() {
			info.Born = f.Installed
		}
	}
	switch n.kind {
	case Dir:
		info.Links = 2
		for _, child := range n.children {
			if child.kind == Dir {
				info.Links++
			}
		}
		switch mount.Kind {
		case Disk:
			// A name takes about 24 bytes, in blocks of 4096.
			info.Size = 4096 * int64(1+len(n.children)/170)
		case Memory:
			info.Size = 20 * int64(2+len(n.children))
		default:
			info.Size = 0
			if mount.Kind == Proc {
				info.Perm &^= 0o222
			}
		}
	case Symlink:
		info.Size, info.Perm = int64(len(n.target)), 0o777
		if mount.Kind >= Proc {
			info.Size = 0
			if n.perm != 0 && n.perm < 0o777 { // of an open file
				info.Size, info.Perm = 64, n.perm
			}
		}
	case File:
		switch mount.Kind {
		case Proc:
			info.Size = 0
		case Sys:
			info.Size = 4096
		}
	}
	return info
}

// walk resolves a path to its canonical components. The node is nil, without
// an error, if only the last component does not exist.
func (f *FS) walk(c Cred, path string, follow bool) ([]string, *node, error) {
	if len(path) > maxPath {
		return nil, nil, ErrNameTooLong
	}
	todo := strings.Split(path, "/")
	var canon []string
	nodes := []*node{f.root}
	links := 0
	for len(todo) > 0 {
		name := todo[0]
		todo = todo[1:]
		dir := nodes[len(nodes)-1]
		switch name {
		case "":
			continue
		case ".", "..":
			if dir.kind != Dir {
				return nil, nil, ErrNotDir
			}
			if name == ".." && len(canon) > 0 {
				canon, nodes = canon[:len(canon)-1], nodes[:len(nodes)-1]
			}
			continue
		}
		last := !slices.ContainsFunc(todo, func(s string) bool { return s != "" })
		switch {
		case dir.kind != Dir:
			return nil, nil, ErrNotDir
		case !dir.allows(c, 1):
			return nil, nil, ErrPermission
		case len(name) > maxName:
			return nil, nil, ErrNameTooLong
		}
		child := dir.children[name]
		if child == nil {
			if last {
				return append(canon, name), nil, nil
			}
			return nil, nil, ErrNotExist
		}
		if child.kind == Symlink && (follow || !last) {
			if links++; links > maxSymlinks {
				return nil, nil, ErrLoop
			}
			if strings.HasPrefix(child.target, "/") {
				canon, nodes = nil, nodes[:1]
			}
			todo = append(strings.Split(child.target, "/"), todo...)
			continue
		}
		canon, nodes = append(canon, name), append(nodes, child)
	}
	return canon, nodes[len(nodes)-1], nil
}

func (f *FS) find(c Cred, path string, follow bool) ([]string, *node, error) {
	canon, n, err := f.walk(c, path, follow)
	if err == nil && n == nil {
		err = ErrNotExist
	}
	return canon, n, err
}

// mutable returns the node at a canonical path for modification, first copying
// every shared node on the way.
func (f *FS) mutable(canon []string) *node {
	f.root = f.own(f.root, "")
	n := f.root
	for _, name := range canon {
		child := f.own(n.children[name], name)
		n.children[name] = child
		n = child
	}
	return n
}

func (f *FS) own(n *node, name string) *node {
	if n.owner == f {
		return n
	}
	c := *n
	c.owner = f
	c.children, c.covers = maps.Clone(n.children), maps.Clone(n.covers)
	c.data = n.data[:len(n.data):len(n.data)] // shared until something is appended
	c.house, c.lease, c.stored = true, nil, 0
	c.cost = c.weight(name) + entryCost*int64(len(c.children))
	f.count(c.cost, true)
	return &c
}

// parent returns the directory holding a canonical path, ready for adding or
// removing entries.
func (f *FS) parent(c Cred, canon []string) (*node, string, error) {
	if len(canon) == 0 {
		return nil, "", ErrExist
	}
	dir := canon[:len(canon)-1]
	n := f.root
	for _, name := range dir {
		n = n.children[name]
	}
	if !n.allows(c, 2) {
		return nil, "", ErrPermission
	}
	switch f.mountAt(dir).Kind {
	case Proc:
		return nil, "", ErrNotExist
	case Sys:
		return nil, "", ErrPermission
	}
	if n.flags&(Immutable|AppendOnly) != 0 {
		return nil, "", ErrNotOwner
	}
	if f.mountAt(dir).ReadOnly {
		return nil, "", ErrReadOnly
	}
	if err := f.copyable(n); err != nil {
		return nil, "", err
	}
	return f.mutable(dir), canon[len(canon)-1], nil
}

func (f *FS) add(c Cred, canon []string, n *node) (*node, error) {
	dir, name, err := f.parent(c, canon)
	if err != nil {
		return nil, err
	}
	if err := f.charge(n, n.weight(name)); err != nil {
		return nil, err
	}
	n.owner, n.uid, n.gid, n.mtime = f, c.UID, c.GID, time.Now()
	n.inode, n.ctime, n.btime = f.nextInode(), n.mtime, n.mtime
	if dir.perm&0o2000 != 0 { // setgid directories pass on their group
		n.gid = dir.gid
		if n.kind == Dir {
			n.perm |= 0o2000
		}
	}
	dir.children[name] = n
	dir.mtime, dir.ctime = n.mtime, n.mtime
	return n, nil
}

// Stat describes a file, following a final symlink if follow is set.
func (f *FS) Stat(c Cred, path string, follow bool) (Info, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	canon, n, err := f.find(c, path, follow)
	if err != nil {
		return Info{}, err
	}
	return f.infoAt(canon, n), nil
}

// RealPath resolves all symlinks. The last component need not exist.
func (f *FS) RealPath(c Cred, path string) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	canon, _, err := f.walk(c, path, true)
	return "/" + strings.Join(canon, "/"), err
}

// Allowed reports whether c has permission bit 4 (read), 2 (write) or 1
// (execute or search).
func (f *FS) Allowed(c Cred, path string, bit uint16) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	canon, n, err := f.find(c, path, true)
	return err == nil && n.allows(c, bit) && !(bit == 1 && n.kind == File && f.mountAt(canon).NoExec)
}

// ReadDir lists a directory in name order.
func (f *FS) ReadDir(c Cred, path string) ([]Info, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	canon, n, err := f.find(c, path, true)
	switch {
	case err != nil:
		return nil, err
	case n.kind != Dir:
		return nil, ErrNotDir
	case !n.allows(c, 4):
		return nil, ErrPermission
	}
	mount := f.mountAt(canon)
	infos := make([]Info, 0, len(n.children))
	for _, name := range slices.Sorted(maps.Keys(n.children)) {
		infos = append(infos, f.info(n.children[name], name, mount))
	}
	return infos, nil
}

// Reader reads a file, from the start or anywhere.
type Reader interface {
	io.Reader
	io.ReaderAt
}

// Open returns the contents of a file. Later changes do not affect the reader.
func (f *FS) Open(c Cred, path string) (reader Reader, err error) {
	f.mu.Lock()
	var generate func() []byte
	defer func() {
		f.mu.Unlock()
		if generate != nil { // this may read other files
			reader = bytes.NewReader(generate())
		}
	}()
	_, n, err := f.find(c, path, true)
	switch {
	case err != nil:
		return nil, err
	case n.kind == Dir:
		return nil, ErrIsDir
	case !n.allows(c, 4):
		return nil, ErrPermission
	case n.generate != nil:
		generate = n.generate
		return nil, nil
	case n.source != nil:
		return n.source(), nil
	}
	// Appending never changes bytes that are already there, so the reader can
	// share them.
	r := &fileReader{data: n.data, repeats: n.repeats, size: n.size}
	if n.owner == f && len(n.data) >= headSize {
		if n.lease == nil {
			n.lease = new(lease)
		}
		r.lease = n.lease
	}
	return r, nil
}

type fileReader struct {
	data    []byte
	repeats int64
	size    int64
	pos     int64
	lease   *lease
}

func (r *fileReader) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	n, _ := r.ReadAt(p, r.pos)
	if r.pos += int64(n); n == 0 {
		return 0, io.EOF
	}
	return n, nil
}

func (r *fileReader) ReadAt(p []byte, pos int64) (int, error) {
	if pos < 0 || pos >= r.size {
		return 0, io.EOF
	}
	n := int(min(int64(len(p)), r.size-pos))
	copied := 0
	if pos < int64(len(r.data)) {
		copied = copy(p[:n], r.data[pos:])
	}
	if kept := int64(len(r.data)); kept > 0 {
		from := last(r.data)
		for at := pos + int64(copied); copied < n && at < kept+r.repeats; at = pos + int64(copied) {
			most := min(int64(n), kept+r.repeats-pos)
			copied += copy(p[copied:most], r.data[from+(at-kept)%(kept-from):])
		}
	}
	clear(p[copied:n])
	if n < len(p) {
		return n, io.EOF
	}
	return n, nil
}

// writable checks whether c may change the contents of an existing file. kept
// tells that nothing is to be done, as for a device.
func (f *FS) writable(c Cred, canon []string, n *node, appending bool) (mount Mount, kept bool, err error) {
	mount = f.mountAt(canon)
	switch {
	case n.kind == Dir:
		return mount, false, ErrIsDir
	case mount.ReadOnly && !n.kind.Special():
		return mount, false, ErrReadOnly
	case !n.allows(c, 2):
		return mount, false, ErrPermission
	case mount.Kind == Sys && n.perm&0o222 == 0:
		return mount, false, ErrInvalid
	case n.kind.Special():
		return mount, true, nil
	case n.flags&Immutable != 0, n.flags&AppendOnly != 0 && !appending:
		return mount, false, ErrNotOwner
	}
	return mount, false, f.copyable(n)
}

// Files with made-up contents get real ones up to this size before a change.
const maxMaterial = 1 << 20

func (f *FS) materialize(n *node) {
	if n.source == nil {
		return
	}
	data := make([]byte, f.fits(n, min(n.size, maxMaterial)))
	if _, err := io.ReadFull(n.source(), data); err != nil {
		data = nil
	}
	f.store(n, data)
	n.source = nil
}

// touch notes a change of the contents.
func (n *node) touch() {
	n.mtime = time.Now()
	n.ctime = n.mtime
}

// setKernel changes a file in /proc or /sys. Each write replaces the value.
func (n *node) setKernel(data []byte) error {
	if n.perm&0o222 == 0 {
		return ErrIO
	}
	value := append(bytes.TrimRight(slices.Clone(data[:min(len(data), 4096)]), "\n"), '\n')
	n.generate = func() []byte { return value }
	return nil
}

// Create makes sure a file exists and can be written, emptying it if truncate
// is set.
func (f *FS) Create(c Cred, path string, perm uint16, truncate bool) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if strings.HasSuffix(path, "/") {
		return ErrIsDir
	}
	canon, n, err := f.walk(c, path, true)
	if err != nil {
		return err
	}
	if n == nil {
		_, err := f.add(c, canon, &node{kind: File, perm: perm})
		return err
	}
	mount, kept, err := f.writable(c, canon, n, !truncate)
	if err != nil || kept || !truncate || mount.Kind >= Proc {
		return err
	}
	n = f.mutable(canon)
	f.store(n, nil)
	n.repeats, n.size, n.holes, n.generate, n.source = 0, 0, 0, nil, nil
	n.touch()
	return nil
}

// Exclusive creates a file that must not exist yet, not even as a symlink.
func (f *FS) Exclusive(c Cred, path string, perm uint16) error {
	return f.make(c, path, &node{kind: File, perm: perm})
}

// Mknod creates a device, named pipe or socket.
func (f *FS) Mknod(c Cred, path string, kind Kind, perm uint16, rdev [2]int) error {
	if c.UID != 0 && (kind == Device || kind == BlockDevice) {
		return ErrNotOwner
	}
	return f.make(c, path, &node{kind: kind, perm: perm, rdev: rdev})
}

func (f *FS) make(c Cred, path string, n *node) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	canon, old, err := f.walk(c, path, false)
	if err != nil {
		return err
	}
	if old != nil {
		return ErrExist
	}
	_, err = f.add(c, canon, n)
	return err
}

// Link gives a file another name.
func (f *FS) Link(c Cred, from, to string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	src, n, err := f.find(c, from, false)
	if err != nil {
		return err
	}
	dst, old, err := f.walk(c, to, false)
	switch {
	case err != nil:
		return err
	case n.kind == Dir, n.flags&(Immutable|AppendOnly) != 0:
		return ErrNotOwner
	case old != nil:
		return ErrExist
	}
	if f.mountAt(src) != f.mountAt(dst[:max(0, len(dst)-1)]) {
		return ErrCrossDevice
	}
	dir, name, err := f.parent(c, dst)
	if err != nil {
		return err
	}
	if err := f.copyable(n); err != nil {
		return err
	}
	n = f.mutable(src)
	if err := f.charge(n, int64(nodeCost+len(name))); err != nil {
		return err
	}
	n.links++
	n.ctime = time.Now()
	dir.children[name] = n
	dir.mtime, dir.ctime = n.ctime, n.ctime
	return nil
}

// WriteAt changes part of an existing file, or extends it.
func (f *FS) WriteAt(c Cred, path string, data []byte, pos int64) error {
	f.mu.Lock()
	canon, n, err := f.find(c, path, true)
	if err != nil {
		f.mu.Unlock()
		return err
	}
	if pos >= n.size || n.kind != File || f.mountAt(canon).Kind >= Proc {
		size := n.size
		f.mu.Unlock()
		if n.kind == File && pos > size {
			if err := f.Truncate(c, path, pos); err != nil {
				return err
			}
		}
		return f.Append(c, path, data, 0)
	}
	defer f.mu.Unlock()
	if _, kept, err := f.writable(c, canon, n, false); err != nil || kept {
		return err
	}
	n = f.mutable(canon)
	f.materialize(n)
	end, kept := pos+int64(len(data)), int64(len(n.data))
	if grow := end - max(n.size-n.holes, kept); grow > 0 && f.room(canon, n) < min(grow, int64(len(data))) {
		return ErrNoSpace
	}
	length := kept
	if end > kept && n.repeats == 0 {
		if fits := kept + f.fits(n, end-kept); fits > pos {
			length = fits
		}
	}
	if pos < length { // readers may share the old contents
		fresh := make([]byte, length)
		copy(fresh, n.data)
		copy(fresh[pos:], data)
		f.store(n, fresh)
	}
	if end >= n.size && n.size <= length+n.repeats {
		n.repeats = max(end, length) - length
	}
	n.generate, n.size = nil, max(n.size, end)
	n.holes = max(0, min(n.holes, n.holes-int64(len(data))&^4095))
	n.touch()
	return nil
}

// Truncate cuts a file off, or fills it up with zeros.
func (f *FS) Truncate(c Cred, path string, size int64) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	canon, n, err := f.find(c, path, true)
	if err != nil {
		return err
	}
	if size < 0 || n.kind.Special() {
		return ErrInvalid
	}
	if mount, kept, err := f.writable(c, canon, n, false); err != nil || kept || mount.Kind >= Proc {
		return err
	}
	n = f.mutable(canon)
	f.materialize(n)
	if size < int64(len(n.data)) {
		f.store(n, slices.Clone(n.data[:size]))
	}
	n.repeats = max(0, min(n.repeats, size-int64(len(n.data))))
	if size > n.size {
		n.holes += size - n.size
	} else {
		n.holes = min(n.holes, size)
	}
	n.size, n.generate = size, nil
	n.touch()
	return nil
}

// Append adds data to the end of an existing file, followed by zeros bytes of
// value 0, which take no space.
func (f *FS) Append(c Cred, path string, data []byte, zeros int64) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	canon, n, err := f.find(c, path, true)
	if err != nil {
		return err
	}
	mount, kept, err := f.writable(c, canon, n, true)
	if err != nil || kept {
		return err
	}
	n = f.mutable(canon)
	if mount.Kind >= Proc {
		if len(data) == 0 {
			return nil
		}
		return n.setKernel(data)
	}
	if n.generate != nil {
		f.store(n, nil)
		n.generate = nil
	}
	f.materialize(n)
	var full error
	if room := f.room(canon, n); int64(len(data))+zeros > room { // what fits is written
		full = ErrNoSpace
		data = data[:min(int64(len(data)), room)]
		zeros = min(zeros, room-int64(len(data)))
	}
	f.seeming += int64(len(data)) + zeros
	if len(data) > 0 {
		length := int64(len(data))
		gap := n.size - int64(len(n.data)) - n.repeats // earlier zeros now need real space
		keep := int64(0)
		if n.repeats == 0 {
			keep = f.fits(n, gap+length) - gap
		}
		if keep > 0 {
			grown := n.data
			if gap > 0 {
				grown = append(grown, make([]byte, gap)...)
			}
			f.store(n, append(grown, data[:keep]...))
			gap = 0
		}
		if gap == 0 {
			n.repeats += length - max(0, keep)
		}
		n.size += length
	}
	n.size += zeros
	n.touch()
	return full
}

// Mkdir creates one directory.
func (f *FS) Mkdir(c Cred, path string, perm uint16) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	canon, n, err := f.walk(c, path, true)
	if err != nil {
		return err
	}
	if n != nil {
		return ErrExist
	}
	_, err = f.add(c, canon, &node{kind: Dir, perm: perm, children: map[string]*node{}})
	return err
}

// Symlink creates a symbolic link.
func (f *FS) Symlink(c Cred, target, path string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	canon, n, err := f.walk(c, path, false)
	if err != nil {
		return err
	}
	if n != nil {
		return ErrExist
	}
	_, err = f.add(c, canon, &node{kind: Symlink, perm: 0o777, target: target})
	return err
}

// Remove deletes a file or, if recursive is set, a whole tree. An empty
// directory can be deleted with emptyDir.
func (f *FS) Remove(c Cred, path string, recursive, emptyDir bool) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	canon, n, err := f.find(c, path, false)
	switch {
	case err != nil:
		return err
	case len(canon) == 0, n.mount == nil && f.mountAt(canon).Kind >= Proc:
		return ErrNotOwner
	case (n.mount != nil || f.mounted(canon)) && (recursive || emptyDir || n.kind != Dir):
		return ErrBusy
	case n.flags&(Immutable|AppendOnly) != 0 && (n.kind != Dir || recursive || emptyDir):
		return ErrNotOwner
	case n.kind == Dir && !recursive && !emptyDir:
		return ErrIsDir
	case n.kind != Dir && emptyDir:
		return ErrNotDir
	case n.kind == Dir && !recursive && len(n.children) > 0:
		return ErrNotEmpty
	}
	dir, name, err := f.parent(c, canon)
	if err != nil {
		return err
	}
	if dir.perm&0o1000 != 0 && c.UID != 0 && c.UID != n.uid && c.UID != dir.uid {
		return ErrNotOwner // sticky directory such as /tmp
	}
	f.release(dir.children[name], name)
	delete(dir.children, name)
	dir.touch()
	return nil
}

// Rename moves a file or directory to the exact path to, replacing a file.
func (f *FS) Rename(c Cred, from, to string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	src, n, err := f.find(c, from, false)
	if err != nil {
		return err
	}
	dst, old, err := f.walk(c, to, false)
	if err != nil {
		return err
	}
	switch {
	case len(src) == 0 || len(dst) >= len(src) && slices.Equal(dst[:len(src)], src):
		return ErrInvalid // into itself
	case n.mount != nil, old != nil && old.mount != nil, f.mounted(src), f.mounted(dst):
		return ErrBusy
	case old != nil && old.kind == Dir && n.kind != Dir:
		return ErrIsDir
	case old != nil && old.kind != Dir && n.kind == Dir:
		return ErrNotDir
	case old != nil && old.kind == Dir && len(old.children) > 0:
		return ErrNotEmpty
	case n.flags&(Immutable|AppendOnly) != 0, f.mountAt(src).Kind >= Proc:
		return ErrNotOwner
	case old != nil && old.flags&(Immutable|AppendOnly) != 0:
		return ErrNotOwner
	}
	srcDir, srcName, err := f.parent(c, src)
	if err != nil {
		return err
	}
	dstDir, dstName, err := f.parent(c, dst)
	if err != nil {
		return err
	}
	if err := f.copyable(n); err != nil {
		return err
	}
	n = f.mutable(src)
	if err := f.charge(n, int64(len(dstName)-len(srcName))); err != nil {
		return err
	}
	if old != nil {
		f.release(dstDir.children[dstName], dstName)
	}
	delete(srcDir.children, srcName)
	dstDir.children[dstName] = n
	srcDir.touch()
	dstDir.touch()
	return nil
}

func (f *FS) change(c Cred, path string, rootOnly, follow bool, apply func(*node)) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	canon, n, err := f.find(c, path, follow)
	if err != nil {
		return err
	}
	if n.flags&(Immutable|AppendOnly) != 0 {
		return ErrNotOwner
	}
	if c.UID != 0 && (rootOnly || c.UID != n.uid) {
		return ErrNotOwner
	}
	if f.mountAt(canon).ReadOnly {
		return ErrReadOnly
	}
	if err := f.copyable(n); err != nil {
		return err
	}
	n = f.mutable(canon)
	n.ctime = time.Now()
	apply(n)
	return nil
}

func (f *FS) Chmod(c Cred, path string, perm uint16) error {
	return f.change(c, path, false, true, func(n *node) { n.perm = perm & 0o7777 })
}

// Chown changes the owner and group; -1 keeps the current one. It takes the
// setuid and setgid bits off a program.
func (f *FS) Chown(c Cred, path string, uid, gid int, follow bool) error {
	return f.change(c, path, true, follow, func(n *node) {
		if uid >= 0 {
			n.uid = uid
		}
		if gid >= 0 {
			n.gid = gid
		}
		if n.kind == File {
			n.perm &^= 0o6000
		}
	})
}

func (f *FS) SetModTime(c Cred, path string, t time.Time) error {
	return f.SetTimes(c, path, time.Time{}, t)
}

// SetTimes changes the times of a file, except those that are zero.
func (f *FS) SetTimes(c Cred, path string, accessed, modified time.Time) error {
	return f.change(c, path, false, true, func(n *node) {
		if n.atime.IsZero() {
			n.atime = n.mtime
		}
		if !accessed.IsZero() {
			n.atime = accessed
		}
		if !modified.IsZero() {
			n.mtime = modified
		}
	})
}

// SetFlags changes what lsattr shows. Only root may.
func (f *FS) SetFlags(c Cred, path string, flags uint32) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	canon, n, err := f.find(c, path, true)
	switch {
	case err != nil:
		return err
	case c.UID != 0:
		return ErrNotOwner
	case f.mountAt(canon).Kind >= Proc, n.kind.Special():
		return Error("Inappropriate ioctl for device")
	}
	if err := f.copyable(n); err != nil {
		return err
	}
	n = f.mutable(canon)
	n.flags, n.ctime = flags, time.Now()
	return nil
}

// The remaining methods are for the fake host itself. They ignore permissions,
// the quota and symlinks, and leave alone paths that lead through a file.

// Put creates or replaces an entry, along with missing directories.
func (f *FS) Put(path string, info Info, data string) {
	f.put(path, &node{kind: info.Kind, perm: info.Perm, uid: info.UID, gid: info.GID,
		mtime: info.ModTime, target: info.Target, data: []byte(data), size: max(info.Size, int64(len(data))),
		rdev: info.Rdev, inode: info.Inode})
}

// Mount puts a filesystem on an existing directory.
func (f *FS) Mount(path string, mount Mount, inode uint64) {
	f.mu.Lock()
	defer f.mu.Unlock()
	canon, n, err := f.find(Cred{}, path, false)
	if err != nil || n.kind != Dir {
		return
	}
	n = f.mutable(canon)
	n.mount, n.inode = &mount, inode
}

// mounted reports whether something was mounted there with Attach.
func (f *FS) mounted(canon []string) bool {
	n := f.root
	for i, name := range canon {
		if i == len(canon)-1 {
			return len(n.covers[name]) > 0
		}
		if n = n.children[name]; n == nil {
			break
		}
	}
	return false
}

// Attached reports whether something is mounted at a path with Attach.
func (f *FS) Attached(path string) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	canon, _, err := f.find(Cred{}, path, true)
	return err == nil && f.mounted(canon)
}

// Attach mounts a new, empty filesystem over a directory. If from is not
// empty, that directory or file appears there instead.
func (f *FS) Attach(path, from string, mount Mount, perm uint16, uid, gid int) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	canon, n, err := f.find(Cred{}, path, true)
	if err != nil {
		return err
	}
	if len(canon) == 0 {
		return ErrBusy
	}
	now := time.Now()
	top := &node{kind: Dir, perm: perm, uid: uid, gid: gid, mtime: now, atime: now, ctime: now, btime: now, children: map[string]*node{}, owner: f, inode: 1, mount: &mount}
	if from != "" {
		source, other, err := f.find(Cred{}, from, true)
		switch {
		case err != nil:
			return err
		case (other.kind == Dir) != (n.kind == Dir):
			return ErrNotDir
		}
		f.binds = true
		if top = f.mutable(source); top.kind == Dir {
			copied := *top // with the same children
			copied.mount = &mount
			copied.cost, copied.stored, copied.house = 0, 0, false
			if len(canon) >= len(source) && slices.Equal(canon[:len(source)], source) {
				// Its own parent, so without what is changed there later.
				copied.children, copied.covers = maps.Clone(top.children), nil
				for _, child := range copied.children {
					if child.owner == f {
						child.owner = nil
					}
				}
			}
			top = &copied
		}
	}
	name := canon[len(canon)-1]
	if top.kind == Dir {
		if err := f.charge(top, top.weight(name)+entryCost*int64(len(top.children))); err != nil {
			return err
		}
	}
	dir := f.mutable(canon[:len(canon)-1])
	covers := maps.Clone(dir.covers)
	if covers == nil {
		covers = map[string][]*node{}
	}
	covers[name] = append(slices.Clone(covers[name]), dir.children[name])
	dir.covers, dir.children[name] = covers, top
	return nil
}

// Detach undoes Attach. It reports whether something was mounted there.
func (f *FS) Detach(path string) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	canon, _, err := f.find(Cred{}, path, true)
	if err != nil || !f.mounted(canon) {
		return false
	}
	name := canon[len(canon)-1]
	dir := f.mutable(canon[:len(canon)-1])
	covers := maps.Clone(dir.covers)
	if top := dir.children[name]; top.owner == f && top.kind == Dir {
		if !f.binds {
			f.release(top, name) // with all that is in it
		} else {
			f.count(-top.cost, top.house)
			top.cost = 0
		}
	}
	last := len(covers[name]) - 1
	dir.children[name], covers[name] = covers[name][last], covers[name][:last]
	dir.covers = covers
	return true
}

// Remount changes a mounted filesystem.
func (f *FS) Remount(path string, change func(m *Mount)) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if canon, n, err := f.find(Cred{}, path, true); err == nil && n.mount != nil {
		n = f.mutable(canon)
		mount := *n.mount
		change(&mount)
		n.mount = &mount
	}
}

// room returns how much a file may still grow on its filesystem.
func (f *FS) room(canon []string, file *node) int64 {
	var top []string
	n, size := f.root, int64(0)
	for i, name := range canon {
		if n = n.children[name]; n == nil {
			break
		}
		if n.mount != nil {
			top, size = canon[:i+1], n.mount.Size
		}
	}
	slack := (4096 - file.size%4096) % 4096
	if size == 0 {
		if size = f.Capacity; size == 0 {
			return 1 << 60
		}
		if f.seeming > size-1<<30 { // close enough to count
			f.seeming = f.allocated("/")
		}
		return max(0, size-f.seeming) + slack
	}
	return max(0, size-f.allocated("/"+strings.Join(top, "/"))) + slack
}

// Share lets a directory appear at a second place, too.
func (f *FS) Share(from, to string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	canon, n, err := f.find(Cred{}, from, false)
	names := strings.Split(strings.Trim(to, "/"), "/")
	if err != nil || n.kind != Dir || len(canon) == 0 || len(names) < 2 {
		return
	}
	if n.owner == f { // otherwise other filesystems may be reading it
		n.owner = nil // a change copies it
	}
	if up, dir, err := f.find(Cred{}, "/"+strings.Join(names[:len(names)-1], "/"), false); err == nil && dir.kind == Dir {
		f.mutable(up).children[names[len(names)-1]] = n
	}
}

// Delete removes an entry of any kind.
func (f *FS) Delete(path string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	canon, n, err := f.find(Cred{}, path, false)
	if err != nil || len(canon) == 0 {
		return
	}
	dir := f.mutable(canon[:len(canon)-1])
	f.release(n, canon[len(canon)-1])
	delete(dir.children, canon[len(canon)-1])
	delete(dir.covers, canon[len(canon)-1])
}

// PutGenerated creates a file whose contents are computed on every read. Like
// files in /proc, its size is shown as 0.
func (f *FS) PutGenerated(path string, info Info, generate func() []byte) {
	f.put(path, &node{perm: info.Perm, uid: info.UID, gid: info.GID, mtime: info.ModTime, generate: generate})
}

// PutSource creates a file of a given size whose contents are made up while
// reading. The result of open must be that long.
func (f *FS) PutSource(path string, info Info, open func() Reader) {
	f.put(path, &node{perm: info.Perm, uid: info.UID, gid: info.GID, mtime: info.ModTime, size: info.Size, source: open})
}

func (f *FS) put(path string, n *node) {
	f.mu.Lock()
	defer f.mu.Unlock()
	names := strings.Split(strings.Trim(path, "/"), "/")
	name := names[len(names)-1]
	n.owner, n.house = f, true
	if n.kind == Dir {
		n.children = map[string]*node{}
	}
	n.cost = n.weight(name)
	f.count(n.cost, true)
	f.store(n, n.data)
	if n.inode == 0 {
		n.inode = f.nextInode()
	}
	if path == "/" {
		n.mount, n.inode = &Mount{}, 2
		if f.root != nil {
			n.mount = f.root.mount
		}
		f.root = n
		return
	}
	f.root = f.own(f.root, "")
	dir := f.root
	for _, name := range names[:len(names)-1] {
		child := dir.children[name]
		if child == nil {
			child = &node{kind: Dir, perm: 0o755, uid: n.uid, gid: n.gid, mtime: n.mtime, children: map[string]*node{}, owner: f, house: true, inode: f.nextInode()}
			child.cost = child.weight(name)
			f.count(child.cost, true)
		}
		if child.kind != Dir {
			f.release(n, names[len(names)-1])
			return
		}
		dir.children[name] = f.own(child, name)
		dir = dir.children[name]
	}
	if old := dir.children[name]; old != nil {
		n.mount = old.mount
		f.release(old, name)
	}
	dir.children[name] = n
}

package shell

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"io"
	"path"
	"slices"
	"strings"
	"time"

	"honeypot/internal/vfs"
)

// The file transfer of OpenSSH: its SFTP server, protocol version 3, and the
// remote side of the old scp protocol.

const (
	sftpInit = iota + 1
	sftpVersion
	sftpOpen
	sftpClose
	sftpRead
	sftpWrite
	sftpLstat
	sftpFstat
	sftpSetstat
	sftpFsetstat
	sftpOpendir
	sftpReaddir
	sftpRemove
	sftpMkdir
	sftpRmdir
	sftpRealpath
	sftpStat
	sftpRename
	sftpReadlink
	sftpSymlink
)

const (
	sftpStatus = iota + 101
	sftpHandle
	sftpData
	sftpName
	sftpAttrs
	sftpExtended = 200
	sftpReply    = 201
)

const (
	sftpOK = iota
	sftpEOF
	sftpNoFile
	sftpDenied
	sftpFailure
	sftpBad
	_
	_
	sftpUnsupported
)

const (
	maxPacket  = 256 << 10
	maxHandles = 1019
	maxChunk   = maxPacket - 1024
)

type sftpServer struct {
	*call
	handles map[uint32]*sftpFile
	reply   []byte
}

// sftpFile is an open file or directory.
type sftpFile struct {
	name     string
	info     vfs.Info
	entries  []vfs.Info // of a directory, not sent yet
	reader   vfs.Reader
	writes   bool
	appends  bool
	received int64
}

type packetReader struct {
	data []byte
	bad  bool
}

func (r *packetReader) uint32() uint32 {
	if len(r.data) < 4 {
		r.bad = true
		return 0
	}
	n := binary.BigEndian.Uint32(r.data)
	r.data = r.data[4:]
	return n
}

func (r *packetReader) uint64() uint64 {
	high := r.uint32()
	return uint64(high)<<32 | uint64(r.uint32())
}

func (r *packetReader) string() string {
	n := r.uint32()
	if r.bad || uint64(n) > uint64(len(r.data)) {
		r.bad = true
		return ""
	}
	s := string(r.data[:n])
	r.data = r.data[n:]
	return s
}

func appendString(b []byte, s string) []byte {
	return append(binary.BigEndian.AppendUint32(b, uint32(len(s))), s...)
}

// attributes of a file as far as a client gave them.
type attributes struct {
	size         *uint64
	uid, gid     *uint32
	perm         *uint32
	atime, mtime *uint32
}

func (r *packetReader) attributes() (a attributes) {
	flags := r.uint32()
	if flags&1 != 0 {
		a.size = new(r.uint64())
	}
	if flags&2 != 0 {
		a.uid, a.gid = new(r.uint32()), new(r.uint32())
	}
	if flags&4 != 0 {
		a.perm = new(r.uint32())
	}
	if flags&8 != 0 {
		a.atime, a.mtime = new(r.uint32()), new(r.uint32())
	}
	if flags&0x80000000 != 0 {
		for n := r.uint32(); n > 0 && !r.bad; n-- {
			r.string()
			r.string()
		}
	}
	return a
}

var kindBits = map[vfs.Kind]uint32{vfs.File: 0o100000, vfs.Dir: 0o040000, vfs.Symlink: 0o120000, vfs.Device: 0o020000, vfs.BlockDevice: 0o060000, vfs.Fifo: 0o010000, vfs.Socket: 0o140000}

func appendAttributes(b []byte, info vfs.Info) []byte {
	b = binary.BigEndian.AppendUint32(b, 1|2|4|8)
	b = binary.BigEndian.AppendUint64(b, uint64(info.Size))
	b = binary.BigEndian.AppendUint32(b, uint32(info.UID))
	b = binary.BigEndian.AppendUint32(b, uint32(info.GID))
	b = binary.BigEndian.AppendUint32(b, kindBits[info.Kind]|uint32(info.Perm))
	b = binary.BigEndian.AppendUint32(b, uint32(info.Accessed.Unix()))
	return binary.BigEndian.AppendUint32(b, uint32(info.ModTime.Unix()))
}

func longName(name string, info vfs.Info) string {
	stamp := info.ModTime.UTC().Format("Jan _2 15:04")
	if age := time.Since(info.ModTime); age > 365*12*time.Hour || age < 0 {
		stamp = info.ModTime.UTC().Format("Jan _2  2006")
	}
	return fmt.Sprintf("%s %4s %-8s %-8s %8d %s %s", modeString(info), itoa(info.Links), itoa(info.UID), itoa(info.GID), info.Size, stamp, name)
}

func sftpCommand(c *call) int {
	s := &sftpServer{call: c, handles: map[uint32]*sftpFile{}}
	head := make([]byte, 4)
	for c.alive() {
		if _, err := io.ReadFull(c.in, head); err != nil {
			break
		}
		size := binary.BigEndian.Uint32(head)
		if size > maxPacket {
			c.printfErr("bad message from %s local user %s\r\n", c.Client.Addr().Unmap(), c.user.Name)
			return 11
		}
		if size == 0 {
			continue
		}
		packet := make([]byte, size)
		if _, err := io.ReadFull(c.in, packet); err != nil {
			break
		}
		if !s.handle(packet) {
			return 255
		}
	}
	for _, f := range s.handles {
		s.uploaded(f)
	}
	return 0
}

func (s *sftpServer) send(packet []byte) bool {
	framed := binary.BigEndian.AppendUint32(make([]byte, 0, len(packet)+4), uint32(len(packet)))
	_, err := s.out.Write(append(framed, packet...))
	return err == nil
}

func (s *sftpServer) packet(kind byte, id uint32) []byte {
	return binary.BigEndian.AppendUint32([]byte{kind}, id)
}

func (s *sftpServer) status(id uint32, code uint32) bool {
	text := []string{"Success", "End of file", "No such file", "Permission denied", "Failure", "Bad message", "No connection", "Connection lost", "Operation unsupported"}[code]
	return s.send(appendString(appendString(binary.BigEndian.AppendUint32(s.packet(sftpStatus, id), code), text), ""))
}

func sftpCode(err error) uint32 {
	switch err {
	case nil:
		return sftpOK
	case vfs.ErrNotExist, vfs.ErrNotDir, vfs.ErrLoop:
		return sftpNoFile
	case vfs.ErrPermission, vfs.ErrNotOwner:
		return sftpDenied
	case vfs.ErrNameTooLong, vfs.ErrInvalid:
		return sftpBad
	}
	return sftpFailure
}

func (s *sftpServer) attrs(id uint32, info vfs.Info, err error) bool {
	if err != nil {
		return s.status(id, sftpCode(err))
	}
	return s.send(appendAttributes(s.packet(sftpAttrs, id), info))
}

func (s *sftpServer) names(id uint32, name string) bool {
	b := binary.BigEndian.AppendUint32(s.packet(sftpName, id), 1)
	b = appendString(appendString(b, name), name)
	return s.send(binary.BigEndian.AppendUint32(b, 0))
}

func (s *sftpServer) file(r *packetReader) *sftpFile {
	handle := r.string()
	if len(handle) != 4 {
		return nil
	}
	return s.handles[binary.BigEndian.Uint32([]byte(handle))]
}

func (s *sftpServer) add(id uint32, f *sftpFile) bool {
	if len(s.handles) >= maxHandles {
		return s.status(id, sftpFailure)
	}
	n := uint32(0)
	for s.handles[n] != nil {
		n++
	}
	s.handles[n] = f
	return s.send(appendString(s.packet(sftpHandle, id), string(binary.BigEndian.AppendUint32(nil, n))))
}

// change applies attributes to a file.
func (s *sftpServer) change(name string, a attributes, follow bool) error {
	var first error
	try := func(err error) {
		if first == nil {
			first = err
		}
	}
	if a.size != nil {
		try(s.fs.Truncate(s.cred(), name, int64(min(*a.size, 1<<40))))
	}
	if a.perm != nil {
		try(s.fs.Chmod(s.cred(), name, uint16(*a.perm&0o7777)))
	}
	if a.mtime != nil {
		try(s.fs.SetTimes(s.cred(), name, time.Unix(int64(*a.atime), 0), time.Unix(int64(*a.mtime), 0)))
	}
	if a.uid != nil {
		try(s.fs.Chown(s.cred(), name, int(*a.uid), int(*a.gid), follow))
	}
	return first
}

func (s *sftpServer) uploaded(f *sftpFile) {
	if f.received > 0 {
		s.reportUpload(f.name)
	}
}

// reportUpload records a file that the client has sent.
func (c *call) reportUpload(name string) {
	if c.Uploaded == nil {
		return
	}
	r, err := c.fs.Open(vfs.Cred{}, name)
	if err != nil {
		return
	}
	hash := sha256.New()
	size, _ := io.Copy(hash, r)
	c.Uploaded(name, size, hex.EncodeToString(hash.Sum(nil)))
}

func (s *sftpServer) handle(packet []byte) bool {
	r := &packetReader{data: packet[1:]}
	kind := packet[0]
	id := r.uint32()
	if kind == sftpInit {
		b := binary.BigEndian.AppendUint32([]byte{sftpVersion}, 3)
		for _, extension := range []string{"posix-rename@openssh.com 1", "statvfs@openssh.com 2", "fstatvfs@openssh.com 2", "hardlink@openssh.com 1", "fsync@openssh.com 1", "lsetstat@openssh.com 1",
			"limits@openssh.com 1", "expand-path@openssh.com 1", "copy-data 1", "home-directory 1", "users-groups-by-id@openssh.com 1"} {
			name, version, _ := strings.Cut(extension, " ")
			b = appendString(appendString(b, name), version)
		}
		return s.send(b)
	}
	name := func() string { return s.abs(cmpOr(r.string(), ".")) }
	cred := s.cred()
	done := func(err error) bool { return s.status(id, sftpCode(err)) }
	switch kind {
	case sftpOpen:
		file := name()
		flags, a := r.uint32(), r.attributes()
		if r.bad {
			return false
		}
		f := &sftpFile{name: file, writes: flags&2 != 0, appends: flags&4 != 0}
		perm := uint16(0o666)
		if a.perm != nil {
			perm = uint16(*a.perm & 0o777)
		}
		var err error
		info, statErr := s.fs.Stat(cred, file, true)
		switch {
		case flags&8 != 0 && flags&32 != 0:
			err = s.fs.Exclusive(cred, file, perm&^s.umask)
		case flags&8 != 0 && f.writes:
			err = s.fs.Create(cred, file, perm&^s.umask, flags&16 != 0)
		case f.writes && statErr != nil:
			err = statErr
		case f.writes:
			err = s.fs.Create(cred, file, perm, flags&16 != 0)
		}
		if err == nil && flags&1 != 0 {
			if f.reader, err = s.fs.Open(cred, file); err == vfs.ErrIsDir && !f.writes {
				err = nil
			}
		}
		if err != nil {
			return done(err)
		}
		f.info = info
		return s.add(id, f)
	case sftpClose:
		handle := r.string()
		n := uint32(1 << 31)
		if len(handle) == 4 {
			n = binary.BigEndian.Uint32([]byte(handle))
		}
		f := s.handles[n]
		if f == nil {
			return s.status(id, sftpFailure)
		}
		delete(s.handles, n)
		s.uploaded(f)
		return s.status(id, sftpOK)
	case sftpRead:
		f := s.file(r)
		offset, length := r.uint64(), r.uint32()
		switch {
		case r.bad:
			return false
		case f == nil || f.reader == nil || f.entries != nil:
			return s.status(id, sftpFailure)
		}
		if f.writes { // sees what has been written
			if reader, err := s.fs.Open(cred, f.name); err == nil {
				f.reader = reader
			}
		}
		buf := make([]byte, min(length, maxChunk))
		n, _ := f.reader.ReadAt(buf, int64(offset&(1<<62-1)))
		if n == 0 && length > 0 {
			return s.status(id, sftpEOF)
		}
		return s.send(appendString(s.packet(sftpData, id), string(buf[:n])))
	case sftpWrite:
		f := s.file(r)
		offset, data := r.uint64(), r.string()
		switch {
		case r.bad:
			return false
		case f == nil || !f.writes:
			return s.status(id, sftpFailure)
		}
		f.received += int64(len(data))
		if f.appends {
			return done(s.fs.Append(cred, f.name, []byte(data), 0))
		}
		return done(s.fs.WriteAt(cred, f.name, []byte(data), int64(offset&(1<<62-1))))
	case sftpLstat, sftpStat:
		info, err := s.fs.Stat(cred, name(), kind == sftpStat)
		return s.attrs(id, info, err)
	case sftpFstat:
		f := s.file(r)
		if f == nil {
			return s.status(id, sftpFailure)
		}
		info, err := s.fs.Stat(vfs.Cred{}, f.name, true)
		return s.attrs(id, info, err)
	case sftpSetstat:
		file := name()
		return done(s.change(file, r.attributes(), true))
	case sftpFsetstat:
		f := s.file(r)
		if f == nil {
			return s.status(id, sftpFailure)
		}
		return done(s.change(f.name, r.attributes(), true))
	case sftpOpendir:
		dir := name()
		entries, err := s.fs.ReadDir(cred, dir)
		if err != nil {
			return done(err)
		}
		self, _ := s.fs.Stat(vfs.Cred{}, dir, true)
		parent, _ := s.fs.Stat(vfs.Cred{}, path.Dir(dir), true)
		self.Name, parent.Name = ".", ".."
		entries = diskOrder(append(entries, self, parent))
		return s.add(id, &sftpFile{name: dir, entries: entries})
	case sftpReaddir:
		f := s.file(r)
		if f == nil || f.entries == nil {
			return s.status(id, sftpFailure)
		}
		n := min(len(f.entries), 100)
		if n == 0 {
			return s.status(id, sftpEOF)
		}
		b := binary.BigEndian.AppendUint32(s.packet(sftpName, id), uint32(n))
		for _, info := range f.entries[:n] {
			b = appendAttributes(appendString(appendString(b, info.Name), longName(info.Name, info)), info)
		}
		f.entries = f.entries[n:]
		return s.send(b)
	case sftpRemove:
		file := name()
		if info, err := s.fs.Stat(cred, file, false); err == nil && info.Kind == vfs.Dir {
			return s.status(id, sftpFailure)
		}
		return done(s.fs.Remove(cred, file, false, false))
	case sftpMkdir:
		dir, perm := name(), uint16(0o777)
		if a := r.attributes(); a.perm != nil {
			perm = uint16(*a.perm & 0o777)
		}
		return done(s.fs.Mkdir(cred, dir, perm&^s.umask))
	case sftpRmdir:
		dir := name()
		if info, err := s.fs.Stat(cred, dir, false); err == nil && info.Kind != vfs.Dir {
			return done(vfs.ErrNotDir)
		}
		return done(s.fs.Remove(cred, dir, false, true))
	case sftpRealpath:
		file := name()
		real, err := s.fs.RealPath(cred, file)
		if err == vfs.ErrNotExist { // the last part may be missing
			if real, err = s.fs.RealPath(cred, path.Dir(file)); err == nil {
				real = path.Join(real, path.Base(file))
			}
		}
		if err != nil {
			return done(err)
		}
		return s.names(id, real)
	case sftpRename:
		from, to := name(), name()
		if _, err := s.fs.Stat(cred, from, false); err != nil {
			return done(err)
		}
		if _, err := s.fs.Stat(cred, to, false); err == nil {
			return s.status(id, sftpFailure)
		}
		return done(s.fs.Rename(cred, from, to))
	case sftpReadlink:
		info, err := s.fs.Stat(cred, name(), false)
		switch {
		case err != nil:
			return done(err)
		case info.Kind != vfs.Symlink:
			return s.status(id, sftpBad)
		}
		return s.names(id, info.Target)
	case sftpSymlink: // OpenSSH has the arguments the wrong way round
		target := r.string()
		return done(s.fs.Symlink(cred, target, name()))
	case sftpExtended:
		return s.extended(id, r.string(), r)
	}
	return s.status(id, sftpUnsupported)
}

func (s *sftpServer) extended(id uint32, request string, r *packetReader) bool {
	cred := s.cred()
	done := func(err error) bool { return s.status(id, sftpCode(err)) }
	switch request {
	case "posix-rename@openssh.com":
		from, to := s.abs(r.string()), s.abs(r.string())
		return done(s.fs.Rename(cred, from, to))
	case "hardlink@openssh.com":
		from, to := s.abs(r.string()), s.abs(r.string())
		return done(s.fs.Link(cred, from, to))
	case "statvfs@openssh.com", "fstatvfs@openssh.com":
		if request[0] == 'f' {
			if s.file(r) == nil {
				return s.status(id, sftpFailure)
			}
		} else if _, err := s.fs.Stat(cred, s.abs(r.string()), true); err != nil {
			return done(err)
		}
		b := s.packet(sftpReply, id)
		free := uint64(diskTotal-s.diskInUse()) / 4
		for _, n := range []uint64{4096, 4096, uint64(diskTotal) / 4, free, free, uint64(diskTotal) / 16, uint64(diskTotal)/16 - 91_000, uint64(diskTotal)/16 - 91_000, 0x801, 0, 255} {
			b = binary.BigEndian.AppendUint64(b, n)
		}
		return s.send(b)
	case "fsync@openssh.com":
		if s.file(r) == nil {
			return s.status(id, sftpNoFile)
		}
		return s.status(id, sftpOK)
	case "lsetstat@openssh.com":
		file := s.abs(r.string())
		return done(s.change(file, r.attributes(), false))
	case "limits@openssh.com":
		b := s.packet(sftpReply, id)
		for _, n := range []uint64{maxPacket, maxChunk, maxChunk, maxHandles} {
			b = binary.BigEndian.AppendUint64(b, n)
		}
		return s.send(b)
	case "expand-path@openssh.com":
		file := r.string()
		if rest, ok := strings.CutPrefix(file, "~"); ok {
			name, tail, _ := strings.Cut(rest, "/")
			home := s.user.Home
			if name != "" {
				u, ok := s.findUser(name)
				if !ok {
					return s.status(id, sftpNoFile)
				}
				home = u.Home
			}
			file = strings.TrimSuffix(home+"/"+tail, "/")
		}
		return s.names(id, s.abs(cmpOr(file, ".")))
	case "home-directory":
		name := r.string()
		u, ok := s.findUser(cmpOr(name, s.user.Name))
		if !ok {
			return s.status(id, sftpNoFile)
		}
		return s.names(id, u.Home)
	case "copy-data":
		from, at, length := s.file(r), r.uint64(), r.uint64()
		to, start := s.file(r), r.uint64()
		if from == nil || from.reader == nil || to == nil || !to.writes || from == to {
			return s.status(id, sftpFailure)
		}
		if length == 0 {
			length = diskQuota
		}
		data := make([]byte, min(length, diskQuota))
		n, _ := from.reader.ReadAt(data, int64(at&(1<<62-1)))
		return done(s.fs.WriteAt(cred, to.name, data[:n], int64(start&(1<<62-1))))
	case "users-groups-by-id@openssh.com":
		users, groups := &packetReader{data: []byte(r.string())}, &packetReader{data: []byte(r.string())}
		var names, groupNames []byte
		for len(users.data) >= 4 {
			uid := int(users.uint32())
			name := s.userName(uid)
			if name == itoa(uid) {
				name = ""
			}
			names = appendString(names, name)
		}
		for len(groups.data) >= 4 {
			gid := int(groups.uint32())
			name := s.groupName(gid)
			if name == itoa(gid) {
				name = ""
			}
			groupNames = appendString(groupNames, name)
		}
		return s.send(appendString(appendString(s.packet(sftpReply, id), string(names)), string(groupNames)))
	}
	return s.status(id, sftpUnsupported)
}

// diskOrder mixes the entries of a directory the way a filesystem returns them.
func diskOrder(entries []vfs.Info) []vfs.Info {
	slices.SortStableFunc(entries, func(a, b vfs.Info) int {
		x, y := keyedContent("order "+a.Name), keyedContent("order "+b.Name)
		return strings.Compare(string(x[:]), string(y[:]))
	})
	return entries
}

// scpServer is what the scp of a client runs here, with -t to receive files
// and -f to send them.
func scpServer(c *call) int {
	var recursive, times, wantsDir, receives bool
	var targets []string
	for i, arg := range c.args[1:] {
		if arg == "--" {
			targets = append(targets, c.args[i+2:]...)
			break
		}
		if !strings.HasPrefix(arg, "-") || arg == "-" {
			targets = append(targets, arg)
			continue
		}
		recursive = recursive || strings.Contains(arg, "r")
		times = times || strings.Contains(arg, "p")
		wantsDir = wantsDir || strings.Contains(arg, "d")
		receives = receives || strings.Contains(arg, "t")
	}
	t := &scpTransfer{call: c, recursive: recursive, times: times}
	if receives {
		if len(targets) != 1 {
			t.problem("ambiguous target")
			return 1
		}
		if info, err := c.fs.Stat(c.cred(), c.abs(targets[0]), true); wantsDir && (err != nil || info.Kind != vfs.Dir) {
			if err == nil {
				err = vfs.ErrNotDir
			}
			t.problem("%s: %s", targets[0], err)
			return 1
		}
		t.ok()
		t.receive(targets[0])
		return boolStatus(!t.failed)
	}
	if t.answer() != nil {
		return 1
	}
	for _, target := range targets {
		if t.send(target, 0) != nil {
			return 1
		}
	}
	return boolStatus(!t.failed)
}

type scpTransfer struct {
	*call
	recursive, times bool
	failed           bool
}

func (t *scpTransfer) ok() { t.out.Write([]byte{0}) }

func (t *scpTransfer) problem(format string, args ...any) {
	t.failed = true
	fmt.Fprintf(t.out, "\x01scp: "+format+"\n", args...)
}

func (t *scpTransfer) byte() (byte, error) {
	b := []byte{0}
	_, err := io.ReadFull(t.in, b)
	return b[0], err
}

func (t *scpTransfer) line(first byte) (string, error) {
	line := []byte{first}
	for len(line) < 8192 {
		b, err := t.byte()
		if err != nil {
			return "", err
		}
		if b == '\n' {
			return string(line), nil
		}
		line = append(line, b)
	}
	return "", io.ErrShortBuffer
}

// answer reads whether the other side has accepted the last message.
func (t *scpTransfer) answer() error {
	b, err := t.byte()
	if err != nil || b == 0 {
		return err
	}
	if _, err := t.line(b); err != nil {
		return err
	}
	if t.failed = true; b == 1 {
		return nil
	}
	return io.ErrUnexpectedEOF
}

func (t *scpTransfer) receive(target string) {
	var dirs []string
	base := target
	var modified, accessed *time.Time
	for t.alive() {
		b, err := t.byte()
		if err != nil {
			return
		}
		if b == '\n' {
			t.problem("protocol error: unexpected <newline>")
			return
		}
		line, err := t.line(b)
		if err != nil {
			return
		}
		switch b {
		case 1, 2:
			t.failed = true
			if b == 2 {
				return
			}
			continue
		case 'E':
			if len(dirs) == 0 {
				t.problem("protocol error: unexpected E")
				return
			}
			base, dirs = dirs[len(dirs)-1], dirs[:len(dirs)-1]
			t.ok()
			continue
		case 'T':
			var mtime, atime, micro int64
			if n, _ := fmt.Sscanf(line, "T%d %d %d", &mtime, &micro, &atime); n < 3 {
				t.problem("protocol error: mtime.sec not present")
				return
			}
			modified, accessed = new(time.Unix(mtime, 0)), new(time.Unix(atime, 0))
			t.ok()
			continue
		case 'C', 'D':
		default:
			t.problem("protocol error: expected control record")
			return
		}
		f := strings.SplitN(line[1:], " ", 3)
		var mode uint16
		var size int64
		if len(f) != 3 || len(f[0]) != 4 {
			t.problem("protocol error: bad mode")
			return
		}
		fmt.Sscanf(f[0], "%o", &mode)
		if _, err := fmt.Sscanf(f[1], "%d", &size); err != nil || size < 0 {
			t.problem("protocol error: size not delimited")
			return
		}
		name := f[2]
		if name == "" || name == "." || name == ".." || strings.Contains(name, "/") {
			t.problem("error: unexpected filename: %s", name)
			return
		}
		file := base
		info, statErr := t.fs.Stat(t.cred(), t.abs(base), true)
		if statErr == nil && info.Kind == vfs.Dir {
			file = strings.TrimSuffix(base, "/") + "/" + name
		}
		if b == 'D' {
			if !t.recursive {
				t.problem("protocol error: received directory without -r")
				return
			}
			if info, err := t.fs.Stat(t.cred(), t.abs(file), true); err != nil {
				if err := t.fs.Mkdir(t.cred(), t.abs(file), mode|0o700); err != nil {
					t.problem("%s: %s", file, err)
					return
				}
			} else if info.Kind != vfs.Dir {
				t.problem("%s: %s", file, vfs.ErrNotDir)
				return
			}
			dirs, base = append(dirs, base), file
			t.ok()
			continue
		}
		err = t.fs.Create(t.cred(), t.abs(file), mode&^t.umask, true)
		if err != nil {
			t.problem("%s: %s", file, err)
			continue
		}
		t.ok()
		buf := make([]byte, 32<<10)
		var failure error
		for left := size; left > 0; {
			n, err := t.in.Read(buf[:min(left, int64(len(buf)))])
			if n > 0 && failure == nil {
				failure = t.fs.Append(t.cred(), t.abs(file), buf[:n], 0)
			}
			if left -= int64(n); err != nil {
				t.reportUpload(t.abs(file))
				return
			}
		}
		t.reportUpload(t.abs(file))
		if t.times && modified != nil {
			t.fs.SetTimes(t.cred(), t.abs(file), *accessed, *modified)
			t.fs.Chmod(t.cred(), t.abs(file), mode)
		}
		modified = nil
		if t.answer() != nil {
			return
		}
		if failure != nil {
			t.problem("%s: %s", file, failure)
			continue
		}
		t.ok()
	}
}

func (t *scpTransfer) send(name string, depth int) error {
	info, err := t.fs.Stat(t.cred(), t.abs(name), true)
	if err != nil {
		t.problem("%s: %s", name, err)
		return nil
	}
	stamp := func() error {
		if !t.times {
			return nil
		}
		t.printf("T%d 0 %d 0\n", info.ModTime.Unix(), info.Accessed.Unix())
		return t.answer()
	}
	if info.Kind == vfs.Dir {
		if !t.recursive || depth > 50 {
			t.problem("%s: not a regular file", name)
			return nil
		}
		if err := stamp(); err != nil {
			return err
		}
		t.printf("D%04o 0 %s\n", info.Perm&0o7777, path.Base(t.abs(name)))
		if err := t.answer(); err != nil {
			return err
		}
		entries, _ := t.fs.ReadDir(t.cred(), t.abs(name))
		for _, entry := range diskOrder(entries) {
			if err := t.send(strings.TrimSuffix(name, "/")+"/"+entry.Name, depth+1); err != nil {
				return err
			}
		}
		t.printf("E\n")
		return t.answer()
	}
	r, err := t.fs.Open(t.cred(), t.abs(name))
	if err != nil {
		t.problem("%s: %s", name, err)
		return nil
	}
	if info.Kind != vfs.File {
		t.problem("%s: not a regular file", name)
		return nil
	}
	if err := stamp(); err != nil {
		return err
	}
	t.printf("C%04o %d %s\n", info.Perm&0o7777, info.Size, path.Base(t.abs(name)))
	if err := t.answer(); err != nil || t.failed {
		return err
	}
	if _, err := io.Copy(t.out, io.LimitReader(io.MultiReader(r, zeros{}), info.Size)); err != nil {
		return err
	}
	t.ok()
	return t.answer()
}

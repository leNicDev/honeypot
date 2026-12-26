package shell

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"fmt"
	"io"
	"maps"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"

	"honeypot/internal/vfs"
)

// Limits on what is kept between visits.
const (
	maxMachines  = 1000
	maxLoginLog  = 200
	maxPasswords = 100
	maxHashes    = 20 // computed for one login
)

// machine is the fake host as one attacker has left it. It outlives their
// connections, so that files, passwords and keys are still there when they
// come back. A restart of the sensor resets it.
type machine struct {
	fs        *vfs.FS
	diskUsed  int64 // see Host
	state     state
	fifos     fifos
	terminals map[string]bool // in use, such as "pts/0"
	net       network
	lingerers map[*root]bool // what goes on without a login, guarded by mu
	sessions  []*mux         // of screen and tmux, guarded by mu
	stoppers  sync.Map       // PID of a running command to func(signal int)
	mounts    []mounted      // by the attacker, guarded by mu
	devices   int            // how many filesystems without a device there were

	// Guarded by Host.mu.
	visitors int // connected now
	lastUsed time.Time

	mu        sync.Mutex
	logins    []*loginRecord
	logged    time.Time         // how far the system logs go
	passwords map[string]string // behind the hashes that passwd made up
	hashed    map[string]bool   // with a changed password
	boot      time.Time         // of the last reboot by the attacker
	hostname  string            // if changed
	cronTime  time.Time         // the last minute that cron has looked at
}

type loginRecord struct {
	user, tty  string
	from       netip.Addr
	start, end time.Time
}

// visitorKey identifies an attacker by address. IPv6 users have a /64.
func visitorKey(ip netip.Addr) netip.Addr {
	ip = ip.Unmap()
	if ip.Is6() {
		if prefix, err := ip.Prefix(64); err == nil {
			return prefix.Addr()
		}
	}
	return ip
}

// machineOf returns the machine of an attacker, creating it on their first
// visit. h.mu must be held.
func (h *Host) machineOf(ip netip.Addr) *machine {
	key := visitorKey(ip)
	m := h.machines[key]
	if m == nil {
		m = &machine{diskUsed: h.diskUsed, fs: h.image.Fork(diskQuota), passwords: map[string]string{}, hashed: map[string]bool{}}
		m.fs.Owner = m
		m.fs.Pool = h.files
		m.fs.Capacity = (diskTotal - h.diskUsed - 16384) * 1024
		h.machines[key] = m
	}
	m.lastUsed = time.Now()
	return m
}

// LimitFiles sets how many bytes of memory the files of all attackers may take
// together. It must be called before there are sessions.
func (h *Host) LimitFiles(bytes int64) {
	h.files, h.maxFiles = vfs.NewPool(bytes, maxMachines/2), bytes
}

// evict forgets the machines that have not been used for longest, but none in
// use, so that half of the memory is free if possible. h.mu must be held.
func (h *Host) evict() {
	var idle []*machine
	seen := map[*machine]bool{}
	for _, m := range h.machines { // several addresses can share one
		if !seen[m] {
			seen[m] = true
			if m.visitors == 0 {
				idle = append(idle, m)
			}
		}
	}
	count := len(seen)
	slices.SortFunc(idle, func(a, b *machine) int { return a.lastUsed.Compare(b.lastUsed) })
	for _, m := range idle {
		if count <= maxMachines && h.files.Used() <= h.maxFiles/2 {
			return
		}
		count--
		m.endLingering()
		m.fs.Discard()
		for key, other := range h.machines {
			if other == m {
				delete(h.machines, key)
			}
		}
	}
}

// find looks for a machine of another attacker that lets a client in, who
// then gets that one.
func (h *Host) find(ip netip.Addr, matches func(m *machine) bool) bool {
	h.mu.Lock()
	others := slices.Collect(maps.Values(h.machines))
	h.mu.Unlock()
	for _, m := range others { // without the lock, as this takes a while
		if matches(m) {
			h.mu.Lock()
			h.machines[visitorKey(ip)] = m
			h.mu.Unlock()
			return true
		}
	}
	return false
}

func (h *Host) own(ip netip.Addr) *machine {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.machines[visitorKey(ip)]
}

// CheckPassword reports whether a login succeeds. Besides the configured
// accounts, passwords that an attacker has set work: for them, and for anyone
// else who knows them, who then gets the same machine.
func (h *Host) CheckPassword(ip netip.Addr, user, password string) bool {
	if m := h.own(ip); m != nil {
		if changed, ok := m.checkPassword(h, user, password); changed {
			return ok
		}
	}
	if want, known := h.accounts[user]; known && want == password {
		return true
	}
	hashes := 0
	return h.find(ip, func(m *machine) bool {
		if !m.changed(user) || hashes >= maxHashes {
			return false
		}
		hashes++
		_, ok := m.checkPassword(h, user, password)
		return ok
	})
}

// CheckKey reports whether an attacker has added a public key to a user's
// authorized_keys. It moves the client to that attacker's machine.
func (h *Host) CheckKey(ip netip.Addr, user string, key []byte) bool {
	text := base64.StdEncoding.EncodeToString(key)
	if m := h.own(ip); m != nil && m.trusts(user, text) {
		return true
	}
	return h.find(ip, func(m *machine) bool { return m.trusts(user, text) })
}

func (m *machine) trusts(user, key string) bool {
	u, ok := m.findUser(user)
	if !ok {
		return false
	}
	for line := range strings.Lines(m.read(u.Home + "/.ssh/authorized_keys")) {
		if line = strings.TrimSpace(line); !strings.HasPrefix(line, "#") && slices.Contains(strings.Fields(line), key) {
			return true
		}
	}
	return false
}

// changed reports whether the attacker has set a password for a user with one
// of the commands for that.
func (m *machine) changed(user string) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.hashed[user]
}

func (m *machine) markChanged(user string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if len(m.hashed) < maxPasswords {
		m.hashed[user] = true
	}
}

// checkPassword checks a password against /etc/shadow, if the attacker has
// changed the entry.
func (m *machine) checkPassword(h *Host, user, password string) (changed, ok bool) {
	hash, exists := m.shadow(user)
	original := h.shadow[user]
	switch {
	case !exists:
		return original != "", false
	case hash == original:
		return false, false
	}
	m.mu.Lock()
	plain, known := m.passwords[hash]
	m.mu.Unlock()
	if known {
		return true, plain == password
	}
	// Set as a hash, for example with usermod -p.
	if parts := strings.Split(hash, "$"); len(parts) == 4 && slices.Contains([]string{"1", "5", "6"}, parts[1]) && len(password) <= 256 {
		return true, hashPassword(parts[1], password, parts[2]) == hash
	}
	return true, false
}

// read returns the start of a file, or nothing if it cannot be read.
func (m *machine) read(name string) string {
	r, err := m.fs.Open(vfs.Cred{}, name)
	if err != nil {
		return ""
	}
	data, _ := io.ReadAll(io.LimitReader(r, 256<<10))
	return string(data)
}

func (m *machine) shadow(user string) (hash string, exists bool) {
	for line := range strings.Lines(m.read("/etc/shadow")) {
		if f := strings.Split(line, ":"); len(f) > 1 && f[0] == user {
			return f[1], true
		}
	}
	return "", false
}

// setHash changes a user's entry in /etc/shadow.
func (m *machine) setHash(user, hash string) error {
	m.markChanged(user)
	var out bytes.Buffer
	for line := range strings.Lines(m.read("/etc/shadow")) {
		if f := strings.Split(line, ":"); len(f) > 2 && f[0] == user {
			f[1], f[2] = hash, itoa(int(time.Now().Unix()/86400))
			line = strings.Join(f, ":")
		}
		out.WriteString(line)
	}
	if err := m.fs.Create(vfs.Cred{}, "/etc/shadow", 0o640, true); err != nil {
		return err
	}
	return m.fs.Append(vfs.Cred{}, "/etc/shadow", out.Bytes(), 0)
}

// setPassword stores a password behind a made-up hash of the kind that Ubuntu
// uses.
func (m *machine) setPassword(user, password string) error {
	random := make([]byte, 65)
	rand.Read(random)
	hash := yescrypt(random)
	m.mu.Lock()
	if len(m.passwords) >= maxPasswords {
		clear(m.passwords)
	}
	m.passwords[hash] = password
	m.mu.Unlock()
	return m.setHash(user, hash)
}

// visits returns the logins on terminals so far, oldest first.
func (m *machine) visits() []loginRecord {
	m.mu.Lock()
	defer m.mu.Unlock()
	records := make([]loginRecord, len(m.logins))
	for i, r := range m.logins {
		records[i] = *r
	}
	return records
}

// uptime returns how long the machine seems to be running.
func (s *Session) uptime() time.Duration {
	s.machine.mu.Lock()
	defer s.machine.mu.Unlock()
	if s.boot.IsZero() {
		return s.Host.uptime()
	}
	return max(0, time.Since(s.boot))
}

func (s *Session) booted() time.Time { return time.Now().Add(-s.uptime()) }

// reboot restarts the fake machine: only files survive.
func (s *Session) reboot() {
	s.endLingering()
	s.machine.mu.Lock()
	s.boot = time.Now()
	s.machine.mu.Unlock()
	s.state.mu.Lock()
	for _, p := range s.state.running {
		s.fs.Delete("/proc/" + itoa(p.pid))
	}
	killed := s.state.killed
	s.state.running, s.state.killed = nil, nil
	s.state.swapAreas, s.state.identities = nil, nil
	s.state.mu.Unlock()
	for pid := range killed {
		s.revive(s.Host, pid)
	}
	s.fs.PutGenerated("/proc/uptime", vfs.Info{Perm: 0o444}, func() []byte {
		up := s.uptime().Seconds()
		return fmt.Appendf(nil, "%.2f %.2f\n", up, up*cpus*0.98)
	})
	for _, dir := range []string{"/tmp", "/run/lock", "/dev/shm"} {
		files, _ := s.fs.ReadDir(vfs.Cred{}, dir)
		for _, f := range files {
			s.fs.Remove(vfs.Cred{}, dir+"/"+f.Name, true, false)
		}
	}
}

// Close ends the visit. The machine stays as it is.
func (s *Session) Close() {
	h := s.Host
	s.stopCron()
	s.net.mu.Lock()
	s.net.clients = slices.DeleteFunc(s.net.clients, func(o *Session) bool { return o == s })
	s.net.mu.Unlock()
	s.remove(s.pid)
	if s.child() != s.pid {
		s.remove(s.child())
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	s.visitors--
	s.lastUsed = time.Now()
	h.evict()
}

// NewSession logs a user in. The method is the way it is written in
// auth.log, such as "password". Close must be called at the end.
func (h *Host) NewSession(user, method string, client, server netip.AddrPort, record func(line string, interactive bool)) *Session {
	h.mu.Lock()
	m := h.machineOf(client.Addr())
	m.visitors++
	h.evict()
	h.mu.Unlock()

	s := &Session{Host: h, User: h.user(user), Client: client, Server: server, Record: record, machine: m, start: time.Now(), number: int(h.sessions.Add(1)), pid: h.nextPID()}
	if u, ok := m.findUser(user); ok {
		s.User = u
	}
	if s.User.UID != 0 {
		h.pids.Add(1) // for the second sshd
	}
	s.startServing()
	m.net.mu.Lock()
	m.net.clients = append(m.net.clients, s)
	m.net.mu.Unlock()
	s.putLogs(method)
	var ctx context.Context
	ctx, s.stopCron = context.WithCancel(context.Background())
	go s.runCron(ctx)
	return s
}

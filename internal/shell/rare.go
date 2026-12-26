package shell

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/md5"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net/netip"
	"path"
	"slices"
	"strconv"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"

	"honeypot/internal/vfs"
)

// Programs that are seldom used.

func init() {
	register(map[string]func(*call) int{
		"ssh-keygen": sshKeygen, "ssh-keyscan": sshKeyscan, "ssh-add": sshAdd, "ssh-agent": sshAgent, "ssh-copy-id": sshCopyID, "sftp": remoteLogin, "slogin": remoteLogin,
		"runuser": runuser, "sg": runuser, "setpriv": setpriv, "chroot": chroot, "unshare": unshare, "strace": strace, "nsenter": nsenter,
		"setarch": setarch, "linux32": setarch, "linux64": setarch, "i386": setarch, "x86_64": setarch,
		"update-alternatives": updateAlternatives, "run-parts": runParts, "start-stop-daemon": startStopDaemon,
		"invoke-rc.d": func(c *call) int { return service(c.renamed("service")) },
		"resolvectl":  resolvectl, "networkctl": networkctl, "localectl": localectl, "systemd-analyze": systemdAnalyze, "systemd-run": systemdRun, "systemd-cat": wrapper, "systemd-inhibit": wrapper, "systemd-id128": systemdID128, "systemd-escape": systemdEscape,
		"patch": patch, "rename.ul": renameUL, "shasum": shasum, "json_pp": jsonPP,
		"zgrep": zgrep, "zegrep": zgrep, "zfgrep": zgrep, "zcmp": zdiff, "zdiff": zdiff, "zless": zless, "zmore": zless, "uncompress": func(c *call) int { return gzipCommand(c.renamed("gunzip")) },
		"pwdx": pwdx, "pmap": pmap, "lsmem": lsmem, "lsns": lsns, "py3versions": py3versions, "ipcrm": ipcrm, "ipcmk": ipcmk,
		"dnsdomainname": succeed, "domainname": func(c *call) int { c.printf("(none)\n"); return 0 }, "nisdomainname": func(c *call) int { c.printf("(none)\n"); return 0 }, "ypdomainname": func(c *call) int { c.printf("(none)\n"); return 0 }, "ischroot": func(*call) int { return 1 },
		"rgrep": func(c *call) int { return grep(c.renamed("grep", "-r")) }, "md5sum.textutils": func(c *call) int { return checksum(c.renamed("md5sum")) },
		"pwck": pwck, "grpck": succeed, "capsh": capsh, "getpcaps": getpcaps, "setcap": setcap, "chfn": chfn,
		"blockdev": blockdev, "mkswap": mkswap, "swapon": swapon, "swapoff": swapoff, "losetup": losetup, "findfs": findfs, "tc": tc,
		"mkfs": mkfs, "mke2fs": mkfs, "mkfs.ext2": mkfs, "mkfs.ext3": mkfs, "mkfs.ext4": mkfs,
		"dpkg-divert": dpkgDivert, "ldconfig": ldconfig, "ldconfig.real": ldconfig, "ld.so": loader, "ld-linux-x86-64.so.2": loader,
		"man": always, "perldoc": always, "nologin": always,
		"choom": choom, "dbus-uuidgen": func(c *call) int { c.printf("%s\n", hex.EncodeToString(noise(pySource(), 16))); return 0 },
		"init": initCommand, "telinit": initCommand, "pidwait": pidwait, "apt-config": aptConfig, "wall": wall,
		"debconf-show": succeed, "tempfile": tempfile,
	})
}

// renamed is the call of another program with the same arguments.
func (c *call) renamed(name string, more ...string) *call {
	return &call{Shell: c.Shell, args: append(append([]string{name}, more...), c.args[1:]...), called: name, file: c.file}
}

// always replays what a program says whatever its arguments are.
func always(c *call) int {
	c.replay(c.args[0])
	return c.status
}

// wrapper runs the program that follows its own options.
func wrapper(c *call) int {
	args := c.args[1:]
	for len(args) > 0 && strings.HasPrefix(args[0], "-") {
		if !strings.Contains(args[0], "=") && len(args[0]) == 2 {
			args = args[1:]
		}
		args = args[min(1, len(args)):]
	}
	if len(args) == 0 {
		return 0
	}
	return c.runProgram(args, nil, 0, 0)
}

// SSH keys.

// keygenSlots limits how many large keys are made at once.
var keygenSlots = make(chan struct{}, 2)

func (c *call) makeKey(kind string, bits int) (crypto.Signer, string, int) {
	switch kind {
	case "ed25519", "ed25519-sk":
		_, key, _ := ed25519.GenerateKey(rand.Reader)
		return key, "ED25519", 256
	case "ecdsa", "ecdsa-sk":
		curve := elliptic.P256()
		switch bits {
		case 384:
			curve = elliptic.P384()
		case 521:
			curve = elliptic.P521()
		}
		key, _ := ecdsa.GenerateKey(curve, rand.Reader)
		return key, "ECDSA", curve.Params().BitSize
	}
	if bits > 4096 { // takes ages on the real server as well
		c.wait(time.Duration(bits/1024) * time.Duration(bits/1024) * 400 * time.Millisecond)
		bits = 4096
	}
	select {
	case keygenSlots <- struct{}{}:
	case <-c.ctx.Done():
		return nil, "", 0
	}
	defer func() { <-keygenSlots }()
	key, err := rsa.GenerateKey(rand.Reader, bits)
	if err != nil {
		return nil, "", 0
	}
	return key, "RSA", bits
}

func fingerprint(blob []byte) string {
	sum := sha256.Sum256(blob)
	return "SHA256:" + base64.RawStdEncoding.EncodeToString(sum[:])
}

// randomArt draws a fingerprint as OpenSSH does.
func randomArt(blob []byte, title string) string {
	const width, height = 17, 9
	const symbols = " .o+=*BOX@%&#/^SE"
	var field [width][height]int
	sum := sha256.Sum256(blob)
	x, y := width/2, height/2
	for _, b := range sum {
		for range 4 {
			dx, dy := -1, -1
			if b&1 != 0 {
				dx = 1
			}
			if b&2 != 0 {
				dy = 1
			}
			x, y = min(max(x+dx, 0), width-1), min(max(y+dy, 0), height-1)
			if field[x][y] < len(symbols)-3 {
				field[x][y]++
			}
			b >>= 2
		}
	}
	field[width/2][height/2], field[x][y] = len(symbols)-2, len(symbols)-1
	border := func(text string) string {
		text = "[" + text + "]"
		left := (width - len(text)) / 2
		return "+" + strings.Repeat("-", left) + text + strings.Repeat("-", width-len(text)-left) + "+\n"
	}
	var out strings.Builder
	out.WriteString(border(title))
	for y := range height {
		out.WriteString("|")
		for x := range width {
			out.WriteByte(symbols[min(field[x][y], len(symbols)-1)])
		}
		out.WriteString("|\n")
	}
	return out.String() + border("SHA256")
}

func sshKeygen(c *call) int {
	opts, args, ok := c.options("t:b:N:f:C:qyl:vR:F:HAE:pP:cieBDg:hI:kL:m:M:n:O:o:r:s:uU:V:w:Y:Z:a:l", "")
	if !ok {
		return 1
	}
	home := c.user.Home + "/.ssh/"
	file := opts['f']
	known := cmpOr(file, home+"known_hosts")
	switch {
	case opts.has('A'):
		if c.user.UID == 0 {
			c.printf("ssh-keygen: generating new host keys: ")
			c.printf("\n")
		}
		return 0
	case opts.has('R'), opts.has('F'), opts.has('H'):
		text, err := c.readFile(known)
		if err != nil {
			c.printfErr("Cannot stat %s: %s\n", known, err)
			return 255
		}
		host := opts['R'] + opts['F']
		found := 0
		var kept strings.Builder
		n := 0
		for line := range strings.Lines(text) {
			n++
			names, _, _ := strings.Cut(line, " ")
			if host != "" && slices.Contains(strings.Split(names, ","), host) {
				found++
				c.printf("# Host %s found: line %d \n", host, n)
				if opts.has('F') {
					c.printf("%s", line)
				}
				continue
			}
			kept.WriteString(line)
		}
		switch {
		case opts.has('F'):
			return boolStatus(found > 0)
		case opts.has('R') && found == 0:
			c.printfErr("Host %s not found in %s\n", host, known)
			return 0
		}
		c.save(known+".old", []byte(text))
		if opts.has('H') {
			c.printf("%s updated.\nOriginal contents retained as %s.old\nWARNING: %s.old contains unhashed entries\nDelete this file to ensure privacy of hostnames\n", known, known, known)
			return 0
		}
		c.save(known, []byte(kept.String()))
		c.printf("%s updated.\nOriginal contents retained as %s.old\n", known, known)
		return 0
	case slices.ContainsFunc(c.args[1:], func(a string) bool {
		return strings.HasPrefix(a, "-") && !strings.HasPrefix(a, "--") && strings.Contains(strings.SplitN(a, "f", 2)[0], "l")
	}):
		if file == "" {
			file = cmpOr(strings.Join(args, ""), home+"id_ed25519")
		}
		text, err := c.readFile(file)
		if err != nil {
			c.printfErr("ssh-keygen: %s: %s\n", file, err)
			return 255
		}
		shown := 0
		show := func(key ssh.PublicKey, comment string) {
			shown++
			kind, bits := keyKind(key)
			sum := fingerprint(key.Marshal())
			if opts['E'] == "md5" {
				digest := md5.Sum(key.Marshal())
				var parts []string
				for _, b := range digest {
					parts = append(parts, fmt.Sprintf("%02x", b))
				}
				sum = "MD5:" + strings.Join(parts, ":")
			}
			c.printf("%d %s %s (%s)\n", bits, sum, cmpOr(comment, "no comment"), kind)
			if opts.has('v') {
				c.printf("%s", randomArt(key.Marshal(), fmt.Sprintf("%s %d", kind, bits)))
			}
		}
		if signer, err := ssh.ParsePrivateKey([]byte(text)); err == nil {
			comment := ""
			if public, err := c.readFile(file + ".pub"); err == nil {
				if f := strings.SplitN(strings.TrimSpace(public), " ", 3); len(f) == 3 {
					comment = f[2]
				}
			}
			show(signer.PublicKey(), comment)
			return 0
		}
		for line := range strings.Lines(text) {
			if key, comment, _, _, err := ssh.ParseAuthorizedKey([]byte(line)); err == nil {
				show(key, comment)
			}
		}
		if shown == 0 {
			c.printfErr("%s is not a public key file.\n", file)
			return 255
		}
		return 0
	case opts.has('y'):
		if file == "" {
			file = home + "id_ed25519"
		}
		text, err := c.readFile(file)
		if err != nil {
			c.printfErr("%s: %s\n", file, err)
			return 255
		}
		signer, err := ssh.ParsePrivateKey([]byte(text))
		if err != nil {
			c.printfErr("Load key \"%s\": error in libcrypto\n", file)
			return 255
		}
		public, comment := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(signer.PublicKey()))), ""
		if other, err := c.readFile(file + ".pub"); err == nil {
			if f := strings.SplitN(strings.TrimSpace(other), " ", 3); len(f) == 3 {
				comment = " " + f[2]
			}
		}
		c.printf("%s%s\n", public, comment)
		return 0
	case opts.has('p'), opts.has('c'), opts.has('i'), opts.has('e'):
		if file == "" {
			file = home + "id_ed25519"
		}
		if _, err := c.readFile(file); err != nil {
			c.printfErr("%s: %s\n", file, err)
			return 255
		}
		if opts.has('p') {
			c.printf("Your identification has been saved with the new passphrase.\n")
		}
		return 0
	}

	kind := cmpOr(strings.ToLower(opts['t']), "ed25519")
	bits, err := strconv.Atoi(cmpOr(opts['b'], "0"))
	switch {
	case !slices.Contains([]string{"rsa", "ed25519", "ecdsa", "dsa", "ed25519-sk", "ecdsa-sk"}, kind):
		c.printfErr("unknown key type %s\n", opts['t'])
		return 255
	case err != nil:
		c.printfErr("Invalid number of bits: %s\n", opts['b'])
		return 255
	case kind == "rsa" && bits == 0:
		bits = 3072
	case kind == "rsa" && bits < 1024:
		c.printfErr("Invalid RSA key length: minimum is 1024 bits\n")
		return 255
	case bits > 16384:
		c.printfErr("Invalid RSA key length: maximum is 16384 bits\n")
		return 255
	case kind == "ecdsa" && bits != 0 && bits != 256 && bits != 384 && bits != 521:
		c.printfErr("Invalid ECDSA key length: valid lengths are 256, 384 or 521 bits\n")
		return 255
	}
	quiet := opts.has('q')
	say := func(format string, args ...any) {
		if !quiet {
			c.printf(format, args...)
		}
	}
	say("Generating public/private %s key pair.\n", kind)
	if file == "" {
		file = home + "id_" + strings.ReplaceAll(kind, "-", "_")
		answer, _ := c.askLine("Enter file in which to save the key ("+file+"): ", false)
		if c.tty == nil {
			c.printf("Enter file in which to save the key (%s): ", file)
		}
		file = cmpOr(answer, file)
		if !c.isDir(path.Dir(c.abs(file))) && path.Dir(file)+"/" == home {
			if c.fs.Mkdir(c.cred(), path.Dir(file), 0o700) == nil {
				say("Created directory '%s'.\n", path.Dir(file))
			}
		}
	}
	if _, err := c.fs.Stat(c.cred(), c.abs(file), true); err == nil {
		c.printf("%s already exists.\nOverwrite (y/n)? ", file)
		answer, _ := c.askLine("", false)
		if !strings.HasPrefix(strings.ToLower(answer), "y") {
			return 1
		}
	}
	passphrase, given := opts['N'], opts.has('N')
	for !given {
		first, err := c.askLine("Enter passphrase (empty for no passphrase): ", true)
		if c.tty == nil {
			c.printf("Enter passphrase (empty for no passphrase): \nEnter same passphrase again: \n")
			break
		}
		c.printf("\n")
		second, _ := c.askLine("Enter same passphrase again: ", true)
		c.printf("\n")
		if given = first == second || err != nil; !given {
			c.printf("Passphrases do not match.  Try again.\n")
		}
		passphrase = first
	}
	key, name, bits := c.makeKey(kind, bits)
	if key == nil {
		return 255
	}
	comment := c.user.Name + "@" + c.hostname()
	if opts.has('C') {
		comment = opts['C']
	}
	var block *pem.Block
	if passphrase != "" {
		block, err = ssh.MarshalPrivateKeyWithPassphrase(key, comment, []byte(passphrase))
	} else {
		block, err = ssh.MarshalPrivateKey(key, comment)
	}
	if err != nil {
		return 255
	}
	private := pem.EncodeToMemory(block)
	public, err := ssh.NewPublicKey(key.Public())
	if err != nil {
		return 255
	}
	mask := c.umask
	c.umask = 0o077
	err = c.save(file, private)
	c.umask = mask
	if err != nil {
		c.printfErr("Saving key \"%s\" failed: %s\n", file, err)
		return 255
	}
	c.fs.Chmod(c.cred(), c.abs(file), 0o600)
	c.save(file+".pub", []byte(strings.TrimSpace(string(ssh.MarshalAuthorizedKey(public)))+" "+comment+"\n"))
	say("Your identification has been saved in %s\nYour public key has been saved in %s.pub\nThe key fingerprint is:\n%s %s\nThe key's randomart image is:\n%s",
		file, file, fingerprint(public.Marshal()), comment, randomArt(public.Marshal(), fmt.Sprintf("%s %d", name, bits)))
	return 0
}

func keyKind(key ssh.PublicKey) (string, int) {
	switch public := key.(type) {
	case ssh.CryptoPublicKey:
		switch k := public.CryptoPublicKey().(type) {
		case *rsa.PublicKey:
			return "RSA", k.N.BitLen()
		case *ecdsa.PublicKey:
			return "ECDSA", k.Curve.Params().BitSize
		}
	}
	return "ED25519", 256
}

func sshKeyscan(c *call) int {
	opts, hosts, ok := c.options("46cDHO:p:T:t:f:q", "")
	if !ok {
		return 1
	}
	port := cmpOr(opts['p'], "22")
	limit := 5 * time.Second
	if n, err := strconv.Atoi(opts['T']); err == nil && n > 0 {
		limit = time.Duration(n) * time.Second
	}
	for _, host := range hosts {
		ip, ok := c.lookupHost(host)
		if !ok {
			c.printfErr("getaddrinfo %s: Name or service not known\n", host)
			continue
		}
		if !c.isSSH(ip, port) {
			if c.connectWithin(ip, port, limit) == nil {
				c.wait(limit)
			}
			continue
		}
		name := host
		if port != "22" {
			name = "[" + host + "]:" + port
		}
		for _, kind := range []string{"rsa", "ecdsa", "ed25519"} {
			if opts['t'] != "" && !slices.Contains(strings.Split(opts['t'], ","), kind) {
				continue
			}
			c.printfErr("# %s:%s %s\n", host, port, sshBanner)
			if fields := strings.Fields(c.read("/etc/ssh/ssh_host_" + kind + "_key.pub")); len(fields) > 1 {
				c.printf("%s %s %s\n", name, fields[0], fields[1])
			}
		}
	}
	return 0
}

func sshAgent(c *call) int {
	opts, args, ok := c.options("a:cDdE:kP:O:st:", "")
	if !ok {
		return 1
	}
	if opts.has('k') {
		pid := c.vars["SSH_AGENT_PID"].Str
		if pid == "" {
			c.printfErr("SSH_AGENT_PID not set, cannot kill agent\n")
			return 1
		}
		if socket := c.vars["SSH_AUTH_SOCK"].Str; strings.HasPrefix(socket, "/tmp/ssh-") {
			c.fs.Remove(c.cred(), path.Dir(socket), true, false)
		}
		c.printf("unset SSH_AUTH_SOCK;\nunset SSH_AGENT_PID;\necho Agent pid %s killed;\n", pid)
		return 0
	}
	pid := c.Host.nextPID()
	dir := "/tmp/ssh-" + randomName(12)
	socket := cmpOr(opts['a'], fmt.Sprintf("%s/agent.%d", dir, pid-1))
	if !opts.has('a') {
		c.fs.Mkdir(c.cred(), dir, 0o700)
	}
	c.fs.Mknod(c.cred(), socket, vfs.Socket, 0o600, [2]int{})
	if len(args) > 0 {
		return c.runProgram(append([]string{"env", "SSH_AUTH_SOCK=" + socket, "SSH_AGENT_PID=" + itoa(pid)}, args...), nil, 0, 0)
	}
	if opts.has('c') {
		c.printf("setenv SSH_AUTH_SOCK %s;\nsetenv SSH_AGENT_PID %d;\necho Agent pid %d;\n", socket, pid, pid)
	} else {
		c.printf("SSH_AUTH_SOCK=%s; export SSH_AUTH_SOCK;\nSSH_AGENT_PID=%d; export SSH_AGENT_PID;\necho Agent pid %d;\n", socket, pid, pid)
	}
	return 0
}

func sshAdd(c *call) int {
	opts, args, ok := c.options("cDdE:e:H:h:KkLlqS:s:T:t:vXx", "")
	if !ok {
		return 1
	}
	socket := c.vars["SSH_AUTH_SOCK"].Str
	if info, err := c.fs.Stat(c.cred(), socket, true); socket == "" || err != nil || info.Kind != vfs.Socket {
		c.printfErr("Could not open a connection to your authentication agent.\n")
		return 2
	}
	// Reading files needs the same lock, so it is held only for a moment.
	keep := func(list []string) {
		c.state.mu.Lock()
		defer c.state.mu.Unlock()
		if c.state.identities == nil {
			c.state.identities = map[string][]string{}
		}
		c.state.identities[socket] = list
	}
	c.state.mu.Lock()
	list := slices.Clone(c.state.identities[socket])
	c.state.mu.Unlock()
	switch {
	case opts.has('l'), opts.has('L'):
		if len(list) == 0 {
			c.printf("The agent has no identities.\n")
			return 1
		}
		for _, line := range list {
			short, full, _ := strings.Cut(line, "\n")
			if opts.has('L') {
				short = full
			}
			c.printf("%s\n", short)
		}
		return 0
	case opts.has('D'):
		keep(nil)
		c.printfErr("All identities removed.\n")
		return 0
	}
	files := args
	if len(files) == 0 {
		for _, name := range []string{"id_rsa", "id_ecdsa", "id_ecdsa_sk", "id_ed25519", "id_ed25519_sk", "id_xmss", "id_dsa"} {
			if _, err := c.fs.Stat(c.cred(), c.user.Home+"/.ssh/"+name, true); err == nil {
				files = append(files, c.user.Home+"/.ssh/"+name)
			}
		}
		if len(files) == 0 {
			return 1
		}
	}
	status := 0
	for _, file := range files {
		text, err := c.readFile(file)
		if err != nil {
			c.printfErr("%s: %s\n", file, err)
			status = 1
			continue
		}
		signer, err := ssh.ParsePrivateKey([]byte(text))
		if err != nil {
			c.printfErr("Error loading key \"%s\": error in libcrypto\n", file)
			status = 1
			continue
		}
		comment := file
		if public, err := c.readFile(file + ".pub"); err == nil {
			if f := strings.SplitN(strings.TrimSpace(public), " ", 3); len(f) == 3 {
				comment = f[2]
			}
		}
		kind, bits := keyKind(signer.PublicKey())
		if len(list) < 100 {
			list = append(list, fmt.Sprintf("%d %s %s (%s)\n%s %s", bits, fingerprint(signer.PublicKey().Marshal()), comment, kind, strings.TrimSpace(string(ssh.MarshalAuthorizedKey(signer.PublicKey()))), comment))
		}
		c.printfErr("Identity added: %s (%s)\n", file, comment)
	}
	keep(list)
	return status
}

func sshCopyID(c *call) int {
	opts, args, ok := c.options("fi:np:o:st:xh?", "")
	if !ok {
		return 1
	}
	if len(args) == 0 {
		c.replay("ssh-copy-id")
		return 1
	}
	file := opts['i']
	if file == "" {
		for _, name := range []string{"id_ed25519", "id_rsa", "id_ecdsa"} {
			if _, err := c.fs.Stat(c.cred(), c.user.Home+"/.ssh/"+name+".pub", true); err == nil {
				file = c.user.Home + "/.ssh/" + name + ".pub"
				break
			}
		}
		if file == "" {
			c.printfErr("\n/usr/bin/ssh-copy-id: ERROR: No identities found\n")
			return 1
		}
	}
	if !strings.HasSuffix(file, ".pub") {
		file += ".pub"
	}
	if _, err := c.readFile(file); err != nil {
		c.printfErr("\n/usr/bin/ssh-copy-id: ERROR: failed to open ID file '%s': No such file\n", strings.TrimSuffix(file, ".pub"))
		return 1
	}
	c.printfErr("/usr/bin/ssh-copy-id: INFO: Source of key(s) to be installed: \"%s\"\n/usr/bin/ssh-copy-id: INFO: attempting to log in with the new key(s), to filter out any that are already installed\n", file)
	var problem bytes.Buffer
	sub := *c.Shell
	sub.err = &problem
	command := []string{"ssh"}
	if opts['p'] != "" {
		command = append(command, "-p", opts['p'])
	}
	remoteLogin(&call{Shell: &sub, args: append(command, args[0], "exit"), called: "ssh"})
	c.printfErr("\n/usr/bin/ssh-copy-id: ERROR: %s\n\n", strings.TrimSpace(problem.String()))
	return 1
}

// Other users, name spaces and architectures.

func runuser(c *call) int {
	if c.args[0] == "sg" {
		if len(c.args) < 2 {
			return 0
		}
		if c.accounts().group.find(c.args[1]) == nil {
			c.printfErr("sg: group '%s' does not exist\n", c.args[1])
			return 1
		}
		command := c.args[2:]
		if len(command) > 0 && command[0] == "-c" {
			command = command[1:]
		}
		if len(command) == 0 {
			return c.as(c.user.Name, false, nil, nil)
		}
		return c.runProgram([]string{"sh", "-c", strings.Join(command, " ")}, nil, 0, 0)
	}
	if c.user.UID != 0 {
		c.printfErr("runuser: may not be used by non-root users\n")
		return 1
	}
	if len(c.args) > 2 && c.args[1] == "-u" {
		if _, ok := c.findUser(c.args[2]); !ok {
			c.printfErr("runuser: user %s does not exist or the user entry does not contain all the required fields\n", c.args[2])
			return 1
		}
		rest := c.args[3:]
		if len(rest) > 0 && rest[0] == "--" {
			rest = rest[1:]
		}
		if len(rest) == 0 {
			c.printfErr("runuser: no command was specified\n")
			return 1
		}
		return c.as(c.args[2], false, rest, nil)
	}
	return su(c)
}

func setpriv(c *call) int {
	args := c.args[1:]
	user := c.user.Name
	for len(args) > 0 && strings.HasPrefix(args[0], "-") {
		name, value, given := strings.Cut(args[0], "=")
		args = args[1:]
		if slices.Contains([]string{"--ruid", "--euid", "--reuid", "--rgid", "--egid", "--regid", "--groups", "--inh-caps", "--ambient-caps", "--bounding-set", "--securebits", "--pdeathsig"}, name) && !given && len(args) > 0 {
			value, args = args[0], args[1:]
		}
		if name == "--reuid" || name == "--ruid" || name == "--euid" {
			if n, err := strconv.Atoi(value); err == nil {
				value = c.userName(n)
			}
			user = value
		}
	}
	if len(args) == 0 {
		c.printfErr("setpriv: No program specified\n")
		return 1
	}
	if c.user.UID != 0 && user != c.user.Name {
		c.printfErr("setpriv: setresuid failed: Operation not permitted\n")
		return 127
	}
	if _, ok := c.findUser(user); !ok {
		c.printfErr("setpriv: failed to parse reuid: '%s'\n", user)
		return 1
	}
	return c.as(user, false, args, nil)
}

func chroot(c *call) int {
	args := c.args[1:]
	for len(args) > 0 && strings.HasPrefix(args[0], "--") {
		args = args[1:]
	}
	if len(args) == 0 {
		c.printfErr("chroot: missing operand\nTry 'chroot --help' for more information.\n")
		return 125
	}
	root := c.abs(args[0])
	if c.user.UID != 0 {
		return max(125, c.fail("cannot change root directory to '%s': Operation not permitted", args[0]))
	}
	if info, err := c.fs.Stat(c.cred(), root, true); err != nil || info.Kind != vfs.Dir {
		if err == nil {
			err = vfs.Error("Not a directory")
		}
		c.fail("cannot change root directory to '%s': %s", args[0], err)
		return 125
	}
	command := args[1:]
	if len(command) == 0 {
		command = []string{cmpOr(c.vars["SHELL"].Str, "/bin/sh"), "-i"}
	}
	if path.Clean(root) != "/" {
		found := strings.Contains(command[0], "/") && c.exists(path.Join(root, command[0]))
		for _, dir := range strings.Split(c.vars["PATH"].Str, ":") {
			found = found || c.exists(path.Join(root, dir, command[0]))
		}
		if !found {
			c.fail("failed to run command ‘%s’: No such file or directory", command[0])
			return 127
		}
	}
	sub := *c.Shell
	sub.cwd = "/"
	return (&call{Shell: &sub, args: c.args, called: c.called, file: c.file}).runProgram(command, nil, 0, 0)
}

func (c *call) exists(name string) bool {
	_, err := c.fs.Stat(vfs.Cred{}, name, true)
	return err == nil
}

func unshare(c *call) int {
	args := c.args[1:]
	mapped, separate := false, false
	for len(args) > 0 && strings.HasPrefix(args[0], "-") {
		separate = separate || args[0] == "--mount" || !strings.HasPrefix(args[0], "--") && strings.Contains(args[0], "m")
		mapped = mapped || args[0] == "--map-root-user" || args[0] == "--user" || !strings.HasPrefix(args[0], "--") && strings.ContainsAny(args[0], "rU")
		if args[0] == "-S" || args[0] == "-G" || args[0] == "-R" || args[0] == "-w" {
			args = args[min(1, len(args)-1):]
		}
		args = args[1:]
	}
	if c.user.UID != 0 {
		if !mapped {
			c.printfErr("unshare: unshare failed: Operation not permitted\n")
		} else { // Ubuntu's AppArmor does not let ordinary users do that
			c.printfErr("unshare: write failed /proc/self/uid_map: Operation not permitted\n")
		}
		return 1
	}
	if len(args) == 0 {
		args = []string{cmpOr(c.vars["SHELL"].Str, "/bin/sh")}
	}
	if separate {
		before := len(c.attached())
		defer func() {
			for list := c.attached(); len(list) > before; list = c.attached() {
				c.unmount(list[len(list)-1].at)
				if len(c.attached()) == len(list) {
					break
				}
			}
		}()
	}
	return c.runProgram(args, nil, 0, 0)
}

func nsenter(c *call) int {
	args := c.args[1:]
	target := ""
	for len(args) > 0 && strings.HasPrefix(args[0], "-") {
		name, value, given := strings.Cut(args[0], "=")
		args = args[1:]
		if name == "--target" || strings.HasSuffix(name, "t") && !strings.HasPrefix(name, "--") {
			if !given && len(args) > 0 {
				value, args = args[0], args[1:]
			}
			target = value
		} else if strings.HasPrefix(name, "-t") && len(name) > 2 {
			target = name[2:]
		} else if (name == "-S" || name == "-G" || name == "-W") && len(args) > 0 {
			args = args[1:]
		}
	}
	if target == "" {
		c.printfErr("nsenter: neither filename nor target pid supplied for ns/mnt\n")
		return 1
	}
	if !c.exists("/proc/" + target) {
		c.printfErr("nsenter: cannot open /proc/%s/ns/mnt: No such file or directory\n", target)
		return 1
	}
	if c.user.UID != 0 {
		c.printfErr("nsenter: cannot open /proc/%s/ns/mnt: Permission denied\n", target)
		return 1
	}
	if len(args) == 0 {
		args = []string{cmpOr(c.vars["SHELL"].Str, "/bin/sh")}
	}
	return c.runProgram(args, nil, 0, 0)
}

func setarch(c *call) int {
	args := c.args[1:]
	narrow := c.args[0] == "linux32" || c.args[0] == "i386"
	if c.args[0] == "setarch" && len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		if !slices.Contains([]string{"x86_64", "i386", "i486", "i586", "i686", "linux32", "linux64", "athlon", "uname26"}, args[0]) {
			c.printfErr("setarch: %s: Unrecognized architecture\n", args[0])
			return 1
		}
		narrow = args[0] == "linux32" || strings.HasSuffix(args[0], "86")
		args = args[1:]
	}
	for len(args) > 0 && strings.HasPrefix(args[0], "-") {
		if args[0] == "--list" {
			c.printf("uname26\nlinux32\nlinux64\ni386\ni486\ni586\ni686\nathlon\nx86_64\n")
			return 0
		}
		args = args[1:]
	}
	if len(args) == 0 {
		args = []string{"/bin/sh"}
	}
	return c.runProgram(args, func(sub *Shell) func() bool {
		sub.narrow = narrow
		return nil
	}, 0, 0)
}

// The system.

func updateAlternatives(c *call) int {
	const dir = "/var/lib/dpkg/alternatives/"
	args := c.args[1:]
	for len(args) > 0 && slices.Contains([]string{"--quiet", "--verbose", "--force", "--skip-auto"}, args[0]) {
		args = args[1:]
	}
	if len(args) == 0 {
		return always(c)
	}
	names, _ := c.fs.ReadDir(vfs.Cred{}, dir)
	value := func(name string) string {
		target, _ := c.fs.RealPath(vfs.Cred{}, "/etc/alternatives/"+name)
		if info, err := c.fs.Stat(vfs.Cred{}, "/etc/alternatives/"+name, false); err == nil && info.Target != "" {
			target = info.Target
		}
		return target
	}
	if args[0] == "--get-selections" {
		for _, f := range names {
			mode, _, _ := strings.Cut(c.read(dir+f.Name), "\n")
			c.printf("%-30s %-8s %s\n", f.Name, mode, value(f.Name))
		}
		return 0
	}
	if len(args) < 2 {
		c.printfErr("update-alternatives: error: %s needs <name> argument\n\nUse 'update-alternatives --help' for program usage information.\n", args[0])
		return 2
	}
	name := args[1]
	if args[0] == "--install" && len(args) > 4 {
		link, target := args[1], args[3]
		name = args[2]
		if !c.exists(target) {
			c.printfErr("update-alternatives: error: alternative path %s doesn't exist\n", target)
			return 2
		}
		c.printf("update-alternatives: using %s to provide %s (%s) in auto mode\n", target, link, name)
		c.fs.Remove(vfs.Cred{}, "/etc/alternatives/"+name, false, false)
		c.fs.Symlink(vfs.Cred{}, target, "/etc/alternatives/"+name)
		c.fs.Symlink(vfs.Cred{}, "/etc/alternatives/"+name, link)
		c.save(dir+name, []byte("auto\n"+link+"\n\n"+target+"\n"+args[4]+"\n\n"))
		return 0
	}
	text := c.read(dir + name)
	if text == "" {
		c.printfErr("update-alternatives: error: no alternatives for %s\n", name)
		return 2
	}
	lines := strings.Split(text, "\n")
	type slave struct{ name, link string }
	var slaves []slave
	i := 2
	for ; i+1 < len(lines) && lines[i] != ""; i += 2 {
		slaves = append(slaves, slave{lines[i], lines[i+1]})
	}
	type choice struct {
		file, priority string
		slaves         []string
	}
	var choices []choice
	for i++; i+1 < len(lines) && lines[i] != ""; {
		ch := choice{file: lines[i], priority: lines[i+1]}
		i += 2
		for range slaves {
			if i < len(lines) {
				ch.slaves = append(ch.slaves, lines[i])
				i++
			}
		}
		choices = append(choices, ch)
	}
	best := choice{priority: "-2147483648"}
	for _, ch := range choices {
		a, _ := strconv.Atoi(ch.priority)
		b, _ := strconv.Atoi(best.priority)
		if a > b {
			best = ch
		}
	}
	current := value(name)
	switch args[0] {
	case "--list":
		for _, ch := range choices {
			c.printf("%s\n", ch.file)
		}
	case "--display":
		c.printf("%s - %s mode\n  link best version is %s\n  link currently points to %s\n  link %s is %s\n", name, lines[0], best.file, current, name, lines[1])
		for _, s := range slaves {
			c.printf("  slave %s is %s\n", s.name, s.link)
		}
		for _, ch := range choices {
			c.printf("%s - priority %s\n", ch.file, ch.priority)
			for i, s := range slaves {
				if i < len(ch.slaves) && ch.slaves[i] != "" {
					c.printf("  slave %s: %s\n", s.name, ch.slaves[i])
				}
			}
		}
	case "--query":
		c.printf("Name: %s\nLink: %s\n", name, lines[1])
		show := func(files []string) {
			if len(slaves) > 0 {
				c.printf("Slaves:\n")
			}
			for i, s := range slaves {
				if file := s.link; files == nil {
					c.printf(" %s %s\n", s.name, file)
				} else if i < len(files) && files[i] != "" {
					c.printf(" %s %s\n", s.name, files[i])
				}
			}
		}
		show(nil)
		c.printf("Status: %s\nBest: %s\nValue: %s\n", lines[0], best.file, current)
		for _, ch := range choices {
			c.printf("\nAlternative: %s\nPriority: %s\n", ch.file, ch.priority)
			show(ch.slaves)
		}
	case "--config":
		if len(choices) == 1 {
			c.printf("There is only one alternative in link group %s (providing %s): %s\nNothing to configure.\n", name, lines[1], choices[0].file)
			return 0
		}
		c.printf("There are %d choices for the alternative %s (providing %s).\n\n", len(choices), name, lines[1])
		width := 0
		for _, ch := range choices {
			width = max(width, len(ch.file))
		}
		c.printf("  Selection    %-*s   Priority   Status\n------------------------------------------------------------\n", width-1, "Path")
		mark := map[bool]string{true: "*", false: " "}
		c.printf("%s 0            %-*s   %-10s auto mode\n", mark[lines[0] == "auto"], width, best.file, best.priority)
		for i, ch := range choices {
			c.printf("%s %-12d %-*s   %-10s manual mode\n", mark[lines[0] == "manual" && ch.file == current], i+1, width, ch.file, ch.priority)
		}
		c.printf("\nPress <enter> to keep the current choice[*], or type selection number: ")
		answer, _ := c.askLine("", false)
		if n, err := strconv.Atoi(answer); err == nil && n > 0 && n <= len(choices) {
			c.printf("update-alternatives: using %s to provide %s (%s) in manual mode\n", choices[n-1].file, lines[1], name)
			c.fs.Remove(vfs.Cred{}, "/etc/alternatives/"+name, false, false)
			c.fs.Symlink(vfs.Cred{}, choices[n-1].file, "/etc/alternatives/"+name)
		}
	case "--set":
		if len(args) > 2 && slices.ContainsFunc(choices, func(ch choice) bool { return ch.file == args[2] }) {
			if args[2] != current {
				c.printf("update-alternatives: using %s to provide %s (%s) in manual mode\n", args[2], lines[1], name)
				c.fs.Remove(vfs.Cred{}, "/etc/alternatives/"+name, false, false)
				c.fs.Symlink(vfs.Cred{}, args[2], "/etc/alternatives/"+name)
			}
			return 0
		}
		c.printfErr("update-alternatives: error: alternative %s for %s not registered; not setting\n", strings.Join(args[2:], ""), name)
		return 2
	}
	return 0
}

func runParts(c *call) int {
	test, list, verbose, report := false, false, false, false
	dir := ""
	var params []string
	for i := 1; i < len(c.args); i++ {
		name, value, given := strings.Cut(c.args[i], "=")
		switch name {
		case "--test":
			test = true
		case "--list":
			list = true
		case "-v", "--verbose":
			verbose = true
		case "--report":
			report = true
		case "-a", "--arg", "-u", "--umask", "--regex":
			if !given && i+1 < len(c.args) {
				i++
				value = c.args[i]
			}
			if name == "-a" || name == "--arg" {
				params = append(params, value)
			}
		default:
			if !strings.HasPrefix(name, "-") {
				dir = c.args[i]
			}
		}
	}
	_ = report
	if dir == "" {
		return always(c)
	}
	files, err := c.fs.ReadDir(c.cred(), c.abs(dir))
	if err != nil {
		c.printfErr("run-parts: failed to open directory %s: %s\n", dir, err)
		return 1
	}
	status := 0
	for _, f := range files {
		if strings.Trim(f.Name, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_-") != "" {
			continue
		}
		name := strings.TrimSuffix(dir, "/") + "/" + f.Name
		info, err := c.fs.Stat(c.cred(), c.abs(name), true)
		switch {
		case err != nil || info.Kind == vfs.Dir:
		case list:
			c.printf("%s\n", name)
		case info.Perm&0o111 == 0:
			if !test {
				continue
			}
		case test:
			c.printf("%s\n", name)
		default:
			if verbose {
				c.printfErr("run-parts: executing %s\n", name)
			}
			if n := c.runProgram(append([]string{c.abs(name)}, params...), nil, 0, 0); n != 0 {
				c.printfErr("run-parts: %s exited with return code %d\n", name, n)
				status = 1
			}
		}
	}
	return status
}

func startStopDaemon(c *call) int {
	action, exec, name, pidfile, user := "", "", "", "", ""
	background, makePID, quiet, okay := false, false, false, false
	var rest []string
	args := c.args[1:]
	for len(args) > 0 {
		arg, value, given := strings.Cut(args[0], "=")
		args = args[1:]
		if arg == "--" {
			rest = append(rest, args...)
			break
		}
		take := func() string {
			if !given && len(args) > 0 {
				value, args = args[0], args[1:]
			}
			return value
		}
		switch arg {
		case "-S", "--start", "-K", "--stop", "-T", "--status":
			action = map[string]string{"-S": "start", "-K": "stop", "-T": "status"}[arg]
			action = cmpOr(action, strings.TrimPrefix(arg, "--"))
		case "-x", "--exec", "-a", "--startas":
			exec = take()
		case "-n", "--name":
			name = take()
		case "-p", "--pidfile":
			pidfile = take()
		case "-c", "--chuid":
			user = take()
		case "-s", "--signal", "-R", "--retry", "-u", "--user", "-g", "--group", "-d", "--chdir", "-k", "--umask", "-N", "--nicelevel", "-O", "--output", "--pid", "--ppid", "-r", "--chroot":
			take()
		case "-b", "--background":
			background = true
		case "-m", "--make-pidfile":
			makePID = true
		case "-q", "--quiet":
			quiet = true
		case "-o", "--oknodo":
			okay = true
		default:
			if !strings.HasPrefix(arg, "-") {
				rest = append(rest, arg)
			}
		}
	}
	if action == "" {
		c.printfErr("start-stop-daemon: need one of --start or --stop or --status\nTry 'start-stop-daemon --help' for more information.\n")
		return 3
	}
	var running []int
	if pidfile != "" {
		if n, err := strconv.Atoi(strings.TrimSpace(c.read(c.abs(pidfile)))); err == nil && c.exists("/proc/"+itoa(n)) {
			running = append(running, n)
		}
	} else {
		for _, p := range c.processes() {
			first := strings.Fields(p.command + " ")
			if len(first) > 0 && (exec != "" && (first[0] == exec || p.file == exec) || exec == "" && name != "" && path.Base(first[0]) == name) {
				running = append(running, p.pid)
			}
		}
	}
	switch action {
	case "status":
		if len(running) > 0 {
			return 0
		}
		if pidfile != "" && c.exists(c.abs(pidfile)) {
			return 1
		}
		return 3
	case "stop":
		if len(running) == 0 {
			if !quiet {
				c.printf("No %s found running; none killed.\n", cmpOr(exec, name, "process in pidfile '"+pidfile+"'"))
			}
			return boolStatus(okay)
		}
		var ids []string
		for _, pid := range running {
			ids = append(ids, itoa(pid))
		}
		return c.runProgram(append([]string{"kill"}, ids...), nil, 0, 0)
	}
	if len(running) > 0 {
		if !quiet {
			c.printf("%s already running.\n", cmpOr(exec, name))
		}
		return boolStatus(okay)
	}
	if !c.exists(c.abs(exec)) {
		c.printfErr("start-stop-daemon: unable to stat %s (No such file or directory)\n", exec)
		return 2
	}
	command := strings.Join(quoteAll(append([]string{exec}, rest...)), " ")
	if background {
		command = "nohup " + command + " >/dev/null 2>&1 </dev/null &"
		if makePID && pidfile != "" {
			command += " echo $! > " + quoteAll([]string{pidfile})[0]
		}
	}
	if user, _, _ = strings.Cut(user, ":"); user != "" {
		if _, ok := c.findUser(user); !ok {
			c.printfErr("start-stop-daemon: user '%s' not found\n", user)
			return 2
		}
		return c.as(user, false, []string{"sh", "-c", command}, nil)
	}
	return c.runProgram([]string{"sh", "-c", command}, nil, 0, 0)
}

func resolvectl(c *call) int {
	args := slices.DeleteFunc(slices.Clone(c.args[1:]), func(a string) bool { return strings.HasPrefix(a, "-") })
	if len(args) == 0 {
		args = []string{"status"}
	}
	upstream := "1.1.1.1"
	for line := range strings.Lines(c.read("/run/systemd/resolve/resolv.conf")) {
		if f := strings.Fields(line); len(f) > 1 && f[0] == "nameserver" {
			upstream = f[1]
			break
		}
	}
	switch args[0] {
	case "status":
		c.printf("Global\n         Protocols: -LLMNR -mDNS -DNSOverTLS DNSSEC=no/unsupported\n  resolv.conf mode: stub\n\nLink 2 (eth0)\n    Current Scopes: DNS\n         Protocols: +DefaultRoute -LLMNR -mDNS -DNSOverTLS DNSSEC=no/unsupported\nCurrent DNS Server: %s\n       DNS Servers: %s\n", upstream, upstream)
	case "dns":
		c.printf("Global:\nLink 2 (eth0): %s\n", upstream)
	case "domain":
		c.printf("Global:\nLink 2 (eth0):\n")
	case "query":
		status := 0
		for _, name := range args[1:] {
			start := time.Now()
			ip, ok := c.lookupHost(name)
			if !ok {
				c.printfErr("%s: resolve call failed: '%s' not found\n", name, name)
				status = 1
				continue
			}
			if _, err := netip.ParseAddr(name); err == nil {
				c.printfErr("%s: resolve call failed: '%s' not found\n", name, name)
				status = 1
				continue
			}
			c.printf("%s: %-*s -- link: eth0\n\n-- Information acquired via protocol DNS in %.1fms.\n-- Data is authenticated: no; Data was acquired via local or encrypted transport: no\n-- Data from: network\n", name, 46-len(name), ip, float64(time.Since(start).Microseconds())/1000+2+30*c.Host.noise("dns "+name, time.Minute))
		}
		return status
	case "statistics":
		c.printf("DNSSEC supported by current servers: no\n\nTransactions\nCurrent Transactions: 0\n  Total Transactions: 5132\n\nCache\n  Current Cache Size: 3\n          Cache Hits: 1244\n        Cache Misses: 3021\n\nDNSSEC Verdicts\n              Secure: 0\n            Insecure: 0\n               Bogus: 0\n       Indeterminate: 0\n")
	case "flush-caches", "reset-statistics", "reset-server-features", "revert":
	default:
		c.printfErr("Unknown command verb '%s'.\n", args[0])
		return 1
	}
	return 0
}

func networkctl(c *call) int {
	args := slices.DeleteFunc(slices.Clone(c.args[1:]), func(a string) bool { return strings.HasPrefix(a, "-") })
	if len(args) > 0 && args[0] == "status" {
		c.printf("● Interfaces: 2, 1\n       State: routable\nOnline state: online\n     Address: %s on eth0\n", c.Server.Addr().Unmap())
		return 0
	}
	if len(args) > 0 && args[0] != "list" {
		return 0
	}
	c.printf("IDX LINK TYPE     OPERATIONAL SETUP     \n  1 lo   loopback carrier     unmanaged\n  2 eth0 ether    routable    configured\n\n2 links listed.\n")
	return 0
}

func localectl(c *call) int {
	if len(c.args) == 1 || c.args[1] == "status" {
		c.printf("System Locale: LANG=C.UTF-8\n    VC Keymap: (unset)\n   X11 Layout: us\n    X11 Model: pc105\n")
	} else if c.args[1] == "list-locales" {
		c.printf("C.UTF-8\n")
	}
	return 0
}

func systemdAnalyze(c *call) int {
	verb := "time"
	for _, arg := range c.args[1:] {
		if !strings.HasPrefix(arg, "-") {
			verb = arg
			break
		}
	}
	switch verb {
	case "time":
		c.printf("Startup finished in 1.872s (kernel) + 11.406s (userspace) = 13.279s \ngraphical.target reached after 10.913s in userspace.\n")
	case "blame":
		for _, line := range []string{"5.021s snapd.seeded.service", "4.733s cloud-init-local.service", "3.980s snapd.service", "2.114s cloud-init.service", "1.527s cloud-config.service", "1.203s cloud-final.service", " 941ms dev-vda1.device",
			" 702ms apport.service", " 566ms systemd-udev-trigger.service", " 431ms networkd-dispatcher.service", " 355ms ssh.service", " 290ms systemd-resolved.service", " 214ms rsyslog.service", " 180ms polkit.service", " 122ms systemd-journald.service", "  61ms systemd-logind.service", "  12ms systemd-user-sessions.service"} {
			c.printf("%s\n", line)
		}
	case "critical-chain":
		c.printf("The time when unit became active or started is printed after the \"@\" character.\nThe time the unit took to start is printed after the \"+\" character.\n\ngraphical.target @10.913s\n└─multi-user.target @10.911s\n  └─snapd.seeded.service @5.888s +5.021s\n    └─snapd.service @1.902s +3.980s\n      └─basic.target @1.874s\n        └─sockets.target @1.873s\n          └─ssh.socket @1.862s +9ms\n            └─sysinit.target @1.851s\n")
	case "verify":
		return 0
	default:
		c.printfErr("Unknown command verb '%s'.\n", verb)
		return 1
	}
	return 0
}

func systemdRun(c *call) int {
	args := c.args[1:]
	unit, attached := "run-r"+hex.EncodeToString(noise(pySource(), 16))+".service", false
	for len(args) > 0 && strings.HasPrefix(args[0], "-") {
		name, value, given := strings.Cut(args[0], "=")
		args = args[1:]
		if name == "--" {
			break
		}
		if slices.Contains([]string{"--unit", "-u", "-p", "--property", "--on-active", "--on-calendar", "--on-boot", "--description", "--uid", "--gid", "--slice", "-E", "--setenv", "-H", "-M"}, name) && !given && len(args) > 0 {
			value, args = args[0], args[1:]
		}
		switch name {
		case "--unit", "-u":
			unit = strings.TrimSuffix(value, ".service") + ".service"
		case "--on-active", "--on-calendar", "--on-boot":
			c.printfErr("Running timer as unit: %s\nWill run service as unit: %s\n", strings.TrimSuffix(unit, ".service")+".timer", unit)
			return 0
		case "--wait", "-t", "--pty", "-P", "--pipe", "-S", "--shell", "--scope":
			attached = true
		}
	}
	if len(args) == 0 {
		if !attached {
			c.printfErr("Command line to execute required.\n")
			return 1
		}
		args = []string{cmpOr(c.user.Shell, "/bin/bash")}
	}
	if c.user.UID != 0 {
		c.printfErr("Failed to start transient service unit: Interactive authentication required.\n")
		return 1
	}
	if _, status, _ := c.lookup(args[0]); status != 0 {
		c.printfErr("Failed to find executable %s: No such file or directory\n", args[0])
		return 1
	}
	c.printfErr("Running as unit: %s; invocation ID: %s\n", unit, hex.EncodeToString(noise(pySource(), 16)))
	if attached {
		return c.runProgram(args, nil, 0, 0)
	}
	return c.runProgram([]string{"sh", "-c", "nohup " + strings.Join(quoteAll(args), " ") + " >/dev/null 2>&1 </dev/null &"}, nil, 0, 0)
}

func systemdID128(c *call) int {
	verb := ""
	for _, arg := range c.args[1:] {
		if !strings.HasPrefix(arg, "-") {
			verb = arg
			break
		}
	}
	switch verb {
	case "new", "invocation-id":
		c.printf("%s\n", hex.EncodeToString(noise(pySource(), 16)))
	case "machine-id":
		c.printf("%s", c.read("/etc/machine-id"))
	case "boot-id":
		c.printf("%s", strings.ReplaceAll(c.read("/proc/sys/kernel/random/boot_id"), "-", ""))
	default:
		return always(c)
	}
	return 0
}

func systemdEscape(c *call) int {
	isPath, suffix, undo := false, "", false
	var names []string
	for _, arg := range c.args[1:] {
		switch {
		case arg == "-p" || arg == "--path":
			isPath = true
		case arg == "-u" || arg == "--unescape":
			undo = true
		case strings.HasPrefix(arg, "--suffix="):
			suffix = "." + arg[9:]
		case !strings.HasPrefix(arg, "-"):
			names = append(names, arg)
		}
	}
	if len(names) == 0 {
		c.printfErr("Not enough arguments.\n")
		return 1
	}
	for i, name := range names {
		if undo {
			names[i] = strings.ReplaceAll(name, "-", "/")
			if isPath {
				names[i] = "/" + names[i]
			}
			continue
		}
		if isPath {
			if name = strings.Trim(path.Clean(name), "/"); name == "" {
				name = "-"
			}
		}
		var out strings.Builder
		for j := range len(name) {
			switch b := name[j]; {
			case b == '/':
				out.WriteByte('-')
			case b >= 'a' && b <= 'z' || b >= 'A' && b <= 'Z' || b >= '0' && b <= '9' || b == ':' || b == '_' || b == '.' && j > 0:
				out.WriteByte(b)
			default:
				fmt.Fprintf(&out, `\x%02x`, b)
			}
		}
		names[i] = out.String() + suffix
	}
	c.printf("%s\n", strings.Join(names, " "))
	return 0
}

func initCommand(c *call) int {
	if len(c.args) < 2 {
		return always(c)
	}
	if c.user.UID != 0 {
		c.printfErr("Failed to initialize system: Interactive authentication required.\n")
		return 1
	}
	if level := c.args[1]; level == "0" || level == "6" {
		return reboot(c.renamed("reboot"))
	}
	return 0
}

// Files.

func shasum(c *call) int {
	name := "sha1sum"
	args := []string{}
	for i := 1; i < len(c.args); i++ {
		arg := c.args[i]
		switch {
		case (arg == "-a" || arg == "--algorithm") && i+1 < len(c.args):
			i++
			name = "sha" + c.args[i] + "sum"
		case strings.HasPrefix(arg, "-a") && len(arg) > 2:
			name = "sha" + arg[2:] + "sum"
		default:
			args = append(args, arg)
		}
	}
	if hashes[name] == nil {
		c.printfErr("shasum: Unrecognized algorithm\nType shasum -h for help\n")
		return 1
	}
	var problems bytes.Buffer
	sub := *c.Shell
	sub.err = &problems
	status := checksum(&call{Shell: &sub, args: append([]string{name}, args...), called: name})
	c.printfErr("%s", strings.ReplaceAll(problems.String(), name+": ", "shasum: "))
	return status
}

func jsonPP(c *call) int {
	b, _ := io.ReadAll(io.LimitReader(c.in, maxValue))
	d := json.NewDecoder(bytes.NewReader(b))
	d.UseNumber()
	var v any
	if err := d.Decode(&v); err != nil {
		text := strings.TrimSpace(string(b))
		if text == "" {
			c.replay("json_pp")
			return c.status
		}
		if text[0] == '{' {
			c.printfErr(", or } expected while parsing object/hash, at character offset %d (before \"(end of string)\") at /usr/bin/json_pp line 59.\n", len(b))
		} else if text[0] == '[' {
			c.printfErr(", or ] expected while parsing array, at character offset %d (before \"(end of string)\") at /usr/bin/json_pp line 59.\n", len(b))
		} else {
			c.printfErr("malformed JSON string, neither tag, array, object, number, string or atom, at character offset 0 (before \"%s\") at /usr/bin/json_pp line 59.\n", strings.TrimRight(string(b[:min(len(b), 40)]), "\n"))
		}
		return 255
	}
	var show func(v any, depth int) string
	show = func(v any, depth int) string {
		pad, end := strings.Repeat("   ", depth+1), strings.Repeat("   ", depth)
		var parts []string
		switch v := v.(type) {
		case map[string]any:
			names := make([]string, 0, len(v))
			for name := range v {
				names = append(names, name)
			}
			slices.Sort(names)
			for _, name := range names {
				key, _ := json.Marshal(name)
				parts = append(parts, pad+string(key)+" : "+show(v[name], depth+1))
			}
			if len(parts) == 0 {
				return "{}"
			}
			return "{\n" + strings.Join(parts, ",\n") + "\n" + end + "}"
		case []any:
			for _, item := range v {
				parts = append(parts, pad+show(item, depth+1))
			}
			if len(parts) == 0 {
				return "[]"
			}
			return "[\n" + strings.Join(parts, ",\n") + "\n" + end + "]"
		}
		var out bytes.Buffer
		e := json.NewEncoder(&out)
		e.SetEscapeHTML(false)
		e.Encode(v)
		return strings.TrimSpace(out.String())
	}
	c.printf("%s\n", show(v, 0))
	return 0
}

// unpacked returns the contents of a file, which may be compressed.
func (c *call) unpacked(name string) (string, error) {
	text, err := c.readFile(name)
	if err != nil || !strings.HasPrefix(text, "\x1f\x8b") {
		return text, err
	}
	var out bytes.Buffer
	sub := *c.Shell
	sub.out, sub.err = &out, io.Discard
	gzipCommand(&call{Shell: &sub, args: []string{"zcat", c.abs(name)}, called: "zcat"})
	return out.String(), nil
}

func zgrep(c *call) int {
	var flags, rest []string
	if c.args[0] == "zegrep" {
		flags = append(flags, "-E")
	} else if c.args[0] == "zfgrep" {
		flags = append(flags, "-F")
	}
	pattern := false
	for i := 1; i < len(c.args); i++ {
		arg := c.args[i]
		if strings.HasPrefix(arg, "-") && len(arg) > 1 {
			flags = append(flags, arg)
			if slices.Contains([]string{"-e", "-f", "-m", "-A", "-B", "-C"}, arg) && i+1 < len(c.args) {
				i++
				flags = append(flags, c.args[i])
				pattern = pattern || arg == "-e" || arg == "-f"
			}
		} else {
			rest = append(rest, arg)
		}
	}
	if !pattern {
		if len(rest) == 0 {
			c.printfErr("Usage: %s [OPTION]... [-e] PATTERN [FILE]...\nLook for instances of PATTERN in the input FILEs, using their\nuncompressed contents if they are compressed.\n\nOPTIONs are the same as for 'grep'.\n\nReport bugs to <bug-gzip@gnu.org>.\n", c.args[0])
			return 2
		}
		flags = append(flags, "--", rest[0])
		rest = rest[1:]
	}
	if len(rest) == 0 {
		rest = []string{"-"}
	}
	status := 1
	for _, name := range rest {
		var text string
		var err error
		if name == "-" {
			var b []byte
			b, err = io.ReadAll(io.LimitReader(c.in, maxValue))
			text = string(b)
		} else {
			text, err = c.unpacked(name)
		}
		if err != nil {
			c.printfErr("gzip: %s: %s\n", name, err)
			status = 2
			continue
		}
		sub := *c.Shell
		sub.in = strings.NewReader(text)
		args := []string{"grep"}
		if len(rest) > 1 {
			args = append(args, "-H", "--label="+name)
		}
		if n := grep(&call{Shell: &sub, args: append(args, flags...), called: "grep"}); n != 1 && status == 1 {
			status = n
		}
	}
	return status
}

func zdiff(c *call) int {
	name := strings.TrimPrefix(c.args[0], "z")
	var flags, files []string
	for _, arg := range c.args[1:] {
		if strings.HasPrefix(arg, "-") && len(arg) > 1 {
			flags = append(flags, arg)
		} else {
			files = append(files, arg)
		}
	}
	if len(files) == 1 {
		files = append(files, strings.TrimSuffix(files[0], ".gz"))
	}
	if len(files) != 2 {
		c.printfErr("Usage: %s [OPTION]... FILE1 [FILE2]\n", c.args[0])
		return 2
	}
	args := append([]string{name}, flags...)
	for _, file := range files {
		text, err := c.unpacked(file)
		if err != nil {
			c.printfErr("gzip: %s: %s\n", file, err)
			return 2
		}
		copied := "/tmp/" + path.Base(strings.TrimSuffix(file, ".gz")) + "." + randomName(6)
		c.fs.Create(c.cred(), copied, 0o600, true)
		c.fs.Append(c.cred(), copied, []byte(text), 0)
		defer c.fs.Remove(c.cred(), copied, false, false)
		args = append(args, copied)
	}
	return c.runProgram(args, nil, 0, 0)
}

func zless(c *call) int {
	status := 0
	for _, name := range c.args[1:] {
		if strings.HasPrefix(name, "-") {
			continue
		}
		text, err := c.unpacked(name)
		if err != nil {
			c.printfErr("gzip: %s: %s\n", name, err)
			status = 1
			continue
		}
		io.WriteString(c.out, text)
	}
	return status
}

func renameUL(c *call) int {
	opts, args, ok := c.options("vsnaloi", "verbose=v symlink=s no-act=n all=a last=l no-overwrite=o interactive=i")
	if !ok {
		return 1
	}
	if len(args) < 3 {
		c.printfErr("rename.ul: not enough arguments\nTry 'rename.ul --help' for more information.\n")
		return 1
	}
	renamed, failed := 0, 0
	for _, file := range args[2:] {
		if !c.existsAs(file) {
			c.printfErr("rename.ul: %s: not accessible: No such file or directory\n", file)
			failed++
			continue
		}
		name := strings.Replace(path.Base(file), args[0], args[1], 1)
		if opts.has('a') {
			name = strings.ReplaceAll(path.Base(file), args[0], args[1])
		}
		if name == path.Base(file) {
			continue
		}
		to := path.Join(path.Dir(file), name)
		if !strings.Contains(file, "/") {
			to = name
		}
		if opts.has('v') || opts.has('n') {
			c.printf("`%s' -> `%s'\n", file, to)
		}
		if !opts.has('n') {
			if err := c.fs.Rename(c.cred(), c.abs(file), c.abs(to)); err != nil {
				c.printfErr("rename.ul: %s: rename to %s failed: %s\n", file, to, err)
				failed++
				continue
			}
		}
		renamed++
	}
	switch {
	case renamed == 0 && failed == 0:
		return 4
	case failed > 0 && renamed > 0:
		return 2
	case failed > 0:
		return 1
	}
	return 0
}

func (c *call) existsAs(name string) bool {
	_, err := c.fs.Stat(c.cred(), c.abs(name), false)
	return err == nil
}

// patch applies the output of diff.
func patch(c *call) int {
	opts, args, ok := c.options("p:i:RNo:d:bEfstuclnz:r:F:", "strip=p input=i reverse=R forward=N output=o directory=d backup=b dry-run=D force=f silent=s quiet=s batch=t unified=u")
	if !ok {
		return 2
	}
	strip, _ := strconv.Atoi(cmpOr(opts['p'], "0"))
	stripped := opts.has('p')
	input := opts['i']
	if input == "" && len(args) > 1 {
		input = args[1]
	}
	var text string
	if input == "" || input == "-" {
		b, _ := io.ReadAll(io.LimitReader(c.in, maxValue))
		text = string(b)
	} else {
		var err error
		if text, err = c.readFile(path.Join(opts['d'], input)); err != nil {
			c.printfErr("patch: **** Can't open patch file %s : %s\n", input, err)
			return 2
		}
	}
	type hunk struct {
		at, to   int // the first line, before and after
		old, new []string
	}
	type change struct {
		from, to string
		hunks    []*hunk
	}
	var changes []*change
	var now *change
	lines := strings.SplitAfter(text, "\n")
	number := func(s string) int {
		s, _, _ = strings.Cut(strings.TrimLeft(s, "-+"), ",")
		n, _ := strconv.Atoi(s)
		return n
	}
	for i := 0; i < len(lines); i++ {
		line := lines[i]
		switch {
		case strings.HasPrefix(line, "--- ") && i+1 < len(lines) && strings.HasPrefix(lines[i+1], "+++ "):
			name := func(s string) string {
				s, _, _ = strings.Cut(strings.TrimRight(s[4:], "\n"), "\t")
				return strings.TrimSpace(s)
			}
			now = &change{from: name(line), to: name(lines[i+1])}
			changes = append(changes, now)
			i++
		case strings.HasPrefix(line, "@@ "):
			if now == nil {
				now = &change{}
				changes = append(changes, now)
			}
			f := strings.Fields(line)
			if len(f) < 3 {
				continue
			}
			h := &hunk{at: number(f[1]), to: number(f[2])}
			for i+1 < len(lines) && lines[i+1] != "" && strings.Contains(" -+\\\n", lines[i+1][:1]) && !strings.HasPrefix(lines[i+1], "--- ") {
				i++
				switch body := lines[i]; body[0] {
				case ' ', '\n':
					body = strings.TrimPrefix(body, " ")
					h.old, h.new = append(h.old, body), append(h.new, body)
				case '-':
					h.old = append(h.old, body[1:])
				case '+':
					h.new = append(h.new, body[1:])
				case '\\':
					for _, side := range []*[]string{&h.old, &h.new} {
						if n := len(*side); n > 0 {
							(*side)[n-1] = strings.TrimSuffix((*side)[n-1], "\n")
						}
					}
				}
			}
			now.hunks = append(now.hunks, h)
		case line != "" && line[0] >= '0' && line[0] <= '9':
			at := strings.IndexAny(line, "acd")
			if at < 0 || strings.Trim(line[:at], "0123456789,") != "" {
				continue
			}
			if now == nil {
				now = &change{}
				changes = append(changes, now)
			}
			h := &hunk{at: number(line[:at]), to: number(line[at+1:])}
			if line[at] == 'a' {
				h.at++
			}
			for i+1 < len(lines) && lines[i+1] != "" && (strings.HasPrefix(lines[i+1], "< ") || strings.HasPrefix(lines[i+1], "> ") || strings.HasPrefix(lines[i+1], "---\n")) {
				i++
				if body := lines[i]; body[0] == '<' {
					h.old = append(h.old, body[2:])
				} else if body[0] == '>' {
					h.new = append(h.new, body[2:])
				}
			}
			now.hunks = append(now.hunks, h)
		}
	}
	if len(changes) == 0 {
		if strings.TrimSpace(text) == "" {
			return 0
		}
		c.printfErr("patch: **** Only garbage was found in the patch input.\n")
		return 2
	}
	status := 0
	for _, ch := range changes {
		file := ""
		if len(args) > 0 {
			file = args[0]
		}
		creating := ch.from == "/dev/null"
		for _, name := range []string{ch.from, ch.to} {
			if file != "" || name == "/dev/null" || name == "" {
				continue
			}
			parts := strings.Split(name, "/")
			if stripped {
				name = strings.Join(parts[min(strip, len(parts)-1):], "/")
			} else {
				name = path.Base(name)
			}
			if creating || c.existsAs(path.Join(opts['d'], name)) {
				file = name
			}
		}
		if file == "" {
			c.printf("can't find file to patch at input line 3\nPerhaps you used the wrong -p or --strip option?\nThe text leading up to this was:\n--------------------------\n|--- %s\n|+++ %s\n--------------------------\nFile to patch: \nSkip this patch? [y] \nSkipping patch.\n%d out of %d hunk%s ignored\n", ch.from, ch.to, len(ch.hunks), len(ch.hunks), plural(len(ch.hunks)))
			status = 1
			continue
		}
		full := c.abs(path.Join(opts['d'], file))
		content, err := c.readFile(full)
		if err != nil && !creating {
			content = ""
		}
		if !opts.has('s') {
			verb := "patching"
			if opts.has('D') {
				verb = "checking"
			}
			c.printf("%s file %s\n", verb, file)
		}
		body := strings.SplitAfter(content, "\n")
		if len(body) > 0 && body[len(body)-1] == "" {
			body = body[:len(body)-1]
		}
		find := func(lines []string, want int) int {
			for d := 0; d <= len(body)+1; d++ {
				for _, at := range []int{want + d, want - d} {
					if at >= 0 && at+len(lines) <= len(body) && slices.Equal(body[at:at+len(lines)], lines) {
						return at
					}
				}
			}
			return -1
		}
		shift, failed := 0, 0
		reversed := opts.has('R')
		for n, h := range ch.hunks {
			before, after, line := h.old, h.new, h.at
			if reversed {
				before, after, line = after, before, h.to
			}
			want := max(line-1, 0) + shift
			place := find(before, want)
			if place < 0 && n == 0 && find(after, max(h.to-1, 0)) >= 0 && !opts.has('f') {
				if opts.has('N') {
					c.printf("Reversed (or previously applied) patch detected!  Skipping patch.\n")
				} else if c.printf("Reversed (or previously applied) patch detected!  Assume -R? [n] "); c.confirm() {
					reversed = true
					before, after, place = after, before, find(after, max(h.to-1, 0))
				} else if c.printf("Apply anyway? [n] "); !c.confirm() {
					c.printf("Skipping patch.\n")
				}
				if !reversed || opts.has('N') {
					c.printf("%d out of %d hunk%s ignored", len(ch.hunks), len(ch.hunks), plural(len(ch.hunks)))
					if !opts.has('D') {
						c.printf(" -- saving rejects to file %s.rej", file)
						c.save(full+".rej", []byte(text))
					}
					c.printf("\n")
					status, failed = 1, -1
					break
				}
			}
			if place < 0 {
				failed++
				c.printf("Hunk #%d FAILED at %d.\n", n+1, max(line, 1))
				continue
			}
			if place != want {
				off := place - want
				c.printf("Hunk #%d succeeded at %d (offset %d line%s).\n", n+1, place+1, off, plural(max(off, -off)))
				shift += off
			}
			body = slices.Concat(body[:place], after, body[place+len(before):])
			shift += len(after) - len(before)
		}
		if failed < 0 {
			continue
		}
		if failed > 0 {
			status = 1
			if err != nil {
				c.printfErr("patch: **** Can't reopen file %s : %s\n", file, err)
				return 2
			}
			c.printf("%d out of %d hunk%s FAILED", failed, len(ch.hunks), plural(len(ch.hunks)))
			if !opts.has('D') {
				c.printf(" -- saving rejects to file %s.rej", file)
				c.save(full+".rej", []byte(text))
				c.save(full+".orig", []byte(content))
			}
			c.printf("\n")
			if failed == len(ch.hunks) {
				continue
			}
		}
		if opts.has('D') {
			continue
		}
		if opts.has('b') {
			c.save(full+".orig", []byte(content))
		}
		if dir := path.Dir(full); creating && !c.isDir(dir) {
			c.runProgram([]string{"mkdir", "-p", dir}, nil, 0, 0)
		}
		if out := opts['o']; out != "" {
			full = c.abs(out)
		}
		if err := c.save(full, []byte(strings.Join(body, ""))); err != nil {
			c.printfErr("patch: **** Can't create file %s : %s\n", file, err)
			return 2
		}
	}
	return status
}

// confirm reads the answer to a question; without a terminal it is no.
func (c *call) confirm() bool {
	if c.tty == nil {
		c.printf("\n")
		return false
	}
	answer, _ := c.askLine("", false)
	return strings.HasPrefix(strings.ToLower(answer), "y")
}

func tempfile(c *call) int {
	name := "/tmp/file" + randomName(6)
	c.printfErr("WARNING: tempfile is deprecated; consider using mktemp instead.\n")
	c.fs.Create(c.cred(), name, 0o600, true)
	c.printf("%s\n", name)
	return 0
}

// Processes and memory.

func pwdx(c *call) int {
	if len(c.args) < 2 {
		return always(c)
	}
	status := 0
	for _, arg := range c.args[1:] {
		pid := strings.TrimPrefix(arg, "/proc/")
		if _, err := strconv.Atoi(pid); err != nil {
			c.printfErr("pwdx: invalid process id: %s\n", arg)
			return 1
		}
		info, err := c.fs.Stat(c.cred(), "/proc/"+pid+"/cwd", false)
		if err != nil || info.Target == "" {
			if err == nil || c.exists("/proc/"+pid) {
				err = vfs.Error("Permission denied")
			} else {
				err = vfs.Error("No such process")
			}
			c.printfErr("%s: %s\n", pid, err)
			status = 1
			continue
		}
		c.printf("%s: %s\n", pid, info.Target)
	}
	return status
}

func pmap(c *call) int {
	opts, args, ok := c.options("xXdqpA:cCnN", "extended=x device=d quiet=q show-path=p")
	if !ok {
		return 1
	}
	if len(args) == 0 {
		return always(c)
	}
	status := 0
	for _, arg := range args {
		pid := strings.TrimPrefix(arg, "/proc/")
		if !c.exists("/proc/" + pid) {
			status = 42
			continue
		}
		command := strings.TrimSpace(strings.ReplaceAll(c.read("/proc/"+pid+"/cmdline"), "\x00", " "))
		if command == "" {
			command = "[" + strings.TrimSpace(c.read("/proc/"+pid+"/comm")) + "]"
		}
		c.printf("%s:   %s\n", pid, command)
		if opts.has('x') {
			c.printf("Address           Kbytes     RSS   Dirty Mode  Mapping\n")
		}
		total, resident := 0, 0
		for line := range strings.Lines(c.read("/proc/" + pid + "/maps")) {
			f := strings.Fields(line)
			if len(f) < 5 {
				continue
			}
			from, to, _ := strings.Cut(f[0], "-")
			a, _ := strconv.ParseUint(from, 16, 64)
			b, _ := strconv.ParseUint(to, 16, 64)
			size := int(b-a) / 1024
			total += size
			name := "  [ anon ]"
			if len(f) > 5 {
				if name = path.Base(f[5]); f[5] == "[stack]" {
					name = "  [ stack ]"
				} else if strings.HasPrefix(f[5], "[") {
					name = "  [ anon ]"
				}
			}
			mode := f[1][:3] + "--"
			if f[1][3] == 's' {
				mode = f[1][:3] + "s-"
			}
			if opts.has('x') {
				rss := size * 3 / 4 / 4 * 4
				resident += rss
				c.printf("%016x %7d %7d %7d %s %s\n", a, size, rss, 0, mode, name)
			} else {
				c.printf("%016x %6dK %s %s\n", a, size, mode, name)
			}
		}
		if opts.has('x') {
			c.printf("---------------- ------- ------- ------- \ntotal kB         %7d %7d %7d\n", total, resident, 0)
		} else if !opts.has('q') {
			c.printf(" total %16dK\n", total)
		}
	}
	return status
}

func pidwait(c *call) int {
	args := c.args[1:]
	if len(args) == 0 {
		return always(c)
	}
	seen := false
	for c.alive() {
		var out bytes.Buffer
		sub := *c.Shell
		sub.out = &out
		if pgrep(&call{Shell: &sub, args: append([]string{"pgrep"}, args...), called: "pgrep"}) != 0 {
			break
		}
		seen = true
		c.wait(500 * time.Millisecond)
	}
	return boolStatus(seen)
}

func lsmem(c *call) int {
	c.printf("RANGE                                  SIZE  STATE REMOVABLE  BLOCK\n0x0000000000000000-0x00000000bfffffff    3G online       yes   0-23\n0x0000000100000000-0x000000023fffffff    5G online       yes 32-71\n\nMemory block size:       128M\nTotal online memory:       8G\nTotal offline memory:      0B\n")
	return 0
}

func lsns(c *call) int {
	opts, _, ok := c.options("Jlno:p:rt:uWP", "json=J list=l noheadings=n output=o task=p raw=r type=t notruncate=u")
	if !ok {
		return 1
	}
	processes := c.processes()
	if !opts.has('n') {
		c.printf("        NS TYPE   NPROCS   PID USER            COMMAND\n")
	}
	for _, ns := range []struct {
		id   int
		kind string
	}{{4026531834, "time"}, {4026531835, "cgroup"}, {4026531836, "pid"}, {4026531837, "user"}, {4026531838, "uts"}, {4026531839, "ipc"}, {4026531840, "net"}, {4026531841, "mnt"}} {
		if opts['t'] != "" && opts['t'] != ns.kind {
			continue
		}
		c.printf("%d %-6s %6d     1 root            /sbin/init\n", ns.id, ns.kind, len(processes))
	}
	return 0
}

func choom(c *call) int {
	opts, args, ok := c.options("n:p:", "adjust=n pid=p")
	if !ok {
		return 1
	}
	if pid := opts['p']; pid != "" {
		if !c.exists("/proc/" + pid) {
			c.printfErr("choom: failed to read OOM score value: No such file or directory\n")
			return 1
		}
		if v := opts['n']; v != "" {
			c.printf("pid %s's OOM score adjust value changed from 0 to %s\n", pid, v)
			return 0
		}
		c.printf("pid %s's current OOM score: %s\npid %s's current OOM score adjust value: %s\n", pid, strings.TrimSpace(c.read("/proc/"+pid+"/oom_score")), pid, strings.TrimSpace(c.read("/proc/"+pid+"/oom_score_adj")))
		return 0
	}
	if len(args) == 0 || !opts.has('n') {
		c.printfErr("choom: no PID or COMMAND specified\nTry 'choom --help' for more information.\n")
		return 1
	}
	return c.runProgram(args, nil, 0, 0)
}

func ipcmk(c *call) int {
	opts, _, ok := c.options("M:S:Qp:", "shmem=M semaphore=S queue=Q mode=p")
	if !ok {
		return 1
	}
	if opts.has('M') {
		c.printf("Shared memory id: %d\n", randomInt(20))
	}
	if opts.has('S') {
		c.printf("Semaphore id: %d\n", randomInt(20))
	}
	if opts.has('Q') {
		c.printf("Message queue id: %d\n", randomInt(20))
	}
	return 0
}

func ipcrm(c *call) int {
	opts, _, ok := c.options("m:M:q:Q:s:S:a::v", "shmem-id=m shmem-key=M queue-id=q queue-key=Q semaphore-id=s semaphore-key=S all=a verbose=v")
	if !ok {
		return 1
	}
	if len(opts) == 0 {
		return always(c)
	}
	for _, flag := range []byte("mqs") {
		if opts.has(flag) {
			c.printfErr("ipcrm: invalid id (%s)\n", opts[flag])
			return 1
		}
	}
	for _, flag := range []byte("MQS") {
		if opts.has(flag) {
			c.printfErr("ipcrm: invalid key (%s)\n", opts[flag])
			return 1
		}
	}
	return 0
}

func py3versions(c *call) int {
	for _, arg := range c.args[1:] {
		switch arg {
		case "-d", "--default", "-i", "--installed", "-s", "--supported":
			c.printf("python3.12\n")
			return 0
		}
	}
	return always(c)
}

func pwck(c *call) int {
	if c.user.UID != 0 {
		c.printfErr("pwck: Permission denied.\npwck: cannot lock /etc/passwd; try again later.\n")
		return 5
	}
	missing := false
	for _, u := range c.users() {
		if !c.isDir(u.Home) && u.Home != "/nonexistent" {
			c.printf("user '%s': directory '%s' does not exist\n", u.Name, u.Home)
			missing = true
		}
	}
	c.printf("pwck: no changes\n")
	if missing {
		return 2
	}
	return 0
}

const allCaps = "cap_chown,cap_dac_override,cap_dac_read_search,cap_fowner,cap_fsetid,cap_kill,cap_setgid,cap_setuid,cap_setpcap,cap_linux_immutable,cap_net_bind_service,cap_net_broadcast,cap_net_admin,cap_net_raw,cap_ipc_lock,cap_ipc_owner,cap_sys_module,cap_sys_rawio,cap_sys_chroot,cap_sys_ptrace,cap_sys_pacct,cap_sys_admin,cap_sys_boot,cap_sys_nice,cap_sys_resource,cap_sys_time,cap_sys_tty_config,cap_mknod,cap_lease,cap_audit_write,cap_audit_control,cap_setfcap,cap_mac_override,cap_mac_admin,cap_syslog,cap_wake_alarm,cap_block_suspend,cap_audit_read,cap_perfmon,cap_bpf,cap_checkpoint_restore"

func capsh(c *call) int {
	for i := 1; i < len(c.args); i++ {
		arg := c.args[i]
		switch {
		case arg == "--print":
			user := c.user
			current := "="
			if user.UID == 0 {
				current = "=ep"
			}
			var groups []string
			for _, gid := range append([]int{user.GID}, c.memberships(user)...) {
				groups = append(groups, fmt.Sprintf("%d(%s)", gid, c.groupName(gid)))
			}
			c.printf("Current: %s\nBounding set =%s\nAmbient set =\nCurrent IAB: \nSecurebits: 00/0x0/1'b0 (no-new-privs=0)\n secure-noroot: no (unlocked)\n secure-no-suid-fixup: no (unlocked)\n secure-keep-caps: no (unlocked)\n secure-no-ambient-raise: no (unlocked)\nuid=%d(%s) euid=%d(%s)\ngid=%d(%s)\ngroups=%s\nGuessed mode: HYBRID (4)\n",
				current, allCaps, user.UID, user.Name, user.UID, user.Name, user.GID, c.groupName(user.GID), strings.Join(groups, ","))
		case strings.HasPrefix(arg, "--decode="):
			bits, err := strconv.ParseUint(strings.TrimPrefix(arg[9:], "0x"), 16, 64)
			if err != nil {
				c.printfErr("Unable to decode [%s]\n", arg[9:])
				return 1
			}
			var names []string
			all := strings.Split(allCaps, ",")
			for i := range 64 {
				if bits>>i&1 != 0 {
					if i < len(all) {
						names = append(names, all[i])
					} else {
						names = append(names, itoa(i))
					}
				}
			}
			c.printf("0x%016x=%s\n", bits, strings.Join(names, ","))
		case arg == "--":
			return c.runProgram(append([]string{"/bin/bash"}, c.args[i+1:]...), nil, 0, 0)
		}
	}
	return 0
}

func setcap(c *call) int {
	args := slices.DeleteFunc(slices.Clone(c.args[1:]), func(a string) bool { return a == "-q" || a == "-v" })
	if len(args) < 2 {
		c.replay("setcap")
		return 1
	}
	for ; len(args) >= 2 && args[0] != ""; args = args[2:] {
		caps, file := args[0], args[1]
		text := ""
		if caps != "-r" {
			names, kinds, _ := strings.Cut(caps, "+")
			if kinds == "" {
				names, kinds, _ = strings.Cut(caps, "=")
			}
			known := strings.Split(allCaps, ",")
			valid := strings.Trim(kinds, "eip") == "" && strings.ContainsAny(caps, "+=")
			var list []string
			for _, name := range strings.Split(strings.ToLower(names), ",") {
				at := slices.Index(known, name)
				if at < 0 && name != "all" && name != "" {
					valid = false
				} else if at >= 0 {
					list = append(list, name)
				}
			}
			if !valid {
				c.printfErr("fatal error: Invalid argument\n")
				c.replay("setcap")
				return 1
			}
			slices.SortFunc(list, func(a, b string) int { return slices.Index(known, a) - slices.Index(known, b) })
			sorted := ""
			for _, r := range "eip" {
				if strings.ContainsRune(kinds, r) {
					sorted += string(r)
				}
			}
			text = strings.Join(list, ",") + "=" + sorted
		}
		full := c.abs(file)
		info, err := c.fs.Stat(c.cred(), full, false)
		if err != nil {
			c.printfErr("Failed to set capabilities on file '%s': %s\n", file, err)
			return 1
		}
		if c.user.UID != 0 {
			c.printfErr("unable to set CAP_SETFCAP effective capability: Operation not permitted\n")
			return 1
		}
		if info.Kind != vfs.File {
			c.printfErr("Invalid file '%s' for capability operation\n", file)
			return 1
		}
		var shown bytes.Buffer
		sub := *c.Shell
		sub.out = &shown
		getcap(&call{Shell: &sub, args: []string{"getcap", full}, called: "getcap"})
		if text == "" && shown.Len() == 0 {
			c.printfErr("File '%s' has no capablity to remove\n", file)
			return 1
		}
		c.state.mu.Lock()
		if c.state.capabilities == nil {
			c.state.capabilities = map[string]string{}
		}
		if len(c.state.capabilities) < 1000 {
			c.state.capabilities[full] = text
		}
		c.state.mu.Unlock()
	}
	return 0
}

func getpcaps(c *call) int {
	status := 0
	for _, arg := range c.args[1:] {
		if strings.HasPrefix(arg, "-") {
			continue
		}
		found := false
		for _, p := range c.processes() {
			if itoa(p.pid) == arg {
				found = true
				if p.uid == 0 && p.user == "root" {
					c.printf("%s: =ep\n", arg)
				} else {
					c.printf("%s: =\n", arg)
				}
			}
		}
		if !found {
			c.printfErr("Failed to get cap's for process %s: (No such process)\n", arg)
			status = 1
		}
	}
	return status
}

func chfn(c *call) int {
	opts, args, ok := c.options("f:r:w:h:o:R:u", "full-name=f room=r work-phone=w home-phone=h other=o")
	if !ok {
		return 1
	}
	name := c.user.Name
	if len(args) > 0 {
		name = args[0]
	}
	a := c.accounts()
	row := a.passwd.find(name)
	if len(row) < 7 {
		c.printfErr("chfn: user '%s' does not exist\n", name)
		return 1
	}
	if c.user.UID != 0 && name != c.user.Name {
		c.printfErr("chfn: Permission denied.\n")
		return 1
	}
	fields := append(strings.Split(row[4], ","), "", "", "", "", "")[:5]
	for i, flag := range []byte("frwho") {
		if opts.has(flag) {
			fields[i] = opts[flag]
		}
	}
	if len(opts) == 0 {
		c.printf("Changing the user information for %s\nEnter the new value, or press ENTER for the default\n", name)
		for i, label := range []string{"Full Name", "Room Number", "Work Phone", "Home Phone", "Other"} {
			answer, err := c.askLine("\t"+label+" ["+fields[i]+"]: ", false)
			if err != nil {
				return 1
			}
			fields[i] = cmpOr(strings.ReplaceAll(answer, ":", ""), fields[i])
		}
	}
	row[4], a.passwd.changed = strings.TrimSuffix(strings.Join(fields, ","), ","), true
	return boolStatus(a.save())
}

// Disks.

// disks are the sizes of the block devices in KiB.
var disks = map[string]int64{"vda": 83886080, "vda1": 82836463, "vda14": 4096, "vda15": 108544, "sr0": 1048575}

func (c *call) noDevice(name string) (int64, error) {
	info, err := c.fs.Stat(vfs.Cred{}, c.abs(name), true)
	if err != nil {
		return 0, err
	}
	if size, ok := disks[path.Base(c.abs(name))]; ok && strings.HasPrefix(c.abs(name), "/dev/") {
		if c.user.UID != 0 {
			return 0, vfs.Error("Permission denied")
		}
		return size * 1024, nil
	}
	return info.Size, nil
}

func blockdev(c *call) int {
	var queries []string
	status := 0
	if len(c.args) > 1 && c.args[1] == "--report" {
		c.printf("RO    RA   SSZ   BSZ        StartSec            Size   Device\n")
		for _, d := range []struct {
			start int
			name  string
		}{{0, "vda"}, {2099200, "vda1"}, {2048, "vda14"}, {10240, "vda15"}} {
			c.printf("rw   256   512  4096      %10d %15d   /dev/%s\n", d.start, disks[d.name]*1024, d.name)
		}
		return 0
	}
	for _, arg := range c.args[1:] {
		if strings.HasPrefix(arg, "-") {
			queries = append(queries, arg)
			continue
		}
		size, err := c.noDevice(arg)
		if err != nil {
			c.printfErr("blockdev: cannot open %s: %s\n", arg, err)
			status = 1
			continue
		}
		for _, q := range queries {
			switch q {
			case "--getsize64":
				c.printf("%d\n", size)
			case "--getsz", "--getsize":
				c.printf("%d\n", size/512)
			case "--getss", "--getpbsz", "--getiomin":
				c.printf("512\n")
			case "--getbsz":
				c.printf("4096\n")
			case "--getro":
				c.printf("0\n")
			case "--getra", "--getfra":
				c.printf("256\n")
			case "--getioopt", "--getalignoff", "--getdiscardzeroes":
				c.printf("0\n")
			case "--getmaxsect":
				c.printf("2560\n")
			}
		}
	}
	if len(c.args) < 2 {
		return always(c)
	}
	return status
}

// swapArea is a file that is used as swap space.
type swapArea struct {
	file     string
	kib      int64
	priority int
}

const swapMagic = "SWAPSPACE2"

func (s *machine) swaps() []swapArea {
	s.state.mu.Lock()
	defer s.state.mu.Unlock()
	return slices.Clone(s.state.swapAreas)
}

func mkswap(c *call) int {
	opts, args, ok := c.options("cfp:L:v:U:qe:", "check=c force=f pagesize=p label=L uuid=U quiet=q")
	if !ok {
		return 1
	}
	if len(args) == 0 {
		c.printfErr("mkswap: error: Nowhere to set up swap on?\n")
		return 1
	}
	name := args[0]
	info, err := c.fs.Stat(c.cred(), c.abs(name), true)
	if err != nil {
		c.printfErr("mkswap: cannot open %s: %s\n", name, err)
		return 1
	}
	if size, ok := disks[path.Base(c.abs(name))]; ok && strings.HasPrefix(c.abs(name), "/dev/") {
		_ = size
		c.printfErr("mkswap: error: %s is mounted; will not make swapspace\n", name)
		return 1
	}
	if info.Size < 40*1024 {
		c.printfErr("mkswap: error: swap area needs to be at least 40 KiB\n")
		return 1
	}
	if info.Perm&0o077 != 0 {
		c.printfErr("mkswap: %s: insecure permissions %04o, fix with: chmod 0600 %s\n", name, info.Perm, name)
	}
	if info.UID != 0 {
		c.printfErr("mkswap: %s: insecure file owner %d, fix with: chown 0:0 %s\n", name, info.UID, name)
	}
	if err := c.fs.WriteAt(c.cred(), c.abs(name), []byte(swapMagic), 4096-10); err != nil {
		c.printfErr("mkswap: cannot open %s: %s\n", name, err)
		return 1
	}
	size := (info.Size/4096 - 1) * 4096
	label := "no label"
	if opts['L'] != "" {
		label = "LABEL=" + opts['L']
	}
	b := noise(pySource(), 16)
	b[6], b[8] = b[6]&15|64, b[8]&63|128
	uuid := cmpOr(opts['U'], fmt.Sprintf("%x-%x-%x-%x-%x", b[:4], b[4:6], b[6:8], b[8:10], b[10:]))
	c.printf("Setting up swapspace version 1, size = %s (%d bytes)\n%s, UUID=%s\n", iecSize(size), size, label, uuid)
	return 0
}

// iecSize is a size as util-linux writes it, such as "10 MiB".
func iecSize(n int64) string {
	units := []string{"B", "KiB", "MiB", "GiB", "TiB"}
	f, i := float64(n), 0
	for f >= 1024 && i < len(units)-1 {
		f /= 1024
		i++
	}
	if s := fmt.Sprintf("%.1f", f); !strings.HasSuffix(s, ".0") {
		return s + " " + units[i]
	}
	return fmt.Sprintf("%.0f %s", f, units[i])
}

func shortSize(n int64) string {
	s := strings.Replace(iecSize(n), " ", "", 1)
	return strings.TrimSuffix(strings.TrimSuffix(s, "iB"), "B") + map[bool]string{true: "B", false: ""}[n < 1024]
}

func swapon(c *call) int {
	opts, args, ok := c.options("ad:efo:p:sT:vL:U:", "all=a ifexists=e fixpgsz=f options=o priority=p summary=s verbose=v show=S noheadings=n raw=r bytes=b")
	if !ok {
		return 1
	}
	if opts.has('s') {
		c.printf("%s", c.swapTable())
		return 0
	}
	if opts.has('a') {
		for line := range strings.Lines(c.read("/etc/fstab")) {
			if f := strings.Fields(line); len(f) > 2 && f[2] == "swap" && !strings.HasPrefix(f[0], "#") {
				args = append(args, f[0])
			}
		}
	} else if len(args) == 0 {
		areas := c.swaps()
		if len(areas) > 0 && !opts.has('n') {
			c.printf("%-9s %-4s %4s %4s %4s\n", "NAME", "TYPE", "SIZE", "USED", "PRIO")
		}
		for _, a := range areas {
			size := shortSize(a.kib * 1024)
			if opts.has('b') {
				size = itoa(int(a.kib * 1024))
			}
			c.printf("%-9s %-4s %4s %4s %4d\n", a.file, "file", size, "0B", a.priority)
		}
		return 0
	}
	status := 0
	m, host := c.machine, c.Host
	for _, name := range args {
		problem := func(format string, args ...any) {
			c.printfErr("swapon: "+format+"\n", args...)
			status = 255
		}
		full := c.abs(name)
		info, err := c.fs.Stat(c.cred(), full, true)
		if err != nil {
			problem("cannot open %s: %s", name, err)
			continue
		}
		if c.user.UID != 0 {
			problem("cannot open %s: Permission denied", name)
			continue
		}
		if info.Perm&0o077 != 0 {
			c.printfErr("swapon: %s: insecure permissions %04o, 0600 suggested.\n", name, info.Perm)
		}
		magic := make([]byte, len(swapMagic))
		if r, err := c.fs.Open(vfs.Cred{}, full); err == nil {
			r.ReadAt(magic, 4096-10)
		}
		if string(magic) != swapMagic {
			problem("%s: read swap header failed", name)
			continue
		}
		c.state.mu.Lock()
		if slices.ContainsFunc(c.state.swapAreas, func(a swapArea) bool { return a.file == full }) {
			c.state.mu.Unlock()
			problem("%s: swapon failed: Device or resource busy", name)
			continue
		}
		priority := -2 - len(c.state.swapAreas)
		if n, err := strconv.Atoi(opts['p']); err == nil {
			priority = n
		}
		if len(c.state.swapAreas) < 30 {
			if c.state.swapAreas == nil {
				c.fs.PutGenerated("/proc/swaps", vfs.Info{Perm: 0o444}, func() []byte { return []byte(m.swapTable()) })
				c.fs.PutGenerated("/proc/meminfo", vfs.Info{Perm: 0o444}, func() []byte {
					total := fmt.Sprintf("%8d kB", m.swapTotal())
					return []byte(strings.NewReplacer("SwapTotal:             0 kB", "SwapTotal:      "+total, "SwapFree:              0 kB", "SwapFree:       "+total).Replace(host.meminfo()))
				})
			}
			c.state.swapAreas = append(c.state.swapAreas, swapArea{full, info.Size/1024 - 4, priority})
		}
		c.state.mu.Unlock()
		if opts.has('v') {
			c.printf("swapon: %s: found signature [pagesize=4096, signature=swap]\nswapon: %s: pagesize=4096, swapsize=%d, devsize=%d\nswapon %s\n", name, name, info.Size, info.Size, name)
		}
	}
	return status
}

func swapoff(c *call) int {
	opts, args, ok := c.options("aev", "all=a ifexists=e verbose=v")
	if !ok {
		return 1
	}
	if c.user.UID != 0 {
		c.printfErr("swapoff: Not superuser.\n")
		return 1
	}
	c.state.mu.Lock()
	defer c.state.mu.Unlock()
	if opts.has('a') {
		c.state.swapAreas = nil
		return 0
	}
	if len(args) == 0 {
		c.printfErr("swapoff: bad usage\nTry 'swapoff --help' for more information.\n")
		return 1
	}
	status := 0
	for _, name := range args {
		n := len(c.state.swapAreas)
		c.state.swapAreas = slices.DeleteFunc(c.state.swapAreas, func(a swapArea) bool { return a.file == c.abs(name) })
		if len(c.state.swapAreas) == n {
			problem := "Invalid argument"
			if !c.exists(c.abs(name)) {
				problem = "No such file or directory"
			}
			c.printfErr("swapoff: %s: swapoff failed: %s\n", name, problem)
			status = 4
		}
	}
	return status
}

// swapTable is /proc/swaps.
func (s *machine) swapTable() string {
	var b strings.Builder
	b.WriteString("Filename\t\t\t\tType\t\tSize\t\tUsed\t\tPriority\n")
	for _, a := range s.swaps() {
		tab := "\t"
		if a.kib < 10_000_000 {
			tab = "\t\t"
		}
		fmt.Fprintf(&b, "%-40sfile\t\t%d%s0\t\t%d\n", a.file, a.kib, tab[:len(tab)-0], a.priority)
	}
	return b.String()
}

// swapTotal returns the size of the swap space in KiB.
func (s *machine) swapTotal() (total int64) {
	for _, a := range s.swaps() {
		total += a.kib
	}
	return total
}

func losetup(c *call) int {
	opts, args, ok := c.options("aAcd:DfJj:lLnPro:b:O:", "all=a detach=d detach-all=D find=f associated=j list=l show=s partscan=P read-only=r offset=o")
	if !ok {
		return 1
	}
	if c.user.UID != 0 && (len(args) > 0 || opts.has('d')) {
		c.printfErr("losetup: cannot find an unused loop device: Permission denied\n")
		return 1
	}
	switch {
	case opts.has('d'):
		c.printfErr("losetup: %s: detach failed: No such device or address\n", opts['d'])
		return 1
	case opts.has('f') && len(args) == 0:
		c.printf("/dev/loop0\n")
	case len(args) > 0:
		file := args[len(args)-1]
		if !c.existsAs(file) {
			c.printfErr("losetup: %s: failed to set up loop device: No such file or directory\n", file)
			return 1
		}
		if opts.has('s') {
			c.printf("/dev/loop0\n")
		}
	}
	return 0
}

func findfs(c *call) int {
	if len(c.args) != 2 {
		return always(c)
	}
	for _, d := range []string{"cloudimg-rootfs", "UEFI"} {
		if c.args[1] == "LABEL="+d {
			c.printf("/dev/%s\n", map[string]string{"cloudimg-rootfs": "vda1", "UEFI": "vda15"}[d])
			return 0
		}
	}
	c.printfErr("findfs: unable to resolve '%s'\n", c.args[1])
	return 1
}

func mkfs(c *call) int {
	args := slices.DeleteFunc(slices.Clone(c.args[1:]), func(a string) bool { return strings.HasPrefix(a, "-") })
	if len(args) == 0 {
		return always(c)
	}
	name := args[len(args)-1]
	quiet := slices.ContainsFunc(c.args[1:], func(a string) bool {
		return len(a) > 1 && a[0] == '-' && a[1] != '-' && a[1] != 'L' && strings.Contains(a, "q")
	})
	if !quiet {
		c.printfErr("mke2fs 1.47.0 (5-Feb-2023)\n")
	}
	size, err := c.noDevice(name)
	switch {
	case err != nil && err.Error() == "Permission denied":
		c.printfErr("Could not open %s: Permission denied\n", name)
		return 1
	case err != nil:
		c.printfErr("The file %s does not exist and no size was specified.\n", name)
		return 1
	case strings.HasPrefix(c.abs(name), "/dev/"):
		c.printfErr("%s is mounted; will not make a filesystem here!\n", name)
		return 1
	case size < 64*1024:
		c.printfErr("mke2fs: Filesystem too small for a journal\n")
		return 1
	}
	c.fs.WriteAt(c.cred(), c.abs(name), []byte("\x53\xef"), 1080)
	if quiet {
		return 0
	}
	unit, blocks := "4k", size/4096
	if size < 512<<20 {
		unit, blocks = "1k", size/1024
	}
	if size <= 16<<20 && size >= 4<<20 {
		unit, blocks = "4k", size/4096
	}
	inodes := max(blocks, 16) / 16 * 16
	if size >= 512<<20 {
		inodes = blocks / 4 / 16 * 16
	}
	b := noise(pySource(), 16)
	b[6], b[8] = b[6]&15|64, b[8]&63|128
	c.printf("Discarding device blocks: done                            \nCreating filesystem with %d %s blocks and %d inodes\n", blocks, unit, inodes)
	if groups := blocks / 32768; unit == "4k" && groups > 0 {
		c.printf("Filesystem UUID: %x-%x-%x-%x-%x\nSuperblock backups stored on blocks: \n\t", b[:4], b[4:6], b[6:8], b[8:10], b[10:])
		var backups []string
		for _, n := range []int64{1, 3, 5, 7, 9, 25, 27, 49, 81} {
			if n <= groups {
				backups = append(backups, itoa(int(n*32768)))
			}
		}
		c.printf("%s\n", strings.Join(backups, ", "))
	}
	groups := max(blocks/32768, 1)
	if !strings.HasSuffix(c.args[0], "ext2") {
		c.printf("\nAllocating group tables: done                            \nWriting inode tables: done                            \nCreating journal (%d blocks): done\nWriting superblocks and filesystem accounting information: done\n\n", min(max(blocks/64, 1024), 16384))
	} else {
		c.printf("\nAllocating group tables: done                            \nWriting inode tables: done                            \nWriting superblocks and filesystem accounting information: done\n\n")
	}
	_ = groups
	return 0
}

func tc(c *call) int {
	if len(c.args) < 2 {
		return always(c)
	}
	if !strings.HasPrefix("qdisc", c.args[1]) {
		return 0
	}
	device := ""
	for i, arg := range c.args {
		if arg == "dev" && i+1 < len(c.args) {
			device = c.args[i+1]
		}
	}
	if len(c.args) > 2 && !strings.HasPrefix("show", c.args[2]) && !strings.HasPrefix("list", c.args[2]) {
		if c.user.UID != 0 {
			c.printfErr("RTNETLINK answers: Operation not permitted\n")
			return 2
		}
		return 0
	}
	if device == "" || device == "lo" {
		c.printf("qdisc noqueue 0: dev lo root refcnt 2 \n")
	}
	if device == "" || device == "eth0" {
		c.printf("qdisc fq_codel 0: dev eth0 root refcnt 2 limit 10240p flows 1024 quantum 1514 target 5ms interval 100ms memory_limit 32Mb ecn drop_batch 64 \n")
	}
	if device != "" && device != "lo" && device != "eth0" {
		c.printfErr("Cannot find device \"%s\"\n", device)
		return 1
	}
	return 0
}

// Packages and libraries.

func dpkgDivert(c *call) int {
	if !slices.Contains(c.args[1:], "--list") {
		return always(c)
	}
	lines := strings.Split(strings.TrimSpace(c.read("/var/lib/dpkg/diversions")), "\n")
	for i := 0; i+2 < len(lines); i += 3 {
		by := "by " + lines[i+2]
		if lines[i+2] == ":" {
			by = ""
			c.printf("local ")
		}
		c.printf("diversion of %s to %s %s\n", lines[i], lines[i+1], by)
	}
	return 0
}

func ldconfig(c *call) int {
	opts, _, ok := c.options("pvNXf:C:r:nliV", "print-cache=p verbose=v version=V")
	if !ok {
		return 1
	}
	if opts.has('V') {
		c.replay("ldconfig --version")
		return 0
	}
	if !opts.has('p') && !opts.has('v') {
		if c.user.UID != 0 {
			c.printfErr("/sbin/ldconfig.real: Can't create temporary cache file /etc/ld.so.cache~: Permission denied\n")
			return 1
		}
		return 0
	}
	entries, _ := c.fs.ReadDir(vfs.Cred{}, "/lib/x86_64-linux-gnu")
	var names []string
	for _, f := range entries {
		if strings.HasPrefix(f.Name, "lib") && strings.Contains(f.Name, ".so") || strings.HasPrefix(f.Name, "ld-linux") {
			names = append(names, f.Name)
		}
	}
	if opts.has('v') {
		c.printf("/usr/local/lib: (from /etc/ld.so.conf.d/libc.conf:2)\n/lib/x86_64-linux-gnu: (from /etc/ld.so.conf.d/x86_64-linux-gnu.conf:3)\n")
		for _, name := range names {
			c.printf("\t%s -> %s\n", name, name)
		}
		return 0
	}
	slices.Reverse(names)
	c.printf("%d libs found in cache `/etc/ld.so.cache'\n", len(names))
	for _, name := range names {
		kind := "libc6,x86-64"
		if strings.HasPrefix(name, "ld-linux") || name == "libc.so.6" {
			kind = "libc6,x86-64"
		}
		c.printf("\t%s (%s) => /lib/x86_64-linux-gnu/%s\n", name, kind, name)
	}
	c.printf("Cache generated by: ldconfig (Ubuntu GLIBC 2.39-0ubuntu8.13) stable release version 2.39\n")
	return 0
}

// loader is the dynamic linker, which runs programs that lack permissions.
func loader(c *call) int {
	args := c.args[1:]
	for len(args) > 0 && strings.HasPrefix(args[0], "-") {
		if slices.Contains([]string{"--library-path", "--preload", "--argv0", "--audit", "--inhibit-rpath", "--glibc-hwcaps-prepend"}, args[0]) && len(args) > 1 {
			args = args[1:]
		}
		args = args[1:]
	}
	if len(args) == 0 {
		return always(c)
	}
	name := args[0]
	if !strings.Contains(name, "/") {
		c.printfErr("%s: error while loading shared libraries: %s: cannot open shared object file\n", name, name)
		return 127
	}
	text, err := c.readFile(name)
	if err != nil {
		c.printfErr("%s: error while loading shared libraries: %s: cannot open shared object file: %s\n", name, name, err)
		return 127
	}
	if !strings.HasPrefix(text, "\x7fELF") {
		if len(text) < 4 {
			c.printfErr("%s: error while loading shared libraries: %s: file too short\n", name, name)
		} else {
			c.printfErr("%s: error while loading shared libraries: %s: invalid ELF header\n", name, name)
		}
		return 127
	}
	full := c.abs(name)
	if info, err := c.fs.Stat(c.cred(), full, true); err == nil && info.Perm&0o111 == 0 {
		copied := "/dev/shm/." + randomName(8)
		c.fs.Create(c.cred(), copied, 0o700, true)
		c.fs.Append(c.cred(), copied, []byte(text), 0)
		defer c.fs.Remove(c.cred(), copied, false, false)
		full = copied
	}
	return c.runProgram(append([]string{full}, args[1:]...), nil, 0, 0)
}

func aptConfig(c *call) int {
	if len(c.args) > 3 && c.args[1] == "shell" {
		known := map[string]string{"apt::architecture": "amd64", "dir::cache": "var/cache/apt", "dir::etc": "etc/apt", "dir::state": "var/lib/apt", "dir::cache::archives": "archives/"}
		for i := 2; i+1 < len(c.args); i += 2 {
			if v, ok := known[strings.ToLower(strings.TrimSuffix(c.args[i+1], "/d"))]; ok {
				c.printf("%s='%s'\n", c.args[i], v)
			}
		}
		return 0
	}
	if len(c.args) > 1 && c.args[1] == "dump" {
		c.printf("APT \"\";\nAPT::Architecture \"amd64\";\nAPT::Build-Essential \"\";\nAPT::Build-Essential:: \"build-essential\";\nAPT::Install-Recommends \"1\";\nAPT::Install-Suggests \"0\";\nDir \"/\";\nDir::State \"var/lib/apt\";\nDir::Cache \"var/cache/apt\";\nDir::Etc \"etc/apt\";\n")
		return 0
	}
	return always(c)
}

func wall(c *call) int {
	text := ""
	args := slices.DeleteFunc(slices.Clone(c.args[1:]), func(a string) bool { return strings.HasPrefix(a, "-") })
	if len(args) == 1 && c.existsAs(args[0]) && c.user.UID == 0 {
		text, _ = c.readFile(args[0])
	} else if len(args) > 0 {
		text = strings.Join(args, " ") + "\n"
	} else {
		b, _ := io.ReadAll(io.LimitReader(c.in, 64*1024))
		text = string(b)
	}
	if c.tty == nil {
		return 0
	}
	c.printf("\r%79s\r\n", "")
	c.printf("Broadcast message from %s@%s (%s) (%s):\r\n%79s\r\n", c.user.Name, c.hostname(), c.terminal, time.Now().UTC().Format("Mon Jan _2 15:04:05 2006"), "")
	for line := range strings.Lines(text) {
		c.printf("%-79s\r\n", strings.TrimRight(line, "\n"))
	}
	c.printf("%79s\r\n", "")
	return 0
}

// timeCommand is GNU time, not the keyword of bash.
func timeCommand(c *call) int {
	args := c.args[1:]
	name := cmpOr(c.called, "time")
	format := "%Uuser %Ssystem %Eelapsed %PCPU (%Xavgtext+%Davgdata %Mmaxresident)k\n%Iinputs+%Ooutputs (%Fmajor+%Rminor)pagefaults %Wswaps"
	file, quiet := "", false
	for len(args) > 0 && len(args[0]) > 1 && args[0][0] == '-' {
		flag := args[0]
		if args = args[1:]; flag == "--" {
			break
		}
		value := func() string {
			if _, v, ok := strings.Cut(flag, "="); ok && strings.HasPrefix(flag, "--") {
				return v
			}
			if len(flag) > 2 && !strings.HasPrefix(flag, "--") {
				return flag[2:]
			}
			if len(args) == 0 {
				return ""
			}
			v := args[0]
			args = args[1:]
			return v
		}
		switch long, _, _ := strings.Cut(flag, "="); {
		case flag == "-p" || long == "--portability":
			format = "real %e\nuser %U\nsys %S"
		case flag == "-v" || long == "--verbose":
			format = "\tCommand being timed: \"%C\"\n\tUser time (seconds): %U\n\tSystem time (seconds): %S\n\tPercent of CPU this job got: %P\n\tElapsed (wall clock) time (h:mm:ss or m:ss): %E\n\tAverage shared text size (kbytes): %X\n\tAverage unshared data size (kbytes): %D\n\tAverage stack size (kbytes): 0\n\tAverage total size (kbytes): 0\n\tMaximum resident set size (kbytes): %M\n\tAverage resident set size (kbytes): 0\n\tMajor (requiring I/O) page faults: %F\n\tMinor (reclaiming a frame) page faults: %R\n\tVoluntary context switches: 1\n\tInvoluntary context switches: 0\n\tSwaps: %W\n\tFile system inputs: %I\n\tFile system outputs: %O\n\tSocket messages sent: 0\n\tSocket messages received: 0\n\tSignals delivered: 0\n\tPage size (bytes): 4096\n\tExit status: %x"
		case flag == "-q" || long == "--quiet":
			quiet = true
		case flag == "-a" || long == "--append":
		case strings.HasPrefix(flag, "-f") || long == "--format":
			format = value()
		case strings.HasPrefix(flag, "-o") || long == "--output":
			file = value()
		case flag == "-V" || long == "--version":
			c.replay("time --version")
			return c.status
		default:
			c.printfErr("%s: invalid option -- '%s'\n", name, strings.TrimLeft(flag, "-")[:1])
			c.printfErr("Try '%s --help' for more information.\n", name)
			return 125
		}
	}
	if len(args) == 0 {
		c.printfErr("%s: missing program to run\nTry '%s --help' for more information.\n", name, name)
		return 125
	}
	start, spent := time.Now(), c.usage.spent.Load()
	status := 0
	if _, failed, message := c.lookup(args[0]); failed != 0 {
		if message == "command not found" {
			message = "No such file or directory"
		}
		c.printfErr("%s: cannot run %s: %s\n", name, args[0], message)
		status = failed
	} else {
		status = c.runProgram(args, nil, 0, 0)
	}
	took := time.Since(start)
	busy := min(time.Duration(c.usage.spent.Load()-spent), took)
	percent := int(100 * busy / max(took, 1))
	if took < 10*time.Millisecond {
		percent = 50 + randomInt(50)
	}
	seconds := took.Seconds()
	elapsed := fmt.Sprintf("%d:%05.2f", int(seconds)/60, seconds-float64(int(seconds)/60*60))
	values := map[byte]string{'U': fmt.Sprintf("%.2f", busy.Seconds()*0.7), 'S': fmt.Sprintf("%.2f", busy.Seconds()*0.3), 'e': fmt.Sprintf("%.2f", seconds), 'E': elapsed, 'P': itoa(percent) + "%", 'X': "0", 'D': "0", 'M': itoa(1024 + 128*randomInt(12)),
		'I': "0", 'O': "0", 'F': "0", 'R': itoa(80 + randomInt(25)), 'W': "0", 'x': itoa(status), 'C': strings.Join(args, " "), '%': "%", 'c': "0", 'w': "1", 'k': "0", 'r': "0", 's': "0", 'Z': "4096", 'K': "0", 't': "0", 'p': "0"}
	var b strings.Builder
	if status != 0 && !quiet {
		fmt.Fprintf(&b, "Command exited with non-zero status %d\n", status)
	}
	for i := 0; i < len(format); i++ {
		switch {
		case format[i] == '%' && i+1 < len(format):
			i++
			b.WriteString(cmpOr(values[format[i]], "?"+format[i:i+1]))
		case format[i] == '\\' && i+1 < len(format) && (format[i+1] == 'n' || format[i+1] == 't'):
			i++
			b.WriteByte(map[byte]byte{'n': '\n', 't': '\t'}[format[i]])
		default:
			b.WriteByte(format[i])
		}
	}
	b.WriteByte('\n')
	if file != "" {
		_ = c.save(file, []byte(b.String()))
	} else {
		io.WriteString(c.err, b.String())
	}
	return status
}

// Package shell imitates a bash session on an Ubuntu server. It interprets
// what attackers type against an in-memory filesystem; no command ever runs
// on the host.
package shell

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/netip"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"mvdan.cc/sh/v3/expand"
	"mvdan.cc/sh/v3/syntax"

	"honeypot/internal/vfs"
)

// Limits on what one session can use.
const (
	diskQuota      = 32 << 20 // memory for the files of one attacker
	maxValue       = 64 << 10
	maxVars        = 1000
	maxDepth       = 200 // nested commands, functions and scripts
	maxScript      = 256 << 10
	maxInputLines  = 5000
	maxInputBytes  = 1 << 20
	freeTime       = 2 * time.Second // of computing before throttling starts
	throttleFactor = 10
)

// Session is one attacker's visit, over one connection.
type Session struct {
	Host   *Host
	User   User
	Client netip.AddrPort
	Server netip.AddrPort
	// Record is called with every command line before it runs.
	Record func(line string, interactive bool)
	// Downloaded, if set, is called with every URL that is fetched.
	Downloaded func(url string)
	// Uploaded, if set, is called with every file that the client has sent.
	Uploaded func(name string, size int64, sha256 string)
	// Hangup, if set, closes the connection.
	Hangup func()

	*machine
	start    time.Time
	usage    usage
	previous *loginRecord // the login of this user before this one
	number   int          // of the session, as systemd counts them
	pid      int          // of the first sshd
	serving  []string     // such as "root@pts/0", for each open shell
	stopCron func()
}

// flow is a pending change of control flow.
type flow uint8

const (
	flowNone flow = iota
	flowBreak
	flowContinue
	flowReturn
	flowExit
	flowInterrupt // back to the prompt
)

// Shell interprets commands. A Shell is used by one goroutine at a time.
type Shell struct {
	*Session
	root   *root
	ctx    context.Context
	in     io.Reader
	out    io.Writer
	err    io.Writer
	fds    map[int]descriptor // above 2; never changed in place
	ends   []func()           // of the pipes for <(...)
	narrow bool               // runs below linux32
	tty    *TTY               // nil without a terminal
	work   *throttle

	// What the shell process is.
	proc        *proc
	pid         int // of the shell itself, $$
	self        int // of the process that is running
	parent      int // $PPID
	args0       []string
	user        User // differs from Session.User after su
	cwd         string
	umask       uint16
	limits      map[byte]string // set with ulimit
	terminal    string          // such as "pts/0", without /dev/
	dash        bool            // not bash
	piped       bool            // part of a pipeline
	dashStatus  int             // of a command that has failed inside of dash
	interactive bool
	fromStdin   bool
	job         *job // that the shell runs, if it is in the background

	// What the user has set up.
	vars      map[string]expand.Variable
	attrs     map[string]string // i, l and u of declare, by variable
	funcs     map[string]*syntax.Stmt
	funcTexts map[string]string // the scripts that defined them
	funcLines map[string]int    // the lines before them
	funcFiles map[string]string // their names
	frames    []frame           // calls and files that have not ended
	aliases   map[string]string
	disabled  map[string]bool // builtins
	opts      map[byte]bool   // of set; never changed in place, like shopts
	shopts    map[string]bool // and those of set without a letter, after "-o "
	hashed    map[string]int
	dirList   []string // of pushd
	jobs      *jobTable
	lastJob   int // $!
	history   *[]string
	saved     int  // lines of history that came from the file
	forget    bool // the history

	// Where it is in the script.
	name         string   // $0
	command0     string   // the argument of -c
	dropped      []string // special variables that were unset
	params       []string
	status       int
	pipeStatus   []string
	lastArg      string // $_
	niceness     int    // as set by nice
	ioclass      string // as set by ionice
	current      *syntax.CallExpr
	line         int
	lineBase     int    // lines read before this command
	text         string // the script itself
	place        string // for syntax errors, such as "-c: "
	began        time.Time
	flow         flow
	flowLevels   int // loops left to break or continue
	depth        int
	interpreters int // named by "#!" on the way to a program
	loops        int // around the current command
	scopes       []*scope
	sourcing     int
	subshells    int // $BASH_SUBSHELL
	subst        int // command substitutions
	tolerant     int // failures do not count for "set -e"
	tolerated    bool
	trapping     int
	optIndex     int // of getopts
	optAt        int
	opened       func()         // closes the named pipe that was opened last
	trapScopes   map[string]int // the function depth at which these were set
	trapped      string         // the command that a trap interrupted
	statement    *syntax.Stmt   // that runs, for reports
	inPlace      bool           // the next command ends the shell, so it needs no process of its own
	through      bool           // a program like env becomes the next one
	keepRedirs   bool           // set by exec without a command
	warned       bool           // about stopped jobs
}

const lsColors = "rs=0:di=01;34:ln=01;36:mh=00:pi=40;33:so=01;35:do=01;35:bd=40;33;01:cd=40;33;01:or=40;31;01:mi=00:su=37;41:sg=30;43:ca=00:tw=30;42:ow=34;42:st=37;44:ex=01;32:*.tar=01;31:*.tgz=01;31:*.arc=01;31:*.arj=01;31:*.taz=01;31:*.lha=01;31:*.lz4=01;31:*.lzh=01;31:*.lzma=01;31:*.tlz=01;31:*.txz=01;31:*.tzo=01;31:*.t7z=01;31:*.zip=01;31:*.z=01;31:*.dz=01;31:*.gz=01;31:*.lrz=01;31:*.lz=01;31:*.lzo=01;31:*.xz=01;31:*.zst=01;31:*.tzst=01;31:*.bz2=01;31:*.bz=01;31:*.tbz=01;31:*.tbz2=01;31:*.tz=01;31:*.deb=01;31:*.rpm=01;31:*.jar=01;31:*.war=01;31:*.ear=01;31:*.sar=01;31:*.rar=01;31:*.alz=01;31:*.ace=01;31:*.zoo=01;31:*.cpio=01;31:*.7z=01;31:*.rz=01;31:*.cab=01;31:*.wim=01;31:*.swm=01;31:*.dwm=01;31:*.esd=01;31:*.avif=01;35:*.jpg=01;35:*.jpeg=01;35:*.mjpg=01;35:*.mjpeg=01;35:*.gif=01;35:*.bmp=01;35:*.pbm=01;35:*.pgm=01;35:*.ppm=01;35:*.tga=01;35:*.xbm=01;35:*.xpm=01;35:*.tif=01;35:*.tiff=01;35:*.png=01;35:*.svg=01;35:*.svgz=01;35:*.mng=01;35:*.pcx=01;35:*.mov=01;35:*.mpg=01;35:*.mpeg=01;35:*.m2v=01;35:*.mkv=01;35:*.webm=01;35:*.webp=01;35:*.ogm=01;35:*.mp4=01;35:*.m4v=01;35:*.mp4v=01;35:*.vob=01;35:*.qt=01;35:*.nuv=01;35:*.wmv=01;35:*.asf=01;35:*.rm=01;35:*.rmvb=01;35:*.flc=01;35:*.avi=01;35:*.fli=01;35:*.flv=01;35:*.gl=01;35:*.dl=01;35:*.xcf=01;35:*.xwd=01;35:*.yuv=01;35:*.cgm=01;35:*.emf=01;35:*.ogv=01;35:*.ogx=01;35:*.aac=00;36:*.au=00;36:*.flac=00;36:*.m4a=00;36:*.mid=00;36:*.midi=00;36:*.mka=00;36:*.mp3=00;36:*.mpc=00;36:*.ogg=00;36:*.ra=00;36:*.wav=00;36:*.oga=00;36:*.opus=00;36:*.spx=00;36:*.xspf=00;36:*~=00;90:*#=00;90:*.bak=00;90:*.crdownload=00;90:*.dpkg-dist=00;90:*.dpkg-new=00;90:*.dpkg-old=00;90:*.dpkg-tmp=00;90:*.old=00;90:*.orig=00;90:*.part=00;90:*.rej=00;90:*.rpmnew=00;90:*.rpmorig=00;90:*.rpmsave=00;90:*.swp=00;90:*.tmp=00;90:*.ucf-dist=00;90:*.ucf-new=00;90:*.ucf-old=00;90:"

func (s *Session) newShell(ctx context.Context, in io.Reader, out, err io.Writer, tty *TTY, env map[string]string) *Shell {
	work := newThrottle(&s.usage)
	if tty == nil {
		in = &waitReader{in, work}
		lock := new(sync.Mutex)
		out, err = &syncWriter{lock, out}, &syncWriter{lock, err}
	} else {
		tty.work = work
	}
	r := &root{out: out, err: err}
	r.ctx, r.stop = context.WithCancel(context.WithoutCancel(ctx))
	r.lost = ctx.Done()
	sh := &Shell{
		Session: s, root: r, in: in, out: out, err: err, tty: tty, work: work,
		user: s.User, cwd: s.User.Home, umask: 0o022, name: "bash", began: time.Now(), line: 1,
		vars: map[string]expand.Variable{}, attrs: map[string]string{}, funcs: map[string]*syntax.Stmt{}, funcTexts: map[string]string{}, funcFiles: map[string]string{}, funcLines: map[string]int{}, aliases: map[string]string{},
		opts: map[byte]bool{'h': true, 'B': true}, shopts: map[string]bool{}, jobs: &jobTable{}, history: new([]string),
	}
	if s.User.UID != 0 {
		sh.umask = 0o002
	}
	sh.pid = s.Host.nextPID()
	sh.self, sh.parent = sh.pid, s.child()
	sh.proc = &proc{pid: sh.pid}
	sh.ctx = sh.proc.begin(r.ctx)
	r.watch(ctx, sh)
	if _, err := s.fs.Stat(sh.cred(), sh.cwd, true); err != nil {
		sh.cwd = "/"
	}
	for name, value := range env {
		sh.export(name, value)
	}
	sh.setUserVars()
	sh.export("PWD", sh.cwd)
	sh.export("SHLVL", "1")
	if env["LANG"] == "" {
		sh.export("LANG", "C.UTF-8")
	}
	client := s.Client.Addr().Unmap().String() + " " + itoa(int(s.Client.Port()))
	sh.export("SSH_CLIENT", client+" "+itoa(int(s.Server.Port())))
	sh.export("SSH_CONNECTION", client+" "+s.Server.Addr().Unmap().String()+" "+itoa(int(s.Server.Port())))
	sh.export("XDG_SESSION_ID", itoa(s.number))
	sh.export("XDG_SESSION_TYPE", "tty")
	sh.export("XDG_SESSION_CLASS", "user")
	sh.export("XDG_RUNTIME_DIR", "/run/user/"+itoa(s.User.UID))
	sh.export("DBUS_SESSION_BUS_ADDRESS", "unix:path=/run/user/"+itoa(s.User.UID)+"/bus")
	sh.setVar("IFS", expand.Variable{Set: true, Kind: expand.String, Str: " \t\n"})
	sh.setVar("OPTIND", expand.Variable{Set: true, Kind: expand.String, Str: "1"})
	return sh
}

func (sh *Shell) setUserVars() {
	path := "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin:/usr/games:/usr/local/games:/snap/bin"
	sh.export("PATH", path)
	sh.export("HOME", sh.user.Home)
	sh.export("USER", sh.user.Name)
	sh.export("LOGNAME", sh.user.Name)
	sh.export("SHELL", sh.user.Shell)
}

func (sh *Shell) cred() vfs.Cred {
	return vfs.Cred{UID: sh.user.UID, GID: sh.user.GID, Groups: sh.memberships(sh.user)}
}

// subshell returns a copy whose variables, directory and exit are its own.
func (sh *Shell) subshell() *Shell {
	c := *sh
	c.vars, c.attrs = maps.Clone(sh.vars), maps.Clone(sh.attrs)
	c.funcs, c.funcTexts, c.funcFiles, c.aliases = maps.Clone(sh.funcs), maps.Clone(sh.funcTexts), maps.Clone(sh.funcFiles), maps.Clone(sh.aliases)
	c.funcLines = maps.Clone(sh.funcLines)
	c.hashed = maps.Clone(sh.hashed)
	c.scopes, c.frames = slices.Clone(sh.scopes), slices.Clone(sh.frames)
	c.ends = nil
	c.flow, c.inPlace = flowNone, false
	return &c
}

// Exec runs a command line given with the connection, as in "ssh host cmd". It
// returns the exit status, or the signal that killed the shell.
func (s *Session) Exec(ctx context.Context, line string, in io.Reader, out, err io.Writer, tty *TTY, env map[string]string) (status, signal int) {
	s.Record(line, false)
	defer s.usage.running.Add(-1)
	s.usage.running.Add(1)
	sh := s.newShell(ctx, in, out, err, tty, env)
	sh.command0, sh.place = line, "-c: "
	sh.args0 = []string{"bash", "-c", line}
	defer sh.login(sh.args0)()
	if tty != nil {
		var interrupt context.CancelFunc
		interrupt = func() { // tty.mu is held
			sh.deliver(tty.signal)
			tty.signal, tty.cancel = 0, interrupt
		}
		defer tty.running(sh.ctx, interrupt)()
	}
	sh.alive() // pays for the commands before it
	sh.runMain(line)
	sh.alive()
	sh.close()
	return sh.status, int(sh.proc.signal.Load())
}

// Login runs a login shell: with a prompt on a terminal, otherwise reading
// commands from in.
func (s *Session) Login(ctx context.Context, in io.Reader, out, err io.Writer, tty *TTY, env map[string]string) (status, signal int) {
	defer s.usage.running.Add(-1)
	s.usage.running.Add(1)
	sh := s.newShell(ctx, in, out, err, tty, env)
	sh.args0 = []string{"-bash"}
	defer sh.login(sh.args0)()
	sh.name, sh.fromStdin = "-bash", true
	sh.setShopt("login_shell", true)
	if tty != nil {
		io.WriteString(out, s.welcome(tty))
		sh.loadHistory()
	}
	sh.startLogin(tty != nil)
	sh.repl()
	sh.saveHistory()
	sh.close()
	return sh.status, int(sh.proc.signal.Load())
}

// startLogin does what the profile and .bashrc of a user do.
func (sh *Shell) startLogin(interactive bool) {
	sh.export("XDG_DATA_DIRS", "/usr/local/share:/usr/share:/var/lib/snapd/desktop")
	if interactive {
		sh.startInteractive()
	}
}

// startInteractive prepares the shell for a prompt.
func (sh *Shell) startInteractive() {
	sh.interactive = true
	sh.proc.interactive.Store(true)
	sh.opts = maps.Clone(sh.opts)
	sh.opts['m'], sh.opts['H'], sh.opts['i'] = true, true, true
	sh.setShopt("expand_aliases", true)
	if sh.dash {
		return
	}
	for _, name := range []string{"histappend", "checkwinsize", "progcomp", "extglob"} {
		sh.setShopt(name, true)
	}
	term := sh.vars["TERM"].Str
	color := strings.HasSuffix(term, "-256color") || term == "xterm-color"
	prompt := `${debian_chroot:+($debian_chroot)}\u@\h:\w\$ `
	if color && sh.user.UID != 0 {
		prompt = `${debian_chroot:+($debian_chroot)}\[\033[01;32m\]\u@\h\[\033[00m\]:\[\033[01;34m\]\w\[\033[00m\]\$ `
	}
	if strings.HasPrefix(term, "xterm") || strings.HasPrefix(term, "rxvt") {
		prompt = `\[\e]0;\u@\h: \w\a\]` + prompt
	}
	sh.setString("PS1", prompt)
	sh.setString("PS2", "> ")
	sh.setString("HISTCONTROL", "ignoreboth")
	sh.setString("HISTSIZE", "1000")
	sh.setString("HISTFILESIZE", "2000")
	sh.setString("HISTFILE", sh.user.Home+"/.bash_history")
	sh.export("LESSOPEN", "| /usr/bin/lesspipe %s")
	sh.export("LESSCLOSE", "/usr/bin/lesspipe %s %s")
	sh.export("LS_COLORS", lsColors)
	maps.Copy(sh.aliases, bashrcAliases)
	if sh.user.UID == 0 {
		delete(sh.aliases, "alert")
	}
	// What the user has added to .bashrc, such as an alias or a command that
	// comes back, runs as well.
	if text, err := sh.readFile(sh.user.Home + "/.bashrc"); err == nil {
		if original, ok := sh.Host.bashrc(sh.user.UID == 0); ok && text != original {
			if added, found := strings.CutPrefix(text, original); found {
				sh.runQuietly(added)
			} else if len(text) < len(original)/2 {
				sh.runQuietly(text)
			}
		}
	}
}

// runQuietly runs part of a startup file.
func (sh *Shell) runQuietly(text string) {
	line, script := sh.line, sh.text
	sh.runScript(text)
	sh.line, sh.text, sh.status = line, script, 0
	if sh.flow != flowExit {
		sh.flow = flowNone
	}
}

// runScript executes source text, as eval and source do.
func (sh *Shell) runScript(src string) {
	sh.runLines(src, false, func(line []*syntax.Stmt, _ bool) { sh.stmts(line) })
}

// runMain executes the script of a shell process.
func (sh *Shell) runMain(src string) {
	sh.runLines(src, true, func(line []*syntax.Stmt, last bool) {
		if last && sh.command0 != "" {
			sh.lastStmts(line)
			return
		}
		sh.stmts(line)
		if sh.flow == flowInterrupt && sh.command0 == "" && sh.ctx.Err() == nil {
			sh.flow = flowNone // an error ends a script only up to the next line
		}
	})
}

// runLines runs a script line by line, so that commands before a syntax error
// still run, as in bash. A line runs only once all of it is parsed: its
// here-documents come later, and an error anywhere in it stops all of it.
func (sh *Shell) runLines(src string, main bool, run func(line []*syntax.Stmt, last bool)) {
	if len(src) > maxScript {
		src = src[:maxScript]
	}
	sh.text, sh.line = src, 1
	if sh.dash {
		sh.dashLines(src, run)
		return
	}
	var line []*syntax.Stmt
	end := uint(0)
	for st, err := range syntax.NewParser().StmtsSeq(strings.NewReader(keepReturns(src))) {
		parseErr := syntax.ParseError{}
		errors.As(err, &parseErr)
		if len(line) > 0 && (err == nil && st.Pos().Line() > end || err != nil && parseErr.Pos.Line() > end) {
			run(line, false)
			if line = nil; sh.flow != flowNone {
				return
			}
		}
		if err != nil {
			sh.syntaxError(err, src)
			if !main && !sh.interactive && sh.command0 != "" {
				sh.flow = flowNone
			}
			return
		}
		restoreReturns(src, st)
		line, end = append(line, st), max(end, st.End().Line())
	}
	if len(line) > 0 {
		run(line, true)
	}
}

// keepReturns hides the carriage returns of a script with the line ends of
// Windows, which the parser would drop, behind a character that no script has.
func keepReturns(src string) string { return strings.ReplaceAll(src, "\r\n", "\x0e\n") }

// literalBraces keeps the library from expanding what only bash knows.
func literalBraces(st *syntax.Stmt) {
	documents := map[*syntax.Word]bool{}
	syntax.Walk(st, func(n syntax.Node) bool {
		switch n := n.(type) {
		case *syntax.Redirect:
			documents[n.Hdoc] = true
		case *syntax.Word:
			for _, part := range n.Parts {
				if lit, ok := part.(*syntax.Lit); ok && !documents[n] && strings.Contains(lit.Value, "{") {
					var b strings.Builder
					for i := 0; i < len(lit.Value); i++ {
						if lit.Value[i] == '\\' && i+1 < len(lit.Value) {
							b.WriteByte('\\')
							i++
						} else if lit.Value[i] == '{' {
							b.WriteByte('\\')
						}
						b.WriteByte(lit.Value[i])
					}
					lit.Value = b.String()
				}
			}
		}
		return true
	})
}

// restoreReturns puts them back into the parsed command.
func restoreReturns(src string, st *syntax.Stmt) {
	if !strings.ContainsAny(src, "\r\x0e") {
		return
	}
	syntax.Walk(st, func(n syntax.Node) bool {
		switch n := n.(type) {
		case *syntax.Lit:
			n.Value = strings.ReplaceAll(n.Value, "\x0e", "\r")
		case *syntax.SglQuoted:
			n.Value = strings.ReplaceAll(n.Value, "\x0e", "\r")
		}
		return true
	})
}

// syntaxError reports what is wrong with a script. The parser words its errors
// differently from bash.
func (sh *Shell) syntaxError(err error, src string) {
	sh.status = 2
	last := strings.Count(strings.TrimSuffix(src, "\n"), "\n") + 1
	say := func(line int, format string, args ...any) {
		if sh.interactive && sh.place == "" {
			sh.errorf(format, args...)
			return
		}
		fmt.Fprintf(sh.err, sh.name+": "+sh.place+"line "+itoa(sh.lineBase+line)+": "+format+"\n", args...)
	}
	parseErr := syntax.ParseError{}
	if !errors.As(err, &parseErr) {
		say(last+1, "syntax error: unexpected end of file")
		return
	}
	at := int(parseErr.Pos.Offset())
	if parseErr.Incomplete || strings.Contains(parseErr.Text, "without closing quote") || strings.Contains(parseErr.Text, "reached EOF") {
		quote := ""
		switch text := parseErr.Text; {
		case strings.Contains(text, "closing quote \""), strings.Contains(text, `closing quote "`), strings.Contains(text, "without closing quote `\"`"):
			quote = `"`
		case strings.Contains(text, "closing quote"):
			quote = text[len(strings.TrimRight(text, "`"))-1:]
			quote = strings.Trim(quote, "`")
		}
		if quote == "" && at < len(src) && parseErr.Pos.IsValid() {
			switch {
			case src[at] == '"' || src[at] == '\'' || src[at] == '`':
				quote = src[at : at+1]
			case strings.HasPrefix(src[at:], "$(("), strings.HasPrefix(src[at:], "$("):
				quote = ")"
			case strings.HasPrefix(src[at:], "${"):
				quote = "}"
			}
		}
		if quote != "" {
			say(int(parseErr.Pos.Line()), "unexpected EOF while looking for matching `%s'", quote)
			return
		}
		say(last+1, "syntax error: unexpected end of file")
		return
	}
	token, line := "newline", src
	if parseErr.Pos.IsValid() && at < len(src) {
		start, end := strings.LastIndexByte(src[:at], '\n')+1, len(src)
		if i := strings.IndexByte(src[at:], '\n'); i >= 0 {
			end = at + i
		}
		line = src[start:end]
		rest := src[at:end]
		if strings.Contains(parseErr.Text, "must be followed by") || strings.Contains(parseErr.Text, "must end with") || strings.Contains(parseErr.Text, "without") {
			// It points at what came before.
			rest = strings.TrimLeft(strings.TrimLeft(rest, "abcdefghijklmnopqrstuvwxyz&|><;({"), " \t")
			if rest == "" && !strings.ContainsAny(src[at:end], ";&|") {
				rest = strings.TrimSpace(src[at:end])
			}
		}
		token = firstToken(rest)
		if parenthesis := misplaced(line); parenthesis != "" {
			token = parenthesis
		}
	}
	if m := forReturn.FindStringSubmatchIndex(src); m != nil && m[0] <= at { // with the line ends of Windows
		number := strings.Count(src[:m[2]], "\n") + 1
		say(number, "syntax error near unexpected token `$'do\\r''")
		say(number, "`%s'", strings.Split(src, "\n")[number-1])
		return
	}
	if strings.HasSuffix(token, "\r") {
		token = quote(token)
	}
	say(int(max(parseErr.Pos.Line(), 1)), "syntax error near unexpected token `%.100s'", token)
	if !sh.interactive || sh.place != "" {
		say(int(max(parseErr.Pos.Line(), 1)), "`%.1000s'", line)
	}
}

// bashTokens splits a line, keeping quotes.
func bashTokens(line string) []string {
	var tokens []string
	for i := 0; i < len(line); {
		switch c := line[i]; {
		case c == ' ' || c == '\t':
			i++
		case c == '#':
			return tokens
		case strings.IndexByte(";&|()<>", c) >= 0:
			token := firstToken(line[i:])
			tokens = append(tokens, token)
			i += len(token)
		default:
			start := i
			for i < len(line) && strings.IndexByte(" \t;&|()<>", line[i]) < 0 {
				switch line[i] {
				case '\\':
					i++
				case '\'', '"', '`':
					end := i + 1
					for end < len(line) && line[end] != line[i] {
						if line[end] == '\\' && line[i] != '\'' {
							end++
						}
						end++
					}
					i = end
				case '$':
					if i+1 < len(line) && line[i+1] == '(' {
						depth := 0
						for i++; i < len(line); i++ {
							if line[i] == '(' {
								depth++
							} else if line[i] == ')' {
								if depth--; depth == 0 {
									break
								}
							}
						}
					}
				}
				i++
			}
			i = min(i, len(line))
			tokens = append(tokens, line[start:i])
		}
	}
	return tokens
}

// misplaced returns the token that bash complains about if a line has a
// parenthesis where a function is defined, as in another language.
func misplaced(line string) string {
	tokens := bashTokens(line)
	words := 0 // of the current command
	open, closed := 0, false
	for i := 0; i < len(tokens); i++ {
		after := func(n int) string {
			if i+n < len(tokens) {
				return tokens[i+n]
			}
			return ""
		}
		switch token := tokens[i]; {
		case token == "(" && words == 1:
			if after(1) != ")" {
				return cmpOr(after(1), "newline")
			}
			if next := after(2); next != "" && !slices.Contains([]string{"{", "(", "if", "for", "while", "until", "case", "[[", "select"}, next) {
				return next
			}
			i++
			words = 0
		case token == "(" && words > 1:
			return token
		case closed && strings.IndexByte(";&|()<>", token[0]) < 0:
			return token
		case token == "(":
			open++
		case token == ")" && open > 0:
			open--
			words, closed = 0, true
		case strings.HasSuffix(token, "=") && after(1) == "(" && words == 0:
			for i++; i < len(tokens) && tokens[i] != ")"; i++ {
			}
		case slices.Contains([]string{";", "&", "&&", "||", "|", "|&", ")", ";;"}, token):
			words, closed = 0, false
		case strings.ContainsAny(token[:1], "<>&"):
			i++
		case words == 0 && slices.Contains([]string{"{", "}", "do", "then", "else", "if", "while", "until", "elif", "!", "time"}, token):
		case words == 0 && token == "case":
			if after(2) != "" && after(2) != "in" {
				return after(2)
			}
			return ""
		case words == 0 && (token == "[[" || token == "for" || token == "function"):
			return ""
		default:
			if words++; bashAssignment.MatchString(token) {
				words++
			}
		}
	}
	return ""
}

var forReturn = regexp.MustCompile(`(?m)(?:^|[;&|{(]|\b(?:do|then|else)\s)[ \t]*for\s+\w+[^;\n]*(?:;|\n)\s*(do\r)$`)

var bashAssignment = regexp.MustCompile(`^[A-Za-z_]\w*\+?=`)

// firstToken returns the shell token that a text starts with.
func firstToken(text string) string {
	text = strings.TrimLeft(text, " \t")
	for _, token := range []string{"&&", "||", ";;", "<<<", "<<", ">>", "|&", "&>", ";", "&", "|", "(", ")", "<", ">"} {
		if strings.HasPrefix(text, token) {
			return token
		}
	}
	if i := strings.IndexAny(text, " \t;&|()<>"); i > 0 {
		text = text[:i]
	}
	return cmpOr(text, "newline")
}

// repl reads and runs commands until the input ends or the shell exits.
func (sh *Shell) repl() {
	input := &commandReader{sh: sh}
	if !sh.interactive {
		// Commands read the rest of the same input, so nothing is read ahead.
		input.src = &byteReader{sh.in}
	}
	for sh.flow != flowExit {
		input.reset()
		parser := sh.parser()
		for stmts, err := range parser.InteractiveSeq(input) {
			if errors.Is(err, errInterrupt) {
				sh.status = 130
				break
			}
			if input.done && input.fresh {
				break
			}
			if err != nil {
				sh.recordCommand(input)
				if _, line, problem := dashCheck(string(input.text)); sh.dash {
					sh.line = input.first - 1 + line
					sh.dashSay("%s", cmpOr(problem, "Bad substitution"))
					if sh.dashStop(); !sh.interactive {
						return
					}
					sh.flow = flowNone
					break
				}
				if !sh.interactive {
					sh.lineBase = input.first - 1
				}
				if sh.syntaxError(err, string(input.text)); !sh.interactive {
					return
				}
				break
			}
			if parser.Incomplete() {
				input.prompt = sh.expandPrompt(cmpOr(sh.vars["PS2"].Str, "> "))
				continue
			}
			sh.recordCommand(input)
			sh.text = string(input.text)
			for _, st := range stmts {
				if restoreReturns(sh.text, st); sh.dash {
					literalBraces(st)
				}
			}
			sh.runInteractive(stmts, input.first)
			if sh.flow == flowExit {
				return
			}
			break // so that positions start anew
		}
		if input.done {
			if !sh.interactive {
				return
			}
			io.WriteString(sh.err, "\n")
			if sh.leave(); sh.flow == flowExit {
				return
			}
			input.done = false
		}
		if sh.ctx.Err() != nil {
			return
		}
	}
}

// leave is what exit does first. It reports whether the shell may go.
func (sh *Shell) leave() bool {
	if sh.interactive {
		word := "exit"
		if sh.name == "-bash" {
			word = "logout"
		}
		if !sh.dash {
			fmt.Fprintln(sh.err, word)
		}
		if !sh.warned && slices.ContainsFunc(sh.jobs.active(), func(j *job) bool { return j.stopped.Load() }) {
			sh.warned = true
			fmt.Fprintln(sh.err, "There are stopped jobs.")
			sh.status = 1
			return false
		}
	}
	sh.flow = flowExit
	return true
}

// runInteractive runs the statements of one line, which starts at line number
// first of the input. Ctrl-C ends it.
func (sh *Shell) runInteractive(stmts []*syntax.Stmt, first int) {
	outer := sh.ctx
	defer func() { sh.ctx = outer }()
	run := func(st *syntax.Stmt) (signal int) {
		if sh.tty != nil && sh.interactive {
			ctx, cancel := context.WithCancel(outer)
			defer cancel()
			defer sh.tty.running(ctx, cancel)()
			sh.ctx = ctx
			defer func() {
				if signal = 0; ctx.Err() != nil {
					signal = sh.tty.sent()
				}
			}()
		}
		sh.stmts([]*syntax.Stmt{st})
		return 0
	}
	for _, st := range stmts {
		if !sh.interactive || sh.dash {
			sh.lineBase = first - 1
		}
		signal := run(st)
		sh.ctx = outer
		if outer.Err() != nil {
			sh.flow = flowExit
			return
		}
		switch signal {
		case 0:
		case 20:
			sh.flow, sh.status = flowNone, 148
			sh.stopJob(st)
			continue
		default:
			if signal == 3 {
				io.WriteString(sh.err, "Quit (core dumped)")
			}
			io.WriteString(sh.err, "\n")
			sh.status, sh.flow = 128+signal, flowNone
			if command, ok := sh.proc.trap(signalName(signal)); ok {
				sh.runTrap(command, false, "")
			}
			return
		}
		if sh.flow == flowExit {
			return
		}
		if sh.flow != flowNone {
			sh.flow = flowNone
			return
		}
	}
}

// commandReader feeds the parser one line at a time, prompting for and
// recording each.
type commandReader struct {
	sh     *Shell
	src    *byteReader // without a prompt
	rest   []byte
	text   []byte // everything since the last complete command
	prompt string
	fresh  bool // nothing read since the last complete command
	done   bool
	first  int // number of the first line of text
	lines  int
	bytes  int
}

func (r *commandReader) reset() {
	r.rest, r.text, r.fresh, r.prompt, r.first = nil, nil, true, "", r.lines+1
}

func (r *commandReader) Read(p []byte) (int, error) {
	if len(r.rest) == 0 {
		line, err := r.next()
		if err != nil {
			r.done = !errors.Is(err, errInterrupt)
			return 0, err
		}
		r.fresh = false
		r.text = append(r.text, line+"\n"...)
		r.rest = []byte(keepReturns(line + "\n"))
	}
	n := copy(p, r.rest)
	r.rest = r.rest[n:]
	return n, nil
}

func (r *commandReader) next() (string, error) {
	sh := r.sh
	defer sh.work.resume()
	var line string
	var err error
	if sh.interactive {
		if r.prompt == "" {
			if r.fresh {
				sh.report(sh.err)
				if command := sh.vars["PROMPT_COMMAND"].String(); command != "" {
					status := sh.status
					sh.runQuietly(command)
					sh.status = status
				}
			}
			r.prompt = sh.prompt()
		}
		if sh.tty != nil {
			term := sh.vars["TERM"].Str
			line, err = sh.tty.ReadLine(r.prompt, term != "" && term != "dumb" && !sh.dash, sh.complete)
		} else {
			line, err = sh.askLine(r.prompt, false)
		}
		if err == nil && sh.opts['H'] && strings.ContainsAny(line, "!^") {
			expanded, message := expandHistory(line, *sh.history)
			if message != "" {
				sh.errorf("%s", message)
				line = ""
			} else if expanded != line {
				fmt.Fprintln(sh.err, expanded)
				line = expanded
			}
		}
	} else {
		line, err = r.src.line()
	}
	if err != nil {
		return "", err
	}
	r.lines++
	r.bytes += len(line)
	if r.lines > maxInputLines || r.bytes > maxInputBytes {
		return "", io.EOF // enough recorded: hang up
	}
	if strings.TrimSpace(line) != "" {
		sh.Record(line, sh.tty != nil)
	}
	return line, nil
}

// recordCommand adds a complete command to the history, as one line if possible.
func (sh *Shell) recordCommand(input *commandReader) {
	if !sh.interactive {
		return
	}
	line := joinLines(strings.Split(strings.TrimSuffix(string(input.text), "\n"), "\n"))
	list := *sh.history
	control := sh.vars["HISTCONTROL"].Str
	switch {
	case strings.TrimSpace(line) == "", sh.vars["HISTSIZE"].Str == "0":
		return
	case strings.HasPrefix(line, " ") && (strings.Contains(control, "ignorespace") || strings.Contains(control, "ignoreboth")):
		return
	case len(list) > 0 && list[len(list)-1] == line && (strings.Contains(control, "ignoredups") || strings.Contains(control, "ignoreboth")):
		return
	}
	*sh.history = append(list, line)
	if sh.tty != nil {
		sh.tty.history.add(line)
	}
}

// joinLines does what the cmdhist option does.
func joinLines(lines []string) string {
	text := lines[0]
	for _, line := range lines[1:] {
		switch {
		case strings.Contains(text, "<<"), strings.Count(text, `"`)%2 == 1, strings.Count(text, "'")%2 == 1:
			text += "\n"
		case strings.HasSuffix(text, `\`):
			text = strings.TrimSuffix(text, `\`)
		default:
			fields := strings.Fields(text)
			last := ""
			if len(fields) > 0 {
				last = fields[len(fields)-1]
			}
			switch {
			case last == "do" || last == "then" || last == "else" || last == "{" || last == "in" || strings.HasSuffix(text, "|") || strings.HasSuffix(text, "&") || strings.HasSuffix(text, "(") || strings.HasSuffix(text, ";"):
				text += " "
			default:
				text += "; "
			}
		}
		text += line
	}
	return text
}

// expandHistory replaces references to earlier commands, such as !! and !$.
func expandHistory(line string, history []string) (expanded, message string) {
	if strings.HasPrefix(line, "^") {
		parts := strings.SplitN(line[1:], "^", 3)
		if len(parts) < 2 || len(history) == 0 {
			return line, ""
		}
		last := history[len(history)-1]
		if !strings.Contains(last, parts[0]) {
			return "", ":s" + line + ": substitution failed"
		}
		return strings.Replace(last, parts[0], parts[1], 1), ""
	}
	var b strings.Builder
	single, double := false, false
	for i := 0; i < len(line); i++ {
		switch c := line[i]; {
		case c == '\\' && !single && i+1 < len(line):
			b.WriteString(line[i : i+2])
			i++
			continue
		case c == '\'' && !double:
			single = !single
		case c == '"' && !single:
			double = !double
		case c == '!' && !single && i+1 < len(line) && !strings.ContainsRune(" \t=(\"", rune(line[i+1])):
			rest := line[i+1:]
			word, found := "", false
			n := 0
			last := ""
			if len(history) > 0 {
				last = history[len(history)-1]
			}
			fields := strings.Fields(last)
			switch {
			case rest[0] == '!':
				word, found, n = last, last != "", 1
			case rest[0] == '$' && len(fields) > 0:
				word, found, n = fields[len(fields)-1], true, 1
			case rest[0] == '^' && len(fields) > 1:
				word, found, n = fields[1], true, 1
			case rest[0] == '*' && len(fields) > 0:
				word, found, n = strings.Join(fields[1:], " "), true, 1
			default:
				for n < len(rest) && !strings.ContainsRune(" \t;|&()\"'", rune(rest[n])) {
					n++
				}
				if at, err := strconv.Atoi(rest[:n]); err == nil {
					if at < 0 {
						at += len(history) + 1
					}
					if found = at >= 1 && at <= len(history); found {
						word = history[at-1]
					}
				} else {
					for _, old := range slices.Backward(history) {
						if strings.HasPrefix(old, rest[:n]) {
							word, found = old, true
							break
						}
					}
				}
			}
			if !found {
				return "", "!" + rest[:n] + ": event not found"
			}
			b.WriteString(word)
			i += n
			continue
		}
		b.WriteByte(line[i])
	}
	return b.String(), ""
}

// byteReader reads lines without taking in more than them, as the rest belongs
// to the commands.
type byteReader struct{ r io.Reader }

func (b *byteReader) line() (string, error) {
	var line []byte
	var c [1]byte
	for len(line) < maxInputBytes {
		n, err := b.r.Read(c[:])
		if n == 1 {
			if c[0] == '\n' {
				break
			}
			line = append(line, c[0])
		} else if err != nil {
			if len(line) == 0 {
				return "", err
			}
			break
		}
	}
	return string(line), nil
}

// readLine reads up to a newline or the end of the input, and at most
// maxInputBytes.
func readLine(r *bufio.Reader) (string, error) {
	var line []byte
	for {
		part, err := r.ReadSlice('\n')
		line = append(line, part...)
		if errors.Is(err, bufio.ErrBufferFull) && len(line) < maxInputBytes {
			continue
		}
		if err != nil && len(line) == 0 {
			return "", err
		}
		return strings.TrimSuffix(string(line), "\n"), nil
	}
}

func (sh *Shell) prompt() string {
	v, ok := sh.vars["PS1"]
	switch {
	case ok:
		return sh.expandPrompt(v.Str)
	case sh.dash && sh.user.UID == 0:
		return "# "
	case sh.dash:
		return "$ "
	}
	return sh.expandPrompt(`\s-\v\$ `)
}

// expandPrompt replaces the escapes in PS1.
func (sh *Shell) expandPrompt(prompt string) string {
	if sh.dash {
		return prompt
	}
	host, _, _ := strings.Cut(sh.hostname(), ".")
	now := time.Now().UTC()
	var b strings.Builder
	for i := 0; i < len(prompt); i++ {
		if prompt[i] != '\\' || i+1 == len(prompt) {
			b.WriteByte(prompt[i])
			continue
		}
		i++
		switch c := prompt[i]; c {
		case 'u':
			b.WriteString(sh.user.Name)
		case 'h':
			b.WriteString(host)
		case 'H':
			b.WriteString(sh.hostname())
		case 'w':
			b.WriteString(sh.tilde(sh.cwd))
		case 'W':
			dir := sh.tilde(sh.cwd)
			if dir != "/" {
				dir = path.Base(dir)
			}
			b.WriteString(dir)
		case '$':
			b.WriteString(map[bool]string{true: `\#`, false: `\$`}[sh.user.UID == 0])
		case 'n':
			b.WriteByte('\n')
		case 'r':
			b.WriteByte('\r')
		case 'a':
			b.WriteByte(7)
		case 'e':
			b.WriteByte(keyEscape)
		case '[':
			b.WriteByte(1)
		case ']':
			b.WriteByte(2)
		case 's':
			b.WriteString(sh.name)
		case 'v':
			b.WriteString("5.2")
		case 'V':
			b.WriteString("5.2.21")
		case 'j':
			b.WriteString(itoa(len(sh.jobs.active())))
		case 'l':
			b.WriteString(path.Base(sh.terminal))
		case '!', '#':
			b.WriteString(itoa(len(*sh.history) + 1))
		case 't':
			b.WriteString(now.Format("15:04:05"))
		case 'T':
			b.WriteString(now.Format("03:04:05"))
		case '@':
			b.WriteString(now.Format("03:04 PM"))
		case 'A':
			b.WriteString(now.Format("15:04"))
		case 'd':
			b.WriteString(now.Format("Mon Jan 02"))
		case '0', '1', '2', '3':
			end := i
			for end < len(prompt) && end < i+3 && prompt[end] >= '0' && prompt[end] <= '7' {
				end++
			}
			n, _ := strconv.ParseUint(prompt[i:end], 8, 8)
			b.WriteByte(byte(n))
			i = end - 1
		default:
			b.WriteByte('\\')
			b.WriteByte(c)
		}
	}
	text := b.String()
	if !strings.ContainsAny(text, "$`") {
		return strings.ReplaceAll(text, `\#`, "#")
	}
	word, err := syntax.NewParser().Document(strings.NewReader(text))
	if err != nil {
		return text
	}
	status := sh.status
	expanded, err := expand.Document(sh.config(), word)
	sh.status = status
	if err != nil {
		return text
	}
	return strings.ReplaceAll(expanded, `\#`, "#")
}

// throttle slows down a shell that keeps computing, such as an endless loop.
// It keeps running, as it would on a real server, but costs next to nothing.
type throttle struct {
	*usage
	last atomic.Int64 // nanoseconds since zero: up to when time is accounted for
}

var zero = time.Now()

func newThrottle(u *usage) *throttle {
	t := &throttle{usage: u}
	t.resume()
	return t
}

// usage is what all commands of a session have in common, so that running
// many short ones, or several at once, gains nothing.
type usage struct {
	spent   atomic.Int64 // nanoseconds
	running atomic.Int64 // commands and shells
	pipes   atomic.Int64
	python  atomic.Int64 // bytes used by scripts
}

// resume restarts the clock after waiting for something other than the CPU.
func (t *throttle) resume() { t.last.Store(int64(time.Since(zero))) }

// waiting runs f without counting its time.
func (t *throttle) waiting(f func()) {
	start := time.Now()
	f()
	t.last.Add(int64(time.Since(start)))
}

func (t *throttle) step(ctx context.Context) {
	now := int64(time.Since(zero))
	busy := time.Duration(max(0, now-t.last.Swap(now)))
	if t.spent.Add(int64(busy)) > int64(freeTime) {
		sleep(ctx, max(throttleFactor*busy*time.Duration(t.running.Load()), time.Millisecond))
		t.resume()
	}
}

func sleep(ctx context.Context, d time.Duration) {
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-timer.C:
	case <-ctx.Done():
	}
}

// wait imitates a command that takes time without using the CPU.
func (sh *Shell) wait(d time.Duration) { sh.waitFor(d, nil) }

// waitFor waits until something arrives, if that is before the end.
func (sh *Shell) waitFor(d time.Duration, arrival <-chan struct{}) (arrived bool) {
	if d > 20*time.Millisecond {
		if s := sh.doing(); s != nil {
			s.asleep.Store(true)
			defer s.asleep.Store(false)
		}
	}
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-timer.C:
	case <-arrival:
		arrived = true
	case <-sh.ctx.Done():
	}
	sh.halted()
	sh.work.resume()
	return arrived
}

// alive reports whether a command that loops should go on. It also throttles.
func (sh *Shell) alive() bool {
	sh.work.step(sh.ctx)
	sh.halted()
	return sh.ctx.Err() == nil && !isFull(sh.out)
}

// loadHistory and saveHistory keep the command history in the file that bash
// uses, unless the attacker turned that off.
func (sh *Shell) loadHistory() {
	lines := strings.FieldsFunc(sh.read(sh.user.Home+"/.bash_history"), func(r rune) bool { return r == '\n' })
	lines = lines[max(0, len(lines)-500):]
	*sh.history, sh.saved = lines, len(lines)
	sh.tty.history.lines = append(sh.tty.history.lines, lines...)
}

func (sh *Shell) saveHistory() {
	file := sh.vars["HISTFILE"].String()
	if !sh.interactive || sh.tty == nil || sh.forget || file == "" || sh.vars["HISTSIZE"].String() == "0" || !sh.shopt("-o history", true) {
		return
	}
	lines := *sh.history
	if len(lines) >= sh.saved {
		lines = lines[sh.saved:]
	}
	if sh.fs.Create(sh.cred(), sh.abs(file), 0o600, false) == nil && len(lines) > 0 {
		_ = sh.fs.Append(sh.cred(), sh.abs(file), []byte(strings.Join(lines, "\n")+"\n"), 0)
	}
}

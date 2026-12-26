package shell

import (
	"fmt"
	"io"
	"maps"
	"path"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"mvdan.cc/sh/v3/expand"

	"honeypot/internal/vfs"
)

// call is one invocation of a command.
type call struct {
	*Shell
	args   []string // including the name
	called string   // the name as it was typed, if different
	file   string   // the program; empty for a builtin
	signal atomic.Int32
	// replaced says that the program has taken over the process of the shell.
	replaced bool
}

func (c *call) printf(format string, args ...any) { fmt.Fprintf(c.out, format, args...) }

// fail prints an error in the style of most commands and returns status 1.
func (c *call) fail(format string, args ...any) int {
	if c.signal.Load() != 0 { // it was killed
		return 1
	}
	fmt.Fprintf(c.err, cmpOr(c.called, c.args[0])+": "+format+"\n", args...)
	return 1
}

var shells = []string{"sh", "bash", "dash", "rbash"}

// Ubuntu's .bashrc defines these.
var bashrcAliases = map[string]string{
	"ll": "ls -alF", "la": "ls -A", "l": "ls -CF", "ls": "ls --color=auto", "grep": "grep --color=auto", "egrep": "egrep --color=auto", "fgrep": "fgrep --color=auto",
	"alert": `notify-send --urgency=low -i "$([ $? = 0 ] && echo terminal || echo error)" "$(history|tail -n1|sed -e '\''s/^\s*[0-9]\+\s*//;s/[;&|]\s*alert$//'\'')"`,
}

var builtins map[string]func(*call) int

func init() {
	builtins = map[string]func(*call) int{
		":": succeed, "true": succeed, "false": func(*call) int { return 1 },
		"cd": cd, "pwd": pwd, "echo": echo, "printf": printf, "test": testCommand, "[": testCommand, "pushd": pushd, "popd": pushd, "dirs": dirs,
		"exit": exit, "logout": exit, "return": returnFrom, "break": breakLoop, "continue": breakLoop, "caller": caller,
		"unset": unset, "set": set, "shift": shift, "read": read, "mapfile": mapfile, "readarray": mapfile, "eval": eval, "exec": execCommand, "source": source, ".": source,
		"type": typeCommand, "command": commandCommand, "builtin": builtinCommand, "history": showHistory, "fc": fcCommand, "alias": alias, "unalias": unalias,
		"ulimit": ulimit, "umask": umask, "enable": enable, "wait": waitCommand, "jobs": jobsCommand, "trap": trapCommand, "shopt": shoptCommand,
		"hash": hashCommand, "disown": disown, "bind": succeed, "times": times, "getopts": getopts, "compgen": compgen, "complete": complete, "compopt": succeed, "help": help,
		"fg": foreground, "bg": foreground, "kill": killCommand, "suspend": suspend, "let": letCommand,
		// The parser handles these; they get here through "command" and the like.
		"declare": declareWords, "typeset": declareWords, "local": declareWords, "export": declareWords, "readonly": declareWords,
	}
}

func succeed(*call) int { return 0 }

func cd(c *call) int {
	args := c.args[1:]
	physical := c.opts['P']
	for len(args) > 0 && len(args[0]) > 1 && args[0][0] == '-' {
		flag := args[0]
		if flag == "--" {
			args = args[1:]
			break
		}
		if strings.Trim(flag[1:], "LPe@") != "" {
			c.errorf("cd: %s: invalid option", flag[:2])
			c.printfErr("cd: usage: %s\n", builtinUsage("cd"))
			return 2
		}
		physical = strings.Contains(flag, "P")
		args = args[1:]
	}
	if len(args) > 1 {
		c.errorf("cd: too many arguments")
		return 1
	}
	show := false
	dir := ""
	switch {
	case len(args) == 0:
		if dir = c.vars["HOME"].Str; dir == "" {
			c.errorf("cd: HOME not set")
			return 1
		}
	case args[0] == "-":
		if dir = c.vars["OLDPWD"].Str; dir == "" {
			c.errorf("cd: OLDPWD not set")
			return 1
		}
		show = true
	default:
		dir = args[0]
	}
	if dir == "" {
		return 0
	}
	target := path.Clean(c.abs(dir)) // bash removes ".." without looking at symlinks
	if list := c.vars["CDPATH"].Str; list != "" && !strings.HasPrefix(dir, "/") && !strings.HasPrefix(dir, ".") {
		for base := range strings.SplitSeq(list, ":") {
			if candidate := path.Clean(c.abs(base + "/" + dir)); c.isDir(candidate) {
				target, show = candidate, base != "" && base != "."
				break
			}
		}
	}
	if err := c.enterDir(target, physical); err != nil {
		c.errorf("cd: %s: %s", readable(dir), err)
		return 1
	}
	if show {
		c.printf("%s\n", c.cwd)
	}
	return 0
}

func (sh *Shell) enterDir(target string, physical bool) error {
	info, err := sh.fs.Stat(sh.cred(), target, true)
	if err != nil {
		return err
	}
	if info.Kind != vfs.Dir {
		return vfs.ErrNotDir
	}
	if !sh.fs.Allowed(sh.cred(), target, 1) {
		return vfs.ErrPermission
	}
	if physical {
		target, _ = sh.fs.RealPath(sh.cred(), target)
	}
	sh.setString("OLDPWD", sh.cwd)
	sh.export("OLDPWD", sh.cwd)
	sh.cwd = target
	sh.export("PWD", target)
	return nil
}

func (sh *Shell) dirStack() []string {
	return append([]string{sh.tilde(sh.cwd)}, sh.dirList...)
}

// tilde shortens paths in the home directory.
func (sh *Shell) tilde(dir string) string {
	if home := sh.vars["HOME"].Str; home != "" && home != "/" && (dir == home || strings.HasPrefix(dir, home+"/")) {
		return "~" + dir[len(home):]
	}
	return dir
}

func (sh *Shell) untilde(dir string) string {
	if rest, ok := strings.CutPrefix(dir, "~"); ok {
		return sh.vars["HOME"].Str + rest
	}
	return dir
}

func dirs(c *call) int {
	stack := c.dirStack()
	for _, arg := range c.args[1:] {
		switch arg {
		case "-c":
			c.dirList = nil
			return 0
		case "-v":
			for i, dir := range stack {
				c.printf("%2d  %s\n", i, dir)
			}
			return 0
		case "-p":
			c.printf("%s\n", strings.Join(stack, "\n"))
			return 0
		case "-l":
			for i, dir := range stack {
				stack[i] = c.untilde(dir)
			}
		}
	}
	c.printf("%s\n", strings.Join(stack, " "))
	return 0
}

func pushd(c *call) int {
	name, args := c.args[0], c.args[1:]
	stack := c.dirStack()
	at := -1
	if len(args) > 0 && len(args[0]) > 1 && (args[0][0] == '+' || args[0][0] == '-') {
		n, err := strconv.Atoi(args[0][1:])
		if err != nil {
			c.errorf("%s: %s: invalid number", name, args[0])
			return 2
		}
		if args[0][0] == '-' {
			n = len(stack) - 1 - n
		}
		if n < 0 || n >= len(stack) {
			c.errorf("%s: %s: directory stack index out of range", name, args[0])
			return 1
		}
		at = n
	}
	go_ := func(dir string) bool {
		if err := c.enterDir(path.Clean(c.abs(c.untilde(dir))), false); err != nil {
			c.errorf("%s: %s: %s", name, dir, err)
			return false
		}
		return true
	}
	if name == "popd" {
		if len(stack) < 2 {
			c.errorf("popd: directory stack empty")
			return 1
		}
		if at > 0 {
			c.dirList = slices.Delete(slices.Clone(c.dirList), at-1, at)
		} else {
			if !go_(stack[1]) {
				return 1
			}
			c.dirList = slices.Clone(c.dirList[1:])
		}
		return dirs(&call{Shell: c.Shell, args: []string{"dirs"}})
	}
	switch {
	case at >= 0:
		stack = append(slices.Clone(stack[at:]), stack[:at]...)
		if !go_(stack[0]) {
			return 1
		}
		c.dirList = stack[1:]
	case len(args) == 0:
		if len(stack) < 2 {
			c.errorf("pushd: no other directory")
			return 1
		}
		if !go_(stack[1]) {
			return 1
		}
		c.dirList = append([]string{stack[0]}, stack[2:]...)
	default:
		if len(stack) > 200 || !go_(args[0]) {
			return 1
		}
		c.dirList = stack
	}
	return dirs(&call{Shell: c.Shell, args: []string{"dirs"}})
}

func pwd(c *call) int {
	physical := c.file != "" || c.opts['P']
	for _, arg := range c.args[1:] {
		if strings.HasPrefix(arg, "-") {
			physical = strings.HasSuffix(arg, "P")
		}
	}
	dir := c.cwd
	if physical {
		if real, err := c.fs.RealPath(vfs.Cred{}, dir); err == nil {
			dir = real
		}
	}
	c.printf("%s\n", dir)
	return 0
}

func exit(c *call) int {
	status := c.status
	if c.args[0] == "logout" && c.name != "-bash" {
		c.errorf("logout: not login shell: use `exit'")
		return 1
	}
	if len(c.args) > 1 {
		n, err := strconv.Atoi(c.args[1])
		if err != nil {
			c.errorf("%s: %s: numeric argument required", c.args[0], c.args[1])
			c.flow = flowExit
			return 2
		}
		if len(c.args) > 2 {
			c.errorf("%s: too many arguments", c.args[0])
			return 1
		}
		status = n & 255
	}
	if c.args[0] == "exit" || c.args[0] == "logout" {
		if !c.leave() {
			return 1
		}
	}
	return status
}

func returnFrom(c *call) int {
	if len(c.scopes) == 0 && c.sourcing == 0 {
		c.errorf("return: can only `return' from a function or sourced script")
		return 2
	}
	c.flow = flowReturn
	if len(c.args) > 1 {
		n, err := strconv.Atoi(c.args[1])
		if err != nil {
			c.errorf("return: %s: numeric argument required", c.args[1])
			return 2
		}
		return n & 255
	}
	return c.status
}

func breakLoop(c *call) int {
	if c.loops == 0 {
		c.errorf("%s: only meaningful in a `for', `while', or `until' loop", c.args[0])
		return 0
	}
	levels := 1
	if len(c.args) > 1 {
		n, err := strconv.Atoi(c.args[1])
		if err != nil {
			c.errorf("%s: %s: numeric argument required", c.args[0], c.args[1])
			c.flow = flowExit
			return 128
		}
		if n < 1 {
			c.errorf("%s: %d: loop count out of range", c.args[0], n)
			c.flow, c.flowLevels = flowBreak, c.loops
			return 1
		}
		levels = min(n, c.loops)
	}
	c.flow, c.flowLevels = flowBreak, levels
	if c.args[0] == "continue" {
		c.flow = flowContinue
	}
	return 0
}

func unset(c *call) int {
	args := c.args[1:]
	flags := ""
	for len(args) > 0 && len(args[0]) > 1 && args[0][0] == '-' {
		flags += args[0][1:]
		args = args[1:]
	}
	status := 0
	for _, name := range args {
		if strings.Contains(flags, "f") {
			delete(c.funcs, name)
			continue
		}
		if slices.Contains([]string{"BASH_ARGC", "BASH_ARGV", "BASH_LINENO", "BASH_SOURCE"}, name) && !c.dash {
			c.errorf("unset: %s: cannot unset", name)
			status = 1
			continue
		}
		index := ""
		if at := strings.IndexByte(name, '['); at > 0 && strings.HasSuffix(name, "]") {
			name, index = name[:at], name[at+1:len(name)-1]
		}
		real, v := name, c.vars[name]
		if !strings.Contains(flags, "n") {
			real, v = c.resolve(name)
		}
		if v.ReadOnly || c.isReadOnly(real) {
			c.errorf("unset: %s: cannot unset: readonly variable", name)
			status = 1
			continue
		}
		if index != "" && index != "@" && index != "*" {
			if v.Kind == expand.Associative {
				v.Map = maps.Clone(v.Map)
				delete(v.Map, strings.Trim(index, `'"`))
			} else if i, ok := c.integer(index); ok && v.Kind == expand.Indexed {
				v = unsetElement(v, i)
			}
			c.vars[real] = v
			continue
		}
		if _, exists := c.vars[real]; !exists && flags == "" {
			delete(c.funcs, name)
		}
		delete(c.vars, real)
		delete(c.attrs, real)
		if real != "PIPESTATUS" && (environ{c.Shell}).Get(real).IsSet() {
			c.dropped = append(slices.Clip(c.dropped), real)
		}
	}
	return status
}

func shift(c *call) int {
	n := 1
	if len(c.args) > 1 {
		var err error
		if n, err = strconv.Atoi(c.args[1]); err != nil {
			c.errorf("shift: %s: numeric argument required", c.args[1])
			return 1
		}
	}
	if n < 0 {
		c.errorf("shift: %d: shift count out of range", n)
		return 1
	}
	if n > len(c.params) {
		return 1
	}
	c.params = c.params[n:]
	return 0
}

// askLine reads one line of standard input, prompting on a terminal.
func (sh *Shell) askLine(prompt string, silent bool) (string, error) {
	if sh.fromTTY(sh.in) {
		io.WriteString(sh.err, prompt)
		if silent {
			return sh.tty.readHidden()
		}
		return sh.tty.readTyped()
	}
	// Read byte by byte: the rest belongs to the next command.
	return sh.readUntil('\n', -1, false, true)
}

func eval(c *call) int {
	args := c.args[1:]
	if len(args) > 0 && args[0] == "--" {
		args = args[1:]
	}
	c.status = 0
	line, text, place, base := c.line, c.text, c.place, c.lineBase
	c.place, c.lineBase = "eval: ", max(line, 1)-1
	c.runScript(strings.Join(args, " "))
	c.line, c.text, c.place, c.lineBase = line, text, place, base
	return c.status
}

func execCommand(c *call) int {
	args := c.args[1:]
	for len(args) > 0 && strings.HasPrefix(args[0], "-") {
		if args[0] == "-a" && len(args) > 1 {
			args = args[1:]
		}
		args = args[1:]
	}
	if len(args) == 0 {
		c.keepRedirs = true
		return 0
	}
	if _, status, message := c.lookup(args[0]); status != 0 {
		if message == "command not found" {
			message = "not found"
		}
		c.errorf("exec: %s: %s", args[0], message)
		if !c.interactive {
			c.flow = flowExit
		}
		return status
	}
	c.inPlace = true
	c.program(args)
	c.inPlace = false
	c.flow = flowExit
	return c.status
}

func source(c *call) int {
	if len(c.args) < 2 {
		c.errorf("%s: filename argument required", c.args[0])
		c.printfErr("%s: usage: %s\n", c.args[0], builtinUsage(c.args[0]))
		return 2
	}
	name := c.args[1]
	if !strings.Contains(name, "/") {
		for dir := range strings.SplitSeq(c.vars["PATH"].Str, ":") {
			if info, err := c.fs.Stat(c.cred(), c.abs(dir+"/"+name), true); err == nil && info.Kind == vfs.File {
				name = dir + "/" + name
				break
			}
		}
	}
	info, err := c.fs.Stat(c.cred(), c.abs(name), true)
	if err == nil && info.Kind == vfs.Dir {
		c.errorf("%s: %s: is a directory", c.args[0], c.args[1])
		return 1
	}
	src, err := c.readFile(name)
	if err != nil {
		c.errorf("%s: %s", readable(c.args[1]), err)
		return 1
	}
	base := c.scriptFile()
	params, shell, text, line, command0 := c.params, c.name, c.text, c.line, c.command0
	if len(c.args) > 2 {
		c.params = c.args[2:]
	}
	c.status = 0
	c.sourcing++
	if !c.interactive {
		c.name, c.command0 = c.args[1], ""
	}
	c.frames = append(c.frames, frame{"source", line, c.args[1], base})
	lines := c.lineBase
	c.lineBase = 0
	c.runScript(src)
	c.lineBase = lines
	c.frames = c.frames[:len(c.frames)-1]
	c.sourcing--
	c.name, c.text, c.line, c.command0 = shell, text, line, command0
	if len(c.args) > 2 {
		c.params = params
	}
	if c.flow == flowReturn {
		c.flow = flowNone
	}
	return c.status
}

// readFile returns the start of a file, up to the longest script.
func (sh *Shell) readFile(name string) (string, error) {
	r, err := sh.open(name)
	if err != nil {
		return "", err
	}
	data, err := io.ReadAll(io.LimitReader(r, maxScript))
	return string(data), err
}

// sleepCommand implements sleep.
func sleepCommand(c *call) int {
	var total time.Duration
	for _, arg := range c.args[1:] {
		d, ok := parseDuration(arg)
		if !ok {
			return c.fail("invalid time interval ‘%s’\nTry 'sleep --help' for more information.", arg)
		}
		total = min(total+d, 1<<62)
	}
	if len(c.args) == 1 {
		return c.fail("missing operand\nTry 'sleep --help' for more information.")
	}
	c.wait(total)
	return 0
}

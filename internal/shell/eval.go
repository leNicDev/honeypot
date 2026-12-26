package shell

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"maps"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"mvdan.cc/sh/v3/expand"
	"mvdan.cc/sh/v3/pattern"
	"mvdan.cc/sh/v3/syntax"

	"honeypot/internal/vfs"
)

func (sh *Shell) stmts(list []*syntax.Stmt) {
	for _, st := range list {
		if sh.stmt(st); sh.flow != flowNone {
			return
		}
	}
}

// lastStmts runs the statements that a shell process ends with. Like bash, it
// does not start another process for the last one.
func (sh *Shell) lastStmts(list []*syntax.Stmt) {
	for i, st := range list {
		if i == len(list)-1 && !sh.interactive && !st.Background && !st.Negated && !sh.proc.hasTraps() {
			switch st.Cmd.(type) {
			case *syntax.CallExpr, *syntax.Subshell:
				sh.inPlace = true
			}
		}
		if sh.stmt(st); sh.flow != flowNone {
			return
		}
	}
}

func (sh *Shell) stmt(st *syntax.Stmt) {
	inPlace := sh.inPlace
	sh.inPlace = false
	if sh.opts['n'] && !sh.interactive {
		return // it only checks the syntax
	}
	if sh.depth >= maxDepth {
		sh.errorf("maximum nesting level exceeded (%d)", maxDepth)
		sh.status, sh.flow = 1, flowExit
		return
	}
	if !sh.alive() || sh.proc.signal.Load() != 0 {
		sh.interrupted()
		return
	}
	if sh.runTraps(); sh.flow != flowNone {
		return
	}
	sh.depth++
	defer func() { sh.depth-- }()
	if pos := st.Pos(); pos.IsValid() {
		sh.line = sh.lineBase + int(pos.Line())
		if call, ok := st.Cmd.(*syntax.CallExpr); ok && !sh.dash {
			// The parser of bash has read the second word by the time it
			// notes the line.
			if len(call.Assigns) == 0 && len(call.Args) > 1 {
				sh.line = sh.lineBase + int(call.Args[1].End().Line())
			}
		}
	}

	if st.Background {
		sh.startJob(st)
		return
	}

	in, out, err, fds, ends := sh.in, sh.out, sh.err, sh.fds, sh.ends
	sh.tolerated = false
	ok := sh.redirect(st.Redirs)
	if simple, _ := st.Cmd.(*syntax.CallExpr); !ok && sh.dash && sh.flow == flowNone && simple != nil && len(simple.Args) > 0 && dashSpecial[simple.Args[0].Lit()] {
		sh.dashStop()
	}
	if ok {
		if sh.job != nil && sh.job.depth == sh.depth && sh.out != sh.root.out && sh.out != sh.root.err && sh.err != sh.root.err && sh.err != sh.root.out {
			sh.job.release()
		}
		if st.Cmd != nil {
			sh.inPlace, sh.statement = inPlace, st
			sh.command(st.Cmd)
			sh.inPlace = false
		} else {
			sh.status = 0
		}
	} else if sh.status == 0 || sh.flow == flowNone {
		sh.status = 1
	}
	if sh.keepRedirs {
		sh.keepRedirs = false
		sh.proc.keep(sh.ends[len(ends):])
		sh.ends = ends
		sh.closeUnused(fds)
		sh.showOpenEnds()
	} else {
		sh.endSubsts(ends)
		sh.in, sh.out, sh.err, sh.fds = in, out, err, fds
	}
	if sh.dashStatus != 0 {
		sh.status, sh.dashStatus = sh.dashStatus, 0
	}
	if st.Negated {
		sh.status = boolStatus(sh.status != 0)
		sh.tolerated = true
	}
	if sh.status != 0 && sh.flow == flowNone && !sh.tolerated && sh.tolerant == 0 {
		if trap, ok := sh.scopedTrap("ERR"); ok && !groups(st.Cmd) {
			status := sh.status
			if sh.runTrap(trap, true, ""); sh.flow != flowExit {
				sh.status = status
			}
		}
		if sh.opts['e'] && sh.flow == flowNone {
			sh.flow = flowExit
		}
	}
}

// interrupted stops the shell because of a signal, Ctrl-C or a lost
// connection.
func (sh *Shell) interrupted() {
	if signal := int(sh.proc.signal.Load()); signal != 0 {
		sh.status, sh.flow = 128+signal, flowExit
		return
	}
	if sh.status = 130; isFull(sh.out) {
		sh.status = 128 + 13
	}
	sh.flow = flowInterrupt
	if sh.subshells > 0 {
		sh.flow = flowExit
	}
}

// tolerate runs f where a failure does not count for "set -e".
func (sh *Shell) tolerate(f func()) {
	sh.tolerant++
	defer func() { sh.tolerant-- }()
	f()
}

func (sh *Shell) command(cmd syntax.Command) {
	inPlace := sh.inPlace
	sh.inPlace = false
	switch cmd := cmd.(type) {
	case *syntax.CallExpr, *syntax.DeclClause, *syntax.LetClause, *syntax.ArithmCmd, *syntax.TestClause:
		sh.debugTrap("")
	case *syntax.CaseClause:
		sh.debugTrap("case " + sh.nodeText(cmd.Word) + " in ")
	}
	switch cmd := cmd.(type) {
	case *syntax.CallExpr:
		sh.inPlace = inPlace
		sh.callExpr(cmd)
		sh.pipeStatus = nil
	case *syntax.BinaryCmd:
		sh.binary(cmd)
	case *syntax.Block:
		sh.stmts(cmd.Stmts)
	case *syntax.Subshell:
		if inPlace {
			sh.subshells++
			sh.lastStmts(cmd.Stmts)
			return
		}
		sub, done := sh.fork(sh.ctx)
		sub.lastStmts(cmd.Stmts)
		done()
		sh.status = sub.status
		if signal := int(sub.proc.signal.Load()); signal != 0 {
			sh.reportSignal(sub.proc.pid, signal, "( "+sh.source(cmd.Stmts[0].Pos(), cmd.Rparen)+" )")
		}
	case *syntax.IfClause:
		sh.ifClause(cmd)
	case *syntax.WhileClause:
		status := 0
		sh.loop(func() bool {
			sh.tolerate(func() { sh.stmts(cmd.Cond) })
			return sh.flow == flowNone && (sh.status == 0) != cmd.Until
		}, func() { sh.stmts(cmd.Do); status = sh.status })
		if sh.flow == flowNone {
			sh.status = status
		}
	case *syntax.ForClause:
		sh.forClause(cmd)
	case *syntax.CaseClause:
		sh.caseClause(cmd)
	case *syntax.FuncDecl:
		sh.defineFunction(cmd)
	case *syntax.ArithmCmd:
		if sh.opts['x'] {
			sh.trace("(( " + sh.nodeText(cmd.X) + " ))")
		}
		n, ok := sh.arithmIn("((: ", cmd.X)
		sh.status = boolStatus(ok && n != 0)
	case *syntax.LetClause:
		for _, x := range cmd.Exprs {
			n, ok := sh.arithmIn("let: ", x)
			if sh.status = boolStatus(ok && n != 0); !ok {
				break
			}
		}
	case *syntax.TestClause:
		if sh.dash {
			sh.dashSay("[[: not found")
			sh.status = 127
			return
		}
		sh.status = sh.testClause(cmd.X)
	case *syntax.DeclClause:
		sh.declare(cmd)
	case *syntax.TimeClause:
		sh.timeClause(cmd)
	case *syntax.CoprocClause:
		sh.coprocess(cmd)
	default:
		sh.errorf("syntax error near unexpected token")
		sh.status = 2
	}
}

// groups reports whether a command only runs others, which fail themselves.
func groups(cmd syntax.Command) bool {
	switch cmd.(type) {
	case *syntax.Block, *syntax.IfClause, *syntax.WhileClause, *syntax.ForClause, *syntax.CaseClause, *syntax.TimeClause:
		return true
	}
	return false
}

// debugTrap runs the commands of "trap ... DEBUG" before another command.
func (sh *Shell) debugTrap(text string) {
	if trap, ok := sh.scopedTrap("DEBUG"); ok && sh.trapping == 0 && sh.flow == flowNone {
		status, statement := sh.status, sh.statement
		sh.runTrap(trap, true, text)
		sh.status, sh.statement = status, statement
	}
}

// scopedTrap returns a trap that functions only run if they set it.
func (sh *Shell) scopedTrap(name string) (command string, ok bool) {
	command, ok = sh.proc.trap(name)
	inherits := sh.opts['T']
	if name == "ERR" {
		inherits = sh.opts['E']
	}
	return command, ok && (inherits || len(sh.scopes) <= sh.trapScopes[name])
}

// source returns the text of a script between two positions.
func (sh *Shell) source(start, end syntax.Pos) string {
	from, to := int(start.Offset()), int(end.Offset())
	if !start.IsValid() || !end.IsValid() || from > to || to > len(sh.text) {
		return ""
	}
	return strings.TrimSpace(sh.text[from:to])
}

// nodeText returns the source of part of a script.
func (sh *Shell) nodeText(node syntax.Node) string {
	if text := sh.source(node.Pos(), node.End()); text != "" {
		return text
	}
	var b strings.Builder
	syntax.NewPrinter(syntax.Minify(true)).Print(&b, node)
	return b.String()
}

func (sh *Shell) timeClause(cmd *syntax.TimeClause) {
	start, spent := time.Now(), sh.usage.spent.Load()
	if cmd.Stmt != nil {
		sh.stmt(cmd.Stmt)
	}
	sh.work.step(sh.ctx)
	took := time.Since(start)
	busy := min(time.Duration(sh.usage.spent.Load()-spent), took)
	if busy < 400*time.Microsecond {
		busy = 0
	}
	form := func(d time.Duration) string {
		return fmt.Sprintf("%dm%.3fs", int(d.Minutes()), (d - d.Truncate(time.Minute)).Seconds())
	}
	if cmd.PosixFormat {
		fmt.Fprintf(sh.err, "real %.2f\nuser %.2f\nsys %.2f\n", took.Seconds(), busy.Seconds()*0.7, busy.Seconds()*0.3)
		return
	}
	fmt.Fprintf(sh.err, "\nreal\t%s\nuser\t%s\nsys\t%s\n", form(took), form(busy*7/10), form(busy*3/10))
}

func (sh *Shell) binary(cmd *syntax.BinaryCmd) {
	switch cmd.Op {
	case syntax.AndStmt, syntax.OrStmt:
		sh.tolerate(func() { sh.stmt(cmd.X) })
		if sh.flow == flowNone && (sh.status == 0) == (cmd.Op == syntax.AndStmt) {
			sh.stmt(cmd.Y)
		} else {
			sh.tolerated = true
		}
	default:
		sh.pipeline(cmd)
	}
}

func (sh *Shell) ifClause(cmd *syntax.IfClause) {
	for ; cmd != nil; cmd = cmd.Else {
		if len(cmd.Cond) == 0 { // else
			sh.stmts(cmd.Then)
			return
		}
		if sh.tolerate(func() { sh.stmts(cmd.Cond) }); sh.flow != flowNone {
			return
		}
		if sh.status == 0 {
			sh.stmts(cmd.Then)
			return
		}
	}
	sh.status = 0
}

// loop runs body while next is true, and handles break and continue.
func (sh *Shell) loop(next func() bool, body func()) {
	sh.loops++
	defer func() { sh.loops-- }()
	for sh.alive() && next() {
		body()
		if sh.flow == flowBreak || sh.flow == flowContinue {
			if sh.flowLevels--; sh.flowLevels > 0 {
				return // meant for an outer loop
			}
			stop := sh.flow == flowBreak
			sh.flow = flowNone
			if stop {
				return
			}
		}
		if sh.flow != flowNone {
			return
		}
	}
	if sh.flow == flowNone && sh.ctx.Err() != nil {
		sh.interrupted()
	}
}

func (sh *Shell) forClause(cmd *syntax.ForClause) {
	sh.status = 0
	switch loop := cmd.Loop.(type) {
	case *syntax.WordIter:
		items := sh.params
		if loop.InPos.IsValid() {
			var ok bool
			if items, ok = sh.fields(loop.Items); !ok {
				return
			}
		}
		if cmd.Select {
			sh.selectLoop(loop.Name.Value, items, cmd.Do)
			return
		}
		i := 0
		text, line := "for "+loop.Name.Value+" in "+strings.Join(items, " "), sh.line
		sh.loop(func() bool { return i < len(items) }, func() {
			sh.line = line
			sh.debugTrap(text)
			sh.setString(loop.Name.Value, items[i])
			if sh.opts['x'] && !sh.dash {
				sh.trace("for " + loop.Name.Value + " in " + strings.Join(quoteAll(items), " "))
			}
			i++
			sh.stmts(cmd.Do)
		})
	case *syntax.CStyleLoop:
		if loop.Init != nil {
			sh.arithm(loop.Init)
		}
		sh.loop(func() bool { return loop.Cond == nil || sh.arithm(loop.Cond) != 0 }, func() {
			sh.stmts(cmd.Do)
			if loop.Post != nil && (sh.flow == flowNone || sh.flow == flowContinue && sh.flowLevels < 2) {
				sh.arithm(loop.Post)
			}
		})
	}
}

// selectLoop shows a menu and runs the body for every choice.
func (sh *Shell) selectLoop(name string, items []string, body []*syntax.Stmt) {
	if len(items) == 0 {
		return
	}
	show := func() {
		for i, item := range items {
			fmt.Fprintf(sh.err, "%*d) %s\n", len(itoa(len(items))), i+1, item)
		}
	}
	show()
	sh.loop(func() bool {
		for {
			prompt := sh.vars["PS3"].Str
			if prompt == "" {
				prompt = "#? "
			}
			if !sh.fromTTY(sh.in) {
				io.WriteString(sh.err, prompt)
			}
			line, err := sh.askLine(prompt, false)
			if err != nil && line == "" {
				fmt.Fprintln(sh.err)
				sh.status = 1
				return false
			}
			if line = strings.TrimSpace(line); line == "" {
				show()
				continue
			}
			sh.setString("REPLY", line)
			choice := ""
			if n, err := strconv.Atoi(line); err == nil && n > 0 && n <= len(items) {
				choice = items[n-1]
			}
			sh.setString(name, choice)
			return true
		}
	}, func() { sh.stmts(body) })
}

func (sh *Shell) caseClause(cmd *syntax.CaseClause) {
	value, ok := sh.literal(cmd.Word)
	sh.status = 0
	if !ok {
		return
	}
	if sh.opts['x'] && !sh.dash {
		sh.trace("case " + sh.nodeText(cmd.Word) + " in")
	}
	next := false // into the following item, after ;&
	for _, item := range cmd.Items {
		matches := next
		for _, word := range item.Patterns {
			if matches {
				break
			}
			pat, err := expand.Pattern(sh.config(), word)
			matches = err == nil && sh.match(pat, value)
		}
		if !matches {
			continue
		}
		if sh.stmts(item.Stmts); sh.flow != flowNone {
			return
		}
		switch next = false; item.Op {
		case syntax.Fallthrough:
			next = true
		case syntax.Resume:
		default:
			return
		}
	}
}

func (sh *Shell) callExpr(cmd *syntax.CallExpr) {
	inPlace := sh.inPlace
	sh.inPlace = false
	args, ok := sh.fields(cmd.Args)
	if !ok {
		return
	}
	if len(args) == 0 {
		sh.status = 0 // unless a command substitution sets it
		text := ""
		for _, assign := range cmd.Assigns {
			if !sh.assign(assign, false) {
				return
			}
			if !sh.opts['x'] || assign.Name == nil {
				continue
			}
			if text += " " + assign.Name.Value + "=" + sh.vars[assign.Name.Value].Str; !sh.dash {
				sh.trace(sh.traced(assign))
			}
		}
		if sh.dash && text != "" {
			sh.trace(text[1:])
		}
		return
	}
	prefix := ""
	if len(cmd.Assigns) > 0 { // apply to this command only
		type old struct {
			name string
			v    expand.Variable
			set  bool
		}
		var saved []old
		for _, assign := range cmd.Assigns {
			if assign.Name != nil {
				v, set := sh.vars[assign.Name.Value]
				saved = append(saved, old{assign.Name.Value, v, set})
			}
		}
		defer func() {
			for _, o := range slices.Backward(saved) {
				if o.set {
					sh.vars[o.name] = o.v
				} else {
					delete(sh.vars, o.name)
				}
			}
		}()
		for _, assign := range cmd.Assigns {
			if !sh.assign(assign, true) {
				return
			}
			if sh.opts['x'] && !sh.dash && assign.Name != nil {
				sh.trace(sh.traced(assign))
			} else if assign.Name != nil {
				prefix += assign.Name.Value + "=" + sh.vars[assign.Name.Value].Str + " "
			}
		}
	}
	if sh.opts['x'] {
		text := strings.Join(quoteAll(args), " ")
		if sh.dash {
			text = prefix + strings.Join(args, " ")
		}
		sh.trace(text)
	}
	sh.inPlace, sh.current = inPlace, cmd
	sh.run(args)
	sh.current = nil
	if last := args[len(args)-1]; len(last) < maxValue {
		sh.lastArg = last
	}
}

// readable quotes a name that would spoil an error message.
func readable(name string) string {
	if strings.ContainsFunc(name, func(r rune) bool { return r < ' ' || r == 127 }) {
		return quoteAlways(name)
	}
	return name
}

// traced shows an assignment that has been made.
func (sh *Shell) traced(a *syntax.Assign) string {
	v := sh.vars[a.Name.Value]
	if a.Index != nil || a.Array != nil || a.Append || v.Kind != expand.String {
		return sh.nodeText(a)
	}
	return a.Name.Value + "=" + quote(v.Str)
}

func (sh *Shell) trace(text string) {
	prompt := "+ "
	if v, ok := sh.vars["PS4"]; ok {
		prompt = v.Str
	}
	if sh.subst > 0 && prompt != "" {
		prompt = strings.Repeat(prompt[:1], sh.subst) + prompt
	}
	io.WriteString(sh.err, prompt+text+"\n")
}

var plainWord = regexp.MustCompile(`^[A-Za-z0-9_@%+=:,./~^-]+$`)

// quote writes a word the way "set -x" and ${x@Q} do, with quotes only where
// they are needed.
func quote(s string) string {
	if plainWord.MatchString(s) && s[0] != '~' {
		return s
	}
	return quoteAlways(s)
}

func quoteAlways(s string) string {
	if s == "'" {
		return `\'`
	}
	if !utf8.ValidString(s) || strings.ContainsFunc(s, func(r rune) bool { return !unicode.IsPrint(r) }) {
		var b strings.Builder
		b.WriteString("$'")
		for len(s) > 0 {
			r, size := utf8.DecodeRuneInString(s)
			if at := strings.IndexRune("\a\b\x1b\f\n\r\t\v\\'", r); at >= 0 {
				b.WriteString(`\` + `abEfnrtv\'`[at:at+1])
			} else if r != utf8.RuneError && unicode.IsPrint(r) {
				b.WriteString(s[:size])
			} else {
				for _, c := range []byte(s[:size]) {
					fmt.Fprintf(&b, `\%03o`, c)
				}
			}
			s = s[size:]
		}
		return b.String() + "'"
	}
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

func quoteAll(args []string) []string {
	quoted := make([]string, len(args))
	for i, arg := range args {
		quoted[i] = quote(arg)
	}
	return quoted
}

// run executes a command by name: a function, a builtin or a program.
func (sh *Shell) run(args []string) {
	inPlace := sh.inPlace
	sh.inPlace = false
	if sh.depth >= maxDepth {
		sh.errorf("maximum nesting level exceeded (%d)", maxDepth)
		sh.status, sh.flow = 1, flowExit
		return
	}
	sh.depth++
	defer func() { sh.depth-- }()

	if sh.shopts["expand_aliases"] && sh.aliasable(args[0]) {
		seen := map[string]bool{}
		for len(args) > 0 && !seen[args[0]] {
			words, ok := sh.aliases[args[0]]
			if !ok {
				break
			}
			if strings.ContainsAny(words, ";|&$`\"'<>(){}*?[~\\=\n") { // more than words
				name := args[0]
				sh.aliases = maps.Clone(sh.aliases)
				delete(sh.aliases, name)
				line, text := sh.line, sh.text
				sh.runScript(words + " " + strings.Join(quoteAll(args[1:]), " "))
				sh.line, sh.text = line, text
				sh.aliases[name] = words
				return
			}
			seen[args[0]] = true
			args = append(strings.Fields(words), args[1:]...)
		}
		if len(args) == 0 {
			return
		}
	}
	if body := sh.funcs[args[0]]; body != nil {
		sh.callFunction(body, args)
		return
	}
	if builtin := sh.builtin(args[0]); builtin != nil {
		status := builtin(&call{Shell: sh, args: args})
		sh.status = status
		return
	}
	sh.inPlace = inPlace
	sh.program(args)
	sh.inPlace = false
}

// aliasable reports whether the name of the current command was typed without
// quotes, which prevent aliases.
func (sh *Shell) aliasable(name string) bool {
	return sh.current == nil || len(sh.current.Args) > 0 && sh.current.Args[0].Lit() == name
}

func (sh *Shell) runBuiltin(args []string) {
	sh.status = builtins[args[0]](&call{Shell: sh, args: args})
}

// scope is a function call: its local variables hide others until it returns.
type scope struct {
	name  string
	line  int
	saved map[string]savedVar
}

type savedVar struct {
	v     expand.Variable
	attrs string
	set   bool
}

// frame is a function call, or a file that is being sourced.
type frame struct {
	name string
	line int    // of the call
	file string // where the function was defined
	base string // the script that sources the file, if there is one
}

// scriptFile returns the file that the shell runs, or "" for a command line.
func (sh *Shell) scriptFile() string {
	for _, f := range sh.frames {
		if f.name == "source" { // which changes the name for a while
			return f.base
		}
	}
	if sh.command0 != "" || sh.interactive || sh.fromStdin || sh.name == "bash" || sh.name == "-bash" {
		return ""
	}
	return sh.name
}

// currentFile returns where the running command was read from, as BASH_SOURCE
// has it.
func (sh *Shell) currentFile(outside string) string {
	if n := len(sh.frames); n > 0 {
		return sh.frames[n-1].file
	}
	return cmpOr(sh.scriptFile(), outside)
}

func (sh *Shell) defineFunction(cmd *syntax.FuncDecl) {
	sh.status = 0
	if cmd.Name == nil || len(sh.funcs) >= maxVars {
		return
	}
	name := cmd.Name.Value
	sh.funcs[name] = cmd.Body
	sh.funcTexts[name], sh.funcLines[name] = sh.text, sh.lineBase
	outside := "environment"
	if sh.interactive || sh.fromStdin {
		outside = "main"
	}
	sh.funcFiles[name] = sh.currentFile(outside)
}

func (sh *Shell) callFunction(body *syntax.Stmt, args []string) {
	params, text, loops, line, base := sh.params, sh.text, sh.loops, sh.line, sh.lineBase
	sh.lineBase = sh.funcLines[args[0]]
	sh.params, sh.text, sh.loops = args[1:], sh.funcTexts[args[0]], 0
	sh.scopes = append(sh.scopes, &scope{name: args[0], line: sh.line, saved: map[string]savedVar{}})
	sh.frames = append(sh.frames, frame{args[0], sh.line, cmpOr(sh.funcFiles[args[0]], "environment"), ""})
	sh.stmt(body)
	if sh.flow == flowReturn {
		sh.flow = flowNone
	}
	if trap, ok := sh.scopedTrap("RETURN"); ok && sh.flow == flowNone {
		status := sh.status
		sh.runTrap(trap, true, "")
		sh.status = status
	}
	last := sh.scopes[len(sh.scopes)-1]
	sh.scopes = sh.scopes[:len(sh.scopes)-1]
	sh.frames = sh.frames[:len(sh.frames)-1]
	for name, old := range last.saved {
		if delete(sh.attrs, name); old.attrs != "" {
			sh.attrs[name] = old.attrs
		}
		if old.set {
			sh.vars[name] = old.v
		} else {
			delete(sh.vars, name)
		}
	}
	sh.params, sh.text, sh.loops, sh.line, sh.lineBase = params, text, loops, line, base
}

// Programs that stand for others, or are called by another name.
var (
	programAliases = map[string]string{
		"gawk": "awk", "mawk": "awk", "original-awk": "awk", "vim.basic": "vim", "vim.tiny": "vim", "nc.openbsd": "nc", "nc.traditional": "nc", "which.debianutils": "which",
		"perl5.38.2": "perl", "python3.12": "python3", "ping4": "ping", "ping6": "ping", "udevadm": "udevadm", "pdb3": "python3",
	}
	// These do what the name they are called by says.
	multiCall = map[string]bool{
		"systemctl": true, "kmod": true, "adduser": true, "deluser": true, "newgrp": true, "pgrep": true, "xtables-nft-multi": true, "hostname": true, "bzip2": true, "xz": true, "tset": true, "vim.basic": true, "vim.tiny": true,
		"setarch": true, "sudo": true, "grep": true, "gzip": true, "coreutils": true, "mount": true, "ssh": true, "perl": true, "perl5.38.2": true, "whereis": true, "less": true, "cp": true,
	}
	// These take --help and --version as arguments of what they run.
	runsArguments = map[string]bool{"python3": true, "perl": true, "busybox": true, "echo": true, "printf": true, "test": true, "[": true, "true": true, "false": true, "xargs": true}
)

// program runs args[0] from the fake filesystem.
func (sh *Shell) program(args []string) {
	inPlace := sh.inPlace
	sh.inPlace = false
	name := args[0]
	file, status, message := sh.lookup(name)
	if status != 0 {
		if sh.dash {
			if sh.status = status; status == 127 {
				message = "not found"
			} else if message == "Is a directory" {
				message = "Permission denied"
			}
			sh.dashSay("%s: %s", name, message)
			return
		}
		sh.status = status
		if message == "command not found" && sh.interactive {
			sh.commandNotFound(name)
			return
		}
		sh.errorf("%s: %s", readable(name), message)
		return
	}
	if sh.current != nil {
		sh.remember(name, 1)
	}
	real, _ := sh.fs.RealPath(vfs.Cred{}, file)
	r, err := sh.fs.Open(vfs.Cred{}, file) // running it does not need read access
	if err != nil {
		sh.status = 126
		sh.errorf("%s: %s", name, err)
		return
	}
	info, _ := sh.fs.Stat(vfs.Cred{}, file, true)
	start := make([]byte, 4096)
	n, _ := io.ReadFull(r, start)
	start = start[:n]
	sh.status = 0

	own := ""
	if info.Original && (strings.HasPrefix(real, "/usr/") || strings.HasPrefix(real, "/etc/init.d/")) {
		own = path.Base(real)
	} else if own = sh.Host.identify(start); own != "" {
		if _, status := sh.binaryKind(start, info.Size); status == 139 { // a copy that was cut off
			own = ""
		}
	}
	if own != "" {
		sh.launch(real, args, inPlace, func(c *call) int { return c.own(own, path.Base(name)) })
		return
	}

	if program, ok := compiled(start); ok {
		if program.stays {
			sh.spawn(real, args)
			return
		}
		sh.launch(real, args, inPlace, program.run)
		return
	}

	// The attacker made it. Scripts are interpreted; programs only seem to run.
	line, _, _ := strings.Cut(string(start), "\n")
	switch {
	case strings.HasPrefix(line, "#!"):
		interpreter, argument, _ := strings.Cut(strings.Trim(line[2:], " \t"), " ")
		argument = strings.TrimSpace(argument)
		if interpreter == "" {
			interpreter = "/bin/sh"
		}
		if _, err := sh.fs.Stat(sh.cred(), sh.abs(interpreter), true); err != nil {
			sh.status = 127
			sh.errorf("%s: cannot execute: required file not found", name)
			return
		}
		command := []string{interpreter}
		if argument != "" {
			command = append(command, argument)
		}
		if !strings.Contains(name, "/") {
			name = file
		}
		if sh.interpreters >= 5 { // as far as the kernel goes
			sh.status = 126
			sh.errorf("%s: %s: bad interpreter: Too many levels of symbolic links", name, interpreter)
			return
		}
		sh.interpreters++
		sh.inPlace = inPlace
		sh.program(append(append(command, name), args[1:]...))
		sh.interpreters--
	case strings.HasPrefix(line, "\x7fELF"):
		data := start
		if info.Size > int64(n) {
			rest, _ := io.ReadAll(io.LimitReader(r, maxScript))
			data = append(data, rest...)
		}
		complaint, status := sh.binaryKind(data, info.Size)
		if status == 139 {
			sh.launch(real, args, inPlace, func(c *call) int {
				c.signal.Store(11)
				return 139
			})
			return
		}
		if status != 0 {
			sh.status = status
			sh.errorf("%s: %s", name, complaint)
			return
		}
		if text, ok := programOutput(data); ok {
			sh.launch(real, args, inPlace, func(c *call) int {
				io.WriteString(c.out, text)
				return 0
			})
			return
		}
		if stays(data) {
			sh.spawn(real, args)
		}
	case bytes.IndexByte(start[:min(n, 128)], 0) >= 0:
		sh.status = 126
		sh.errorf("%s: cannot execute binary file: Exec format error", name)
	default:
		text, _ := sh.readFile(file)
		sh.launch("/usr/bin/bash", append([]string{"/bin/bash", name}, args[1:]...), inPlace, func(c *call) int {
			return c.script(name, text, args[1:])
		})
	}
}

// own runs one of the programs of the host.
func (c *call) own(name, called string) int {
	defer func(n int) { c.interpreters = n }(c.interpreters)
	c.interpreters = 0
	c.called = c.args[0]
	if multiCall[name] && commands[called] != nil || name == "busybox" {
		name = called
	} else if name == "dash" && called == "sh" {
		name = "sh"
	}
	if other := programAliases[name]; other != "" {
		name = other
	}
	c.args = append([]string{name}, c.args[1:]...)
	if name == called && called != "busybox" && c.isBusybox() {
		c.args = append([]string{"busybox"}, c.args...)
		name = "busybox"
	}
	if len(c.args) == 2 && !runsArguments[name] && (c.args[1] == "--help" || c.args[1] == "--version") && c.replay(name+" "+c.args[1]) {
		return c.status
	}
	if command := commands[name]; command != nil {
		out, _ := c.out.(*fileWriter)
		if out == nil {
			return command(c)
		}
		out.full = false
		status := command(c)
		if out.full {
			return c.noSpace(name, status)
		}
		return status
	}
	if c.replay(strings.Join(append([]string{name}, c.args[1:]...), " ")) {
		return c.status
	}
	return 0
}

// noSpace tells that the standard output is full, as the program would. The
// others notice it themselves, or do not care.
func (c *call) noSpace(name string, status int) int {
	const why = "No space left on device"
	switch name {
	case "bash", "sh", "sudo", "su", "env", "nohup", "timeout", "nice", "ionice", "setsid", "xargs", "stdbuf", "watch", "echo", "dd", "tee", "python3", "perl", "cut", "script", "busybox", "chroot", "unshare", "nsenter", "time", "flock", "runuser", "doas", "find", "awk", "gawk", "mawk":
		if name == "find" {
			c.printfErr("find: 'standard output': %s\nfind: write error\n", why)
			return 1
		}
		return status
	case "head", "tail":
		c.printfErr("%s: error writing 'standard output': %s\n", name, why)
	case "yes":
		c.printfErr("yes: standard output: %s\n", why)
	case "sort":
		c.printfErr("sort: write failed: 'standard output': %s\nsort: write error\n", why)
		return 2
	case "gzip", "zcat", "bzip2", "xz":
		c.printfErr("\n%s: stdout: %s\n", name, why)
	case "tar":
		c.printfErr("tar: -: Wrote only 4096 of 10240 bytes\ntar: Error is not recoverable: exiting now\n")
		return 2
	case "sed":
		c.printfErr("sed: couldn't write 4096 items to stdout: %s\n", why)
		return 4
	case "curl":
		return 23
	case "xxd":
		c.printfErr("xxd: %s\n", why)
		return 3
	case "openssl":
	case "grep", "egrep", "fgrep", "ls", "dir", "vdir":
		c.printfErr("%s: write error: %s\n", name, why)
		return 2
	default:
		c.printfErr("%s: write error: %s\n", name, why)
	}
	return 1
}

// isBusybox reports whether the program that runs is a link to busybox.
func (c *call) isBusybox() bool { return path.Base(c.file) == "busybox" }

// launch runs a program in a process of its own, or in that of the shell when
// this has nothing else to do.
func (sh *Shell) launch(file string, args []string, inPlace bool, run func(c *call) int) {
	if sh.Host.memoryTaken() > noMemory {
		sh.errorf("fork: Cannot allocate memory")
		sh.status = 254
		return
	}
	ends := sh.ends
	leave := sh.enter(file, args, inPlace)
	c := &call{Shell: sh, args: slices.Clone(args), file: file, replaced: inPlace}
	ctx := sh.ctx
	pid := sh.self
	var stop func()
	sh.ctx, stop = sh.killable(pid, &c.signal)
	restore := sh.interruptible()
	defer func() { // also when it crashes
		restore()
		sh.endSubsts(ends)
		stop()
		sh.ctx = ctx
		leave()
	}()
	status := run(c)
	sh.ctx = ctx
	sh.status = status
	signal := int(c.signal.Load())
	if signal == 0 {
		return
	}
	sh.status = 128 + signal
	if inPlace {
		sh.proc.signal.Store(int32(signal))
		sh.flow = flowExit
		return
	}
	text := strings.Join(args, " ")
	if sh.statement != nil {
		text = sh.commandText(sh.statement)
	}
	sh.reportSignal(pid, signal, text)
}

// reportSignal tells about a command that was killed.
func (sh *Shell) reportSignal(pid, signal int, command string) {
	sh.status = 128 + signal
	text := signalTexts[signal]
	switch {
	case signal == 2 || signal == 13 || text == "" || sh.subst > 0 || sh.proc.signal.Load() != 0:
	case sh.interactive || signal == 15 || sh.dash:
		fmt.Fprintf(sh.err, "%s\n", text)
	default:
		sh.errorf("%5d %-23s %s", pid, text, command)
	}
}

// stays reports whether an uploaded program seems to keep running: anything
// but a small one that does nothing with processes or the network.
func stays(data []byte) bool {
	if len(data) > maxDynamicProgram || bytes.Contains(data, []byte("UPX!")) {
		return true
	}
	for _, name := range []string{"socket", "fork", "daemon", "clone", "listen", "pthread_create", "setsid"} {
		if bytes.Contains(data, append([]byte(name), 0)) {
			return true
		}
	}
	return !bytes.Contains(data[:min(len(data), 4096)], []byte("/ld-")) && len(data) > maxStaticProgram
}

// script runs source text in a shell of its own.
func (c *call) script(name, src string, params []string) int {
	sub := c.becomeShell()
	sub.name, sub.params = name, params
	sub.runScript(src)
	return c.endShell(sub)
}

// becomeShell returns the shell that a program such as bash is.
func (c *call) becomeShell() *Shell {
	sub := c.subshell()
	sub.pid, sub.parent = c.self, c.pid
	if c.replaced && c.self == c.pid {
		sub.parent = c.parent
	}
	sub.proc = &proc{pid: c.self, traps: c.proc.ignored()}
	sub.ctx = sub.proc.begin(c.ctx)
	sub.jobs, sub.subshells, sub.scopes, sub.frames, sub.loops = &jobTable{}, 0, nil, nil, 0
	sub.hashed, sub.through = nil, false
	sub.dash, sub.dashStatus, sub.place, sub.piped = false, 0, "", false
	sub.funcLines = map[string]int{}
	sub.funcs, sub.funcTexts, sub.funcFiles, sub.aliases = map[string]*syntax.Stmt{}, map[string]string{}, map[string]string{}, map[string]string{}
	sub.interactive, sub.name, sub.params, sub.command0 = false, "bash", nil, ""
	sub.opts, sub.shopts, sub.disabled = map[byte]bool{'h': true, 'B': true}, map[string]bool{}, nil
	sub.vars = map[string]expand.Variable{}
	sub.attrs = map[string]string{}
	for name, v := range c.vars {
		if v.Exported {
			sub.vars[name] = v
		}
	}
	level, _ := strconv.Atoi(sub.vars["SHLVL"].Str)
	if c.replaced && !c.piped && !c.through { // the shell before it is gone
		level = max(0, level-1)
	}
	sub.export("SHLVL", itoa(min(level, 998)+1))
	sub.setVar("IFS", expand.Variable{Set: true, Kind: expand.String, Str: " \t\n"})
	sub.line, sub.status = 1, 0
	c.stoppers.Store(c.self, sub.deliver)
	return sub
}

// endShell finishes such a shell and returns its status.
func (c *call) endShell(sub *Shell) int {
	sub.finish()
	sub.proc.closeKept()
	sub.proc.cancel()
	if signal := sub.proc.signal.Load(); signal != 0 {
		c.signal.Store(signal)
	}
	return sub.status
}

// lookup finds a command like execvp, returning bash's status and message if
// it cannot run.
func (sh *Shell) lookup(name string) (file string, status int, message string) {
	if !strings.Contains(name, "/") {
		found := sh.search(name, false)
		if len(found) == 0 {
			return "", 127, "command not found"
		}
		return found[0], 0, ""
	}
	file = sh.abs(name)
	info, err := sh.fs.Stat(sh.cred(), file, true)
	switch {
	case err == vfs.ErrPermission:
		return "", 126, err.Error()
	case err != nil:
		return "", 127, err.Error()
	case info.Kind == vfs.Dir:
		return "", 126, "Is a directory"
	case !sh.fs.Allowed(sh.cred(), file, 1):
		return "", 126, "Permission denied"
	}
	return file, 0, ""
}

// search finds the programs of a name on the path.
func (sh *Shell) search(name string, all bool) []string {
	var found []string
	if name == "" {
		return nil
	}
	dirs, ok := sh.vars["PATH"]
	if !ok || !dirs.Set {
		dirs.Str = "/bin:/usr/bin"
	}
	for dir := range strings.SplitSeq(dirs.Str, ":") {
		file := sh.abs(dir + "/" + name)
		if info, err := sh.fs.Stat(sh.cred(), file, true); err == nil && info.Kind == vfs.File && info.Perm&0o111 != 0 {
			if found = append(found, file); !all {
				break
			}
		}
	}
	return found
}

// abs makes a path absolute. ".." is left to the filesystem, as it depends on
// symlinks.
func (sh *Shell) abs(name string) string {
	if !strings.HasPrefix(name, "/") {
		name = sh.cwd + "/" + name
	}
	// What /proc/self is depends on who asks.
	if rest, ok := strings.CutPrefix(name, "/proc/self/"); ok {
		return "/proc/" + itoa(sh.self) + "/" + rest
	}
	if rest, ok := strings.CutPrefix(name, "/proc/thread-self/"); ok {
		return "/proc/" + itoa(sh.self) + "/task/" + itoa(sh.self) + "/" + rest
	}
	return name
}

// errorf prints an error of the shell itself, prefixed the way bash does.
func (sh *Shell) errorf(format string, args ...any) {
	name := sh.name
	if len(sh.frames) > 0 && !sh.interactive {
		name = sh.currentFile(name)
	}
	prefix := name + ": "
	if !sh.interactive {
		prefix += "line " + itoa(max(sh.line, 1)) + ": "
	}
	if sh.dash {
		sh.dashError(fmt.Sprintf(format, args...))
		return
	}
	fmt.Fprintf(sh.err, prefix+format+"\n", args...)
}

// Redirections.

// descriptor is an open file. Either side may be missing.
type descriptor struct {
	in  io.Reader
	out io.Writer
	end func() // closes it, if that matters to others
}

func (sh *Shell) descriptor(fd int) (descriptor, bool) {
	switch fd {
	case 0:
		return descriptor{in: sh.in}, sh.in != nil
	case 1:
		return descriptor{out: sh.out}, sh.out != nil
	case 2:
		return descriptor{out: sh.err}, sh.err != nil
	}
	d, ok := sh.fds[fd]
	return d, ok
}

// closeUnused closes what exec has taken away.
func (sh *Shell) closeUnused(before map[int]descriptor) {
	for _, d := range before {
		used := d.end == nil || sh.in == d.in || sh.out == d.out || sh.err == d.out
		for _, other := range sh.fds {
			used = used || other.in == d.in && other.out == d.out
		}
		if !used {
			d.end()
		}
	}
}

// keep remembers how to close what exec has opened, for the end of the shell.
func (p *proc) keep(ends []func()) { p.kept = append(p.kept, ends...) }

func (p *proc) closeKept() {
	for _, end := range p.kept {
		end()
	}
	p.kept = nil
}

// closedFile stands for a standard output or error that has been closed.
type closedFile struct{}

func (closedFile) Write([]byte) (int, error) { return 0, vfs.Error("Bad file descriptor") }
func (closedFile) Read([]byte) (int, error)  { return 0, vfs.Error("Bad file descriptor") }

func (sh *Shell) setFD(fd int, d descriptor) {
	switch fd {
	case 0:
		if sh.in = d.in; d.in == nil {
			sh.in = strings.NewReader("")
		}
	case 1:
		if sh.out = d.out; d.out == nil {
			sh.out = closedFile{}
		}
	case 2:
		if sh.err = d.out; d.out == nil {
			sh.err = io.Discard
		}
	default:
		sh.fds = maps.Clone(sh.fds)
		if sh.fds == nil {
			sh.fds = map[int]descriptor{}
		}
		if d.in == nil && d.out == nil {
			delete(sh.fds, fd)
		} else {
			sh.fds[fd] = d
		}
	}
}

func (sh *Shell) redirect(redirs []*syntax.Redirect) bool {
	for _, r := range redirs {
		if !sh.redirectOne(r) {
			return false
		}
	}
	return true
}

func (sh *Shell) redirectOne(r *syntax.Redirect) bool {
	fd := 1
	switch r.Op {
	case syntax.RdrIn, syntax.RdrInOut, syntax.DplIn, syntax.Hdoc, syntax.DashHdoc, syntax.WordHdoc:
		fd = 0
	}
	if r.N != nil {
		if name, ok := strings.CutPrefix(r.N.Value, "{"); ok { // {name}>file
			for fd = 10; ; fd++ {
				if _, used := sh.fds[fd]; !used {
					break
				}
			}
			sh.setString(strings.TrimSuffix(name, "}"), itoa(fd))
		} else {
			n, err := strconv.Atoi(r.N.Value)
			if err != nil || n > 1023 {
				sh.errorf("%s: Bad file descriptor", r.N.Value)
				return false
			}
			fd = n
		}
	}

	if r.Op == syntax.Hdoc || r.Op == syntax.DashHdoc {
		text := ""
		if r.Hdoc != nil {
			var err error
			if text, err = sh.hereDocument(r); err != nil {
				return sh.expandError(err, r.Hdoc)
			}
		}
		sh.setFD(fd, descriptor{in: strings.NewReader(text)})
		return true
	}
	target := ""
	if r.Op == syntax.WordHdoc {
		var ok bool
		if target, ok = sh.literal(r.Word); !ok {
			return false
		}
		sh.setFD(fd, descriptor{in: strings.NewReader(target + "\n")})
		return true
	}
	words, ok := sh.fields([]*syntax.Word{r.Word})
	if !ok {
		return false
	}
	if len(words) != 1 {
		sh.errorf("%s: ambiguous redirect", sh.nodeText(r.Word))
		return false
	}
	target = words[0]
	fail := func(err error) bool {
		if sh.dash {
			sh.dashRedirect(target, r.Op == syntax.RdrIn, err)
			return false
		}
		sh.errorf("%s: %s", readable(target), err)
		return false
	}
	op := r.Op
	if op == syntax.DplOut && target != "-" && strings.Trim(strings.TrimSuffix(target, "-"), "0123456789") != "" {
		op = syntax.RdrAll // >&file
	}
	switch op {
	case syntax.DplIn, syntax.DplOut:
		if target == "-" {
			sh.setFD(fd, descriptor{})
			return true
		}
		number, move := strings.CutSuffix(target, "-")
		n, err := strconv.Atoi(number)
		d, open := sh.descriptor(n)
		if err != nil || !open {
			return fail(vfs.Error("Bad file descriptor"))
		}
		switch fd {
		case 0:
			if d.in == nil {
				d.in = strings.NewReader("")
			}
		case 1, 2:
			if d.out == nil {
				d.out = closedFile{}
			}
		}
		sh.setFD(fd, d)
		if move && n != fd {
			sh.setFD(n, descriptor{})
		}
	case syntax.RdrIn:
		sh.opened = nil
		in, err := sh.open(target)
		if err != nil {
			return fail(err)
		}
		d := descriptor{in: in, end: sh.opened}
		if both, ok := in.(io.Writer); ok {
			d.out = both
		}
		sh.setFD(fd, d)
	case syntax.RdrInOut:
		d, err := sh.openBoth(target)
		if err != nil {
			return fail(err)
		}
		sh.setFD(fd, d)
	default:
		appending := op == syntax.AppOut || op == syntax.AppAll
		if sh.opts['C'] && op == syntax.RdrOut {
			if info, err := sh.fs.Stat(sh.cred(), sh.abs(target), true); err == nil && info.Kind == vfs.File {
				return fail(vfs.Error("cannot overwrite existing file"))
			}
		}
		sh.opened = nil
		out, err := sh.create(target, appending)
		if err != nil {
			return fail(err)
		}
		d := descriptor{out: out, end: sh.opened}
		if both, ok := out.(io.Reader); ok {
			d.in = both
		}
		sh.setFD(fd, d)
		if op == syntax.RdrAll || op == syntax.AppAll {
			sh.setFD(2, d)
		}
	}
	return true
}

const errNoRoute vfs.Error = "No route to host"

// openFD opens the paths that stand for descriptors.
func (sh *Shell) openFD(file string) (d descriptor, special bool, err error) {
	number := ""
	switch {
	case file == "/dev/stdin":
		number = "0"
	case file == "/dev/stdout":
		number = "1"
	case file == "/dev/stderr":
		number = "2"
	case strings.HasPrefix(file, "/dev/fd/"):
		number = file[len("/dev/fd/"):]
	case strings.HasPrefix(file, "/proc/self/fd/"):
		number = file[len("/proc/self/fd/"):]
	case strings.HasPrefix(file, "/proc/"+itoa(sh.self)+"/fd/"):
		number = file[len("/proc/"+itoa(sh.self)+"/fd/"):]
	default:
		return d, false, nil
	}
	n, err := strconv.Atoi(number)
	if err != nil {
		return d, false, nil
	}
	d, ok := sh.descriptor(n)
	if !ok {
		return d, true, vfs.ErrNotExist
	}
	return d, true, nil
}

// open opens a file or device for reading.
func (sh *Shell) open(name string) (io.Reader, error) {
	file := path.Clean(sh.abs(name))
	if d, special, err := sh.openFD(file); special {
		if err != nil {
			return nil, err
		}
		if d.in == nil {
			if sh.tty != nil {
				return sh.tty, nil
			}
			return strings.NewReader(""), nil
		}
		return d.in, nil
	}
	switch {
	case sh.tty != nil && (file == "/dev/tty" || file == "/dev/"+sh.terminal):
		return sh.tty, nil
	case file == "/dev/tty":
		return nil, vfs.Error("No such device or address")
	case !sh.dash && (strings.HasPrefix(file, "/dev/tcp/") || strings.HasPrefix(file, "/dev/udp/")):
		return sh.openNetwork(file)
	case strings.HasPrefix(file, "/dev/"):
		info, err := sh.fs.Stat(sh.cred(), file, true)
		if err == nil && info.Kind == vfs.BlockDevice && sh.fs.Allowed(sh.cred(), file, 4) {
			if disk := sh.rawDisk(path.Base(file)); disk != nil {
				return disk, nil
			}
		}
		if err == nil && info.Kind == vfs.Device {
			switch path.Base(file) {
			case "mem":
				if sh.fs.Allowed(sh.cred(), file, 4) {
					return rawMemory(), nil
				}
			case "null":
				return nullDevice{}, nil
			case "zero", "full":
				return zeros{}, nil
			case "urandom", "random":
				return random{}, nil
			}
		}
	}
	r, err := sh.fs.Open(sh.cred(), sh.abs(name))
	if err != nil {
		return nil, err
	}
	if info, ok := sh.fifoAt(name); ok {
		d, err := sh.openFifo(info, true, false)
		sh.opened = d.end
		return d.in, err
	}
	return &inputFile{r, sh.abs(name)}, nil
}

// openBoth opens a file for reading and writing, as <> does.
func (sh *Shell) openBoth(name string) (descriptor, error) {
	file := path.Clean(sh.abs(name))
	if strings.HasPrefix(file, "/dev/") {
		in, err := sh.open(name)
		if err != nil {
			return descriptor{}, err
		}
		if both, ok := in.(io.Writer); ok {
			return descriptor{in: in, out: both}, nil
		}
		out, _ := sh.create(name, true)
		return descriptor{in: in, out: out}, nil
	}
	if err := sh.fs.Create(sh.cred(), sh.abs(name), 0o666&^sh.umask, false); err != nil {
		return descriptor{}, err
	}
	r, err := sh.fs.Open(sh.cred(), sh.abs(name))
	if err != nil {
		return descriptor{}, err
	}
	if info, ok := sh.fifoAt(name); ok {
		return sh.openFifo(info, true, true)
	}
	f := &openFile{fs: sh.fs, cred: sh.cred(), path: sh.abs(name), r: r}
	return descriptor{in: f, out: f}, nil
}

// openFile reads and writes at one position.
type openFile struct {
	fs   *vfs.FS
	cred vfs.Cred
	path string
	r    vfs.Reader
	pos  int64
}

func (f *openFile) Read(p []byte) (int, error) {
	r, err := f.fs.Open(f.cred, f.path) // it may have changed
	if err != nil {
		r = f.r
	}
	n, err := r.ReadAt(p, f.pos)
	f.pos += int64(n)
	if n > 0 {
		err = nil
	}
	return n, err
}

func (f *openFile) Write(p []byte) (int, error) {
	if err := f.fs.WriteAt(f.cred, f.path, p, f.pos); err != nil {
		return 0, err
	}
	f.pos += int64(len(p))
	return len(p), nil
}

type fullDevice struct{}

func (fullDevice) Write([]byte) (int, error) { return 0, vfs.ErrNoSpace }

// create opens a file or device for writing.
func (sh *Shell) create(name string, appending bool) (io.Writer, error) {
	if name == "" {
		return nil, vfs.ErrNotExist
	}
	file := path.Clean(sh.abs(name))
	if d, special, err := sh.openFD(file); special {
		if err != nil {
			return nil, err
		}
		if d.out == nil {
			if sh.tty != nil {
				return sh.tty, nil
			}
			return io.Discard, nil
		}
		return d.out, nil
	}
	switch {
	case sh.tty != nil && (file == "/dev/tty" || file == "/dev/"+sh.terminal):
		return sh.tty, nil
	case file == "/dev/tty":
		return nil, vfs.Error("No such device or address")
	case file == "/dev/full":
		return fullDevice{}, nil
	case !sh.dash && (strings.HasPrefix(file, "/dev/tcp/") || strings.HasPrefix(file, "/dev/udp/")):
		return sh.openNetwork(file)
	}
	if err := sh.fs.Create(sh.cred(), sh.abs(name), 0o666&^sh.umask, !appending); err != nil {
		return nil, err
	}
	if info, ok := sh.fifoAt(name); ok {
		d, err := sh.openFifo(info, false, true)
		sh.opened = d.end
		return d.out, err
	}
	return &fileWriter{fs: sh.fs, cred: sh.cred(), path: sh.abs(name)}, nil
}

// openNetwork connects /dev/tcp/host/port.
func (sh *Shell) openNetwork(file string) (*connection, error) {
	parts := strings.Split(file, "/")
	if len(parts) != 5 {
		return nil, vfs.ErrNotExist
	}
	c := &call{Shell: sh, args: []string{"bash"}}
	host, port := parts[3], parts[4]
	ip, ok := c.lookupHost(host)
	if !ok {
		sh.errorf("%s: Name or service not known", host)
		return nil, vfs.Error("Invalid argument")
	}
	conn, err := c.dial(ip, host, port)
	if err != nil {
		sh.errorf("connect: %s", err)
	}
	return conn, err
}

type fileWriter struct {
	fs   *vfs.FS
	cred vfs.Cred
	path string
	full bool // the last time something was written
}

func (w *fileWriter) Write(p []byte) (int, error) {
	err := w.write(p)
	w.full = err == vfs.ErrNoSpace
	if err != nil && err != vfs.ErrNotExist { // a file that was deleted while it is open still takes data
		return 0, err
	}
	return len(p), nil
}

func (w *fileWriter) write(p []byte) error {
	// Only zeros, as from /dev/zero: record the size without storing them.
	if len(p) >= 4096 && len(bytes.Trim(p, "\x00")) == 0 {
		return w.fs.Append(w.cred, w.path, nil, int64(len(p)))
	}
	return w.fs.Append(w.cred, w.path, p, 0)
}

// Expansion.

func (sh *Shell) config() *expand.Config {
	return &expand.Config{
		Env:     environ{sh},
		NoUnset: sh.opts['u'],
		CmdSubst: func(w io.Writer, cs *syntax.CmdSubst) error {
			if len(cs.Stmts) == 1 && cs.Stmts[0].Cmd == nil && len(cs.Stmts[0].Redirs) == 1 && cs.Stmts[0].Redirs[0].Op == syntax.RdrIn { // $(<file)
				name, _ := sh.literal(cs.Stmts[0].Redirs[0].Word)
				r, err := sh.open(name)
				if err != nil {
					sh.errorf("%s: %s", name, err)
					sh.status = 1
					return nil
				}
				data, _ := io.ReadAll(io.LimitReader(r, maxSubstitute))
				sh.status = 0
				_, err = w.Write(bytes.ReplaceAll(data, []byte{0}, nil))
				return err
			}
			sub, done := sh.fork(sh.ctx)
			p := new(buffer)
			sub.out = p
			sub.subst++
			sub.depth++
			sub.lastStmts(cs.Stmts)
			done()
			sub.jobs.wait(sh) // they have the output open
			sh.status = sub.status
			_, err := w.Write(bytes.ReplaceAll(p.bytes(), []byte{0}, nil))
			return err
		},
		ProcSubst: sh.procSubst,
	}
}

// expandError reports an expansion that failed, which ends the command line.
func (sh *Shell) expandError(err error, node syntax.Node) bool {
	sh.status = 1
	sh.flow = flowInterrupt
	unset := expand.UnsetParameterError{}
	text := err.Error()
	if sh.dash {
		if errors.As(err, &unset) {
			sh.errorf("%s", unset.Error())
		} else {
			sh.errorf("%s", sh.arithmError(err, node))
		}
		sh.dashStop()
		return false
	}
	switch {
	case errors.As(err, &unset):
		sh.errorf("%s", unset.Error())
		if !sh.interactive {
			sh.status, sh.flow = 127, flowExit
			if sh.command0 == "" || sh.opts['e'] {
				sh.status = 1
			}
		}
	case strings.Contains(text, "readonly variable"):
		sh.errorf("%s", text)
	default:
		sh.errorf("%s", sh.arithmError(err, node))
	}
	return false
}

// arithmError words an error in arithmetic as bash does.
func (sh *Shell) arithmError(err error, node syntax.Node) string {
	expression := ""
	if node != nil {
		syntax.Walk(node, func(n syntax.Node) bool {
			if x, ok := n.(*syntax.ArithmExp); ok && expression == "" {
				expression = sh.nodeText(x.X)
			}
			return expression == ""
		})
		if x, ok := node.(syntax.ArithmExpr); ok && expression == "" {
			expression = sh.nodeText(x)
		}
	}
	text := err.Error()
	switch {
	case strings.Contains(text, "division by zero"):
		token := expression[strings.LastIndexAny(expression, "/%")+1:]
		return fmt.Sprintf("%s: division by 0 (error token is \"%s\")", expression, strings.TrimSpace(token))
	case strings.Contains(text, "value too great for base"):
		number, _, _ := strings.Cut(text, ":")
		return fmt.Sprintf("%s: value too great for base (error token is \"%s\")", expression, number)
	case strings.Contains(text, "exponent less than 0"):
		return expression + ": exponent less than 0 (error token is \"" + expression[strings.LastIndex(expression, "-")+1:] + "\")"
	case strings.Contains(text, "arithmetic syntax error"):
		word, _, _ := strings.Cut(text, ":")
		if at := strings.IndexByte(word, ' '); at >= 0 {
			return fmt.Sprintf("%s: syntax error in expression (error token is \"%s\")", word, strings.TrimSpace(word[at:]))
		}
		return fmt.Sprintf("%s: syntax error: operand expected (error token is \"%s\")", word, word)
	case strings.Contains(text, "recursion level"):
		return text
	case strings.HasPrefix(text, "expansion is too large"), strings.Contains(text, "allocate memory"), strings.Contains(text, "deeper than"):
		return "xrealloc: cannot allocate " + itoa(maxValue*4) + " bytes"
	}
	return text
}

func (sh *Shell) literal(word *syntax.Word) (string, bool) {
	if word == nil {
		return "", true
	}
	if sh.dash && !sh.dashExpands(word) {
		return "", false
	}
	s, err := expand.Literal(sh.config(), sh.orderKeys(word))
	if err != nil {
		return "", sh.expandError(err, word)
	}
	return s, sh.flow == flowNone
}

// orderKeys rewrites references to all elements of an associative array, as
// bash does not sort them.
func (sh *Shell) orderKeys(word *syntax.Word) *syntax.Word {
	convert := func(part syntax.WordPart) syntax.WordPart {
		pe, ok := part.(*syntax.ParamExp)
		if !ok || pe.Length || pe.Param == nil {
			return part
		}
		if pe.Param.Value == "LINENO" && !sh.dash {
			c := *pe // the library takes the position in the text for it
			c.Param = &syntax.Lit{ValuePos: pe.Param.ValuePos, ValueEnd: pe.Param.ValueEnd, Value: "LINE NO"}
			return &c
		}
		if pe.Exp != nil && pe.Exp.Op == syntax.OtherParamOps && !pe.Excl && !sh.dash {
			return quotedParam(pe)
		}
		if pe.Index == nil {
			return part
		}
		index, ok := pe.Index.(*syntax.Word)
		if !ok {
			return part
		}
		if lit := index.Lit(); lit != "@" && lit != "*" {
			return part
		}
		if _, v := (environ{sh}).Get(pe.Param.Value).Resolve(environ{sh}); v.Kind != expand.Associative {
			return part
		}
		kind := "VALUES "
		c := *pe
		if pe.Excl {
			kind, c.Excl = "KEYS ", false
		}
		c.Param = &syntax.Lit{ValuePos: pe.Param.ValuePos, ValueEnd: pe.Param.ValueEnd, Value: kind + pe.Param.Value}
		return &c
	}
	result := word
	replace := func(i int, part syntax.WordPart) {
		if result == word {
			c := *word
			c.Parts = slices.Clone(word.Parts)
			result = &c
		}
		result.Parts[i] = part
	}
	for i, part := range word.Parts {
		if quoted, ok := part.(*syntax.DblQuoted); ok {
			for j, inner := range quoted.Parts {
				if changed := convert(inner); changed != inner {
					c := *quoted
					c.Parts = slices.Clone(quoted.Parts)
					c.Parts[j] = changed
					quoted = &c
					replace(i, quoted)
				}
			}
		} else if changed := convert(part); changed != part {
			replace(i, changed)
		}
	}
	return result
}

// quotedParam rewrites ${name@Q} and its like, which the library quotes in
// another way than bash.
func quotedParam(pe *syntax.ParamExp) syntax.WordPart {
	op := pe.Exp.Word.Lit()
	if !slices.Contains([]string{"Q", "K", "k", "A", "P"}, op) {
		return pe
	}
	c := *pe
	c.Exp = nil
	name := pe.Param.Value
	c.Param = &syntax.Lit{ValuePos: pe.Param.ValuePos, ValueEnd: pe.Param.ValueEnd, Value: "QUOTED " + op + " " + name}
	all := name == "@" || name == "*"
	if index, ok := pe.Index.(*syntax.Word); ok && (index.Lit() == "@" || index.Lit() == "*") {
		all = true
	} else if all {
		c.Index = &syntax.Word{Parts: []syntax.WordPart{&syntax.Lit{ValuePos: pe.Param.ValuePos, ValueEnd: pe.Param.ValueEnd, Value: name}}}
	}
	if all && (op == "A" || op == "K") {
		c.Index = nil
	}
	if all {
		c.Param.Value = "QUOTED " + op + "@ " + name
	}
	return &c
}

// quoted returns the value of such a parameter.
func (sh *Shell) quoted(op, name string) expand.Variable {
	op, all := strings.CutSuffix(op, "@")
	v := expand.Variable{Set: true, Kind: expand.Indexed, List: sh.params}
	positional := name == "@" || name == "*"
	if !positional {
		name, v = sh.resolve(name)
		if v.Kind == expand.Unknown {
			v = (environ{sh}).Get(name)
		}
	}
	str := func(s string) expand.Variable { return expand.Variable{Set: true, Kind: expand.String, Str: s} }
	change := quoteAlways
	switch {
	case !v.IsSet():
		return expand.Variable{}
	case op == "P":
		change = sh.expandPrompt
	case op == "A" && positional:
		return str("set -- " + strings.Join(mapped(sh.params, quoteAlways), " "))
	case op == "A" && v.Kind != expand.String:
		return str(sh.declaration(name, v))
	case op == "A":
		if flags := sh.flags(name, v); flags != "" {
			return str("declare -" + flags + " " + name + "=" + quoteAlways(v.Str))
		}
		return str(name + "=" + quoteAlways(v.Str))
	case all && !positional && v.Kind != expand.String && (op == "K" || op == "k"):
		var items []string
		value := doubleQuote
		if op == "k" {
			value = func(s string) string { return s }
		}
		if v.Kind == expand.Associative {
			for _, key := range hashOrder(slices.Collect(maps.Keys(v.Map))) {
				items = append(items, key, value(v.Map[key]))
			}
			if op == "K" {
				items = append(items, "")
			}
		} else {
			for i, item := range v.List {
				if v.Indexes != nil {
					i = v.Indexes[i]
				}
				items = append(items, itoa(i), value(item))
			}
		}
		if op == "K" {
			return str(strings.Join(items, " "))
		}
		return expand.Variable{Set: true, Kind: expand.Indexed, List: items}
	}
	switch v.Kind {
	case expand.Indexed:
		v.List = mapped(v.List, change)
	case expand.Associative:
		if all {
			var items []string
			for _, key := range hashOrder(slices.Collect(maps.Keys(v.Map))) {
				items = append(items, change(v.Map[key]))
			}
			return expand.Variable{Set: true, Kind: expand.Indexed, List: items}
		}
		v.Map = maps.Clone(v.Map)
		for key, item := range v.Map {
			v.Map[key] = change(item)
		}
	default:
		v.Str = change(v.Str)
	}
	return v
}

func mapped(list []string, change func(string) string) []string {
	changed := make([]string, len(list))
	for i, item := range list {
		changed[i] = change(item)
	}
	return changed
}

// unquoted reports whether a word consists of expansions and plain text only,
// so that the result is a pattern.
func unquoted(word *syntax.Word) bool {
	expands := false
	for _, part := range word.Parts {
		switch part := part.(type) {
		case *syntax.ParamExp, *syntax.CmdSubst:
			expands = true
		case *syntax.Lit:
			if strings.Contains(part.Value, `\`) {
				return false
			}
		default:
			return false
		}
	}
	return expands
}

func (sh *Shell) fields(words []*syntax.Word) ([]string, bool) {
	var fields []string
	size := 0
	add := func(items ...string) bool {
		for _, item := range items {
			if size += len(item) + 16; size > 4<<20 {
				return false
			}
			fields = append(fields, item)
		}
		return true
	}
	if sh.dash {
		for _, word := range words {
			if !sh.dashExpands(word) {
				return nil, false
			}
		}
	}
	cfg := sh.config()
	for _, word := range words {
		word = sh.orderKeys(word)
		if sh.opts['f'] || !hasGlob(word) {
			loose := !sh.opts['f'] && unquoted(word)
			for field, err := range expand.FieldsSeq(cfg, word) {
				if err != nil {
					return nil, sh.expandError(err, word)
				}
				items := []string{field}
				if loose && pattern.HasMeta(field, 0) {
					items = sh.glob(field)
				}
				if !add(items...) {
					return nil, sh.tooLong()
				}
			}
			if sh.flow != flowNone {
				return nil, false
			}
			continue
		}
		split := *word
		parts := func(yield func(*syntax.Word, error) bool) { yield(word, nil) }
		if !sh.dash {
			syntax.SplitBraces(&split)
			parts = expand.BracesSeq(cfg, &split)
		}
		for part, err := range parts {
			if err != nil {
				return nil, sh.expandError(err, word)
			}
			pat, err := expand.Pattern(cfg, part)
			if err != nil {
				return nil, sh.expandError(err, word)
			}
			found := sh.glob(pat)
			if len(found) == 0 && sh.shopts["failglob"] {
				sh.errorf("no match: %s", unescape(pat))
				sh.status, sh.flow = 1, flowInterrupt
				return nil, false
			}
			if !add(found...) {
				return nil, sh.tooLong()
			}
		}
	}
	return fields, true
}

func (sh *Shell) tooLong() bool {
	sh.errorf("Argument list too long")
	sh.status = 126
	return false
}

// arithm evaluates arithmetic; an error ends the command line.
func (sh *Shell) arithm(x syntax.ArithmExpr) int {
	n, err := expand.Arithm(sh.config(), x)
	if err != nil {
		sh.expandError(err, x)
		return 0
	}
	return n
}

// arithmIn does it for a command, which only fails.
func (sh *Shell) arithmIn(prefix string, x syntax.ArithmExpr) (int, bool) {
	n, err := expand.Arithm(sh.config(), x)
	if err != nil {
		sh.errorf("%s%s", prefix, sh.arithmError(err, x))
		return 0, false
	}
	return n, true
}

// number evaluates arithmetic in a string.
func (sh *Shell) integer(text string) (int, bool) {
	text = strings.TrimSpace(text)
	if text == "" {
		return 0, true
	}
	if n, err := strconv.Atoi(text); err == nil && (text == "0" || text[0] != '0') {
		return n, true
	}
	x, err := syntax.NewParser().Arithmetic(strings.NewReader(text))
	if err != nil {
		sh.errorf("%s: syntax error: operand expected (error token is \"%s\")", text, text)
		return 0, false
	}
	return sh.arithmIn("", x)
}

// hereDocument expands the text of a here-document.
func (sh *Shell) hereDocument(r *syntax.Redirect) (string, error) {
	literal := slices.ContainsFunc(r.Word.Parts, func(part syntax.WordPart) bool {
		lit, plain := part.(*syntax.Lit)
		return !plain || strings.Contains(lit.Value, `\`)
	})
	expanded := func(word *syntax.Word) (string, error) {
		if literal {
			if text := word.Lit(); text != "" {
				return text, nil
			}
		}
		return expand.Document(sh.config(), word)
	}
	if r.Op != syntax.DashHdoc {
		return expanded(r.Hdoc)
	}
	// Tabs at the start of a line do not count.
	var text strings.Builder
	var line []syntax.WordPart
	for _, part := range r.Hdoc.Parts {
		lit, ok := part.(*syntax.Lit)
		if !ok {
			line = append(line, part)
			continue
		}
		for i, piece := range strings.Split(lit.Value, "\n") {
			if i > 0 {
				s, err := expanded(&syntax.Word{Parts: line})
				if err != nil {
					return "", err
				}
				text.WriteString(s + "\n")
				line = nil
			}
			if len(line) == 0 {
				piece = strings.TrimLeft(piece, "\t")
			}
			line = append(line, &syntax.Lit{Value: piece})
		}
	}
	s, err := expanded(&syntax.Word{Parts: line})
	return text.String() + s, err
}

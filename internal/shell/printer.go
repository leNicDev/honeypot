package shell

import (
	"strings"

	"mvdan.cc/sh/v3/syntax"
)

// functionPrinter lays out commands like print_cmd.c of bash, for "declare -f".
type functionPrinter struct {
	strings.Builder
	src      string // which the positions refer to
	inside   int    // functions; outside, everything is on one line
	indent   int
	skip     bool // the indentation of the next command
	heredocs []*syntax.Redirect
	heredoc  bool // one has just been printed
	depth    int
}

func (p *functionPrinter) text(from, to syntax.Pos) string {
	a, b := int(from.Offset()), int(to.Offset())
	if !from.IsValid() || !to.IsValid() || a > b || b > len(p.src) {
		return ""
	}
	return p.src[a:b]
}

func (p *functionPrinter) newline(s string) {
	p.WriteString("\n" + strings.Repeat(" ", p.indent) + s)
}

func (p *functionPrinter) semicolon() {
	if s := p.String(); s != "" && !strings.HasSuffix(s, "&") && !strings.HasSuffix(s, "\n") {
		p.WriteString(";")
	}
}

func (p *functionPrinter) deferred(after string) {
	for _, r := range p.heredocs {
		p.WriteString("\n")
		if r.Hdoc != nil {
			body := p.text(r.Hdoc.Pos(), r.Hdoc.End())
			if r.Op == syntax.DashHdoc {
				lines := strings.SplitAfter(body, "\n")
				for i := range lines {
					lines[i] = strings.TrimLeft(lines[i], "\t")
				}
				body = strings.Join(lines, "")
			}
			p.WriteString(body)
		}
		if end := hereEnd(p.text(r.Word.Pos(), r.Word.End())); !strings.HasSuffix(p.String(), "\n"+end) {
			p.WriteString(end)
		}
		p.WriteString("\n")
		p.heredoc = true
	}
	if len(p.heredocs) > 0 && after != "" && after != ";" {
		p.WriteString(after)
	}
	p.heredocs = nil
}

func hereEnd(word string) string { return strings.NewReplacer(`"`, "", "'", "", `\`, "").Replace(word) }

func (p *functionPrinter) word(w *syntax.Word) {
	if w != nil {
		p.pieces(w.Pos(), w.End(), w)
	}
}

// pieces prints source text, with the commands in $(...) in the usual layout.
func (p *functionPrinter) pieces(from, to syntax.Pos, node syntax.Node) {
	at := from
	syntax.Walk(node, func(n syntax.Node) bool {
		sub, ok := n.(*syntax.CmdSubst)
		if !ok || p.text(sub.Left, sub.Right) == "" || !strings.HasPrefix(p.text(sub.Left, sub.Right), "$(") || len(sub.Stmts) == 0 {
			return true
		}
		if single := sub.Stmts[0]; len(sub.Stmts) == 1 && single.Cmd == nil && len(single.Redirs) == 1 {
			return true // $(<file)
		}
		p.WriteString(p.text(at, sub.Left) + "$(")
		inner := functionPrinter{src: p.src, depth: p.depth + 1, skip: true}
		inner.list(sub.Stmts)
		p.WriteString(strings.TrimSuffix(inner.String(), "\n"))
		at = sub.Right
		return false
	})
	p.WriteString(p.text(at, to))
}

func (p *functionPrinter) words(list []*syntax.Word, between string) {
	for i, w := range list {
		if i > 0 {
			p.WriteString(between)
		}
		p.word(w)
	}
}

func (p *functionPrinter) list(stmts []*syntax.Stmt) {
	for i, st := range stmts {
		if i > 0 {
			switch before := stmts[i-1]; {
			case before.Background:
				p.WriteString(" ")
				p.skip = true
			default:
				if len(p.heredocs) > 0 {
					p.deferred(";")
				} else if !p.heredoc {
					p.WriteString(";")
				} else {
					p.heredoc = false
				}
				if p.inside > 0 {
					p.WriteString("\n")
				} else {
					p.WriteString(" ")
				}
			}
		}
		p.stmt(st)
		if st.Background {
			p.WriteString(" &")
		}
	}
}

func (p *functionPrinter) stmt(st *syntax.Stmt) {
	if p.depth++; p.depth > maxDepth {
		return
	}
	defer func() { p.depth-- }()
	if p.skip {
		p.skip = false
	} else {
		p.WriteString(strings.Repeat(" ", p.indent))
	}
	if st.Negated {
		p.WriteString("! ")
	}
	if st.Cmd != nil {
		p.command(st.Cmd)
	}
	for i, r := range st.Redirs {
		if st.Cmd != nil || i > 0 {
			p.WriteString(" ")
		}
		p.redirect(r)
	}
}

func (p *functionPrinter) redirect(r *syntax.Redirect) {
	fd := ""
	if r.N != nil {
		fd = r.N.Value
	}
	target := p.text(r.Word.Pos(), r.Word.End())
	duplicate := func(standard string) {
		if target == "-" {
			p.WriteString(cmpOr(fd, standard) + ">&-")
			return
		}
		p.WriteString(cmpOr(fd, standard) + r.Op.String() + target)
	}
	switch r.Op {
	case syntax.Hdoc, syntax.DashHdoc:
		p.WriteString(fd + r.Op.String() + target)
		p.heredocs = append(p.heredocs, r)
		return
	case syntax.DplOut:
		if fd == "" && strings.Trim(strings.TrimSuffix(target, "-"), "0123456789") != "" && !strings.HasPrefix(target, "$") {
			p.WriteString("&> ")
			p.word(r.Word)
			return
		}
		if strings.HasPrefix(target, "$") {
			duplicate("")
		} else {
			duplicate("1")
		}
		return
	case syntax.DplIn:
		duplicate("0")
		return
	case syntax.RdrOut, syntax.AppOut, syntax.RdrClob:
		if fd == "1" {
			fd = ""
		}
	case syntax.RdrIn:
		if fd == "0" {
			fd = ""
		}
	case syntax.RdrInOut:
		fd = cmpOr(fd, "0")
	}
	p.WriteString(fd + r.Op.String() + " ")
	p.word(r.Word)
}

// block prints a list between do and done or the like.
func (p *functionPrinter) block(stmts []*syntax.Stmt) {
	p.indent += 4
	p.list(stmts)
	p.deferred("")
	p.indent -= 4
	p.semicolon()
}

// condition prints a list after if or while.
func (p *functionPrinter) condition(stmts []*syntax.Stmt) {
	p.skip = true
	p.list(stmts)
	p.deferred("")
	p.semicolon()
}

func (p *functionPrinter) ifClause(cmd *syntax.IfClause) {
	p.WriteString("if ")
	p.condition(cmd.Cond)
	p.WriteString(" then\n")
	p.block(cmd.Then)
	if next := cmd.Else; next != nil {
		p.newline("else\n")
		p.indent += 4
		if len(next.Cond) > 0 {
			p.WriteString(strings.Repeat(" ", p.indent))
			p.ifClause(next)
		} else {
			p.list(next.Then)
			p.deferred("")
		}
		p.indent -= 4
		p.semicolon()
	}
	p.newline("fi")
}

func (p *functionPrinter) command(cmd syntax.Command) {
	loop := func(do []*syntax.Stmt) {
		p.newline("do\n")
		p.block(do)
		p.newline("done")
	}
	switch cmd := cmd.(type) {
	case *syntax.CallExpr:
		for i, a := range cmd.Assigns {
			if i > 0 {
				p.WriteString(" ")
			}
			p.pieces(a.Pos(), a.End(), a)
		}
		if len(cmd.Assigns) > 0 && len(cmd.Args) > 0 {
			p.WriteString(" ")
		}
		p.words(cmd.Args, " ")
	case *syntax.DeclClause:
		p.WriteString(cmd.Variant.Value)
		for _, a := range cmd.Args {
			p.WriteString(" ")
			p.pieces(a.Pos(), a.End(), a)
		}
	case *syntax.LetClause:
		p.WriteString("let")
		for _, x := range cmd.Exprs {
			p.WriteString(" " + p.text(x.Pos(), x.End()))
		}
	case *syntax.ArithmCmd:
		p.WriteString(p.text(cmd.Left, cmd.Right) + "))")
	case *syntax.TestClause:
		p.WriteString("[[ ")
		p.test(cmd.X)
		p.WriteString(" ]]")
	case *syntax.BinaryCmd:
		p.skip = true
		p.stmt(cmd.X)
		switch {
		case cmd.Op == syntax.Pipe || cmd.Op == syntax.PipeAll:
			if cmd.Op == syntax.PipeAll {
				p.WriteString(" 2>&1")
			}
			p.WriteString(" |")
			if len(p.heredocs) > 0 {
				p.deferred(" ")
			}
			p.WriteString(" ")
		case len(p.heredocs) > 0:
			p.deferred(" " + cmd.Op.String() + " ")
		default:
			p.WriteString(" " + cmd.Op.String() + " ")
		}
		p.skip = true
		p.stmt(cmd.Y)
	case *syntax.Subshell:
		p.WriteString("( ")
		p.skip = true
		p.list(cmd.Stmts)
		p.deferred("")
		p.WriteString(" )")
	case *syntax.Block:
		p.WriteString("{ ")
		if p.inside == 0 {
			p.skip = true
			p.list(cmd.Stmts)
			p.deferred("")
			p.semicolon()
			p.WriteString(" }")
			return
		}
		p.WriteString("\n")
		p.indent += 4
		p.list(cmd.Stmts)
		p.deferred("")
		p.indent -= 4
		p.newline("}")
	case *syntax.IfClause:
		p.ifClause(cmd)
	case *syntax.WhileClause:
		p.WriteString(map[bool]string{false: "while ", true: "until "}[cmd.Until])
		p.condition(cmd.Cond)
		p.WriteString(" do\n")
		p.block(cmd.Do)
		p.newline("done")
	case *syntax.ForClause:
		word := "for "
		if cmd.Select {
			word = "select "
		}
		switch l := cmd.Loop.(type) {
		case *syntax.WordIter:
			p.WriteString(word + l.Name.Value + " in ")
			if l.InPos.IsValid() {
				p.words(l.Items, " ")
			} else {
				p.WriteString(`"$@"`)
			}
			p.WriteString(";")
		case *syntax.CStyleLoop:
			parts := strings.SplitN(strings.TrimPrefix(p.text(l.Lparen, l.Rparen), "(("), ";", 3)
			for i := range parts {
				parts[i] = cmpOr(strings.TrimLeft(parts[i], " \t\n"), "1")
			}
			p.WriteString("for ((" + strings.Join(parts, "; ") + "))")
		}
		loop(cmd.Do)
	case *syntax.CaseClause:
		p.WriteString("case ")
		p.word(cmd.Word)
		p.WriteString(" in ")
		p.indent += 4
		for _, item := range cmd.Items {
			p.newline("")
			p.words(item.Patterns, " | ")
			p.WriteString(")\n")
			p.indent += 4
			p.list(item.Stmts)
			p.indent -= 4
			p.deferred("")
			p.newline(item.Op.String())
		}
		p.indent -= 4
		p.newline("esac")
	case *syntax.TimeClause:
		p.WriteString("time ")
		if cmd.PosixFormat {
			p.WriteString("-p ")
		}
		if cmd.Stmt != nil {
			p.skip = true
			p.stmt(cmd.Stmt)
		}
	case *syntax.CoprocClause:
		name := "COPROC"
		if cmd.Name != nil {
			name = p.text(cmd.Name.Pos(), cmd.Name.End())
		}
		p.WriteString("coproc " + name + " ")
		p.skip = true
		p.stmt(cmd.Stmt)
	case *syntax.FuncDecl:
		p.WriteString("function ")
		p.function(cmd.Name.Value, cmd.Body)
	}
}

func (p *functionPrinter) test(x syntax.TestExpr) {
	switch x := x.(type) {
	case *syntax.Word:
		p.word(x)
	case *syntax.UnaryTest:
		p.WriteString(x.Op.String() + " ")
		p.test(x.X)
	case *syntax.BinaryTest:
		p.test(x.X)
		p.WriteString(" " + x.Op.String() + " ")
		p.test(x.Y)
	case *syntax.ParenTest:
		p.WriteString("( ")
		p.test(x.X)
		p.WriteString(" )")
	}
}

func (p *functionPrinter) function(name string, body *syntax.Stmt) {
	p.WriteString(name + " () \n" + strings.Repeat(" ", p.indent) + "{ \n")
	p.inside++
	p.indent += 4
	if block, ok := body.Cmd.(*syntax.Block); ok {
		p.list(block.Stmts)
	} else {
		p.list([]*syntax.Stmt{{Position: body.Position, Cmd: body.Cmd}})
	}
	p.deferred("")
	p.indent -= 4
	p.inside--
	p.newline("}")
	for _, r := range body.Redirs {
		p.WriteString(" ")
		p.redirect(r)
	}
}

// commandText prints a command the way bash lists its jobs.
func (sh *Shell) commandText(st *syntax.Stmt) string {
	if sh.source(st.Pos(), st.End()) == "" {
		return sh.nodeText(st)
	}
	p := functionPrinter{src: sh.text, skip: true}
	p.stmt(st)
	return p.String()
}

// functionText prints a function in bash's layout.
func (sh *Shell) functionText(name string) string {
	p := functionPrinter{src: sh.funcTexts[name]}
	p.function(name, sh.funcs[name])
	return p.String() + "\n"
}

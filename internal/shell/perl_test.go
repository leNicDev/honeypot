package shell

import (
	"bytes"
	"context"
	"os"
	"strings"
	"testing"
	"time"
)

func FuzzPerl(f *testing.F) {
	data, _ := os.ReadFile(recordedFile)
	for line := range strings.Lines(string(data)) {
		if _, src, ok := strings.Cut(line, "perl -e '"); ok {
			src, _, _ = strings.Cut(src, "'")
			f.Add(strings.NewReplacer(`\"`, `"`, `\\`, `\`).Replace(src))
		}
	}
	f.Fuzz(func(t *testing.T, src string) {
		ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
		defer cancel()
		var out bytes.Buffer
		sh := newSession("root").newShell(ctx, strings.NewReader("x\n"), &out, &out, nil, nil)
		begin := time.Now()
		perlCommand(&call{Shell: sh, args: []string{"perl", "-we", src}})
		if took := time.Since(begin); took > 3*time.Second {
			t.Errorf("runs for %s", took)
		}
	})
}

func FuzzBacktracking(f *testing.F) {
	for _, s := range []string{`(a*)*b`, `^(?<x>\w+)\s\k<x>$`, `(?i)[^a-c\d]+?(?=x)`, `\b(a|b(?:c|d){2,3})\1`, `(?<!a)b\Z|\x41`, `(?>a+)[[:alpha:]]`} {
		f.Add(s, "ims", "aaaa abc abc bcdbcd x")
	}
	f.Fuzz(func(t *testing.T, expression, flags, text string) {
		e, problem := btCompile(expression, flags)
		if problem != "" {
			return
		}
		type tooLong struct{}
		defer func() {
			if r := recover(); r != nil && r != any(tooLong{}) {
				panic(r)
			}
		}()
		steps := 0
		m := e.match(text, 0, func() {
			if steps++; steps > 100_000 {
				panic(tooLong{})
			}
		})
		for i := 0; i < len(m); i += 2 {
			if m[i] > m[i+1] && m[i+1] >= 0 && i > 0 || m[i] > len(text) || m[i+1] > len(text) {
				t.Errorf("%q in %q: %v", expression, text, m)
			}
		}
	})
}

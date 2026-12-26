package shell

import (
	"errors"
	"math/rand/v2"
	"regexp"
	"strconv"
	"strings"

	"mvdan.cc/sh/v3/pattern"
	"mvdan.cc/sh/v3/syntax"

	"honeypot/internal/vfs"
)

const maxGlobMatches = 10_000

// hasGlob reports whether a word contains an unquoted *, ? or [.
func hasGlob(word *syntax.Word) bool {
	for _, part := range word.Parts {
		if lit, ok := part.(*syntax.Lit); ok && pattern.HasMeta(lit.Value, 0) {
			return true
		}
	}
	return false
}

// match reports whether s matches a whole shell pattern.
func match(pat, s string) bool {
	expr, err := pattern.Regexp(pat, pattern.EntireString|pattern.GlobLeadingDot)
	if err != nil {
		return pat == s
	}
	rx, err := regexp.Compile(expr)
	return err == nil && rx.MatchString(s)
}

// match does it with the options of the shell. In [[ ]], extglob is always on.
func (sh *Shell) match(pat, s string) bool {
	mode := pattern.EntireString | pattern.GlobLeadingDot
	if sh.shopts["nocasematch"] {
		mode |= pattern.NoGlobCase
	}
	return matchMode(pat, s, mode|pattern.ExtendedOperators)
}

func matchMode(pat, s string, mode pattern.Mode) bool {
	expr, err := pattern.Regexp(pat, mode)
	negated := &pattern.NegExtGlobError{}
	if errors.As(err, &negated) && len(negated.Groups) > 0 {
		// !(a|b) cannot be a regular expression. Try all ways to split s.
		group := negated.Groups[0]
		before, inner, after := pat[:group.Start], pat[group.Start:group.End], pat[group.End:]
		inner = "@" + strings.TrimPrefix(inner, "!")
		for i := range len(s) + 1 {
			if before != "" && !matchMode(before, s[:i], mode) || before == "" && i > 0 {
				continue
			}
			for j := i; j <= len(s); j++ {
				if !matchMode(inner, s[i:j], mode) && matchMode(after, s[j:], mode) {
					return true
				}
			}
		}
		return false
	}
	if err != nil {
		return pat == s
	}
	rx, err := regexp.Compile(expr)
	return err == nil && rx.MatchString(s)
}

// glob expands a pattern to the matching paths, or to itself if there are
// none. The expander's own globbing follows the rules of the host system.
func (sh *Shell) glob(pat string) []string {
	bases := []string{""}
	mode := pattern.EntireString | pattern.GlobLeadingDot
	if sh.shopts["extglob"] {
		mode |= pattern.ExtendedOperators
	}
	if sh.shopts["nocaseglob"] {
		mode |= pattern.NoGlobCase
	}
	if sh.shopts["globstar"] && strings.Contains(pat, "**") {
		return sh.globAll(pat, mode)
	}
	segments := strings.Split(pat, "/")
	for i, segment := range segments {
		last := i == len(segments)-1
		var next []string
		for _, base := range bases {
			if !pattern.HasMeta(segment, 0) {
				name := base + unescape(segment)
				if !last {
					name += "/"
				} else if _, err := sh.fs.Stat(sh.cred(), sh.abs(name), false); err != nil {
					continue
				}
				next = append(next, name)
				continue
			}
			entries, err := sh.fs.ReadDir(sh.cred(), sh.abs(base))
			if err != nil || !sh.alive() {
				continue
			}
			for _, entry := range entries {
				if strings.HasPrefix(entry.Name, ".") && !strings.HasPrefix(segment, ".") && !sh.shopts["dotglob"] || !matchMode(segment, entry.Name, mode) {
					continue
				}
				name := base + entry.Name
				if !last {
					if entry.Kind != vfs.Dir && entry.Kind != vfs.Symlink {
						continue
					}
					name += "/"
				}
				next = append(next, name)
			}
		}
		bases = next[:min(len(next), maxGlobMatches)]
	}
	if len(bases) == 0 && !sh.shopts["nullglob"] && !sh.shopts["failglob"] {
		return []string{unescape(pat)}
	}
	return bases
}

// globAll expands patterns with **, which stands for any directories.
func (sh *Shell) globAll(pat string, mode pattern.Mode) []string {
	before, after, _ := strings.Cut(pat, "**")
	after = strings.TrimPrefix(after, "/")
	var found []string
	var walk func(dir string, depth int)
	walk = func(dir string, depth int) {
		entries, _ := sh.fs.ReadDir(sh.cred(), sh.abs(dir))
		for _, entry := range entries {
			if strings.HasPrefix(entry.Name, ".") || len(found) >= maxGlobMatches || !sh.alive() {
				continue
			}
			if after == "" || !strings.Contains(after, "/") && matchMode(after, entry.Name, mode) {
				found = append(found, dir+entry.Name)
			}
			if entry.Kind == vfs.Dir && depth < 50 {
				walk(dir+entry.Name+"/", depth+1)
			}
		}
	}
	walk(before, 0)
	if len(found) == 0 && !sh.shopts["nullglob"] {
		return []string{unescape(pat)}
	}
	return found
}

// unescape removes the backslashes that quote pattern characters.
func unescape(pat string) string {
	var b strings.Builder
	for i := 0; i < len(pat); i++ {
		if pat[i] == '\\' && i+1 < len(pat) {
			i++
		}
		b.WriteByte(pat[i])
	}
	return b.String()
}

func itoa(n int) string { return strconv.Itoa(n) }

func randomInt(n int) int { return rand.IntN(n) }

func boolStatus(ok bool) int {
	if ok {
		return 0
	}
	return 1
}

type zeros struct{}

func (zeros) Read(p []byte) (int, error) { clear(p); return len(p), nil }

type random struct{}

func (random) Read(p []byte) (int, error) {
	for i := range p {
		p[i] = byte(rand.Uint32())
	}
	return len(p), nil
}

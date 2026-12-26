package shell

import (
	"context"
	"io"
	"maps"
	"slices"
	"strings"
	"testing"
	"time"
)

// Every program is called with every short option and several long ones. It
// may complain, but must neither crash nor go on forever.
func TestEveryOption(t *testing.T) {
	if testing.Short() {
		t.Skip("takes a while")
	}
	t.Parallel()
	skip := []string{"reboot", "poweroff", "halt", "shutdown", "init", "telinit"}
	names := slices.Sorted(maps.Keys(commands))
	for at := 0; at < len(names); at += 25 {
		group := names[at:min(at+25, len(names))]
		t.Run(group[0], func(t *testing.T) {
			t.Parallel()
			for _, name := range group {
				if slices.Contains(skip, name) {
					continue
				}
				s := newSession("root")
				call := func(words ...string) {
					ctx, cancel := context.WithTimeout(t.Context(), 100*time.Millisecond)
					defer cancel()
					defer func() {
						if e := recover(); e != nil {
							t.Errorf("%s %q: %v", name, words, e)
						}
					}()
					done := make(chan struct{})
					go func() {
						defer close(done)
						defer func() {
							if e := recover(); e != nil {
								t.Errorf("%s %q: %v", name, words, e)
							}
						}()
						_, _ = s.Exec(ctx, "cd /tmp; echo a b > f; mkdir -p d; "+name+" "+strings.Join(words, " "), strings.NewReader("1 2\nx\n"), io.Discard, io.Discard, nil, nil)
					}()
					select {
					case <-done:
					case <-time.After(20 * time.Second):
						t.Fatalf("%s %q does not end", name, words)
					}
				}
				for option := byte('0'); option <= 'z'; option++ {
					if option > '9' && option < 'A' || option > 'Z' && option < 'a' {
						continue
					}
					call("-" + string(option))
					call("-"+string(option), "f", "d")
				}
				for _, words := range [][]string{{}, {"f"}, {"-"}, {"--"}, {"''"}, {"--x="}, {"--color", "f"}, {"-1", "-2", "-3"}, {"99999999999999999999"}, {"f", "f", "f", "f"}} {
					call(words...)
				}
				s.Close()
			}
		})
	}
}

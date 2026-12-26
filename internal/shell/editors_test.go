package shell

import (
	"context"
	"fmt"
	"io"
	"math/rand/v2"
	"strings"
	"testing"
	"time"

	"honeypot/internal/vfs"
)

// typed runs a command on a terminal, types the keys once it has started, and
// returns what it has printed.
func typed(t *testing.T, s *Session, command string, width, height int, keys ...string) string {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	in, w := io.Pipe()
	show := &screen{}
	tty := NewTTY(ctx, struct {
		io.Reader
		io.Writer
	}{in, show}, width, height)
	go tty.Pump()
	done := make(chan struct{})
	go func() {
		defer close(done)
		s.Exec(ctx, command, tty, tty, tty, tty, map[string]string{"TERM": "xterm-256color"})
	}()
	go func() {
		time.Sleep(30 * time.Millisecond)
		for _, k := range keys {
			if _, err := io.WriteString(w, k); err != nil {
				return
			}
			time.Sleep(2 * time.Millisecond)
		}
		time.Sleep(300 * time.Millisecond)
		w.Close()
		time.Sleep(time.Second)
		cancel() // like the server when the connection ends
	}()
	select {
	case <-done:
	case <-time.After(20 * time.Second):
		t.Errorf("%s does not end after %q", command, keys)
	}
	cancel()
	w.Close()
	show.mu.Lock()
	defer show.mu.Unlock()
	return show.text.String()
}

func TestEditing(t *testing.T) {
	t.Parallel()
	tests := []struct {
		command string
		keys    []string
		want    string // in /tmp/f
	}{
		{"nano /tmp/f", []string{"one\rtwo", "\x18", "y", "\r"}, "one\ntwo\n"},
		{"printf 'a\\nb\\nc\\n' > /tmp/f; nano /tmp/f", []string{"\x0b", "\x1b[B", "\x15", "\x0f", "\r", "\x18"}, "b\na\nc\n"},
		{"printf 'a\\nb\\n' > /tmp/f; nano /tmp/f", []string{"x", "\x18", "n"}, "a\nb\n"},
		{"vim /tmp/f", []string{"ione\rtwo\x1b", ":wq\r"}, "one\ntwo\n"},
		{"seq 9 > /tmp/f; vi /tmp/f", []string{"3Gdd", "p", "ggdj", "u", "\x12", "G", "yyP", "ZZ"}, "4\n3\n5\n6\n7\n8\n9\n9\n"},
		{"echo 'a b c' > /tmp/f; vim /tmp/f", []string{"wcwxyz\x1b", "0x", "A!\x1b", ".", ":x\r"}, " xyz c!!\n"},
		{"seq 5 > /tmp/f; vim /tmp/f", []string{":%s/[24]/x&/\r", ":1,2d\r", ":w\r", ":q\r"}, "3\nx4\n5\n"},
		{"seq 3 > /tmp/f; vim /tmp/f", []string{"dG", ":q!\r"}, "1\n2\n3\n"},
		{"echo 'f(a, b)' > /tmp/f; vim /tmp/f", []string{"fadi(", "ix\x1b", ":wq\r"}, "f(x)\n"},
		{"printf 'a\\nb\\na\\n' > /tmp/f; vim /tmp/f", []string{"qqIx\x1bjq", "2@q", ":g/xa/d\r", "ZZ"}, "xb\n"},
		{"echo old > /tmp/f; EDITOR=nano sudoedit /tmp/f", []string{"\x0bnew", "\x18", "y", "\r"}, "new\n"},
		{"EDITOR=nano crontab -e; crontab -l | tail -n 1 > /tmp/f", []string{"1 2 * * * x\r", "\x18", "y", "\r"}, "# m h  dom mon dow   command\n"},
	}
	for _, tt := range tests {
		t.Run(tt.command, func(t *testing.T) {
			t.Parallel()
			s := newSession("root")
			shown := typed(t, s, tt.command, 80, 24, tt.keys...)
			if got := s.machine.read("/tmp/f"); got != tt.want {
				t.Errorf("the file has %q, want %q\nscreen: %q", got, tt.want, shown)
			}
		})
	}
}

// Whatever is typed and however small the window is, nothing crashes or goes
// on after the connection is gone.
func TestFullScreenProgramsWithNoise(t *testing.T) {
	t.Parallel()
	keys := strings.Split("a|b|0|$|\x1b|\r|\x7f|\t| |/|?|:|n|N|g|G|d|y|p|P|u|U|.|w|e|x|X|i|o|O|c|s|v|V|\x16|q|@|m|'|`|%|{|}|(|)|f|t|;|J|~|>|<|=|r|R|z|Z|*|#|&|!|\"|+|-|1|9|99|\x01|\x02|\x03|\x04|\x05|\x06|\x07|\x08|\x0b|\x0c|\x0e|\x0f|\x10|\x11|\x12|\x13|\x14|\x15|\x17|\x18|\x19|\x1a|\x1c|\x1d|\x1e|\x1f|\x1b[A|\x1b[B|\x1b[C|\x1b[D|\x1b[H|\x1b[F|\x1b[5~|\x1b[6~|\x1b[3~|\x1b[2~|\x1bOP|\x1b[M|\x1b[200~|\x1b[201~|ä|漢|\xff|%s/a/b/g\r|:g/./m0\r|:1,$j\r|:sort\r|:e /etc\r|:set nu\r|:norm x\r|:%!sort\r", "|")
	keys = append(keys, "|", "\x1b|")
	programs := []string{"nano /tmp/f", "vim /tmp/f", "vim /etc", "less /tmp/f", "less -N /etc/passwd", "more /tmp/f", "man ls", "journalctl", "systemctl list-units", "top", "EDITOR=nano crontab -e", "visudo", "python3", "select-editor"}
	for i, program := range programs {
		for round := range 4 {
			t.Run(fmt.Sprintf("%s %d", program, round), func(t *testing.T) {
				t.Parallel()
				random := rand.New(rand.NewPCG(uint64(i), uint64(round)))
				var pressed []string
				for range 150 {
					pressed = append(pressed, keys[random.IntN(len(keys))])
				}
				size := [][2]int{{80, 24}, {1, 1}, {7, 3}, {300, 100}}[round]
				s := newSession("root")
				s.machine.fs.Put("/tmp/f", vfs.Info{Perm: 0o644, ModTime: time.Now()}, strings.Repeat("abc äöü 漢字 \x01\x00\t(x) {y}\n\n", 40)+strings.Repeat("long ", 300))
				typed(t, s, program, size[0], size[1], pressed...)
			})
		}
	}
}

func TestPaging(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		command string
		keys    []string
		want    []string
	}{
		{"seq 100 | less", []string{"G", "g", "/50\r", "q"}, []string{"100", "\x1b[7m(END)", "50"}},
		{"seq 100 | more", []string{" ", "q"}, []string{"22\r\n23\r\n", "--More--", "45"}},
		{"systemctl list-units", []string{"q"}, []string{"UNIT", "lines 1-23"}},
		{"journalctl -n 3", nil, []string{"web01 "}},
		{"seq 5 | less -F -X", nil, []string{"1\r\n2\r\n3\r\n4\r\n5"}},
	} {
		t.Run(tt.command, func(t *testing.T) {
			t.Parallel()
			shown := typed(t, newSession("root"), tt.command, 80, 24, tt.keys...)
			for _, want := range tt.want {
				if !strings.Contains(shown, want) {
					t.Errorf("%q is missing in %q", want, shown)
				}
			}
		})
	}
}

func TestCronTimes(t *testing.T) {
	t.Parallel()
	at := func(text string) time.Time {
		when, err := time.Parse("2006-01-02 15:04", text)
		if err != nil {
			t.Fatal(err)
		}
		return when
	}
	for _, tt := range []struct {
		line, at string
		want     bool
	}{
		{"* * * * * x", "2026-12-23 10:11", true}, {"*/5 * * * * x", "2026-12-23 10:10", true}, {"*/5 * * * * x", "2026-12-23 10:11", false},
		{"0-10/2,30 1 * * * x", "2026-12-23 01:30", true}, {"0-10/2,30 1 * * * x", "2026-12-23 01:03", false},
		{"0 0 * * 7 x", "2026-12-27 00:00", true}, {"0 0 * * sun x", "2026-12-27 00:00", true}, {"0 0 1 * mon x", "2026-12-28 00:00", true}, {"0 0 1 * mon x", "2026-12-01 00:00", true},
		{"0 0 */2 * mon x", "2026-12-28 00:00", false}, {"@daily x", "2026-12-28 00:00", true}, {"@hourly x", "2026-12-28 00:01", false}, {"@reboot x", "2026-12-28 00:00", false}, {"0 0 * dec * x", "2026-12-05 00:00", true},
	} {
		jobs, problem, _ := parseCron(tt.line+"\n", false, "root")
		if problem != "" || len(jobs) != 1 {
			t.Errorf("%q: %s", tt.line, problem)
		} else if got := jobs[0].due(at(tt.at)); got != tt.want {
			t.Errorf("%q at %s: %v", tt.line, tt.at, got)
		}
	}
	for _, line := range []string{"60 * * * * x", "* 24 * * * x", "* * 0 * * x", "* * * 13 * x", "* * * * 8 x", "a", "@never x", "5-1 * * * * x", "*/0 * * * * x", "-1 * * * * x", "* * *"} {
		if _, problem, _ := parseCron(line+"\n", false, "root"); problem == "" {
			t.Errorf("%q is accepted", line)
		}
	}
}

func TestCronRunsJobs(t *testing.T) {
	t.Parallel()
	s := newSession("root")
	defer s.Close()
	run(t, s, `(echo 'X=1 2'; echo '* * * * * echo "$X" $(whoami) $PATH $PWD $0 >> /tmp/out; cat >> /tmp/out%in%put'; echo '0 0 30 2 * echo never >> /tmp/out') | crontab -; echo '* * * * * ubuntu id -un >> /tmp/u' > /etc/cron.d/x; echo '* * * * * root echo no > /tmp/u2' > /etc/cron.d/x.sh`, "")
	s.machine.mu.Lock()
	s.cronTime = time.Now().UTC().Truncate(time.Minute).Add(-3 * time.Minute)
	s.machine.mu.Unlock()
	s.cronTick(t.Context(), time.Now().UTC())
	s.cronTick(t.Context(), time.Now().UTC()) // not twice in a minute
	want := "1 2 root /usr/bin:/bin /root /bin/sh\nin\nput\n"
	for range 100 {
		if s.machine.read("/tmp/out") == want && s.machine.read("/tmp/u") != "" {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if got := s.machine.read("/tmp/out"); got != want {
		t.Errorf("the job has written %q", got)
	}
	if got := s.machine.read("/tmp/u") + s.machine.read("/tmp/u2"); got != "ubuntu\n" {
		t.Errorf("the jobs in /etc/cron.d have written %q", got)
	}
	if log := s.machine.read("/var/log/syslog"); !strings.Contains(log, "]: (ubuntu) CMD (id -un >> /tmp/u)\n") {
		t.Error("the job is not in the log")
	}
}

func TestDashChecksSyntax(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		script  string
		line    int
		problem string
	}{
		{"echo a\n", 0, ""}, {"if a; then b; elif c; then d; else e; fi | f && g &\n", 0, ""}, {"f() { a; }\ncase a in (a|b) c;; *) d; esac\n", 0, ""},
		{"cat <<A && b\nif (\nA\nfor i; do a; done\nfor i in $(ls); do a; done", 0, ""}, {"echo ${a:-$(b \"c)\")} $((1+(2))) `d` # (\n", 0, ""},
		{"a\nb (\n", 3, `newline unexpected (expecting ")")`}, {"a\nwhile b; do\nc\n", 4, `end of file unexpected (expecting "done")`}, {"a >& b\n", 1, "Bad fd number"},
		{"echo 'a\nb", 1, "Unterminated quoted string"}, {"a-b() { c; }\n", 1, "Bad function name"}, {"$(a", 1, `end of file unexpected (expecting ")")`},
	} {
		_, line, problem := dashCheck(tt.script)
		if problem = strings.TrimPrefix(problem, "Syntax error: "); problem != tt.problem || problem != "" && line != tt.line {
			t.Errorf("%q: line %d: %s", tt.script, line, problem)
		}
	}
}

func FuzzDashSyntax(f *testing.F) {
	for _, s := range []string{"if a; then b; fi", "cat <<A\n$(b\nA\n", "for i in a; do `b`; done", "a() (b) >c", "case a in (b) c;; esac", "echo $((1+${a}))"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, src string) {
		if start, _, _ := dashCheck(src); start < 0 || start > len(src) {
			t.Error("the position is outside of the script")
		}
		dashArithmetic(src)
	})
}

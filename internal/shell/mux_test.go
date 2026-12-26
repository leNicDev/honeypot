package shell

import (
	"strings"
	"testing"
	"time"
)

func TestScreenAndTmux(t *testing.T) {
	keys, show, _, recorded := openTTY(t)
	const prompt = "root@web01:~# "
	keys("screen -S work\r")
	show.expect(t, "Return to end.]")
	keys("\r")
	show.expect(t, prompt)
	keys("echo $WINDOW-$((40+2))\r")
	show.expect(t, "\r0-42\r\n")
	keys("\x01c")
	show.expect(t, prompt)
	keys("echo $WINDOW\r")
	show.expect(t, "\r1\r\n")
	keys("\x01p")
	show.expect(t, "0-42\r\n")
	keys("\x01dscreen -ls\r") // at once, as if pasted
	show.expect(t, "[detached from ")
	show.expect(t, ".work]\r\n")
	show.expect(t, ".work\t(")
	show.expect(t, "(Detached)\r\n1 Socket")
	show.expect(t, prompt)
	keys("screen -r work\r")
	show.expect(t, "0-42\r\n")
	keys("exit\r")
	show.expect(t, "1\r\n")
	keys("exit\r")
	show.expect(t, "[screen is terminating]\r\n")

	keys("tmux new -s m\r")
	show.expect(t, "[m] 0:bash*")
	show.expect(t, prompt)
	keys("sleep 100\r")
	show.expect(t, "sleep 100\r\n")
	keys("\x03")
	show.expect(t, "^C\r\n")
	keys("stty size\r")
	show.expect(t, "23 80\r\n")
	keys("\x02d")
	show.expect(t, "[detached (from session m)]\r\n")
	keys("tmux send-keys -t m 'echo far > /tmp/away' Enter; sleep .2; cat /tmp/away\r")
	show.expect(t, "far\r\n")
	keys("tmux a\r")
	show.expect(t, "[m] 0:bash*")
	show.expect(t, "23 80\r\n")
	keys("exit\r")
	show.expect(t, "[exited]\r\n")
	keys("tmux ls\r")
	show.expect(t, "no server running on /tmp/tmux-0/default\r\n")
	if all := strings.Join(*recorded, "\n"); !strings.Contains(all, "echo $WINDOW-$((40+2))") || !strings.Contains(all, "sleep 100") {
		t.Fatalf("%q", all)
	}
}

func TestScreenOutlivesLogin(t *testing.T) {
	s := newSession("root")
	out, _ := run(t, s, "screen -dmS miner sh -c 'while :; do echo x >> /tmp/y; sleep .05; done'; sleep .2; screen -ls | grep -c miner", "")
	if out != "1\n" {
		t.Fatalf("%q", out)
	}
	s.Close()
	again := s.Host.NewSession("root", "password", s.Client, s.Server, func(string, bool) {})
	defer again.Close()
	out, _ = run(t, again, "screen -ls | grep -c miner; a=$(wc -l < /tmp/y); sleep .3; [ $(wc -l < /tmp/y) -gt $a ] && echo grows; screen -S miner -X quit; screen -ls | head -1", "")
	if out != "1\ngrows\nNo Sockets found in /run/screen/S-root.\n" {
		t.Fatalf("%q", out)
	}
	for range 200 {
		again.machine.mu.Lock()
		n := len(again.lingerers)
		again.machine.mu.Unlock()
		if n == 0 {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("still running")
}

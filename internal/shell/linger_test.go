package shell

import (
	"bytes"
	"context"
	"net/netip"
	"strings"
	"testing"
	"time"
)

func TestLinger(t *testing.T) {
	client := nextClient()
	host := testHost()
	open := func() *Session {
		return host.NewSession("root", "password", client, netip.MustParseAddrPort("198.51.100.7:22"), func(string, bool) {})
	}
	exec := func(s *Session, line string) string {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		var out bytes.Buffer
		s.Exec(ctx, line, strings.NewReader(""), &out, &out, nil, nil)
		return out.String()
	}
	first := open()
	exec(first, "nohup sleep 60 >/dev/null 2>&1 & (while sleep .05; do echo x >> /tmp/x; done) >/dev/null 2>&1 & sleep 0.2")
	first.Close()
	second := open()
	defer second.Close()
	before := exec(second, "wc -l < /tmp/x; ps -eo ppid,tty,args | grep ' slee[p] 60$'")
	if !strings.HasSuffix(before, "     1 ?        sleep 60\n") {
		t.Fatalf("%q", before)
	}
	time.Sleep(200 * time.Millisecond)
	after := exec(second, "wc -l < /tmp/x; for p in $(pgrep bash) $(pgrep sleep); do [ $p = $$ ] || kill $p 2>/dev/null; done; sleep .2; ps -e | grep -c slee[p]; wc -l < /tmp/x; sleep .2; wc -l < /tmp/x")
	lines := strings.Fields(after)
	if len(lines) != 4 || lines[0] <= before[:strings.IndexByte(before, '\n')] && len(lines[0]) <= strings.IndexByte(before, '\n') || lines[1] != "0" || lines[2] != lines[3] {
		t.Fatalf("%q after %q", after, before)
	}
	for range 100 { // until everything has ended
		first.machine.mu.Lock()
		n := len(first.lingerers)
		first.machine.mu.Unlock()
		if n == 0 {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("still running")
}

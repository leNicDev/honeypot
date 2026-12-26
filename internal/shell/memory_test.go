package shell

import "testing"

// A disk that df shows as empty takes more than what is kept in memory.
func TestDiskBeyondMemory(t *testing.T) {
	t.Parallel()
	s := newSession("root")
	for _, one := range [][2]string{
		{"dd if=/dev/urandom of=/tmp/r bs=1M count=28 2>&1 | head -2; stat -c %s /tmp/r; du -h /tmp/r", "28+0 records in\n28+0 records out\n29360128\n28M\t/tmp/r\n"},
		{"[ $(tail -c 1000 /tmp/r | tr -d '\\0' | wc -c) -gt 900 ] && echo random; [ $(md5sum < /tmp/r | cut -c1-32) = $(md5sum < /tmp/r | cut -c1-32) ] && echo same", "random\nsame\n"},
		{"cp /tmp/r /tmp/s && stat -c %s /tmp/s; [ $(df --output=used / | tail -1) -gt 11920000 ] && echo counted", "29360128\ncounted\n"},
		{"printf '#!/bin/sh\\necho works\\n' > /tmp/x; chmod +x /tmp/x; /tmp/x", "works\n"},
		{"for i in $(seq 1000); do echo $i > /tmp/f$i || break; done; cat /tmp/f1000", "1000\n"},
		{"yes | head -c 3M > /tmp/y; sort -u /tmp/y; wc -l < /tmp/y", "y\n1572864\n"},
	} {
		if out, _ := run(t, s, one[0], ""); out != one[1] {
			t.Errorf("%s: %q\nwant %q", one[0], out, one[1])
		}
	}
	if used := s.fs.Used(); used > diskQuota*5/4 {
		t.Errorf("%d bytes used", used)
	}
}

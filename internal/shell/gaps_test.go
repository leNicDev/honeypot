package shell

import "testing"

// What a test with an agent, which compared the honeypot with a real server,
// has found.
func TestGapsFound(t *testing.T) {
	t.Parallel()
	for command, want := range map[string]string{
		"modprobe dummy; lsmod | grep -c ^dummy; rmmod dummy; lsmod | grep -c ^dummy":                                                                              "1\n0\n",
		"mkdir -p /tmp/a/b; echo 1 > /tmp/a/b/c; rsync -a /tmp/a/ /tmp/z; cat /tmp/z/b/c; rsync -a /nofile /tmp 2>/dev/null; echo $?":                              "1\n23\n",
		"rsync -av --delete /etc/hostname /tmp/h/ | head -3":                                                                                                       "sending incremental file list\ncreated directory /tmp/h\nhostname\n",
		"head -c 8 /dev/vda | tail -c 5; head -c 520 /dev/vda | tail -c 8; echo; dd if=/dev/vda1 bs=1 skip=1080 count=2 2>/dev/null | xxd -p":                      "\x00\x00\x00\x00\x00EFI PART\n53ef\n",
		"mkfifo /tmp/f; (echo x > /tmp/f &); python3 -c 'print(open(\"/tmp/f\").read(), end=\"\")'; (echo y > /tmp/f &); perl -e 'open F, \"</tmp/f\"; print <F>'": "x\ny\n",
		"git stat 2>&1 | tail -4":                                                     "The most similar commands are\n\tstatus\n\tstage\n\tstash\n",
		"python3 -c 'print(sum(i*i for i in range(300000)))'":                         "8999955000050000\n",
		"perl -e 'print syscall(39)==$$ ? \"ok\":\"no\"'":                             "ok",
		"head -c 5000 /bin/ls > /tmp/t; chmod +x /tmp/t; /tmp/t 2>/dev/null; echo $?": "139\n",
		"timeout 1 tcpdump -c 2 -nn 2>/dev/null | grep -c Flags":                      "2\n",
		"loginctl | tail -1; cp /bin/ls /tmp/l; /tmp/l -d /":                          "1 sessions listed.\n/\n",
		"python3 -c 'import ctypes; ctypes.string_at(0)' 2>/dev/null; echo $?":        "139\n",
		"sleep 5 & ps -o comm= -p $!; kill $!":                                        "sleep\n",
	} {
		t.Run(command, func(t *testing.T) {
			t.Parallel()
			if out, _ := run(t, newSession("root"), command, ""); out != want {
				t.Errorf("%q\nwant %q", out, want)
			}
		})
	}
}

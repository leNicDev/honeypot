package shell

import (
	"crypto/sha256"
	"encoding/hex"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"
)

// recordedOn matches what only the computer has on which the output of the
// programs was recorded, and the day when that was.
var recordedOn = regexp.MustCompile(`(?i)WSL|microsoft-standard|Hyper-V|Windows Subsystem|on Windows 10|172\.17\.0|192\.168\.65\.|docker-desktop|desktop-containerd|\((?:[1-35-9]|\d\d+) CPU\)`)

// recordedNames are hashes of names and numbers of that computer, in lower case.
var recordedNames = []string{"b7422a5b180422f2", "7c47c3ea61ef394e", "7f93529cc8438b0c", "cc4339af93ce2a43"}

var word = regexp.MustCompile(`[A-Za-z0-9]+`)

func findRecorded(text string) string {
	for _, w := range word.FindAllString(text, -1) {
		sum := sha256.Sum256([]byte(strings.ToLower(w)))
		if slices.Contains(recordedNames, hex.EncodeToString(sum[:8])) {
			return w
		}
	}
	return recordedOn.FindString(text)
}

// allowed are texts that say the same on every computer.
var allowed = regexp.MustCompile(`(?i)https?://\S*microsoft|^\S*nmap`)

func TestRecordingsRevealNothing(t *testing.T) {
	t.Parallel()
	s := newSession("root")
	defer s.Close()
	c := &call{Shell: &Shell{Session: s, user: s.User, cwd: "/root"}}
	day := regexp.MustCompile(`2026-12-23|2026/12/23|12/23/26|20261223|Dec 23 1[45]:|23 Dec 2026`)
	today := day.MatchString(time.Now().UTC().Format("2006-01-02"))
	for command, r := range recordings() {
		text := c.fillIn(r.out + r.err)
		for line := range strings.Lines(text) {
			if found := findRecorded(line); found != "" && !allowed.MatchString(line) {
				t.Errorf("%s: %q in %q", command, found, line)
			} else if found := day.FindString(line); found != "" && !today {
				t.Errorf("%s: an old date in %q", command, line)
			}
			if blank.MatchString(line) {
				t.Errorf("%s: %q was not filled in", command, line)
			}
		}
	}
	for _, name := range []string{"runs", "texts", "files", "proc", "status", "packages", "help"} {
		data := string(readImage(name))
		if found := regexp.MustCompile(`microsoft-standard|desktop-containerd|.{20}172\.17\.0\..{9}`).FindString(data); found != "" {
			t.Errorf("%s has %q", name, found)
		}
		for _, w := range word.FindAllString(data, -1) {
			sum := sha256.Sum256([]byte(strings.ToLower(w)))
			if slices.Contains(recordedNames, hex.EncodeToString(sum[:8])) {
				t.Errorf("%s has %q", name, w)
			}
		}
	}
}

// Programs that show the hardware agree with uname, hostname and /proc.
func TestHardwareAgrees(t *testing.T) {
	t.Parallel()
	for _, command := range []string{"iostat", "iostat -xz", "iostat -c 1 2", "mpstat", "mpstat -P ALL", "mpstat 1 1", "pidstat", "pidstat 1 1", "cifsiostat", "tapestat", "lshw", "lshw -short", "lshw -C disk", "gpu-manager", "depmod", "arp", "ifconfig", "route", "netstat", "df", "mount", "findmnt", "ps", "lsns", "lsmem", "free", "uptime", "w", "last", "lastb", "vdir", "dig", "lscpu", "lspci", "date", "hostname", "sudo", "sudoedit --version", "systemd-delta", "lvmdump"} {
		t.Run(command, func(t *testing.T) {
			t.Parallel()
			out, _ := run(t, newSession("root"), command, "")
			if found := findRecorded(out); found != "" || blank.MatchString(out) {
				t.Errorf("%s shows %q: %s", command, found, out)
			}
			if out == "" && !slices.Contains([]string{"arp", "depmod", "vdir", "lastb"}, command) {
				t.Errorf("%s shows nothing", command)
			}
		})
	}
	for command, want := range map[string]string{
		"apt-get install -y screenfetch >/dev/null 2>&1; screenfetch | grep -c \"Packages:.* $(dpkg -l | grep -c ^ii)\"":                                   "1\n",
		"apt-get install -y screenfetch >/dev/null 2>&1; screenfetch | grep -c \"Disk:.* $(df -h / | awk 'NR==2 {print $3 \" / \" $2 \" (\" $5 \")\"}')\"": "1\n",
		"apt-get install -y neofetch >/dev/null 2>&1; neofetch | grep -c 'Kernel.*'$(uname -r)":                                                            "1\n",
		"iostat | head -1":                    "Linux " + kernel + " (web01) \t" + time.Now().UTC().Format("01/02/06") + " \t_x86_64_\t(4 CPU)\n",
		"lshw -short 2>/dev/null | grep -c /": "18\n",
		"apt-get install -y iperf3 >/dev/null 2>&1; iperf3 -v | tail -n +2 | head -1 | cut -d' ' -f1-3": "Linux web01 " + kernel + "\n",
	} {
		t.Run(command, func(t *testing.T) {
			t.Parallel()
			if out, _ := run(t, newSession("root"), command, ""); out != want {
				t.Errorf("%s: %q\nwant %q", command, out, want)
			}
		})
	}
}

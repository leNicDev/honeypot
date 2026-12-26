package shell

import (
	"crypto/sha256"
	"net/netip"
	"strings"
	"testing"
	"time"
)

// The source code is public, so nothing that the machine makes up may be the
// same on another installation, even if it is configured the same.
func TestInstallationsDiffer(t *testing.T) {
	t.Parallel()
	visit := func(secret byte, command string) string {
		h := NewHost("web01", Installation{Secret: [32]byte{secret}}, map[string]string{"root": "123456"})
		s := h.NewSession("root", "password", netip.MustParseAddrPort("192.0.2.1:1"), netip.MustParseAddrPort("198.51.100.7:22"), func(string, bool) {})
		defer s.Close()
		out, _ := run(t, s, command, "")
		return out
	}
	const mark = "\n#####\n"
	commands := []string{
		"cat /etc/machine-id", "ls /var/log/journal", "cat /sys/class/net/eth0/address", "ip link show eth0", "ip -6 addr show eth0", "ip neigh", "arp -a", "cat /proc/net/arp",
		"blkid /dev/vda1", "blkid /dev/vda14", "blkid /dev/vda15", "lsblk -no UUID /dev/vda1", "fdisk -l | grep identifier", "head -c 512 /dev/vda15 | md5sum", "ls /dev/disk/by-uuid", "cat /etc/netplan/*",
		"cat /proc/sys/kernel/random/boot_id", "cat /sys/class/dmi/id/product_uuid", "ls /tmp", "tail -3 /etc/ssh/ssh_host_ed25519_key", "getent hosts qzxv-probe.net", "curl -s http://qzxv-probe.net/a.sh",
		"stat -c %w /", "df / | tail -1", "dmesg | grep vda1", "lshw -C network 2>/dev/null",
	}
	script := strings.Join(commands, "; echo; echo '#####'; ")
	a, b, again := strings.Split(visit(1, script), mark), strings.Split(visit(2, script), mark), strings.Split(visit(1, script), mark)
	if len(a) != len(commands) || len(b) != len(commands) {
		t.Fatalf("%d and %d answers to %d commands", len(a), len(b), len(commands))
	}
	for i, command := range commands {
		if a[i] == b[i] {
			t.Errorf("%s is the same on another installation: %q", command, a[i])
		}
		if a[i] != again[i] {
			t.Errorf("%s changes with a restart: %q, then %q", command, a[i], again[i])
		}
	}
	// What programs say about the same thing agrees.
	for _, same := range []string{
		`[ "$(fdisk -l | sed -n 's/Disk identifier: //p' | tr A-F a-f)" = "$(lshw -C disk 2>/dev/null | grep -o 'guid=[^ ]*' | cut -d= -f2)" ]`,
		`[ "$(blkid -s UUID -o value /dev/vda1 || blkid /dev/vda1 | grep -o ' UUID="[^"]*' | cut -d'"' -f2)" ] && ls /dev/disk/by-uuid/ | grep -q "$(lsblk -no UUID /dev/vda1)"`,
		`ip link show eth0 | grep -q "$(cat /sys/class/net/eth0/address)" && grep -q "$(cat /sys/class/net/eth0/address)" /etc/netplan/*`,
		`[ -d /var/log/journal/$(cat /etc/machine-id) ]`,
	} {
		if out := visit(1, same+" && echo agrees"); out != "agrees\n" {
			t.Errorf("%s: %q", same, out)
		}
	}
}

func TestMachineIsOlderThanTheInstallation(t *testing.T) {
	t.Parallel()
	for i := range 20 {
		h := NewHost("web01", Installation{Secret: [32]byte{byte(i)}, Created: time.Now()}, nil)
		if age := time.Since(h.install); age < 3*24*time.Hour || h.install.Before(time.Date(2026, 12, 17, 0, 0, 0, 0, time.UTC)) {
			t.Errorf("installed at %v", h.install)
		}
	}
}

// Contents of files are made up the same way for all hosts of a process.
func TestContentsAreKeyed(t *testing.T) {
	t.Parallel()
	first, second := [32]byte{1}, [32]byte{2}
	if a, b := keyed(&first, "x"), keyed(&second, "x"); a == b || a == sha256.Sum256([]byte("x")) {
		t.Error("the secret does not matter")
	}
}

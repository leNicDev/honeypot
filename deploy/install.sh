#!/bin/sh
# Installs the honeypot, or updates it: configuration, logs and keys stay.
# It does not touch the SSH server or the firewall of this machine.
set -eu
cd "$(dirname "$0")"

die() { echo "install.sh: $*" >&2; exit 1; }
[ "$(id -u)" = 0 ] || die "run it as root: sudo ./install.sh"
[ -d /run/systemd/system ] || die "this machine does not run systemd"
case "$(uname -m)" in
x86_64) machine=amd64 ;;
aarch64) machine=arm64 ;;
*) die "there is no package for $(uname -m)" ;;
esac
[ "$(cat ARCHITECTURE)" = "$machine" ] || die "this package is for $(cat ARCHITECTURE), but this machine is $machine"

if ! id honeypot >/dev/null 2>&1; then
	useradd --system --user-group --home-dir /var/lib/honeypot --no-create-home --shell /usr/sbin/nologin honeypot
fi

# Renamed into place, as a running program cannot be overwritten.
for program in honeypot honeypot-shipper; do
	install -m 0755 $program /usr/local/bin/$program.new
	mv -f /usr/local/bin/$program.new /usr/local/bin/$program
done
install -d -m 0755 /usr/local/share/doc/honeypot
cp -R INSTALL.md README.md LICENSE licenses monitoring /usr/local/share/doc/honeypot/
install -m 0644 honeypot.service /etc/systemd/system/honeypot.service
if [ -e /etc/systemd/system/honeypot-shipper.service ]; then
	install -m 0644 monitoring/sensor/honeypot-shipper.service /etc/systemd/system/
fi

install -d -m 0750 -o root -g honeypot /etc/honeypot
if [ ! -e /etc/honeypot/honeypot.toml ]; then
	install -m 0640 -o root -g honeypot honeypot.example.toml /etc/honeypot/honeypot.toml
	echo "Created /etc/honeypot/honeypot.toml"
fi

systemctl daemon-reload
systemctl enable --quiet honeypot
systemctl restart honeypot
systemctl try-restart honeypot-shipper 2>/dev/null || true # sends the events, if set up
sleep 2
if ! systemctl is-active --quiet honeypot; then
	journalctl -u honeypot -n 15 --no-pager >&2 || true
	die "the honeypot did not start, see above"
fi
echo "The honeypot is running: $(grep -E '^listen' /etc/honeypot/honeypot.toml)"
echo "Next steps: INSTALL.md"

#!/bin/sh
# Sets up the sending of events: sudo ./install-shipper.sh FOLDER
# FOLDER is for-sensor from the log server.
set -eu
die() { echo "install-shipper.sh: $*" >&2; exit 1; }
[ "$(id -u)" = 0 ] || die "run it as root"
[ $# = 1 ] || die "usage: ./install-shipper.sh FOLDER, the folder for-sensor from the log server"
from=$(cd "$1" && pwd) || exit 1
cd "$(dirname "$0")"
for file in shipper.crt shipper.password shipper.env; do [ -f "$from/$file" ] || die "$from/$file is missing"; done
id honeypot >/dev/null 2>&1 && [ -d /var/lib/honeypot/data/hostkeys ] || die "install the honeypot first"
[ -x /usr/local/bin/honeypot-shipper ] || die "update the honeypot first: sudo ./install.sh"

for file in shipper.crt shipper.password shipper.env; do install -m 0640 -o root -g honeypot "$from/$file" /etc/honeypot/; done
install -m 0644 honeypot-shipper.service /etc/systemd/system/

# If the log server has an IP address, nothing else can be reached.
server=$(sed -n 's/^LOG_SERVER=\(.*\):[0-9]*$/\1/p' "$from/shipper.env" | tr -d '[]')
drop=/etc/systemd/system/honeypot-shipper.service.d
rm -f $drop/address.conf
case "$server" in
*:*) address=$server ;; # IPv6
*[!0-9.]*) address= ;; # a name
*) address=$server ;;
esac
if [ -n "$address" ]; then
	install -d $drop
	printf '[Service]\nIPAddressDeny=any\nIPAddressAllow=%s\n' "$address" >$drop/address.conf
fi

systemctl daemon-reload
systemctl enable --quiet honeypot-shipper
systemctl restart honeypot-shipper
sleep 3
systemctl is-active --quiet honeypot-shipper || { journalctl -u honeypot-shipper -n 15 --no-pager >&2; die "it did not start, see above"; }
echo "The events are being sent to $server. Problems: journalctl -u honeypot-shipper"

#!/bin/sh
# Removes the honeypot. Logs, keys and configuration stay, unless called with
# --purge.
set -eu
[ "$(id -u)" = 0 ] || { echo "uninstall.sh: run it as root" >&2; exit 1; }
systemctl disable --now honeypot-shipper honeypot 2>/dev/null || true
rm -f /etc/systemd/system/honeypot-shipper.service /etc/systemd/system/honeypot.service /usr/local/bin/honeypot /usr/local/bin/honeypot-shipper
rm -rf /usr/local/share/doc/honeypot /etc/systemd/system/honeypot-shipper.service.d
systemctl daemon-reload
if [ "${1:-}" = --purge ]; then
	rm -rf /etc/honeypot /var/lib/honeypot /var/lib/honeypot-shipper
	if id honeypot >/dev/null 2>&1; then userdel honeypot; fi
	echo "Removed the honeypot with its logs, keys and configuration."
else
	echo "Removed the honeypot. /etc/honeypot and /var/lib/honeypot are still there."
fi

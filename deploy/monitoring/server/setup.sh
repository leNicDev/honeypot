#!/bin/sh
# Prepares and starts the log server. Run it again after an update: passwords
# and logs stay.
set -eu
cd "$(dirname "$0")"
die() { echo "setup.sh: $*" >&2; exit 1; }
docker compose version >/dev/null 2>&1 || die "install Docker with the compose plugin first"
docker info >/dev/null 2>&1 || die "you may not use Docker, run it as root: sudo ./setup.sh"
for tool in openssl curl gzip; do command -v $tool >/dev/null || die "install $tool first"; done

if [ ! -e .env ]; then
	[ $# = 1 ] || die "usage: ./setup.sh ADDRESS, the name or IP address under which the honeypots reach this server"
	case "$1" in *[!A-Za-z0-9.:-]*) die "this is not an address: $1" ;; esac
	case "$1" in *:*) san="IP:$1" ;; *[!0-9.]*) san="DNS:$1" ;; *) san="IP:$1" ;; esac
	umask 077
	mkdir -p secrets/gate for-sensor
	openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 3650 -subj "/CN=honeypot logs" \
		-addext "subjectAltName=$san" -keyout secrets/gate/server.key -out secrets/gate/server.crt 2>/dev/null
	password=$(openssl rand -hex 24)
	hash=$(printf '%s\n' "$password" | GRAFANA_PASSWORD=x docker compose run --rm -T --no-deps --entrypoint caddy gate hash-password 2>/dev/null) || hash=
	case "$hash" in '$2'*) ;; *) die "could not make the password hash" ;; esac
	printf 'sensor %s\n' "$hash" >secrets/gate/users
	cp secrets/gate/server.crt for-sensor/shipper.crt
	printf '%s' "$password" >for-sensor/shipper.password
	case "$1" in *:*) host="[$1]" ;; *) host=$1 ;; esac
	printf 'LOG_SERVER=%s:8443\n' "$host" >for-sensor/shipper.env
	printf 'GRAFANA_PASSWORD=%s\nGATE_USER=%s:%s\n' "$(openssl rand -hex 12)" "$(id -u)" "$(id -g)" >.env
	umask 022
fi

[ -e geoip/country.mmdb ] || ./update-geoip.sh
docker compose up -d --remove-orphans

echo
echo "The log server is running."
echo "Grafana:   http://127.0.0.1:3000 on this server, user admin, password in .env"
echo "Honeypots: copy the folder for-sensor to each of them, see MONITORING.md"

#!/bin/sh
# Starts an image as compose.yaml does and logs in to it: ./test.sh IMAGE
set -eu
[ $# = 1 ] || { echo "usage: ./test.sh IMAGE" >&2; exit 1; }
image=$1
here=$(cd "$(dirname "$0")" && pwd)
dir=$(mktemp -d)
cp "$here/compose.yaml" "$here/seccomp.json" "$dir/"
cp "$here/../../honeypot.example.toml" "$dir/honeypot.toml"
chmod 755 "$dir"
chmod 644 "$dir/honeypot.toml"
cd "$dir"
export PORT=127.0.0.1:22022
export MSYS_NO_PATHCONV=1 # for Git Bash on Windows
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 2 -subj /CN=test -keyout key.pem -out cert.pem 2>/dev/null
# "probe" opens connections, but has the filter of the honeypot.
cat >compose.override.yaml <<EOF
services:
  honeypot: {image: "$image"}
  probe:
    image: "$image"
    entrypoint: [/usr/local/bin/honeypot-shipper, -server, "1.1.1.1:443", -cert, /test/cert.pem, -password, /test/cert.pem,
                 -events, /var/lib/honeypot/data/events, -state, /var/lib/honeypot-shipper/state]
    security_opt: ["seccomp:./seccomp.json"]
    volumes: ["./cert.pem:/test/cert.pem:ro", "data:/var/lib/honeypot/data:ro"]
EOF
chmod 644 cert.pem
printf '#!/bin/sh\necho 123456\n' >askpass
chmod 755 askpass
compose() { docker compose -p honeypot-image-test "$@"; }
trap 'compose down -v >/dev/null 2>&1; rm -f compose.yaml compose.override.yaml seccomp.json honeypot.toml cert.pem key.pem askpass out; cd /; rmdir "$dir"' EXIT
fail() { echo "FAILED: $*" >&2; compose logs >&2; exit 1; }

compose up -d --pull never
n=0
until SSH_ASKPASS=$dir/askpass SSH_ASKPASS_REQUIRE=force DISPLAY=x ssh -p 22022 -o ConnectTimeout=5 -o PubkeyAuthentication=no \
	-o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR root@127.0.0.1 'id; ip addr' >out </dev/null; do
	n=$((n + 1))
	[ $n -lt 10 ] || fail "cannot log in"
	sleep 1
done
grep -q 'uid=0(root)' out || fail "id answers: $(cat out)"
grep -q 'inet 10\.132\.0\.14/' out || fail "it shows another address: $(cat out)"
echo "ok: login, and the address of the fake server"

id=$(compose ps -q honeypot)
docker inspect "$id" --format '{{.HostConfig.SecurityOpt}}' | grep -q SCMP_ACT_ERRNO || fail "the honeypot runs without the filter"
n=0
until compose logs probe 2>&1 | grep -q 'connect: operation not permitted'; do
	n=$((n + 1))
	[ $n -lt 15 ] || fail "the filter did not stop a connection"
	sleep 1
done
echo "ok: the filter against outgoing connections"

compose stop honeypot >/dev/null 2>&1
docker cp "$id:/var/lib/honeypot/data/events/." - | grep -aq '"action":"sensor.stop"' || fail "no events in the volume"
echo "ok: the event log"

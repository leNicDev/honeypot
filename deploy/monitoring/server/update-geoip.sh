#!/bin/sh
# Downloads the databases that tell country and network of an address. Run it
# once a month. They are from https://db-ip.com, under CC BY 4.0.
set -eu
cd "$(dirname "$0")"
mkdir -p geoip
chmod 755 geoip
for kind in country asn; do
	new=geoip/$kind.new
	# In the first days of a month, only the one of the last month exists.
	for month in $(date -u +%Y-%m) $(date -u -d "$(date -u +%Y-%m-01) -1 day" +%Y-%m); do
		if curl -fsS -m 120 "https://download.db-ip.com/free/dbip-$kind-lite-$month.mmdb.gz" | gzip -dc >$new 2>/dev/null && [ -s $new ]; then
			chmod 644 $new
			mv $new geoip/$kind.mmdb
			echo "geoip/$kind.mmdb is of $month"
			break
		fi
	done
	rm -f $new
	[ -s geoip/$kind.mmdb ] || { echo "update-geoip.sh: could not download the $kind database" >&2; exit 1; }
done
if [ -n "$(docker compose ps -q enrich 2>/dev/null)" ]; then docker compose restart enrich; fi

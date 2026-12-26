# See the attacks in Grafana

```
honeypot server                          log server
events → sender ── TLS, password ──►  gate → enrich → Loki → Grafana
                                      Caddy  Alloy                ▲
                                             adds country         only through
                                             and network          an SSH tunnel
```

- The honeypots can only add events. They can neither read nor delete them.
- Loki and Grafana cannot be reached from outside.
- Country and network come from files on the log server. Nobody is asked about the attackers.

Use **a separate server** for the logs, not the honeypot: whoever breaks out of the honeypot must not reach them. It needs Docker with the compose plugin, `openssl`, `curl`, and 4 GB of memory.

## 1. Log server

Copy the folder `monitoring/server` to it, for example to `/opt/honeypot-logs`. ADDRESS is the name or IP address under which the honeypots reach this server.

```
cd /opt/honeypot-logs
sudo ./setup.sh ADDRESS
```

On this server, users in the group `docker` can leave out `sudo`.

**In the firewall of the cloud provider, allow port 8443 from your honeypots only.** Firewalls on the server itself, such as `ufw`, do not see the ports of Docker.

`setup.sh` creates the folder `for-sensor` with the password and certificate for the honeypots. Keep it private.

## 2. Each honeypot

1. Give every honeypot its own `sensor_id` in `/etc/honeypot/honeypot.toml`, and restart it.
2. Copy `for-sensor` from the log server to your home folder on the honeypot, by way of your computer, for example with `scp -r`. It belongs to root; `sudo cp -r for-sensor ~/ && sudo chown -R $USER ~/for-sensor` gives you a copy to fetch. Delete the copies afterwards. Then, in the unpacked honeypot package:
   ```
   sudo ./monitoring/sensor/install-shipper.sh ~/for-sensor
   rm -r ~/for-sensor
   ```
3. If the cloud firewall blocks outgoing connections, allow port 8443 to the log server.

It also sends the events that are already there. When the log server is away, the events wait in their files, for as long as the honeypot keeps them, and are sent later. The honeypot itself still cannot open connections: the sender is a program of its own, `honeypot-shipper`.

## 3. Look at the attacks

On your computer, open a tunnel, and then http://127.0.0.1:3000

```
ssh -L 3000:127.0.0.1:3000 YOU@LOGSERVER
```

The user is `admin`, and the password is in `.env` on the log server: `sudo cat /opt/honeypot-logs/.env`

| Dashboard | Shows |
|---|---|
| 1 Overview | How many, from where, when |
| 2 Logins | Names, passwords and keys that are tried, and what got in |
| 3 After the login | Commands, downloads, uploads, and the sessions worth reading |
| 4 One attacker | Everything from one address or session, in order. Click any address or session to get here |
| 5 Attack tools | Programs, recognised by their HASSH fingerprint |

Do not open the addresses that attackers download from, and do not let any tool do so: it may contain malware, and tells the attacker that somebody is watching.

For your own searches, use *Explore*, for example `{job="honeypot", action="command.input"} |= "wget"`.

## Good to know

- **Deletion:** the log server deletes events after 90 days: `retention_period` in `loki.yaml`. They have IP addresses and passwords, which are personal data in the EU.
- **Locations** get old. Update them every month: `sudo ./update-geoip.sh`. They are from [DB-IP](https://db-ip.com), under CC BY 4.0.
- **Problems on a honeypot:** `sudo journalctl -u honeypot-shipper`. On the log server: `sudo docker compose logs`.
- **Updates:** replace the files, but keep `.env`, `secrets`, `for-sensor` and `geoip`, and run `sudo ./setup.sh`.
- **What can get lost:** events of about the last second, if the log server loses power. If Loki is not running and the log server is restarted, also those that arrived meanwhile. The files on the honeypot still have them.
- **Remove it from a honeypot:** `sudo systemctl disable --now honeypot-shipper`.

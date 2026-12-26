# Install the honeypot on a Linux server

You need a server with systemd (Ubuntu, Debian, Fedora and others) and **4 GB of memory**. Use one that has **nothing else on it**, no access to your other systems, and no password or key that is valid elsewhere.

## 1. Install

```
tar -xzf honeypot-linux-amd64.tar.gz
cd honeypot-linux-amd64
sudo ./install.sh
```

The honeypot now runs on **port 2222** and starts with the server. The SSH server of the machine is untouched.

## 2. Configure

```
sudo nano /etc/honeypot/honeypot.toml
sudo systemctl restart honeypot
```

- `hostname`: an ordinary name of your own, not `web01`.
- `public_ip`: the public address of the server, if `ip addr` does not show it, as at most cloud providers.
- `[ssh.accounts]`: the logins that attackers get in with. Never use a password that is valid anywhere.
- `max_files_mb`: 256 for a server with 3 GB of memory. Then also lower `MemoryMax`: `sudo systemctl edit honeypot`, with the lines `[Service]` and `MemoryMax=2800M`.

Try it from another computer: `ssh -p 2222 root@SERVER`

## 3. Move it to port 22

Most attackers only try port 22, where the real SSH server listens. **Move that one first, and keep your session open until the new port works, or you lock yourself out.**

1. In the firewall of the server and of the cloud provider, allow a port of your choice, such as 50022. If you can, allow it from your own address only.
2. Give the real SSH server that port:
   ```
   echo 'Port 50022' | sudo tee /etc/ssh/sshd_config.d/00-port.conf
   sudo sshd -t && sudo systemctl daemon-reload
   if systemctl is-active -q ssh.socket; then sudo systemctl restart ssh.socket
   else sudo systemctl restart ssh || sudo systemctl restart sshd; fi
   ```
   With SELinux (Fedora, RHEL), first run `sudo semanage port -a -t ssh_port_t -p tcp 50022`.
3. **From a second window**, check that `ssh -p 50022 you@SERVER` works.
4. Set `listen = ":22"` in `/etc/honeypot/honeypot.toml`, run `sudo systemctl restart honeypot`, and allow port 22 in the firewalls.

If you log in with a key, also turn off passwords for the real SSH server: `PasswordAuthentication no` in the same file.

## 4. Firewall

The service cannot open connections: systemd forbids it the system calls for that. As a second barrier, let the cloud firewall block outgoing connections from this server, except what updates need.

## Look at the logs

```
sudo journalctl -u honeypot                           # start, stop and errors
sudo sh -c 'tail -f /var/lib/honeypot/data/events/*'  # what attackers do, as JSON
```

To see them as charts and maps in Grafana, on another server, see [monitoring/MONITORING.md](monitoring/MONITORING.md).

The events contain passwords in plain text and IP addresses, which are personal data in the EU. Restrict who can read them, and delete them when you no longer need them: `retention_days` does so after 90 days.

`/var/lib/honeypot/data/hostkeys` has the keys and the secret of this honeypot. Do not copy it to another one.

## Update or remove

To update, unpack the new package and run `sudo ./install.sh` again. Configuration, logs and keys stay. The machines of the attackers are only in memory and start afresh.

`sudo ./uninstall.sh` removes the honeypot but keeps logs and configuration; with `--purge` it deletes those, too.

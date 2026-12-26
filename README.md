# Honeypot

A honeypot suite for internet-facing research. SSH comes first; other services will share the same listener, limits and event log.

**Status:** clients can log in to a fake Ubuntu server and use its shell. Logins and command lines are recorded. SFTP, SCP and port forwarding work too, inside the fake server. Files that clients upload or create are not saved to disk yet, only their hashes.

## Run

```
cp honeypot.example.toml honeypot.toml
go run ./cmd/honeypot serve
```

To install it on a Linux server as a locked-down service, see [deploy/INSTALL.md](deploy/INSTALL.md), or [deploy/docker/DOCKER.md](deploy/docker/DOCKER.md) for Docker. To see the attacks in Grafana, see [deploy/monitoring/MONITORING.md](deploy/monitoring/MONITORING.md). `python deploy/build.py` builds the packages for that in `dist/`.

Events are written to `data/events/events-<day>-<sequence>.jsonl`, one JSON object per line, using Elastic Common Schema field names where one exists. Files are never renamed, so log shippers can tail them safely.

| `event.action` | Meaning |
|---|---|
| `sensor.start`, `sensor.stop` | The process started or stopped normally |
| `connection.open`, `connection.close` | One client session; both carry the same `honeypot.session_id` |
| `ssh.client` | Client version and [HASSH](https://github.com/salesforce/hassh) fingerprint, or `invalid_banner` for clients that do not speak SSH |
| `auth.attempt` | One login attempt, with the username and the password or key fingerprint |
| `command.input` | One command line, in `process.command_line`: an `exec` request, or a line sent to the shell. Input that a command reads, such as a password, is not included |
| `file.upload` | A file that the client sent, with `file.path`, `file.size` and `file.hash.sha256`: by SFTP, SCP, or saved in an editor |
| `connection.forward` | A port that the client wanted to reach through the server or open on it, in `honeypot.forward`, with the first bytes it sent. Nothing left the honeypot |
| `file.download` | A URL that the client tried to fetch, in `url.original`. Nothing was fetched |
| `connection.rejected` | Connections refused by a limit, summarised every 10 seconds in `honeypot.count` |

**The event log contains passwords in plain text.** Some will belong to real people, so restrict who can read it.

## The fake shell

`internal/shell` interprets commands itself, against a filesystem in memory (`internal/vfs`). The programs in it are Go functions that print plausible output. CPU time, memory, output and nesting are limited per connection.

- **Visits.** Each source address has a machine of its own, which is still as they left it when they come back: files, cron jobs, changed passwords, added SSH keys. Whoever logs in from elsewhere with a password or key that an attacker has set gets that attacker's machine. The machines are only in memory: a restart of the honeypot resets them, and the least recently used ones are dropped beyond 1000 machines, or when their files take half of `max_files_mb`.
- **Memory.** One attacker's files take up to 32 MB of memory, and those of all attackers together `max_files_mb`. Beyond that, a file still grows as `df` promises, but only its size is kept: reading it repeats what came before, so checksums of such a file do not match. Scripts and variables of all sessions together may use another 512 MB, and at 1 GB no more programs start. Allow for about 2.5 GB more than `max_files_mb` in all, and give the process or container a hard limit there.
- **Downloads.** `wget`, `curl` and the like seem to work, but **nothing is ever fetched**. Names resolve to made-up addresses, and the files are made up from their URL: a harmless script, random data that looks like a program, or an archive. The event log has the URL. Other outgoing connections time out, as if a firewall blocked them. Behind NAT, set `public_ip`, or services that tell clients their own address time out too.
- **Uploaded programs** are never run. Ones that a real server could start show up in `ps`; the others are refused with the usual error. Small ones that only print a text print it, as far as that can be read from the file.
- **Python** scripts run in an interpreter of our own (`python*.go`, `pylib.go`, `pyparse.go`), which knows the usual language and library functions and only reaches the fake host. Scripts that use anything else end silently. **Perl** (`perl*.go`), **awk** and **sed** work the same way.
- **Shells.** `bash` and `sh` differ as on Ubuntu, where `sh` is dash (`dash.go`), down to the error messages.
- **Full-screen programs**: `nano`, `vim`, `less`, `more`, `top`, `screen` and `tmux` draw the screens that the real ones draw.
- **Background programs** go on after a logout, as with `nohup`, `screen` or `tmux`, within the limits of that machine. They end when the sensor restarts, like everything else on it.
- **Cron** jobs run at their time while a session of their machine is open.

Give every sensor its own `hostname` and accounts, so that they are harder to recognise as a group.

## Accounts and keys

Logins succeed only for the accounts in `[ssh.accounts]`. Host keys are created in `data/hostkeys` on first start, and so is the file `installation`. It has a random secret, from which the fake server gets its machine ID, network and disk IDs, age, DNS answers and downloads. Without it, anyone could calculate these from the source code and recognise the honeypot. Keep the directory, and **never copy it to another sensor or publish it.**

## The SSH library

`third_party/crypto` is a copy of Go's SSH library, changed to behave like OpenSSH 9.6. **It does not get security updates by itself**; see its README.

## Test

```
go test ./...
```

`internal/shell/testdata/recorded.json` has some 850 command lines with what a real Ubuntu 24.04 printed for them. The files next to it were recorded there, too.

If the machine has `ssh`, `sftp` and `scp`, the tests also connect with them. The race detector needs a C compiler; from Windows, Zig can build the tests for Linux:

```
CGO_ENABLED=1 GOOS=linux CC="zig cc -target x86_64-linux-gnu.2.31" go test -race -c ./internal/shell
```

## Safety rules

- Nothing an attacker sends is ever executed. `safety_test.go` fails if the code gains a way to start processes or make outbound connections.
- Expose it to the internet only on a server of its own, installed as in [deploy/INSTALL.md](deploy/INSTALL.md): there, systemd also forbids it to open connections and to start programs.

## Licence

Copyright (c) 2026 leNicDev

The honeypot is under the [MIT + No Capture License](LICENSE), version 1.1 (`LicenseRef-MITNC-1.1`): you may use, change and distribute it, also commercially, unless you are an Excluded Party as defined there. This makes it source-available, not open source. It comes with **no warranty**.

It includes files and texts from Ubuntu 24.04 and a changed copy of Go's SSH library, which keep their own licences: see [licenses](licenses/README.md).

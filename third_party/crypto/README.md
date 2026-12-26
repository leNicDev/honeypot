# A patched copy of golang.org/x/crypto

Go's SSH server is easy to tell from OpenSSH before anyone logs in: it offers other algorithms and answers mistakes differently. The honeypot therefore uses this copy, through the `replace` line in the main `go.mod`.

It contains the packages that `ssh` needs, from version **v0.62.0**, without their tests, and `blake2b`, which the honeypot uses for `b2sum`. The licence is unchanged.

## What is different

- Changes to existing files are marked `// honeypot:`.
- New files start with "Not part of golang.org/x/crypto": `groups.go`, `sntrup761.go`, `umac.go`, `compress.go` and `openssh.go`. `moduli.gz` has the groups of `/etc/ssh/moduli` in Ubuntu 24.04.

They follow OpenSSH 9.6p1: its algorithm lists, `zlib@openssh.com`, the extension messages, the wording of errors, and the order of messages when a session opens. `sntrup761.go` and `umac.go` are written for a honeypot, which has no secrets to protect. **Do not use them anywhere else.**

## Security updates

`go get -u` and vulnerability scanners do not cover this copy. When x/crypto publishes a fix for `ssh`:

1. Copy the new files over these ones.
2. Apply the changes marked `// honeypot:` again. `git diff` shows them.
3. Update the version above and in the main `go.mod`, and run the tests.

## Test

```
cd third_party/crypto && go test ./ssh
go test ./internal/ssh
```

The second one, in the main directory, also connects with the `ssh` program of the machine, if there is one, once for each algorithm that both sides know.

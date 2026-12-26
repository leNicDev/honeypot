# Licences

The honeypot itself is under the MIT + No Capture License, version 1.1 (`LicenseRef-MITNC-1.1`): see [LICENSE](../LICENSE). It includes work of others, listed here, which keeps its own licence. The exclusions of the MITNC do not apply to that work.

## Libraries

| Library | Where | Licence |
|---|---|---|
| golang.org/x/crypto, with changes | `third_party/crypto` | BSD-3-clause, [text](../third_party/crypto/LICENSE) |
| golang.org/x/sys, and the Go standard library | linked | BSD-3-clause, [text](go.txt) |
| mvdan.cc/sh | linked | BSD-3-clause, [text](sh.txt) |
| github.com/BurntSushi/toml | linked | MIT, [text](toml.txt) |

## Files and texts from Ubuntu 24.04

`internal/shell/image` has files, help texts, package lists and program output, so that the fake server shows what a real one shows. [ubuntu-packages.md](ubuntu-packages.md) lists the packages that they come from, with version and licence. `available.gz`, `packages.gz` and `status.gz` are package lists of Ubuntu. `runs.gz` and `help.gz` have what programs print, among them some that are not in the list, such as nmap and strace.

The Go code in `internal/shell` repeats messages, help texts and screens of the programs that it imitates. They are under the licences of those programs, mostly the GPL.

No program from Ubuntu is included in binary form: their files are made up when somebody reads them.

## Texts of the licences

[GPL-1](GPL-1.txt), [GPL-2](GPL-2.txt), [GPL-3](GPL-3.txt), [LGPL-2](LGPL-2.txt), [LGPL-2.1](LGPL-2.1.txt), [LGPL-3](LGPL-3.txt), [GFDL-1.3](GFDL-1.3.txt), [Apache-2.0](Apache-2.0.txt), [Artistic](Artistic.txt), [MPL-1.1](MPL-1.1.txt), [MPL-2.0](MPL-2.0.txt), [PSF-2.0](PSF-2.0.txt), [CC0-1.0](CC0-1.0.txt). Shorter ones, such as the BSD and MIT licences, are in the `copyright` files of the packages.

Ubuntu is a trademark of Canonical Ltd. This project has no connection with Canonical or with the authors of the programs that it imitates.

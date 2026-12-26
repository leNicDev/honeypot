module honeypot

go 1.26.0

require (
	github.com/BurntSushi/toml v1.6.0
	golang.org/x/crypto v0.62.0
	mvdan.cc/sh/v3 v3.15.0
)

require golang.org/x/sys v0.51.0 // indirect

// A copy that also speaks what OpenSSH does; see its README.md.
replace golang.org/x/crypto => ./third_party/crypto

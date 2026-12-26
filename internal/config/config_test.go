package config

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func TestExampleMatchesDefaults(t *testing.T) {
	cfg, err := Load("../../honeypot.example.toml")
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(cfg, Default()) {
		t.Errorf("example file gives %+v, defaults are %+v", cfg, Default())
	}
}

func TestLoadRejects(t *testing.T) {
	tests := map[string]struct{ file, want string }{
		"unknown key":     {"[limits]\nmax_conections = 5", "limits.max_conections"},
		"zero limit":      {"[limits]\nmax_connections = 0", "limits.max_connections"},
		"unitless time":   {"[limits]\nidle_timeout = 30", "limits.idle_timeout"},
		"little memory":   {"[limits]\nmax_files_mb = 10", "limits.max_files_mb"},
		"short session":   {"[limits]\nsession_timeout = \"5s\"", "limits.session_timeout"},
		"small log total": {"[log]\nmax_total_mb = 100", "log.max_total_mb"},
		"bad version":     {"[ssh]\nserver_version = \"OpenSSH_9.6\"", "ssh.server_version"},
		"bad hostname":    {"[ssh]\nhostname = \"a b\"", "ssh.hostname"},
		"bad user":        {"[ssh.accounts]\n\"../x\" = \"y\"", "ssh.accounts"},
		"bad address":     {"[ssh]\nlisten = \"2222\"", "ssh.listen"},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "c.toml")
			if err := os.WriteFile(path, []byte(tt.file), 0o600); err != nil {
				t.Fatal(err)
			}
			_, err := Load(path)
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Errorf("got error %v, want one naming %s", err, tt.want)
			}
		})
	}
}

func TestAccountsReplaceDefaults(t *testing.T) {
	path := filepath.Join(t.TempDir(), "c.toml")
	for file, want := range map[string]int{"": 3, "[ssh.accounts]\npi = \"raspberry\"": 1, "[ssh.accounts]": 0} {
		if err := os.WriteFile(path, []byte(file), 0o600); err != nil {
			t.Fatal(err)
		}
		cfg, err := Load(path)
		if err != nil || len(cfg.SSH.Accounts) != want {
			t.Errorf("%q gives accounts %v, %v; want %d", file, cfg.SSH.Accounts, err, want)
		}
	}
}

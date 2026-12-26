// Package config loads the honeypot's TOML configuration.
package config

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"regexp"
	"time"

	"github.com/BurntSushi/toml"
)

// validVersion follows RFC 4253: at most 255 characters including the line end.
var validVersion = regexp.MustCompile(`^SSH-2\.0-[!-~][ -~]{0,240}$`)

// validName keeps host and user names safe to use in prompts and paths.
var validName = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_-]{0,31}$`)

type Config struct {
	SensorID string `toml:"sensor_id"`
	Log      Log    `toml:"log"`
	Limits   Limits `toml:"limits"`
	SSH      SSH    `toml:"ssh"`
}

type Log struct {
	Dir           string `toml:"dir"`
	MaxFileMB     int64  `toml:"max_file_mb"`
	MaxTotalMB    int64  `toml:"max_total_mb"`
	RetentionDays int    `toml:"retention_days"`
}

type Limits struct {
	MaxConnections          int           `toml:"max_connections"`
	MaxConnectionsPerSource int           `toml:"max_connections_per_source"`
	RatePerMinute           int           `toml:"rate_per_minute"`
	IdleTimeout             time.Duration `toml:"idle_timeout"`
	SessionTimeout          time.Duration `toml:"session_timeout"`
	MaxFilesMB              int64         `toml:"max_files_mb"`
}

type SSH struct {
	Listen        string            `toml:"listen"`
	HostKeyDir    string            `toml:"host_key_dir"`
	ServerVersion string            `toml:"server_version"`
	Hostname      string            `toml:"hostname"`
	PublicIP      string            `toml:"public_ip"` // optional
	Accounts      map[string]string `toml:"accounts"`  // user to password
}

// Default returns the settings used for anything the file leaves out.
func Default() Config {
	return Config{
		SensorID: "sensor-01",
		Log:      Log{Dir: "data/events", MaxFileMB: 100, MaxTotalMB: 5000, RetentionDays: 90},
		Limits: Limits{
			MaxConnections:          500,
			MaxConnectionsPerSource: 10,
			RatePerMinute:           60,
			IdleTimeout:             2 * time.Minute,
			SessionTimeout:          30 * time.Minute,
			MaxFilesMB:              1024,
		},
		SSH: SSH{
			Listen:        ":2222",
			HostKeyDir:    "data/hostkeys",
			ServerVersion: "SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13.20",
			Hostname:      "web01",
			Accounts:      map[string]string{"root": "123456", "admin": "admin", "ubuntu": "ubuntu"},
		},
	}
}

// Load reads and validates a configuration file. Unknown keys are errors, so
// a typo cannot silently leave a limit at its default.
func Load(path string) (Config, error) {
	cfg := Default()
	cfg.SSH.Accounts = nil // the file replaces the default accounts, it does not add to them
	meta, err := toml.DecodeFile(path, &cfg)
	if err != nil {
		return Config{}, fmt.Errorf("read config: %w", err)
	}
	if unknown := meta.Undecoded(); len(unknown) > 0 {
		return Config{}, fmt.Errorf("config %s: unknown settings: %v", path, unknown)
	}
	if !meta.IsDefined("ssh", "accounts") {
		cfg.SSH.Accounts = Default().SSH.Accounts
	}
	if err := cfg.validate(); err != nil {
		return Config{}, fmt.Errorf("config %s: %w", path, err)
	}
	return cfg, nil
}

func (c Config) validate() error {
	var errs []error
	check := func(ok bool, msg string) {
		if !ok {
			errs = append(errs, errors.New(msg))
		}
	}
	check(c.SensorID != "", "sensor_id must not be empty")
	check(c.Log.Dir != "", "log.dir must not be empty")
	check(c.Log.MaxFileMB >= 1, "log.max_file_mb must be at least 1")
	check(c.Log.MaxTotalMB >= 2*c.Log.MaxFileMB, "log.max_total_mb must be at least twice log.max_file_mb")
	check(c.Log.RetentionDays >= 1, "log.retention_days must be at least 1")
	check(c.Limits.MaxConnections >= 1, "limits.max_connections must be at least 1")
	check(c.Limits.MaxConnectionsPerSource >= 1, "limits.max_connections_per_source must be at least 1")
	check(c.Limits.RatePerMinute >= 1, "limits.rate_per_minute must be at least 1")
	check(c.Limits.IdleTimeout >= time.Second, `limits.idle_timeout must be at least "1s"`)
	check(c.Limits.SessionTimeout >= c.Limits.IdleTimeout, "limits.session_timeout must not be shorter than limits.idle_timeout")
	check(c.Limits.MaxFilesMB >= 256 && c.Limits.MaxFilesMB <= 1<<20, "limits.max_files_mb must be from 256 to 1048576")
	check(c.SSH.HostKeyDir != "", "ssh.host_key_dir must not be empty")
	check(validVersion.MatchString(c.SSH.ServerVersion), `ssh.server_version must look like "SSH-2.0-OpenSSH_9.6p1", in printable ASCII`)
	check(validName.MatchString(c.SSH.Hostname), "ssh.hostname must consist of letters, digits and hyphens")
	if c.SSH.PublicIP != "" {
		_, err := netip.ParseAddr(c.SSH.PublicIP)
		check(err == nil, "ssh.public_ip must be an IP address")
	}
	for user := range c.SSH.Accounts {
		check(validName.MatchString(user), fmt.Sprintf("ssh.accounts: %q is not a valid user name", user))
	}
	if _, _, err := net.SplitHostPort(c.SSH.Listen); err != nil {
		errs = append(errs, fmt.Errorf("ssh.listen: %w", err))
	}
	return errors.Join(errs...)
}

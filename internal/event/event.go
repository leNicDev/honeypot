// Package event defines what the honeypot records and writes it to disk.
//
// Field names follow the Elastic Common Schema where it has a matching field;
// everything else lives under "honeypot".
package event

import (
	"net/netip"
	"time"
)

// Actions recorded in event.action.
const (
	SensorStart        = "sensor.start"
	SensorStop         = "sensor.stop"
	ConnectionOpen     = "connection.open"
	ConnectionClose    = "connection.close"
	ConnectionRejected = "connection.rejected"
	SSHClient          = "ssh.client"
	AuthAttempt        = "auth.attempt"
	CommandInput       = "command.input"
	FileDownload       = "file.download"
	FileUpload         = "file.upload"
	PortForward        = "connection.forward"
)

// Outcomes recorded in event.outcome.
const (
	Success = "success"
	Failure = "failure"
)

// Event is one line in the event log.
type Event struct {
	Time        time.Time `json:"@timestamp"`
	Meta        Meta      `json:"event"`
	Observer    Observer  `json:"observer"`
	Service     Service   `json:"service,omitzero"`
	Source      Endpoint  `json:"source,omitzero"`
	Destination Endpoint  `json:"destination,omitzero"`
	User        User      `json:"user,omitzero"`
	Process     Process   `json:"process,omitzero"`
	URL         URL       `json:"url,omitzero"`
	File        File      `json:"file,omitzero"`
	Honeypot    Honeypot  `json:"honeypot,omitzero"`
}

type Meta struct {
	Action   string        `json:"action"`
	Outcome  string        `json:"outcome,omitempty"`
	Reason   string        `json:"reason,omitempty"`
	Duration time.Duration `json:"duration,omitempty"` // nanoseconds, as ECS defines it
}

// Observer identifies the sensor that recorded the event.
type Observer struct {
	Name string `json:"name"`
}

type Service struct {
	Type string `json:"type"`
}

type Endpoint struct {
	IP    netip.Addr `json:"ip,omitzero"`
	Port  uint16     `json:"port,omitempty"`
	Bytes int64      `json:"bytes,omitempty"` // bytes sent by this endpoint
}

type User struct {
	Name string `json:"name"`
}

type URL struct {
	Original string `json:"original"`
}

// File describes a file that the client has sent.
type File struct {
	Path string `json:"path"`
	Size int64  `json:"size"`
	Hash struct {
		SHA256 string `json:"sha256"`
	} `json:"hash"`
}

// Process describes a command line entered by the client.
type Process struct {
	CommandLine string `json:"command_line,omitempty"`
	Interactive bool   `json:"interactive"` // typed at a prompt
}

type Honeypot struct {
	SessionID string   `json:"session_id,omitempty"`
	Count     int      `json:"count,omitempty"` // connections summarised by this event
	Auth      *Auth    `json:"auth,omitempty"`
	SSH       *SSH     `json:"ssh,omitempty"`
	Forward   *Forward `json:"forward,omitempty"`
}

// Forward describes a connection that the client wants to have forwarded. The
// honeypot only pretends to do so.
type Forward struct {
	Host   string `json:"host"`
	Port   int    `json:"port"`
	Listen bool   `json:"listen,omitempty"` // for connections to the server
	Data   string `json:"data,omitempty"`   // the first bytes the client sent
}

// Auth describes one login attempt.
type Auth struct {
	Method         string  `json:"method"`             // "password" or "publickey"
	Password       *string `json:"password,omitempty"` // set even if empty, when a password was sent
	KeyType        string  `json:"key_type,omitempty"`
	KeyFingerprint string  `json:"key_fingerprint,omitempty"`
}

// SSH describes the client software, before any login.
type SSH struct {
	ClientVersion   string `json:"client_version,omitempty"`
	InvalidBanner   string `json:"invalid_banner,omitempty"`   // what a client sent that does not speak SSH
	Hassh           string `json:"hassh,omitempty"`            // MD5 fingerprint of the offered algorithms
	HasshAlgorithms string `json:"hassh_algorithms,omitempty"` // the text behind the fingerprint
}

// Sink accepts events. Implementations must be safe for concurrent use and
// must not fail the caller: a session carries on even if logging is broken.
type Sink interface {
	Write(Event)
}

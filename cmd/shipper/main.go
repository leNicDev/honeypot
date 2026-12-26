// Command shipper sends the events of the honeypot to a log server that speaks
// the protocol of Loki. It is a program of its own, because the honeypot must
// not be able to open connections.
package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"flag"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"
)

func main() {
	log := slog.New(slog.NewTextHandler(os.Stderr, nil))
	events := flag.String("events", "data/events", "directory of the event files")
	state := flag.String("state", "shipper.state", "file that remembers what was sent")
	server := flag.String("server", "", "address and port of the log server")
	cert := flag.String("cert", "", "file with the certificate of the log server")
	password := flag.String("password", "", "file with the password for the log server")
	flag.Parse()

	client, err := newClient(*cert)
	secret, passwordErr := os.ReadFile(*password)
	if err = errors.Join(err, passwordErr); err == nil && *server == "" {
		err = errors.New("no -server given")
	}
	if err != nil {
		log.Error("shipper failed", "err", err)
		os.Exit(1)
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	s := &shipper{
		dir: *events, state: *state, url: "https://" + *server + "/loki/api/v1/push", password: strings.TrimSpace(string(secret)),
		client: client, log: log, idle: 2 * time.Second, retry: time.Second, maxRetry: time.Minute,
	}
	log.Info("shipper started", "server", *server)
	if err := s.run(ctx); err != nil {
		log.Error("shipper failed", "err", err)
		os.Exit(1)
	}
}

// newClient connects only to servers that have exactly this certificate.
func newClient(cert string) (*http.Client, error) {
	data, err := os.ReadFile(cert)
	if err != nil {
		return nil, err
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(data) {
		return nil, errors.New("there is no certificate in " + cert)
	}
	return &http.Client{
		Timeout:       time.Minute,
		Transport:     &http.Transport{TLSClientConfig: &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12}, IdleConnTimeout: 5 * time.Minute},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}, nil
}

// Command honeypot runs the honeypot services.
package main

import (
	"context"
	"flag"
	"fmt"
	"log/slog"
	"net"
	"os"
	"os/signal"
	"runtime/debug"
	"syscall"

	"honeypot/internal/config"
	"honeypot/internal/event"
	"honeypot/internal/service"
	"honeypot/internal/ssh"
)

const usage = `Usage: honeypot serve [-config file]`

func main() {
	if len(os.Args) < 2 || os.Args[1] != "serve" {
		fmt.Fprintln(os.Stderr, usage)
		os.Exit(2)
	}
	flags := flag.NewFlagSet("serve", flag.ExitOnError)
	configPath := flags.String("config", "honeypot.toml", "configuration file")
	flags.Parse(os.Args[2:])

	log := slog.New(slog.NewTextHandler(os.Stderr, nil))
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := serve(ctx, *configPath, log); err != nil {
		log.Error("honeypot failed", "err", err)
		os.Exit(1)
	}
}

func serve(ctx context.Context, configPath string, log *slog.Logger) (err error) {
	cfg, err := config.Load(configPath)
	if err != nil {
		return err
	}
	if os.Getenv("GOMEMLIMIT") == "" { // collect garbage earlier when there is much of it
		debug.SetMemoryLimit(cfg.Limits.MaxFilesMB<<20 + 3<<29)
	}
	handler, err := ssh.New(ssh.Options{
		HostKeyDir:    cfg.SSH.HostKeyDir,
		ServerVersion: cfg.SSH.ServerVersion,
		Hostname:      cfg.SSH.Hostname,
		PublicIP:      cfg.SSH.PublicIP,
		Accounts:      cfg.SSH.Accounts,
		MaxFiles:      cfg.Limits.MaxFilesMB << 20,
	})
	if err != nil {
		return err
	}
	ln, err := net.Listen("tcp", cfg.SSH.Listen)
	if err != nil {
		return err
	}
	defer ln.Close()

	const mb = 1 << 20
	events, err := event.OpenWriter(event.Options{
		Dir:           cfg.Log.Dir,
		Sensor:        cfg.SensorID,
		MaxFileBytes:  cfg.Log.MaxFileMB * mb,
		MaxTotalBytes: cfg.Log.MaxTotalMB * mb,
		RetentionDays: cfg.Log.RetentionDays,
		Log:           log,
	})
	if err != nil {
		return err
	}
	defer func() {
		if closeErr := events.Close(); err == nil {
			err = closeErr
		}
	}()

	server := &service.Server{
		Handler: handler,
		Limiter: service.NewLimiter(service.Limits{
			MaxConns:          cfg.Limits.MaxConnections,
			MaxConnsPerSource: cfg.Limits.MaxConnectionsPerSource,
			RatePerMinute:     cfg.Limits.RatePerMinute,
		}),
		Sink:           events,
		Log:            log,
		IdleTimeout:    cfg.Limits.IdleTimeout,
		SessionTimeout: cfg.Limits.SessionTimeout,
	}

	log.Info("honeypot started", "sensor", cfg.SensorID, "ssh", ln.Addr().String(), "events", cfg.Log.Dir)
	events.Write(event.Event{Meta: event.Meta{Action: event.SensorStart}})
	err = server.Serve(ctx, ln)
	events.Write(event.Event{Meta: event.Meta{Action: event.SensorStop}})
	log.Info("honeypot stopped")
	return err
}

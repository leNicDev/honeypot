package main

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

// logServer remembers what it was sent.
type logServer struct {
	*httptest.Server
	mu    sync.Mutex
	down  bool
	lines []string
}

func newLogServer(t *testing.T) *logServer {
	l := &logServer{}
	l.Server = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		l.mu.Lock()
		defer l.mu.Unlock()
		if _, password, _ := r.BasicAuth(); password != "secret" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		if l.down {
			w.WriteHeader(http.StatusBadGateway)
			return
		}
		zip, err := gzip.NewReader(r.Body)
		if err != nil {
			t.Error(err)
			return
		}
		var body struct {
			Streams []struct{ Values [][2]string }
		}
		if err := json.NewDecoder(zip).Decode(&body); err != nil {
			t.Error(err)
			return
		}
		for _, v := range body.Streams[0].Values {
			l.lines = append(l.lines, v[1])
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	t.Cleanup(l.Close)
	return l
}

func (l *logServer) got() []string { l.mu.Lock(); defer l.mu.Unlock(); return slices.Clone(l.lines) }
func (l *logServer) setDown(down bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.down = down
}

type fixture struct {
	*testing.T
	server *logServer
	s      *shipper
	want   []string
}

func newFixture(t *testing.T) *fixture {
	server := newLogServer(t)
	dir := t.TempDir()
	cert := filepath.Join(dir, "cert")
	if err := os.WriteFile(cert, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw}), 0o600); err != nil {
		t.Fatal(err)
	}
	client, err := newClient(cert)
	if err != nil {
		t.Fatal(err)
	}
	events := filepath.Join(dir, "events")
	if err := os.Mkdir(events, 0o700); err != nil {
		t.Fatal(err)
	}
	return &fixture{T: t, server: server, s: &shipper{dir: events, state: filepath.Join(dir, "state"), url: server.URL, password: "secret", client: client,
		log: slog.New(slog.DiscardHandler), idle: time.Millisecond, retry: time.Millisecond, maxRetry: 5 * time.Millisecond}}
}

func (f *fixture) write(file, text string) {
	f.Helper()
	out, err := os.OpenFile(filepath.Join(f.s.dir, file), os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		f.Fatal(err)
	}
	defer out.Close()
	if _, err := out.WriteString(text); err != nil {
		f.Fatal(err)
	}
}

func (f *fixture) events(file string, n int) {
	f.Helper()
	for range n {
		line := fmt.Sprintf(`{"@timestamp":"2026-12-26T10:00:00.%09dZ","event":{"action":"x"}}`, len(f.want))
		f.want = append(f.want, line)
		f.write(file, line+"\n")
	}
}

// start runs the shipper until the returned function is called.
func (f *fixture) start() (stop func()) {
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error)
	go func() { done <- f.s.run(ctx) }()
	return func() {
		cancel()
		if err := <-done; err != nil {
			f.Error(err)
		}
	}
}

func (f *fixture) arrived() {
	f.Helper()
	for range 2000 {
		if len(f.server.got()) >= len(f.want) {
			break
		}
		time.Sleep(time.Millisecond)
	}
	if got := f.server.got(); !slices.Equal(got, f.want) {
		f.Fatalf("%d events arrived, not %d", len(got), len(f.want))
	}
}

func TestNothingIsLost(t *testing.T) {
	f := newFixture(t)
	f.events("events-20261226-000001.jsonl", 20)
	stop := f.start()
	f.arrived()
	f.events("events-20261226-000001.jsonl", 5)
	f.events("events-20261226-000002.jsonl", 5)
	f.arrived()

	// An outage, with a restart in the middle.
	f.server.setDown(true)
	f.events("events-20261226-000002.jsonl", 5)
	time.Sleep(20 * time.Millisecond)
	stop()
	f.events("events-20261227-000001.jsonl", 5)
	stop = f.start()
	time.Sleep(20 * time.Millisecond)
	f.server.setDown(false)
	f.arrived()
	stop()

	// Nothing is sent again, and the file may be deleted meanwhile.
	if err := os.Remove(filepath.Join(f.s.dir, "events-20261227-000001.jsonl")); err != nil {
		t.Fatal(err)
	}
	f.events("events-20261228-000001.jsonl", 3)
	stop = f.start()
	defer stop()
	f.arrived()
}

func TestHalfLines(t *testing.T) {
	f := newFixture(t)
	defer f.start()()
	line := `{"@timestamp":"2026-12-26T10:00:00Z","a":"` + strings.Repeat("x", batchBytes+5) + `"}`
	f.write("events-1.jsonl", line[:50])
	time.Sleep(20 * time.Millisecond)
	if got := f.server.got(); len(got) > 0 {
		t.Fatal("half an event was sent")
	}
	f.want = append(f.want, line)
	f.write("events-1.jsonl", line[50:]+"\n")
	f.arrived()
	f.write("events-1.jsonl", "not an event\n"+`{"@timestamp":"2026-12-26T1`) // a crash
	f.events("events-2.jsonl", 2)
	f.arrived()
}

func TestLogsEachReasonOnce(t *testing.T) {
	f := newFixture(t)
	var log bytes.Buffer
	f.s.log = slog.New(slog.NewTextHandler(&log, nil))
	dir := f.s.dir
	if err := os.Remove(dir); err != nil {
		t.Fatal(err)
	}
	f.server.setDown(true)
	stop := f.start()
	time.Sleep(50 * time.Millisecond)
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	f.events("events-1.jsonl", 1)
	time.Sleep(100 * time.Millisecond)
	f.server.setDown(false)
	f.arrived()
	stop()
	if got := log.String(); strings.Count(got, "level=WARN") != 2 || !strings.Contains(got, "502") {
		t.Errorf("logged:\n%s", got)
	}
}

func TestOnlyTheRightServer(t *testing.T) {
	f := newFixture(t)
	f.events("events-1.jsonl", 1)
	f.s.password = "wrong"
	if err := f.s.send(t.Context(), f.want); err == nil || !strings.Contains(err.Error(), "401") {
		t.Errorf("wrong password: %v", err)
	}
	if _, err := newClient(f.s.dir); err == nil {
		t.Error("works without a certificate")
	}
	f.s.client = &http.Client{} // knows only the authorities of the system
	if err := f.s.send(t.Context(), f.want); err == nil || !strings.Contains(err.Error(), "certificate") {
		t.Errorf("another certificate: %v", err)
	}
}

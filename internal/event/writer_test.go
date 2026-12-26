package event

import (
	"encoding/json"
	"log/slog"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

type fixture struct {
	opts Options
	now  time.Time
}

func newFixture(t *testing.T) *fixture {
	f := &fixture{now: time.Date(2026, 1, 10, 12, 0, 0, 0, time.UTC)}
	f.opts = Options{
		Dir: t.TempDir(), Sensor: "test", MaxFileBytes: 1 << 20, MaxTotalBytes: 1 << 30, RetentionDays: 7,
		Log: slog.New(slog.DiscardHandler), Now: func() time.Time { return f.now },
	}
	return f
}

func (f *fixture) open(t *testing.T) *Writer {
	t.Helper()
	w, err := OpenWriter(f.opts)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { w.Close() })
	return w
}

func (f *fixture) files(t *testing.T) []string {
	t.Helper()
	entries, err := os.ReadDir(f.opts.Dir)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, e := range entries {
		names = append(names, e.Name())
	}
	return names
}

func TestWriterFormat(t *testing.T) {
	f := newFixture(t)
	w := f.open(t)
	w.Write(Event{
		Meta:     Meta{Action: ConnectionClose, Reason: "a\nb\x1b[31m", Duration: time.Second},
		Service:  Service{Type: "ssh"},
		Source:   Endpoint{IP: netip.MustParseAddr("192.0.2.1"), Port: 1234, Bytes: 5},
		Honeypot: Honeypot{SessionID: "abc"},
	})
	w.Write(Event{Meta: Meta{Action: SensorStop}})
	w.Close()

	got, err := os.ReadFile(filepath.Join(f.opts.Dir, "events-20260110-000001.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	want := `{"@timestamp":"2026-01-10T12:00:00Z","event":{"action":"connection.close","reason":"a\nb\u001b[31m","duration":1000000000},"observer":{"name":"test"},"service":{"type":"ssh"},"source":{"ip":"192.0.2.1","port":1234,"bytes":5},"honeypot":{"session_id":"abc"}}
{"@timestamp":"2026-01-10T12:00:00Z","event":{"action":"sensor.stop"},"observer":{"name":"test"}}
`
	if string(got) != want {
		t.Errorf("got\n%s\nwant\n%s", got, want)
	}
}

func TestWriterStartsNewFile(t *testing.T) {
	f := newFixture(t)
	f.open(t).Close()
	w := f.open(t) // restart
	w.Write(Event{})
	f.now = f.now.Add(24 * time.Hour) // midnight
	w.Write(Event{})

	want := []string{"events-20260110-000001.jsonl", "events-20260110-000002.jsonl", "events-20260111-000001.jsonl"}
	if got := f.files(t); strings.Join(got, " ") != strings.Join(want, " ") {
		t.Errorf("got %v, want %v", got, want)
	}
}

func TestWriterPrunes(t *testing.T) {
	f := newFixture(t)
	f.opts.MaxFileBytes, f.opts.MaxTotalBytes = 1000, 3000
	for name, size := range map[string]int{
		"events-20260102-000001.jsonl": 1,    // past retention
		"events-20260104-000001.jsonl": 1000, // over the size limit
		"events-20260105-000001.jsonl": 1000,
		"events-20260106-000001.jsonl": 1000,
		"notes.txt":                    9000, // not ours
	} {
		if err := os.WriteFile(filepath.Join(f.opts.Dir, name), make([]byte, size), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	f.open(t)
	want := "events-20260105-000001.jsonl events-20260106-000001.jsonl events-20260110-000001.jsonl notes.txt"
	if got := strings.Join(f.files(t), " "); got != want {
		t.Errorf("got %s, want %s", got, want)
	}
}

func TestWriterStaysBelowTotalUnderConcurrentLoad(t *testing.T) {
	f := newFixture(t)
	f.opts.MaxFileBytes, f.opts.MaxTotalBytes = 2000, 10000
	w := f.open(t)
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			for range 200 {
				w.Write(Event{Meta: Meta{Action: ConnectionOpen}})
			}
		})
	}
	wg.Wait()
	w.Close()

	total := 0
	for _, name := range f.files(t) {
		data, err := os.ReadFile(filepath.Join(f.opts.Dir, name))
		if err != nil {
			t.Fatal(err)
		}
		total += len(data)
		for line := range strings.Lines(string(data)) {
			if !json.Valid([]byte(line)) {
				t.Fatalf("%s has a broken line: %q", name, line)
			}
		}
	}
	if total == 0 || total > 10000 {
		t.Errorf("logs take %d bytes, want 1 to 10000", total)
	}
}

func TestWriterRecoversFromDiskFailure(t *testing.T) {
	f := newFixture(t)
	w := f.open(t)
	w.file.Close() // the next write fails
	w.Write(Event{})
	w.Write(Event{}) // within the backoff
	if w.dropped != 2 {
		t.Errorf("dropped %d events, want 2", w.dropped)
	}
	f.now = f.now.Add(retryBackoff)
	w.Write(Event{Meta: Meta{Action: "after"}})
	w.Close()
	data, err := os.ReadFile(filepath.Join(f.opts.Dir, "events-20260110-000002.jsonl"))
	if err != nil || !strings.Contains(string(data), `"after"`) {
		t.Errorf("event after recovery not written: %q, %v", data, err)
	}
}

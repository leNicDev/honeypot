package main

import (
	"bytes"
	"cmp"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

const (
	batchBytes = 1 << 20
	maxLine    = 16 << 20 // events are much shorter
)

// position is up to where the log server has confirmed the events.
type position struct {
	File   string `json:"file"`
	Offset int64  `json:"offset"`
}

// shipper reads the event files in the order of their names, which is that of
// time, and moves on only when the server has taken what it sent. After a crash
// it may send a few events twice; Loki shows them once.
type shipper struct {
	dir, state, url, password string

	client                *http.Client
	log                   *slog.Logger
	idle, retry, maxRetry time.Duration
}

func (s *shipper) run(ctx context.Context) error {
	var at position
	data, err := os.ReadFile(s.state)
	if err == nil {
		err = json.Unmarshal(data, &at)
	}
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return fmt.Errorf("%s: %w", s.state, err)
	}
	wait, failing := s.retry, ""
	for ctx.Err() == nil {
		lines, next, err := s.read(at)
		if err == nil && len(lines) > 0 {
			err = s.send(ctx, lines)
		}
		if err == nil && next != at {
			err = s.save(next)
		}
		switch {
		case ctx.Err() != nil:
		case err != nil:
			if err.Error() != failing { // each reason once
				s.log.Warn("cannot send events, will keep trying", "err", err)
			}
			failing = err.Error()
			sleep(ctx, wait)
			wait = min(2*wait, s.maxRetry)
		default:
			if failing != "" {
				s.log.Info("sending events again")
			}
			wait, failing = s.retry, ""
			if next == at {
				sleep(ctx, s.idle)
			}
			at = next
		}
	}
	return nil
}

func sleep(ctx context.Context, d time.Duration) {
	select {
	case <-ctx.Done():
	case <-time.After(d):
	}
}

// read returns the next whole lines, and the position after them.
func (s *shipper) read(at position) ([]string, position, error) {
	entries, err := os.ReadDir(s.dir) // sorted
	if err != nil {
		return nil, at, err
	}
	var names []string // from the current one on
	for _, e := range entries {
		if e.Type().IsRegular() && strings.HasSuffix(e.Name(), ".jsonl") && e.Name() >= at.File {
			names = append(names, e.Name())
		}
	}
	if len(names) == 0 {
		return nil, at, nil
	}
	if names[0] != at.File { // the first one ever, or the current one was deleted
		at = position{File: names[0]}
	}
	file, err := os.Open(filepath.Join(s.dir, at.File))
	if err != nil {
		return nil, at, err
	}
	defer file.Close()
	for size := int64(batchBytes); ; size *= 4 {
		data, err := io.ReadAll(io.NewSectionReader(file, at.Offset, size))
		if err != nil {
			return nil, at, err
		}
		if end := bytes.LastIndexByte(data, '\n') + 1; end > 0 {
			at.Offset += int64(end)
			return strings.Split(string(data[:end-1]), "\n"), at, nil
		}
		if full := int64(len(data)) == size; full && size < maxLine {
			continue
		} else if full {
			return nil, at, fmt.Errorf("%s has a line of more than %d bytes at %d", at.File, size, at.Offset)
		}
		// The end of the file, or half a line. If there is a newer file, no
		// more will come.
		if len(names) > 1 {
			at = position{File: names[1]}
		}
		return nil, at, nil
	}
}

func (s *shipper) send(ctx context.Context, lines []string) error {
	type stream struct {
		Stream map[string]string `json:"stream"`
		Values [][2]string       `json:"values"`
	}
	values := make([][2]string, 0, len(lines))
	for _, line := range lines {
		var event struct {
			Time time.Time `json:"@timestamp"`
		}
		if json.Unmarshal([]byte(line), &event) != nil || event.Time.IsZero() {
			continue // written halfway when the power went, for example
		}
		values = append(values, [2]string{strconv.FormatInt(event.Time.UnixNano(), 10), line})
	}
	if len(values) == 0 {
		return nil
	}
	var body bytes.Buffer
	zip := gzip.NewWriter(&body)
	if err := cmp.Or(json.NewEncoder(zip).Encode(map[string][]stream{"streams": {{map[string]string{"job": "honeypot"}, values}}}), zip.Close()); err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, s.url, &body)
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Content-Encoding", "gzip")
	req.SetBasicAuth("sensor", s.password)
	resp, err := s.client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	text, _ := io.ReadAll(io.LimitReader(resp.Body, 300))
	if resp.StatusCode/100 != 2 {
		return fmt.Errorf("the log server answered %s %s", resp.Status, bytes.TrimSpace(text))
	}
	return nil
}

func (s *shipper) save(at position) error {
	data, err := json.Marshal(at)
	if err != nil {
		return err
	}
	tmp := s.state + ".tmp"
	if err := os.WriteFile(tmp, append(data, '\n'), 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, s.state)
}

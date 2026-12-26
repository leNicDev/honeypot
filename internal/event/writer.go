package event

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"sync"
	"time"
)

const (
	dayFormat    = "20060102"
	retryBackoff = 5 * time.Second
)

var fileName = regexp.MustCompile(`^events-(\d{8})-(\d{6})\.jsonl$`)

// Options configures a Writer.
type Options struct {
	Dir           string
	Sensor        string // written to observer.name on every event
	MaxFileBytes  int64
	MaxTotalBytes int64 // oldest files are deleted to stay below this
	RetentionDays int
	Log           *slog.Logger
	Now           func() time.Time // defaults to time.Now
}

// Writer appends events to events-<day>-<sequence>.jsonl files.
//
// Files are never renamed or reopened, so a log shipper can tail them safely
// and a line cut short by a crash can never run into the next event.
type Writer struct {
	opts Options

	mu         sync.Mutex
	file       *os.File
	day        string
	size       int64
	closed     bool
	dropped    int
	retryAfter time.Time
}

// OpenWriter creates the log directory and the first file, so that a
// misconfigured path is reported at startup.
func OpenWriter(opts Options) (*Writer, error) {
	if opts.Now == nil {
		opts.Now = time.Now
	}
	if err := os.MkdirAll(opts.Dir, 0o750); err != nil {
		return nil, fmt.Errorf("create log directory: %w", err)
	}
	w := &Writer{opts: opts}
	if err := w.rotate(opts.Now().UTC()); err != nil {
		return nil, err
	}
	return w, nil
}

// Write stamps the event with the time and sensor name and appends it. When
// the disk fails, events are dropped and counted until writing works again.
func (w *Writer) Write(e Event) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.closed {
		return
	}

	now := w.opts.Now().UTC()
	if e.Time.IsZero() {
		e.Time = now
	}
	e.Observer.Name = w.opts.Sensor

	line, err := json.Marshal(e)
	if err != nil {
		w.opts.Log.Error("cannot encode event", "action", e.Meta.Action, "err", err)
		return
	}
	line = append(line, '\n')

	if now.Before(w.retryAfter) {
		w.dropped++
		return
	}
	if err := w.append(line, now); err != nil {
		w.dropped++
		w.retryAfter = now.Add(retryBackoff)
		w.abandon()
		w.opts.Log.Error("cannot write event log, dropping events", "err", err, "dropped", w.dropped)
		return
	}
	if w.dropped > 0 {
		w.opts.Log.Warn("event log is writable again", "dropped", w.dropped)
		w.dropped = 0
	}
}

func (w *Writer) append(line []byte, now time.Time) error {
	full := w.size > 0 && w.size+int64(len(line)) > w.opts.MaxFileBytes
	if w.file == nil || full || now.Format(dayFormat) != w.day {
		if err := w.rotate(now); err != nil {
			return err
		}
	}
	n, err := w.file.Write(line)
	w.size += int64(n)
	return err
}

// Close flushes the current file. Later writes are ignored.
func (w *Writer) Close() error {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.closed = true
	if w.file == nil {
		return nil
	}
	err := errors.Join(w.file.Sync(), w.file.Close())
	w.file = nil
	return err
}

// abandon gives up on the current file, which may end in a partial line.
func (w *Writer) abandon() {
	if w.file != nil {
		w.file.Close()
		w.file = nil
	}
}

func (w *Writer) rotate(now time.Time) error {
	w.abandon()
	files, err := w.list()
	if err != nil {
		return err
	}
	files = w.prune(files, now)

	day := now.Format(dayFormat)
	seq := 1
	for _, f := range files {
		if f.day == day && f.seq >= seq {
			seq = f.seq + 1
		}
	}
	path := filepath.Join(w.opts.Dir, fmt.Sprintf("events-%s-%06d.jsonl", day, seq))
	file, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o640)
	if err != nil {
		return fmt.Errorf("create event log: %w", err)
	}
	w.file, w.day, w.size = file, day, 0
	return nil
}

type logFile struct {
	path string
	day  string
	seq  int
	size int64
}

// list returns the existing log files, oldest first.
func (w *Writer) list() ([]logFile, error) {
	entries, err := os.ReadDir(w.opts.Dir) // sorted by name, hence by age
	if err != nil {
		return nil, fmt.Errorf("list event logs: %w", err)
	}
	var files []logFile
	for _, entry := range entries {
		m := fileName.FindStringSubmatch(entry.Name())
		if m == nil {
			continue
		}
		info, err := entry.Info()
		if errors.Is(err, fs.ErrNotExist) {
			continue
		} else if err != nil {
			return nil, fmt.Errorf("list event logs: %w", err)
		}
		seq, _ := strconv.Atoi(m[2]) // six digits, cannot fail
		files = append(files, logFile{
			path: filepath.Join(w.opts.Dir, entry.Name()),
			day:  m[1], seq: seq, size: info.Size(),
		})
	}
	return files, nil
}

// prune deletes files that are past retention, then the oldest ones until a
// new file can grow to full size without exceeding the total limit.
func (w *Writer) prune(files []logFile, now time.Time) []logFile {
	var total int64
	for _, f := range files {
		total += f.size
	}
	oldest := now.AddDate(0, 0, -w.opts.RetentionDays).Format(dayFormat)
	budget := w.opts.MaxTotalBytes - w.opts.MaxFileBytes

	var kept []logFile
	for _, f := range files {
		expired := f.day < oldest
		if !expired && total <= budget {
			kept = append(kept, f)
			continue
		}
		if err := os.Remove(f.path); err != nil {
			w.opts.Log.Warn("cannot delete old event log", "path", f.path, "err", err)
			kept = append(kept, f)
			continue
		}
		total -= f.size
		if !expired {
			w.opts.Log.Warn("deleted event log early to stay within the size limit", "path", f.path)
		}
	}
	return kept
}

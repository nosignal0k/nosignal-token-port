package logging

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

const (
	// DefaultMaxFileBytes triggers size-based rotation at 50 MiB.
	DefaultMaxFileBytes int64 = 50 * 1024 * 1024
)

// RotatingWriter writes structured operational logs to daily/size-rotated files
// named app-YYYY-MM-DD.log (with rotated size segments app-YYYY-MM-DD.001.log).
type RotatingWriter struct {
	mu           sync.Mutex
	dir          string
	loc          *time.Location
	maxFileBytes int64
	nowFn        func() time.Time

	currentDay  string
	currentPath string
	currentSize int64
	file        *os.File
	closed      bool
}

// NewRotatingWriter creates a thread-safe daily + size rotating log writer inside dir.
func NewRotatingWriter(dir string, loc *time.Location, maxFileBytes int64) (*RotatingWriter, error) {
	dir = strings.TrimSpace(dir)
	if dir == "" {
		return nil, fmt.Errorf("log_dir cannot be empty")
	}
	if loc == nil {
		loc = time.UTC
	}
	if maxFileBytes <= 0 {
		maxFileBytes = DefaultMaxFileBytes
	}
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return nil, fmt.Errorf("create log_dir %q: %w", dir, err)
	}
	w := &RotatingWriter{
		dir:          dir,
		loc:          loc,
		maxFileBytes: maxFileBytes,
		nowFn:        time.Now,
	}
	if err := w.openForDayLocked(w.nowFn().In(w.loc).Format("2006-01-02")); err != nil {
		return nil, err
	}
	return w, nil
}

// Write appends p to the active daily log file, rotating on natural-day rollover or maxFileBytes.
func (w *RotatingWriter) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()

	if w.closed {
		return 0, os.ErrClosed
	}

	day := w.nowFn().In(w.loc).Format("2006-01-02")
	if w.file == nil || day != w.currentDay {
		if err := w.openForDayLocked(day); err != nil {
			return 0, err
		}
	} else if w.currentSize > 0 && w.currentSize+int64(len(p)) > w.maxFileBytes {
		if err := w.rotateBySizeLocked(day); err != nil {
			return 0, err
		}
	}

	n, err := w.file.Write(p)
	w.currentSize += int64(n)
	return n, err
}

// ActiveFilePath returns the absolute/clean path currently being written to so
// the cold archiver never compresses or deletes an active log file.
func (w *RotatingWriter) ActiveFilePath() string {
	if w == nil {
		return ""
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.currentPath
}

// Dir returns the configured log directory.
func (w *RotatingWriter) Dir() string {
	if w == nil {
		return ""
	}
	return w.dir
}

// Close flushes and closes the underlying active file.
func (w *RotatingWriter) Close() error {
	if w == nil {
		return nil
	}
	w.mu.Lock()
	defer w.mu.Unlock()

	w.closed = true
	if w.file == nil {
		return nil
	}
	err := w.file.Close()
	w.file = nil
	return err
}

func (w *RotatingWriter) openForDayLocked(day string) error {
	if w.file != nil {
		_ = w.file.Close()
		w.file = nil
	}
	path := filepath.Join(w.dir, fmt.Sprintf("app-%s.log", day))
	f, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o640)
	if err != nil {
		return fmt.Errorf("open log file %q: %w", path, err)
	}
	info, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return fmt.Errorf("stat log file %q: %w", path, err)
	}
	w.file = f
	w.currentDay = day
	w.currentPath = filepath.Clean(path)
	w.currentSize = info.Size()
	return nil
}

func (w *RotatingWriter) rotateBySizeLocked(day string) error {
	if w.file != nil {
		if err := w.file.Close(); err != nil {
			return fmt.Errorf("close active log before rotation: %w", err)
		}
		w.file = nil
	}

	// Pick the next unused sequential segment name app-YYYY-MM-DD.NNN.log.
	var dst string
	for seq := 1; seq <= 9999; seq++ {
		candidate := filepath.Join(w.dir, fmt.Sprintf("app-%s.%03d.log", day, seq))
		if _, err := os.Stat(candidate); os.IsNotExist(err) {
			dst = candidate
			break
		}
	}
	if dst == "" {
		dst = filepath.Join(w.dir, fmt.Sprintf("app-%s.%d.log", day, w.nowFn().UnixNano()))
	}

	if err := os.Rename(w.currentPath, dst); err != nil && !os.IsNotExist(err) {
		return fmt.Errorf("rotate log %q -> %q: %w", w.currentPath, dst, err)
	}
	return w.openForDayLocked(day)
}

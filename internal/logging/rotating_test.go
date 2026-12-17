package logging

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestRotatingWriterDailyAndSizeRotation(t *testing.T) {
	dir := t.TempDir()
	loc, err := time.LoadLocation("Asia/Shanghai")
	if err != nil {
		t.Fatalf("load tz: %v", err)
	}

	now := time.Date(2026, 12, 10, 23, 59, 50, 0, loc)
	w, err := NewRotatingWriter(dir, loc, 32)
	if err != nil {
		t.Fatalf("NewRotatingWriter: %v", err)
	}
	defer w.Close()
	w.nowFn = func() time.Time { return now }

	// Re-align day to mocked clock on first write.
	if _, err := w.Write([]byte("line-1-0123456789012345\n")); err != nil {
		t.Fatalf("write 1: %v", err)
	}
	if !strings.HasSuffix(w.ActiveFilePath(), "app-2026-12-10.log") {
		t.Fatalf("unexpected active file: %s", w.ActiveFilePath())
	}

	// Second write exceeds 32 bytes -> rotates existing day file to .001.log.
	if _, err := w.Write([]byte("line-2-0123456789012345\n")); err != nil {
		t.Fatalf("write 2: %v", err)
	}
	seg1 := filepath.Join(dir, "app-2026-12-10.001.log")
	if data, err := os.ReadFile(seg1); err != nil || !strings.Contains(string(data), "line-1-") {
		t.Fatalf("expected rotated segment %s with line-1, got err=%v data=%q", seg1, err, string(data))
	}

	// Advance clock across natural midnight -> opens app-2026-12-11.log.
	now = time.Date(2026, 12, 11, 0, 0, 5, 0, loc)
	if _, err := w.Write([]byte("next-day-line\n")); err != nil {
		t.Fatalf("write 3: %v", err)
	}
	if !strings.HasSuffix(w.ActiveFilePath(), "app-2026-12-11.log") {
		t.Fatalf("expected rollover to 2026-12-11, got %s", w.ActiveFilePath())
	}
	if data, err := os.ReadFile(w.ActiveFilePath()); err != nil || string(data) != "next-day-line\n" {
		t.Fatalf("unexpected next day file content: err=%v data=%q", err, string(data))
	}
}

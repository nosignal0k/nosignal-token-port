package archiver

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/klauspost/compress/zstd"
	"github.com/nosignal0k/nosignal-token-port/internal/security"
	"github.com/nosignal0k/nosignal-token-port/internal/store"
	"github.com/nosignal0k/nosignal-token-port/pkg/spi"
)

func setupArchiveTestStore(t *testing.T) (*store.SQLiteStore, *security.MasterKeys, string, string) {
	t.Helper()
	ctx := context.Background()
	st, err := store.OpenSQLite(filepath.Join(t.TempDir(), "archiver.db"))
	if err != nil {
		t.Fatalf("OpenSQLite: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })

	keys, err := security.DeriveMasterKeys("0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef")
	if err != nil {
		t.Fatalf("DeriveMasterKeys: %v", err)
	}
	ch, err := st.CreateChannel(ctx, store.CreateChannelInput{
		ID:      "ch-arch",
		Name:    "openai-main",
		Dialect: "openai",
		BaseURL: "https://api.openai.com",
		Models:  []string{"gpt-4o"},
		Credentials: []store.CredentialInput{{
			ID:     "cred-arch",
			Name:   "k1",
			APIKey: "sk-archive-test-key",
		}},
	}, keys)
	if err != nil {
		t.Fatalf("CreateChannel: %v", err)
	}
	ak, _, err := st.CreateAccessKey(ctx, store.CreateAccessKeyInput{Name: "bob"}, keys)
	if err != nil {
		t.Fatalf("CreateAccessKey: %v", err)
	}
	return st, keys, ch.ID, ak.ID
}

func TestArchiverLocalUsageAndAppLogsArchiveBeforePurge(t *testing.T) {
	ctx := context.Background()
	st, keys, chID, akID := setupArchiveTestStore(t)

	loc, _ := time.LoadLocation("Asia/Shanghai")
	now := time.Date(2026, 12, 17, 10, 0, 0, 0, loc)

	// Retention = 30 days -> cutoff local midnight is 2026-11-17 00:00+08:00.
	// Records on 2026-11-10 and 2026-11-11 are eligible; 2026-11-17 and 2026-12-16 must stay hot!
	records := []spi.UsageRecord{
		{RequestID: "old-1", AccessKeyID: akID, ChannelID: chID, CredentialID: "cred-arch", DialectName: "openai", ModelRequested: "gpt-4o", ModelActual: "gpt-4o", Usage: spi.TokenUsage{InputTokens: 100, OutputTokens: 50}, CostNanoUSD: 1000, HTTPStatus: 200, CreatedAt: time.Date(2026, 11, 10, 8, 0, 0, 0, loc)},
		{RequestID: "old-2", AccessKeyID: akID, ChannelID: chID, CredentialID: "cred-arch", DialectName: "openai", ModelRequested: "gpt-4o", ModelActual: "gpt-4o", Usage: spi.TokenUsage{InputTokens: 200, OutputTokens: 80}, CostNanoUSD: 2000, HTTPStatus: 200, CreatedAt: time.Date(2026, 11, 10, 23, 59, 59, 123_000_000, loc)},
		{RequestID: "old-3", AccessKeyID: akID, ChannelID: chID, CredentialID: "cred-arch", DialectName: "openai", ModelRequested: "gpt-4o", ModelActual: "gpt-4o", Usage: spi.TokenUsage{InputTokens: 300, OutputTokens: 90}, CostNanoUSD: 3000, HTTPStatus: 200, CreatedAt: time.Date(2026, 11, 11, 0, 0, 0, 0, loc)},
		{RequestID: "keep-edge", AccessKeyID: akID, ChannelID: chID, CredentialID: "cred-arch", DialectName: "openai", ModelRequested: "gpt-4o", ModelActual: "gpt-4o", Usage: spi.TokenUsage{InputTokens: 50, OutputTokens: 10}, CostNanoUSD: 500, HTTPStatus: 200, CreatedAt: time.Date(2026, 11, 17, 0, 0, 0, 0, loc)},
		{RequestID: "keep-today", AccessKeyID: akID, ChannelID: chID, CredentialID: "cred-arch", DialectName: "openai", ModelRequested: "gpt-4o", ModelActual: "gpt-4o", Usage: spi.TokenUsage{InputTokens: 60, OutputTokens: 20}, CostNanoUSD: 600, HTTPStatus: 200, CreatedAt: time.Date(2026, 12, 17, 9, 0, 0, 0, loc)},
	}
	if err := st.WriteUsageBatch(ctx, records, loc); err != nil {
		t.Fatalf("WriteUsageBatch: %v", err)
	}

	archiveDir := filepath.Join(t.TempDir(), "cold")
	logDir := filepath.Join(t.TempDir(), "logs")
	if err := os.MkdirAll(logDir, 0o750); err != nil {
		t.Fatalf("mkdir logDir: %v", err)
	}
	oldLog := filepath.Join(logDir, "app-2026-11-10.log")
	recentLog := filepath.Join(logDir, "app-2026-12-16.log")
	activeLog := filepath.Join(logDir, "app-2026-11-01.log") // explicitly marked active -> must NOT be removed
	_ = os.WriteFile(oldLog, []byte("{\"msg\":\"old log line\"}\n"), 0o640)
	_ = os.WriteFile(recentLog, []byte("{\"msg\":\"recent log\"}\n"), 0o640)
	_ = os.WriteFile(activeLog, []byte("{\"msg\":\"active log\"}\n"), 0o640)

	if _, err := st.UpdateArchiveSettings(ctx, store.UpdateArchiveSettingsInput{
		Enabled:            true,
		RetentionDays:      30,
		ScheduleTime:       "03:30",
		ArchiveLogsEnabled: true,
		TargetType:         "local",
		LocalDir:           archiveDir,
	}, keys); err != nil {
		t.Fatalf("UpdateArchiveSettings: %v", err)
	}

	arch := New(Options{
		Store:         st,
		Keys:          keys,
		Location:      loc,
		LogDir:        logDir,
		ActiveLogPath: func() string { return activeLog },
		BatchSize:     2,
		BatchSleep:    time.Millisecond,
	})
	arch.nowFn = func() time.Time { return now }

	summary, err := arch.RunNow(ctx, "manual")
	if err != nil {
		t.Fatalf("RunNow: %v", err)
	}
	if summary.Status != "completed" || summary.RowsArchived != 3 || summary.RowsDeleted != 3 || summary.FilesArchived != 3 {
		t.Fatalf("unexpected RunSummary: %+v", summary)
	}

	// Verify hot DB kept exactly the 2 non-expired rows.
	hotLogs, err := st.ListUsageLogs(ctx, store.UsageLogFilter{Limit: 20})
	if err != nil || len(hotLogs) != 2 {
		t.Fatalf("expected 2 hot logs remaining, got %d err=%v", len(hotLogs), err)
	}
	for _, r := range hotLogs {
		if r.RequestID != "keep-edge" && r.RequestID != "keep-today" {
			t.Fatalf("unexpected remaining hot log: %s", r.RequestID)
		}
	}

	// Verify daily_usage_rollups still preserves historical totals for archived days!
	rollups, err := st.GetUsageSummary(ctx, store.UsageSummaryFilter{From: "2026-11-10", To: "2026-11-11"})
	if err != nil || len(rollups) != 2 {
		t.Fatalf("expected 2 preserved rollup rows for archived days, got %d err=%v", len(rollups), err)
	}

	// Decompress 2026-11-10 .jsonl.zst with zstd and verify every row round-tripped faithfully.
	zstPath := filepath.Join(archiveDir, "usage", "2026-11", "usage_logs_2026-11-10.jsonl.zst")
	f, err := os.Open(zstPath)
	if err != nil {
		t.Fatalf("open archived zst: %v", err)
	}
	defer f.Close()
	zr, err := zstd.NewReader(f)
	if err != nil {
		t.Fatalf("zstd.NewReader: %v", err)
	}
	defer zr.Close()

	var decoded []store.UsageLogRow
	sc := bufio.NewScanner(zr)
	for sc.Scan() {
		var row store.UsageLogRow
		if err := json.Unmarshal(sc.Bytes(), &row); err != nil {
			t.Fatalf("unmarshal jsonl row: %v", err)
		}
		decoded = append(decoded, row)
	}
	if len(decoded) != 2 || decoded[0].RequestID != "old-1" || decoded[1].RequestID != "old-2" {
		t.Fatalf("unexpected decoded jsonl rows: %+v", decoded)
	}

	// Verify old app log was archived & deleted, while recent & active logs remained untouched.
	if _, err := os.Stat(oldLog); !os.IsNotExist(err) {
		t.Fatalf("expected old log %s to be deleted after verified archive", oldLog)
	}
	if _, err := os.Stat(filepath.Join(archiveDir, "logs", "2026-11", "app-2026-11-10.log.zst")); err != nil {
		t.Fatalf("expected archived log .zst file: %v", err)
	}
	if _, err := os.Stat(recentLog); err != nil {
		t.Fatalf("expected recent log preserved: %v", err)
	}
	if _, err := os.Stat(activeLog); err != nil {
		t.Fatalf("expected active log preserved: %v", err)
	}
}

func TestArchiverFailurePreservesAllHotDataAndFiresCallback(t *testing.T) {
	ctx := context.Background()
	st, keys, chID, akID := setupArchiveTestStore(t)

	// S3 mock server accepts PUT but fails HEAD verification -> Archive-Before-Purge MUST abort delete!
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.Method {
		case http.MethodPut:
			_, _ = io.Copy(io.Discard, r.Body)
			w.WriteHeader(http.StatusOK)
		case http.MethodHead:
			w.WriteHeader(http.StatusInternalServerError)
		}
	}))
	defer srv.Close()

	now := time.Date(2026, 12, 17, 10, 0, 0, 0, time.UTC)
	if err := st.WriteUsageBatch(ctx, []spi.UsageRecord{
		{RequestID: "must-not-delete", AccessKeyID: akID, ChannelID: chID, CredentialID: "cred-arch", DialectName: "openai", ModelRequested: "gpt-4o", ModelActual: "gpt-4o", HTTPStatus: 200, CreatedAt: time.Date(2026, 10, 1, 12, 0, 0, 0, time.UTC)},
	}, time.UTC); err != nil {
		t.Fatalf("WriteUsageBatch: %v", err)
	}

	if _, err := st.UpdateArchiveSettings(ctx, store.UpdateArchiveSettingsInput{
		Enabled:           true,
		RetentionDays:     30,
		ScheduleTime:      "03:30",
		TargetType:        "s3",
		S3Endpoint:        srv.URL,
		S3Region:          "auto",
		S3Bucket:          "cold",
		S3AccessKeyID:     "AK",
		S3SecretAccessKey: "SK",
		S3ForcePathStyle:  true,
	}, keys); err != nil {
		t.Fatalf("UpdateArchiveSettings: %v", err)
	}

	var failCallbacks atomic.Int32
	arch := New(Options{
		Store:             st,
		Keys:              keys,
		Location:          time.UTC,
		HTTPClientFactory: func() *http.Client { return srv.Client() },
		OnFailure: func(_ context.Context, _ store.ArchiveRunRecord, _ error) {
			failCallbacks.Add(1)
		},
		BatchSize:  100,
		BatchSleep: 0,
	})
	arch.nowFn = func() time.Time { return now }

	summary, err := arch.RunNow(ctx, "manual")
	if err == nil || summary.Status != "failed" {
		t.Fatalf("expected archive failure when S3 HEAD fails, got summary=%+v err=%v", summary, err)
	}
	if failCallbacks.Load() != 1 {
		t.Fatalf("expected OnFailure callback once, got %d", failCallbacks.Load())
	}

	// Zero rows deleted!
	logs, err := st.ListUsageLogs(ctx, store.UsageLogFilter{Limit: 10})
	if err != nil || len(logs) != 1 || logs[0].RequestID != "must-not-delete" {
		t.Fatalf("hot usage_logs MUST be preserved on archive verification failure, got %+v err=%v", logs, err)
	}
}

func TestArchiverPreventsConcurrentOverlap(t *testing.T) {
	ctx := context.Background()
	st, keys, _, _ := setupArchiveTestStore(t)
	arch := New(Options{Store: st, Keys: keys, Location: time.UTC})
	arch.running.Store(true)
	defer arch.running.Store(false)

	_, err := arch.RunNow(ctx, "manual")
	if !errors.Is(err, ErrArchiveAlreadyRunning) {
		t.Fatalf("expected ErrArchiveAlreadyRunning, got %v", err)
	}
	if !strings.Contains(arch.CutoffBound(30), "T") {
		t.Fatalf("unexpected cutoff bound: %s", arch.CutoffBound(30))
	}
}

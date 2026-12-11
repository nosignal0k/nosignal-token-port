package store

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	"github.com/nosignal0k/nosignal-token-port/internal/config"
	"github.com/nosignal0k/nosignal-token-port/internal/security"
	"github.com/nosignal0k/nosignal-token-port/pkg/spi"
)

func TestSQLiteStoreSyncSoftDisableAndUsageBatch(t *testing.T) {
	ctx := context.Background()
	dbPath := filepath.Join(t.TempDir(), "data", "test.db")
	st, err := OpenSQLite(dbPath)
	if err != nil {
		t.Fatalf("OpenSQLite: %v", err)
	}
	defer st.Close()

	if err := st.Ping(ctx); err != nil {
		t.Fatalf("Ping: %v", err)
	}

	// Verify WAL mode and foreign_keys=ON.
	var journalMode string
	if err := st.readDB.QueryRowContext(ctx, "PRAGMA journal_mode;").Scan(&journalMode); err != nil {
		t.Fatalf("query journal_mode: %v", err)
	}
	if journalMode != "wal" {
		t.Fatalf("expected journal_mode=wal, got %q", journalMode)
	}
	var fk int
	if err := st.writeDB.QueryRowContext(ctx, "PRAGMA foreign_keys;").Scan(&fk); err != nil {
		t.Fatalf("query foreign_keys: %v", err)
	}
	if fk != 1 {
		t.Fatalf("expected foreign_keys=1, got %d", fk)
	}

	mk, err := security.DeriveMasterKeys("0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef")
	if err != nil {
		t.Fatal(err)
	}
	k1, _ := security.GenerateAccessKey()
	k2, _ := security.GenerateAccessKey()

	cfg1, err := config.Parse([]byte(`
access_keys:
  - id: "key-1"
    name: "alice"
    owner: "alice"
    key: "` + k1 + `"
    max_concurrency: 5
  - id: "key-2"
    name: "bob"
    owner: "bob"
    key: "` + k2 + `"
channels:
  - id: "ch-1"
    name: "openai-1"
    dialect: "openai"
    base_url: "https://api.openai.com"
    credentials:
      - id: "cred-1"
        name: "oai-key-1"
        api_key: "sk-proj-secret-one"
`))
	if err != nil {
		t.Fatalf("Parse cfg1: %v", err)
	}

	rotated, err := st.SyncConfig(ctx, cfg1, mk)
	if err != nil {
		t.Fatalf("SyncConfig cfg1: %v", err)
	}
	if len(rotated) != 0 {
		t.Fatalf("expected 0 rotated on first sync, got %v", rotated)
	}

	// Verify credential secret is stored encrypted and decrypts back accurately.
	var ct, nonce []byte
	if err := st.readDB.QueryRowContext(ctx, `SELECT secret_ciphertext, secret_nonce FROM credentials WHERE id = 'cred-1'`).Scan(&ct, &nonce); err != nil {
		t.Fatalf("query encrypted cred: %v", err)
	}
	plain, err := mk.DecryptSecret(ct, nonce)
	if err != nil || plain != "sk-proj-secret-one" {
		t.Fatalf("decrypt mismatch: plain=%q err=%v", plain, err)
	}

	// Write usage batch referencing key-2 (which will be removed in cfg2).
	shanghai, _ := time.LoadLocation("Asia/Shanghai")
	recTime := time.Date(2026, 12, 11, 16, 30, 0, 0, time.UTC) // 2026-12-12 00:30 Asia/Shanghai
	err = st.WriteUsageBatch(ctx, []spi.UsageRecord{
		{
			RequestID:      "req-1",
			AccessKeyID:    "key-2",
			ChannelID:      "ch-1",
			CredentialID:   "cred-1",
			DialectName:    "openai",
			ModelRequested: "deepseek-chat",
			ModelActual:    "deepseek-v3",
			Usage: spi.TokenUsage{
				InputTokens:      100,
				CacheReadTokens:  50,
				CacheWriteTokens: 20,
				OutputTokens:     40,
				ReasoningTokens:  10,
				IsEstimated:      true,
			},
			CostNanoUSD: 0,
			TTFTMs:      120,
			TotalMs:     850,
			HTTPStatus:  200,
			CreatedAt:   recTime,
		},
	}, shanghai)
	if err != nil {
		t.Fatalf("WriteUsageBatch: %v", err)
	}

	// Sync cfg2: remove key-2 and rotate cred-1 api_key. Must soft-disable key-2 without FK failure!
	cfg2, err := config.Parse([]byte(`
access_keys:
  - id: "key-1"
    name: "alice"
    owner: "alice"
    key: "` + k1 + `"
channels:
  - id: "ch-1"
    name: "openai-1"
    dialect: "openai"
    base_url: "https://api.openai.com"
    credentials:
      - id: "cred-1"
        name: "oai-key-1"
        api_key: "sk-proj-secret-rotated"
`))
	if err != nil {
		t.Fatalf("Parse cfg2: %v", err)
	}
	rotated, err = st.SyncConfig(ctx, cfg2, mk)
	if err != nil {
		t.Fatalf("SyncConfig cfg2: %v", err)
	}
	if len(rotated) != 1 || rotated[0] != "cred-1" {
		t.Fatalf("expected cred-1 to be detected as rotated, got %v", rotated)
	}

	// Verify key-2 is soft-disabled (enabled=0), NOT deleted, and rollup joins cleanly.
	keysList, err := st.ListAccessKeys(ctx)
	if err != nil {
		t.Fatalf("ListAccessKeys: %v", err)
	}
	if len(keysList) != 2 {
		t.Fatalf("expected 2 access keys (1 active, 1 soft-disabled), got %d", len(keysList))
	}

	summary, err := st.GetUsageSummary(ctx, UsageSummaryFilter{From: "2026-12-12", To: "2026-12-12"})
	if err != nil {
		t.Fatalf("GetUsageSummary: %v", err)
	}
	if len(summary) != 1 {
		t.Fatalf("expected 1 summary row on 2026-12-12 (Asia/Shanghai), got %d", len(summary))
	}
	if summary[0].AccessKeyName != "bob" || summary[0].TotalCacheWriteTokens != 20 || summary[0].TotalReasoningTokens != 10 {
		t.Fatalf("unexpected summary row: %+v", summary[0])
	}

	logs, err := st.ListUsageLogs(ctx, UsageLogFilter{Limit: 10})
	if err != nil {
		t.Fatalf("ListUsageLogs: %v", err)
	}
	if len(logs) != 1 || !logs[0].IsEstimated || logs[0].ModelActual != "deepseek-v3" {
		t.Fatalf("unexpected log row: %+v", logs)
	}
}

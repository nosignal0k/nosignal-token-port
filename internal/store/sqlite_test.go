package store

import (
	"context"
	"errors"
	"path/filepath"
	"testing"
	"time"

	"github.com/nosignal0k/nosignal-token-port/internal/config"
	"github.com/nosignal0k/nosignal-token-port/internal/security"
	"github.com/nosignal0k/nosignal-token-port/pkg/quotamath"
	"github.com/nosignal0k/nosignal-token-port/pkg/spi"
)

func TestSQLiteStoreSeedOnceCRUDSoftDeleteAndUsage(t *testing.T) {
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
server:
  global_daily_budget_usd: 100
  public_base_url: "https://gw.tailnet.ts.net"
access_keys:
  - id: "key-1"
    name: "alice"
    owner: "alice"
    key: "` + k1 + `"
    max_concurrency: 5
    daily_budget_usd: 20
    budget_action: "block"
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

	// 1. First cold-start seed imports channels, access_keys, and system_settings.
	seeded, err := st.SeedIfEmpty(ctx, cfg1, mk)
	if err != nil {
		t.Fatalf("SeedIfEmpty cfg1: %v", err)
	}
	if !seeded {
		t.Fatal("expected first SeedIfEmpty on empty DB to return seeded=true")
	}

	// 2. Second SeedIfEmpty with different YAML must NOT overwrite SQLite source of truth!
	cfg2, err := config.Parse([]byte(`
server:
  global_daily_budget_usd: 999
access_keys:
  - id: "key-1"
    name: "alice-overwritten"
    key: "` + k1 + `"
channels:
  - id: "ch-other"
    name: "should-not-import"
    dialect: "openai"
    base_url: "https://api.example.com"
    credentials:
      - id: "cred-other"
        name: "cred-other"
        api_key: "sk-other"
`))
	if err != nil {
		t.Fatalf("Parse cfg2: %v", err)
	}
	seeded2, err := st.SeedIfEmpty(ctx, cfg2, mk)
	if err != nil {
		t.Fatalf("SeedIfEmpty cfg2: %v", err)
	}
	if seeded2 {
		t.Fatal("expected second SeedIfEmpty on non-empty DB to return seeded=false")
	}

	bs, err := st.LoadBusinessState(ctx, mk)
	if err != nil {
		t.Fatalf("LoadBusinessState: %v", err)
	}
	if len(bs.Channels) != 1 || bs.Channels[0].ID != "ch-1" {
		t.Fatalf("expected SQLite channels untouched, got %+v", bs.Channels)
	}
	if bs.Channels[0].Credentials[0].APIKey != "sk-proj-secret-one" {
		t.Fatalf("decrypted secret mismatch: %q", bs.Channels[0].Credentials[0].APIKey)
	}
	if bs.Settings.GlobalDailyBudgetNano != 100*quotamath.NanoPerUSD {
		t.Fatalf("expected seeded global daily budget $100, got %d", bs.Settings.GlobalDailyBudgetNano)
	}
	if bs.Settings.GatewayPublicBaseURL != "https://gw.tailnet.ts.net" {
		t.Fatalf("unexpected public base url: %q", bs.Settings.GatewayPublicBaseURL)
	}

	// 3. Test SQLite CRUD: rotate credential secret, issue new compliant AccessKey, upsert model prices.
	_, rotated, err := st.UpdateCredential(ctx, "cred-1", UpdateCredentialInput{
		Name:           "oai-key-1-rotated",
		APIKey:         "sk-proj-secret-rotated",
		MaxConcurrency: 12,
	}, mk)
	if err != nil || !rotated {
		t.Fatalf("UpdateCredential rotate: rotated=%v err=%v", rotated, err)
	}
	_, rotatedAgain, err := st.UpdateCredential(ctx, "cred-1", UpdateCredentialInput{
		Name:           "oai-key-1-renamed",
		MaxConcurrency: 15,
	}, mk)
	if err != nil || rotatedAgain {
		t.Fatalf("UpdateCredential preserve secret: rotated=%v err=%v", rotatedAgain, err)
	}

	issued, rawIssued, err := st.CreateAccessKey(ctx, CreateAccessKeyInput{
		Name:              "charlie-dev",
		OwnerLabel:        "charlie",
		AllowedModels:     []string{"deepseek-*"},
		DailyBudgetNano:   15 * quotamath.NanoPerUSD,
		MonthlyBudgetNano: 200 * quotamath.NanoPerUSD,
		BudgetAction:      "block",
	}, mk)
	if err != nil {
		t.Fatalf("CreateAccessKey: %v", err)
	}
	if !security.ValidateAccessKeyFormat(rawIssued) {
		t.Fatalf("issued key %q failed strict CRC32 validation", rawIssued)
	}
	if issued.BudgetAction != "block" || issued.DailyBudgetNano != 15*quotamath.NanoPerUSD {
		t.Fatalf("unexpected issued key record: %+v", issued)
	}

	// 4. Write usage logs for key-2 (referencing deepseek-v3 + unpriced qwen3-coder), then soft-delete key-2.
	shanghai, _ := time.LoadLocation("Asia/Shanghai")
	recTime := time.Date(2026, 12, 11, 16, 30, 0, 0, time.UTC) // 2026-12-12 00:30 Asia/Shanghai
	_, err = st.UpsertModelPrice(ctx, ModelPriceRecord{
		ModelID:             "deepseek-v3",
		InputNanoPer1M:      quotamath.USDToNano(0.28),
		CacheReadNanoPer1M:  quotamath.USDToNano(0.07),
		OutputNanoPer1M:     quotamath.USDToNano(1.14),
		ReasoningNanoPer1M:  quotamath.USDToNano(1.14),
	})
	if err != nil {
		t.Fatalf("UpsertModelPrice: %v", err)
	}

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
				InputTokens:      1_000_000,
				CacheReadTokens:  1_000_000,
				CacheWriteTokens: 20,
				OutputTokens:     40,
				ReasoningTokens:  10,
				IsEstimated:      true,
			},
			CostNanoUSD: quotamath.USDToNano(0.35),
			TTFTMs:      120,
			TotalMs:     850,
			HTTPStatus:  200,
			CreatedAt:   recTime,
		},
		{
			RequestID:      "req-2",
			AccessKeyID:    "key-2",
			ChannelID:      "ch-1",
			CredentialID:   "cred-1",
			DialectName:    "openai",
			ModelRequested: "qwen3-coder",
			ModelActual:    "qwen3-coder",
			Usage:          spi.TokenUsage{InputTokens: 500, OutputTokens: 200},
			CostNanoUSD:    0,
			HTTPStatus:     200,
			CreatedAt:      recTime,
		},
	}, shanghai)
	if err != nil {
		t.Fatalf("WriteUsageBatch: %v", err)
	}

	// Soft-delete key-2 must succeed without FK violation!
	if err := st.SoftDeleteAccessKey(ctx, "key-2"); err != nil {
		t.Fatalf("SoftDeleteAccessKey: %v", err)
	}
	if err := st.SoftDeleteAccessKey(ctx, "does-not-exist"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expected ErrNotFound, got %v", err)
	}

	// Check unpriced models detection.
	unpriced, err := st.ListUnpricedModels(ctx, "2026-12-01")
	if err != nil {
		t.Fatalf("ListUnpricedModels: %v", err)
	}
	if len(unpriced) != 1 || unpriced[0] != "qwen3-coder" {
		t.Fatalf("expected [qwen3-coder] unpriced, got %v", unpriced)
	}

	// Check cache savings calculation on summary: 1M cache_read * ($0.28 - $0.07) = $0.21 = 210,000,000 nano.
	summary, err := st.GetUsageSummary(ctx, UsageSummaryFilter{From: "2026-12-12", To: "2026-12-12", Model: "deepseek-v3"})
	if err != nil {
		t.Fatalf("GetUsageSummary: %v", err)
	}
	if len(summary) != 1 || summary[0].AccessKeyName != "bob" || summary[0].CacheSavedNanoUSD != quotamath.USDToNano(0.21) {
		t.Fatalf("unexpected summary row: %+v", summary)
	}

	// Check budget hydration.
	globalToday, keyToday, keyMonth, err := st.GetBudgetHydration(ctx, "2026-12-12", "2026-12")
	if err != nil {
		t.Fatalf("GetBudgetHydration: %v", err)
	}
	if globalToday != quotamath.USDToNano(0.35) || keyToday["key-2"] != quotamath.USDToNano(0.35) || keyMonth["key-2"] != quotamath.USDToNano(0.35) {
		t.Fatalf("unexpected budget hydration: global=%d today=%v month=%v", globalToday, keyToday, keyMonth)
	}
}

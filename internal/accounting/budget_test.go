package accounting

import (
	"context"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/nosignal0k/nosignal-token-port/internal/config"
	"github.com/nosignal0k/nosignal-token-port/internal/security"
	"github.com/nosignal0k/nosignal-token-port/internal/store"
	"github.com/nosignal0k/nosignal-token-port/pkg/quotamath"
	"github.com/nosignal0k/nosignal-token-port/pkg/spi"
)

func TestBudgetTrackerHydrationEnforcementRolloverAndRace(t *testing.T) {
	ctx := context.Background()
	shanghai, _ := time.LoadLocation("Asia/Shanghai")
	now := time.Date(2026, 12, 31, 23, 30, 0, 0, shanghai)

	st, err := store.OpenSQLite(filepath.Join(t.TempDir(), "budget.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	mk, _ := security.DeriveMasterKeys("0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef")
	k1, _ := security.GenerateAccessKey()
	cfg, _ := config.Parse([]byte(`
access_keys:
  - id: "key-a"
    name: "alice"
    key: "` + k1 + `"
channels:
  - id: "ch-1"
    name: "oai"
    dialect: "openai"
    base_url: "https://api.openai.com"
    credentials:
      - id: "cred-1"
        name: "c1"
        api_key: "sk-1"
`))
	if _, err := st.SeedIfEmpty(ctx, cfg, mk); err != nil {
		t.Fatal(err)
	}

	// Pre-populate $5.00 spend on 2026-12-31 Asia/Shanghai.
	if err := st.WriteUsageBatch(ctx, []spi.UsageRecord{
		{
			RequestID:      "req-pre",
			AccessKeyID:    "key-a",
			ChannelID:      "ch-1",
			CredentialID:   "cred-1",
			DialectName:    "openai",
			ModelRequested: "gpt-4o",
			ModelActual:    "gpt-4o",
			CostNanoUSD:    quotamath.USDToNano(5.0),
			HTTPStatus:     200,
			CreatedAt:      now,
		},
	}, shanghai); err != nil {
		t.Fatal(err)
	}

	bt := NewBudgetTracker(shanghai, nil)
	bt.nowFn = func() time.Time { return now }
	if err := bt.Hydrate(ctx, st); err != nil {
		t.Fatalf("Hydrate: %v", err)
	}

	snap := bt.Snapshot()
	if snap.GlobalTodayNano != quotamath.USDToNano(5.0) || snap.KeyTodayNano["key-a"] != quotamath.USDToNano(5.0) {
		t.Fatalf("unexpected hydrated snapshot: %+v", snap)
	}

	// Block limit of $5.00 must reject immediately.
	limBlock := BudgetLimit{
		AccessKeyID:       "key-a",
		AccessKeyName:     "alice",
		DailyBudgetNano:   quotamath.USDToNano(5.0),
		MonthlyBudgetNano: quotamath.USDToNano(50.0),
		Action:            "block",
	}
	if res := bt.Check(limBlock, quotamath.USDToNano(100.0)); res.Allowed || res.ErrorCode != "access_key_daily_budget_exceeded" {
		t.Fatalf("expected daily block, got %+v", res)
	}

	// warn_only allows through even when over daily budget.
	limWarn := limBlock
	limWarn.Action = "warn_only"
	if res := bt.Check(limWarn, quotamath.USDToNano(100.0)); !res.Allowed {
		t.Fatalf("expected warn_only allowed, got %+v", res)
	}

	// Global daily kill-switch ALWAYS blocks even for warn_only keys.
	if res := bt.Check(limWarn, quotamath.USDToNano(5.0)); res.Allowed || res.ErrorCode != "global_daily_budget_exceeded" {
		t.Fatalf("expected global kill-switch block, got %+v", res)
	}

	// Concurrent spend increments (-race check).
	var wg sync.WaitGroup
	for i := 0; i < 50; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			bt.RecordSpend(limWarn, quotamath.USDToNano(0.10), quotamath.USDToNano(100.0))
		}()
	}
	wg.Wait()
	if got := bt.Snapshot().GlobalTodayNano; got != quotamath.USDToNano(10.0) {
		t.Fatalf("expected $10.00 after 50 * $0.10 concurrent spends, got %d", got)
	}

	// Cross natural midnight into 2027-01-01 -> BOTH daily and monthly counters reset lazily!
	now = now.Add(45 * time.Minute)
	afterRoll := bt.Snapshot()
	if afterRoll.Day != "2027-01-01" || afterRoll.Month != "2027-01" || afterRoll.GlobalTodayNano != 0 || len(afterRoll.KeyMonthNano) != 0 {
		t.Fatalf("expected clean day+month rollover, got %+v", afterRoll)
	}
}

type captureAlertEmitter struct {
	mu     sync.Mutex
	events []spi.AlertEvent
}

func (c *captureAlertEmitter) Emit(evt spi.AlertEvent) {
	c.mu.Lock()
	c.events = append(c.events, evt)
	c.mu.Unlock()
}

func TestBudgetTrackerEmits80And100AlertsOncePerPeriod(t *testing.T) {
	bt := NewBudgetTracker(time.UTC, nil)
	em := &captureAlertEmitter{}
	bt.SetAlertEmitter(em)

	lim := BudgetLimit{
		AccessKeyID:     "k1",
		AccessKeyName:   "dev-key",
		DailyBudgetNano: quotamath.USDToNano(10.0),
		Action:          "block",
	}
	globalCap := quotamath.USDToNano(20.0)

	// Spend $8.00 -> triggers key daily 80% once.
	bt.RecordSpend(lim, quotamath.USDToNano(8.0), globalCap)
	// Spend $0.50 -> still under 100%, must NOT duplicate 80%.
	bt.RecordSpend(lim, quotamath.USDToNano(0.5), globalCap)
	// Spend $2.00 ($10.50 total) -> triggers key daily 100% once.
	bt.RecordSpend(lim, quotamath.USDToNano(2.0), globalCap)
	// Subsequent blocked Check must NOT duplicate key daily 100%.
	if res := bt.Check(lim, globalCap); res.Allowed {
		t.Fatalf("expected key daily budget block")
	}

	if len(em.events) != 2 {
		t.Fatalf("expected 2 deduplicated budget alerts (80%% + 100%%), got %d: %+v", len(em.events), em.events)
	}
	if em.events[0].Type != spi.AlertBudgetWarn80 || em.events[1].Type != spi.AlertBudgetExceeded {
		t.Fatalf("unexpected alert sequence: %+v", em.events)
	}
}

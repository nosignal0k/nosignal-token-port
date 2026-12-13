package accounting

import (
	"context"
	"fmt"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/nosignal0k/nosignal-token-port/internal/config"
	"github.com/nosignal0k/nosignal-token-port/internal/security"
	"github.com/nosignal0k/nosignal-token-port/internal/store"
	"github.com/nosignal0k/nosignal-token-port/pkg/spi"
)

func TestBusAndSQLiteBatchSinkHighConcurrencyZeroBusy(t *testing.T) {
	ctx := context.Background()
	dbPath := filepath.Join(t.TempDir(), "stress.db")
	st, err := store.OpenSQLite(dbPath)
	if err != nil {
		t.Fatalf("OpenSQLite: %v", err)
	}
	defer st.Close()

	mk, err := security.DeriveMasterKeys("0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef")
	if err != nil {
		t.Fatal(err)
	}
	k1, _ := security.GenerateAccessKey()
	cfg, err := config.Parse([]byte(`
access_keys:
  - id: "key-stress"
    name: "stress-user"
    key: "` + k1 + `"
channels:
  - id: "ch-stress"
    name: "openai-stress"
    dialect: "openai"
    base_url: "https://api.openai.com"
    credentials:
      - id: "cred-stress"
        name: "cred-1"
        api_key: "sk-proj-stress-secret"
`))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.SeedIfEmpty(ctx, cfg, mk); err != nil {
		t.Fatal(err)
	}

	sink := NewSQLiteBatchSink(st, cfg.Location, 50, 100*time.Millisecond, nil)
	bus := NewBus(4096, []spi.UsageSink{sink}, nil)

	const totalRecords = 500
	var wg sync.WaitGroup
	for i := 0; i < totalRecords; i++ {
		wg.Add(1)
		go func(n int) {
			defer wg.Done()
			ok := bus.Emit(spi.UsageRecord{
				RequestID:      fmt.Sprintf("req-%d", n),
				AccessKeyID:    "key-stress",
				ChannelID:      "ch-stress",
				CredentialID:   "cred-stress",
				DialectName:    "openai",
				ModelRequested: "gpt-4o",
				ModelActual:    "gpt-4o",
				Usage: spi.TokenUsage{
					InputTokens:      10,
					CacheReadTokens:  5,
					CacheWriteTokens: 2,
					OutputTokens:     20,
					ReasoningTokens:  3,
				},
				HTTPStatus: 200,
				CreatedAt:  time.Now(),
			})
			if !ok {
				t.Errorf("bus dropped record %d", n)
			}
		}(i)
	}
	wg.Wait()

	closeCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	if err := bus.Close(closeCtx); err != nil {
		t.Fatalf("bus.Close: %v", err)
	}
	if bus.Dropped() != 0 {
		t.Fatalf("expected 0 dropped records, got %d", bus.Dropped())
	}

	summary, err := st.GetUsageSummary(ctx, store.UsageSummaryFilter{AccessKeyID: "key-stress"})
	if err != nil {
		t.Fatalf("GetUsageSummary: %v", err)
	}
	if len(summary) != 1 {
		t.Fatalf("expected 1 rollup row, got %d", len(summary))
	}
	if summary[0].TotalRequests != totalRecords || summary[0].TotalOutputTokens != totalRecords*20 || summary[0].TotalReasoningTokens != totalRecords*3 {
		t.Fatalf("unexpected rollup totals: %+v", summary[0])
	}
}

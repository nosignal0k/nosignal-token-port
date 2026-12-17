package alerting

import (
	"context"
	"errors"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/nosignal0k/nosignal-token-port/internal/security"
	"github.com/nosignal0k/nosignal-token-port/internal/store"
	"github.com/nosignal0k/nosignal-token-port/pkg/spi"
)

type stubSender struct {
	chType     string
	mu         sync.Mutex
	failCount  int
	statusCode int
	calls      []spi.AlertEvent
}

func (s *stubSender) Type() string { return s.chType }

func (s *stubSender) Send(_ context.Context, _ store.AlertChannelWithSecret, evt spi.AlertEvent) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.calls = append(s.calls, evt)
	if s.failCount > 0 {
		s.failCount--
		code := s.statusCode
		if code == 0 {
			code = 502
		}
		return code, errors.New("upstream webhook temporary error")
	}
	return 200, nil
}

func (s *stubSender) count() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.calls)
}

func TestDispatcherCooldownDedupRetryRecoveryAndTestBypass(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	st, err := store.OpenSQLite(filepath.Join(t.TempDir(), "disp.db"))
	if err != nil {
		t.Fatalf("OpenSQLite: %v", err)
	}
	defer st.Close()
	keys, _ := security.DeriveMasterKeys("0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef")

	ch, err := st.CreateAlertChannel(ctx, store.CreateAlertChannelInput{
		Name:        "Ops Webhook",
		Type:        store.AlertChannelTypeWebhook,
		Events:      []string{"channel_open", "channel_recovered"},
		CooldownSec: 900,
		Config:      store.AlertChannelSecretConfig{URL: "https://hooks.example.com/ops"},
	}, keys)
	if err != nil {
		t.Fatalf("CreateAlertChannel: %v", err)
	}

	// First delivery fails once with 502 then succeeds on retry.
	sender := &stubSender{chType: store.AlertChannelTypeWebhook, failCount: 1, statusCode: 502}
	disp := NewDispatcher(Options{
		Store:       st,
		Keys:        keys,
		RetryDelays: []time.Duration{time.Millisecond, time.Millisecond},
	})
	now := time.Date(2026, 12, 17, 21, 0, 0, 0, time.UTC)
	disp.nowFn = func() time.Time { return now }
	disp.RegisterSender(sender)
	if err := disp.ReloadChannels(ctx); err != nil {
		t.Fatalf("ReloadChannels: %v", err)
	}
	disp.Start(ctx)

	// Emit duplicate channel_open events within cooldown -> only 1 delivered (2 calls due to 1 retry),
	// second is suppressed and audited once.
	evt := spi.AlertEvent{
		Type:     spi.AlertChannelOpen,
		Severity: spi.AlertSeverityCritical,
		DedupKey: "channel_open:ch-1",
		Title:    "Channel Open",
		Message:  "Breaker opened",
	}
	disp.Emit(evt)
	disp.Emit(evt)
	disp.Emit(evt)

	// Recovery bypasses cooldown immediately.
	disp.Emit(spi.AlertEvent{
		Type:     spi.AlertChannelRecovered,
		Severity: spi.AlertSeverityInfo,
		DedupKey: "channel_open:ch-1",
		Title:    "Channel Recovered",
		Message:  "Probe succeeded",
	})

	// Test notification works synchronously and bypasses cooldown.
	testRec, err := disp.SendTest(ctx, ch.ID)
	if err != nil || testRec.Status != "sent" || !testRec.IsTest {
		t.Fatalf("SendTest unexpected: rec=%+v err=%v", testRec, err)
	}

	if err := disp.Close(context.Background()); err != nil {
		t.Fatalf("Close: %v", err)
	}

	// Total sender calls: 2 (first channel_open with 1 retry) + 1 (channel_recovered) + 1 (SendTest) = 4.
	if got := sender.count(); got != 4 {
		t.Fatalf("expected 4 total sender calls, got %d", got)
	}

	deliveries, err := st.ListAlertDeliveries(ctx, store.AlertDeliveryFilter{Limit: 20})
	if err != nil {
		t.Fatalf("ListAlertDeliveries: %v", err)
	}
	var sentCnt, suppCnt int
	for _, d := range deliveries {
		if d.Status == "sent" {
			sentCnt++
		} else if d.Status == "suppressed" {
			suppCnt++
		}
	}
	if sentCnt != 3 || suppCnt != 1 {
		t.Fatalf("expected 3 sent and 1 suppressed delivery records, got sent=%d suppressed=%d (%+v)", sentCnt, suppCnt, deliveries)
	}
}

func TestDispatcherNonBlockingQueueDrop(t *testing.T) {
	disp := NewDispatcher(Options{QueueSize: 2})
	// Not started -> Emit must never block even when overflowing queue.
	var done atomic.Bool
	go func() {
		for i := 0; i < 10; i++ {
			disp.Emit(spi.AlertEvent{Type: spi.AlertBudgetWarn80, Title: "t"})
		}
		done.Store(true)
	}()
	deadline := time.Now().Add(time.Second)
	for !done.Load() && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	if !done.Load() {
		t.Fatalf("Emit blocked on full queue")
	}
	if disp.DroppedCount() != 8 {
		t.Fatalf("expected 8 dropped alerts, got %d", disp.DroppedCount())
	}
}

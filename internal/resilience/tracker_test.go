package resilience

import (
	"sync"
	"testing"
	"time"
)

func TestTrackerCircuitBreakerAndLazyRecovery(t *testing.T) {
	now := time.Date(2026, 12, 11, 12, 0, 0, 0, time.UTC)
	tr := NewTracker(Config{
		ChannelBreakerThreshold: 2,
		ChannelBreakerOpen:      30 * time.Second,
		MaxChannelBreakerOpen:   120 * time.Second,
		DefaultCooldown:         60 * time.Second,
	})
	tr.nowFn = func() time.Time { return now }

	// 1st failure does not open breaker.
	tr.RecordChannelFailure("ch-1", false, "502")
	if ok, probe := tr.TryEnterChannel("ch-1"); !ok || probe {
		t.Fatalf("expected healthy enter, got ok=%v probe=%v", ok, probe)
	}

	// 2nd failure opens breaker for 30s.
	tr.RecordChannelFailure("ch-1", false, "503")
	if ok, _ := tr.TryEnterChannel("ch-1"); ok {
		t.Fatal("expected channel breaker to block while OPEN")
	}

	// Advance 31s -> first caller admitted as single HALF_OPEN probe; second concurrent caller blocked.
	now = now.Add(31 * time.Second)
	if ok, probe := tr.TryEnterChannel("ch-1"); !ok || !probe {
		t.Fatalf("expected single HALF_OPEN probe, got ok=%v probe=%v", ok, probe)
	}
	if ok, _ := tr.TryEnterChannel("ch-1"); ok {
		t.Fatal("expected concurrent caller blocked while probe is in flight")
	}

	// Probe fails -> doubles backoff to 60s.
	tr.RecordChannelFailure("ch-1", true, "503 again")
	now = now.Add(45 * time.Second)
	if ok, _ := tr.TryEnterChannel("ch-1"); ok {
		t.Fatal("expected channel still OPEN during doubled 60s backoff")
	}

	// Advance past 60s -> probe succeeds -> HEALTHY.
	now = now.Add(20 * time.Second)
	if ok, probe := tr.TryEnterChannel("ch-1"); !ok || !probe {
		t.Fatalf("expected probe after doubled backoff, got ok=%v probe=%v", ok, probe)
	}
	tr.RecordSuccess("ch-1", "cred-1")
	if st := tr.ChannelStatus("ch-1"); st.State != StateHealthy {
		t.Fatalf("expected HEALTHY after probe success, got %+v", st)
	}
}

func TestTrackerCredentialCooldownAndQuarantine(t *testing.T) {
	now := time.Date(2026, 12, 11, 12, 0, 0, 0, time.UTC)
	tr := NewTracker(Config{DefaultCooldown: 45 * time.Second})
	tr.nowFn = func() time.Time { return now }

	tr.RecordCredCooldown("cred-1", 20*time.Second, "429")
	if tr.IsCredentialAvailable("cred-1") {
		t.Fatal("expected cred-1 unavailable during cooldown")
	}
	now = now.Add(21 * time.Second)
	if !tr.IsCredentialAvailable("cred-1") {
		t.Fatal("expected cred-1 lazily recovered after cooldown")
	}

	tr.RecordCredQuarantine("cred-2", "402 insufficient balance")
	now = now.Add(24 * time.Hour)
	if tr.IsCredentialAvailable("cred-2") {
		t.Fatal("quarantined credential must not recover automatically")
	}
	tr.ResetCredential("cred-2")
	if !tr.IsCredentialAvailable("cred-2") {
		t.Fatal("reset credential must become available immediately")
	}
}

func TestConcurrencyGuardRace(t *testing.T) {
	g := NewConcurrencyGuard()
	const limit = 3
	var wg sync.WaitGroup
	for i := 0; i < 50; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			rel, ok := g.TryAcquire("cred-1", limit)
			if !ok {
				return
			}
			if cur := g.InFlight("cred-1"); cur > limit {
				t.Errorf("in-flight %d exceeded limit %d", cur, limit)
			}
			time.Sleep(time.Millisecond)
			rel()
		}()
	}
	wg.Wait()
	if cur := g.InFlight("cred-1"); cur != 0 {
		t.Fatalf("expected 0 in-flight after completion, got %d", cur)
	}
}

func TestTrackerPerModelLockoutAntiCollateralDamage(t *testing.T) {
	now := time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)
	tr := NewTracker(Config{DefaultCooldown: 60 * time.Second})
	tr.nowFn = func() time.Time { return now }

	// Lock only (cred-1, claude-opus-4-6) for 30s.
	tr.RecordModelLockout("cred-1", "claude-opus-4-6", 30*time.Second, "429 tpm")
	if tr.IsModelAvailable("cred-1", "claude-opus-4-6") {
		t.Fatal("expected claude-opus-4-6 locked on cred-1")
	}
	// Sibling model on the SAME credential MUST stay healthy!
	if !tr.IsModelAvailable("cred-1", "claude-haiku-4-5") {
		t.Fatal("sibling model claude-haiku-4-5 must NOT be affected by claude-opus-4-6 lockout")
	}
	if !tr.IsCredentialAvailable("cred-1") {
		t.Fatal("credential itself must stay available when only one model is locked")
	}

	views := tr.CredentialModelLockouts("cred-1")
	if len(views) != 1 || views[0].Model != "claude-opus-4-6" || views[0].RemainingSec != 30 {
		t.Fatalf("unexpected lockout views: %+v", views)
	}

	// Manual unlock works immediately.
	if !tr.UnlockModel("cred-1", "claude-opus-4-6") {
		t.Fatal("expected UnlockModel to return true")
	}
	if !tr.IsModelAvailable("cred-1", "claude-opus-4-6") {
		t.Fatal("expected claude-opus-4-6 available right after manual unlock")
	}

	// Lazy expiration after duration elapses.
	tr.RecordModelLockout("cred-1", "claude-sonnet-4-6", 20*time.Second, "429")
	now = now.Add(21 * time.Second)
	if !tr.IsModelAvailable("cred-1", "claude-sonnet-4-6") {
		t.Fatal("expected lazy unlock after lockout expiry")
	}

	// ResetCredential clears all model lockouts too.
	tr.RecordModelLockout("cred-1", "claude-opus-4-6", 60*time.Second, "429")
	tr.ResetCredential("cred-1")
	if len(tr.CredentialModelLockouts("cred-1")) != 0 {
		t.Fatal("ResetCredential must clear model lockouts too")
	}
}

func TestTrackerTransitionBooleansForAlerts(t *testing.T) {
	now := time.Date(2026, 12, 17, 12, 0, 0, 0, time.UTC)
	tr := NewTracker(Config{
		ChannelBreakerThreshold: 2,
		ChannelBreakerOpen:      10 * time.Second,
	})
	tr.nowFn = func() time.Time { return now }

	if !tr.RecordCredQuarantine("cred-1", "401") {
		t.Fatal("first quarantine must report transitioned=true")
	}
	if tr.RecordCredQuarantine("cred-1", "401") {
		t.Fatal("duplicate quarantine must report transitioned=false")
	}

	if tr.RecordChannelFailure("ch-1", false, "502") {
		t.Fatal("below threshold must report opened=false")
	}
	if !tr.RecordChannelFailure("ch-1", false, "502") {
		t.Fatal("crossing threshold must report opened=true")
	}
	if tr.RecordChannelFailure("ch-1", false, "502") {
		t.Fatal("already-open channel must report opened=false")
	}

	now = now.Add(11 * time.Second)
	allowed, isProbe := tr.TryEnterChannel("ch-1")
	if !allowed || !isProbe {
		t.Fatal("expected half-open probe admission")
	}
	if !tr.RecordModelSuccess("ch-1", "cred-2", "gpt-4o") {
		t.Fatal("probe success must report recovered=true")
	}
	if tr.RecordModelSuccess("ch-1", "cred-2", "gpt-4o") {
		t.Fatal("already-healthy success must report recovered=false")
	}
}

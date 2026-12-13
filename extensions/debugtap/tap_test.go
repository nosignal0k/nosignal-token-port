package debugtap

import (
	"bytes"
	"context"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/nosignal0k/nosignal-token-port/pkg/spi"
)

func TestRingTapLifecycleFilterTruncationRedactionAndExpiry(t *testing.T) {
	now := time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)
	tap := New(3) // Small ring to verify FIFO overwrite.
	tap.nowFn = func() time.Time { return now }

	// 1. Default disabled: zero capture.
	rc := &spi.RequestContext{RequestID: "req-off", AccessKeyID: "key-1", StartedAt: now}
	_ = tap.BeforeForward(context.Background(), rc)
	if rc.CaptureDebug {
		t.Fatal("CaptureDebug must stay false when tap is disabled")
	}
	tap.AfterComplete(context.Background(), rc, nil)
	if len(tap.Entries()) != 0 {
		t.Fatal("disabled tap must capture 0 entries")
	}

	// 2. Enable filtered to key-1 with 30m TTL.
	st := tap.Configure(true, "key-1", 30)
	if !st.Enabled || st.AccessKeyID != "key-1" || st.RemainingSec != 1800 {
		t.Fatalf("unexpected enabled status: %+v", st)
	}

	// Non-matching key is skipped.
	rcOther := &spi.RequestContext{RequestID: "req-other", AccessKeyID: "key-2", StartedAt: now}
	_ = tap.BeforeForward(context.Background(), rcOther)
	if rcOther.CaptureDebug {
		t.Fatal("non-matching key must not be captured")
	}

	// Matching key is captured with 16KB truncation and header/body secret redaction.
	oversized := bytes.Repeat([]byte("A"), MaxPreviewBytes+2048)
	hdrs := http.Header{}
	hdrs.Set("Authorization", "Bearer sk-ns-abcdef1234567890_12345678")
	hdrs.Set("Content-Type", "application/json")

	for i := 1; i <= 4; i++ {
		item := &spi.RequestContext{
			RequestID:          fmt.Sprintf("req-%d", i),
			Method:             http.MethodPost,
			Path:               "/v1/chat/completions",
			AccessKeyID:        "key-1",
			AccessKeyName:      "alice",
			DialectName:        "openai",
			ModelRequested:     "deepseek-chat",
			ModelActual:        "deepseek-v3",
			Headers:            hdrs,
			StartedAt:          now,
			RequestBodyPreview: oversized,
			ResponsePreview:    []byte("leaked sk-ant-api03-supersecretkey1234567890"),
			HTTPStatus:         200,
			FailoverTrace: []spi.FailoverAttempt{
				{ChannelName: "p1", CredentialName: "c1", StatusCode: 429, Action: "model_lockout"},
				{ChannelName: "p2", CredentialName: "c2", StatusCode: 200, Action: "success"},
			},
		}
		_ = tap.BeforeForward(context.Background(), item)
		if !item.CaptureDebug {
			t.Fatalf("expected CaptureDebug=true for req-%d", i)
		}
		tap.AfterComplete(context.Background(), item, nil)
	}

	// Ring capacity 3 should retain req-4, req-3, req-2 (newest first), evicting req-1.
	entries := tap.Entries()
	if len(entries) != 3 {
		t.Fatalf("expected 3 entries, got %d", len(entries))
	}
	if entries[0].RequestID != "req-4" || entries[2].RequestID != "req-2" {
		t.Fatalf("unexpected ring ordering: %q .. %q", entries[0].RequestID, entries[2].RequestID)
	}
	if !strings.Contains(entries[0].RequestPreview, "[truncated at 16KB]") {
		t.Fatal("expected oversized request preview to be truncated at 16KB")
	}
	if strings.Contains(entries[0].HeadersRedacted, "abcdef1234567890") || !strings.Contains(entries[0].HeadersRedacted, "[REDACTED]") {
		t.Fatalf("auth header not redacted: %s", entries[0].HeadersRedacted)
	}
	if strings.Contains(entries[0].ResponsePreview, "supersecretkey1234567890") {
		t.Fatalf("secret in response preview not redacted: %s", entries[0].ResponsePreview)
	}
	if len(entries[0].FailoverTrace) != 2 {
		t.Fatalf("expected 2 failover trace steps, got %d", len(entries[0].FailoverTrace))
	}

	// 3. Auto-expiry after 30 minutes disables capture automatically.
	now = now.Add(31 * time.Minute)
	rcAfterExp := &spi.RequestContext{RequestID: "req-exp", AccessKeyID: "key-1", StartedAt: now}
	_ = tap.BeforeForward(context.Background(), rcAfterExp)
	if rcAfterExp.CaptureDebug || tap.Status().Enabled {
		t.Fatal("expected tap to auto-disable after TTL expiry")
	}

	// 4. Clear empties buffer.
	tap.Clear()
	if len(tap.Entries()) != 0 || tap.Status().EntryCount != 0 {
		t.Fatal("expected empty ring after Clear")
	}
}

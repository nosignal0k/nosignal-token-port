package webhook

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/nosignal0k/nosignal-token-port/internal/store"
	"github.com/nosignal0k/nosignal-token-port/pkg/spi"
)

func TestTelegramSenderHTMLFormattingEscapingAndRedaction(t *testing.T) {
	var gotPath string
	var gotBody map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath = r.URL.Path
		raw, _ := io.ReadAll(r.Body)
		_ = json.Unmarshal(raw, &gotBody)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"ok":true,"result":{"message_id":42}}`))
	}))
	defer srv.Close()

	loc, _ := time.LoadLocation("Asia/Shanghai")
	sender := NewTelegramSender(func(_ string) (*http.Client, error) { return srv.Client(), nil }, loc)

	ch := store.AlertChannelWithSecret{
		AlertChannelRecord: store.AlertChannelRecord{ID: "a1", Name: "Ops TG", Type: "telegram"},
		Config: store.AlertChannelSecretConfig{
			BotToken:   "99999:SECRETTOKEN",
			ChatID:     "-100123456",
			APIBaseURL: srv.URL,
		},
	}
	evt := spi.AlertEvent{
		ID:         "evt_1",
		Type:       spi.AlertCredQuarantined,
		Severity:   spi.AlertSeverityCritical,
		DedupKey:   "cred_quarantined:c1",
		Title:      "Cred <Quarantined>",
		Message:    "Failed with key sk-proj-supersecret1234567890",
		Metadata:   map[string]any{"channel": "openai-main"},
		OccurredAt: time.Date(2026, 12, 17, 13, 0, 0, 0, time.UTC),
	}

	status, err := sender.Send(context.Background(), ch, evt)
	if err != nil || status != 200 {
		t.Fatalf("Telegram Send failed: status=%d err=%v", status, err)
	}
	if gotPath != "/bot99999:SECRETTOKEN/sendMessage" {
		t.Fatalf("unexpected telegram path: %s", gotPath)
	}
	if gotBody["parse_mode"] != "HTML" || gotBody["chat_id"] != "-100123456" {
		t.Fatalf("unexpected telegram payload: %+v", gotBody)
	}
	text, _ := gotBody["text"].(string)
	if !strings.Contains(text, "&lt;Quarantined&gt;") {
		t.Fatalf("expected HTML escaping in telegram text: %s", text)
	}
	if strings.Contains(text, "supersecret1234567890") {
		t.Fatalf("secret leaked into telegram text: %s", text)
	}
}

func TestGenericWebhookSenderSignatureAndHeaders(t *testing.T) {
	var (
		gotRawBody []byte
		gotSig     string
		gotTS      string
		gotCustom  string
	)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotRawBody, _ = io.ReadAll(r.Body)
		gotSig = r.Header.Get(HeaderSignature)
		gotTS = r.Header.Get(HeaderTimestamp)
		gotCustom = r.Header.Get("X-Team-Env")
		w.WriteHeader(http.StatusAccepted)
	}))
	defer srv.Close()

	sender := NewGenericWebhookSender(func(_ string) (*http.Client, error) { return srv.Client(), nil }, time.UTC)
	ch := store.AlertChannelWithSecret{
		AlertChannelRecord: store.AlertChannelRecord{ID: "w1", Name: "Ops Hook", Type: "webhook"},
		Config: store.AlertChannelSecretConfig{
			URL:           srv.URL + "/alerts",
			SigningSecret: "whsec-top-secret",
			Headers: map[string]string{
				"X-Team-Env":             "production",
				"X-Nosignal-Signature-256": "must-be-ignored",
			},
		},
	}
	evt := spi.AlertEvent{
		ID:         "evt_2",
		Type:       spi.AlertArchiveFailed,
		Severity:   spi.AlertSeverityCritical,
		DedupKey:   "archive_failed:2026-10-01",
		Title:      "Cold Archive Failed",
		Message:    "S3 HEAD returned 500",
		Metadata:   map[string]any{"day": "2026-10-01"},
		OccurredAt: time.Date(2026, 12, 17, 13, 0, 0, 0, time.UTC),
	}

	status, err := sender.Send(context.Background(), ch, evt)
	if err != nil || status != http.StatusAccepted {
		t.Fatalf("Webhook Send failed: status=%d err=%v", status, err)
	}
	if gotCustom != "production" {
		t.Fatalf("expected custom header X-Team-Env=production, got %q", gotCustom)
	}
	if !VerifySignature("whsec-top-secret", gotTS, gotRawBody, gotSig) {
		t.Fatalf("HMAC signature verification failed: ts=%q sig=%q", gotTS, gotSig)
	}
	if VerifySignature("wrong-secret", gotTS, gotRawBody, gotSig) {
		t.Fatalf("HMAC verification must fail with wrong secret")
	}

	var parsed WebhookPayload
	if err := json.Unmarshal(gotRawBody, &parsed); err != nil {
		t.Fatalf("unmarshal payload: %v", err)
	}
	if parsed.SpecVersion != "1.0" || parsed.Source != "nosignal-token-port" || parsed.EventType != "archive_failed" {
		t.Fatalf("unexpected webhook payload: %+v", parsed)
	}
}

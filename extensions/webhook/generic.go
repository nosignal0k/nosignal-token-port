package webhook

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/nosignal0k/nosignal-token-port/internal/security"
	"github.com/nosignal0k/nosignal-token-port/internal/store"
	"github.com/nosignal0k/nosignal-token-port/pkg/spi"
)

const (
	HeaderTimestamp = "X-Nosignal-Timestamp"
	HeaderSignature = "X-Nosignal-Signature-256"
)

// WebhookPayload is the standardized JSON schema POSTed by GenericWebhookSender.
type WebhookPayload struct {
	SpecVersion string         `json:"spec_version"`
	Source      string         `json:"source"`
	EventID     string         `json:"event_id"`
	EventType   string         `json:"event_type"`
	Severity    string         `json:"severity"`
	DedupKey    string         `json:"dedup_key"`
	Title       string         `json:"title"`
	Message     string         `json:"message"`
	Metadata    map[string]any `json:"metadata,omitempty"`
	OccurredAt  string         `json:"occurred_at"`
}

// GenericWebhookSender POSTs standardized JSON alert payloads with optional HMAC-SHA256 signing.
type GenericWebhookSender struct {
	clientFactory ClientFactory
	mu            sync.RWMutex
	loc           *time.Location
	nowFn         func() time.Time
}

// NewGenericWebhookSender creates a generic JSON webhook sender.
func NewGenericWebhookSender(clientFactory ClientFactory, loc *time.Location) *GenericWebhookSender {
	if loc == nil {
		loc = time.UTC
	}
	return &GenericWebhookSender{
		clientFactory: clientFactory,
		loc:           loc,
		nowFn:         time.Now,
	}
}

// SetLocation updates the occurred_at timestamp formatting timezone.
func (s *GenericWebhookSender) SetLocation(loc *time.Location) {
	if loc == nil {
		return
	}
	s.mu.Lock()
	s.loc = loc
	s.mu.Unlock()
}

func (s *GenericWebhookSender) Type() string {
	return store.AlertChannelTypeWebhook
}

func (s *GenericWebhookSender) Send(ctx context.Context, ch store.AlertChannelWithSecret, evt spi.AlertEvent) (int, error) {
	targetURL := strings.TrimSpace(ch.Config.URL)
	if targetURL == "" {
		return 0, fmt.Errorf("webhook url is required")
	}
	client, err := s.getClient(ch.Config.ProxyURL)
	if err != nil {
		return 0, err
	}

	s.mu.RLock()
	loc := s.loc
	s.mu.RUnlock()

	safeMeta := make(map[string]any, len(evt.Metadata))
	for k, v := range evt.Metadata {
		if str, ok := v.(string); ok {
			safeMeta[k] = security.RedactSecrets(str)
		} else {
			safeMeta[k] = v
		}
	}

	payload := WebhookPayload{
		SpecVersion: "1.0",
		Source:      "nosignal-token-port",
		EventID:     evt.ID,
		EventType:   string(evt.Type),
		Severity:    string(evt.Severity),
		DedupKey:    evt.DedupKey,
		Title:       security.RedactSecrets(evt.Title),
		Message:     security.RedactSecrets(evt.Message),
		Metadata:    safeMeta,
		OccurredAt:  evt.OccurredAt.In(loc).Format(time.RFC3339),
	}

	bodyBytes, err := json.Marshal(payload)
	if err != nil {
		return 0, fmt.Errorf("marshal webhook payload: %w", err)
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, targetURL, bytes.NewReader(bodyBytes))
	if err != nil {
		return 0, fmt.Errorf("build webhook request: %w", err)
	}

	for hk, hv := range ch.Config.Headers {
		k := strings.TrimSpace(hk)
		if k == "" || strings.EqualFold(k, "content-type") || strings.HasPrefix(strings.ToLower(k), "x-nosignal-") {
			continue
		}
		req.Header.Set(k, hv)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "nosignal-token-port-webhook/1.0")

	if secret := strings.TrimSpace(ch.Config.SigningSecret); secret != "" {
		ts := strconv.FormatInt(s.nowFn().Unix(), 10)
		req.Header.Set(HeaderTimestamp, ts)
		req.Header.Set(HeaderSignature, ComputeSignature(secret, ts, bodyBytes))
	}

	resp, err := client.Do(req)
	if err != nil {
		return 0, fmt.Errorf("webhook post failed: %s", security.RedactSecrets(err.Error()))
	}
	defer resp.Body.Close()

	respBytes, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return resp.StatusCode, fmt.Errorf("webhook returned HTTP %d: %s", resp.StatusCode, security.RedactSecrets(strings.TrimSpace(string(respBytes))))
	}
	return resp.StatusCode, nil
}

func (s *GenericWebhookSender) getClient(proxyURL string) (*http.Client, error) {
	if s.clientFactory != nil {
		return s.clientFactory(proxyURL)
	}
	return &http.Client{Timeout: 10 * time.Second}, nil
}

// ComputeSignature computes "sha256=<hex>" over "<timestamp>.<rawBody>" using HMAC-SHA256.
func ComputeSignature(secret, timestamp string, body []byte) string {
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte(timestamp))
	mac.Write([]byte("."))
	mac.Write(body)
	return "sha256=" + hex.EncodeToString(mac.Sum(nil))
}

// VerifySignature verifies an incoming X-Nosignal-Signature-256 header in constant time.
func VerifySignature(secret, timestamp string, body []byte, signatureHeader string) bool {
	if secret == "" || timestamp == "" || signatureHeader == "" {
		return false
	}
	expected := ComputeSignature(secret, timestamp, body)
	return subtle.ConstantTimeCompare([]byte(expected), []byte(strings.TrimSpace(signatureHeader))) == 1
}

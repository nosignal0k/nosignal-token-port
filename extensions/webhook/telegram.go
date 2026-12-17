package webhook

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"html"
	"io"
	"net/http"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/nosignal0k/nosignal-token-port/internal/security"
	"github.com/nosignal0k/nosignal-token-port/internal/store"
	"github.com/nosignal0k/nosignal-token-port/pkg/spi"
)

// TelegramSender delivers alert cards via Telegram Bot API sendMessage (HTML mode).
type TelegramSender struct {
	clientFactory ClientFactory
	mu            sync.RWMutex
	loc           *time.Location
}

// NewTelegramSender creates a Telegram alert channel sender.
func NewTelegramSender(clientFactory ClientFactory, loc *time.Location) *TelegramSender {
	if loc == nil {
		loc = time.UTC
	}
	return &TelegramSender{
		clientFactory: clientFactory,
		loc:           loc,
	}
}

// SetLocation updates the timestamp display timezone.
func (s *TelegramSender) SetLocation(loc *time.Location) {
	if loc == nil {
		return
	}
	s.mu.Lock()
	s.loc = loc
	s.mu.Unlock()
}

func (s *TelegramSender) Type() string {
	return store.AlertChannelTypeTelegram
}

func (s *TelegramSender) Send(ctx context.Context, ch store.AlertChannelWithSecret, evt spi.AlertEvent) (int, error) {
	token := strings.TrimSpace(ch.Config.BotToken)
	chatID := strings.TrimSpace(ch.Config.ChatID)
	if token == "" || chatID == "" {
		return 0, fmt.Errorf("telegram bot_token and chat_id are required")
	}
	apiBase := strings.TrimRight(strings.TrimSpace(ch.Config.APIBaseURL), "/")
	if apiBase == "" {
		apiBase = "https://api.telegram.org"
	}

	client, err := s.getClient(ch.Config.ProxyURL)
	if err != nil {
		return 0, err
	}

	s.mu.RLock()
	loc := s.loc
	s.mu.RUnlock()

	payload := map[string]any{
		"chat_id":                  chatID,
		"text":                     formatTelegramHTML(evt, loc),
		"parse_mode":               "HTML",
		"disable_web_page_preview": true,
	}
	bodyBytes, err := json.Marshal(payload)
	if err != nil {
		return 0, fmt.Errorf("marshal telegram payload: %w", err)
	}

	endpoint := fmt.Sprintf("%s/bot%s/sendMessage", apiBase, token)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(bodyBytes))
	if err != nil {
		return 0, fmt.Errorf("build telegram request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")

	resp, err := client.Do(req)
	if err != nil {
		return 0, fmt.Errorf("telegram send failed: %s", redactTelegramToken(security.RedactSecrets(err.Error()), token))
	}
	defer resp.Body.Close()

	respBytes, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return resp.StatusCode, fmt.Errorf("telegram API returned HTTP %d: %s", resp.StatusCode, redactTelegramToken(security.RedactSecrets(strings.TrimSpace(string(respBytes))), token))
	}

	var tgResp struct {
		OK          bool   `json:"ok"`
		Description string `json:"description"`
	}
	if err := json.Unmarshal(respBytes, &tgResp); err == nil && !tgResp.OK {
		return resp.StatusCode, fmt.Errorf("telegram API rejected message: %s", redactTelegramToken(security.RedactSecrets(tgResp.Description), token))
	}
	return resp.StatusCode, nil
}

func (s *TelegramSender) getClient(proxyURL string) (*http.Client, error) {
	if s.clientFactory != nil {
		return s.clientFactory(proxyURL)
	}
	return &http.Client{Timeout: 10 * time.Second}, nil
}

func formatTelegramHTML(evt spi.AlertEvent, loc *time.Location) string {
	if loc == nil {
		loc = time.UTC
	}
	badge := "ℹ️ INFO"
	switch evt.Severity {
	case spi.AlertSeverityCritical:
		badge = "🔴 CRITICAL"
	case spi.AlertSeverityWarning:
		badge = "🟡 WARNING"
	case spi.AlertSeverityInfo:
		badge = "🟢 INFO"
	}

	title := html.EscapeString(security.RedactSecrets(evt.Title))
	msg := html.EscapeString(security.RedactSecrets(evt.Message))
	ts := evt.OccurredAt.In(loc).Format("2006-01-02 15:04:05 MST")

	var b strings.Builder
	b.WriteString(fmt.Sprintf("<b>%s · %s</b>\n", badge, title))
	if msg != "" {
		b.WriteString(msg)
		b.WriteString("\n")
	}
	b.WriteString(fmt.Sprintf("\n<code>event</code>: <code>%s</code>\n", html.EscapeString(string(evt.Type))))
	if len(evt.Metadata) > 0 {
		keys := make([]string, 0, len(evt.Metadata))
		for k := range evt.Metadata {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			val := security.RedactSecrets(fmt.Sprint(evt.Metadata[k]))
			b.WriteString(fmt.Sprintf("<code>%s</code>: %s\n", html.EscapeString(k), html.EscapeString(val)))
		}
	}
	b.WriteString(fmt.Sprintf("<code>time</code>: %s", html.EscapeString(ts)))
	return b.String()
}

func redactTelegramToken(msg, token string) string {
	if token == "" {
		return msg
	}
	return strings.ReplaceAll(msg, token, "***")
}

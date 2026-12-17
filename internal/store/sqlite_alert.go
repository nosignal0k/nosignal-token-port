package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"time"

	"github.com/nosignal0k/nosignal-token-port/internal/security"
)

const (
	AlertChannelTypeTelegram = "telegram"
	AlertChannelTypeWebhook  = "webhook"
	maxAlertDeliveriesKept   = 500
)

var validAlertEventTypes = map[string]struct{}{
	"budget_warn_80":    {},
	"budget_exceeded":   {},
	"cred_quarantined":  {},
	"channel_open":      {},
	"channel_recovered": {},
	"archive_failed":    {},
}

func (s *SQLiteStore) ListAlertChannels(ctx context.Context) ([]AlertChannelRecord, error) {
	rows, err := s.readDB.QueryContext(ctx, `
		SELECT id, name, type, enabled, events_json, cooldown_sec, config_summary, length(config_ciphertext), updated_at
		FROM alert_channels
		ORDER BY updated_at DESC, id ASC
	`)
	if err != nil {
		return nil, fmt.Errorf("list alert_channels: %w", err)
	}
	defer rows.Close()

	out := make([]AlertChannelRecord, 0)
	for rows.Next() {
		var r AlertChannelRecord
		var en int
		var eventsJSON string
		var ctLen int
		if err := rows.Scan(&r.ID, &r.Name, &r.Type, &en, &eventsJSON, &r.CooldownSec, &r.ConfigSummary, &ctLen, &r.UpdatedAt); err != nil {
			return nil, fmt.Errorf("scan alert_channel: %w", err)
		}
		r.Enabled = en != 0
		r.HasSecret = ctLen > 0
		_ = json.Unmarshal([]byte(eventsJSON), &r.Events)
		if r.Events == nil {
			r.Events = []string{}
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

func (s *SQLiteStore) LoadAlertChannelsWithSecrets(ctx context.Context, keys *security.MasterKeys) ([]AlertChannelWithSecret, error) {
	if keys == nil {
		return nil, fmt.Errorf("master keys required to load alert channel secrets")
	}
	rows, err := s.readDB.QueryContext(ctx, `
		SELECT id, name, type, enabled, events_json, cooldown_sec, config_ciphertext, config_nonce, config_summary, updated_at
		FROM alert_channels
		ORDER BY id ASC
	`)
	if err != nil {
		return nil, fmt.Errorf("load alert_channels: %w", err)
	}
	defer rows.Close()

	out := make([]AlertChannelWithSecret, 0)
	for rows.Next() {
		var r AlertChannelWithSecret
		var en int
		var eventsJSON string
		var ct, nonce []byte
		if err := rows.Scan(&r.ID, &r.Name, &r.Type, &en, &eventsJSON, &r.CooldownSec, &ct, &nonce, &r.ConfigSummary, &r.UpdatedAt); err != nil {
			return nil, fmt.Errorf("scan alert_channel secret: %w", err)
		}
		r.Enabled = en != 0
		r.HasSecret = len(ct) > 0
		_ = json.Unmarshal([]byte(eventsJSON), &r.Events)
		if r.Events == nil {
			r.Events = []string{}
		}
		plain, derr := keys.DecryptSecret(ct, nonce)
		if derr != nil {
			return nil, fmt.Errorf("decrypt alert_channel %s: %w", r.ID, derr)
		}
		if err := json.Unmarshal([]byte(plain), &r.Config); err != nil {
			return nil, fmt.Errorf("unmarshal alert_channel %s config: %w", r.ID, err)
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

func (s *SQLiteStore) GetAlertChannelWithSecret(ctx context.Context, id string, keys *security.MasterKeys) (*AlertChannelWithSecret, error) {
	if keys == nil {
		return nil, fmt.Errorf("master keys required to load alert channel secret")
	}
	var r AlertChannelWithSecret
	var en int
	var eventsJSON string
	var ct, nonce []byte
	err := s.readDB.QueryRowContext(ctx, `
		SELECT id, name, type, enabled, events_json, cooldown_sec, config_ciphertext, config_nonce, config_summary, updated_at
		FROM alert_channels
		WHERE id = ?
	`, id).Scan(&r.ID, &r.Name, &r.Type, &en, &eventsJSON, &r.CooldownSec, &ct, &nonce, &r.ConfigSummary, &r.UpdatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("get alert_channel %s: %w", id, err)
	}
	r.Enabled = en != 0
	r.HasSecret = len(ct) > 0
	_ = json.Unmarshal([]byte(eventsJSON), &r.Events)
	if r.Events == nil {
		r.Events = []string{}
	}
	plain, derr := keys.DecryptSecret(ct, nonce)
	if derr != nil {
		return nil, fmt.Errorf("decrypt alert_channel %s: %w", r.ID, derr)
	}
	if err := json.Unmarshal([]byte(plain), &r.Config); err != nil {
		return nil, fmt.Errorf("unmarshal alert_channel %s config: %w", r.ID, err)
	}
	return &r, nil
}

func (s *SQLiteStore) CreateAlertChannel(ctx context.Context, input CreateAlertChannelInput, keys *security.MasterKeys) (*AlertChannelRecord, error) {
	if keys == nil {
		return nil, fmt.Errorf("master keys required to encrypt alert channel")
	}
	name := strings.TrimSpace(input.Name)
	if name == "" {
		return nil, fmt.Errorf("alert channel name is required")
	}
	chType := strings.ToLower(strings.TrimSpace(input.Type))
	if chType != AlertChannelTypeTelegram && chType != AlertChannelTypeWebhook {
		return nil, fmt.Errorf("unsupported alert channel type %q (want telegram or webhook)", chType)
	}
	events, err := normalizeAlertEvents(input.Events)
	if err != nil {
		return nil, err
	}
	cooldown := input.CooldownSec
	if cooldown < 0 {
		return nil, fmt.Errorf("cooldown_sec cannot be negative")
	}
	if cooldown == 0 {
		cooldown = 900
	}
	cfg, summary, err := normalizeAndValidateAlertConfig(chType, input.Config)
	if err != nil {
		return nil, err
	}

	id := strings.TrimSpace(input.ID)
	if id == "" {
		id = generateID("alert", name)
	}
	enabled := true
	if input.Enabled != nil {
		enabled = *input.Enabled
	}

	cfgBytes, err := json.Marshal(cfg)
	if err != nil {
		return nil, fmt.Errorf("marshal alert config: %w", err)
	}
	ct, nonce, err := keys.EncryptSecret(string(cfgBytes))
	if err != nil {
		return nil, fmt.Errorf("encrypt alert config: %w", err)
	}
	eventsBytes, _ := json.Marshal(events)
	now := time.Now().UTC().Format(time.RFC3339)

	if _, err := s.writeDB.ExecContext(ctx, `
		INSERT INTO alert_channels (
			id, name, type, enabled, events_json, cooldown_sec,
			config_ciphertext, config_nonce, config_summary, updated_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
	`, id, name, chType, boolToInt(enabled), string(eventsBytes), cooldown, ct, nonce, summary, now); err != nil {
		return nil, mapSQLiteErr(fmt.Errorf("insert alert_channel: %w", err))
	}

	return &AlertChannelRecord{
		ID:            id,
		Name:          name,
		Type:          chType,
		Enabled:       enabled,
		Events:        events,
		CooldownSec:   cooldown,
		ConfigSummary: summary,
		HasSecret:     true,
		UpdatedAt:     now,
	}, nil
}

func (s *SQLiteStore) UpdateAlertChannel(ctx context.Context, id string, input UpdateAlertChannelInput, keys *security.MasterKeys) (*AlertChannelRecord, error) {
	existing, err := s.GetAlertChannelWithSecret(ctx, id, keys)
	if err != nil {
		return nil, err
	}
	name := strings.TrimSpace(input.Name)
	if name == "" {
		name = existing.Name
	}
	enabled := existing.Enabled
	if input.Enabled != nil {
		enabled = *input.Enabled
	}
	events := existing.Events
	if input.Events != nil {
		events, err = normalizeAlertEvents(input.Events)
		if err != nil {
			return nil, err
		}
	}
	cooldown := existing.CooldownSec
	if input.CooldownSec < 0 {
		return nil, fmt.Errorf("cooldown_sec cannot be negative")
	}
	if input.CooldownSec > 0 {
		cooldown = input.CooldownSec
	}

	// Merge sensitive config fields: preserve existing encrypted values when left empty.
	merged := existing.Config
	switch existing.Type {
	case AlertChannelTypeTelegram:
		if strings.TrimSpace(input.Config.BotToken) != "" {
			merged.BotToken = strings.TrimSpace(input.Config.BotToken)
		}
		if strings.TrimSpace(input.Config.ChatID) != "" {
			merged.ChatID = strings.TrimSpace(input.Config.ChatID)
		}
		if strings.TrimSpace(input.Config.APIBaseURL) != "" {
			merged.APIBaseURL = strings.TrimSpace(input.Config.APIBaseURL)
		}
		if input.Config.ProxyURL != "" {
			merged.ProxyURL = strings.TrimSpace(input.Config.ProxyURL)
		}
	case AlertChannelTypeWebhook:
		if strings.TrimSpace(input.Config.URL) != "" {
			merged.URL = strings.TrimSpace(input.Config.URL)
		}
		if strings.TrimSpace(input.Config.SigningSecret) != "" {
			merged.SigningSecret = strings.TrimSpace(input.Config.SigningSecret)
		}
		if input.Config.Headers != nil {
			merged.Headers = input.Config.Headers
		}
		if input.Config.ProxyURL != "" {
			merged.ProxyURL = strings.TrimSpace(input.Config.ProxyURL)
		}
	}

	cfg, summary, err := normalizeAndValidateAlertConfig(existing.Type, merged)
	if err != nil {
		return nil, err
	}

	cfgBytes, err := json.Marshal(cfg)
	if err != nil {
		return nil, fmt.Errorf("marshal alert config: %w", err)
	}
	ct, nonce, err := keys.EncryptSecret(string(cfgBytes))
	if err != nil {
		return nil, fmt.Errorf("encrypt alert config: %w", err)
	}
	eventsBytes, _ := json.Marshal(events)
	now := time.Now().UTC().Format(time.RFC3339)

	if _, err := s.writeDB.ExecContext(ctx, `
		UPDATE alert_channels SET
			name              = ?,
			enabled           = ?,
			events_json       = ?,
			cooldown_sec      = ?,
			config_ciphertext = ?,
			config_nonce      = ?,
			config_summary    = ?,
			updated_at        = ?
		WHERE id = ?
	`, name, boolToInt(enabled), string(eventsBytes), cooldown, ct, nonce, summary, now, id); err != nil {
		return nil, mapSQLiteErr(fmt.Errorf("update alert_channel %s: %w", id, err))
	}

	return &AlertChannelRecord{
		ID:            id,
		Name:          name,
		Type:          existing.Type,
		Enabled:       enabled,
		Events:        events,
		CooldownSec:   cooldown,
		ConfigSummary: summary,
		HasSecret:     true,
		UpdatedAt:     now,
	}, nil
}

func (s *SQLiteStore) DeleteAlertChannel(ctx context.Context, id string) error {
	res, err := s.writeDB.ExecContext(ctx, `DELETE FROM alert_channels WHERE id = ?`, id)
	if err != nil {
		return fmt.Errorf("delete alert_channel %s: %w", id, err)
	}
	affected, _ := res.RowsAffected()
	if affected == 0 {
		return ErrNotFound
	}
	return nil
}

func (s *SQLiteStore) InsertAlertDelivery(ctx context.Context, rec AlertDeliveryRecord) error {
	if rec.CreatedAt == "" {
		rec.CreatedAt = time.Now().UTC().Format(time.RFC3339)
	}
	tx, err := s.writeDB.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin alert_delivery tx: %w", err)
	}
	defer tx.Rollback()

	if _, err := tx.ExecContext(ctx, `
		INSERT INTO alert_deliveries (
			channel_id, channel_name, channel_type, event_type, severity,
			dedup_key, title, status, http_status, error_message, is_test, created_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
	`,
		rec.ChannelID, rec.ChannelName, rec.ChannelType, rec.EventType, rec.Severity,
		rec.DedupKey, rec.Title, rec.Status, rec.HTTPStatus, rec.ErrorMessage, boolToInt(rec.IsTest), rec.CreatedAt,
	); err != nil {
		return fmt.Errorf("insert alert_delivery: %w", err)
	}

	// Keep table bounded to the latest maxAlertDeliveriesKept entries.
	if _, err := tx.ExecContext(ctx, `
		DELETE FROM alert_deliveries
		WHERE id NOT IN (
			SELECT id FROM alert_deliveries ORDER BY id DESC LIMIT ?
		)
	`, maxAlertDeliveriesKept); err != nil {
		return fmt.Errorf("prune alert_deliveries: %w", err)
	}
	return tx.Commit()
}

func (s *SQLiteStore) ListAlertDeliveries(ctx context.Context, filter AlertDeliveryFilter) ([]AlertDeliveryRecord, error) {
	limit := filter.Limit
	if limit <= 0 || limit > 200 {
		limit = 50
	}
	var conds []string
	var args []any
	if cid := strings.TrimSpace(filter.ChannelID); cid != "" {
		conds = append(conds, "channel_id = ?")
		args = append(args, cid)
	}
	if st := strings.TrimSpace(filter.Status); st != "" {
		conds = append(conds, "status = ?")
		args = append(args, st)
	}

	query := `
		SELECT id, channel_id, channel_name, channel_type, event_type, severity,
		       dedup_key, title, status, http_status, error_message, is_test, created_at
		FROM alert_deliveries
	`
	if len(conds) > 0 {
		query += " WHERE " + strings.Join(conds, " AND ")
	}
	query += " ORDER BY id DESC LIMIT ?"
	args = append(args, limit)

	rows, err := s.readDB.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, fmt.Errorf("list alert_deliveries: %w", err)
	}
	defer rows.Close()

	out := make([]AlertDeliveryRecord, 0, limit)
	for rows.Next() {
		var r AlertDeliveryRecord
		var isTest int
		if err := rows.Scan(
			&r.ID, &r.ChannelID, &r.ChannelName, &r.ChannelType, &r.EventType, &r.Severity,
			&r.DedupKey, &r.Title, &r.Status, &r.HTTPStatus, &r.ErrorMessage, &isTest, &r.CreatedAt,
		); err != nil {
			return nil, fmt.Errorf("scan alert_delivery: %w", err)
		}
		r.IsTest = isTest != 0
		out = append(out, r)
	}
	return out, rows.Err()
}

func normalizeAlertEvents(events []string) ([]string, error) {
	if len(events) == 0 {
		return []string{
			"budget_warn_80",
			"budget_exceeded",
			"cred_quarantined",
			"channel_open",
			"archive_failed",
		}, nil
	}
	seen := make(map[string]struct{}, len(events))
	out := make([]string, 0, len(events))
	for _, ev := range events {
		e := strings.ToLower(strings.TrimSpace(ev))
		if e == "" {
			continue
		}
		if _, ok := validAlertEventTypes[e]; !ok {
			return nil, fmt.Errorf("unsupported alert event type %q", ev)
		}
		if _, dup := seen[e]; dup {
			continue
		}
		seen[e] = struct{}{}
		out = append(out, e)
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("at least one alert event must be selected")
	}
	return out, nil
}

func normalizeAndValidateAlertConfig(chType string, cfg AlertChannelSecretConfig) (AlertChannelSecretConfig, string, error) {
	if p := strings.TrimSpace(cfg.ProxyURL); p != "" {
		if err := validateProxyEndpoint(p); err != nil {
			return cfg, "", err
		}
		cfg.ProxyURL = p
	}

	switch chType {
	case AlertChannelTypeTelegram:
		cfg.BotToken = strings.TrimSpace(cfg.BotToken)
		cfg.ChatID = strings.TrimSpace(cfg.ChatID)
		cfg.APIBaseURL = strings.TrimRight(strings.TrimSpace(cfg.APIBaseURL), "/")
		if cfg.BotToken == "" {
			return cfg, "", fmt.Errorf("telegram bot_token is required")
		}
		if cfg.ChatID == "" {
			return cfg, "", fmt.Errorf("telegram chat_id is required")
		}
		if cfg.APIBaseURL == "" {
			cfg.APIBaseURL = "https://api.telegram.org"
		} else if err := validateBaseHTTPURL(cfg.APIBaseURL); err != nil {
			return cfg, "", fmt.Errorf("invalid telegram api_base_url: %w", err)
		}
		// Clear unrelated fields.
		cfg.URL = ""
		cfg.SigningSecret = ""
		cfg.Headers = nil
		return cfg, "chat:" + maskMiddle(cfg.ChatID), nil

	case AlertChannelTypeWebhook:
		cfg.URL = strings.TrimSpace(cfg.URL)
		cfg.SigningSecret = strings.TrimSpace(cfg.SigningSecret)
		if cfg.URL == "" {
			return cfg, "", fmt.Errorf("webhook url is required")
		}
		if err := validateBaseHTTPURL(cfg.URL); err != nil {
			return cfg, "", fmt.Errorf("invalid webhook url: %w", err)
		}
		cleanedHeaders := make(map[string]string, len(cfg.Headers))
		for k, v := range cfg.Headers {
			hk := strings.TrimSpace(k)
			if hk != "" {
				cleanedHeaders[hk] = strings.TrimSpace(v)
			}
		}
		if len(cleanedHeaders) > 0 {
			cfg.Headers = cleanedHeaders
		} else {
			cfg.Headers = nil
		}
		// Clear unrelated fields.
		cfg.BotToken = ""
		cfg.ChatID = ""
		cfg.APIBaseURL = ""
		return cfg, summarizeWebhookURL(cfg.URL), nil

	default:
		return cfg, "", fmt.Errorf("unsupported alert channel type %q", chType)
	}
}

func maskMiddle(s string) string {
	if len(s) <= 4 {
		return "****"
	}
	if len(s) <= 8 {
		return s[:2] + "***" + s[len(s)-2:]
	}
	return s[:4] + "***" + s[len(s)-3:]
}

func summarizeWebhookURL(raw string) string {
	u, err := url.Parse(raw)
	if err != nil {
		return "***"
	}
	if u.Path != "" && u.Path != "/" {
		return fmt.Sprintf("%s://%s/***", u.Scheme, u.Host)
	}
	return fmt.Sprintf("%s://%s", u.Scheme, u.Host)
}

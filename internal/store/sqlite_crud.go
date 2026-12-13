package store

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/nosignal0k/nosignal-token-port/internal/security"
	"github.com/nosignal0k/nosignal-token-port/pkg/quotamath"
)

var (
	reSlugClean    = regexp.MustCompile(`[^a-z0-9]+`)
	reValidDialect = regexp.MustCompile(`^[a-z][a-z0-9_-]*$`)
)

func (s *SQLiteStore) LoadBusinessState(ctx context.Context, keys *security.MasterKeys) (*BusinessState, error) {
	state := &BusinessState{
		Channels:    make([]ChannelWithSecrets, 0),
		AccessKeys:  make([]AccessKeyWithHMAC, 0),
		ModelPrices: make(map[string]quotamath.ModelPriceNano),
	}

	// 1. Load channels.
	chRows, err := s.readDB.QueryContext(ctx, `
		SELECT id, name, dialect_name, base_url, models_json, model_mapping_json, priority, weight, enabled, updated_at
		FROM channels
		ORDER BY priority ASC, id ASC
	`)
	if err != nil {
		return nil, fmt.Errorf("load channels: %w", err)
	}
	chIdx := make(map[string]int)
	for chRows.Next() {
		var ch ChannelWithSecrets
		var modelsJSON, mappingJSON string
		var en int
		if err := chRows.Scan(&ch.ID, &ch.Name, &ch.Dialect, &ch.BaseURL, &modelsJSON, &mappingJSON, &ch.Priority, &ch.Weight, &en, &ch.UpdatedAt); err != nil {
			chRows.Close()
			return nil, fmt.Errorf("scan channel: %w", err)
		}
		ch.Enabled = en != 0
		_ = json.Unmarshal([]byte(modelsJSON), &ch.Models)
		_ = json.Unmarshal([]byte(mappingJSON), &ch.ModelMapping)
		if ch.ModelMapping == nil {
			ch.ModelMapping = map[string]string{}
		}
		chIdx[ch.ID] = len(state.Channels)
		state.Channels = append(state.Channels, ch)
	}
	chRows.Close()
	if err := chRows.Err(); err != nil {
		return nil, err
	}

	// 2. Load credentials and decrypt secrets.
	crRows, err := s.readDB.QueryContext(ctx, `
		SELECT id, channel_id, name, auth_type, auth_header, secret_ciphertext, secret_nonce,
		       proxy_url, priority, max_concurrency, health_state, cooldown_until, enabled, updated_at
		FROM credentials
		ORDER BY priority ASC, id ASC
	`)
	if err != nil {
		return nil, fmt.Errorf("load credentials: %w", err)
	}
	for crRows.Next() {
		var cr CredentialSecretRecord
		var ct, nonce []byte
		var coolStr sql.NullString
		var en int
		if err := crRows.Scan(
			&cr.ID, &cr.ChannelID, &cr.Name, &cr.AuthType, &cr.AuthHeader, &ct, &nonce,
			&cr.ProxyURL, &cr.Priority, &cr.MaxConcurrency, &cr.HealthState, &coolStr, &en, &cr.UpdatedAt,
		); err != nil {
			crRows.Close()
			return nil, fmt.Errorf("scan credential: %w", err)
		}
		cr.Enabled = en != 0
		if coolStr.Valid && coolStr.String != "" {
			if parsed, perr := time.Parse(time.RFC3339, coolStr.String); perr == nil {
				cr.CooldownUntil = &parsed
			}
		}
		if keys != nil {
			plain, decErr := keys.DecryptSecret(ct, nonce)
			if decErr != nil {
				crRows.Close()
				return nil, fmt.Errorf("decrypt credential %s: %w", cr.ID, decErr)
			}
			cr.APIKey = plain
		}
		if idx, ok := chIdx[cr.ChannelID]; ok {
			state.Channels[idx].Credentials = append(state.Channels[idx].Credentials, cr)
		}
	}
	crRows.Close()
	if err := crRows.Err(); err != nil {
		return nil, err
	}

	// 3. Load access keys.
	akRows, err := s.readDB.QueryContext(ctx, `
		SELECT id, name, owner_label, key_prefix, key_hmac_sha256, allowed_models_json,
		       max_concurrency, daily_budget_nano, monthly_budget_nano, budget_action, enabled, updated_at
		FROM access_keys
		ORDER BY enabled DESC, name ASC
	`)
	if err != nil {
		return nil, fmt.Errorf("load access_keys: %w", err)
	}
	for akRows.Next() {
		var ak AccessKeyWithHMAC
		var allowedJSON string
		var en int
		if err := akRows.Scan(
			&ak.ID, &ak.Name, &ak.OwnerLabel, &ak.KeyPrefix, &ak.KeyHMAC, &allowedJSON,
			&ak.MaxConcurrency, &ak.DailyBudgetNano, &ak.MonthlyBudgetNano, &ak.BudgetAction, &en, &ak.UpdatedAt,
		); err != nil {
			akRows.Close()
			return nil, fmt.Errorf("scan access_key: %w", err)
		}
		ak.Enabled = en != 0
		if ak.BudgetAction == "" {
			ak.BudgetAction = "warn_only"
		}
		_ = json.Unmarshal([]byte(allowedJSON), &ak.AllowedModels)
		state.AccessKeys = append(state.AccessKeys, ak)
	}
	akRows.Close()
	if err := akRows.Err(); err != nil {
		return nil, err
	}

	// 4. Load model prices.
	prices, err := s.ListModelPrices(ctx)
	if err != nil {
		return nil, fmt.Errorf("load model_prices: %w", err)
	}
	for _, p := range prices {
		state.ModelPrices[p.ModelID] = quotamath.ModelPriceNano{
			InputNanoPer1M:      p.InputNanoPer1M,
			CacheReadNanoPer1M:  p.CacheReadNanoPer1M,
			CacheWriteNanoPer1M: p.CacheWriteNanoPer1M,
			OutputNanoPer1M:     p.OutputNanoPer1M,
			ReasoningNanoPer1M:  p.ReasoningNanoPer1M,
		}
	}

	// 5. Load system settings.
	settings, err := s.GetSystemSettings(ctx)
	if err != nil {
		return nil, fmt.Errorf("load system_settings: %w", err)
	}
	state.Settings = settings

	return state, nil
}

func (s *SQLiteStore) ListChannels(ctx context.Context, keys *security.MasterKeys) ([]ChannelRecord, error) {
	bs, err := s.LoadBusinessState(ctx, keys)
	if err != nil {
		return nil, err
	}
	out := make([]ChannelRecord, 0, len(bs.Channels))
	for _, ch := range bs.Channels {
		rec := ChannelRecord{
			ID:           ch.ID,
			Name:         ch.Name,
			Dialect:      ch.Dialect,
			BaseURL:      ch.BaseURL,
			Models:       nonNilSlice(ch.Models),
			ModelMapping: nonNilMap(ch.ModelMapping),
			Priority:     ch.Priority,
			Weight:       ch.Weight,
			Enabled:      ch.Enabled,
			UpdatedAt:    ch.UpdatedAt,
			Credentials:  make([]CredentialRecord, 0, len(ch.Credentials)),
		}
		for _, cr := range ch.Credentials {
			rec.Credentials = append(rec.Credentials, CredentialRecord{
				ID:             cr.ID,
				ChannelID:      cr.ChannelID,
				Name:           cr.Name,
				AuthType:       cr.AuthType,
				AuthHeader:     cr.AuthHeader,
				KeyMasked:      security.MaskKey(cr.APIKey),
				ProxyURL:       cr.ProxyURL,
				Priority:       cr.Priority,
				MaxConcurrency: cr.MaxConcurrency,
				HealthState:    cr.HealthState,
				Enabled:        cr.Enabled,
				UpdatedAt:      cr.UpdatedAt,
			})
		}
		out = append(out, rec)
	}
	return out, nil
}

func (s *SQLiteStore) CreateChannel(ctx context.Context, in CreateChannelInput, keys *security.MasterKeys) (*ChannelRecord, error) {
	in.Name = strings.TrimSpace(in.Name)
	in.Dialect = strings.ToLower(strings.TrimSpace(in.Dialect))
	in.BaseURL = strings.TrimSpace(in.BaseURL)
	if in.Name == "" {
		return nil, fmt.Errorf("channel name is required")
	}
	if !reValidDialect.MatchString(in.Dialect) {
		return nil, fmt.Errorf("invalid dialect %q", in.Dialect)
	}
	if err := validateBaseHTTPURL(in.BaseURL); err != nil {
		return nil, err
	}
	if in.Priority <= 0 {
		in.Priority = 1
	}
	if in.Weight <= 0 {
		in.Weight = 1
	}
	id := strings.TrimSpace(in.ID)
	if id == "" {
		id = generateID("ch", in.Name)
	}
	enabled := true
	if in.Enabled != nil {
		enabled = *in.Enabled
	}

	now := time.Now().UTC().Format(time.RFC3339)
	modelsJSON, _ := json.Marshal(nonNilSlice(in.Models))
	mappingJSON, _ := json.Marshal(nonNilMap(in.ModelMapping))

	tx, err := s.writeDB.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()

	if _, err := tx.ExecContext(ctx, `
		INSERT INTO channels (id, name, dialect_name, base_url, models_json, model_mapping_json, priority, weight, enabled, updated_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
	`, id, in.Name, in.Dialect, in.BaseURL, string(modelsJSON), string(mappingJSON), in.Priority, in.Weight, boolToInt(enabled), now); err != nil {
		return nil, mapSQLiteErr(err)
	}

	creds := make([]CredentialRecord, 0, len(in.Credentials))
	for i, crIn := range in.Credentials {
		crRec, err := insertCredentialTx(ctx, tx, id, crIn, i+1, keys, now)
		if err != nil {
			return nil, err
		}
		creds = append(creds, *crRec)
	}

	if err := tx.Commit(); err != nil {
		return nil, err
	}

	return &ChannelRecord{
		ID:           id,
		Name:         in.Name,
		Dialect:      in.Dialect,
		BaseURL:      in.BaseURL,
		Models:       nonNilSlice(in.Models),
		ModelMapping: nonNilMap(in.ModelMapping),
		Priority:     in.Priority,
		Weight:       in.Weight,
		Enabled:      enabled,
		UpdatedAt:    now,
		Credentials:  creds,
	}, nil
}

func (s *SQLiteStore) UpdateChannel(ctx context.Context, id string, in UpdateChannelInput) (*ChannelRecord, error) {
	in.Name = strings.TrimSpace(in.Name)
	in.Dialect = strings.ToLower(strings.TrimSpace(in.Dialect))
	in.BaseURL = strings.TrimSpace(in.BaseURL)
	if in.Name == "" {
		return nil, fmt.Errorf("channel name is required")
	}
	if !reValidDialect.MatchString(in.Dialect) {
		return nil, fmt.Errorf("invalid dialect %q", in.Dialect)
	}
	if err := validateBaseHTTPURL(in.BaseURL); err != nil {
		return nil, err
	}
	if in.Priority <= 0 {
		in.Priority = 1
	}
	if in.Weight <= 0 {
		in.Weight = 1
	}

	var curEnabled int
	if err := s.writeDB.QueryRowContext(ctx, `SELECT enabled FROM channels WHERE id = ?`, id).Scan(&curEnabled); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, err
	}
	enabled := curEnabled != 0
	if in.Enabled != nil {
		enabled = *in.Enabled
	}

	now := time.Now().UTC().Format(time.RFC3339)
	modelsJSON, _ := json.Marshal(nonNilSlice(in.Models))
	mappingJSON, _ := json.Marshal(nonNilMap(in.ModelMapping))

	res, err := s.writeDB.ExecContext(ctx, `
		UPDATE channels
		SET name = ?, dialect_name = ?, base_url = ?, models_json = ?, model_mapping_json = ?,
		    priority = ?, weight = ?, enabled = ?, updated_at = ?
		WHERE id = ?
	`, in.Name, in.Dialect, in.BaseURL, string(modelsJSON), string(mappingJSON), in.Priority, in.Weight, boolToInt(enabled), now, id)
	if err != nil {
		return nil, mapSQLiteErr(err)
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return nil, ErrNotFound
	}

	return &ChannelRecord{
		ID:           id,
		Name:         in.Name,
		Dialect:      in.Dialect,
		BaseURL:      in.BaseURL,
		Models:       nonNilSlice(in.Models),
		ModelMapping: nonNilMap(in.ModelMapping),
		Priority:     in.Priority,
		Weight:       in.Weight,
		Enabled:      enabled,
		UpdatedAt:    now,
	}, nil
}

func (s *SQLiteStore) SoftDeleteChannel(ctx context.Context, id string) error {
	now := time.Now().UTC().Format(time.RFC3339)
	tx, err := s.writeDB.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()

	res, err := tx.ExecContext(ctx, `UPDATE channels SET enabled = 0, updated_at = ? WHERE id = ?`, now, id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	if _, err := tx.ExecContext(ctx, `UPDATE credentials SET enabled = 0, updated_at = ? WHERE channel_id = ?`, now, id); err != nil {
		return err
	}
	return tx.Commit()
}

func (s *SQLiteStore) CreateCredential(ctx context.Context, channelID string, in CredentialInput, keys *security.MasterKeys) (*CredentialRecord, error) {
	var exists int
	if err := s.writeDB.QueryRowContext(ctx, `SELECT COUNT(1) FROM channels WHERE id = ?`, channelID).Scan(&exists); err != nil {
		return nil, err
	}
	if exists == 0 {
		return nil, ErrNotFound
	}

	now := time.Now().UTC().Format(time.RFC3339)
	tx, err := s.writeDB.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()

	rec, err := insertCredentialTx(ctx, tx, channelID, in, 1, keys, now)
	if err != nil {
		return nil, err
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return rec, nil
}

func insertCredentialTx(ctx context.Context, tx *sql.Tx, channelID string, in CredentialInput, defaultPriority int, keys *security.MasterKeys, now string) (*CredentialRecord, error) {
	in.Name = strings.TrimSpace(in.Name)
	if in.Name == "" {
		return nil, fmt.Errorf("credential name is required")
	}
	if strings.TrimSpace(in.APIKey) == "" {
		return nil, fmt.Errorf("credential api_key is required")
	}
	if in.ProxyURL != "" {
		if err := validateProxyEndpoint(in.ProxyURL); err != nil {
			return nil, err
		}
	}
	if in.MaxConcurrency < 0 {
		return nil, fmt.Errorf("max_concurrency cannot be negative")
	}
	authType := strings.TrimSpace(in.AuthType)
	if authType == "" {
		authType = "api_key"
	}
	prio := in.Priority
	if prio <= 0 {
		prio = defaultPriority
	}
	enabled := true
	if in.Enabled != nil {
		enabled = *in.Enabled
	}
	id := strings.TrimSpace(in.ID)
	if id == "" {
		id = generateID("cred", in.Name)
	}
	ct, nonce, err := keys.EncryptSecret(in.APIKey)
	if err != nil {
		return nil, fmt.Errorf("encrypt credential: %w", err)
	}

	if _, err := tx.ExecContext(ctx, `
		INSERT INTO credentials (id, channel_id, name, auth_type, auth_header, secret_ciphertext, secret_nonce, proxy_url, priority, max_concurrency, health_state, cooldown_until, enabled, updated_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'HEALTHY', NULL, ?, ?)
	`, id, channelID, in.Name, authType, strings.TrimSpace(in.AuthHeader), ct, nonce, strings.TrimSpace(in.ProxyURL), prio, in.MaxConcurrency, boolToInt(enabled), now); err != nil {
		return nil, mapSQLiteErr(err)
	}

	return &CredentialRecord{
		ID:             id,
		ChannelID:      channelID,
		Name:           in.Name,
		AuthType:       authType,
		AuthHeader:     strings.TrimSpace(in.AuthHeader),
		KeyMasked:      security.MaskKey(in.APIKey),
		ProxyURL:       strings.TrimSpace(in.ProxyURL),
		Priority:       prio,
		MaxConcurrency: in.MaxConcurrency,
		HealthState:    "HEALTHY",
		Enabled:        enabled,
		UpdatedAt:      now,
	}, nil
}

func (s *SQLiteStore) UpdateCredential(ctx context.Context, id string, in UpdateCredentialInput, keys *security.MasterKeys) (*CredentialRecord, bool, error) {
	in.Name = strings.TrimSpace(in.Name)
	if in.Name == "" {
		return nil, false, fmt.Errorf("credential name is required")
	}
	if in.ProxyURL != "" {
		if err := validateProxyEndpoint(in.ProxyURL); err != nil {
			return nil, false, err
		}
	}
	if in.MaxConcurrency < 0 {
		return nil, false, fmt.Errorf("max_concurrency cannot be negative")
	}

	var (
		channelID, curHealth string
		curCT, curNonce      []byte
		curEnabled           int
	)
	if err := s.writeDB.QueryRowContext(ctx, `
		SELECT channel_id, secret_ciphertext, secret_nonce, health_state, enabled
		FROM credentials WHERE id = ?
	`, id).Scan(&channelID, &curCT, &curNonce, &curHealth, &curEnabled); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, false, ErrNotFound
		}
		return nil, false, err
	}

	authType := strings.TrimSpace(in.AuthType)
	if authType == "" {
		authType = "api_key"
	}
	prio := in.Priority
	if prio <= 0 {
		prio = 1
	}
	enabled := curEnabled != 0
	if in.Enabled != nil {
		enabled = *in.Enabled
	}

	now := time.Now().UTC().Format(time.RFC3339)
	keyRotated := false
	finalCT, finalNonce := curCT, curNonce
	var masked string
	if strings.TrimSpace(in.APIKey) != "" {
		prevPlain, decErr := keys.DecryptSecret(curCT, curNonce)
		if decErr != nil || prevPlain != in.APIKey {
			keyRotated = true
		}
		ct, nonce, err := keys.EncryptSecret(in.APIKey)
		if err != nil {
			return nil, false, fmt.Errorf("encrypt rotated credential: %w", err)
		}
		finalCT, finalNonce = ct, nonce
		masked = security.MaskKey(in.APIKey)
	} else {
		if prevPlain, decErr := keys.DecryptSecret(curCT, curNonce); decErr == nil {
			masked = security.MaskKey(prevPlain)
		}
	}

	newHealth := curHealth
	if keyRotated {
		newHealth = "HEALTHY"
		_, err := s.writeDB.ExecContext(ctx, `
			UPDATE credentials
			SET name = ?, auth_type = ?, auth_header = ?, secret_ciphertext = ?, secret_nonce = ?,
			    proxy_url = ?, priority = ?, max_concurrency = ?, health_state = 'HEALTHY', cooldown_until = NULL,
			    enabled = ?, updated_at = ?
			WHERE id = ?
		`, in.Name, authType, strings.TrimSpace(in.AuthHeader), finalCT, finalNonce, strings.TrimSpace(in.ProxyURL), prio, in.MaxConcurrency, boolToInt(enabled), now, id)
		if err != nil {
			return nil, false, mapSQLiteErr(err)
		}
	} else {
		_, err := s.writeDB.ExecContext(ctx, `
			UPDATE credentials
			SET name = ?, auth_type = ?, auth_header = ?, proxy_url = ?, priority = ?,
			    max_concurrency = ?, enabled = ?, updated_at = ?
			WHERE id = ?
		`, in.Name, authType, strings.TrimSpace(in.AuthHeader), strings.TrimSpace(in.ProxyURL), prio, in.MaxConcurrency, boolToInt(enabled), now, id)
		if err != nil {
			return nil, false, mapSQLiteErr(err)
		}
	}

	return &CredentialRecord{
		ID:             id,
		ChannelID:      channelID,
		Name:           in.Name,
		AuthType:       authType,
		AuthHeader:     strings.TrimSpace(in.AuthHeader),
		KeyMasked:      masked,
		ProxyURL:       strings.TrimSpace(in.ProxyURL),
		Priority:       prio,
		MaxConcurrency: in.MaxConcurrency,
		HealthState:    newHealth,
		Enabled:        enabled,
		UpdatedAt:      now,
	}, keyRotated, nil
}

func (s *SQLiteStore) SoftDeleteCredential(ctx context.Context, id string) error {
	now := time.Now().UTC().Format(time.RFC3339)
	res, err := s.writeDB.ExecContext(ctx, `UPDATE credentials SET enabled = 0, updated_at = ? WHERE id = ?`, now, id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

func (s *SQLiteStore) ListAccessKeys(ctx context.Context) ([]AccessKeyRecord, error) {
	rows, err := s.readDB.QueryContext(ctx, `
		SELECT id, name, owner_label, key_prefix, allowed_models_json, max_concurrency,
		       daily_budget_nano, monthly_budget_nano, budget_action, enabled, updated_at
		FROM access_keys
		ORDER BY enabled DESC, name ASC
	`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := make([]AccessKeyRecord, 0)
	for rows.Next() {
		var r AccessKeyRecord
		var allowedJSON string
		var en int
		if err := rows.Scan(
			&r.ID, &r.Name, &r.OwnerLabel, &r.KeyPrefix, &allowedJSON, &r.MaxConcurrency,
			&r.DailyBudgetNano, &r.MonthlyBudgetNano, &r.BudgetAction, &en, &r.UpdatedAt,
		); err != nil {
			return nil, err
		}
		r.Enabled = en != 0
		if r.BudgetAction == "" {
			r.BudgetAction = "warn_only"
		}
		_ = json.Unmarshal([]byte(allowedJSON), &r.AllowedModels)
		r.AllowedModels = nonNilSlice(r.AllowedModels)
		out = append(out, r)
	}
	return out, rows.Err()
}

func (s *SQLiteStore) CreateAccessKey(ctx context.Context, in CreateAccessKeyInput, keys *security.MasterKeys) (*AccessKeyRecord, string, error) {
	in.Name = strings.TrimSpace(in.Name)
	if in.Name == "" {
		return nil, "", fmt.Errorf("access key name is required")
	}
	if in.MaxConcurrency < 0 || in.DailyBudgetNano < 0 || in.MonthlyBudgetNano < 0 {
		return nil, "", fmt.Errorf("concurrency and budgets cannot be negative")
	}
	action := strings.ToLower(strings.TrimSpace(in.BudgetAction))
	if action == "" {
		action = "warn_only"
	}
	if action != "warn_only" && action != "block" {
		return nil, "", fmt.Errorf("invalid budget_action %q (want warn_only or block)", action)
	}

	rawKey, err := security.GenerateAccessKey()
	if err != nil {
		return nil, "", fmt.Errorf("generate access key: %w", err)
	}
	prefix := security.AccessKeyPrefix(rawKey)
	digest := keys.HMACAccessKey(rawKey)

	id := strings.TrimSpace(in.ID)
	if id == "" {
		id = generateID("key", in.Name)
	}
	enabled := true
	if in.Enabled != nil {
		enabled = *in.Enabled
	}
	now := time.Now().UTC().Format(time.RFC3339)
	allowedJSON, _ := json.Marshal(nonNilSlice(in.AllowedModels))

	if _, err := s.writeDB.ExecContext(ctx, `
		INSERT INTO access_keys (id, name, owner_label, key_prefix, key_hmac_sha256, allowed_models_json, max_concurrency, daily_budget_nano, monthly_budget_nano, budget_action, enabled, updated_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
	`, id, in.Name, strings.TrimSpace(in.OwnerLabel), prefix, digest, string(allowedJSON), in.MaxConcurrency,
		in.DailyBudgetNano, in.MonthlyBudgetNano, action, boolToInt(enabled), now); err != nil {
		return nil, "", mapSQLiteErr(err)
	}

	return &AccessKeyRecord{
		ID:                id,
		Name:              in.Name,
		OwnerLabel:        strings.TrimSpace(in.OwnerLabel),
		KeyPrefix:         prefix,
		AllowedModels:     nonNilSlice(in.AllowedModels),
		MaxConcurrency:    in.MaxConcurrency,
		DailyBudgetNano:   in.DailyBudgetNano,
		MonthlyBudgetNano: in.MonthlyBudgetNano,
		BudgetAction:      action,
		Enabled:           enabled,
		UpdatedAt:         now,
	}, rawKey, nil
}

func (s *SQLiteStore) UpdateAccessKey(ctx context.Context, id string, in UpdateAccessKeyInput) (*AccessKeyRecord, error) {
	in.Name = strings.TrimSpace(in.Name)
	if in.Name == "" {
		return nil, fmt.Errorf("access key name is required")
	}
	if in.MaxConcurrency < 0 || in.DailyBudgetNano < 0 || in.MonthlyBudgetNano < 0 {
		return nil, fmt.Errorf("concurrency and budgets cannot be negative")
	}
	action := strings.ToLower(strings.TrimSpace(in.BudgetAction))
	if action == "" {
		action = "warn_only"
	}
	if action != "warn_only" && action != "block" {
		return nil, fmt.Errorf("invalid budget_action %q (want warn_only or block)", action)
	}

	var prefix string
	var curEnabled int
	if err := s.writeDB.QueryRowContext(ctx, `SELECT key_prefix, enabled FROM access_keys WHERE id = ?`, id).Scan(&prefix, &curEnabled); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, err
	}
	enabled := curEnabled != 0
	if in.Enabled != nil {
		enabled = *in.Enabled
	}

	now := time.Now().UTC().Format(time.RFC3339)
	allowedJSON, _ := json.Marshal(nonNilSlice(in.AllowedModels))
	res, err := s.writeDB.ExecContext(ctx, `
		UPDATE access_keys
		SET name = ?, owner_label = ?, allowed_models_json = ?, max_concurrency = ?,
		    daily_budget_nano = ?, monthly_budget_nano = ?, budget_action = ?, enabled = ?, updated_at = ?
		WHERE id = ?
	`, in.Name, strings.TrimSpace(in.OwnerLabel), string(allowedJSON), in.MaxConcurrency,
		in.DailyBudgetNano, in.MonthlyBudgetNano, action, boolToInt(enabled), now, id)
	if err != nil {
		return nil, mapSQLiteErr(err)
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return nil, ErrNotFound
	}

	return &AccessKeyRecord{
		ID:                id,
		Name:              in.Name,
		OwnerLabel:        strings.TrimSpace(in.OwnerLabel),
		KeyPrefix:         prefix,
		AllowedModels:     nonNilSlice(in.AllowedModels),
		MaxConcurrency:    in.MaxConcurrency,
		DailyBudgetNano:   in.DailyBudgetNano,
		MonthlyBudgetNano: in.MonthlyBudgetNano,
		BudgetAction:      action,
		Enabled:           enabled,
		UpdatedAt:         now,
	}, nil
}

func (s *SQLiteStore) SoftDeleteAccessKey(ctx context.Context, id string) error {
	now := time.Now().UTC().Format(time.RFC3339)
	res, err := s.writeDB.ExecContext(ctx, `UPDATE access_keys SET enabled = 0, updated_at = ? WHERE id = ?`, now, id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

func (s *SQLiteStore) ListModelPrices(ctx context.Context) ([]ModelPriceRecord, error) {
	rows, err := s.readDB.QueryContext(ctx, `
		SELECT model_id, input_nano_per_1m, cache_read_nano_per_1m, cache_write_nano_per_1m,
		       output_nano_per_1m, reasoning_nano_per_1m, source, updated_at
		FROM model_prices
		ORDER BY model_id ASC
	`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := make([]ModelPriceRecord, 0)
	for rows.Next() {
		var p ModelPriceRecord
		if err := rows.Scan(
			&p.ModelID, &p.InputNanoPer1M, &p.CacheReadNanoPer1M, &p.CacheWriteNanoPer1M,
			&p.OutputNanoPer1M, &p.ReasoningNanoPer1M, &p.Source, &p.UpdatedAt,
		); err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, rows.Err()
}

func (s *SQLiteStore) UpsertModelPrice(ctx context.Context, p ModelPriceRecord) (*ModelPriceRecord, error) {
	p.ModelID = strings.TrimSpace(p.ModelID)
	if p.ModelID == "" {
		return nil, fmt.Errorf("model_id is required")
	}
	if p.InputNanoPer1M < 0 || p.CacheReadNanoPer1M < 0 || p.CacheWriteNanoPer1M < 0 || p.OutputNanoPer1M < 0 || p.ReasoningNanoPer1M < 0 {
		return nil, fmt.Errorf("prices cannot be negative")
	}
	if p.Source == "" {
		p.Source = "manual"
	}
	p.UpdatedAt = time.Now().UTC().Format(time.RFC3339)

	_, err := s.writeDB.ExecContext(ctx, `
		INSERT INTO model_prices (
			model_id, input_nano_per_1m, cache_read_nano_per_1m, cache_write_nano_per_1m,
			output_nano_per_1m, reasoning_nano_per_1m, source, updated_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(model_id) DO UPDATE SET
			input_nano_per_1m       = excluded.input_nano_per_1m,
			cache_read_nano_per_1m  = excluded.cache_read_nano_per_1m,
			cache_write_nano_per_1m = excluded.cache_write_nano_per_1m,
			output_nano_per_1m      = excluded.output_nano_per_1m,
			reasoning_nano_per_1m   = excluded.reasoning_nano_per_1m,
			source                  = excluded.source,
			updated_at              = excluded.updated_at
	`, p.ModelID, p.InputNanoPer1M, p.CacheReadNanoPer1M, p.CacheWriteNanoPer1M, p.OutputNanoPer1M, p.ReasoningNanoPer1M, p.Source, p.UpdatedAt)
	if err != nil {
		return nil, err
	}
	return &p, nil
}

func (s *SQLiteStore) DeleteModelPrice(ctx context.Context, modelID string) error {
	res, err := s.writeDB.ExecContext(ctx, `DELETE FROM model_prices WHERE model_id = ?`, strings.TrimSpace(modelID))
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

func (s *SQLiteStore) ListUnpricedModels(ctx context.Context, sinceDay string) ([]string, error) {
	query := `
		SELECT DISTINCT r.model_actual
		FROM daily_usage_rollups r
		LEFT JOIN model_prices p ON p.model_id = r.model_actual
		WHERE p.model_id IS NULL AND r.model_actual != ''
	`
	var args []any
	if sinceDay != "" {
		query += " AND r.day >= ?"
		args = append(args, sinceDay)
	}
	query += " ORDER BY r.model_actual ASC"

	rows, err := s.readDB.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := make([]string, 0)
	for rows.Next() {
		var m string
		if err := rows.Scan(&m); err != nil {
			return nil, err
		}
		out = append(out, m)
	}
	return out, rows.Err()
}

func (s *SQLiteStore) GetSystemSettings(ctx context.Context) (SystemSettings, error) {
	rows, err := s.readDB.QueryContext(ctx, `SELECT key, value FROM system_settings`)
	if err != nil {
		return SystemSettings{}, err
	}
	defer rows.Close()

	var out SystemSettings
	for rows.Next() {
		var k, v string
		if err := rows.Scan(&k, &v); err != nil {
			return SystemSettings{}, err
		}
		switch k {
		case SettingGlobalDailyBudgetNano:
			if parsed, perr := strconv.ParseInt(strings.TrimSpace(v), 10, 64); perr == nil && parsed >= 0 {
				out.GlobalDailyBudgetNano = parsed
			}
		case SettingGatewayPublicBaseURL:
			out.GatewayPublicBaseURL = strings.TrimRight(strings.TrimSpace(v), "/")
		}
	}
	return out, rows.Err()
}

func (s *SQLiteStore) UpdateSystemSettings(ctx context.Context, settings SystemSettings) error {
	if settings.GlobalDailyBudgetNano < 0 {
		return fmt.Errorf("global_daily_budget_nano cannot be negative")
	}
	now := time.Now().UTC().Format(time.RFC3339)
	tx, err := s.writeDB.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()

	upsert := func(k, v string) error {
		_, err := tx.ExecContext(ctx, `
			INSERT INTO system_settings (key, value, updated_at) VALUES (?, ?, ?)
			ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at
		`, k, v, now)
		return err
	}
	if err := upsert(SettingGlobalDailyBudgetNano, strconv.FormatInt(settings.GlobalDailyBudgetNano, 10)); err != nil {
		return err
	}
	if err := upsert(SettingGatewayPublicBaseURL, strings.TrimRight(strings.TrimSpace(settings.GatewayPublicBaseURL), "/")); err != nil {
		return err
	}
	return tx.Commit()
}

func generateID(prefix, name string) string {
	slug := strings.ToLower(strings.TrimSpace(name))
	slug = reSlugClean.ReplaceAllString(slug, "-")
	slug = strings.Trim(slug, "-")
	if slug == "" {
		slug = "item"
	}
	if len(slug) > 24 {
		slug = slug[:24]
	}
	var b [3]byte
	_, _ = rand.Read(b[:])
	return fmt.Sprintf("%s-%s-%s", prefix, slug, hex.EncodeToString(b[:]))
}

func validateBaseHTTPURL(raw string) error {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Scheme == "" || u.Host == "" {
		return fmt.Errorf("invalid base_url %q", raw)
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return fmt.Errorf("unsupported base_url scheme %q", u.Scheme)
	}
	return nil
}

func validateProxyEndpoint(raw string) error {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Scheme == "" || u.Host == "" {
		return fmt.Errorf("invalid proxy_url %q", raw)
	}
	switch u.Scheme {
	case "http", "https", "socks5", "socks5h":
		return nil
	default:
		return fmt.Errorf("unsupported proxy scheme %q", u.Scheme)
	}
}

func mapSQLiteErr(err error) error {
	if err == nil {
		return nil
	}
	msg := err.Error()
	if strings.Contains(msg, "UNIQUE constraint failed") || strings.Contains(msg, "PRIMARY KEY constraint failed") {
		return fmt.Errorf("%w: %v", ErrConflict, err)
	}
	return err
}

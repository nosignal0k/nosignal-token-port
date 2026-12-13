package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"io/fs"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/nosignal0k/nosignal-token-port/internal/config"
	"github.com/nosignal0k/nosignal-token-port/internal/security"
	"github.com/nosignal0k/nosignal-token-port/migrations"
	"github.com/nosignal0k/nosignal-token-port/pkg/quotamath"
	"github.com/nosignal0k/nosignal-token-port/pkg/spi"
	_ "modernc.org/sqlite"
)

// SQLiteStore implements Store with separate single-writer and multi-reader connection pools.
type SQLiteStore struct {
	writeDB *sql.DB
	readDB  *sql.DB
}

// OpenSQLite opens a pure-Go SQLite WAL database, applies embedded migrations,
// and configures isolated write (1 conn) and read (NumCPU*2) pools.
func OpenSQLite(dbPath string) (*SQLiteStore, error) {
	if dbPath == "" {
		return nil, fmt.Errorf("db_path cannot be empty")
	}
	if dbPath != ":memory:" && !strings.HasPrefix(dbPath, "file:") {
		if err := os.MkdirAll(filepath.Dir(dbPath), 0o750); err != nil {
			return nil, fmt.Errorf("create db directory: %w", err)
		}
	}

	dsn := buildSQLiteDSN(dbPath)
	writeDB, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, fmt.Errorf("open sqlite write pool: %w", err)
	}
	writeDB.SetMaxOpenConns(1)
	writeDB.SetMaxIdleConns(1)

	readDB, err := sql.Open("sqlite", dsn)
	if err != nil {
		writeDB.Close()
		return nil, fmt.Errorf("open sqlite read pool: %w", err)
	}
	readConns := runtime.NumCPU() * 2
	if readConns < 2 {
		readConns = 2
	}
	readDB.SetMaxOpenConns(readConns)
	readDB.SetMaxIdleConns(readConns)

	s := &SQLiteStore{writeDB: writeDB, readDB: readDB}
	if err := s.initPragmasAndMigrate(context.Background()); err != nil {
		s.Close()
		return nil, err
	}
	return s, nil
}

func buildSQLiteDSN(dbPath string) string {
	params := url.Values{}
	params.Add("_pragma", "journal_mode(WAL)")
	params.Add("_pragma", "synchronous(NORMAL)")
	params.Add("_pragma", "busy_timeout(5000)")
	params.Add("_pragma", "temp_store(MEMORY)")
	params.Add("_pragma", "foreign_keys(ON)")
	params.Add("_pragma", "auto_vacuum(INCREMENTAL)")

	sep := "?"
	if strings.Contains(dbPath, "?") {
		sep = "&"
	}
	return dbPath + sep + params.Encode()
}

func (s *SQLiteStore) initPragmasAndMigrate(ctx context.Context) error {
	pragmas := []string{
		"PRAGMA auto_vacuum = INCREMENTAL;",
		"PRAGMA journal_mode = WAL;",
		"PRAGMA synchronous = NORMAL;",
		"PRAGMA busy_timeout = 5000;",
		"PRAGMA temp_store = MEMORY;",
		"PRAGMA foreign_keys = ON;",
	}
	for _, p := range pragmas {
		if _, err := s.writeDB.ExecContext(ctx, p); err != nil {
			return fmt.Errorf("apply %s: %w", p, err)
		}
	}

	if _, err := s.writeDB.ExecContext(ctx, `
		CREATE TABLE IF NOT EXISTS schema_migrations (
			filename   TEXT PRIMARY KEY,
			applied_at TEXT NOT NULL
		);
	`); err != nil {
		return fmt.Errorf("ensure schema_migrations: %w", err)
	}

	entries, err := fs.ReadDir(migrations.FS, ".")
	if err != nil {
		return fmt.Errorf("read embedded migrations: %w", err)
	}
	var files []string
	for _, e := range entries {
		if !e.IsDir() && strings.HasSuffix(e.Name(), ".sql") {
			files = append(files, e.Name())
		}
	}
	sort.Strings(files)

	for _, name := range files {
		var exists int
		if err := s.writeDB.QueryRowContext(ctx, `SELECT COUNT(1) FROM schema_migrations WHERE filename = ?`, name).Scan(&exists); err != nil {
			return fmt.Errorf("check migration %s: %w", name, err)
		}
		if exists > 0 {
			continue
		}
		sqlBytes, err := migrations.FS.ReadFile(name)
		if err != nil {
			return fmt.Errorf("read migration %s: %w", name, err)
		}
		tx, err := s.writeDB.BeginTx(ctx, nil)
		if err != nil {
			return fmt.Errorf("begin migration %s: %w", name, err)
		}
		if _, err := tx.ExecContext(ctx, string(sqlBytes)); err != nil {
			tx.Rollback()
			return fmt.Errorf("execute migration %s: %w", name, err)
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO schema_migrations(filename, applied_at) VALUES (?, ?)`, name, time.Now().UTC().Format(time.RFC3339)); err != nil {
			tx.Rollback()
			return fmt.Errorf("record migration %s: %w", name, err)
		}
		if err := tx.Commit(); err != nil {
			return fmt.Errorf("commit migration %s: %w", name, err)
		}
	}
	return nil
}

func (s *SQLiteStore) Close() error {
	var firstErr error
	if s.readDB != nil {
		if err := s.readDB.Close(); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	if s.writeDB != nil {
		if err := s.writeDB.Close(); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
}

func (s *SQLiteStore) Ping(ctx context.Context) error {
	return s.readDB.PingContext(ctx)
}

// SeedIfEmpty performs a one-time cold-start import from config.yaml when SQLite has zero channels
// and zero access keys. Subsequent startups and reloads never overwrite SQLite from config.yaml.
func (s *SQLiteStore) SeedIfEmpty(ctx context.Context, cfg *config.Config, keys *security.MasterKeys) (bool, error) {
	if cfg == nil {
		return false, nil
	}
	tx, err := s.writeDB.BeginTx(ctx, nil)
	if err != nil {
		return false, fmt.Errorf("begin seed tx: %w", err)
	}
	defer tx.Rollback()

	now := time.Now().UTC().Format(time.RFC3339)

	// Always seed missing system_settings keys without overwriting existing DB values.
	if cfg.Server.GlobalDailyBudgetUSD > 0 {
		nanoStr := strconv.FormatInt(quotamath.USDToNano(cfg.Server.GlobalDailyBudgetUSD), 10)
		if _, err := tx.ExecContext(ctx, `
			INSERT OR IGNORE INTO system_settings (key, value, updated_at) VALUES (?, ?, ?)
		`, SettingGlobalDailyBudgetNano, nanoStr, now); err != nil {
			return false, fmt.Errorf("seed global budget setting: %w", err)
		}
	}
	if strings.TrimSpace(cfg.Server.PublicBaseURL) != "" {
		if _, err := tx.ExecContext(ctx, `
			INSERT OR IGNORE INTO system_settings (key, value, updated_at) VALUES (?, ?, ?)
		`, SettingGatewayPublicBaseURL, strings.TrimRight(strings.TrimSpace(cfg.Server.PublicBaseURL), "/"), now); err != nil {
			return false, fmt.Errorf("seed public base url setting: %w", err)
		}
	}

	var chCount, keyCount int
	if err := tx.QueryRowContext(ctx, `SELECT COUNT(1) FROM channels`).Scan(&chCount); err != nil {
		return false, fmt.Errorf("count channels: %w", err)
	}
	if err := tx.QueryRowContext(ctx, `SELECT COUNT(1) FROM access_keys`).Scan(&keyCount); err != nil {
		return false, fmt.Errorf("count access_keys: %w", err)
	}

	if chCount > 0 || keyCount > 0 {
		if err := tx.Commit(); err != nil {
			return false, fmt.Errorf("commit settings seed tx: %w", err)
		}
		return false, nil
	}

	if len(cfg.Channels) == 0 && len(cfg.AccessKeys) == 0 {
		if err := tx.Commit(); err != nil {
			return false, fmt.Errorf("commit empty seed tx: %w", err)
		}
		return false, nil
	}

	for _, ch := range cfg.Channels {
		modelsJSON, _ := json.Marshal(nonNilSlice(ch.Models))
		mappingJSON, _ := json.Marshal(nonNilMap(ch.ModelMapping))
		if _, err := tx.ExecContext(ctx, `
			INSERT INTO channels (id, name, dialect_name, base_url, models_json, model_mapping_json, priority, weight, enabled, updated_at)
			VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		`, ch.ID, ch.Name, ch.Dialect, ch.BaseURL, string(modelsJSON), string(mappingJSON), ch.Priority, ch.Weight, boolToInt(ch.IsEnabled()), now); err != nil {
			return false, fmt.Errorf("seed channel %s: %w", ch.ID, err)
		}

		for _, cr := range ch.Credentials {
			ct, nonce, err := keys.EncryptSecret(cr.APIKey)
			if err != nil {
				return false, fmt.Errorf("encrypt seed credential %s: %w", cr.ID, err)
			}
			if _, err := tx.ExecContext(ctx, `
				INSERT INTO credentials (id, channel_id, name, auth_type, auth_header, secret_ciphertext, secret_nonce, proxy_url, priority, max_concurrency, health_state, cooldown_until, enabled, updated_at)
				VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'HEALTHY', NULL, ?, ?)
			`, cr.ID, ch.ID, cr.Name, cr.AuthType, cr.AuthHeader, ct, nonce, cr.ProxyURL, cr.Priority, cr.MaxConcurrency, boolToInt(cr.IsEnabled()), now); err != nil {
				return false, fmt.Errorf("seed credential %s: %w", cr.ID, err)
			}
		}
	}

	for _, ak := range cfg.AccessKeys {
		allowedJSON, _ := json.Marshal(nonNilSlice(ak.AllowedModels))
		prefix := security.AccessKeyPrefix(ak.Key)
		digest := keys.HMACAccessKey(ak.Key)
		budgetAction := ak.BudgetAction
		if budgetAction == "" {
			budgetAction = "warn_only"
		}
		if _, err := tx.ExecContext(ctx, `
			INSERT INTO access_keys (id, name, owner_label, key_prefix, key_hmac_sha256, allowed_models_json, max_concurrency, daily_budget_nano, monthly_budget_nano, budget_action, enabled, updated_at)
			VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		`, ak.ID, ak.Name, ak.Owner, prefix, digest, string(allowedJSON), ak.MaxConcurrency,
			quotamath.USDToNano(ak.DailyBudgetUSD), quotamath.USDToNano(ak.MonthlyBudgetUSD), budgetAction,
			boolToInt(ak.IsEnabled()), now); err != nil {
			return false, fmt.Errorf("seed access_key %s: %w", ak.ID, err)
		}
	}

	if err := tx.Commit(); err != nil {
		return false, fmt.Errorf("commit cold-start seed tx: %w", err)
	}
	return true, nil
}

// WriteUsageBatch persists a batch of UsageRecords into usage_logs and upserts daily_usage_rollups in a single transaction.
func (s *SQLiteStore) WriteUsageBatch(ctx context.Context, records []spi.UsageRecord, loc *time.Location) error {
	if len(records) == 0 {
		return nil
	}
	if loc == nil {
		loc = time.UTC
	}

	tx, err := s.writeDB.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin usage batch tx: %w", err)
	}
	defer tx.Rollback()

	insertLogStmt, err := tx.PrepareContext(ctx, `
		INSERT INTO usage_logs (
			request_id, access_key_id, channel_id, credential_id, dialect_name,
			model_requested, model_actual,
			input_tokens, cache_read_tokens, cache_write_tokens, output_tokens, reasoning_tokens,
			is_estimated, cost_nano_usd, ttft_ms, total_ms, http_status, created_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
	`)
	if err != nil {
		return fmt.Errorf("prepare insert usage_logs: %w", err)
	}
	defer insertLogStmt.Close()

	upsertRollupStmt, err := tx.PrepareContext(ctx, `
		INSERT INTO daily_usage_rollups (
			day, access_key_id, model_actual,
			total_requests, total_input_tokens, total_cache_read_tokens,
			total_cache_write_tokens, total_output_tokens, total_reasoning_tokens,
			total_cost_nano_usd
		) VALUES (?, ?, ?, 1, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(day, access_key_id, model_actual) DO UPDATE SET
			total_requests           = total_requests + 1,
			total_input_tokens       = total_input_tokens + excluded.total_input_tokens,
			total_cache_read_tokens  = total_cache_read_tokens + excluded.total_cache_read_tokens,
			total_cache_write_tokens = total_cache_write_tokens + excluded.total_cache_write_tokens,
			total_output_tokens      = total_output_tokens + excluded.total_output_tokens,
			total_reasoning_tokens   = total_reasoning_tokens + excluded.total_reasoning_tokens,
			total_cost_nano_usd      = total_cost_nano_usd + excluded.total_cost_nano_usd
	`)
	if err != nil {
		return fmt.Errorf("prepare upsert daily_usage_rollups: %w", err)
	}
	defer upsertRollupStmt.Close()

	for _, rec := range records {
		ts := rec.CreatedAt
		if ts.IsZero() {
			ts = time.Now().UTC()
		}
		day := ts.In(loc).Format("2006-01-02")
		createdAtStr := ts.UTC().Format(time.RFC3339Nano)

		if _, err := insertLogStmt.ExecContext(ctx,
			rec.RequestID, rec.AccessKeyID, rec.ChannelID, rec.CredentialID, rec.DialectName,
			rec.ModelRequested, rec.ModelActual,
			rec.Usage.InputTokens, rec.Usage.CacheReadTokens, rec.Usage.CacheWriteTokens,
			rec.Usage.OutputTokens, rec.Usage.ReasoningTokens,
			boolToInt(rec.Usage.IsEstimated), rec.CostNanoUSD,
			rec.TTFTMs, rec.TotalMs, rec.HTTPStatus, createdAtStr,
		); err != nil {
			return fmt.Errorf("insert usage_log %s: %w", rec.RequestID, err)
		}

		if _, err := upsertRollupStmt.ExecContext(ctx,
			day, rec.AccessKeyID, rec.ModelActual,
			rec.Usage.InputTokens, rec.Usage.CacheReadTokens, rec.Usage.CacheWriteTokens,
			rec.Usage.OutputTokens, rec.Usage.ReasoningTokens,
			rec.CostNanoUSD,
		); err != nil {
			return fmt.Errorf("upsert daily_usage_rollups %s: %w", rec.RequestID, err)
		}
	}

	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit usage batch tx: %w", err)
	}
	return nil
}

func (s *SQLiteStore) UpdateCredentialHealth(ctx context.Context, credID, healthState string, cooldownUntil *time.Time) error {
	var until any
	if cooldownUntil != nil && !cooldownUntil.IsZero() {
		until = cooldownUntil.UTC().Format(time.RFC3339)
	}
	_, err := s.writeDB.ExecContext(ctx, `
		UPDATE credentials SET health_state = ?, cooldown_until = ?, updated_at = ? WHERE id = ?
	`, healthState, until, time.Now().UTC().Format(time.RFC3339), credID)
	return err
}

func (s *SQLiteStore) GetUsageSummary(ctx context.Context, filter UsageSummaryFilter) ([]UsageSummaryRow, error) {
	var where []string
	var args []any
	if filter.From != "" {
		where = append(where, "r.day >= ?")
		args = append(args, filter.From)
	}
	if filter.To != "" {
		where = append(where, "r.day <= ?")
		args = append(args, filter.To)
	}
	if filter.AccessKeyID != "" {
		where = append(where, "r.access_key_id = ?")
		args = append(args, filter.AccessKeyID)
	}
	if filter.Model != "" {
		where = append(where, "r.model_actual = ?")
		args = append(args, filter.Model)
	}

	query := `
		SELECT r.day, r.access_key_id, COALESCE(k.name, ''), COALESCE(k.owner_label, ''), r.model_actual,
		       r.total_requests, r.total_input_tokens, r.total_cache_read_tokens,
		       r.total_cache_write_tokens, r.total_output_tokens, r.total_reasoning_tokens,
		       r.total_cost_nano_usd,
		       COALESCE(p.input_nano_per_1m, 0), COALESCE(p.cache_read_nano_per_1m, 0)
		FROM daily_usage_rollups r
		LEFT JOIN access_keys k ON k.id = r.access_key_id
		LEFT JOIN model_prices p ON p.model_id = r.model_actual
	`
	if len(where) > 0 {
		query += " WHERE " + strings.Join(where, " AND ")
	}
	query += " ORDER BY r.day DESC, r.access_key_id ASC, r.model_actual ASC"

	rows, err := s.readDB.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := make([]UsageSummaryRow, 0)
	for rows.Next() {
		var r UsageSummaryRow
		var inRate, crRate int64
		if err := rows.Scan(
			&r.Day, &r.AccessKeyID, &r.AccessKeyName, &r.OwnerLabel, &r.ModelActual,
			&r.TotalRequests, &r.TotalInputTokens, &r.TotalCacheReadTokens,
			&r.TotalCacheWriteTokens, &r.TotalOutputTokens, &r.TotalReasoningTokens,
			&r.TotalCostNanoUSD, &inRate, &crRate,
		); err != nil {
			return nil, err
		}
		if r.TotalCacheReadTokens > 0 && inRate > crRate {
			r.CacheSavedNanoUSD = quotamath.CalculateCostNano(
				spi.TokenUsage{CacheReadTokens: r.TotalCacheReadTokens},
				quotamath.ModelPriceNano{CacheReadNanoPer1M: inRate - crRate},
				quotamath.MaxBudgetNano,
			)
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

func (s *SQLiteStore) ListUsageLogs(ctx context.Context, filter UsageLogFilter) ([]UsageLogRow, error) {
	limit := filter.Limit
	if limit <= 0 {
		limit = 50
	}
	if limit > 500 {
		limit = 500
	}
	offset := filter.Offset
	if offset < 0 {
		offset = 0
	}

	var where []string
	var args []any
	if filter.AccessKeyID != "" {
		where = append(where, "l.access_key_id = ?")
		args = append(args, filter.AccessKeyID)
	}
	if filter.ChannelID != "" {
		where = append(where, "l.channel_id = ?")
		args = append(args, filter.ChannelID)
	}
	if filter.Model != "" {
		where = append(where, "(l.model_requested = ? OR l.model_actual = ?)")
		args = append(args, filter.Model, filter.Model)
	}
	if filter.Status > 0 {
		where = append(where, "l.http_status = ?")
		args = append(args, filter.Status)
	}

	query := `
		SELECT l.id, l.request_id, l.access_key_id, COALESCE(k.name, ''), COALESCE(k.owner_label, ''),
		       l.channel_id, l.credential_id, l.dialect_name,
		       l.model_requested, l.model_actual,
		       l.input_tokens, l.cache_read_tokens, l.cache_write_tokens, l.output_tokens, l.reasoning_tokens,
		       l.is_estimated, l.cost_nano_usd, l.ttft_ms, l.total_ms, l.http_status, l.created_at
		FROM usage_logs l
		LEFT JOIN access_keys k ON k.id = l.access_key_id
	`
	if len(where) > 0 {
		query += " WHERE " + strings.Join(where, " AND ")
	}
	query += " ORDER BY l.id DESC LIMIT ? OFFSET ?"
	args = append(args, limit, offset)

	rows, err := s.readDB.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := make([]UsageLogRow, 0)
	for rows.Next() {
		var r UsageLogRow
		var isEst int
		if err := rows.Scan(
			&r.ID, &r.RequestID, &r.AccessKeyID, &r.AccessKeyName, &r.OwnerLabel,
			&r.ChannelID, &r.CredentialID, &r.DialectName,
			&r.ModelRequested, &r.ModelActual,
			&r.InputTokens, &r.CacheReadTokens, &r.CacheWriteTokens, &r.OutputTokens, &r.ReasoningTokens,
			&isEst, &r.CostNanoUSD, &r.TTFTMs, &r.TotalMs, &r.HTTPStatus, &r.CreatedAt,
		); err != nil {
			return nil, err
		}
		r.IsEstimated = isEst != 0
		out = append(out, r)
	}
	return out, rows.Err()
}

func (s *SQLiteStore) GetAccessKeyStats(ctx context.Context, today string, monthPrefix string) (map[string]KeyUsageTotals, map[string]KeyUsageTotals, error) {
	todayStats := make(map[string]KeyUsageTotals)
	monthStats := make(map[string]KeyUsageTotals)

	rows, err := s.readDB.QueryContext(ctx, `
		SELECT access_key_id,
		       SUM(total_requests), SUM(total_input_tokens), SUM(total_cache_read_tokens),
		       SUM(total_cache_write_tokens), SUM(total_output_tokens), SUM(total_reasoning_tokens),
		       SUM(total_cost_nano_usd)
		FROM daily_usage_rollups
		WHERE day = ?
		GROUP BY access_key_id
	`, today)
	if err != nil {
		return nil, nil, err
	}
	for rows.Next() {
		var id string
		var t KeyUsageTotals
		if err := rows.Scan(&id, &t.Requests, &t.InputTokens, &t.CacheReadTokens, &t.CacheWriteTokens, &t.OutputTokens, &t.ReasoningTokens, &t.CostNanoUSD); err != nil {
			rows.Close()
			return nil, nil, err
		}
		todayStats[id] = t
	}
	rows.Close()

	mRows, err := s.readDB.QueryContext(ctx, `
		SELECT access_key_id,
		       SUM(total_requests), SUM(total_input_tokens), SUM(total_cache_read_tokens),
		       SUM(total_cache_write_tokens), SUM(total_output_tokens), SUM(total_reasoning_tokens),
		       SUM(total_cost_nano_usd)
		FROM daily_usage_rollups
		WHERE day LIKE ?
		GROUP BY access_key_id
	`, monthPrefix+"%")
	if err != nil {
		return nil, nil, err
	}
	for mRows.Next() {
		var id string
		var t KeyUsageTotals
		if err := mRows.Scan(&id, &t.Requests, &t.InputTokens, &t.CacheReadTokens, &t.CacheWriteTokens, &t.OutputTokens, &t.ReasoningTokens, &t.CostNanoUSD); err != nil {
			mRows.Close()
			return nil, nil, err
		}
		monthStats[id] = t
	}
	mRows.Close()

	return todayStats, monthStats, nil
}

func (s *SQLiteStore) GetBudgetHydration(ctx context.Context, today string, monthPrefix string) (int64, map[string]int64, map[string]int64, error) {
	todayStats, monthStats, err := s.GetAccessKeyStats(ctx, today, monthPrefix)
	if err != nil {
		return 0, nil, nil, err
	}
	var globalToday int64
	keyToday := make(map[string]int64, len(todayStats))
	keyMonth := make(map[string]int64, len(monthStats))
	for id, st := range todayStats {
		keyToday[id] = st.CostNanoUSD
		globalToday += st.CostNanoUSD
	}
	for id, st := range monthStats {
		keyMonth[id] = st.CostNanoUSD
	}
	return globalToday, keyToday, keyMonth, nil
}

func boolToInt(b bool) int {
	if b {
		return 1
	}
	return 0
}

func nonNilSlice(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}

func nonNilMap(m map[string]string) map[string]string {
	if m == nil {
		return map[string]string{}
	}
	return m
}

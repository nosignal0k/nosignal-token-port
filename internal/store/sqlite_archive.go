package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"

	"github.com/nosignal0k/nosignal-token-port/internal/security"
)

var reHHMM = regexp.MustCompile(`^([01][0-9]|2[0-3]):([0-5][0-9])$`)

func defaultArchiveSettings() ArchiveSettingsWithSecret {
	return ArchiveSettingsWithSecret{
		ArchiveSettings: ArchiveSettings{
			Enabled:            false,
			RetentionDays:      30,
			ScheduleTime:       "03:30",
			ArchiveLogsEnabled: true,
			TargetType:         "local",
			LocalDir:           "./data/archive",
			S3Region:           "auto",
			S3Prefix:           "nosignal-token-port",
			S3ForcePathStyle:   true,
		},
	}
}

func (s *SQLiteStore) GetArchiveSettings(ctx context.Context, keys *security.MasterKeys) (*ArchiveSettingsWithSecret, error) {
	def := defaultArchiveSettings()
	var (
		en, logsEn, pathStyle int
		ct, nonce             []byte
	)
	err := s.readDB.QueryRowContext(ctx, `
		SELECT enabled, retention_days, schedule_time, archive_logs_enabled,
		       target_type, local_dir, s3_endpoint, s3_region, s3_bucket, s3_prefix,
		       s3_access_key_id, s3_secret_ciphertext, s3_secret_nonce, s3_force_path_style, updated_at
		FROM archive_settings
		WHERE id = 1
	`).Scan(
		&en, &def.RetentionDays, &def.ScheduleTime, &logsEn,
		&def.TargetType, &def.LocalDir, &def.S3Endpoint, &def.S3Region, &def.S3Bucket, &def.S3Prefix,
		&def.S3AccessKeyID, &ct, &nonce, &pathStyle, &def.UpdatedAt,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return &def, nil
	}
	if err != nil {
		return nil, fmt.Errorf("query archive_settings: %w", err)
	}

	def.Enabled = en != 0
	def.ArchiveLogsEnabled = logsEn != 0
	def.S3ForcePathStyle = pathStyle != 0
	if len(ct) > 0 && len(nonce) > 0 {
		def.HasS3Secret = true
		if keys != nil {
			plain, derr := keys.DecryptSecret(ct, nonce)
			if derr != nil {
				return nil, fmt.Errorf("decrypt archive s3 secret: %w", derr)
			}
			def.S3SecretAccessKey = plain
		}
	}
	return &def, nil
}

func (s *SQLiteStore) UpdateArchiveSettings(ctx context.Context, input UpdateArchiveSettingsInput, keys *security.MasterKeys) (*ArchiveSettings, error) {
	if input.RetentionDays < 1 || input.RetentionDays > 3650 {
		return nil, fmt.Errorf("retention_days must be between 1 and 3650")
	}
	schedule := strings.TrimSpace(input.ScheduleTime)
	if schedule == "" {
		schedule = "03:30"
	}
	if !reHHMM.MatchString(schedule) {
		return nil, fmt.Errorf("invalid schedule_time %q (want HH:MM in 24h format)", schedule)
	}

	targetType := strings.ToLower(strings.TrimSpace(input.TargetType))
	if targetType == "" {
		targetType = "local"
	}
	if targetType != "local" && targetType != "s3" {
		return nil, fmt.Errorf("invalid target_type %q (want local or s3)", targetType)
	}

	localDir := strings.TrimSpace(input.LocalDir)
	if localDir == "" {
		localDir = "./data/archive"
	}
	s3Endpoint := strings.TrimRight(strings.TrimSpace(input.S3Endpoint), "/")
	if s3Endpoint != "" {
		if err := validateBaseHTTPURL(s3Endpoint); err != nil {
			return nil, fmt.Errorf("invalid s3_endpoint: %w", err)
		}
	}
	s3Region := strings.TrimSpace(input.S3Region)
	if s3Region == "" {
		s3Region = "auto"
	}
	s3Bucket := strings.TrimSpace(input.S3Bucket)
	s3Prefix := strings.Trim(strings.TrimSpace(input.S3Prefix), "/")
	s3AccessKey := strings.TrimSpace(input.S3AccessKeyID)

	if input.Enabled && targetType == "s3" {
		if s3Endpoint == "" || s3Bucket == "" || s3AccessKey == "" {
			return nil, fmt.Errorf("s3_endpoint, s3_bucket, and s3_access_key_id are required when S3 archiving is enabled")
		}
	}

	var ct, nonce []byte
	// Preserve existing secret unless replaced or explicitly cleared.
	if !input.ClearS3Secret && strings.TrimSpace(input.S3SecretAccessKey) == "" {
		var oldCT, oldNonce []byte
		err := s.readDB.QueryRowContext(ctx, `SELECT s3_secret_ciphertext, s3_secret_nonce FROM archive_settings WHERE id = 1`).Scan(&oldCT, &oldNonce)
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return nil, fmt.Errorf("load existing archive s3 secret: %w", err)
		}
		ct, nonce = oldCT, oldNonce
	} else if !input.ClearS3Secret && strings.TrimSpace(input.S3SecretAccessKey) != "" {
		if keys == nil {
			return nil, fmt.Errorf("master keys required to encrypt s3 secret")
		}
		var err error
		ct, nonce, err = keys.EncryptSecret(strings.TrimSpace(input.S3SecretAccessKey))
		if err != nil {
			return nil, fmt.Errorf("encrypt s3 secret: %w", err)
		}
	}

	if input.Enabled && targetType == "s3" && len(ct) == 0 {
		return nil, fmt.Errorf("s3_secret_access_key is required when S3 archiving is enabled")
	}

	now := time.Now().UTC().Format(time.RFC3339)
	if _, err := s.writeDB.ExecContext(ctx, `
		INSERT INTO archive_settings (
			id, enabled, retention_days, schedule_time, archive_logs_enabled,
			target_type, local_dir, s3_endpoint, s3_region, s3_bucket, s3_prefix,
			s3_access_key_id, s3_secret_ciphertext, s3_secret_nonce, s3_force_path_style, updated_at
		) VALUES (1, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(id) DO UPDATE SET
			enabled              = excluded.enabled,
			retention_days       = excluded.retention_days,
			schedule_time        = excluded.schedule_time,
			archive_logs_enabled = excluded.archive_logs_enabled,
			target_type          = excluded.target_type,
			local_dir            = excluded.local_dir,
			s3_endpoint          = excluded.s3_endpoint,
			s3_region            = excluded.s3_region,
			s3_bucket            = excluded.s3_bucket,
			s3_prefix            = excluded.s3_prefix,
			s3_access_key_id     = excluded.s3_access_key_id,
			s3_secret_ciphertext = excluded.s3_secret_ciphertext,
			s3_secret_nonce      = excluded.s3_secret_nonce,
			s3_force_path_style  = excluded.s3_force_path_style,
			updated_at           = excluded.updated_at
	`,
		boolToInt(input.Enabled), input.RetentionDays, schedule, boolToInt(input.ArchiveLogsEnabled),
		targetType, localDir, s3Endpoint, s3Region, s3Bucket, s3Prefix,
		s3AccessKey, ct, nonce, boolToInt(input.S3ForcePathStyle), now,
	); err != nil {
		return nil, fmt.Errorf("upsert archive_settings: %w", err)
	}

	out := &ArchiveSettings{
		Enabled:            input.Enabled,
		RetentionDays:      input.RetentionDays,
		ScheduleTime:       schedule,
		ArchiveLogsEnabled: input.ArchiveLogsEnabled,
		TargetType:         targetType,
		LocalDir:           localDir,
		S3Endpoint:         s3Endpoint,
		S3Region:           s3Region,
		S3Bucket:           s3Bucket,
		S3Prefix:           s3Prefix,
		S3AccessKeyID:      s3AccessKey,
		HasS3Secret:        len(ct) > 0,
		S3ForcePathStyle:   input.S3ForcePathStyle,
		UpdatedAt:          now,
	}
	return out, nil
}

func (s *SQLiteStore) GetUsageHotStats(ctx context.Context, cutoffBound string) (UsageHotStats, error) {
	var stats UsageHotStats
	var oldest sql.NullString
	if err := s.readDB.QueryRowContext(ctx, `SELECT COUNT(*), MIN(created_at) FROM usage_logs`).Scan(&stats.TotalRows, &oldest); err != nil {
		return stats, fmt.Errorf("query usage_logs stats: %w", err)
	}
	if oldest.Valid {
		stats.OldestCreatedAt = oldest.String
	}

	if cutoffBound != "" {
		if err := s.readDB.QueryRowContext(ctx, `SELECT COUNT(*) FROM usage_logs WHERE created_at < ?`, cutoffBound).Scan(&stats.EligibleRows); err != nil {
			return stats, fmt.Errorf("query eligible usage_logs: %w", err)
		}
	}

	var lastRun sql.NullString
	if err := s.readDB.QueryRowContext(ctx, `
		SELECT
			COALESCE(SUM(rows_archived), 0),
			COALESCE(SUM(raw_bytes), 0),
			COALESCE(SUM(compressed_bytes), 0),
			COUNT(*),
			MAX(finished_at)
		FROM archive_runs
		WHERE status IN ('completed', 'partial')
	`).Scan(&stats.TotalArchivedRows, &stats.TotalRawBytes, &stats.TotalCompressedBytes, &stats.TotalCompletedRuns, &lastRun); err != nil {
		return stats, fmt.Errorf("query archive_runs totals: %w", err)
	}
	if lastRun.Valid {
		stats.LastRunAt = lastRun.String
	}
	return stats, nil
}

func (s *SQLiteStore) GetOldestUsageLogCreatedAt(ctx context.Context, beforeBound string) (string, error) {
	var oldest sql.NullString
	err := s.readDB.QueryRowContext(ctx, `SELECT MIN(created_at) FROM usage_logs WHERE created_at < ?`, beforeBound).Scan(&oldest)
	if err != nil {
		return "", fmt.Errorf("query oldest archivable usage_log: %w", err)
	}
	if !oldest.Valid {
		return "", nil
	}
	return oldest.String, nil
}

func (s *SQLiteStore) FetchUsageLogsForArchiveBatch(ctx context.Context, afterID int64, startBound, endBound string, limit int) ([]UsageLogRow, error) {
	if limit <= 0 {
		limit = 2000
	}
	rows, err := s.readDB.QueryContext(ctx, `
		SELECT
			id, request_id, access_key_id, channel_id, credential_id, dialect_name,
			model_requested, model_actual,
			input_tokens, cache_read_tokens, cache_write_tokens, output_tokens, reasoning_tokens,
			is_estimated, cost_nano_usd, ttft_ms, total_ms, http_status, created_at
		FROM usage_logs
		WHERE id > ? AND created_at >= ? AND created_at < ?
		ORDER BY id ASC
		LIMIT ?
	`, afterID, startBound, endBound, limit)
	if err != nil {
		return nil, fmt.Errorf("fetch usage_logs archive batch: %w", err)
	}
	defer rows.Close()

	out := make([]UsageLogRow, 0, limit)
	for rows.Next() {
		var r UsageLogRow
		var est int
		if err := rows.Scan(
			&r.ID, &r.RequestID, &r.AccessKeyID, &r.ChannelID, &r.CredentialID, &r.DialectName,
			&r.ModelRequested, &r.ModelActual,
			&r.InputTokens, &r.CacheReadTokens, &r.CacheWriteTokens, &r.OutputTokens, &r.ReasoningTokens,
			&est, &r.CostNanoUSD, &r.TTFTMs, &r.TotalMs, &r.HTTPStatus, &r.CreatedAt,
		); err != nil {
			return nil, fmt.Errorf("scan usage_log archive row: %w", err)
		}
		r.IsEstimated = est != 0
		out = append(out, r)
	}
	return out, rows.Err()
}

func (s *SQLiteStore) DeleteUsageLogsBatch(ctx context.Context, maxID int64, startBound, endBound string, limit int) (int64, error) {
	if limit <= 0 {
		limit = 2000
	}
	res, err := s.writeDB.ExecContext(ctx, `
		DELETE FROM usage_logs
		WHERE id IN (
			SELECT id FROM usage_logs
			WHERE id <= ? AND created_at >= ? AND created_at < ?
			ORDER BY id ASC
			LIMIT ?
		)
	`, maxID, startBound, endBound, limit)
	if err != nil {
		return 0, fmt.Errorf("delete usage_logs batch: %w", err)
	}
	return res.RowsAffected()
}

func (s *SQLiteStore) IncrementalVacuumAndCheckpoint(ctx context.Context, pages int) error {
	if pages <= 0 {
		pages = 2000
	}
	if _, err := s.writeDB.ExecContext(ctx, fmt.Sprintf("PRAGMA incremental_vacuum(%d);", pages)); err != nil {
		return fmt.Errorf("pragma incremental_vacuum: %w", err)
	}
	if _, err := s.writeDB.ExecContext(ctx, "PRAGMA wal_checkpoint(PASSIVE);"); err != nil {
		return fmt.Errorf("pragma wal_checkpoint: %w", err)
	}
	return nil
}

func (s *SQLiteStore) CreateArchiveRun(ctx context.Context, run ArchiveRunRecord) (int64, error) {
	if run.StartedAt == "" {
		run.StartedAt = time.Now().UTC().Format(time.RFC3339)
	}
	res, err := s.writeDB.ExecContext(ctx, `
		INSERT INTO archive_runs (
			trigger_mode, scope, target_type, status, target_day,
			rows_archived, rows_deleted, files_archived, raw_bytes, compressed_bytes,
			sha256, artifact_path, error_message, started_at, finished_at, duration_ms
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
	`,
		run.TriggerMode, run.Scope, run.TargetType, run.Status, run.TargetDay,
		run.RowsArchived, run.RowsDeleted, run.FilesArchived, run.RawBytes, run.CompressedBytes,
		run.SHA256, run.ArtifactPath, run.ErrorMessage, run.StartedAt, run.FinishedAt, run.DurationMs,
	)
	if err != nil {
		return 0, fmt.Errorf("insert archive_run: %w", err)
	}
	return res.LastInsertId()
}

func (s *SQLiteStore) UpdateArchiveRun(ctx context.Context, run ArchiveRunRecord) error {
	_, err := s.writeDB.ExecContext(ctx, `
		UPDATE archive_runs SET
			status           = ?,
			target_day       = ?,
			rows_archived    = ?,
			rows_deleted     = ?,
			files_archived   = ?,
			raw_bytes        = ?,
			compressed_bytes = ?,
			sha256           = ?,
			artifact_path    = ?,
			error_message    = ?,
			finished_at      = ?,
			duration_ms      = ?
		WHERE id = ?
	`,
		run.Status, run.TargetDay,
		run.RowsArchived, run.RowsDeleted, run.FilesArchived, run.RawBytes, run.CompressedBytes,
		run.SHA256, run.ArtifactPath, run.ErrorMessage, run.FinishedAt, run.DurationMs, run.ID,
	)
	if err != nil {
		return fmt.Errorf("update archive_run %d: %w", run.ID, err)
	}
	return nil
}

func (s *SQLiteStore) ListArchiveRuns(ctx context.Context, limit int) ([]ArchiveRunRecord, error) {
	if limit <= 0 || limit > 200 {
		limit = 50
	}
	rows, err := s.readDB.QueryContext(ctx, `
		SELECT
			id, trigger_mode, scope, target_type, status, target_day,
			rows_archived, rows_deleted, files_archived, raw_bytes, compressed_bytes,
			sha256, artifact_path, error_message, started_at, finished_at, duration_ms
		FROM archive_runs
		ORDER BY id DESC
		LIMIT ?
	`, limit)
	if err != nil {
		return nil, fmt.Errorf("list archive_runs: %w", err)
	}
	defer rows.Close()

	out := make([]ArchiveRunRecord, 0, limit)
	for rows.Next() {
		var r ArchiveRunRecord
		if err := rows.Scan(
			&r.ID, &r.TriggerMode, &r.Scope, &r.TargetType, &r.Status, &r.TargetDay,
			&r.RowsArchived, &r.RowsDeleted, &r.FilesArchived, &r.RawBytes, &r.CompressedBytes,
			&r.SHA256, &r.ArtifactPath, &r.ErrorMessage, &r.StartedAt, &r.FinishedAt, &r.DurationMs,
		); err != nil {
			return nil, fmt.Errorf("scan archive_run: %w", err)
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

package store

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	"github.com/nosignal0k/nosignal-token-port/internal/security"
	"github.com/nosignal0k/nosignal-token-port/pkg/spi"
)

func TestPhase3ArchiveSettingsRunsAndMicroBatchDelete(t *testing.T) {
	ctx := context.Background()
	dbPath := filepath.Join(t.TempDir(), "phase3.db")
	st, err := OpenSQLite(dbPath)
	if err != nil {
		t.Fatalf("OpenSQLite: %v", err)
	}
	defer st.Close()

	keys, err := security.DeriveMasterKeys("0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef")
	if err != nil {
		t.Fatalf("DeriveMasterKeys: %v", err)
	}

	// Default archive settings.
	def, err := st.GetArchiveSettings(ctx, keys)
	if err != nil {
		t.Fatalf("GetArchiveSettings default: %v", err)
	}
	if def.Enabled || def.RetentionDays != 30 || def.ScheduleTime != "03:30" || def.TargetType != "local" {
		t.Fatalf("unexpected default archive settings: %+v", def)
	}

	// Update to S3 with encrypted secret, then update again leaving secret empty -> preserves secret.
	saved, err := st.UpdateArchiveSettings(ctx, UpdateArchiveSettingsInput{
		Enabled:            true,
		RetentionDays:      14,
		ScheduleTime:       "04:15",
		ArchiveLogsEnabled: true,
		TargetType:         "s3",
		LocalDir:           "./data/archive",
		S3Endpoint:         "https://r2.example.com/",
		S3Region:           "auto",
		S3Bucket:           "gateway-cold",
		S3Prefix:           "/prod/archive/",
		S3AccessKeyID:      "AKIAEXAMPLE",
		S3SecretAccessKey:  "super-secret-r2-key",
		S3ForcePathStyle:   true,
	}, keys)
	if err != nil {
		t.Fatalf("UpdateArchiveSettings: %v", err)
	}
	if !saved.HasS3Secret || saved.S3Endpoint != "https://r2.example.com" || saved.S3Prefix != "prod/archive" {
		t.Fatalf("unexpected saved archive settings: %+v", saved)
	}

	// Re-save without providing secret -> must retain existing encrypted secret.
	saved2, err := st.UpdateArchiveSettings(ctx, UpdateArchiveSettingsInput{
		Enabled:            true,
		RetentionDays:      7,
		ScheduleTime:       "02:00",
		ArchiveLogsEnabled: false,
		TargetType:         "s3",
		S3Endpoint:         "https://r2.example.com",
		S3Region:           "auto",
		S3Bucket:           "gateway-cold",
		S3Prefix:           "prod/archive",
		S3AccessKeyID:      "AKIAEXAMPLE",
		S3SecretAccessKey:  "",
		S3ForcePathStyle:   true,
	}, keys)
	if err != nil {
		t.Fatalf("UpdateArchiveSettings preserve secret: %v", err)
	}
	if !saved2.HasS3Secret || saved2.RetentionDays != 7 {
		t.Fatalf("expected secret preserved: %+v", saved2)
	}
	loaded, err := st.GetArchiveSettings(ctx, keys)
	if err != nil || loaded.S3SecretAccessKey != "super-secret-r2-key" {
		t.Fatalf("expected decrypted secret preserved, got err=%v secret=%q", err, loaded.S3SecretAccessKey)
	}

	// Seed channel + access key + usage logs across 2 days to verify cursor fetch, micro-batch delete, and vacuum.
	ch, err := st.CreateChannel(ctx, CreateChannelInput{
		ID:      "ch-1",
		Name:    "oai",
		Dialect: "openai",
		BaseURL: "https://api.openai.com",
		Models:  []string{"gpt-4o"},
		Credentials: []CredentialInput{{
			ID:     "cred-1",
			Name:   "k1",
			APIKey: "sk-test-1234",
		}},
	}, keys)
	if err != nil {
		t.Fatalf("CreateChannel: %v", err)
	}
	ak, _, err := st.CreateAccessKey(ctx, CreateAccessKeyInput{Name: "alice"}, keys)
	if err != nil {
		t.Fatalf("CreateAccessKey: %v", err)
	}

	loc := time.UTC
	oldT1 := time.Date(2026, 10, 1, 0, 0, 0, 0, time.UTC)
	oldT2 := time.Date(2026, 10, 1, 0, 0, 0, 500_000_000, time.UTC) // fractional seconds edge case!
	oldT3 := time.Date(2026, 10, 1, 23, 59, 59, 999_000_000, time.UTC)
	recentT := time.Date(2026, 12, 16, 12, 0, 0, 0, time.UTC)

	batch := []spi.UsageRecord{
		{RequestID: "r1", AccessKeyID: ak.ID, ChannelID: ch.ID, CredentialID: "cred-1", DialectName: "openai", ModelRequested: "gpt-4o", ModelActual: "gpt-4o", Usage: spi.TokenUsage{InputTokens: 100, OutputTokens: 20}, CostNanoUSD: 500, HTTPStatus: 200, CreatedAt: oldT1},
		{RequestID: "r2", AccessKeyID: ak.ID, ChannelID: ch.ID, CredentialID: "cred-1", DialectName: "openai", ModelRequested: "gpt-4o", ModelActual: "gpt-4o", Usage: spi.TokenUsage{InputTokens: 100, OutputTokens: 20}, CostNanoUSD: 500, HTTPStatus: 200, CreatedAt: oldT2},
		{RequestID: "r3", AccessKeyID: ak.ID, ChannelID: ch.ID, CredentialID: "cred-1", DialectName: "openai", ModelRequested: "gpt-4o", ModelActual: "gpt-4o", Usage: spi.TokenUsage{InputTokens: 100, OutputTokens: 20}, CostNanoUSD: 500, HTTPStatus: 200, CreatedAt: oldT3},
		{RequestID: "r4", AccessKeyID: ak.ID, ChannelID: ch.ID, CredentialID: "cred-1", DialectName: "openai", ModelRequested: "gpt-4o", ModelActual: "gpt-4o", Usage: spi.TokenUsage{InputTokens: 100, OutputTokens: 20}, CostNanoUSD: 500, HTTPStatus: 200, CreatedAt: recentT},
	}
	if err := st.WriteUsageBatch(ctx, batch, loc); err != nil {
		t.Fatalf("WriteUsageBatch: %v", err)
	}

	startBound := "2026-10-01T00:00:00"
	endBound := "2026-10-02T00:00:00"
	fetched, err := st.FetchUsageLogsForArchiveBatch(ctx, 0, startBound, endBound, 10)
	if err != nil {
		t.Fatalf("FetchUsageLogsForArchiveBatch: %v", err)
	}
	if len(fetched) != 3 {
		t.Fatalf("expected 3 rows including zero-frac and fractional second timestamps, got %d", len(fetched))
	}
	maxID := fetched[len(fetched)-1].ID

	// Delete in micro-batches of 2.
	del1, err := st.DeleteUsageLogsBatch(ctx, maxID, startBound, endBound, 2)
	if err != nil || del1 != 2 {
		t.Fatalf("first micro-batch delete: got %d err=%v", del1, err)
	}
	del2, err := st.DeleteUsageLogsBatch(ctx, maxID, startBound, endBound, 2)
	if err != nil || del2 != 1 {
		t.Fatalf("second micro-batch delete: got %d err=%v", del2, err)
	}
	if err := st.IncrementalVacuumAndCheckpoint(ctx, 100); err != nil {
		t.Fatalf("IncrementalVacuumAndCheckpoint: %v", err)
	}

	// Recent row remains; daily_usage_rollups for 2026-10-01 MUST remain intact!
	hot, err := st.GetUsageHotStats(ctx, endBound)
	if err != nil {
		t.Fatalf("GetUsageHotStats: %v", err)
	}
	if hot.TotalRows != 1 || hot.EligibleRows != 0 {
		t.Fatalf("expected 1 hot row and 0 eligible rows left, got %+v", hot)
	}
	summary, err := st.GetUsageSummary(ctx, UsageSummaryFilter{From: "2026-10-01", To: "2026-10-01"})
	if err != nil || len(summary) != 1 || summary[0].TotalRequests != 3 {
		t.Fatalf("daily_usage_rollups must remain intact after purge, got len=%d summary=%+v err=%v", len(summary), summary, err)
	}

	// Archive run audit CRUD.
	runID, err := st.CreateArchiveRun(ctx, ArchiveRunRecord{
		TriggerMode: "manual",
		Scope:       "usage_logs",
		TargetType:  "local",
		Status:      "running",
		TargetDay:   "2026-10-01",
	})
	if err != nil || runID <= 0 {
		t.Fatalf("CreateArchiveRun: id=%d err=%v", runID, err)
	}
	if err := st.UpdateArchiveRun(ctx, ArchiveRunRecord{
		ID:              runID,
		Status:          "completed",
		TargetDay:       "2026-10-01",
		RowsArchived:    3,
		RowsDeleted:     3,
		FilesArchived:   1,
		RawBytes:        600,
		CompressedBytes: 120,
		SHA256:          "deadbeef",
		ArtifactPath:    "usage/2026-10/usage_logs_2026-10-01.jsonl.zst",
		FinishedAt:      time.Now().UTC().Format(time.RFC3339),
		DurationMs:      42,
	}); err != nil {
		t.Fatalf("UpdateArchiveRun: %v", err)
	}
	runs, err := st.ListArchiveRuns(ctx, 10)
	if err != nil || len(runs) != 1 || runs[0].Status != "completed" || runs[0].RowsDeleted != 3 {
		t.Fatalf("ListArchiveRuns unexpected: %+v err=%v", runs, err)
	}
}

func TestPhase3AlertChannelsEncryptedCRUDAndDeliveryPruning(t *testing.T) {
	ctx := context.Background()
	st, err := OpenSQLite(filepath.Join(t.TempDir(), "alerts.db"))
	if err != nil {
		t.Fatalf("OpenSQLite: %v", err)
	}
	defer st.Close()

	keys, err := security.DeriveMasterKeys("fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210")
	if err != nil {
		t.Fatalf("DeriveMasterKeys: %v", err)
	}

	tg, err := st.CreateAlertChannel(ctx, CreateAlertChannelInput{
		Name:        "Ops Telegram",
		Type:        AlertChannelTypeTelegram,
		Events:      []string{"cred_quarantined", "budget_exceeded"},
		CooldownSec: 600,
		Config: AlertChannelSecretConfig{
			BotToken: "123456:ABC-DEF-secret-token",
			ChatID:   "-1001987654321",
		},
	}, keys)
	if err != nil {
		t.Fatalf("CreateAlertChannel telegram: %v", err)
	}
	if tg.ConfigSummary == "" || !tg.HasSecret || tg.CooldownSec != 600 {
		t.Fatalf("unexpected telegram record: %+v", tg)
	}

	wh, err := st.CreateAlertChannel(ctx, CreateAlertChannelInput{
		Name:   "Ops Webhook",
		Type:   AlertChannelTypeWebhook,
		Events: []string{"channel_open", "archive_failed"},
		Config: AlertChannelSecretConfig{
			URL:           "https://hooks.internal.example.com/secret/token123",
			SigningSecret: "whsec-abc123",
			Headers:       map[string]string{"X-Env": "prod"},
		},
	}, keys)
	if err != nil {
		t.Fatalf("CreateAlertChannel webhook: %v", err)
	}
	if wh.ConfigSummary != "https://hooks.internal.example.com/***" {
		t.Fatalf("webhook summary should mask path/token, got %q", wh.ConfigSummary)
	}

	// Update telegram channel without passing bot_token -> must preserve existing bot_token.
	disabled := false
	updated, err := st.UpdateAlertChannel(ctx, tg.ID, UpdateAlertChannelInput{
		Name:        "Ops Telegram Renamed",
		Enabled:     &disabled,
		CooldownSec: 1200,
	}, keys)
	if err != nil {
		t.Fatalf("UpdateAlertChannel: %v", err)
	}
	if updated.Enabled || updated.CooldownSec != 1200 {
		t.Fatalf("unexpected updated telegram: %+v", updated)
	}
	loaded, err := st.GetAlertChannelWithSecret(ctx, tg.ID, keys)
	if err != nil || loaded.Config.BotToken != "123456:ABC-DEF-secret-token" {
		t.Fatalf("expected bot_token preserved, got err=%v token=%q", err, loaded.Config.BotToken)
	}

	list, err := st.ListAlertChannels(ctx)
	if err != nil || len(list) != 2 {
		t.Fatalf("ListAlertChannels expected 2, got %d err=%v", len(list), err)
	}

	if err := st.InsertAlertDelivery(ctx, AlertDeliveryRecord{
		ChannelID:   wh.ID,
		ChannelName: wh.Name,
		ChannelType: wh.Type,
		EventType:   "channel_open",
		Severity:    "critical",
		DedupKey:    "channel_open:ch-1",
		Title:       "Channel Breaker Opened",
		Status:      "sent",
		HTTPStatus:  200,
	}); err != nil {
		t.Fatalf("InsertAlertDelivery: %v", err)
	}
	deliveries, err := st.ListAlertDeliveries(ctx, AlertDeliveryFilter{ChannelID: wh.ID, Limit: 10})
	if err != nil || len(deliveries) != 1 || deliveries[0].HTTPStatus != 200 {
		t.Fatalf("ListAlertDeliveries unexpected: %+v err=%v", deliveries, err)
	}

	if err := st.DeleteAlertChannel(ctx, tg.ID); err != nil {
		t.Fatalf("DeleteAlertChannel: %v", err)
	}
}

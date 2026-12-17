package store

import (
	"context"
	"errors"
	"time"

	"github.com/nosignal0k/nosignal-token-port/internal/config"
	"github.com/nosignal0k/nosignal-token-port/internal/security"
	"github.com/nosignal0k/nosignal-token-port/pkg/quotamath"
	"github.com/nosignal0k/nosignal-token-port/pkg/spi"
)

var (
	ErrNotFound = errors.New("record not found")
	ErrConflict = errors.New("record already exists")
)

const (
	SettingGlobalDailyBudgetNano = "global_daily_budget_nano"
	SettingGatewayPublicBaseURL  = "gateway_public_base_url"
)

// SystemSettings holds dynamic global settings persisted in SQLite system_settings.
type SystemSettings struct {
	GlobalDailyBudgetNano int64  `json:"global_daily_budget_nano"`
	GatewayPublicBaseURL  string `json:"gateway_public_base_url"`
}

// CredentialSecretRecord is used internally when hydrating the runtime snapshot from SQLite.
type CredentialSecretRecord struct {
	ID             string
	ChannelID      string
	Name           string
	AuthType       string
	AuthHeader     string
	APIKey         string
	ProxyURL       string
	Priority       int
	MaxConcurrency int
	HealthState    string
	CooldownUntil  *time.Time
	Enabled        bool
	UpdatedAt      string
}

// ChannelWithSecrets is loaded from SQLite to construct the immutable runtime snapshot.
type ChannelWithSecrets struct {
	ID           string
	Name         string
	Dialect      string
	BaseURL      string
	Models       []string
	ModelMapping map[string]string
	Priority     int
	Weight       int
	Enabled      bool
	UpdatedAt    string
	Credentials  []CredentialSecretRecord
}

// AccessKeyWithHMAC is loaded from SQLite to construct the immutable runtime snapshot.
type AccessKeyWithHMAC struct {
	ID                string
	Name              string
	OwnerLabel        string
	KeyPrefix         string
	KeyHMAC           string
	AllowedModels     []string
	MaxConcurrency    int
	DailyBudgetNano   int64
	MonthlyBudgetNano int64
	BudgetAction      string
	Enabled           bool
	UpdatedAt         string
}

// BusinessState is the complete SQLite source-of-truth bundle loaded into RuntimeSnapshot.
type BusinessState struct {
	Channels    []ChannelWithSecrets
	AccessKeys  []AccessKeyWithHMAC
	ModelPrices map[string]quotamath.ModelPriceNano
	Settings    SystemSettings
}

// CredentialRecord is the safe API/UI view of a credential (never includes plaintext API key).
type CredentialRecord struct {
	ID             string `json:"id"`
	ChannelID      string `json:"channel_id"`
	Name           string `json:"name"`
	AuthType       string `json:"auth_type"`
	AuthHeader     string `json:"auth_header,omitempty"`
	KeyMasked      string `json:"key_masked"`
	ProxyURL       string `json:"proxy_url,omitempty"`
	Priority       int    `json:"priority"`
	MaxConcurrency int    `json:"max_concurrency"`
	HealthState    string `json:"health_state"`
	Enabled        bool   `json:"enabled"`
	UpdatedAt      string `json:"updated_at"`
}

// ChannelRecord is the safe API/UI view of a channel and its credentials.
type ChannelRecord struct {
	ID           string             `json:"id"`
	Name         string             `json:"name"`
	Dialect      string             `json:"dialect"`
	BaseURL      string             `json:"base_url"`
	Models       []string           `json:"models"`
	ModelMapping map[string]string  `json:"model_mapping"`
	Priority     int                `json:"priority"`
	Weight       int                `json:"weight"`
	Enabled      bool               `json:"enabled"`
	UpdatedAt    string             `json:"updated_at"`
	Credentials  []CredentialRecord `json:"credentials"`
}

// CredentialInput carries fields for creating a new credential.
type CredentialInput struct {
	ID             string `json:"id"`
	Name           string `json:"name"`
	AuthType       string `json:"auth_type"`
	AuthHeader     string `json:"auth_header"`
	APIKey         string `json:"api_key"`
	ProxyURL       string `json:"proxy_url"`
	Priority       int    `json:"priority"`
	MaxConcurrency int    `json:"max_concurrency"`
	Enabled        *bool  `json:"enabled"`
}

// UpdateCredentialInput carries editable fields for an existing credential.
// Leaving APIKey empty preserves the existing encrypted secret in SQLite.
type UpdateCredentialInput struct {
	Name           string `json:"name"`
	AuthType       string `json:"auth_type"`
	AuthHeader     string `json:"auth_header"`
	APIKey         string `json:"api_key"`
	ProxyURL       string `json:"proxy_url"`
	Priority       int    `json:"priority"`
	MaxConcurrency int    `json:"max_concurrency"`
	Enabled        *bool  `json:"enabled"`
}

// CreateChannelInput carries fields for creating a channel and optional initial credentials.
type CreateChannelInput struct {
	ID           string            `json:"id"`
	Name         string            `json:"name"`
	Dialect      string            `json:"dialect"`
	BaseURL      string            `json:"base_url"`
	Models       []string          `json:"models"`
	ModelMapping map[string]string `json:"model_mapping"`
	Priority     int               `json:"priority"`
	Weight       int               `json:"weight"`
	Enabled      *bool             `json:"enabled"`
	Credentials  []CredentialInput `json:"credentials"`
}

// UpdateChannelInput carries editable fields for an existing channel.
type UpdateChannelInput struct {
	Name         string            `json:"name"`
	Dialect      string            `json:"dialect"`
	BaseURL      string            `json:"base_url"`
	Models       []string          `json:"models"`
	ModelMapping map[string]string `json:"model_mapping"`
	Priority     int               `json:"priority"`
	Weight       int               `json:"weight"`
	Enabled      *bool             `json:"enabled"`
}

// CreateAccessKeyInput carries fields for issuing a new compliant Access Key.
type CreateAccessKeyInput struct {
	ID                string   `json:"id"`
	Name              string   `json:"name"`
	OwnerLabel        string   `json:"owner_label"`
	AllowedModels     []string `json:"allowed_models"`
	MaxConcurrency    int      `json:"max_concurrency"`
	DailyBudgetNano   int64    `json:"daily_budget_nano"`
	MonthlyBudgetNano int64    `json:"monthly_budget_nano"`
	BudgetAction      string   `json:"budget_action"`
	Enabled           *bool    `json:"enabled"`
}

// UpdateAccessKeyInput carries editable fields for an existing Access Key.
type UpdateAccessKeyInput struct {
	Name              string   `json:"name"`
	OwnerLabel        string   `json:"owner_label"`
	AllowedModels     []string `json:"allowed_models"`
	MaxConcurrency    int      `json:"max_concurrency"`
	DailyBudgetNano   int64    `json:"daily_budget_nano"`
	MonthlyBudgetNano int64    `json:"monthly_budget_nano"`
	BudgetAction      string   `json:"budget_action"`
	Enabled           *bool    `json:"enabled"`
}

// ModelPriceRecord represents a manually configured 5-dimension model unit price.
type ModelPriceRecord struct {
	ModelID              string `json:"model_id"`
	InputNanoPer1M       int64  `json:"input_nano_per_1m"`
	CacheReadNanoPer1M   int64  `json:"cache_read_nano_per_1m"`
	CacheWriteNanoPer1M  int64  `json:"cache_write_nano_per_1m"`
	OutputNanoPer1M      int64  `json:"output_nano_per_1m"`
	ReasoningNanoPer1M   int64  `json:"reasoning_nano_per_1m"`
	Source               string `json:"source"`
	UpdatedAt            string `json:"updated_at"`
}

// UsageSummaryFilter scopes rollup queries on daily_usage_rollups.
type UsageSummaryFilter struct {
	From        string // YYYY-MM-DD (inclusive)
	To          string // YYYY-MM-DD (inclusive)
	AccessKeyID string
	Model       string
}

// UsageSummaryRow represents one aggregated daily_usage_rollups row.
type UsageSummaryRow struct {
	Day                    string `json:"day"`
	AccessKeyID            string `json:"access_key_id"`
	AccessKeyName          string `json:"access_key_name"`
	OwnerLabel             string `json:"owner_label"`
	ModelActual            string `json:"model_actual"`
	TotalRequests          int64  `json:"total_requests"`
	TotalInputTokens       int64  `json:"total_input_tokens"`
	TotalCacheReadTokens   int64  `json:"total_cache_read_tokens"`
	TotalCacheWriteTokens  int64  `json:"total_cache_write_tokens"`
	TotalOutputTokens      int64  `json:"total_output_tokens"`
	TotalReasoningTokens   int64  `json:"total_reasoning_tokens"`
	TotalCostNanoUSD       int64  `json:"total_cost_nano_usd"`
	CacheSavedNanoUSD      int64  `json:"cache_saved_nano_usd"`
}

// UsageLogFilter scopes paginated queries on usage_logs.
type UsageLogFilter struct {
	Limit       int
	Offset      int
	AccessKeyID string
	ChannelID   string
	Model       string
	Status      int
}

// UsageLogRow represents a single row from usage_logs.
type UsageLogRow struct {
	ID               int64  `json:"id"`
	RequestID        string `json:"request_id"`
	AccessKeyID      string `json:"access_key_id"`
	AccessKeyName    string `json:"access_key_name,omitempty"`
	OwnerLabel       string `json:"owner_label,omitempty"`
	ChannelID        string `json:"channel_id"`
	CredentialID     string `json:"credential_id"`
	DialectName      string `json:"dialect_name"`
	ModelRequested   string `json:"model_requested"`
	ModelActual      string `json:"model_actual"`
	InputTokens      int64  `json:"input_tokens"`
	CacheReadTokens  int64  `json:"cache_read_tokens"`
	CacheWriteTokens int64  `json:"cache_write_tokens"`
	OutputTokens     int64  `json:"output_tokens"`
	ReasoningTokens  int64  `json:"reasoning_tokens"`
	IsEstimated      bool   `json:"is_estimated"`
	CostNanoUSD      int64  `json:"cost_nano_usd"`
	TTFTMs           int64  `json:"ttft_ms"`
	TotalMs          int64  `json:"total_ms"`
	HTTPStatus       int    `json:"http_status"`
	CreatedAt        string `json:"created_at"`
}

// AccessKeyRecord represents stored metadata for an Access Key (no raw key).
type AccessKeyRecord struct {
	ID                string   `json:"id"`
	Name              string   `json:"name"`
	OwnerLabel        string   `json:"owner_label"`
	KeyPrefix         string   `json:"key_prefix"`
	AllowedModels     []string `json:"allowed_models"`
	MaxConcurrency    int      `json:"max_concurrency"`
	DailyBudgetNano   int64    `json:"daily_budget_nano"`
	MonthlyBudgetNano int64    `json:"monthly_budget_nano"`
	BudgetAction      string   `json:"budget_action"`
	Enabled           bool     `json:"enabled"`
	UpdatedAt         string   `json:"updated_at"`
}

// KeyUsageTotals aggregates tokens, requests, and spend for an access key over a time window.
type KeyUsageTotals struct {
	Requests         int64 `json:"requests"`
	InputTokens      int64 `json:"input_tokens"`
	CacheReadTokens  int64 `json:"cache_read_tokens"`
	CacheWriteTokens int64 `json:"cache_write_tokens"`
	OutputTokens     int64 `json:"output_tokens"`
	ReasoningTokens  int64 `json:"reasoning_tokens"`
	CostNanoUSD      int64 `json:"cost_nano_usd"`
}

// ArchiveSettings is the safe API/UI view of cold archiving settings (never exposes S3 secret).
type ArchiveSettings struct {
	Enabled            bool   `json:"enabled"`
	RetentionDays      int    `json:"retention_days"`
	ScheduleTime       string `json:"schedule_time"`
	ArchiveLogsEnabled bool   `json:"archive_logs_enabled"`
	TargetType         string `json:"target_type"`
	LocalDir           string `json:"local_dir"`
	S3Endpoint         string `json:"s3_endpoint"`
	S3Region           string `json:"s3_region"`
	S3Bucket           string `json:"s3_bucket"`
	S3Prefix           string `json:"s3_prefix"`
	S3AccessKeyID      string `json:"s3_access_key_id"`
	HasS3Secret        bool   `json:"has_s3_secret"`
	S3ForcePathStyle   bool   `json:"s3_force_path_style"`
	UpdatedAt          string `json:"updated_at"`
}

// ArchiveSettingsWithSecret includes decrypted S3 secret for runtime archiver execution.
type ArchiveSettingsWithSecret struct {
	ArchiveSettings
	S3SecretAccessKey string
}

// UpdateArchiveSettingsInput carries editable cold archive settings.
// Leaving S3SecretAccessKey empty preserves any existing encrypted secret in SQLite.
type UpdateArchiveSettingsInput struct {
	Enabled            bool   `json:"enabled"`
	RetentionDays      int    `json:"retention_days"`
	ScheduleTime       string `json:"schedule_time"`
	ArchiveLogsEnabled bool   `json:"archive_logs_enabled"`
	TargetType         string `json:"target_type"`
	LocalDir           string `json:"local_dir"`
	S3Endpoint         string `json:"s3_endpoint"`
	S3Region           string `json:"s3_region"`
	S3Bucket           string `json:"s3_bucket"`
	S3Prefix           string `json:"s3_prefix"`
	S3AccessKeyID      string `json:"s3_access_key_id"`
	S3SecretAccessKey  string `json:"s3_secret_access_key"`
	ClearS3Secret      bool   `json:"clear_s3_secret"`
	S3ForcePathStyle   bool   `json:"s3_force_path_style"`
}

// ArchiveRunRecord records one cold archive execution and its verification digest.
type ArchiveRunRecord struct {
	ID              int64  `json:"id"`
	TriggerMode     string `json:"trigger_mode"`
	Scope           string `json:"scope"`
	TargetType      string `json:"target_type"`
	Status          string `json:"status"`
	TargetDay       string `json:"target_day"`
	RowsArchived    int64  `json:"rows_archived"`
	RowsDeleted     int64  `json:"rows_deleted"`
	FilesArchived   int64  `json:"files_archived"`
	RawBytes        int64  `json:"raw_bytes"`
	CompressedBytes int64  `json:"compressed_bytes"`
	SHA256          string `json:"sha256"`
	ArtifactPath    string `json:"artifact_path"`
	ErrorMessage    string `json:"error_message,omitempty"`
	StartedAt       string `json:"started_at"`
	FinishedAt      string `json:"finished_at,omitempty"`
	DurationMs      int64  `json:"duration_ms"`
}

// UsageHotStats summarizes hot usage_logs table state and cumulative archive totals.
type UsageHotStats struct {
	TotalRows            int64  `json:"total_rows"`
	EligibleRows         int64  `json:"eligible_rows"`
	OldestCreatedAt      string `json:"oldest_created_at,omitempty"`
	TotalArchivedRows    int64  `json:"total_archived_rows"`
	TotalRawBytes        int64  `json:"total_raw_bytes"`
	TotalCompressedBytes int64  `json:"total_compressed_bytes"`
	TotalCompletedRuns   int64  `json:"total_completed_runs"`
	LastRunAt            string `json:"last_run_at,omitempty"`
}

// AlertChannelSecretConfig is the sensitive configuration encrypted as JSON inside alert_channels.
type AlertChannelSecretConfig struct {
	// Telegram fields.
	BotToken   string `json:"bot_token,omitempty"`
	ChatID     string `json:"chat_id,omitempty"`
	APIBaseURL string `json:"api_base_url,omitempty"`
	// Generic Webhook fields.
	URL           string            `json:"url,omitempty"`
	SigningSecret string            `json:"signing_secret,omitempty"`
	Headers       map[string]string `json:"headers,omitempty"`
	// Shared optional proxy.
	ProxyURL string `json:"proxy_url,omitempty"`
}

// AlertChannelRecord is the safe API/UI view of an alert channel (never exposes secrets).
type AlertChannelRecord struct {
	ID            string   `json:"id"`
	Name          string   `json:"name"`
	Type          string   `json:"type"`
	Enabled       bool     `json:"enabled"`
	Events        []string `json:"events"`
	CooldownSec   int      `json:"cooldown_sec"`
	ConfigSummary string   `json:"config_summary"`
	HasSecret     bool     `json:"has_secret"`
	UpdatedAt     string   `json:"updated_at"`
}

// AlertChannelWithSecret carries decrypted channel configuration for runtime alert dispatch.
type AlertChannelWithSecret struct {
	AlertChannelRecord
	Config AlertChannelSecretConfig
}

// CreateAlertChannelInput carries fields for creating an alert channel.
type CreateAlertChannelInput struct {
	ID          string                   `json:"id"`
	Name        string                   `json:"name"`
	Type        string                   `json:"type"`
	Enabled     *bool                    `json:"enabled"`
	Events      []string                 `json:"events"`
	CooldownSec int                      `json:"cooldown_sec"`
	Config      AlertChannelSecretConfig `json:"config"`
}

// UpdateAlertChannelInput carries editable fields for an existing alert channel.
// Empty sensitive fields inside Config preserve the stored encrypted values.
type UpdateAlertChannelInput struct {
	Name        string                   `json:"name"`
	Enabled     *bool                    `json:"enabled"`
	Events      []string                 `json:"events"`
	CooldownSec int                      `json:"cooldown_sec"`
	Config      AlertChannelSecretConfig `json:"config"`
}

// AlertDeliveryRecord records one outbound alert delivery attempt.
type AlertDeliveryRecord struct {
	ID           int64  `json:"id"`
	ChannelID    string `json:"channel_id"`
	ChannelName  string `json:"channel_name"`
	ChannelType  string `json:"channel_type"`
	EventType    string `json:"event_type"`
	Severity     string `json:"severity"`
	DedupKey     string `json:"dedup_key"`
	Title        string `json:"title"`
	Status       string `json:"status"`
	HTTPStatus   int    `json:"http_status"`
	ErrorMessage string `json:"error_message,omitempty"`
	IsTest       bool   `json:"is_test"`
	CreatedAt    string `json:"created_at"`
}

// AlertDeliveryFilter filters queries against alert_deliveries.
type AlertDeliveryFilter struct {
	Limit     int
	ChannelID string
	Status    string
}

// Store is the thin persistence abstraction (pure-Go SQLite WAL is the sole business source of truth).
type Store interface {
	Close() error
	Ping(ctx context.Context) error

	// Cold-start seeding (only runs once when DB has zero channels and zero access keys).
	SeedIfEmpty(ctx context.Context, cfg *config.Config, keys *security.MasterKeys) (seeded bool, err error)

	// Full business state hydration for building RuntimeSnapshot.
	LoadBusinessState(ctx context.Context, keys *security.MasterKeys) (*BusinessState, error)

	// Channels & Credentials CRUD.
	ListChannels(ctx context.Context, keys *security.MasterKeys) ([]ChannelRecord, error)
	CreateChannel(ctx context.Context, input CreateChannelInput, keys *security.MasterKeys) (*ChannelRecord, error)
	UpdateChannel(ctx context.Context, id string, input UpdateChannelInput) (*ChannelRecord, error)
	SoftDeleteChannel(ctx context.Context, id string) error

	CreateCredential(ctx context.Context, channelID string, input CredentialInput, keys *security.MasterKeys) (*CredentialRecord, error)
	UpdateCredential(ctx context.Context, id string, input UpdateCredentialInput, keys *security.MasterKeys) (rec *CredentialRecord, keyRotated bool, err error)
	SoftDeleteCredential(ctx context.Context, id string) error

	// Access Keys CRUD.
	ListAccessKeys(ctx context.Context) ([]AccessKeyRecord, error)
	CreateAccessKey(ctx context.Context, input CreateAccessKeyInput, keys *security.MasterKeys) (rec *AccessKeyRecord, rawKey string, err error)
	UpdateAccessKey(ctx context.Context, id string, input UpdateAccessKeyInput) (*AccessKeyRecord, error)
	SoftDeleteAccessKey(ctx context.Context, id string) error

	// Model Prices CRUD & unpriced detection.
	ListModelPrices(ctx context.Context) ([]ModelPriceRecord, error)
	UpsertModelPrice(ctx context.Context, price ModelPriceRecord) (*ModelPriceRecord, error)
	DeleteModelPrice(ctx context.Context, modelID string) error
	ListUnpricedModels(ctx context.Context, sinceDay string) ([]string, error)

	// Dynamic System Settings.
	GetSystemSettings(ctx context.Context) (SystemSettings, error)
	UpdateSystemSettings(ctx context.Context, settings SystemSettings) error

	// Usage & Health persistence and queries.
	WriteUsageBatch(ctx context.Context, records []spi.UsageRecord, loc *time.Location) error
	GetUsageSummary(ctx context.Context, filter UsageSummaryFilter) ([]UsageSummaryRow, error)
	ListUsageLogs(ctx context.Context, filter UsageLogFilter) ([]UsageLogRow, error)
	GetAccessKeyStats(ctx context.Context, today string, monthPrefix string) (todayStats map[string]KeyUsageTotals, monthStats map[string]KeyUsageTotals, err error)
	GetBudgetHydration(ctx context.Context, today string, monthPrefix string) (globalTodayNano int64, keyTodayNano map[string]int64, keyMonthNano map[string]int64, err error)
	UpdateCredentialHealth(ctx context.Context, credID, healthState string, cooldownUntil *time.Time) error

	// Phase 3: Cold archive settings, export/purge, vacuum, and run audit log.
	GetArchiveSettings(ctx context.Context, keys *security.MasterKeys) (*ArchiveSettingsWithSecret, error)
	UpdateArchiveSettings(ctx context.Context, input UpdateArchiveSettingsInput, keys *security.MasterKeys) (*ArchiveSettings, error)
	GetUsageHotStats(ctx context.Context, cutoffBound string) (UsageHotStats, error)
	GetOldestUsageLogCreatedAt(ctx context.Context, beforeBound string) (string, error)
	FetchUsageLogsForArchiveBatch(ctx context.Context, afterID int64, startBound, endBound string, limit int) ([]UsageLogRow, error)
	DeleteUsageLogsBatch(ctx context.Context, maxID int64, startBound, endBound string, limit int) (int64, error)
	IncrementalVacuumAndCheckpoint(ctx context.Context, pages int) error
	CreateArchiveRun(ctx context.Context, run ArchiveRunRecord) (int64, error)
	UpdateArchiveRun(ctx context.Context, run ArchiveRunRecord) error
	ListArchiveRuns(ctx context.Context, limit int) ([]ArchiveRunRecord, error)

	// Phase 3: Proactive alert channels & delivery history.
	ListAlertChannels(ctx context.Context) ([]AlertChannelRecord, error)
	LoadAlertChannelsWithSecrets(ctx context.Context, keys *security.MasterKeys) ([]AlertChannelWithSecret, error)
	GetAlertChannelWithSecret(ctx context.Context, id string, keys *security.MasterKeys) (*AlertChannelWithSecret, error)
	CreateAlertChannel(ctx context.Context, input CreateAlertChannelInput, keys *security.MasterKeys) (*AlertChannelRecord, error)
	UpdateAlertChannel(ctx context.Context, id string, input UpdateAlertChannelInput, keys *security.MasterKeys) (*AlertChannelRecord, error)
	DeleteAlertChannel(ctx context.Context, id string) error
	InsertAlertDelivery(ctx context.Context, rec AlertDeliveryRecord) error
	ListAlertDeliveries(ctx context.Context, filter AlertDeliveryFilter) ([]AlertDeliveryRecord, error)
}

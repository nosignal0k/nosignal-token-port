package store

import (
	"context"
	"time"

	"github.com/nosignal0k/nosignal-token-port/internal/config"
	"github.com/nosignal0k/nosignal-token-port/internal/security"
	"github.com/nosignal0k/nosignal-token-port/pkg/spi"
)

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
	ID             string `json:"id"`
	Name           string `json:"name"`
	OwnerLabel     string `json:"owner_label"`
	KeyPrefix      string `json:"key_prefix"`
	MaxConcurrency int    `json:"max_concurrency"`
	Enabled        bool   `json:"enabled"`
	UpdatedAt      string `json:"updated_at"`
}

// KeyUsageTotals aggregates tokens and requests for an access key over a time window.
type KeyUsageTotals struct {
	Requests         int64 `json:"requests"`
	InputTokens      int64 `json:"input_tokens"`
	CacheReadTokens  int64 `json:"cache_read_tokens"`
	CacheWriteTokens int64 `json:"cache_write_tokens"`
	OutputTokens     int64 `json:"output_tokens"`
	ReasoningTokens  int64 `json:"reasoning_tokens"`
}

// Store is the thin persistence abstraction (MVP uses pure-Go SQLite WAL; future phases may add Postgres).
type Store interface {
	Close() error
	Ping(ctx context.Context) error
	SyncConfig(ctx context.Context, cfg *config.Config, keys *security.MasterKeys) (rotatedCredIDs []string, err error)
	WriteUsageBatch(ctx context.Context, records []spi.UsageRecord, loc *time.Location) error
	GetUsageSummary(ctx context.Context, filter UsageSummaryFilter) ([]UsageSummaryRow, error)
	ListUsageLogs(ctx context.Context, filter UsageLogFilter) ([]UsageLogRow, error)
	ListAccessKeys(ctx context.Context) ([]AccessKeyRecord, error)
	GetAccessKeyStats(ctx context.Context, today string, monthPrefix string) (todayStats map[string]KeyUsageTotals, monthStats map[string]KeyUsageTotals, err error)
	UpdateCredentialHealth(ctx context.Context, credID, healthState string, cooldownUntil *time.Time) error
}

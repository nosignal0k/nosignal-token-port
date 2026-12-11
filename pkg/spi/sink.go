package spi

import (
	"context"
	"time"
)

// UsageRecord is the standardized usage event emitted asynchronously after completion.
type UsageRecord struct {
	RequestID      string     `json:"request_id"`
	AccessKeyID    string     `json:"access_key_id"`
	ChannelID      string     `json:"channel_id"`
	CredentialID   string     `json:"credential_id"`
	DialectName    string     `json:"dialect_name"`
	ModelRequested string     `json:"model_requested"`
	ModelActual    string     `json:"model_actual"`
	Usage          TokenUsage `json:"usage"`
	CostNanoUSD    int64      `json:"cost_nano_usd"`
	TTFTMs         int64      `json:"ttft_ms"`
	TotalMs        int64      `json:"total_ms"`
	HTTPStatus     int        `json:"http_status"`
	CreatedAt      time.Time  `json:"created_at"`
}

// UsageSink consumes asynchronous UsageRecord events without blocking the data plane.
type UsageSink interface {
	Name() string
	Consume(ctx context.Context, rec UsageRecord) error
	Close(ctx context.Context) error
}

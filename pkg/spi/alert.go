package spi

import (
	"context"
	"time"
)

// AlertSeverity indicates the urgency level of an operational or billing alert.
type AlertSeverity string

const (
	AlertSeverityInfo     AlertSeverity = "info"
	AlertSeverityWarning  AlertSeverity = "warning"
	AlertSeverityCritical AlertSeverity = "critical"
)

// AlertEventType identifies a subscribable alert category.
type AlertEventType string

const (
	AlertBudgetWarn80     AlertEventType = "budget_warn_80"
	AlertBudgetExceeded   AlertEventType = "budget_exceeded"
	AlertCredQuarantined  AlertEventType = "cred_quarantined"
	AlertChannelOpen      AlertEventType = "channel_open"
	AlertChannelRecovered AlertEventType = "channel_recovered"
	AlertArchiveFailed    AlertEventType = "archive_failed"
	AlertTestNotification AlertEventType = "test_notification"
)

// AlertEvent is an immutable operational or billing notification emitted asynchronously.
type AlertEvent struct {
	ID         string         `json:"event_id"`
	Type       AlertEventType `json:"event_type"`
	Severity   AlertSeverity  `json:"severity"`
	DedupKey   string         `json:"dedup_key"`
	Title      string         `json:"title"`
	Message    string         `json:"message"`
	Metadata   map[string]any `json:"metadata,omitempty"`
	OccurredAt time.Time      `json:"occurred_at"`
}

// AlertEmitter accepts alerts non-blockingly from hot paths without ever stalling traffic.
type AlertEmitter interface {
	Emit(evt AlertEvent)
}

// AlertSink is the pluggable SPI for custom outbound notification integrations.
type AlertSink interface {
	Name() string
	Send(ctx context.Context, evt AlertEvent) error
	Close(ctx context.Context) error
}

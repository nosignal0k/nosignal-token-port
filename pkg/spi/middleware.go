package spi

import (
	"context"
	"net/http"
	"time"
)

// FailoverAttempt records one upstream dispatch attempt for opt-in debug tracing.
type FailoverAttempt struct {
	ChannelName    string `json:"channel_name"`
	CredentialName string `json:"credential_name"`
	TargetModel    string `json:"target_model"`
	StatusCode     int    `json:"status_code"`
	Action         string `json:"action"`
	Reason         string `json:"reason,omitempty"`
	DurationMs     int64  `json:"duration_ms"`
}

// RequestContext holds per-request metadata exposed to MiddlewareHook plugins.
type RequestContext struct {
	RequestID      string
	Method         string
	Path           string
	AccessKeyID    string
	AccessKeyName  string
	OwnerLabel     string
	DialectName    string
	Endpoint       EndpointKind
	ModelRequested string
	ModelActual    string
	ChannelID      string
	CredentialID   string
	Headers        http.Header
	StartedAt      time.Time

	// Opt-in debug capture fields: populated by core pipeline ONLY when a MiddlewareHook
	// sets CaptureDebug = true in BeforeForward (zero hot-path allocation when disabled).
	CaptureDebug       bool
	RequestBodyPreview []byte
	ResponsePreview    []byte
	HTTPStatus         int
	FailoverTrace      []FailoverAttempt
}

// MiddlewareHook intercepts requests before upstream forwarding and after completion.
type MiddlewareHook interface {
	Name() string
	BeforeForward(ctx context.Context, rc *RequestContext) error
	AfterComplete(ctx context.Context, rc *RequestContext, rec *UsageRecord)
}

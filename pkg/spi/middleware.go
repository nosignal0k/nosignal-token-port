package spi

import (
	"context"
	"net/http"
	"time"
)

// RequestContext holds per-request metadata exposed to MiddlewareHook plugins.
type RequestContext struct {
	RequestID      string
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
}

// MiddlewareHook intercepts requests before upstream forwarding and after completion.
type MiddlewareHook interface {
	Name() string
	BeforeForward(ctx context.Context, rc *RequestContext) error
	AfterComplete(ctx context.Context, rc *RequestContext, rec *UsageRecord)
}

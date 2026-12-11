package spi

import (
	"context"
	"errors"
	"io"
	"net/http"
)

// ErrProtocolMismatch is returned when an inbound dialect routes to a different
// outbound dialect and no heterogeneous ProtocolTranslator is registered.
var ErrProtocolMismatch = errors.New("protocol mismatch: heterogeneous translation is not enabled")

// ProtocolTranslator is the reserved SPI slot for future cross-protocol translation.
// MVP strictly uses homogeneous passthrough with NoopTranslator.
type ProtocolTranslator interface {
	Name() string
	CanTranslate(fromDialect, toDialect string) bool
	TranslateRequest(ctx context.Context, fromDialect, toDialect string, req *http.Request, body []byte) (*http.Request, []byte, error)
	WrapResponseStream(ctx context.Context, fromDialect, toDialect string, upstream io.ReadCloser) (io.ReadCloser, error)
}

// NoopTranslator is the default built-in translator that rejects heterogeneous routes.
type NoopTranslator struct{}

func NewNoopTranslator() *NoopTranslator {
	return &NoopTranslator{}
}

func (n *NoopTranslator) Name() string {
	return "noop"
}

func (n *NoopTranslator) CanTranslate(_, _ string) bool {
	return false
}

func (n *NoopTranslator) TranslateRequest(_ context.Context, _, _ string, _ *http.Request, _ []byte) (*http.Request, []byte, error) {
	return nil, nil, ErrProtocolMismatch
}

func (n *NoopTranslator) WrapResponseStream(_ context.Context, _, _ string, _ io.ReadCloser) (io.ReadCloser, error) {
	return nil, ErrProtocolMismatch
}

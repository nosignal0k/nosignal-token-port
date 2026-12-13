package spi

import (
	"context"
	"net/http"
	"time"
)

// EndpointKind classifies the functional category of an AI protocol endpoint.
type EndpointKind string

const (
	EndpointGenerate       EndpointKind = "generate"
	EndpointCountTokens    EndpointKind = "count_tokens"
	EndpointModels         EndpointKind = "models"
	EndpointResponseLookup EndpointKind = "response_lookup"
)

// RouteMatch describes how a ProtocolDialect claimed an inbound HTTP request.
type RouteMatch struct {
	DialectName string
	Endpoint    EndpointKind
	ModelInPath string
	ResponseID  string
	StreamHint  bool
	Billable    bool
}

// TokenUsage is the normalized 5-dimensional token accounting structure shared
// across all protocols (OpenAI, Anthropic, Gemini, and custom dialects).
type TokenUsage struct {
	InputTokens      int64 `json:"input_tokens"`
	CacheReadTokens  int64 `json:"cache_read_tokens"`
	CacheWriteTokens int64 `json:"cache_write_tokens"`
	OutputTokens     int64 `json:"output_tokens"`
	ReasoningTokens  int64 `json:"reasoning_tokens"`
	IsEstimated      bool  `json:"is_estimated"`
}

// TotalTokens returns the sum of all five token dimensions.
func (u TokenUsage) TotalTokens() int64 {
	return u.InputTokens + u.CacheReadTokens + u.CacheWriteTokens + u.OutputTokens + u.ReasoningTokens
}

// ErrorAction defines the resilience action triggered by an upstream error.
type ErrorAction string

const (
	ErrClientPassThrough ErrorAction = "client_passthrough"
	ErrModelLockout      ErrorAction = "model_lockout"
	ErrCredCooldown      ErrorAction = "cred_cooldown"
	ErrCredQuarantine    ErrorAction = "cred_quarantine"
	ErrChannelFailure    ErrorAction = "channel_failure"
)

// ClassifiedError captures the normalized resilience decision from a dialect.
type ClassifiedError struct {
	Action     ErrorAction
	RetryAfter time.Duration
	Reason     string
}

// StreamTap passively inspects response bytes without blocking forwarding.
type StreamTap interface {
	// OnChunk inspects a streamed chunk (may contain partial SSE lines).
	OnChunk(p []byte)
	// OnResponseBody inspects a complete non-streaming response body.
	OnResponseBody(body []byte)
	// Result returns the extracted usage, optional response ID (e.g. OpenAI Responses),
	// and whether authoritative usage was observed from the upstream.
	Result() (usage TokenUsage, responseID string, hasUsage bool)
	// EstimateOnAbort estimates token usage when a stream is aborted before usage arrives.
	EstimateOnAbort(reqBody []byte) TokenUsage
}

// ProtocolDialect defines the thin-slice contract for an AI protocol family.
type ProtocolDialect interface {
	// Name returns the unique lowercase dialect identifier (e.g. "openai", "anthropic", "gemini").
	Name() string
	// Match checks whether this dialect claims the inbound HTTP request.
	Match(r *http.Request) (RouteMatch, bool)
	// ExtractGatewayKey extracts the gateway Access Key from protocol-specific headers/query.
	ExtractGatewayKey(r *http.Request) (string, bool)
	// ExtractModel extracts the requested logical model name from the request path or JSON body.
	ExtractModel(r *http.Request, match RouteMatch, body []byte) (string, error)
	// PrepareUpstreamRequest constructs the upstream HTTP request with gateway credentials stripped,
	// model rewritten to targetModel, and protocol-specific stream usage options injected when needed.
	PrepareUpstreamRequest(ctx context.Context, inReq *http.Request, match RouteMatch, body []byte, baseURL string, targetModel string) (outReq *http.Request, outBody []byte, isStream bool, err error)
	// NewStreamTap creates a per-request response inspector.
	NewStreamTap(isStream bool, endpoint EndpointKind, reqBody []byte) StreamTap
	// ClassifyError classifies an upstream non-2xx response for failover and circuit breaking.
	ClassifyError(statusCode int, headers http.Header, body []byte) ClassifiedError
	// UpstreamModelsRequest builds a request to fetch the upstream channel's model list.
	UpstreamModelsRequest(ctx context.Context, baseURL string) (*http.Request, error)
	// ParseUpstreamModels parses model IDs from an upstream /models response.
	ParseUpstreamModels(body []byte) ([]string, error)
	// FormatModelsResponse formats the deduplicated logical model catalog in dialect-native JSON.
	FormatModelsResponse(models []string) (contentType string, body []byte, err error)
	// FormatGatewayError formats a gateway-originated error in dialect-native JSON.
	FormatGatewayError(statusCode int, code, message string) (contentType string, body []byte)
}

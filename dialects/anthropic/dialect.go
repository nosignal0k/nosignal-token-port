package anthropic

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"

	"github.com/nosignal0k/nosignal-token-port/dialects/base"
	"github.com/nosignal0k/nosignal-token-port/pkg/spi"
	"github.com/tidwall/gjson"
	"github.com/tidwall/sjson"
)

const (
	DialectName           = "anthropic"
	defaultAnthropicVer   = "2023-06-01"
)

// Dialect implements ProtocolDialect for the Anthropic Messages API family:
//   - POST /v1/messages
//   - POST /v1/messages/count_tokens
//   - GET  /v1/models
type Dialect struct {
	base.BaseHTTPDialect
}

func New() *Dialect {
	return &Dialect{}
}

func (d *Dialect) Name() string {
	return DialectName
}

func (d *Dialect) Match(r *http.Request) (spi.RouteMatch, bool) {
	p := r.URL.Path
	switch {
	case r.Method == http.MethodPost && p == "/v1/messages":
		return spi.RouteMatch{
			DialectName: DialectName,
			Endpoint:    spi.EndpointGenerate,
			Billable:    true,
		}, true
	case r.Method == http.MethodPost && p == "/v1/messages/count_tokens":
		return spi.RouteMatch{
			DialectName: DialectName,
			Endpoint:    spi.EndpointCountTokens,
			Billable:    false,
		}, true
	case r.Method == http.MethodGet && p == "/v1/models":
		return spi.RouteMatch{
			DialectName: DialectName,
			Endpoint:    spi.EndpointModels,
			Billable:    false,
		}, true
	default:
		return spi.RouteMatch{}, false
	}
}

func (d *Dialect) ExtractGatewayKey(r *http.Request) (string, bool) {
	if k := strings.TrimSpace(r.Header.Get("x-api-key")); k != "" {
		return k, true
	}
	return base.ExtractBearerToken(r.Header)
}

func (d *Dialect) ExtractModel(_ *http.Request, match spi.RouteMatch, body []byte) (string, error) {
	if match.Endpoint == spi.EndpointModels {
		return "", nil
	}
	model := strings.TrimSpace(gjson.GetBytes(body, "model").String())
	if model == "" {
		return "", errors.New("missing required field: model")
	}
	return model, nil
}

func (d *Dialect) PrepareUpstreamRequest(
	ctx context.Context,
	inReq *http.Request,
	_ spi.RouteMatch,
	body []byte,
	baseURL string,
	targetModel string,
) (*http.Request, []byte, bool, error) {
	outBody := body
	isStream := false

	if inReq.Method == http.MethodPost && len(outBody) > 0 {
		isStream = gjson.GetBytes(outBody, "stream").Bool()
		if targetModel != "" {
			curModel := gjson.GetBytes(outBody, "model").String()
			if curModel != targetModel {
				var err error
				outBody, err = sjson.SetBytes(outBody, "model", targetModel)
				if err != nil {
					return nil, nil, false, fmt.Errorf("rewrite anthropic model: %w", err)
				}
			}
		}
	}

	targetURL, err := base.JoinBaseURL(baseURL, inReq.URL.Path, inReq.URL.RawQuery)
	if err != nil {
		return nil, nil, false, err
	}

	var outReq *http.Request
	if len(outBody) > 0 {
		outReq, err = http.NewRequestWithContext(ctx, inReq.Method, targetURL, bytes.NewReader(outBody))
	} else {
		outReq, err = http.NewRequestWithContext(ctx, inReq.Method, targetURL, nil)
	}
	if err != nil {
		return nil, nil, false, err
	}
	// Strip BOTH x-api-key and Authorization so gateway credentials never leak;
	// preserve anthropic-version, anthropic-beta, etc.
	base.CopyFilteredHeaders(outReq.Header, inReq.Header, "x-api-key", "authorization")
	if outReq.Header.Get("anthropic-version") == "" {
		outReq.Header.Set("anthropic-version", defaultAnthropicVer)
	}
	if len(outBody) > 0 && outReq.Header.Get("Content-Type") == "" {
		outReq.Header.Set("Content-Type", "application/json")
	}
	return outReq, outBody, isStream, nil
}

func (d *Dialect) NewStreamTap(isStream bool, _ spi.EndpointKind, _ []byte) spi.StreamTap {
	return &streamTap{isStream: isStream}
}

func (d *Dialect) ClassifyError(statusCode int, headers http.Header, body []byte) spi.ClassifiedError {
	errType := strings.ToLower(gjson.GetBytes(body, "error.type").String())
	errMsg := strings.ToLower(gjson.GetBytes(body, "error.message").String())

	switch errType {
	case "overloaded_error", "api_error":
		return spi.ClassifiedError{
			Action: spi.ErrChannelFailure,
			Reason: fmt.Sprintf("anthropic %s (http %d)", errType, statusCode),
		}
	case "authentication_error":
		return spi.ClassifiedError{
			Action: spi.ErrCredQuarantine,
			Reason: fmt.Sprintf("anthropic %s (http %d)", errType, statusCode),
		}
	case "permission_error":
		if strings.Contains(errMsg, "model") {
			return spi.ClassifiedError{
				Action:     spi.ErrModelLockout,
				RetryAfter: base.DefaultModelLockoutDuration,
				Reason:     fmt.Sprintf("anthropic model permission_error (http %d)", statusCode),
			}
		}
		return spi.ClassifiedError{
			Action: spi.ErrCredQuarantine,
			Reason: fmt.Sprintf("anthropic %s (http %d)", errType, statusCode),
		}
	case "not_found_error":
		if strings.Contains(errMsg, "model") {
			return spi.ClassifiedError{
				Action:     spi.ErrModelLockout,
				RetryAfter: base.DefaultModelLockoutDuration,
				Reason:     fmt.Sprintf("anthropic model not_found_error (http %d)", statusCode),
			}
		}
	case "rate_limit_error":
		return spi.ClassifiedError{
			Action:     spi.ErrModelLockout,
			RetryAfter: base.ParseRetryAfter(headers, "anthropic-ratelimit-tokens-reset", "anthropic-ratelimit-requests-reset"),
			Reason:     fmt.Sprintf("anthropic rate_limit_error (http %d)", statusCode),
		}
	}
	if strings.Contains(errMsg, "credit balance is too low") || strings.Contains(errMsg, "insufficient_quota") {
		return spi.ClassifiedError{
			Action: spi.ErrCredQuarantine,
			Reason: fmt.Sprintf("anthropic billing error (http %d)", statusCode),
		}
	}

	return base.DefaultClassifyError(statusCode, headers, body,
		"anthropic-ratelimit-tokens-reset",
		"anthropic-ratelimit-requests-reset",
	)
}

func (d *Dialect) UpstreamModelsRequest(ctx context.Context, baseURL string) (*http.Request, error) {
	u, err := base.JoinBaseURL(baseURL, "/v1/models", "")
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("anthropic-version", defaultAnthropicVer)
	return req, nil
}

func (d *Dialect) ParseUpstreamModels(body []byte) ([]string, error) {
	arr := gjson.GetBytes(body, "data")
	if !arr.IsArray() {
		return nil, errors.New("invalid anthropic models response: missing data array")
	}
	out := make([]string, 0)
	arr.ForEach(func(_, v gjson.Result) bool {
		if id := strings.TrimSpace(v.Get("id").String()); id != "" {
			out = append(out, id)
		}
		return true
	})
	return out, nil
}

func (d *Dialect) FormatModelsResponse(models []string) (string, []byte, error) {
	type modelItem struct {
		ID          string `json:"id"`
		Type        string `json:"type"`
		DisplayName string `json:"display_name"`
	}
	items := make([]modelItem, 0, len(models))
	for _, m := range models {
		items = append(items, modelItem{
			ID:          m,
			Type:        "model",
			DisplayName: m,
		})
	}
	b, err := json.Marshal(map[string]any{
		"data":     items,
		"has_more": false,
	})
	return "application/json", b, err
}

func (d *Dialect) FormatGatewayError(statusCode int, code, message string) (string, []byte) {
	b, _ := json.Marshal(map[string]any{
		"type": "error",
		"error": map[string]any{
			"type":    code,
			"message": message,
		},
	})
	return "application/json", b
}

type streamTap struct {
	isStream     bool
	lineBuf      base.SSELineBuffer
	usage        spi.TokenUsage
	sawStart     bool
	sawEndUsage  bool
	outCounter   base.TextTokenCounter
}

func (t *streamTap) OnChunk(p []byte) {
	t.lineBuf.Write(p, t.handleSSELine)
}

func (t *streamTap) handleSSELine(line []byte) {
	if !bytes.HasPrefix(line, []byte("data:")) {
		return
	}
	payload := bytes.TrimSpace(bytes.TrimPrefix(line, []byte("data:")))
	if len(payload) == 0 {
		return
	}

	evType := gjson.GetBytes(payload, "type").String()
	switch evType {
	case "message_start":
		u := gjson.GetBytes(payload, "message.usage")
		if u.Exists() {
			t.usage.InputTokens = u.Get("input_tokens").Int()
			t.usage.CacheReadTokens = u.Get("cache_read_input_tokens").Int()
			t.usage.CacheWriteTokens = extractCacheWrite(u)
			if out := u.Get("output_tokens").Int(); out > 0 {
				t.usage.OutputTokens = out
			}
			t.sawStart = true
		}
	case "content_block_delta":
		if txt := gjson.GetBytes(payload, "delta.text").String(); txt != "" {
			t.outCounter.AddString(txt)
		}
		if thinking := gjson.GetBytes(payload, "delta.thinking").String(); thinking != "" {
			t.outCounter.AddString(thinking)
		}
	case "message_delta":
		u := gjson.GetBytes(payload, "usage")
		if u.Exists() {
			if out := u.Get("output_tokens").Int(); out > 0 || t.sawStart {
				t.usage.OutputTokens = out
			}
			if in := u.Get("input_tokens").Int(); in > t.usage.InputTokens {
				t.usage.InputTokens = in
			}
			if cr := u.Get("cache_read_input_tokens").Int(); cr > t.usage.CacheReadTokens {
				t.usage.CacheReadTokens = cr
			}
			if cw := extractCacheWrite(u); cw > t.usage.CacheWriteTokens {
				t.usage.CacheWriteTokens = cw
			}
			t.sawEndUsage = true
		}
	}
}

func (t *streamTap) OnResponseBody(body []byte) {
	u := gjson.GetBytes(body, "usage")
	if !u.Exists() || !u.IsObject() {
		return
	}
	t.usage = spi.TokenUsage{
		InputTokens:      u.Get("input_tokens").Int(),
		CacheReadTokens:  u.Get("cache_read_input_tokens").Int(),
		CacheWriteTokens: extractCacheWrite(u),
		OutputTokens:     u.Get("output_tokens").Int(),
	}
	t.sawStart = true
	t.sawEndUsage = true
}

func extractCacheWrite(u gjson.Result) int64 {
	if cw := u.Get("cache_creation_input_tokens").Int(); cw > 0 {
		return cw
	}
	// Fallback if only granular cache_creation subfields are populated.
	e5m := u.Get("cache_creation.ephemeral_5m_input_tokens").Int()
	e1h := u.Get("cache_creation.ephemeral_1h_input_tokens").Int()
	return e5m + e1h
}

func (t *streamTap) Result() (spi.TokenUsage, string, bool) {
	t.lineBuf.Flush(t.handleSSELine)
	return t.usage, "", t.sawEndUsage
}

func (t *streamTap) EstimateOnAbort(reqBody []byte) spi.TokenUsage {
	t.lineBuf.Flush(t.handleSSELine)
	est := spi.TokenUsage{
		OutputTokens: t.outCounter.Estimate(),
		IsEstimated:  true,
	}
	if t.sawStart {
		// Preserve authoritative input & cache counts captured from message_start.
		est.InputTokens = t.usage.InputTokens
		est.CacheReadTokens = t.usage.CacheReadTokens
		est.CacheWriteTokens = t.usage.CacheWriteTokens
	} else {
		est.InputTokens = base.EstimateRequestBodyTokens(reqBody)
	}
	return est
}

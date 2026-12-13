package openai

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

const DialectName = "openai"

// Dialect implements ProtocolDialect for the OpenAI API family:
//   - POST /v1/chat/completions
//   - POST /v1/responses
//   - GET  /v1/responses/{id}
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
	case r.Method == http.MethodPost && p == "/v1/chat/completions":
		return spi.RouteMatch{
			DialectName: DialectName,
			Endpoint:    spi.EndpointGenerate,
			Billable:    true,
		}, true
	case r.Method == http.MethodPost && p == "/v1/responses":
		return spi.RouteMatch{
			DialectName: DialectName,
			Endpoint:    spi.EndpointGenerate,
			Billable:    true,
		}, true
	case r.Method == http.MethodGet && strings.HasPrefix(p, "/v1/responses/"):
		id := strings.TrimPrefix(p, "/v1/responses/")
		if id == "" || strings.Contains(id, "/") {
			return spi.RouteMatch{}, false
		}
		return spi.RouteMatch{
			DialectName: DialectName,
			Endpoint:    spi.EndpointResponseLookup,
			ResponseID:  id,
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
	if tok, ok := base.ExtractBearerToken(r.Header); ok {
		return tok, true
	}
	if apiKey := strings.TrimSpace(r.Header.Get("api-key")); apiKey != "" {
		return apiKey, true
	}
	return "", false
}

func (d *Dialect) ExtractModel(_ *http.Request, match spi.RouteMatch, body []byte) (string, error) {
	if match.Endpoint == spi.EndpointModels || match.Endpoint == spi.EndpointResponseLookup {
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
	match spi.RouteMatch,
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
					return nil, nil, false, fmt.Errorf("rewrite openai model: %w", err)
				}
			}
		}
		// Inject stream_options.include_usage=true only on /v1/chat/completions when streaming.
		if inReq.URL.Path == "/v1/chat/completions" && isStream {
			if !gjson.GetBytes(outBody, "stream_options.include_usage").Exists() {
				var err error
				outBody, err = sjson.SetBytes(outBody, "stream_options.include_usage", true)
				if err != nil {
					return nil, nil, false, fmt.Errorf("inject stream_options.include_usage: %w", err)
				}
			}
		}
	}

	targetURL, err := base.JoinBaseURL(baseURL, inReq.URL.Path, inReq.URL.RawQuery)
	if err != nil {
		return nil, nil, false, err
	}

	var bodyReader *bytes.Reader
	var outReq *http.Request
	if len(outBody) > 0 {
		bodyReader = bytes.NewReader(outBody)
		outReq, err = http.NewRequestWithContext(ctx, inReq.Method, targetURL, bodyReader)
	} else {
		outReq, err = http.NewRequestWithContext(ctx, inReq.Method, targetURL, nil)
	}
	if err != nil {
		return nil, nil, false, err
	}
	base.CopyFilteredHeaders(outReq.Header, inReq.Header, "authorization", "api-key")
	if len(outBody) > 0 && outReq.Header.Get("Content-Type") == "" {
		outReq.Header.Set("Content-Type", "application/json")
	}
	return outReq, outBody, isStream, nil
}

func (d *Dialect) NewStreamTap(isStream bool, _ spi.EndpointKind, _ []byte) spi.StreamTap {
	return &streamTap{isStream: isStream}
}

func (d *Dialect) ClassifyError(statusCode int, headers http.Header, body []byte) spi.ClassifiedError {
	errCode := strings.ToLower(gjson.GetBytes(body, "error.code").String())
	errType := strings.ToLower(gjson.GetBytes(body, "error.type").String())
	errMsg := strings.ToLower(gjson.GetBytes(body, "error.message").String())

	if errCode == "insufficient_quota" || errType == "insufficient_quota" || errCode == "invalid_api_key" || errCode == "account_deactivated" {
		return spi.ClassifiedError{
			Action: spi.ErrCredQuarantine,
			Reason: fmt.Sprintf("openai %s/%s (http %d)", errType, errCode, statusCode),
		}
	}
	if statusCode == http.StatusNotFound || statusCode == http.StatusForbidden {
		if errCode == "model_not_found" || errCode == "model_not_allowed" ||
			strings.Contains(errMsg, "does not have access to model") ||
			(strings.Contains(errMsg, "model") && (strings.Contains(errMsg, "does not exist") || strings.Contains(errMsg, "not found") || strings.Contains(errMsg, "not allowed"))) {
			return spi.ClassifiedError{
				Action:     spi.ErrModelLockout,
				RetryAfter: base.DefaultModelLockoutDuration,
				Reason:     fmt.Sprintf("openai model unavailable %s (http %d)", errCode, statusCode),
			}
		}
	}
	return base.DefaultClassifyError(statusCode, headers, body,
		"x-ratelimit-reset-requests",
		"x-ratelimit-reset-tokens",
	)
}

func (d *Dialect) UpstreamModelsRequest(ctx context.Context, baseURL string) (*http.Request, error) {
	u, err := base.JoinBaseURL(baseURL, "/v1/models", "")
	if err != nil {
		return nil, err
	}
	return http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
}

func (d *Dialect) ParseUpstreamModels(body []byte) ([]string, error) {
	arr := gjson.GetBytes(body, "data")
	if !arr.IsArray() {
		return nil, errors.New("invalid openai models response: missing data array")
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
		ID      string `json:"id"`
		Object  string `json:"object"`
		Created int64  `json:"created"`
		OwnedBy string `json:"owned_by"`
	}
	items := make([]modelItem, 0, len(models))
	for _, m := range models {
		items = append(items, modelItem{
			ID:      m,
			Object:  "model",
			Created: 0,
			OwnedBy: "nosignal-token-port",
		})
	}
	b, err := json.Marshal(map[string]any{
		"object": "list",
		"data":   items,
	})
	return "application/json", b, err
}

func (d *Dialect) FormatGatewayError(statusCode int, code, message string) (string, []byte) {
	b, _ := json.Marshal(map[string]any{
		"error": map[string]any{
			"message": message,
			"type":    "gateway_error",
			"code":    code,
		},
	})
	return "application/json", b
}

type streamTap struct {
	isStream   bool
	lineBuf    base.SSELineBuffer
	usage      spi.TokenUsage
	hasUsage   bool
	responseID string
	outCounter base.TextTokenCounter
}

func (t *streamTap) OnChunk(p []byte) {
	t.lineBuf.Write(p, t.handleSSELine)
}

func (t *streamTap) handleSSELine(line []byte) {
	if !bytes.HasPrefix(line, []byte("data:")) {
		return
	}
	payload := bytes.TrimSpace(bytes.TrimPrefix(line, []byte("data:")))
	if len(payload) == 0 || bytes.Equal(payload, []byte("[DONE]")) {
		return
	}

	// Track OpenAI Responses API IDs (response.created / response.completed).
	evType := gjson.GetBytes(payload, "type").String()
	if t.responseID == "" {
		if rid := gjson.GetBytes(payload, "response.id").String(); strings.HasPrefix(rid, "resp_") {
			t.responseID = rid
		}
	}

	// Accumulate streamed output text for zero-memory-bloat abort estimation.
	if delta := gjson.GetBytes(payload, "choices.0.delta.content").String(); delta != "" {
		t.outCounter.AddString(delta)
	}
	if rDelta := gjson.GetBytes(payload, "choices.0.delta.reasoning_content").String(); rDelta != "" {
		t.outCounter.AddString(rDelta)
	}
	if evType == "response.output_text.delta" {
		if delta := gjson.GetBytes(payload, "delta").String(); delta != "" {
			t.outCounter.AddString(delta)
		}
	}

	// Extract usage from Responses API response.completed or Chat Completions final chunk.
	if u := gjson.GetBytes(payload, "response.usage"); u.Exists() && u.IsObject() {
		t.parseResponsesUsage(u)
	} else if u := gjson.GetBytes(payload, "usage"); u.Exists() && u.IsObject() {
		t.parseChatUsage(u)
	}
}

func (t *streamTap) OnResponseBody(body []byte) {
	if rid := gjson.GetBytes(body, "id").String(); strings.HasPrefix(rid, "resp_") {
		t.responseID = rid
	}
	u := gjson.GetBytes(body, "usage")
	if !u.Exists() || !u.IsObject() {
		return
	}
	if u.Get("input_tokens").Exists() {
		t.parseResponsesUsage(u)
	} else {
		t.parseChatUsage(u)
	}
}

func (t *streamTap) parseChatUsage(u gjson.Result) {
	prompt := u.Get("prompt_tokens").Int()
	cached := u.Get("prompt_tokens_details.cached_tokens").Int()
	completion := u.Get("completion_tokens").Int()
	reasoning := u.Get("completion_tokens_details.reasoning_tokens").Int()

	inputUncached := prompt - cached
	if inputUncached < 0 {
		inputUncached = 0
	}
	// Separate reasoning tokens cleanly so output + reasoning == completion_tokens.
	output := completion
	if reasoning > 0 && completion >= reasoning {
		output = completion - reasoning
	}
	t.usage = spi.TokenUsage{
		InputTokens:     inputUncached,
		CacheReadTokens: cached,
		OutputTokens:    output,
		ReasoningTokens: reasoning,
	}
	t.hasUsage = true
}

func (t *streamTap) parseResponsesUsage(u gjson.Result) {
	inputTotal := u.Get("input_tokens").Int()
	cached := u.Get("input_tokens_details.cached_tokens").Int()
	outputTotal := u.Get("output_tokens").Int()
	reasoning := u.Get("output_tokens_details.reasoning_tokens").Int()

	inputUncached := inputTotal - cached
	if inputUncached < 0 {
		inputUncached = 0
	}
	output := outputTotal
	if reasoning > 0 && outputTotal >= reasoning {
		output = outputTotal - reasoning
	}
	t.usage = spi.TokenUsage{
		InputTokens:     inputUncached,
		CacheReadTokens: cached,
		OutputTokens:    output,
		ReasoningTokens: reasoning,
	}
	t.hasUsage = true
}

func (t *streamTap) Result() (spi.TokenUsage, string, bool) {
	t.lineBuf.Flush(t.handleSSELine)
	return t.usage, t.responseID, t.hasUsage
}

func (t *streamTap) EstimateOnAbort(reqBody []byte) spi.TokenUsage {
	t.lineBuf.Flush(t.handleSSELine)
	return spi.TokenUsage{
		InputTokens:  base.EstimateRequestBodyTokens(reqBody),
		OutputTokens: t.outCounter.Estimate(),
		IsEstimated:  true,
	}
}

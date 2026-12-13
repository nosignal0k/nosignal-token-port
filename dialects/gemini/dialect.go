package gemini

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/nosignal0k/nosignal-token-port/dialects/base"
	"github.com/nosignal0k/nosignal-token-port/pkg/spi"
	"github.com/tidwall/gjson"
	"github.com/tidwall/sjson"
)

const DialectName = "gemini"

// Dialect implements ProtocolDialect for the Google Gemini API family (v1 & v1beta):
//   - POST /{ver}/models/{model}:generateContent
//   - POST /{ver}/models/{model}:streamGenerateContent
//   - POST /{ver}/models/{model}:countTokens
//   - POST /{ver}/interactions
//   - GET  /{ver}/models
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
	ver, rest, ok := splitVersionPrefix(r.URL.Path)
	if !ok {
		return spi.RouteMatch{}, false
	}
	_ = ver

	switch {
	case r.Method == http.MethodGet && rest == "/models":
		return spi.RouteMatch{
			DialectName: DialectName,
			Endpoint:    spi.EndpointModels,
			Billable:    false,
		}, true
	case r.Method == http.MethodPost && rest == "/interactions":
		return spi.RouteMatch{
			DialectName: DialectName,
			Endpoint:    spi.EndpointGenerate,
			Billable:    true,
		}, true
	case r.Method == http.MethodPost && strings.HasPrefix(rest, "/models/"):
		tail := strings.TrimPrefix(rest, "/models/")
		colonIdx := strings.LastIndexByte(tail, ':')
		if colonIdx <= 0 {
			return spi.RouteMatch{}, false
		}
		model := tail[:colonIdx]
		action := tail[colonIdx+1:]
		switch action {
		case "generateContent":
			return spi.RouteMatch{
				DialectName: DialectName,
				Endpoint:    spi.EndpointGenerate,
				ModelInPath: model,
				StreamHint:  false,
				Billable:    true,
			}, true
		case "streamGenerateContent":
			return spi.RouteMatch{
				DialectName: DialectName,
				Endpoint:    spi.EndpointGenerate,
				ModelInPath: model,
				StreamHint:  true,
				Billable:    true,
			}, true
		case "countTokens":
			return spi.RouteMatch{
				DialectName: DialectName,
				Endpoint:    spi.EndpointCountTokens,
				ModelInPath: model,
				StreamHint:  false,
				Billable:    false,
			}, true
		}
	}
	return spi.RouteMatch{}, false
}

func splitVersionPrefix(p string) (ver, rest string, ok bool) {
	if strings.HasPrefix(p, "/v1beta/") {
		return "v1beta", strings.TrimPrefix(p, "/v1beta"), true
	}
	if strings.HasPrefix(p, "/v1/") {
		return "v1", strings.TrimPrefix(p, "/v1"), true
	}
	return "", "", false
}

func (d *Dialect) ExtractGatewayKey(r *http.Request) (string, bool) {
	if k := strings.TrimSpace(r.Header.Get("x-goog-api-key")); k != "" {
		return k, true
	}
	if k := strings.TrimSpace(r.URL.Query().Get("key")); k != "" {
		return k, true
	}
	return base.ExtractBearerToken(r.Header)
}

func (d *Dialect) ExtractModel(_ *http.Request, match spi.RouteMatch, body []byte) (string, error) {
	if match.Endpoint == spi.EndpointModels {
		return "", nil
	}
	if match.ModelInPath != "" {
		return strings.TrimPrefix(match.ModelInPath, "models/"), nil
	}
	model := strings.TrimSpace(gjson.GetBytes(body, "model").String())
	if model == "" {
		return "", errors.New("missing required field: model")
	}
	return strings.TrimPrefix(model, "models/"), nil
}

func (d *Dialect) PrepareUpstreamRequest(
	ctx context.Context,
	inReq *http.Request,
	match spi.RouteMatch,
	body []byte,
	baseURL string,
	targetModel string,
) (*http.Request, []byte, bool, error) {
	outPath := inReq.URL.Path
	outBody := body
	isStream := match.StreamHint

	if match.ModelInPath != "" && targetModel != "" {
		cleanTarget := strings.TrimPrefix(targetModel, "models/")
		if cleanTarget != match.ModelInPath {
			oldSeg := "/models/" + match.ModelInPath + ":"
			newSeg := "/models/" + cleanTarget + ":"
			outPath = strings.Replace(outPath, oldSeg, newSeg, 1)
		}
	} else if inReq.Method == http.MethodPost && len(outBody) > 0 {
		// /interactions endpoint
		if gjson.GetBytes(outBody, "stream").Bool() {
			isStream = true
		}
		if targetModel != "" {
			curModel := gjson.GetBytes(outBody, "model").String()
			if curModel != targetModel {
				var err error
				outBody, err = sjson.SetBytes(outBody, "model", targetModel)
				if err != nil {
					return nil, nil, false, fmt.Errorf("rewrite gemini interaction model: %w", err)
				}
			}
		}
	}

	// Strip ?key= from query string while preserving ?alt=sse and other params!
	q := inReq.URL.Query()
	q.Del("key")
	rawQuery := q.Encode()

	targetURL, err := base.JoinBaseURL(baseURL, outPath, rawQuery)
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
	base.CopyFilteredHeaders(outReq.Header, inReq.Header, "x-goog-api-key", "authorization")
	if len(outBody) > 0 && outReq.Header.Get("Content-Type") == "" {
		outReq.Header.Set("Content-Type", "application/json")
	}
	return outReq, outBody, isStream, nil
}

func (d *Dialect) NewStreamTap(isStream bool, _ spi.EndpointKind, _ []byte) spi.StreamTap {
	return &streamTap{isStream: isStream}
}

func (d *Dialect) ClassifyError(statusCode int, headers http.Header, body []byte) spi.ClassifiedError {
	statusStr := strings.ToUpper(gjson.GetBytes(body, "error.status").String())
	if statusStr == "" {
		// Gemini streaming error arrays sometimes wrap error in [0].error.
		statusStr = strings.ToUpper(gjson.GetBytes(body, "0.error.status").String())
	}
	msg := strings.ToUpper(gjson.GetBytes(body, "error.message").String())

	switch statusStr {
	case "RESOURCE_EXHAUSTED":
		retry := base.ParseRetryAfter(headers)
		if retry <= 0 {
			retry = parseGoogleRetryDelay(body)
		}
		return spi.ClassifiedError{
			Action:     spi.ErrModelLockout,
			RetryAfter: retry,
			Reason:     fmt.Sprintf("gemini RESOURCE_EXHAUSTED (http %d)", statusCode),
		}
	case "NOT_FOUND":
		if strings.Contains(msg, "MODEL") {
			return spi.ClassifiedError{
				Action:     spi.ErrModelLockout,
				RetryAfter: base.DefaultModelLockoutDuration,
				Reason:     fmt.Sprintf("gemini model NOT_FOUND (http %d)", statusCode),
			}
		}
	case "PERMISSION_DENIED":
		if strings.Contains(msg, "MODEL") && !strings.Contains(msg, "API_KEY") && !strings.Contains(msg, "BILLING") {
			return spi.ClassifiedError{
				Action:     spi.ErrModelLockout,
				RetryAfter: base.DefaultModelLockoutDuration,
				Reason:     fmt.Sprintf("gemini model PERMISSION_DENIED (http %d)", statusCode),
			}
		}
		return spi.ClassifiedError{
			Action: spi.ErrCredQuarantine,
			Reason: fmt.Sprintf("gemini %s (http %d)", statusStr, statusCode),
		}
	case "UNAUTHENTICATED":
		return spi.ClassifiedError{
			Action: spi.ErrCredQuarantine,
			Reason: fmt.Sprintf("gemini %s (http %d)", statusStr, statusCode),
		}
	case "UNAVAILABLE", "INTERNAL", "DEADLINE_EXCEEDED":
		return spi.ClassifiedError{
			Action: spi.ErrChannelFailure,
			Reason: fmt.Sprintf("gemini %s (http %d)", statusStr, statusCode),
		}
	}
	if strings.Contains(msg, "API_KEY_INVALID") || strings.Contains(msg, "API KEY NOT VALID") {
		return spi.ClassifiedError{
			Action: spi.ErrCredQuarantine,
			Reason: fmt.Sprintf("gemini API_KEY_INVALID (http %d)", statusCode),
		}
	}
	return base.DefaultClassifyError(statusCode, headers, body)
}

func parseGoogleRetryDelay(body []byte) time.Duration {
	details := gjson.GetBytes(body, "error.details")
	if !details.IsArray() {
		return 0
	}
	var dur time.Duration
	details.ForEach(func(_, item gjson.Result) bool {
		if rd := strings.TrimSpace(item.Get("retryDelay").String()); rd != "" {
			if parsed, err := time.ParseDuration(rd); err == nil && parsed > 0 {
				dur = parsed
				return false
			}
		}
		return true
	})
	return dur
}

func (d *Dialect) UpstreamModelsRequest(ctx context.Context, baseURL string) (*http.Request, error) {
	u, err := base.JoinBaseURL(baseURL, "/v1beta/models", "")
	if err != nil {
		return nil, err
	}
	return http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
}

func (d *Dialect) ParseUpstreamModels(body []byte) ([]string, error) {
	arr := gjson.GetBytes(body, "models")
	if !arr.IsArray() {
		return nil, errors.New("invalid gemini models response: missing models array")
	}
	out := make([]string, 0)
	arr.ForEach(func(_, v gjson.Result) bool {
		if name := strings.TrimSpace(v.Get("name").String()); name != "" {
			out = append(out, strings.TrimPrefix(name, "models/"))
		}
		return true
	})
	return out, nil
}

func (d *Dialect) FormatModelsResponse(models []string) (string, []byte, error) {
	type modelItem struct {
		Name        string `json:"name"`
		DisplayName string `json:"displayName"`
	}
	items := make([]modelItem, 0, len(models))
	for _, m := range models {
		clean := strings.TrimPrefix(m, "models/")
		items = append(items, modelItem{
			Name:        "models/" + clean,
			DisplayName: clean,
		})
	}
	b, err := json.Marshal(map[string]any{
		"models": items,
	})
	return "application/json", b, err
}

func (d *Dialect) FormatGatewayError(statusCode int, code, message string) (string, []byte) {
	b, _ := json.Marshal(map[string]any{
		"error": map[string]any{
			"code":    statusCode,
			"message": message,
			"status":  strings.ToUpper(code),
		},
	})
	return "application/json", b
}

type streamTap struct {
	isStream   bool
	lineBuf    base.SSELineBuffer
	usage      spi.TokenUsage
	hasUsage   bool
	outCounter base.TextTokenCounter
}

func (t *streamTap) OnChunk(p []byte) {
	t.lineBuf.Write(p, t.handleLine)
}

func (t *streamTap) handleLine(line []byte) {
	payload := bytes.TrimSpace(line)
	if bytes.HasPrefix(payload, []byte("data:")) {
		payload = bytes.TrimSpace(bytes.TrimPrefix(payload, []byte("data:")))
	}
	if len(payload) == 0 || payload[0] != '{' {
		return
	}
	t.inspectJSONObject(payload)
}

func (t *streamTap) OnResponseBody(body []byte) {
	trimmed := bytes.TrimSpace(body)
	if len(trimmed) == 0 {
		return
	}
	if trimmed[0] == '[' {
		// Non-SSE Gemini streamGenerateContent returns a JSON array of response chunks.
		gjson.ParseBytes(trimmed).ForEach(func(_, item gjson.Result) bool {
			t.inspectJSONObject([]byte(item.Raw))
			return true
		})
		return
	}
	t.inspectJSONObject(trimmed)
}

func (t *streamTap) inspectJSONObject(payload []byte) {
	// Accumulate output text parts for abort estimation.
	parts := gjson.GetBytes(payload, "candidates.0.content.parts")
	if parts.IsArray() {
		parts.ForEach(func(_, part gjson.Result) bool {
			if txt := part.Get("text").String(); txt != "" {
				t.outCounter.AddString(txt)
			}
			return true
		})
	}
	if txt := gjson.GetBytes(payload, "delta.text").String(); txt != "" {
		t.outCounter.AddString(txt)
	}

	if um := gjson.GetBytes(payload, "usageMetadata"); um.Exists() && um.IsObject() {
		prompt := um.Get("promptTokenCount").Int()
		cached := um.Get("cachedContentTokenCount").Int()
		candidates := um.Get("candidatesTokenCount").Int()
		thoughts := um.Get("thoughtsTokenCount").Int()
		inputUncached := prompt - cached
		if inputUncached < 0 {
			inputUncached = 0
		}
		t.usage = spi.TokenUsage{
			InputTokens:     inputUncached,
			CacheReadTokens: cached,
			OutputTokens:    candidates,
			ReasoningTokens: thoughts,
		}
		t.hasUsage = true
		return
	}

	// Gemini /interactions API usage shape.
	if iu := gjson.GetBytes(payload, "usage"); iu.Exists() && iu.IsObject() &&
		(iu.Get("total_input_tokens").Exists() || iu.Get("total_output_tokens").Exists()) {
		inTotal := iu.Get("total_input_tokens").Int()
		cached := iu.Get("total_cached_tokens").Int()
		out := iu.Get("total_output_tokens").Int()
		thought := iu.Get("total_thought_tokens").Int()
		inputUncached := inTotal - cached
		if inputUncached < 0 {
			inputUncached = 0
		}
		t.usage = spi.TokenUsage{
			InputTokens:     inputUncached,
			CacheReadTokens: cached,
			OutputTokens:    out,
			ReasoningTokens: thought,
		}
		t.hasUsage = true
	}
}

func (t *streamTap) Result() (spi.TokenUsage, string, bool) {
	t.lineBuf.Flush(t.handleLine)
	return t.usage, "", t.hasUsage
}

func (t *streamTap) EstimateOnAbort(reqBody []byte) spi.TokenUsage {
	t.lineBuf.Flush(t.handleLine)
	return spi.TokenUsage{
		InputTokens:  base.EstimateRequestBodyTokens(reqBody),
		OutputTokens: t.outCounter.Estimate(),
		IsEstimated:  true,
	}
}

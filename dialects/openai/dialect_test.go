package openai

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/nosignal0k/nosignal-token-port/pkg/spi"
	"github.com/tidwall/gjson"
)

func TestOpenAIMatchPrepareAndStreamTap(t *testing.T) {
	d := New()

	// 1. Chat completions streaming: injects stream_options.include_usage=true, rewrites model, strips Authorization.
	reqBody := []byte(`{"model":"deepseek-chat","stream":true,"messages":[{"role":"user","content":"hi"}]}`)
	req := httptest.NewRequest(http.MethodPost, "/v1/chat/completions", strings.NewReader(string(reqBody)))
	req.Header.Set("Authorization", "Bearer sk-ns-gateway-key")

	match, ok := d.Match(req)
	if !ok || match.Endpoint != spi.EndpointGenerate || !match.Billable {
		t.Fatalf("unexpected match: %+v ok=%v", match, ok)
	}
	model, err := d.ExtractModel(req, match, reqBody)
	if err != nil || model != "deepseek-chat" {
		t.Fatalf("ExtractModel: %q err=%v", model, err)
	}

	upReq, upBody, isStream, err := d.PrepareUpstreamRequest(context.Background(), req, match, reqBody, "https://dashscope.aliyuncs.com/compatible-mode/v1", "deepseek-v3")
	if err != nil {
		t.Fatalf("PrepareUpstreamRequest: %v", err)
	}
	if !isStream {
		t.Fatal("expected isStream=true")
	}
	if upReq.Header.Get("Authorization") != "" {
		t.Fatal("gateway Authorization header must be stripped")
	}
	if upReq.URL.String() != "https://dashscope.aliyuncs.com/compatible-mode/v1/chat/completions" {
		t.Fatalf("unexpected upstream url: %s", upReq.URL.String())
	}
	if gjson.GetBytes(upBody, "model").String() != "deepseek-v3" {
		t.Fatalf("model not rewritten: %s", string(upBody))
	}
	if !gjson.GetBytes(upBody, "stream_options.include_usage").Bool() {
		t.Fatalf("expected stream_options.include_usage=true, got %s", string(upBody))
	}

	// StreamTap: split SSE chunks + subtractive cache normalization + reasoning separation.
	tap := d.NewStreamTap(true, spi.EndpointGenerate, upBody)
	tap.OnChunk([]byte("data: {\"choices\":[{\"delta\":{\"content\":\"Hello \"}}]}\n\ndata: {\"usage\":{\"prompt_tok"))
	tap.OnChunk([]byte("ens\":1000,\"prompt_tokens_details\":{\"cached_tokens\":600},\"completion_tokens\":300,\"completion_tokens_details\":{\"reasoning_tokens\":120}}}\n\ndata: [DONE]\n\n"))
	usage, _, hasUsage := tap.Result()
	if !hasUsage {
		t.Fatal("expected hasUsage=true")
	}
	if usage.InputTokens != 400 || usage.CacheReadTokens != 600 || usage.OutputTokens != 180 || usage.ReasoningTokens != 120 {
		t.Fatalf("unexpected normalized chat usage: %+v", usage)
	}

	// 2. Responses API streaming: captures response.id and response.completed usage without injecting stream_options.
	respBody := []byte(`{"model":"gpt-5","stream":true,"input":"hello"}`)
	respReq := httptest.NewRequest(http.MethodPost, "/v1/responses", strings.NewReader(string(respBody)))
	mResp, ok := d.Match(respReq)
	if !ok || mResp.Endpoint != spi.EndpointGenerate {
		t.Fatalf("expected responses match, got %+v", mResp)
	}
	_, outRespBody, _, err := d.PrepareUpstreamRequest(context.Background(), respReq, mResp, respBody, "https://api.openai.com", "gpt-5")
	if err != nil {
		t.Fatal(err)
	}
	if gjson.GetBytes(outRespBody, "stream_options").Exists() {
		t.Fatalf("must NOT inject stream_options on /v1/responses: %s", string(outRespBody))
	}

	rTap := d.NewStreamTap(true, spi.EndpointGenerate, outRespBody)
	rTap.OnChunk([]byte("event: response.created\ndata: {\"type\":\"response.created\",\"response\":{\"id\":\"resp_abc123\"}}\n\n"))
	rTap.OnChunk([]byte("event: response.output_text.delta\ndata: {\"type\":\"response.output_text.delta\",\"delta\":\"world\"}\n\n"))
	rTap.OnChunk([]byte("event: response.completed\ndata: {\"type\":\"response.completed\",\"response\":{\"id\":\"resp_abc123\",\"usage\":{\"input_tokens\":500,\"input_tokens_details\":{\"cached_tokens\":100},\"output_tokens\":200,\"output_tokens_details\":{\"reasoning_tokens\":50}}}}\n\n"))
	rUsage, rid, has := rTap.Result()
	if !has || rid != "resp_abc123" || rUsage.InputTokens != 400 || rUsage.CacheReadTokens != 100 || rUsage.OutputTokens != 150 || rUsage.ReasoningTokens != 50 {
		t.Fatalf("unexpected responses tap: usage=%+v rid=%q has=%v", rUsage, rid, has)
	}

	// 3. GET /v1/responses/{id} lookup match.
	getResp := httptest.NewRequest(http.MethodGet, "/v1/responses/resp_abc123", nil)
	mLookup, ok := d.Match(getResp)
	if !ok || mLookup.Endpoint != spi.EndpointResponseLookup || mLookup.ResponseID != "resp_abc123" || mLookup.Billable {
		t.Fatalf("unexpected lookup match: %+v ok=%v", mLookup, ok)
	}

	// 4. Error classification (anti-collateral-damage: 429 & model_not_found -> ErrModelLockout; insufficient_quota -> ErrCredQuarantine).
	h := http.Header{}
	h.Set("Retry-After", "12")
	ce := d.ClassifyError(http.StatusTooManyRequests, h, []byte(`{"error":{"type":"rate_limit_exceeded"}}`))
	if ce.Action != spi.ErrModelLockout || ce.RetryAfter != 12*time.Second {
		t.Fatalf("unexpected 429 classification: %+v", ce)
	}
	ceModel := d.ClassifyError(http.StatusNotFound, http.Header{}, []byte(`{"error":{"code":"model_not_found","message":"The model gpt-99 does not exist"}}`))
	if ceModel.Action != spi.ErrModelLockout {
		t.Fatalf("expected model_not_found to trigger ErrModelLockout, got %+v", ceModel)
	}
	ceQuota := d.ClassifyError(http.StatusTooManyRequests, http.Header{}, []byte(`{"error":{"code":"insufficient_quota"}}`))
	if ceQuota.Action != spi.ErrCredQuarantine {
		t.Fatalf("expected insufficient_quota to quarantine, got %+v", ceQuota)
	}
}

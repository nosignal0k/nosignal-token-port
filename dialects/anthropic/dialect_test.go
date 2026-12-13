package anthropic

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/nosignal0k/nosignal-token-port/pkg/spi"
	"github.com/tidwall/gjson"
)

func TestAnthropicMatchPrepareStreamTapAndAbortFallback(t *testing.T) {
	d := New()

	// 1. POST /v1/messages preserves anthropic-version & anthropic-beta, strips both x-api-key and Bearer.
	reqBody := []byte(`{"model":"claude-sonnet-4-6","stream":true,"messages":[{"role":"user","content":"hi"}]}`)
	req := httptest.NewRequest(http.MethodPost, "/v1/messages", strings.NewReader(string(reqBody)))
	req.Header.Set("Authorization", "Bearer sk-ns-claude-code-token")
	req.Header.Set("anthropic-version", "2023-06-01")
	req.Header.Set("anthropic-beta", "prompt-caching-2024-07-31")

	match, ok := d.Match(req)
	if !ok || match.Endpoint != spi.EndpointGenerate || !match.Billable {
		t.Fatalf("unexpected match: %+v ok=%v", match, ok)
	}
	if key, ok := d.ExtractGatewayKey(req); !ok || key != "sk-ns-claude-code-token" {
		t.Fatalf("ExtractGatewayKey: %q ok=%v", key, ok)
	}

	upReq, upBody, isStream, err := d.PrepareUpstreamRequest(context.Background(), req, match, reqBody, "https://api.deepseek.com/anthropic", "deepseek-chat")
	if err != nil {
		t.Fatal(err)
	}
	if !isStream || upReq.URL.String() != "https://api.deepseek.com/anthropic/v1/messages" {
		t.Fatalf("unexpected upReq: stream=%v url=%s", isStream, upReq.URL.String())
	}
	if upReq.Header.Get("Authorization") != "" || upReq.Header.Get("x-api-key") != "" {
		t.Fatal("gateway auth headers must be stripped")
	}
	if upReq.Header.Get("anthropic-beta") != "prompt-caching-2024-07-31" {
		t.Fatal("anthropic-beta must be preserved")
	}
	if gjson.GetBytes(upBody, "model").String() != "deepseek-chat" {
		t.Fatalf("expected rewritten model, got %s", string(upBody))
	}

	// 2. Parallel additive cache accounting from message_start + message_delta.
	tap := d.NewStreamTap(true, spi.EndpointGenerate, upBody)
	tap.OnChunk([]byte("event: message_start\ndata: {\"type\":\"message_start\",\"message\":{\"usage\":{\"input_tokens\":250,\"cache_read_input_tokens\":5000,\"cache_creation_input_tokens\":1200}}}\n\n"))
	tap.OnChunk([]byte("event: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"delta\":{\"type\":\"text_delta\",\"text\":\"Here is a response.\"}}\n\n"))
	tap.OnChunk([]byte("event: message_delta\ndata: {\"type\":\"message_delta\",\"usage\":{\"output_tokens\":88}}\n\n"))
	usage, _, hasUsage := tap.Result()
	if !hasUsage {
		t.Fatal("expected hasUsage=true")
	}
	if usage.InputTokens != 250 || usage.CacheReadTokens != 5000 || usage.CacheWriteTokens != 1200 || usage.OutputTokens != 88 {
		t.Fatalf("unexpected anthropic parallel usage: %+v", usage)
	}

	// 3. Mid-stream abort preserves real message_start input tokens and estimates output tokens!
	abortTap := d.NewStreamTap(true, spi.EndpointGenerate, upBody)
	abortTap.OnChunk([]byte("event: message_start\ndata: {\"type\":\"message_start\",\"message\":{\"usage\":{\"input_tokens\":300,\"cache_read_input_tokens\":900}}}\n\n"))
	abortTap.OnChunk([]byte("event: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"delta\":{\"type\":\"text_delta\",\"text\":\"Partial answer before Ctrl+C interrupt!\"}}\n\n"))
	if _, _, has := abortTap.Result(); has {
		t.Fatal("aborted stream without message_delta should report hasUsage=false")
	}
	est := abortTap.EstimateOnAbort(upBody)
	if !est.IsEstimated || est.InputTokens != 300 || est.CacheReadTokens != 900 || est.OutputTokens <= 0 {
		t.Fatalf("unexpected abort estimate: %+v", est)
	}

	// 4. count_tokens is non-billable.
	ctReq := httptest.NewRequest(http.MethodPost, "/v1/messages/count_tokens", nil)
	ctMatch, ok := d.Match(ctReq)
	if !ok || ctMatch.Endpoint != spi.EndpointCountTokens || ctMatch.Billable {
		t.Fatalf("unexpected count_tokens match: %+v ok=%v", ctMatch, ok)
	}

	// 5. Overloaded error (529) maps to channel failure; rate_limit_error maps to model lockout.
	ce := d.ClassifyError(529, http.Header{}, []byte(`{"type":"error","error":{"type":"overloaded_error","message":"Overloaded"}}`))
	if ce.Action != spi.ErrChannelFailure {
		t.Fatalf("expected ErrChannelFailure for overloaded_error, got %+v", ce)
	}
	ceRL := d.ClassifyError(http.StatusTooManyRequests, http.Header{}, []byte(`{"type":"error","error":{"type":"rate_limit_error","message":"Rate limited"}}`))
	if ceRL.Action != spi.ErrModelLockout {
		t.Fatalf("expected ErrModelLockout for rate_limit_error, got %+v", ceRL)
	}
	ceModel := d.ClassifyError(http.StatusNotFound, http.Header{}, []byte(`{"type":"error","error":{"type":"not_found_error","message":"model: claude-opus-99"}}`))
	if ceModel.Action != spi.ErrModelLockout {
		t.Fatalf("expected ErrModelLockout for model not_found_error, got %+v", ceModel)
	}
}

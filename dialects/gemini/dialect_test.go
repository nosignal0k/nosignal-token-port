package gemini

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

func TestGeminiMatchPathRewriteQueryStripAndUsage(t *testing.T) {
	d := New()

	// 1. streamGenerateContent: strips ?key= while keeping ?alt=sse, rewrites model in URL path.
	reqBody := []byte(`{"contents":[{"parts":[{"text":"hello"}]}]}`)
	req := httptest.NewRequest(http.MethodPost, "/v1beta/models/gemini-2.5-pro:streamGenerateContent?alt=sse&key=sk-ns-gw-key", strings.NewReader(string(reqBody)))

	match, ok := d.Match(req)
	if !ok || match.Endpoint != spi.EndpointGenerate || !match.StreamHint || !match.Billable || match.ModelInPath != "gemini-2.5-pro" {
		t.Fatalf("unexpected gemini match: %+v ok=%v", match, ok)
	}
	if key, ok := d.ExtractGatewayKey(req); !ok || key != "sk-ns-gw-key" {
		t.Fatalf("ExtractGatewayKey from query failed: %q ok=%v", key, ok)
	}

	upReq, _, isStream, err := d.PrepareUpstreamRequest(context.Background(), req, match, reqBody, "https://generativelanguage.googleapis.com", "gemini-2.5-flash")
	if err != nil {
		t.Fatal(err)
	}
	if !isStream {
		t.Fatal("expected isStream=true")
	}
	if strings.Contains(upReq.URL.RawQuery, "key=") {
		t.Fatalf("gateway ?key= must be stripped, got query %q", upReq.URL.RawQuery)
	}
	if upReq.URL.Query().Get("alt") != "sse" {
		t.Fatalf("expected ?alt=sse preserved, got %q", upReq.URL.RawQuery)
	}
	if !strings.Contains(upReq.URL.Path, "/v1beta/models/gemini-2.5-flash:streamGenerateContent") {
		t.Fatalf("expected rewritten path model, got %q", upReq.URL.Path)
	}

	// 2. StreamTap extracts usageMetadata including thoughtsTokenCount & subtractive cachedContentTokenCount.
	tap := d.NewStreamTap(true, spi.EndpointGenerate, reqBody)
	tap.OnChunk([]byte("data: {\"candidates\":[{\"content\":{\"parts\":[{\"text\":\"Hi!\"}]}}],\"usageMetadata\":{\"promptTokenCount\":800,\"cachedContentTokenCount\":300,\"candidatesTokenCount\":120,\"thoughtsTokenCount\":90}}\n\n"))
	usage, _, hasUsage := tap.Result()
	if !hasUsage || usage.InputTokens != 500 || usage.CacheReadTokens != 300 || usage.OutputTokens != 120 || usage.ReasoningTokens != 90 {
		t.Fatalf("unexpected gemini usage: %+v has=%v", usage, hasUsage)
	}

	// 3. /v1beta/interactions model rewrite in JSON body.
	interBody := []byte(`{"model":"gemini-2.5-pro","input":"hello"}`)
	interReq := httptest.NewRequest(http.MethodPost, "/v1beta/interactions", strings.NewReader(string(interBody)))
	mInter, ok := d.Match(interReq)
	if !ok || mInter.Endpoint != spi.EndpointGenerate || !mInter.Billable {
		t.Fatalf("unexpected interactions match: %+v ok=%v", mInter, ok)
	}
	_, outInterBody, _, err := d.PrepareUpstreamRequest(context.Background(), interReq, mInter, interBody, "https://generativelanguage.googleapis.com", "gemini-2.5-flash")
	if err != nil {
		t.Fatal(err)
	}
	if gjson.GetBytes(outInterBody, "model").String() != "gemini-2.5-flash" {
		t.Fatalf("expected rewritten interaction model, got %s", string(outInterBody))
	}

	// 4. countTokens is non-billable and matches both v1 and v1beta.
	ctReq := httptest.NewRequest(http.MethodPost, "/v1/models/gemini-2.5-pro:countTokens", nil)
	mCT, ok := d.Match(ctReq)
	if !ok || mCT.Endpoint != spi.EndpointCountTokens || mCT.Billable {
		t.Fatalf("unexpected countTokens match: %+v ok=%v", mCT, ok)
	}

	// 5. RESOURCE_EXHAUSTED with retryDelay maps to model lockout; PERMISSION_DENIED maps to quarantine.
	ce := d.ClassifyError(http.StatusTooManyRequests, http.Header{}, []byte(`{"error":{"code":429,"status":"RESOURCE_EXHAUSTED","details":[{"retryDelay":"42s"}]}}`))
	if ce.Action != spi.ErrModelLockout || ce.RetryAfter != 42*time.Second {
		t.Fatalf("unexpected gemini 429 classification: %+v", ce)
	}
	ceNotFound := d.ClassifyError(http.StatusNotFound, http.Header{}, []byte(`{"error":{"code":404,"status":"NOT_FOUND","message":"models/gemini-99 is not found"}}`))
	if ceNotFound.Action != spi.ErrModelLockout {
		t.Fatalf("expected ErrModelLockout for model NOT_FOUND, got %+v", ceNotFound)
	}
	cePerm := d.ClassifyError(http.StatusForbidden, http.Header{}, []byte(`{"error":{"code":403,"status":"PERMISSION_DENIED"}}`))
	if cePerm.Action != spi.ErrCredQuarantine {
		t.Fatalf("expected ErrCredQuarantine for PERMISSION_DENIED, got %+v", cePerm)
	}
}

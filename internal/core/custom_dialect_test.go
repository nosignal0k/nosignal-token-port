package core

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/nosignal0k/nosignal-token-port/dialects/base"
	"github.com/nosignal0k/nosignal-token-port/internal/security"
	"github.com/nosignal0k/nosignal-token-port/internal/store"
	"github.com/nosignal0k/nosignal-token-port/pkg/spi"
	"github.com/tidwall/gjson"
	"github.com/tidwall/sjson"
)

// acmeDialect demonstrates a minimal (<120 lines) 4th custom protocol mounted via
// BaseHTTPDialect + Registry.RegisterDialect with ZERO changes to core files.
type acmeDialect struct {
	base.BaseHTTPDialect
}

func (acmeDialect) Name() string { return "acme" }

func (acmeDialect) Match(r *http.Request) (spi.RouteMatch, bool) {
	if r.Method == http.MethodPost && r.URL.Path == "/acme/v1/infer" {
		return spi.RouteMatch{DialectName: "acme", Endpoint: spi.EndpointGenerate, Billable: true}, true
	}
	return spi.RouteMatch{}, false
}

func (acmeDialect) ExtractGatewayKey(r *http.Request) (string, bool) {
	k := strings.TrimSpace(r.Header.Get("X-Acme-Key"))
	return k, k != ""
}

func (acmeDialect) ExtractModel(_ *http.Request, _ spi.RouteMatch, body []byte) (string, error) {
	m := gjson.GetBytes(body, "engine").String()
	if m == "" {
		return "", errors.New("missing engine")
	}
	return m, nil
}

func (acmeDialect) PrepareUpstreamRequest(ctx context.Context, inReq *http.Request, _ spi.RouteMatch, body []byte, baseURL, targetModel string) (*http.Request, []byte, bool, error) {
	outBody, err := sjson.SetBytes(body, "engine", targetModel)
	if err != nil {
		return nil, nil, false, err
	}
	u, err := base.JoinBaseURL(baseURL, inReq.URL.Path, inReq.URL.RawQuery)
	if err != nil {
		return nil, nil, false, err
	}
	req, err := http.NewRequestWithContext(ctx, inReq.Method, u, bytes.NewReader(outBody))
	if err != nil {
		return nil, nil, false, err
	}
	base.CopyFilteredHeaders(req.Header, inReq.Header, "x-acme-key")
	return req, outBody, false, nil
}

func (acmeDialect) NewStreamTap(_ bool, _ spi.EndpointKind, _ []byte) spi.StreamTap {
	return &acmeTap{}
}

func (acmeDialect) UpstreamModelsRequest(ctx context.Context, baseURL string) (*http.Request, error) {
	return http.NewRequestWithContext(ctx, http.MethodGet, baseURL+"/acme/v1/models", nil)
}

func (acmeDialect) ParseUpstreamModels(_ []byte) ([]string, error) { return nil, nil }

func (acmeDialect) FormatModelsResponse(models []string) (string, []byte, error) {
	b, err := json.Marshal(map[string]any{"engines": models})
	return "application/json", b, err
}

type acmeTap struct {
	usage spi.TokenUsage
	has   bool
}

func (t *acmeTap) OnChunk(_ []byte) {}
func (t *acmeTap) OnResponseBody(body []byte) {
	t.usage = spi.TokenUsage{
		InputTokens:  gjson.GetBytes(body, "metrics.in").Int(),
		OutputTokens: gjson.GetBytes(body, "metrics.out").Int(),
	}
	t.has = t.usage.TotalTokens() > 0
}
func (t *acmeTap) Result() (spi.TokenUsage, string, bool)       { return t.usage, "", t.has }
func (t *acmeTap) EstimateOnAbort(reqBody []byte) spi.TokenUsage { return spi.TokenUsage{InputTokens: base.EstimateRequestBodyTokens(reqBody), IsEstimated: true} }

func TestCustomFourthDialectZeroIntrusionExtension(t *testing.T) {
	gwKey, _ := security.GenerateAccessKey()

	primary := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
		_, _ = io.WriteString(w, `{"error":"busy"}`)
	}))
	defer primary.Close()

	backup := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-Acme-Key") != "" || r.Header.Get("Authorization") != "Bearer sk-acme-2" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		b, _ := io.ReadAll(r.Body)
		if gjson.GetBytes(b, "engine").String() != "acme-xl-v2" {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"answer":"ok","metrics":{"in":77,"out":33}}`)
	}))
	defer backup.Close()

	yamlCfg := fmt.Sprintf(`
security:
  allow_private_upstreams: true
access_keys:
  - id: "key-acme"
    name: "acme-dev"
    key: %q
channels:
  - id: "ch-acme-1"
    name: "acme-primary"
    dialect: "acme"
    base_url: %q
    priority: 1
    models: ["acme-xl"]
    credentials:
      - id: "cred-acme-1"
        name: "a1"
        api_key: "sk-acme-1"
  - id: "ch-acme-2"
    name: "acme-backup"
    dialect: "acme"
    base_url: %q
    priority: 2
    model_mapping:
      "acme-xl": "acme-xl-v2"
    credentials:
      - id: "cred-acme-2"
        name: "a2"
        api_key: "sk-acme-2"
`, gwKey, primary.URL, backup.URL)

	pipe, st, bus, _, reg := setupTestGateway(t, yamlCfg)
	// Register 4th custom dialect with ZERO modifications to microkernel core!
	reg.RegisterDialect(acmeDialect{})

	gw := httptest.NewServer(pipe)
	defer gw.Close()

	req, _ := http.NewRequest(http.MethodPost, gw.URL+"/acme/v1/infer", strings.NewReader(`{"engine":"acme-xl","prompt":"hello"}`))
	req.Header.Set("X-Acme-Key", gwKey)
	resp, err := http.DefaultClient.Do(req)
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("custom dialect request failed: resp=%v err=%v", resp, err)
	}
	_, _ = io.ReadAll(resp.Body)
	resp.Body.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	_ = bus.Close(ctx)

	logs, err := st.ListUsageLogs(context.Background(), store.UsageLogFilter{Limit: 10})
	if err != nil || len(logs) != 1 {
		t.Fatalf("expected 1 acme usage log, got len=%d err=%v", len(logs), err)
	}
	if logs[0].DialectName != "acme" || logs[0].ModelActual != "acme-xl-v2" || logs[0].InputTokens != 77 || logs[0].OutputTokens != 33 {
		t.Fatalf("unexpected acme usage log: %+v", logs[0])
	}
}

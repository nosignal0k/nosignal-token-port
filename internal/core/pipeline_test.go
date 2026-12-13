package core

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/nosignal0k/nosignal-token-port/dialects/anthropic"
	"github.com/nosignal0k/nosignal-token-port/dialects/gemini"
	"github.com/nosignal0k/nosignal-token-port/dialects/openai"
	"github.com/nosignal0k/nosignal-token-port/extensions/debugtap"
	"github.com/nosignal0k/nosignal-token-port/internal/accounting"
	"github.com/nosignal0k/nosignal-token-port/internal/config"
	"github.com/nosignal0k/nosignal-token-port/internal/resilience"
	"github.com/nosignal0k/nosignal-token-port/internal/security"
	"github.com/nosignal0k/nosignal-token-port/internal/store"
	"github.com/nosignal0k/nosignal-token-port/pkg/quotamath"
	"github.com/nosignal0k/nosignal-token-port/pkg/spi"
	"github.com/tidwall/gjson"
)

func setupTestGateway(t *testing.T, yamlBody string) (*Pipeline, *store.SQLiteStore, *accounting.Bus, *resilience.Tracker, *Registry) {
	t.Helper()

	cfg, err := config.Parse([]byte(yamlBody))
	if err != nil {
		t.Fatalf("config.Parse: %v", err)
	}
	mk, err := security.DeriveMasterKeys("0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef")
	if err != nil {
		t.Fatal(err)
	}
	st, err := store.OpenSQLite(filepath.Join(t.TempDir(), "gw.db"))
	if err != nil {
		t.Fatalf("OpenSQLite: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })

	if _, err := st.SeedIfEmpty(context.Background(), cfg, mk); err != nil {
		t.Fatalf("SeedIfEmpty: %v", err)
	}

	reg := NewRegistry()
	reg.RegisterDialect(openai.New())
	reg.RegisterDialect(anthropic.New())
	reg.RegisterDialect(gemini.New())
	reg.RegisterAuthenticator(NewStaticAPIKeyAuthenticator())
	reg.SetRoutingPolicy(NewPriorityRelayPolicy())
	reg.SetTranslator(spi.NewNoopTranslator())

	snaps := NewSnapshotManager()
	if _, err := snaps.BuildAndStoreFromStore(context.Background(), cfg, mk, st); err != nil {
		t.Fatalf("BuildAndStoreFromStore: %v", err)
	}

	tracker := resilience.NewTracker(resilience.Config{
		ChannelBreakerThreshold: cfg.Resilience.ChannelBreakerThreshold,
		ChannelBreakerOpen:      time.Duration(cfg.Resilience.ChannelBreakerOpenSec) * time.Second,
		DefaultCooldown:         time.Duration(cfg.Resilience.DefaultCooldownSec) * time.Second,
	})

	sink := accounting.NewSQLiteBatchSink(st, cfg.Location, 10, 20*time.Millisecond, nil)
	bus := accounting.NewBus(1024, []spi.UsageSink{sink}, nil)
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		_ = bus.Close(ctx)
	})

	pipe := NewPipeline(PipelineDeps{
		Registry:    reg,
		Snapshots:   snaps,
		Tracker:     tracker,
		AuthLimiter: security.NewAuthFailLimiter(cfg.Security.AuthFailBanThreshold, time.Duration(cfg.Security.AuthFailBanSeconds)*time.Second),
		Bus:         bus,
		Store:       st,
	})
	return pipe, st, bus, tracker, reg
}

func TestPipelineThreeDialectsFailoverAffinityAndNonBillable(t *testing.T) {
	gwKey, _ := security.GenerateAccessKey()

	// Primary OpenAI upstream returns 429 on deepseek-chat (triggers priority relay to Aliyun!).
	var oaiPrimaryHits atomic.Int32
	oaiPrimary := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		oaiPrimaryHits.Add(1)
		if r.URL.Path == "/v1/responses" {
			w.Header().Set("Content-Type", "text/event-stream")
			w.WriteHeader(http.StatusOK)
			_, _ = io.WriteString(w, "event: response.created\ndata: {\"type\":\"response.created\",\"response\":{\"id\":\"resp_sticky_99\"}}\n\n")
			_, _ = io.WriteString(w, "event: response.completed\ndata: {\"type\":\"response.completed\",\"response\":{\"id\":\"resp_sticky_99\",\"usage\":{\"input_tokens\":50,\"output_tokens\":25}}}\n\n")
			return
		}
		if r.URL.Path == "/v1/responses/resp_sticky_99" {
			if r.Header.Get("Authorization") != "Bearer sk-oai-primary" {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{"id":"resp_sticky_99","status":"completed"}`)
			return
		}
		// Chat completions: return 429 to trigger pre-first-byte failover!
		w.Header().Set("Retry-After", "30")
		w.WriteHeader(http.StatusTooManyRequests)
		_, _ = io.WriteString(w, `{"error":{"type":"rate_limit_exceeded","message":"slow down"}}`)
	}))
	defer oaiPrimary.Close()

	// Secondary OpenAI upstream (Aliyun Bailian) expects rewritten model deepseek-v3!
	var aliyunModelSeen atomic.Value
	aliyunUp := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		aliyunModelSeen.Store(gjson.GetBytes(b, "model").String())
		if r.Header.Get("Authorization") != "Bearer sk-aliyun-backup" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		w.Header().Set("Content-Type", "text/event-stream")
		w.WriteHeader(http.StatusOK)
		fl, _ := w.(http.Flusher)
		_, _ = io.WriteString(w, "data: {\"choices\":[{\"delta\":{\"content\":\"from aliyun\"}}]}\n\n")
		if fl != nil {
			fl.Flush()
		}
		_, _ = io.WriteString(w, "data: {\"usage\":{\"prompt_tokens\":100,\"prompt_tokens_details\":{\"cached_tokens\":40},\"completion_tokens\":30}}\n\ndata: [DONE]\n\n")
	}))
	defer aliyunUp.Close()

	// Anthropic upstream: /v1/messages (streaming) and /v1/messages/count_tokens (non-billable).
	antUp := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("x-api-key") != "sk-ant-real" || r.Header.Get("Authorization") != "" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		if r.URL.Path == "/v1/messages/count_tokens" {
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{"input_tokens":42}`)
			return
		}
		w.Header().Set("Content-Type", "text/event-stream")
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, "event: message_start\ndata: {\"type\":\"message_start\",\"message\":{\"usage\":{\"input_tokens\":80,\"cache_read_input_tokens\":20,\"cache_creation_input_tokens\":15}}}\n\n")
		_, _ = io.WriteString(w, "event: message_delta\ndata: {\"type\":\"message_delta\",\"usage\":{\"output_tokens\":35}}\n\n")
	}))
	defer antUp.Close()

	// Gemini upstream: :streamGenerateContent and :countTokens (verify ?key= stripped, x-goog-api-key injected).
	gemUp := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("x-goog-api-key") != "AIza-real-gemini" || r.URL.Query().Has("key") {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		if strings.HasSuffix(r.URL.Path, ":countTokens") {
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{"totalTokens":18}`)
			return
		}
		w.Header().Set("Content-Type", "text/event-stream")
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, "data: {\"candidates\":[{\"content\":{\"parts\":[{\"text\":\"gemini ok\"}]}}],\"usageMetadata\":{\"promptTokenCount\":200,\"cachedContentTokenCount\":50,\"candidatesTokenCount\":60,\"thoughtsTokenCount\":25}}\n\n")
	}))
	defer gemUp.Close()

	yamlCfg := fmt.Sprintf(`
security:
  allow_private_upstreams: true
access_keys:
  - id: "key-team"
    name: "team-dev"
    owner: "alice"
    key: %q
channels:
  - id: "ch-oai-1"
    name: "deepseek-official"
    dialect: "openai"
    base_url: %q
    priority: 1
    models: ["deepseek-chat", "gpt-5"]
    credentials:
      - id: "cred-oai-1"
        name: "oai-primary"
        api_key: "sk-oai-primary"
  - id: "ch-oai-2"
    name: "aliyun-bailian"
    dialect: "openai"
    base_url: %q
    priority: 2
    model_mapping:
      "deepseek-chat": "deepseek-v3"
    credentials:
      - id: "cred-aliyun-1"
        name: "aliyun-backup"
        api_key: "sk-aliyun-backup"
  - id: "ch-ant-1"
    name: "anthropic-official"
    dialect: "anthropic"
    base_url: %q
    priority: 1
    models: ["claude-sonnet-4-6"]
    credentials:
      - id: "cred-ant-1"
        name: "ant-1"
        api_key: "sk-ant-real"
  - id: "ch-gem-1"
    name: "gemini-official"
    dialect: "gemini"
    base_url: %q
    priority: 1
    models: ["gemini-2.5-pro"]
    credentials:
      - id: "cred-gem-1"
        name: "gem-1"
        api_key: "AIza-real-gemini"
`, gwKey, oaiPrimary.URL, aliyunUp.URL, antUp.URL, gemUp.URL)

	pipe, st, bus, tracker, _ := setupTestGateway(t, yamlCfg)
	gw := httptest.NewServer(pipe)
	defer gw.Close()

	// 1. OpenAI Responses POST -> creates sticky affinity, then GET /v1/responses/resp_sticky_99 hits exact primary cred!
	req1, _ := http.NewRequest(http.MethodPost, gw.URL+"/v1/responses", strings.NewReader(`{"model":"gpt-5","stream":true,"input":"hi"}`))
	req1.Header.Set("Authorization", "Bearer "+gwKey)
	resp1, err := http.DefaultClient.Do(req1)
	if err != nil || resp1.StatusCode != http.StatusOK {
		t.Fatalf("responses POST failed: status=%v err=%v", resp1, err)
	}
	_, _ = io.ReadAll(resp1.Body)
	resp1.Body.Close()

	reqLookup, _ := http.NewRequest(http.MethodGet, gw.URL+"/v1/responses/resp_sticky_99", nil)
	reqLookup.Header.Set("Authorization", "Bearer "+gwKey)
	respLookup, err := http.DefaultClient.Do(reqLookup)
	if err != nil || respLookup.StatusCode != http.StatusOK {
		t.Fatalf("responses GET affinity failed: status=%v err=%v", respLookup, err)
	}
	respLookup.Body.Close()

	// 2. OpenAI Chat Completions: primary returns 429 -> seamless pre-first-byte failover to Aliyun with rewritten deepseek-v3!
	req2, _ := http.NewRequest(http.MethodPost, gw.URL+"/v1/chat/completions", strings.NewReader(`{"model":"deepseek-chat","stream":true,"messages":[{"role":"user","content":"hi"}]}`))
	req2.Header.Set("Authorization", "Bearer "+gwKey)
	resp2, err := http.DefaultClient.Do(req2)
	if err != nil || resp2.StatusCode != http.StatusOK {
		t.Fatalf("failover chat failed: resp=%v err=%v", resp2, err)
	}
	body2, _ := io.ReadAll(resp2.Body)
	resp2.Body.Close()
	if !strings.Contains(string(body2), "from aliyun") {
		t.Fatalf("expected response from aliyun fallback, got %q", string(body2))
	}
	if got := aliyunModelSeen.Load(); got != "deepseek-v3" {
		t.Fatalf("expected rewritten model deepseek-v3 at aliyun, got %v", got)
	}
	if tracker.IsModelAvailable("cred-oai-1", "deepseek-chat") {
		t.Fatalf("expected (cred-oai-1, deepseek-chat) locked out after 429")
	}
	if cs := tracker.CredentialStatus("cred-oai-1"); cs.State != resilience.StateHealthy {
		t.Fatalf("expected cred-oai-1 itself to remain HEALTHY under anti-collateral model lockout, got %+v", cs)
	}

	// 3. Anthropic streaming + non-billable count_tokens.
	req3, _ := http.NewRequest(http.MethodPost, gw.URL+"/v1/messages", strings.NewReader(`{"model":"claude-sonnet-4-6","stream":true,"messages":[{"role":"user","content":"hi"}]}`))
	req3.Header.Set("Authorization", "Bearer "+gwKey)
	req3.Header.Set("anthropic-version", "2023-06-01")
	resp3, err := http.DefaultClient.Do(req3)
	if err != nil || resp3.StatusCode != http.StatusOK {
		t.Fatalf("anthropic messages failed: resp=%v err=%v", resp3, err)
	}
	_, _ = io.ReadAll(resp3.Body)
	resp3.Body.Close()

	req3ct, _ := http.NewRequest(http.MethodPost, gw.URL+"/v1/messages/count_tokens", strings.NewReader(`{"model":"claude-sonnet-4-6","messages":[{"role":"user","content":"hi"}]}`))
	req3ct.Header.Set("x-api-key", gwKey)
	req3ct.Header.Set("anthropic-version", "2023-06-01")
	resp3ct, err := http.DefaultClient.Do(req3ct)
	if err != nil || resp3ct.StatusCode != http.StatusOK {
		t.Fatalf("anthropic count_tokens failed: resp=%v err=%v", resp3ct, err)
	}
	resp3ct.Body.Close()

	// 4. Gemini streaming + non-billable countTokens (with ?key= stripped).
	req4, _ := http.NewRequest(http.MethodPost, gw.URL+"/v1beta/models/gemini-2.5-pro:streamGenerateContent?alt=sse&key="+gwKey, strings.NewReader(`{"contents":[{"parts":[{"text":"hi"}]}]}`))
	resp4, err := http.DefaultClient.Do(req4)
	if err != nil || resp4.StatusCode != http.StatusOK {
		t.Fatalf("gemini stream failed: resp=%v err=%v", resp4, err)
	}
	_, _ = io.ReadAll(resp4.Body)
	resp4.Body.Close()

	req4ct, _ := http.NewRequest(http.MethodPost, gw.URL+"/v1beta/models/gemini-2.5-pro:countTokens?key="+gwKey, strings.NewReader(`{"contents":[{"parts":[{"text":"hi"}]}]}`))
	resp4ct, err := http.DefaultClient.Do(req4ct)
	if err != nil || resp4ct.StatusCode != http.StatusOK {
		t.Fatalf("gemini countTokens failed: resp=%v err=%v", resp4ct, err)
	}
	resp4ct.Body.Close()

	// Flush accounting bus and verify ONLY the 4 billable generate requests were persisted (NOT count_tokens / GET responses)!
	closeCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	if err := bus.Close(closeCtx); err != nil {
		t.Fatalf("bus.Close: %v", err)
	}

	logs, err := st.ListUsageLogs(context.Background(), store.UsageLogFilter{Limit: 20})
	if err != nil {
		t.Fatalf("ListUsageLogs: %v", err)
	}
	if len(logs) != 4 {
		t.Fatalf("expected exactly 4 billable usage_logs (count_tokens & response lookup excluded), got %d: %+v", len(logs), logs)
	}
}

func TestPipelineMidStreamAbortNoRetryAndEstimation(t *testing.T) {
	gwKey, _ := security.GenerateAccessKey()

	var primaryCalls atomic.Int32
	var secondaryCalls atomic.Int32

	// Primary sends HTTP 200 + first SSE chunk, then abruptly drops connection without usage frame!
	primary := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		primaryCalls.Add(1)
		w.Header().Set("Content-Type", "text/event-stream")
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, "data: {\"choices\":[{\"delta\":{\"content\":\"Partial output streamed before abrupt drop.\"}}]}\n\n")
		if fl, ok := w.(http.Flusher); ok {
			fl.Flush()
		}
		// Hijack and close abruptly without [DONE] or usage.
		if hj, ok := w.(http.Hijacker); ok {
			if conn, _, err := hj.Hijack(); err == nil {
				_ = conn.Close()
			}
		}
	}))
	defer primary.Close()

	secondary := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		secondaryCalls.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer secondary.Close()

	yamlCfg := fmt.Sprintf(`
security:
  allow_private_upstreams: true
access_keys:
  - id: "key-abort"
    name: "abort-user"
    key: %q
channels:
  - id: "ch-1"
    name: "primary"
    dialect: "openai"
    base_url: %q
    priority: 1
    models: ["gpt-4o"]
    credentials:
      - id: "cred-1"
        name: "c1"
        api_key: "sk-p1"
  - id: "ch-2"
    name: "secondary"
    dialect: "openai"
    base_url: %q
    priority: 2
    models: ["gpt-4o"]
    credentials:
      - id: "cred-2"
        name: "c2"
        api_key: "sk-p2"
`, gwKey, primary.URL, secondary.URL)

	pipe, st, bus, _, _ := setupTestGateway(t, yamlCfg)
	gw := httptest.NewServer(pipe)
	defer gw.Close()

	req, _ := http.NewRequest(http.MethodPost, gw.URL+"/v1/chat/completions", strings.NewReader(`{"model":"gpt-4o","stream":true,"messages":[{"role":"user","content":"write a long story"}]}`))
	req.Header.Set("Authorization", "Bearer "+gwKey)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("Do: %v", err)
	}
	_, _ = io.ReadAll(resp.Body)
	resp.Body.Close()

	if primaryCalls.Load() != 1 || secondaryCalls.Load() != 0 {
		t.Fatalf("must NEVER retry after first byte written: primary=%d secondary=%d", primaryCalls.Load(), secondaryCalls.Load())
	}

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	_ = bus.Close(ctx)

	logs, err := st.ListUsageLogs(context.Background(), store.UsageLogFilter{Limit: 10})
	if err != nil || len(logs) != 1 {
		t.Fatalf("expected 1 estimated usage log, got len=%d err=%v", len(logs), err)
	}
	if !logs[0].IsEstimated || logs[0].OutputTokens <= 0 || logs[0].InputTokens <= 0 {
		t.Fatalf("expected is_estimated=true with positive tokens, got %+v", logs[0])
	}
}

type crossDialectPolicy struct{}

func (crossDialectPolicy) Name() string { return "force_cross_dialect" }
func (crossDialectPolicy) Select(_ context.Context, _ spi.RouteRequest, candidates []spi.Candidate) []spi.Candidate {
	out := append([]spi.Candidate(nil), candidates...)
	for i := range out {
		out[i].Dialect = "anthropic" // Deliberately force mismatch against inbound openai!
	}
	return out
}

func TestPipelineNoopTranslatorReturns501OnHeterogeneousRoute(t *testing.T) {
	gwKey, _ := security.GenerateAccessKey()
	yamlCfg := fmt.Sprintf(`
security:
  allow_private_upstreams: true
access_keys:
  - id: "key-het"
    name: "het-user"
    key: %q
channels:
  - id: "ch-1"
    name: "oai"
    dialect: "openai"
    base_url: "https://api.openai.com"
    models: ["gpt-4o"]
    credentials:
      - id: "cred-1"
        name: "c1"
        api_key: "sk-test"
`, gwKey)

	pipe, _, _, _, reg := setupTestGateway(t, yamlCfg)
	reg.SetRoutingPolicy(crossDialectPolicy{})

	gw := httptest.NewServer(pipe)
	defer gw.Close()

	req, _ := http.NewRequest(http.MethodPost, gw.URL+"/v1/chat/completions", strings.NewReader(`{"model":"gpt-4o","messages":[{"role":"user","content":"hi"}]}`))
	req.Header.Set("Authorization", "Bearer "+gwKey)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("Do: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusNotImplemented {
		t.Fatalf("expected HTTP 501 from NoopTranslator, got %d", resp.StatusCode)
	}
}

func TestPipelinePerModelLockoutDoesNotHarmSiblingModel(t *testing.T) {
	var primaryOpusHits, primaryHaikuHits, backupOpusHits atomic.Int32

	primary := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		if strings.Contains(string(body), "model-a") {
			primaryOpusHits.Add(1)
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("Retry-After", "60")
			w.WriteHeader(http.StatusTooManyRequests)
			_, _ = w.Write([]byte(`{"error":{"type":"rate_limit_exceeded","message":"model-a 429"}}`))
			return
		}
		primaryHaikuHits.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"id":"ok-b","choices":[{"message":{"content":"primary-b"}}],"usage":{"prompt_tokens":5,"completion_tokens":3}}`))
	}))
	defer primary.Close()

	backup := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		backupOpusHits.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"id":"ok-a-bak","choices":[{"message":{"content":"backup-a"}}],"usage":{"prompt_tokens":5,"completion_tokens":3}}`))
	}))
	defer backup.Close()

	gwKey, _ := security.GenerateAccessKey()
	yamlCfg := fmt.Sprintf(`
security:
  allow_private_upstreams: true
access_keys:
  - id: "key-ml"
    name: "ml-user"
    key: %q
channels:
  - id: "ch-p1"
    name: "primary"
    dialect: "openai"
    base_url: %q
    priority: 1
    models: ["model-a", "model-b"]
    credentials:
      - id: "cred-p1"
        name: "c1"
        api_key: "sk-p1"
  - id: "ch-p2"
    name: "backup"
    dialect: "openai"
    base_url: %q
    priority: 2
    models: ["model-a"]
    credentials:
      - id: "cred-p2"
        name: "c2"
        api_key: "sk-p2"
`, gwKey, primary.URL, backup.URL)

	pipe, _, _, _, _ := setupTestGateway(t, yamlCfg)
	gw := httptest.NewServer(pipe)
	defer gw.Close()

	call := func(model string) string {
		req, _ := http.NewRequest(http.MethodPost, gw.URL+"/v1/chat/completions", strings.NewReader(`{"model":"`+model+`","messages":[{"role":"user","content":"hi"}]}`))
		req.Header.Set("Authorization", "Bearer "+gwKey)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("Do(%s): %v", model, err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("model %s unexpected status %d: %s", model, resp.StatusCode, string(b))
		}
		return string(b)
	}

	// 1. model-a hits 429 on primary -> locks (cred-p1, model-a) -> fails over to backup.
	if got := call("model-a"); !strings.Contains(got, "backup-a") {
		t.Fatalf("expected backup-a, got %s", got)
	}
	// 2. Second model-a request skips primary entirely (still locked!).
	if got := call("model-a"); !strings.Contains(got, "backup-a") {
		t.Fatalf("expected backup-a on 2nd call, got %s", got)
	}
	if primaryOpusHits.Load() != 1 || backupOpusHits.Load() != 2 {
		t.Fatalf("expected primaryOpusHits=1 backupOpusHits=2, got %d / %d", primaryOpusHits.Load(), backupOpusHits.Load())
	}

	// 3. Sibling model-b on the SAME primary credential STILL routes directly to primary!
	if got := call("model-b"); !strings.Contains(got, "primary-b") {
		t.Fatalf("expected primary-b, got %s", got)
	}
	if primaryHaikuHits.Load() != 1 {
		t.Fatalf("expected primaryHaikuHits=1, got %d", primaryHaikuHits.Load())
	}
}

func TestPipelineNanoUSDBillingAndBudgetEnforcement(t *testing.T) {
	ctx := context.Background()
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		model := "gpt-priced"
		if strings.Contains(string(body), "gpt-unpriced") {
			model = "gpt-unpriced"
		}
		w.Header().Set("Content-Type", "application/json")
		// 1M prompt tokens (500k cached, 500k uncached) + 1M output tokens
		_, _ = w.Write([]byte(`{"id":"bill-1","model":"` + model + `","choices":[{"message":{"content":"ok"}}],"usage":{"prompt_tokens":1000000,"prompt_tokens_details":{"cached_tokens":500000},"completion_tokens":1000000}}`))
	}))
	defer upstream.Close()

	kBlock, _ := security.GenerateAccessKey()
	kWarn, _ := security.GenerateAccessKey()
	yamlCfg := fmt.Sprintf(`
server:
  global_daily_budget_usd: 25.0
security:
  allow_private_upstreams: true
access_keys:
  - id: "key-block"
    name: "blocked-member"
    owner: "bob"
    key: %q
    daily_budget_usd: 10.0
    budget_action: "block"
  - id: "key-warn"
    name: "warn-member"
    owner: "alice"
    key: %q
    daily_budget_usd: 10.0
    budget_action: "warn_only"
channels:
  - id: "ch-bill"
    name: "oai-bill"
    dialect: "openai"
    base_url: %q
    models: ["gpt-priced", "gpt-unpriced"]
    credentials:
      - id: "cred-bill"
        name: "c1"
        api_key: "sk-bill"
`, kBlock, kWarn, upstream.URL)

	cfg, err := config.Parse([]byte(yamlCfg))
	if err != nil {
		t.Fatal(err)
	}
	mk, _ := security.DeriveMasterKeys("0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef")
	st, err := store.OpenSQLite(filepath.Join(t.TempDir(), "bill.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	if _, err := st.SeedIfEmpty(ctx, cfg, mk); err != nil {
		t.Fatal(err)
	}
	// Price gpt-priced: $2/1M input, $0.50/1M cache_read, $10/1M output
	// One call = 0.5M*$2 ($1.00) + 0.5M*$0.50 ($0.25) + 1M*$10 ($10.00) = $11.25!
	if _, err := st.UpsertModelPrice(ctx, store.ModelPriceRecord{
		ModelID:            "gpt-priced",
		InputNanoPer1M:     quotamath.USDToNano(2.0),
		CacheReadNanoPer1M: quotamath.USDToNano(0.5),
		OutputNanoPer1M:    quotamath.USDToNano(10.0),
	}); err != nil {
		t.Fatal(err)
	}

	reg := NewRegistry()
	reg.RegisterDialect(openai.New())
	reg.RegisterAuthenticator(NewStaticAPIKeyAuthenticator())
	reg.SetRoutingPolicy(NewPriorityRelayPolicy())
	reg.SetTranslator(spi.NewNoopTranslator())

	snaps := NewSnapshotManager()
	if _, err := snaps.BuildAndStoreFromStore(ctx, cfg, mk, st); err != nil {
		t.Fatal(err)
	}
	budget := accounting.NewBudgetTracker(cfg.Location, nil)
	sink := accounting.NewSQLiteBatchSink(st, cfg.Location, 10, 20*time.Millisecond, nil)
	bus := accounting.NewBus(64, []spi.UsageSink{sink}, nil)
	pipe := NewPipeline(PipelineDeps{
		Registry:  reg,
		Snapshots: snaps,
		Tracker:   resilience.NewTracker(resilience.Config{}),
		Budget:    budget,
		Bus:       bus,
		Store:     st,
	})
	gw := httptest.NewServer(pipe)
	defer gw.Close()

	send := func(key, model string) int {
		req, _ := http.NewRequest(http.MethodPost, gw.URL+"/v1/chat/completions", strings.NewReader(`{"model":"`+model+`","messages":[{"role":"user","content":"hi"}]}`))
		req.Header.Set("Authorization", "Bearer "+key)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = io.ReadAll(resp.Body)
		resp.Body.Close()
		return resp.StatusCode
	}

	// 1. Unpriced model succeeds and records $0.
	if code := send(kBlock, "gpt-unpriced"); code != http.StatusOK {
		t.Fatalf("expected 200 for unpriced model, got %d", code)
	}
	// 2. Priced call on kBlock bills $11.25 (exceeds $10 daily cap).
	if code := send(kBlock, "gpt-priced"); code != http.StatusOK {
		t.Fatalf("expected 200 for 1st priced call on kBlock, got %d", code)
	}
	// 3. Next call on kBlock is hard-blocked with HTTP 429!
	if code := send(kBlock, "gpt-priced"); code != http.StatusTooManyRequests {
		t.Fatalf("expected 429 after kBlock exceeded $10 block cap, got %d", code)
	}
	// 4. kWarn ($11.25 -> global $22.50 < $25) succeeds; 2nd kWarn exceeds $10 warn_only -> STILL allowed, brings global to $33.75 >= $25!
	if code := send(kWarn, "gpt-priced"); code != http.StatusOK {
		t.Fatalf("expected 200 for 1st kWarn call, got %d", code)
	}
	if code := send(kWarn, "gpt-priced"); code != http.StatusOK {
		t.Fatalf("expected 200 for 2nd kWarn call (warn_only allows), got %d", code)
	}
	// 5. Next call on kWarn hits global $25 kill-switch -> hard-blocked 429!
	if code := send(kWarn, "gpt-priced"); code != http.StatusTooManyRequests {
		t.Fatalf("expected 429 from global daily kill-switch, got %d", code)
	}

	_ = bus.Close(ctx)
	logs, err := st.ListUsageLogs(ctx, store.UsageLogFilter{Limit: 10})
	if err != nil {
		t.Fatal(err)
	}
	if len(logs) != 4 {
		t.Fatalf("expected 4 billed logs, got %d", len(logs))
	}
	expectedNano := quotamath.USDToNano(11.25)
	var pricedCount, unpricedCount int
	for _, l := range logs {
		if l.ModelActual == "gpt-priced" && l.CostNanoUSD == expectedNano {
			pricedCount++
		}
		if l.ModelActual == "gpt-unpriced" && l.CostNanoUSD == 0 {
			unpricedCount++
		}
	}
	if pricedCount != 3 || unpricedCount != 1 {
		t.Fatalf("expected 3 priced ($11.25) and 1 unpriced ($0), got priced=%d unpriced=%d logs=%+v", pricedCount, unpricedCount, logs)
	}
}

func TestPipelineDebugTapCapturesFailoverTraceAndErrors(t *testing.T) {
	primary := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		if strings.Contains(string(body), "bad-param") {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte(`{"error":{"message":"invalid param"}}`))
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusTooManyRequests)
		_, _ = w.Write([]byte(`{"error":{"type":"rate_limit_exceeded"}}`))
	}))
	defer primary.Close()

	backup := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"id":"ok-tap","choices":[{"message":{"content":"hello from backup"}}],"usage":{"prompt_tokens":4,"completion_tokens":3}}`))
	}))
	defer backup.Close()

	gwKey, _ := security.GenerateAccessKey()
	yamlCfg := fmt.Sprintf(`
security:
  allow_private_upstreams: true
access_keys:
  - id: "key-tap"
    name: "tap-user"
    key: %q
channels:
  - id: "ch-tap-1"
    name: "tap-primary"
    dialect: "openai"
    base_url: %q
    priority: 1
    models: ["deepseek-chat"]
    credentials:
      - id: "cred-tap-1"
        name: "c1"
        api_key: "sk-tap-p1"
  - id: "ch-tap-2"
    name: "tap-backup"
    dialect: "openai"
    base_url: %q
    priority: 2
    model_mapping:
      "deepseek-chat": "deepseek-v3"
    credentials:
      - id: "cred-tap-2"
        name: "c2"
        api_key: "sk-tap-p2"
`, gwKey, primary.URL, backup.URL)

	pipe, _, _, _, reg := setupTestGateway(t, yamlCfg)
	tap := debugtap.New(debugtap.DefaultCapacity)
	reg.RegisterMiddleware(tap)

	gw := httptest.NewServer(pipe)
	defer gw.Close()

	send := func(payload string) int {
		req, _ := http.NewRequest(http.MethodPost, gw.URL+"/v1/chat/completions", strings.NewReader(payload))
		req.Header.Set("Authorization", "Bearer "+gwKey)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = io.ReadAll(resp.Body)
		resp.Body.Close()
		return resp.StatusCode
	}

	// Disabled by default -> 0 entries captured.
	if code := send(`{"model":"deepseek-chat","messages":[{"role":"user","content":"bad-param"}]}`); code != http.StatusBadRequest {
		t.Fatalf("expected 400, got %d", code)
	}
	if len(tap.Entries()) != 0 {
		t.Fatalf("expected 0 captured entries while disabled, got %d", len(tap.Entries()))
	}

	// Enable tap -> captures both 400 passthrough and 429->backup failover!
	tap.Configure(true, "key-tap", 30)
	if code := send(`{"model":"deepseek-chat","messages":[{"role":"user","content":"bad-param"}]}`); code != http.StatusBadRequest {
		t.Fatalf("expected 400, got %d", code)
	}
	if code := send(`{"model":"deepseek-chat","messages":[{"role":"user","content":"trigger failover"}]}`); code != http.StatusOK {
		t.Fatalf("expected 200 after failover, got %d", code)
	}

	entries := tap.Entries()
	if len(entries) != 2 {
		t.Fatalf("expected 2 captured entries, got %d", len(entries))
	}
	// Newest entry is the 429->200 failover with 2 trace steps and redacted auth header.
	failoverEntry := entries[0]
	if failoverEntry.HTTPStatus != 200 || len(failoverEntry.FailoverTrace) != 2 {
		t.Fatalf("expected 200 with 2 failover trace steps, got status=%d trace=%+v", failoverEntry.HTTPStatus, failoverEntry.FailoverTrace)
	}
	if failoverEntry.FailoverTrace[0].StatusCode != 429 || failoverEntry.FailoverTrace[1].TargetModel != "deepseek-v3" {
		t.Fatalf("unexpected failover trace: %+v", failoverEntry.FailoverTrace)
	}
	if strings.Contains(failoverEntry.HeadersRedacted, gwKey) {
		t.Fatalf("raw gateway key leaked in captured headers: %s", failoverEntry.HeadersRedacted)
	}
	if !strings.Contains(failoverEntry.ResponsePreview, "hello from backup") {
		t.Fatalf("expected response preview captured, got %q", failoverEntry.ResponsePreview)
	}
	// Older entry is the 400 error passthrough.
	if entries[1].HTTPStatus != http.StatusBadRequest {
		t.Fatalf("expected 400 entry captured, got %+v", entries[1])
	}
}

package core

import (
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"

	"github.com/nosignal0k/nosignal-token-port/internal/security"
	"github.com/tidwall/gjson"
)

func TestLogicalModelCatalogDeduplicationVendorHidingAndProtocolDisambiguation(t *testing.T) {
	gwKeyAll, _ := security.GenerateAccessKey()
	gwKeyRestricted, _ := security.GenerateAccessKey()

	// Explicit-models channels must NOT be queried for /v1/models; wildcard channel SHOULD be queried & cached!
	var explicitUpstreamHits atomic.Int32
	explicitUp := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		explicitUpstreamHits.Add(1)
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer explicitUp.Close()

	var wildcardUpstreamHits atomic.Int32
	wildcardUp := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		wildcardUpstreamHits.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"object":"list","data":[{"id":"gpt-5","owned_by":"openai"},{"id":"deepseek-chat","owned_by":"openai-dup"}]}`)
	}))
	defer wildcardUp.Close()

	yamlCfg := fmt.Sprintf(`
security:
  allow_private_upstreams: true
access_keys:
  - id: "key-all"
    name: "alice"
    key: %q
  - id: "key-restricted"
    name: "bob"
    key: %q
    allowed_models: ["deepseek-*"]
channels:
  - id: "ch-ds"
    name: "deepseek-official"
    dialect: "openai"
    base_url: %q
    priority: 1
    models: ["deepseek-chat", "deepseek-reasoner"]
    credentials:
      - id: "cred-ds"
        name: "ds-1"
        api_key: "sk-ds"
  - id: "ch-aliyun"
    name: "aliyun-bailian"
    dialect: "openai"
    base_url: %q
    priority: 2
    model_mapping:
      "deepseek-chat": "deepseek-v3"
    credentials:
      - id: "cred-aliyun"
        name: "aliyun-1"
        api_key: "sk-aliyun"
  - id: "ch-oai-auto"
    name: "openai-auto"
    dialect: "openai"
    base_url: %q
    priority: 3
    credentials:
      - id: "cred-oai-auto"
        name: "oai-auto-1"
        api_key: "sk-oai-auto"
  - id: "ch-ant"
    name: "anthropic-official"
    dialect: "anthropic"
    base_url: %q
    priority: 1
    models: ["claude-sonnet-4-6"]
    credentials:
      - id: "cred-ant"
        name: "ant-1"
        api_key: "sk-ant"
  - id: "ch-gem"
    name: "gemini-official"
    dialect: "gemini"
    base_url: %q
    priority: 1
    models: ["gemini-2.5-pro"]
    credentials:
      - id: "cred-gem"
        name: "gem-1"
        api_key: "AIza-gem"
`, gwKeyAll, gwKeyRestricted, explicitUp.URL, explicitUp.URL, wildcardUp.URL, explicitUp.URL, explicitUp.URL)

	pipe, _, _, _, _ := setupTestGateway(t, yamlCfg)
	gw := httptest.NewServer(pipe)
	defer gw.Close()

	// 1. OpenAI GET /v1/models (full key): deepseek-chat appears ONCE across 3 channels; owned_by is vendor-agnostic!
	reqOAI, _ := http.NewRequest(http.MethodGet, gw.URL+"/v1/models", nil)
	reqOAI.Header.Set("Authorization", "Bearer "+gwKeyAll)
	respOAI, err := http.DefaultClient.Do(reqOAI)
	if err != nil || respOAI.StatusCode != http.StatusOK {
		t.Fatalf("OpenAI /v1/models failed: resp=%v err=%v", respOAI, err)
	}
	bOAI, _ := io.ReadAll(respOAI.Body)
	respOAI.Body.Close()

	var oaiIDs []string
	gjson.GetBytes(bOAI, "data").ForEach(func(_, v gjson.Result) bool {
		oaiIDs = append(oaiIDs, v.Get("id").String())
		if v.Get("owned_by").String() != "nosignal-token-port" {
			t.Errorf("expected vendor-agnostic owned_by, got %q", v.Get("owned_by").String())
		}
		return true
	})
	wantAll := []string{"deepseek-chat", "deepseek-reasoner", "gpt-5"}
	if fmt.Sprint(oaiIDs) != fmt.Sprint(wantAll) {
		t.Fatalf("OpenAI /v1/models ids = %v, want %v (body=%s)", oaiIDs, wantAll, string(bOAI))
	}
	if explicitUpstreamHits.Load() != 0 {
		t.Fatalf("explicit-models channels should never hit upstream /models, got %d hits", explicitUpstreamHits.Load())
	}

	// 2. Restricted key only sees deepseek-* (and wildcard upstream is served from 5-min cache, still 1 hit!).
	reqRes, _ := http.NewRequest(http.MethodGet, gw.URL+"/v1/models", nil)
	reqRes.Header.Set("Authorization", "Bearer "+gwKeyRestricted)
	respRes, err := http.DefaultClient.Do(reqRes)
	if err != nil || respRes.StatusCode != http.StatusOK {
		t.Fatalf("Restricted /v1/models failed: resp=%v err=%v", respRes, err)
	}
	bRes, _ := io.ReadAll(respRes.Body)
	respRes.Body.Close()
	var resIDs []string
	gjson.GetBytes(bRes, "data").ForEach(func(_, v gjson.Result) bool {
		resIDs = append(resIDs, v.Get("id").String())
		return true
	})
	wantRes := []string{"deepseek-chat", "deepseek-reasoner"}
	if fmt.Sprint(resIDs) != fmt.Sprint(wantRes) {
		t.Fatalf("restricted ids = %v, want %v", resIDs, wantRes)
	}
	if wildcardUpstreamHits.Load() != 1 {
		t.Fatalf("expected upstream /models cache hit (total hits=1), got %d", wildcardUpstreamHits.Load())
	}

	// 3. Shared GET /v1/models with anthropic-version routes to Anthropic dialect format!
	reqAnt, _ := http.NewRequest(http.MethodGet, gw.URL+"/v1/models", nil)
	reqAnt.Header.Set("Authorization", "Bearer "+gwKeyAll)
	reqAnt.Header.Set("anthropic-version", "2023-06-01")
	respAnt, err := http.DefaultClient.Do(reqAnt)
	if err != nil || respAnt.StatusCode != http.StatusOK {
		t.Fatalf("Anthropic /v1/models failed: resp=%v err=%v", respAnt, err)
	}
	bAnt, _ := io.ReadAll(respAnt.Body)
	respAnt.Body.Close()
	if gjson.GetBytes(bAnt, "data.0.id").String() != "claude-sonnet-4-6" || gjson.GetBytes(bAnt, "data.0.type").String() != "model" {
		t.Fatalf("unexpected Anthropic /v1/models response: %s", string(bAnt))
	}

	// 4. Shared GET /v1/models with x-goog-api-key routes to Gemini dialect format!
	reqGem, _ := http.NewRequest(http.MethodGet, gw.URL+"/v1/models", nil)
	reqGem.Header.Set("x-goog-api-key", gwKeyAll)
	respGem, err := http.DefaultClient.Do(reqGem)
	if err != nil || respGem.StatusCode != http.StatusOK {
		t.Fatalf("Gemini /v1/models failed: resp=%v err=%v", respGem, err)
	}
	bGem, _ := io.ReadAll(respGem.Body)
	respGem.Body.Close()
	if gjson.GetBytes(bGem, "models.0.name").String() != "models/gemini-2.5-pro" {
		t.Fatalf("unexpected Gemini /v1/models response: %s", string(bGem))
	}
}

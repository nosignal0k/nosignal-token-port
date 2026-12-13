package admin

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/nosignal0k/nosignal-token-port/extensions/debugtap"
	"github.com/nosignal0k/nosignal-token-port/internal/accounting"
	"github.com/nosignal0k/nosignal-token-port/internal/config"
	"github.com/nosignal0k/nosignal-token-port/internal/core"
	"github.com/nosignal0k/nosignal-token-port/internal/resilience"
	"github.com/nosignal0k/nosignal-token-port/internal/security"
	"github.com/nosignal0k/nosignal-token-port/internal/store"
	"github.com/nosignal0k/nosignal-token-port/pkg/quotamath"
	"github.com/nosignal0k/nosignal-token-port/pkg/spi"
)

func TestAdminEndpointsAuthReadOnlyAndControls(t *testing.T) {
	ctx := context.Background()
	st, err := store.OpenSQLite(filepath.Join(t.TempDir(), "admin.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	mk, _ := security.DeriveMasterKeys("0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef")
	gwKey, _ := security.GenerateAccessKey()
	cfg, err := config.Parse([]byte(fmt.Sprintf(`
access_keys:
  - id: "key-1"
    name: "alice"
    owner: "alice"
    key: %q
    max_concurrency: 4
channels:
  - id: "ch-1"
    name: "openai-main"
    dialect: "openai"
    base_url: "https://api.openai.com"
    credentials:
      - id: "cred-1"
        name: "oai-1"
        api_key: "sk-proj-supersecret-9988"
`, gwKey)))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.SeedIfEmpty(ctx, cfg, mk); err != nil {
		t.Fatal(err)
	}

	_ = st.WriteUsageBatch(ctx, []spi.UsageRecord{
		{
			RequestID:      "req-adm-1",
			AccessKeyID:    "key-1",
			ChannelID:      "ch-1",
			CredentialID:   "cred-1",
			DialectName:    "openai",
			ModelRequested: "gpt-5",
			ModelActual:    "gpt-5",
			Usage:          spi.TokenUsage{InputTokens: 100, OutputTokens: 50},
			HTTPStatus:     200,
			CreatedAt:      time.Now(),
		},
	}, cfg.Location)

	snaps := core.NewSnapshotManager()
	_, _ = snaps.BuildAndStore(cfg, mk)
	tracker := resilience.NewTracker(resilience.Config{})
	tracker.RecordCredQuarantine("cred-1", "402 balance zero")

	var reloaded atomic.Int32
	srv := NewServer(ServerDeps{
		ListenAddr: "127.0.0.1:0",
		AdminToken: "admin-secret-token-xyz",
		Version:    "test-v1",
		Snapshots:  snaps,
		Tracker:    tracker,
		CredGuard:  resilience.NewConcurrencyGuard(),
		KeyGuard:   resilience.NewConcurrencyGuard(),
		Store:      st,
		OnReload: func(_ context.Context) (int64, error) {
			reloaded.Add(1)
			return 2, nil
		},
	})
	h := srv.Handler()

	// 1. /healthz works without auth.
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/healthz", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("/healthz status=%d body=%s", rec.Code, rec.Body.String())
	}

	// 2. /admin/v1/status rejects missing/bad token.
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/admin/v1/status", nil))
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 without token, got %d", rec.Code)
	}

	authReq := func(method, path string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, path, nil)
		req.Header.Set("Authorization", "Bearer admin-secret-token-xyz")
		r := httptest.NewRecorder()
		h.ServeHTTP(r, req)
		return r
	}

	// 3. /admin/v1/status returns masked key and quarantined state.
	rec = authReq(http.MethodGet, "/admin/v1/status")
	if rec.Code != http.StatusOK {
		t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
	}
	if body := rec.Body.String(); json.Valid([]byte(body)) == false {
		t.Fatalf("invalid json: %s", body)
	}

	// 4. /admin/v1/usage/summary, /usage/logs, /access-keys.
	for _, path := range []string{"/admin/v1/usage/summary", "/admin/v1/usage/logs?limit=10", "/admin/v1/access-keys"} {
		rec = authReq(http.MethodGet, path)
		if rec.Code != http.StatusOK {
			t.Fatalf("GET %s failed: %d %s", path, rec.Code, rec.Body.String())
		}
	}

	// 5. POST /admin/v1/reload invokes callback.
	rec = authReq(http.MethodPost, "/admin/v1/reload")
	if rec.Code != http.StatusOK || reloaded.Load() != 1 {
		t.Fatalf("POST /reload failed: %d reloaded=%d body=%s", rec.Code, reloaded.Load(), rec.Body.String())
	}

	// 6. POST /admin/v1/credentials/cred-1/reset clears quarantine immediately.
	rec = authReq(http.MethodPost, "/admin/v1/credentials/cred-1/reset")
	if rec.Code != http.StatusOK {
		t.Fatalf("POST reset failed: %d %s", rec.Code, rec.Body.String())
	}
	if !tracker.IsCredentialAvailable("cred-1") {
		t.Fatal("expected cred-1 healthy immediately after admin reset")
	}

	// Unknown credential returns 404.
	rec = authReq(http.MethodPost, "/admin/v1/credentials/nonexistent/reset")
	if rec.Code != http.StatusNotFound {
		t.Fatalf("expected 404 for unknown credential, got %d", rec.Code)
	}
}

func TestAdminPhase2CookieAuthAndFullCRUD(t *testing.T) {
	ctx := context.Background()
	st, err := store.OpenSQLite(filepath.Join(t.TempDir(), "admin_p2.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	mk, _ := security.DeriveMasterKeys("0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef")
	cfg, err := config.Parse([]byte(`
server:
  timezone: "Asia/Shanghai"
`))
	if err != nil {
		t.Fatal(err)
	}
	snaps := core.NewSnapshotManager()
	if _, err := snaps.BuildAndStoreFromStore(ctx, cfg, mk, st); err != nil {
		t.Fatal(err)
	}

	tracker := resilience.NewTracker(resilience.Config{})
	budget := accounting.NewBudgetTracker(cfg.Location, nil)
	tap := debugtap.New(debugtap.DefaultCapacity)
	srv := NewServer(ServerDeps{
		ListenAddr: "127.0.0.1:0",
		AdminToken: "super-admin-token-phase2",
		Version:    "0.2.0-p2",
		Snapshots:  snaps,
		Tracker:    tracker,
		CredGuard:  resilience.NewConcurrencyGuard(),
		KeyGuard:   resilience.NewConcurrencyGuard(),
		Budget:     budget,
		DebugTap:   tap,
		Store:      st,
	})
	h := srv.Handler()

	// 1. Unauthenticated session check returns 200 authenticated=false.
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/admin/v1/auth/session", nil))
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"authenticated":false`) {
		t.Fatalf("unexpected session check: %d %s", rec.Code, rec.Body.String())
	}

	// 2. Wrong password returns 401; correct password sets HttpOnly SameSite=Strict cookie.
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/admin/v1/auth/login", strings.NewReader(`{"token":"wrong"}`)))
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 on wrong token, got %d", rec.Code)
	}

	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/admin/v1/auth/login", strings.NewReader(`{"token":"super-admin-token-phase2"}`)))
	if rec.Code != http.StatusOK {
		t.Fatalf("login failed: %d %s", rec.Code, rec.Body.String())
	}
	cookies := rec.Result().Cookies()
	if len(cookies) == 0 || cookies[0].Name != adminSessionCookieName || !cookies[0].HttpOnly || cookies[0].SameSite != http.SameSiteStrictMode {
		t.Fatalf("expected HttpOnly SameSite=Strict session cookie, got %+v", cookies)
	}
	sessionCookie := cookies[0]

	doCookie := func(method, path string, body any) *httptest.ResponseRecorder {
		var rdr *bytes.Reader
		if body != nil {
			b, _ := json.Marshal(body)
			rdr = bytes.NewReader(b)
		} else {
			rdr = bytes.NewReader(nil)
		}
		req := httptest.NewRequest(method, path, rdr)
		req.Header.Set("Content-Type", "application/json")
		req.AddCookie(sessionCookie)
		rr := httptest.NewRecorder()
		h.ServeHTTP(rr, req)
		return rr
	}

	// 3. Create channel + initial credential via Cookie auth -> snapshot auto-rebuilt!
	rec = doCookie(http.MethodPost, "/admin/v1/channels", map[string]any{
		"name":     "anthropic-main",
		"dialect":  "anthropic",
		"base_url": "https://api.anthropic.com",
		"priority": 1,
		"models":   []string{"claude-sonnet-4-6", "claude-opus-4-6"},
		"credentials": []map[string]any{
			{"name": "ant-primary", "api_key": "sk-ant-secret-1111", "max_concurrency": 10},
		},
	})
	if rec.Code != http.StatusCreated {
		t.Fatalf("create channel failed: %d %s", rec.Code, rec.Body.String())
	}
	var chResp struct {
		Data store.ChannelRecord `json:"data"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &chResp)
	if len(chResp.Data.Credentials) != 1 {
		t.Fatalf("expected 1 credential created, got %+v", chResp.Data)
	}
	credID := chResp.Data.Credentials[0].ID

	// Verify model lockout unlock endpoint works.
	tracker.RecordModelLockout(credID, "claude-opus-4-6", 60*time.Second, "429")
	rec = doCookie(http.MethodPost, "/admin/v1/credentials/"+credID+"/models/claude-opus-4-6/unlock", nil)
	if rec.Code != http.StatusOK || !tracker.IsModelAvailable(credID, "claude-opus-4-6") {
		t.Fatalf("unlock model failed: %d %s", rec.Code, rec.Body.String())
	}

	// Rotate credential API key clears quarantine automatically.
	tracker.RecordCredQuarantine(credID, "402")
	rec = doCookie(http.MethodPut, "/admin/v1/credentials/"+credID, map[string]any{
		"name":    "ant-primary-rotated",
		"api_key": "sk-ant-secret-2222",
	})
	if rec.Code != http.StatusOK || !tracker.IsCredentialAvailable(credID) {
		t.Fatalf("credential rotate failed: %d %s", rec.Code, rec.Body.String())
	}

	// 4. Issue compliant Access Key -> raw_key returned once, never leaked in GET /access-keys.
	rec = doCookie(http.MethodPost, "/admin/v1/access-keys", map[string]any{
		"name":               "wuhao-mac",
		"owner_label":        "wuhao",
		"daily_budget_usd":   25.0,
		"monthly_budget_usd": 400.0,
		"budget_action":      "block",
	})
	if rec.Code != http.StatusCreated {
		t.Fatalf("create access key failed: %d %s", rec.Code, rec.Body.String())
	}
	var keyResp struct {
		RawKey string                `json:"raw_key"`
		Data   store.AccessKeyRecord `json:"data"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &keyResp)
	if !security.ValidateAccessKeyFormat(keyResp.RawKey) {
		t.Fatalf("invalid generated raw_key: %q", keyResp.RawKey)
	}
	rec = doCookie(http.MethodGet, "/admin/v1/access-keys", nil)
	if rec.Code != http.StatusOK || strings.Contains(rec.Body.String(), keyResp.RawKey) {
		t.Fatalf("GET /access-keys must not leak raw key: %d %s", rec.Code, rec.Body.String())
	}

	// 5. Model prices CRUD (including slash model ID via POST) + settings update.
	rec = doCookie(http.MethodPost, "/admin/v1/model-prices", map[string]any{
		"model_id":             "deepseek/deepseek-v3",
		"input_usd_per_1m":     0.28,
		"cache_read_usd_per_1m": 0.07,
		"output_usd_per_1m":    1.14,
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("upsert model price failed: %d %s", rec.Code, rec.Body.String())
	}
	if snaps.Load().ModelPrices["deepseek/deepseek-v3"].InputNanoPer1M != quotamath.USDToNano(0.28) {
		t.Fatalf("snapshot did not reflect new model price: %+v", snaps.Load().ModelPrices)
	}

	rec = doCookie(http.MethodPut, "/admin/v1/settings", map[string]any{
		"global_daily_budget_usd": 120.5,
		"gateway_public_base_url": "https://gw.tailnet.ts.net/",
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("update settings failed: %d %s", rec.Code, rec.Body.String())
	}
	if snaps.Load().GlobalDailyBudgetNano != quotamath.USDToNano(120.5) || snaps.Load().GatewayPublicBaseURL != "https://gw.tailnet.ts.net" {
		t.Fatalf("snapshot did not reflect updated settings: cap=%d url=%q", snaps.Load().GlobalDailyBudgetNano, snaps.Load().GatewayPublicBaseURL)
	}

	// 6. Debug tap API endpoints.
	rec = doCookie(http.MethodPost, "/admin/v1/debug-tap/config", map[string]any{
		"enabled":     true,
		"ttl_minutes": 30,
	})
	if rec.Code != http.StatusOK || !tap.Status().Enabled {
		t.Fatalf("debug tap config failed: %d %s", rec.Code, rec.Body.String())
	}
	rec = doCookie(http.MethodDelete, "/admin/v1/debug-tap/entries", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("debug tap clear failed: %d %s", rec.Code, rec.Body.String())
	}

	// 7. Logout invalidates cookie immediately.
	rec = doCookie(http.MethodPost, "/admin/v1/auth/logout", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("logout failed: %d", rec.Code)
	}
	rec = doCookie(http.MethodGet, "/admin/v1/status", nil)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 after logout, got %d", rec.Code)
	}
}

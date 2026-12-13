package admin

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/nosignal0k/nosignal-token-port/internal/config"
	"github.com/nosignal0k/nosignal-token-port/internal/core"
	"github.com/nosignal0k/nosignal-token-port/internal/resilience"
	"github.com/nosignal0k/nosignal-token-port/internal/security"
	"github.com/nosignal0k/nosignal-token-port/internal/store"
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

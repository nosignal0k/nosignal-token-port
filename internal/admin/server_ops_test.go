package admin

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/nosignal0k/nosignal-token-port/extensions/archiver"
	"github.com/nosignal0k/nosignal-token-port/extensions/webhook"
	"github.com/nosignal0k/nosignal-token-port/internal/alerting"
	"github.com/nosignal0k/nosignal-token-port/internal/config"
	"github.com/nosignal0k/nosignal-token-port/internal/core"
	"github.com/nosignal0k/nosignal-token-port/internal/resilience"
	"github.com/nosignal0k/nosignal-token-port/internal/security"
	"github.com/nosignal0k/nosignal-token-port/internal/store"
	"github.com/nosignal0k/nosignal-token-port/pkg/spi"
)

func TestAdminPhase3ArchiveAndAlertEndpointsE2E(t *testing.T) {
	ctx := context.Background()
	st, err := store.OpenSQLite(filepath.Join(t.TempDir(), "ops.db"))
	if err != nil {
		t.Fatalf("OpenSQLite: %v", err)
	}
	defer st.Close()

	keys, err := security.DeriveMasterKeys("0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef")
	if err != nil {
		t.Fatalf("DeriveMasterKeys: %v", err)
	}
	cfg := &config.Config{
		Server: config.ServerConfig{Timezone: "UTC"},
		Security: config.SecurityConfig{
			AllowPrivateUpstreams: true,
		},
		Location: time.UTC,
	}
	snaps := core.NewSnapshotManager()
	if _, err := snaps.BuildAndStoreFromStore(ctx, cfg, keys, st); err != nil {
		t.Fatalf("BuildAndStoreFromStore: %v", err)
	}

	// Mock S3 & Webhook receiver.
	var lastWebhookSig, lastWebhookTS string
	var lastWebhookBody []byte
	mockServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodHead && r.URL.Path == "/my-archive-bucket":
			if !strings.HasPrefix(r.Header.Get("Authorization"), "AWS4-HMAC-SHA256 Credential=R2AK/") {
				w.WriteHeader(http.StatusForbidden)
				return
			}
			w.WriteHeader(http.StatusOK)
		case r.Method == http.MethodPost && r.URL.Path == "/hook":
			lastWebhookBody, _ = io.ReadAll(r.Body)
			lastWebhookSig = r.Header.Get(webhook.HeaderSignature)
			lastWebhookTS = r.Header.Get(webhook.HeaderTimestamp)
			w.WriteHeader(http.StatusOK)
		case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/sendMessage"):
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"ok":true}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer mockServer.Close()

	arch := archiver.New(archiver.Options{
		Store:             st,
		Keys:              keys,
		Location:          time.UTC,
		HTTPClientFactory: func() *http.Client { return mockServer.Client() },
		BatchSize:         100,
		BatchSleep:        0,
	})
	disp := alerting.NewDispatcher(alerting.Options{
		Store:       st,
		Keys:        keys,
		RetryDelays: []time.Duration{time.Millisecond},
	})
	disp.RegisterSender(webhook.NewTelegramSender(func(_ string) (*http.Client, error) { return mockServer.Client(), nil }, time.UTC))
	disp.RegisterSender(webhook.NewGenericWebhookSender(func(_ string) (*http.Client, error) { return mockServer.Client(), nil }, time.UTC))

	const token = "phase3-admin-secret"
	srv := NewServer(ServerDeps{
		AdminToken: token,
		Version:    "0.3.0-phase3",
		Snapshots:  snaps,
		Tracker:    resilience.NewTracker(resilience.Config{}),
		Archiver:   arch,
		Alerts:     disp,
		Store:      st,
	})

	doReq := func(method, path string, body any, authed bool) *httptest.ResponseRecorder {
		var rdr io.Reader
		if body != nil {
			b, _ := json.Marshal(body)
			rdr = bytes.NewReader(b)
		}
		req := httptest.NewRequest(method, path, rdr)
		if body != nil {
			req.Header.Set("Content-Type", "application/json")
		}
		if authed {
			req.Header.Set("Authorization", "Bearer "+token)
		}
		rec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rec, req)
		return rec
	}

	// 1. Unauthenticated requests must be rejected.
	if rec := doReq(http.MethodGet, "/admin/v1/archive/status", nil, false); rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 unauthenticated archive status, got %d", rec.Code)
	}
	if rec := doReq(http.MethodGet, "/admin/v1/alerts/channels", nil, false); rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 unauthenticated alert channels, got %d", rec.Code)
	}

	// 2. Configure local archive, seed 1 old usage log, trigger manual run.
	ch, _ := st.CreateChannel(ctx, store.CreateChannelInput{
		ID:      "ch-ops",
		Name:    "openai-ops",
		Dialect: "openai",
		BaseURL: "https://api.openai.com",
		Models:  []string{"gpt-4o"},
		Credentials: []store.CredentialInput{{
			ID: "cred-ops", Name: "k1", APIKey: "sk-ops-1234",
		}},
	}, keys)
	ak, _, _ := st.CreateAccessKey(ctx, store.CreateAccessKeyInput{Name: "ops-user"}, keys)
	oldTS := time.Now().UTC().AddDate(0, 0, -45)
	if err := st.WriteUsageBatch(ctx, []spi.UsageRecord{{
		RequestID: "old-ops-1", AccessKeyID: ak.ID, ChannelID: ch.ID, CredentialID: "cred-ops",
		DialectName: "openai", ModelRequested: "gpt-4o", ModelActual: "gpt-4o",
		Usage: spi.TokenUsage{InputTokens: 100, OutputTokens: 50}, HTTPStatus: 200, CreatedAt: oldTS,
	}}, time.UTC); err != nil {
		t.Fatalf("WriteUsageBatch: %v", err)
	}

	localDir := filepath.Join(t.TempDir(), "local-cold")
	if rec := doReq(http.MethodPut, "/admin/v1/archive/config", map[string]any{
		"enabled":              true,
		"retention_days":       30,
		"schedule_time":        "03:30",
		"archive_logs_enabled": true,
		"target_type":          "local",
		"local_dir":            localDir,
	}, true); rec.Code != http.StatusOK {
		t.Fatalf("PUT archive config failed: %d %s", rec.Code, rec.Body.String())
	}

	runRec := doReq(http.MethodPost, "/admin/v1/archive/run", nil, true)
	if runRec.Code != http.StatusOK {
		t.Fatalf("POST archive run failed: %d %s", runRec.Code, runRec.Body.String())
	}
	var runResp struct {
		OK      bool                `json:"ok"`
		Summary archiver.RunSummary `json:"summary"`
	}
	if err := json.Unmarshal(runRec.Body.Bytes(), &runResp); err != nil || !runResp.OK || runResp.Summary.RowsArchived != 1 || runResp.Summary.RowsDeleted != 1 {
		t.Fatalf("unexpected manual archive run response: %s", runRec.Body.String())
	}

	runsRec := doReq(http.MethodGet, "/admin/v1/archive/runs?limit=10", nil, true)
	if runsRec.Code != http.StatusOK || !strings.Contains(runsRec.Body.String(), `"completed"`) {
		t.Fatalf("GET archive runs unexpected: %d %s", runsRec.Code, runsRec.Body.String())
	}

	// 3. Test S3 probe endpoint (uses form credentials and verifies SigV4).
	probeRec := doReq(http.MethodPost, "/admin/v1/archive/test-s3", map[string]any{
		"s3_endpoint":          mockServer.URL,
		"s3_region":            "auto",
		"s3_bucket":            "my-archive-bucket",
		"s3_access_key_id":     "R2AK",
		"s3_secret_access_key": "R2SK",
		"s3_force_path_style":  true,
	}, true)
	if probeRec.Code != http.StatusOK || !strings.Contains(probeRec.Body.String(), `"ok":true`) {
		t.Fatalf("POST test-s3 failed: %d %s", probeRec.Code, probeRec.Body.String())
	}

	// 4. Create Webhook + Telegram alert channels, verify masked listing, test delivery + HMAC signature.
	createHook := doReq(http.MethodPost, "/admin/v1/alerts/channels", map[string]any{
		"name":         "Ops Hook",
		"type":         "webhook",
		"events":       []string{"cred_quarantined", "archive_failed"},
		"cooldown_sec": 300,
		"config": map[string]any{
			"url":            mockServer.URL + "/hook",
			"signing_secret": "admin-hmac-secret",
		},
	}, true)
	if createHook.Code != http.StatusCreated {
		t.Fatalf("POST alert channel failed: %d %s", createHook.Code, createHook.Body.String())
	}
	var chResp struct {
		Channel store.AlertChannelRecord `json:"channel"`
	}
	_ = json.Unmarshal(createHook.Body.Bytes(), &chResp)
	if chResp.Channel.ID == "" || strings.Contains(createHook.Body.String(), "admin-hmac-secret") {
		t.Fatalf("unexpected alert channel response or secret leak: %s", createHook.Body.String())
	}

	testRec := doReq(http.MethodPost, "/admin/v1/alerts/channels/"+chResp.Channel.ID+"/test", nil, true)
	if testRec.Code != http.StatusOK || !strings.Contains(testRec.Body.String(), `"ok":true`) {
		t.Fatalf("POST alert test failed: %d %s", testRec.Code, testRec.Body.String())
	}
	if !webhook.VerifySignature("admin-hmac-secret", lastWebhookTS, lastWebhookBody, lastWebhookSig) {
		t.Fatalf("expected valid HMAC signature on test alert webhook")
	}

	delivRec := doReq(http.MethodGet, "/admin/v1/alerts/deliveries?channel_id="+chResp.Channel.ID, nil, true)
	if delivRec.Code != http.StatusOK || !strings.Contains(delivRec.Body.String(), `"is_test":true`) {
		t.Fatalf("GET alert deliveries unexpected: %d %s", delivRec.Code, delivRec.Body.String())
	}

	// Update channel preserving secret, then delete.
	if rec := doReq(http.MethodPut, "/admin/v1/alerts/channels/"+chResp.Channel.ID, map[string]any{
		"name":         "Ops Hook Updated",
		"cooldown_sec": 600,
	}, true); rec.Code != http.StatusOK {
		t.Fatalf("PUT alert channel failed: %d %s", rec.Code, rec.Body.String())
	}
	if rec := doReq(http.MethodDelete, "/admin/v1/alerts/channels/"+chResp.Channel.ID, nil, true); rec.Code != http.StatusOK {
		t.Fatalf("DELETE alert channel failed: %d %s", rec.Code, rec.Body.String())
	}
}

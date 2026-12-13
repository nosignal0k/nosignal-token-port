package admin

import (
	"context"
	"encoding/json"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/nosignal0k/nosignal-token-port/internal/core"
	"github.com/nosignal0k/nosignal-token-port/internal/resilience"
	"github.com/nosignal0k/nosignal-token-port/internal/security"
	"github.com/nosignal0k/nosignal-token-port/internal/store"
)

// ReloadHandler triggers a synchronous config reload + DB sync + snapshot swap.
type ReloadHandler func(ctx context.Context) (newSnapshotVersion int64, err error)

// ServerDeps bundles dependencies for the admin HTTP server (:8081).
type ServerDeps struct {
	ListenAddr string
	AdminToken string
	Version    string
	StartedAt  time.Time
	Snapshots  *core.SnapshotManager
	Tracker    *resilience.Tracker
	CredGuard  *resilience.ConcurrencyGuard
	KeyGuard   *resilience.ConcurrencyGuard
	Store      store.Store
	OnReload   ReloadHandler
}

// Server serves the isolated management plane (:8081).
type Server struct {
	deps   ServerDeps
	router chi.Router
	srv    *http.Server
}

// NewServer constructs the admin HTTP server with constant-time Bearer auth on /admin/v1/*.
func NewServer(deps ServerDeps) *Server {
	if deps.StartedAt.IsZero() {
		deps.StartedAt = time.Now().UTC()
	}
	s := &Server{deps: deps}
	r := chi.NewRouter()
	r.Get("/healthz", s.handleHealthz)
	r.Route("/admin/v1", func(ar chi.Router) {
		ar.Use(s.requireAdminToken)
		ar.Get("/status", s.handleStatus)
		ar.Get("/usage/summary", s.handleUsageSummary)
		ar.Get("/usage/logs", s.handleUsageLogs)
		ar.Get("/access-keys", s.handleAccessKeys)
		ar.Post("/reload", s.handleReload)
		ar.Post("/credentials/{id}/reset", s.handleResetCredential)
	})
	s.router = r
	s.srv = &http.Server{
		Addr:              deps.ListenAddr,
		Handler:           r,
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       60 * time.Second,
	}
	return s
}

// Handler returns the underlying HTTP handler (useful for httptest).
func (s *Server) Handler() http.Handler {
	return s.router
}

func (s *Server) ListenAndServe() error {
	return s.srv.ListenAndServe()
}

func (s *Server) Shutdown(ctx context.Context) error {
	return s.srv.Shutdown(ctx)
}

func (s *Server) requireAdminToken(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		auth := strings.TrimSpace(r.Header.Get("Authorization"))
		var provided string
		if len(auth) >= 7 && strings.EqualFold(auth[:7], "Bearer ") {
			provided = strings.TrimSpace(auth[7:])
		}
		if !security.ConstantTimeTokenEqual(s.deps.AdminToken, provided) {
			writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized admin token"})
			return
		}
		next.ServeHTTP(w, r)
	})
}

func (s *Server) handleHealthz(w http.ResponseWriter, r *http.Request) {
	dbStatus := "ok"
	httpCode := http.StatusOK
	if s.deps.Store != nil {
		ctx, cancel := context.WithTimeout(r.Context(), 2*time.Second)
		defer cancel()
		if err := s.deps.Store.Ping(ctx); err != nil {
			dbStatus = "error"
			httpCode = http.StatusServiceUnavailable
		}
	}
	writeJSON(w, httpCode, map[string]any{
		"status":     dbStatus,
		"db":         dbStatus,
		"version":    s.deps.Version,
		"uptime_sec": int64(time.Since(s.deps.StartedAt).Seconds()),
	})
}

func (s *Server) handleStatus(w http.ResponseWriter, _ *http.Request) {
	snap := s.deps.Snapshots.Load()
	if snap == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "snapshot not loaded"})
		return
	}

	type credView struct {
		ID             string                          `json:"id"`
		Name           string                          `json:"name"`
		Priority       int                             `json:"priority"`
		Enabled        bool                            `json:"enabled"`
		MaxConcurrency int                             `json:"max_concurrency"`
		InFlight       int                             `json:"inflight"`
		KeyMasked      string                          `json:"key_masked"`
		Health         resilience.CredentialStatusView `json:"health"`
		ModelLockouts  []resilience.ModelLockoutView   `json:"model_lockouts"`
	}
	type channelView struct {
		ID          string                       `json:"id"`
		Name        string                       `json:"name"`
		Dialect     string                       `json:"dialect"`
		Priority    int                          `json:"priority"`
		Enabled     bool                         `json:"enabled"`
		Health      resilience.ChannelStatusView `json:"health"`
		Credentials []credView                   `json:"credentials"`
	}

	channels := make([]channelView, 0, len(snap.Channels))
	for _, ch := range snap.Channels {
		cv := channelView{
			ID:          ch.ID,
			Name:        ch.Name,
			Dialect:     ch.Dialect,
			Priority:    ch.Priority,
			Enabled:     ch.Enabled,
			Health:      s.deps.Tracker.ChannelStatus(ch.ID),
			Credentials: make([]credView, 0, len(ch.Credentials)),
		}
		for _, cr := range ch.Credentials {
			inflight := 0
			if s.deps.CredGuard != nil {
				inflight = s.deps.CredGuard.InFlight(cr.ID)
			}
			cv.Credentials = append(cv.Credentials, credView{
				ID:             cr.ID,
				Name:           cr.Name,
				Priority:       cr.Priority,
				Enabled:        cr.Enabled,
				MaxConcurrency: cr.MaxConcurrency,
				InFlight:       inflight,
				KeyMasked:      security.MaskKey(cr.Secret.APIKey),
				Health:         s.deps.Tracker.CredentialStatus(cr.ID),
				ModelLockouts:  s.deps.Tracker.CredentialModelLockouts(cr.ID),
			})
		}
		channels = append(channels, cv)
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"version":          s.deps.Version,
		"uptime_sec":       int64(time.Since(s.deps.StartedAt).Seconds()),
		"snapshot_version": snap.Version,
		"loaded_at":        snap.LoadedAt.Format(time.RFC3339),
		"timezone":         snap.Config.Server.Timezone,
		"channels":         channels,
	})
}

func (s *Server) handleUsageSummary(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	rows, err := s.deps.Store.GetUsageSummary(r.Context(), store.UsageSummaryFilter{
		From:        strings.TrimSpace(q.Get("from")),
		To:          strings.TrimSpace(q.Get("to")),
		AccessKeyID: strings.TrimSpace(q.Get("access_key_id")),
		Model:       strings.TrimSpace(q.Get("model")),
	})
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "failed to query usage summary"})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"data": rows})
}

func (s *Server) handleUsageLogs(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	limit, _ := strconv.Atoi(q.Get("limit"))
	offset, _ := strconv.Atoi(q.Get("offset"))
	status, _ := strconv.Atoi(q.Get("status"))

	rows, err := s.deps.Store.ListUsageLogs(r.Context(), store.UsageLogFilter{
		Limit:       limit,
		Offset:      offset,
		AccessKeyID: strings.TrimSpace(q.Get("access_key_id")),
		ChannelID:   strings.TrimSpace(q.Get("channel_id")),
		Model:       strings.TrimSpace(q.Get("model")),
		Status:      status,
	})
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "failed to query usage logs"})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"data": rows})
}

func (s *Server) handleAccessKeys(w http.ResponseWriter, r *http.Request) {
	snap := s.deps.Snapshots.Load()
	loc := time.UTC
	if snap != nil && snap.Location != nil {
		loc = snap.Location
	}
	nowInLoc := time.Now().In(loc)
	today := nowInLoc.Format("2006-01-02")
	monthPrefix := nowInLoc.Format("2006-01")

	keys, err := s.deps.Store.ListAccessKeys(r.Context())
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "failed to list access keys"})
		return
	}
	todayStats, monthStats, err := s.deps.Store.GetAccessKeyStats(r.Context(), today, monthPrefix)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "failed to query access key stats"})
		return
	}

	type keyView struct {
		store.AccessKeyRecord
		InFlight int                  `json:"inflight"`
		Today    store.KeyUsageTotals `json:"today"`
		Month    store.KeyUsageTotals `json:"month"`
	}

	out := make([]keyView, 0, len(keys))
	for _, k := range keys {
		inflight := 0
		if s.deps.KeyGuard != nil {
			inflight = s.deps.KeyGuard.InFlight(k.ID)
		}
		out = append(out, keyView{
			AccessKeyRecord: k,
			InFlight:        inflight,
			Today:           todayStats[k.ID],
			Month:           monthStats[k.ID],
		})
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"day":   today,
		"month": monthPrefix,
		"data":  out,
	})
}

func (s *Server) handleReload(w http.ResponseWriter, r *http.Request) {
	if s.deps.OnReload == nil {
		writeJSON(w, http.StatusNotImplemented, map[string]string{"error": "reload handler not configured"})
		return
	}
	ver, err := s.deps.OnReload(r.Context())
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": security.RedactSecrets(err.Error())})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"status":           "reloaded",
		"snapshot_version": ver,
	})
}

func (s *Server) handleResetCredential(w http.ResponseWriter, r *http.Request) {
	credID := strings.TrimSpace(chi.URLParam(r, "id"))
	snap := s.deps.Snapshots.Load()
	if snap == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "snapshot not loaded"})
		return
	}
	if _, exists := snap.CredentialsByID[credID]; !exists {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "credential not found"})
		return
	}
	s.deps.Tracker.ResetCredential(credID)
	if s.deps.Store != nil {
		_ = s.deps.Store.UpdateCredentialHealth(r.Context(), credID, resilience.StateHealthy, nil)
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"status":        "reset",
		"credential_id": credID,
		"health_state":  resilience.StateHealthy,
	})
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	b, _ := json.Marshal(v)
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_, _ = w.Write(b)
}

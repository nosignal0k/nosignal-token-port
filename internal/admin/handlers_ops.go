package admin

import (
	"errors"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/nosignal0k/nosignal-token-port/extensions/archiver"
	"github.com/nosignal0k/nosignal-token-port/internal/security"
	"github.com/nosignal0k/nosignal-token-port/internal/store"
)

var allAlertEventOptions = []string{
	"budget_warn_80",
	"budget_exceeded",
	"cred_quarantined",
	"channel_open",
	"channel_recovered",
	"archive_failed",
}

func (s *Server) masterKeys() *security.MasterKeys {
	if s.deps.Snapshots == nil {
		return nil
	}
	if snap := s.deps.Snapshots.Load(); snap != nil {
		return snap.MasterKeys
	}
	return nil
}

// ── Cold Archive Management APIs ────────────────────────────────────────────

func (s *Server) handleArchiveStatus(w http.ResponseWriter, r *http.Request) {
	if s.deps.Store == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "store not available"})
		return
	}
	settingsWithSecret, err := s.deps.Store.GetArchiveSettings(r.Context(), nil)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "failed to load archive settings"})
		return
	}

	var (
		running       bool
		logDirEnabled bool
		nextRunStr    string
		cutoffBound   string
	)
	if s.deps.Archiver != nil {
		running = s.deps.Archiver.IsRunning()
		logDirEnabled = s.deps.Archiver.LogDirEnabled()
		cutoffBound = s.deps.Archiver.CutoffBound(settingsWithSecret.RetentionDays)
		if next := s.deps.Archiver.NextScheduledRun(&settingsWithSecret.ArchiveSettings); next != nil {
			nextRunStr = next.Format(time.RFC3339)
		}
	}

	hotStats, err := s.deps.Store.GetUsageHotStats(r.Context(), cutoffBound)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "failed to query hot usage stats"})
		return
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"settings":           settingsWithSecret.ArchiveSettings,
		"running":            running,
		"log_dir_enabled":    logDirEnabled,
		"next_scheduled_run": nextRunStr,
		"cutoff_bound":       cutoffBound,
		"hot_stats":          hotStats,
	})
}

func (s *Server) handleArchiveUpdateConfig(w http.ResponseWriter, r *http.Request) {
	if s.deps.Store == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "store not available"})
		return
	}
	var req store.UpdateArchiveSettingsInput
	if err := decodeJSONBody(w, r, &req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid json body"})
		return
	}

	saved, err := s.deps.Store.UpdateArchiveSettings(r.Context(), req, s.masterKeys())
	if err != nil {
		writeStoreErr(w, err)
		return
	}

	var nextRunStr string
	if s.deps.Archiver != nil {
		s.deps.Archiver.NotifyConfigChanged()
		if next := s.deps.Archiver.NextScheduledRun(saved); next != nil {
			nextRunStr = next.Format(time.RFC3339)
		}
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"settings":           saved,
		"next_scheduled_run": nextRunStr,
	})
}

func (s *Server) handleArchiveTestS3(w http.ResponseWriter, r *http.Request) {
	if s.deps.Archiver == nil || s.deps.Store == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "archiver not configured"})
		return
	}

	var req struct {
		S3Endpoint        string `json:"s3_endpoint"`
		S3Region          string `json:"s3_region"`
		S3Bucket          string `json:"s3_bucket"`
		S3Prefix          string `json:"s3_prefix"`
		S3AccessKeyID     string `json:"s3_access_key_id"`
		S3SecretAccessKey string `json:"s3_secret_access_key"`
		S3ForcePathStyle  *bool  `json:"s3_force_path_style"`
	}
	if err := decodeJSONBody(w, r, &req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid json body"})
		return
	}

	stored, err := s.deps.Store.GetArchiveSettings(r.Context(), s.masterKeys())
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "failed to load stored archive settings"})
		return
	}

	cfg := archiver.S3Config{
		Endpoint:        firstNonEmpty(req.S3Endpoint, stored.S3Endpoint),
		Region:          firstNonEmpty(req.S3Region, stored.S3Region),
		Bucket:          firstNonEmpty(req.S3Bucket, stored.S3Bucket),
		Prefix:          firstNonEmpty(req.S3Prefix, stored.S3Prefix),
		AccessKeyID:     firstNonEmpty(req.S3AccessKeyID, stored.S3AccessKeyID),
		SecretAccessKey: firstNonEmpty(req.S3SecretAccessKey, stored.S3SecretAccessKey),
		ForcePathStyle:  stored.S3ForcePathStyle,
	}
	if req.S3ForcePathStyle != nil {
		cfg.ForcePathStyle = *req.S3ForcePathStyle
	}

	latency, err := s.deps.Archiver.TestS3(r.Context(), cfg)
	if err != nil {
		writeJSON(w, http.StatusOK, map[string]any{
			"ok":         false,
			"latency_ms": latency.Milliseconds(),
			"error":      security.RedactSecrets(err.Error()),
		})
		return
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"ok":         true,
		"latency_ms": latency.Milliseconds(),
	})
}

func (s *Server) handleArchiveRunNow(w http.ResponseWriter, r *http.Request) {
	if s.deps.Archiver == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "archiver not configured"})
		return
	}
	// Extend per-request write deadline for potentially large manual archive passes.
	rc := http.NewResponseController(w)
	_ = rc.SetWriteDeadline(time.Now().Add(5 * time.Minute))

	summary, err := s.deps.Archiver.RunNow(r.Context(), "manual")
	if errors.Is(err, archiver.ErrArchiveAlreadyRunning) {
		writeJSON(w, http.StatusConflict, map[string]string{"error": "cold archive job is already running"})
		return
	}
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{
			"ok":      false,
			"error":   security.RedactSecrets(err.Error()),
			"summary": summary,
		})
		return
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"ok":      true,
		"summary": summary,
	})
}

func (s *Server) handleArchiveListRuns(w http.ResponseWriter, r *http.Request) {
	if s.deps.Store == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "store not available"})
		return
	}
	limit := 50
	if raw := strings.TrimSpace(r.URL.Query().Get("limit")); raw != "" {
		if v, err := strconv.Atoi(raw); err == nil && v > 0 {
			limit = v
		}
	}
	runs, err := s.deps.Store.ListArchiveRuns(r.Context(), limit)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "failed to list archive runs"})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"data": runs})
}

// ── Proactive Alert Channel & Delivery APIs ─────────────────────────────────

func (s *Server) handleListAlertChannels(w http.ResponseWriter, r *http.Request) {
	if s.deps.Store == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "store not available"})
		return
	}
	channels, err := s.deps.Store.ListAlertChannels(r.Context())
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "failed to list alert channels"})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"data":             channels,
		"available_events": allAlertEventOptions,
	})
}

func (s *Server) handleCreateAlertChannel(w http.ResponseWriter, r *http.Request) {
	if s.deps.Store == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "store not available"})
		return
	}
	var req store.CreateAlertChannelInput
	if err := decodeJSONBody(w, r, &req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid json body"})
		return
	}
	rec, err := s.deps.Store.CreateAlertChannel(r.Context(), req, s.masterKeys())
	if err != nil {
		writeStoreErr(w, err)
		return
	}
	if s.deps.Alerts != nil {
		_ = s.deps.Alerts.ReloadChannels(r.Context())
	}
	writeJSON(w, http.StatusCreated, map[string]any{"channel": rec})
}

func (s *Server) handleUpdateAlertChannel(w http.ResponseWriter, r *http.Request) {
	if s.deps.Store == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "store not available"})
		return
	}
	id := chi.URLParam(r, "id")
	var req store.UpdateAlertChannelInput
	if err := decodeJSONBody(w, r, &req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid json body"})
		return
	}
	rec, err := s.deps.Store.UpdateAlertChannel(r.Context(), id, req, s.masterKeys())
	if err != nil {
		writeStoreErr(w, err)
		return
	}
	if s.deps.Alerts != nil {
		_ = s.deps.Alerts.ReloadChannels(r.Context())
	}
	writeJSON(w, http.StatusOK, map[string]any{"channel": rec})
}

func (s *Server) handleDeleteAlertChannel(w http.ResponseWriter, r *http.Request) {
	if s.deps.Store == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "store not available"})
		return
	}
	id := chi.URLParam(r, "id")
	if err := s.deps.Store.DeleteAlertChannel(r.Context(), id); err != nil {
		writeStoreErr(w, err)
		return
	}
	if s.deps.Alerts != nil {
		_ = s.deps.Alerts.ReloadChannels(r.Context())
	}
	writeJSON(w, http.StatusOK, map[string]any{"status": "deleted", "id": id})
}

func (s *Server) handleTestAlertChannel(w http.ResponseWriter, r *http.Request) {
	if s.deps.Alerts == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "alert dispatcher not configured"})
		return
	}
	id := chi.URLParam(r, "id")
	start := time.Now()
	rec, err := s.deps.Alerts.SendTest(r.Context(), id)
	if err != nil {
		writeStoreErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":         rec.Status == "sent",
		"latency_ms": time.Since(start).Milliseconds(),
		"delivery":   rec,
	})
}

func (s *Server) handleListAlertDeliveries(w http.ResponseWriter, r *http.Request) {
	if s.deps.Store == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "store not available"})
		return
	}
	q := r.URL.Query()
	filter := store.AlertDeliveryFilter{
		Limit:     50,
		ChannelID: strings.TrimSpace(q.Get("channel_id")),
		Status:    strings.TrimSpace(q.Get("status")),
	}
	if raw := strings.TrimSpace(q.Get("limit")); raw != "" {
		if v, err := strconv.Atoi(raw); err == nil && v > 0 {
			filter.Limit = v
		}
	}
	deliveries, err := s.deps.Store.ListAlertDeliveries(r.Context(), filter)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "failed to list alert deliveries"})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"data": deliveries})
}

func firstNonEmpty(a, b string) string {
	if strings.TrimSpace(a) != "" {
		return strings.TrimSpace(a)
	}
	return strings.TrimSpace(b)
}

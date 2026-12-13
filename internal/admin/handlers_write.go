package admin

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/nosignal0k/nosignal-token-port/internal/resilience"
	"github.com/nosignal0k/nosignal-token-port/internal/security"
	"github.com/nosignal0k/nosignal-token-port/internal/store"
	"github.com/nosignal0k/nosignal-token-port/pkg/quotamath"
)

const maxAdminBodyBytes = 1 << 20 // 1MB

func decodeJSONBody(w http.ResponseWriter, r *http.Request, dst any) error {
	return json.NewDecoder(http.MaxBytesReader(w, r.Body, maxAdminBodyBytes)).Decode(dst)
}

func (s *Server) rebuildSnapshot(ctx context.Context) (int64, error) {
	snap := s.deps.Snapshots.Load()
	if snap == nil {
		return 0, errors.New("initial snapshot not loaded")
	}
	newSnap, err := s.deps.Snapshots.BuildAndStoreFromStore(ctx, snap.Config, snap.MasterKeys, s.deps.Store)
	if err != nil {
		return 0, err
	}
	return newSnap.Version, nil
}

func writeStoreErr(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, store.ErrNotFound):
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "record not found"})
	case errors.Is(err, store.ErrConflict):
		writeJSON(w, http.StatusConflict, map[string]string{"error": "record with same name or id already exists"})
	default:
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": security.RedactSecrets(err.Error())})
	}
}

// ── Channels & Credentials CRUD ─────────────────────────────────────────────

func (s *Server) handleListChannels(w http.ResponseWriter, r *http.Request) {
	snap := s.deps.Snapshots.Load()
	if snap == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "snapshot not loaded"})
		return
	}
	channels, err := s.deps.Store.ListChannels(r.Context(), snap.MasterKeys)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "failed to list channels"})
		return
	}

	type credDetail struct {
		store.CredentialRecord
		InFlight      int                             `json:"inflight"`
		Health        resilience.CredentialStatusView `json:"health"`
		ModelLockouts []resilience.ModelLockoutView   `json:"model_lockouts"`
	}
	type channelDetail struct {
		store.ChannelRecord
		Health      resilience.ChannelStatusView `json:"health"`
		Credentials []credDetail                 `json:"credentials"`
	}

	out := make([]channelDetail, 0, len(channels))
	for _, ch := range channels {
		cd := channelDetail{
			ChannelRecord: ch,
			Health:        s.deps.Tracker.ChannelStatus(ch.ID),
			Credentials:   make([]credDetail, 0, len(ch.Credentials)),
		}
		for _, cr := range ch.Credentials {
			inflight := 0
			if s.deps.CredGuard != nil {
				inflight = s.deps.CredGuard.InFlight(cr.ID)
			}
			cd.Credentials = append(cd.Credentials, credDetail{
				CredentialRecord: cr,
				InFlight:         inflight,
				Health:           s.deps.Tracker.CredentialStatus(cr.ID),
				ModelLockouts:    s.deps.Tracker.CredentialModelLockouts(cr.ID),
			})
		}
		out = append(out, cd)
	}
	writeJSON(w, http.StatusOK, map[string]any{"data": out})
}

func (s *Server) handleCreateChannel(w http.ResponseWriter, r *http.Request) {
	snap := s.deps.Snapshots.Load()
	if snap == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "snapshot not loaded"})
		return
	}
	var in store.CreateChannelInput
	if err := decodeJSONBody(w, r, &in); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid json payload"})
		return
	}
	rec, err := s.deps.Store.CreateChannel(r.Context(), in, snap.MasterKeys)
	if err != nil {
		writeStoreErr(w, err)
		return
	}
	ver, err := s.rebuildSnapshot(r.Context())
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "channel saved but snapshot rebuild failed"})
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{
		"data":             rec,
		"snapshot_version": ver,
	})
}

func (s *Server) handleUpdateChannel(w http.ResponseWriter, r *http.Request) {
	id := strings.TrimSpace(chi.URLParam(r, "id"))
	var in store.UpdateChannelInput
	if err := decodeJSONBody(w, r, &in); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid json payload"})
		return
	}
	rec, err := s.deps.Store.UpdateChannel(r.Context(), id, in)
	if err != nil {
		writeStoreErr(w, err)
		return
	}
	ver, err := s.rebuildSnapshot(r.Context())
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "channel updated but snapshot rebuild failed"})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"data":             rec,
		"snapshot_version": ver,
	})
}

func (s *Server) handleDeleteChannel(w http.ResponseWriter, r *http.Request) {
	id := strings.TrimSpace(chi.URLParam(r, "id"))
	if err := s.deps.Store.SoftDeleteChannel(r.Context(), id); err != nil {
		writeStoreErr(w, err)
		return
	}
	ver, err := s.rebuildSnapshot(r.Context())
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "channel disabled but snapshot rebuild failed"})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"status":           "disabled",
		"id":               id,
		"snapshot_version": ver,
	})
}

func (s *Server) handleCreateCredential(w http.ResponseWriter, r *http.Request) {
	snap := s.deps.Snapshots.Load()
	if snap == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "snapshot not loaded"})
		return
	}
	channelID := strings.TrimSpace(chi.URLParam(r, "id"))
	var in store.CredentialInput
	if err := decodeJSONBody(w, r, &in); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid json payload"})
		return
	}
	rec, err := s.deps.Store.CreateCredential(r.Context(), channelID, in, snap.MasterKeys)
	if err != nil {
		writeStoreErr(w, err)
		return
	}
	ver, err := s.rebuildSnapshot(r.Context())
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "credential saved but snapshot rebuild failed"})
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{
		"data":             rec,
		"snapshot_version": ver,
	})
}

func (s *Server) handleUpdateCredential(w http.ResponseWriter, r *http.Request) {
	snap := s.deps.Snapshots.Load()
	if snap == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "snapshot not loaded"})
		return
	}
	credID := strings.TrimSpace(chi.URLParam(r, "id"))
	var in store.UpdateCredentialInput
	if err := decodeJSONBody(w, r, &in); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid json payload"})
		return
	}
	rec, rotated, err := s.deps.Store.UpdateCredential(r.Context(), credID, in, snap.MasterKeys)
	if err != nil {
		writeStoreErr(w, err)
		return
	}
	if rotated && s.deps.Tracker != nil {
		s.deps.Tracker.ResetCredential(credID)
	}
	ver, err := s.rebuildSnapshot(r.Context())
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "credential updated but snapshot rebuild failed"})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"data":             rec,
		"key_rotated":      rotated,
		"snapshot_version": ver,
	})
}

func (s *Server) handleDeleteCredential(w http.ResponseWriter, r *http.Request) {
	credID := strings.TrimSpace(chi.URLParam(r, "id"))
	if err := s.deps.Store.SoftDeleteCredential(r.Context(), credID); err != nil {
		writeStoreErr(w, err)
		return
	}
	ver, err := s.rebuildSnapshot(r.Context())
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "credential disabled but snapshot rebuild failed"})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"status":           "disabled",
		"id":               credID,
		"snapshot_version": ver,
	})
}

func (s *Server) handleUnlockModel(w http.ResponseWriter, r *http.Request) {
	credID := strings.TrimSpace(chi.URLParam(r, "id"))
	model := strings.TrimSpace(chi.URLParam(r, "model"))
	if unesc, err := url.PathUnescape(model); err == nil && unesc != "" {
		model = unesc
	}
	if model == "" {
		model = strings.TrimSpace(r.URL.Query().Get("model"))
	}
	if credID == "" || model == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "credential id and model are required"})
		return
	}
	snap := s.deps.Snapshots.Load()
	if snap == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "snapshot not loaded"})
		return
	}
	if _, exists := snap.CredentialsByID[credID]; !exists {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "credential not found"})
		return
	}
	unlocked := s.deps.Tracker.UnlockModel(credID, model)
	writeJSON(w, http.StatusOK, map[string]any{
		"status":        "unlocked",
		"credential_id": credID,
		"model":         model,
		"was_locked":    unlocked,
	})
}

// ── Access Keys CRUD ────────────────────────────────────────────────────────

type accessKeyWritePayload struct {
	ID                string   `json:"id"`
	Name              string   `json:"name"`
	OwnerLabel        string   `json:"owner_label"`
	AllowedModels     []string `json:"allowed_models"`
	MaxConcurrency    int      `json:"max_concurrency"`
	DailyBudgetNano   *int64   `json:"daily_budget_nano"`
	MonthlyBudgetNano *int64   `json:"monthly_budget_nano"`
	DailyBudgetUSD    *float64 `json:"daily_budget_usd"`
	MonthlyBudgetUSD  *float64 `json:"monthly_budget_usd"`
	BudgetAction      string   `json:"budget_action"`
	Enabled           *bool    `json:"enabled"`
}

func resolveNano(nanoPtr *int64, usdPtr *float64) int64 {
	if nanoPtr != nil {
		return *nanoPtr
	}
	if usdPtr != nil {
		return quotamath.USDToNano(*usdPtr)
	}
	return 0
}

func (s *Server) handleCreateAccessKey(w http.ResponseWriter, r *http.Request) {
	snap := s.deps.Snapshots.Load()
	if snap == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "snapshot not loaded"})
		return
	}
	var payload accessKeyWritePayload
	if err := decodeJSONBody(w, r, &payload); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid json payload"})
		return
	}
	rec, rawKey, err := s.deps.Store.CreateAccessKey(r.Context(), store.CreateAccessKeyInput{
		ID:                payload.ID,
		Name:              payload.Name,
		OwnerLabel:        payload.OwnerLabel,
		AllowedModels:     payload.AllowedModels,
		MaxConcurrency:    payload.MaxConcurrency,
		DailyBudgetNano:   resolveNano(payload.DailyBudgetNano, payload.DailyBudgetUSD),
		MonthlyBudgetNano: resolveNano(payload.MonthlyBudgetNano, payload.MonthlyBudgetUSD),
		BudgetAction:      payload.BudgetAction,
		Enabled:           payload.Enabled,
	}, snap.MasterKeys)
	if err != nil {
		writeStoreErr(w, err)
		return
	}
	ver, err := s.rebuildSnapshot(r.Context())
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "access key saved but snapshot rebuild failed"})
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{
		"data":             rec,
		"raw_key":          rawKey, // Displayed once only; never persisted or returned again.
		"snapshot_version": ver,
	})
}

func (s *Server) handleUpdateAccessKey(w http.ResponseWriter, r *http.Request) {
	id := strings.TrimSpace(chi.URLParam(r, "id"))
	var payload accessKeyWritePayload
	if err := decodeJSONBody(w, r, &payload); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid json payload"})
		return
	}
	rec, err := s.deps.Store.UpdateAccessKey(r.Context(), id, store.UpdateAccessKeyInput{
		Name:              payload.Name,
		OwnerLabel:        payload.OwnerLabel,
		AllowedModels:     payload.AllowedModels,
		MaxConcurrency:    payload.MaxConcurrency,
		DailyBudgetNano:   resolveNano(payload.DailyBudgetNano, payload.DailyBudgetUSD),
		MonthlyBudgetNano: resolveNano(payload.MonthlyBudgetNano, payload.MonthlyBudgetUSD),
		BudgetAction:      payload.BudgetAction,
		Enabled:           payload.Enabled,
	})
	if err != nil {
		writeStoreErr(w, err)
		return
	}
	ver, err := s.rebuildSnapshot(r.Context())
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "access key updated but snapshot rebuild failed"})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"data":             rec,
		"snapshot_version": ver,
	})
}

func (s *Server) handleDeleteAccessKey(w http.ResponseWriter, r *http.Request) {
	id := strings.TrimSpace(chi.URLParam(r, "id"))
	if err := s.deps.Store.SoftDeleteAccessKey(r.Context(), id); err != nil {
		writeStoreErr(w, err)
		return
	}
	ver, err := s.rebuildSnapshot(r.Context())
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "access key disabled but snapshot rebuild failed"})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"status":           "disabled",
		"id":               id,
		"snapshot_version": ver,
	})
}

// ── Model Prices CRUD & Unpriced Detection ──────────────────────────────────

type modelPriceView struct {
	store.ModelPriceRecord
	InputUSDPer1M      float64 `json:"input_usd_per_1m"`
	CacheReadUSDPer1M  float64 `json:"cache_read_usd_per_1m"`
	CacheWriteUSDPer1M float64 `json:"cache_write_usd_per_1m"`
	OutputUSDPer1M     float64 `json:"output_usd_per_1m"`
	ReasoningUSDPer1M  float64 `json:"reasoning_usd_per_1m"`
}

func toModelPriceView(p store.ModelPriceRecord) modelPriceView {
	return modelPriceView{
		ModelPriceRecord:   p,
		InputUSDPer1M:      quotamath.NanoToUSD(p.InputNanoPer1M),
		CacheReadUSDPer1M:  quotamath.NanoToUSD(p.CacheReadNanoPer1M),
		CacheWriteUSDPer1M: quotamath.NanoToUSD(p.CacheWriteNanoPer1M),
		OutputUSDPer1M:     quotamath.NanoToUSD(p.OutputNanoPer1M),
		ReasoningUSDPer1M:  quotamath.NanoToUSD(p.ReasoningNanoPer1M),
	}
}

func (s *Server) handleListModelPrices(w http.ResponseWriter, r *http.Request) {
	prices, err := s.deps.Store.ListModelPrices(r.Context())
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "failed to list model prices"})
		return
	}
	loc := time.UTC
	if snap := s.deps.Snapshots.Load(); snap != nil && snap.Location != nil {
		loc = snap.Location
	}
	since := time.Now().In(loc).AddDate(0, 0, -30).Format("2006-01-02")
	unpriced, err := s.deps.Store.ListUnpricedModels(r.Context(), since)
	if err != nil {
		unpriced = []string{}
	}
	views := make([]modelPriceView, 0, len(prices))
	for _, p := range prices {
		views = append(views, toModelPriceView(p))
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"data":            views,
		"unpriced_models": unpriced,
	})
}

type modelPriceWritePayload struct {
	ModelID             string   `json:"model_id"`
	InputNanoPer1M      *int64   `json:"input_nano_per_1m"`
	CacheReadNanoPer1M  *int64   `json:"cache_read_nano_per_1m"`
	CacheWriteNanoPer1M *int64   `json:"cache_write_nano_per_1m"`
	OutputNanoPer1M     *int64   `json:"output_nano_per_1m"`
	ReasoningNanoPer1M  *int64   `json:"reasoning_nano_per_1m"`
	InputUSDPer1M       *float64 `json:"input_usd_per_1m"`
	CacheReadUSDPer1M   *float64 `json:"cache_read_usd_per_1m"`
	CacheWriteUSDPer1M  *float64 `json:"cache_write_usd_per_1m"`
	OutputUSDPer1M      *float64 `json:"output_usd_per_1m"`
	ReasoningUSDPer1M   *float64 `json:"reasoning_usd_per_1m"`
	Source              string   `json:"source"`
}

func (s *Server) handleUpsertModelPrice(w http.ResponseWriter, r *http.Request) {
	var p modelPriceWritePayload
	if err := decodeJSONBody(w, r, &p); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid json payload"})
		return
	}
	modelID := strings.TrimSpace(p.ModelID)
	if param := strings.TrimSpace(chi.URLParam(r, "model")); param != "" {
		if unesc, err := url.PathUnescape(param); err == nil && unesc != "" {
			modelID = unesc
		} else {
			modelID = param
		}
	}
	rec, err := s.deps.Store.UpsertModelPrice(r.Context(), store.ModelPriceRecord{
		ModelID:             modelID,
		InputNanoPer1M:      resolveNano(p.InputNanoPer1M, p.InputUSDPer1M),
		CacheReadNanoPer1M:  resolveNano(p.CacheReadNanoPer1M, p.CacheReadUSDPer1M),
		CacheWriteNanoPer1M: resolveNano(p.CacheWriteNanoPer1M, p.CacheWriteUSDPer1M),
		OutputNanoPer1M:     resolveNano(p.OutputNanoPer1M, p.OutputUSDPer1M),
		ReasoningNanoPer1M:  resolveNano(p.ReasoningNanoPer1M, p.ReasoningUSDPer1M),
		Source:              p.Source,
	})
	if err != nil {
		writeStoreErr(w, err)
		return
	}
	ver, err := s.rebuildSnapshot(r.Context())
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "price saved but snapshot rebuild failed"})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"data":             toModelPriceView(*rec),
		"snapshot_version": ver,
	})
}

func (s *Server) handleDeleteModelPrice(w http.ResponseWriter, r *http.Request) {
	modelID := strings.TrimSpace(chi.URLParam(r, "model"))
	if unesc, err := url.PathUnescape(modelID); err == nil && unesc != "" {
		modelID = unesc
	}
	if modelID == "" {
		modelID = strings.TrimSpace(r.URL.Query().Get("model_id"))
	}
	if err := s.deps.Store.DeleteModelPrice(r.Context(), modelID); err != nil {
		writeStoreErr(w, err)
		return
	}
	ver, err := s.rebuildSnapshot(r.Context())
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "price deleted but snapshot rebuild failed"})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"status":           "deleted",
		"model_id":         modelID,
		"snapshot_version": ver,
	})
}

// ── System Settings (Global Daily Kill-Switch & Public Base URL) ────────────

func (s *Server) handleGetSettings(w http.ResponseWriter, r *http.Request) {
	settings, err := s.deps.Store.GetSystemSettings(r.Context())
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "failed to load settings"})
		return
	}
	var todaySpendNano int64
	if s.deps.Budget != nil {
		todaySpendNano = s.deps.Budget.Snapshot().GlobalTodayNano
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"global_daily_budget_nano": settings.GlobalDailyBudgetNano,
		"global_daily_budget_usd":  quotamath.NanoToUSD(settings.GlobalDailyBudgetNano),
		"global_today_spend_nano":  todaySpendNano,
		"global_today_spend_usd":   quotamath.NanoToUSD(todaySpendNano),
		"gateway_public_base_url":  settings.GatewayPublicBaseURL,
	})
}

func (s *Server) handleUpdateSettings(w http.ResponseWriter, r *http.Request) {
	var payload struct {
		GlobalDailyBudgetNano *int64   `json:"global_daily_budget_nano"`
		GlobalDailyBudgetUSD  *float64 `json:"global_daily_budget_usd"`
		GatewayPublicBaseURL  *string  `json:"gateway_public_base_url"`
	}
	if err := decodeJSONBody(w, r, &payload); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid json payload"})
		return
	}
	cur, err := s.deps.Store.GetSystemSettings(r.Context())
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "failed to load current settings"})
		return
	}
	if payload.GlobalDailyBudgetNano != nil || payload.GlobalDailyBudgetUSD != nil {
		cur.GlobalDailyBudgetNano = resolveNano(payload.GlobalDailyBudgetNano, payload.GlobalDailyBudgetUSD)
	}
	if payload.GatewayPublicBaseURL != nil {
		cur.GatewayPublicBaseURL = strings.TrimRight(strings.TrimSpace(*payload.GatewayPublicBaseURL), "/")
	}
	if err := s.deps.Store.UpdateSystemSettings(r.Context(), cur); err != nil {
		writeStoreErr(w, err)
		return
	}
	ver, err := s.rebuildSnapshot(r.Context())
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "settings saved but snapshot rebuild failed"})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"global_daily_budget_nano": cur.GlobalDailyBudgetNano,
		"global_daily_budget_usd":  quotamath.NanoToUSD(cur.GlobalDailyBudgetNano),
		"gateway_public_base_url":  cur.GatewayPublicBaseURL,
		"snapshot_version":         ver,
	})
}

// ── In-Memory 50-Slot Debug Tap Control ─────────────────────────────────────

func (s *Server) handleDebugTapStatus(w http.ResponseWriter, _ *http.Request) {
	if s.deps.DebugTap == nil {
		writeJSON(w, http.StatusNotImplemented, map[string]string{"error": "debug tap extension not registered"})
		return
	}
	writeJSON(w, http.StatusOK, s.deps.DebugTap.Status())
}

func (s *Server) handleDebugTapConfig(w http.ResponseWriter, r *http.Request) {
	if s.deps.DebugTap == nil {
		writeJSON(w, http.StatusNotImplemented, map[string]string{"error": "debug tap extension not registered"})
		return
	}
	var payload struct {
		Enabled     bool   `json:"enabled"`
		AccessKeyID string `json:"access_key_id"`
		TTLMinutes  int    `json:"ttl_minutes"`
	}
	if err := decodeJSONBody(w, r, &payload); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid json payload"})
		return
	}
	st := s.deps.DebugTap.Configure(payload.Enabled, payload.AccessKeyID, payload.TTLMinutes)
	writeJSON(w, http.StatusOK, st)
}

func (s *Server) handleDebugTapEntries(w http.ResponseWriter, _ *http.Request) {
	if s.deps.DebugTap == nil {
		writeJSON(w, http.StatusNotImplemented, map[string]string{"error": "debug tap extension not registered"})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"status": s.deps.DebugTap.Status(),
		"data":   s.deps.DebugTap.Entries(),
	})
}

func (s *Server) handleDebugTapClear(w http.ResponseWriter, _ *http.Request) {
	if s.deps.DebugTap == nil {
		writeJSON(w, http.StatusNotImplemented, map[string]string{"error": "debug tap extension not registered"})
		return
	}
	s.deps.DebugTap.Clear()
	writeJSON(w, http.StatusOK, map[string]any{
		"status": "cleared",
	})
}

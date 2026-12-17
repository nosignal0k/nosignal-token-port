package core

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"github.com/nosignal0k/nosignal-token-port/dialects/base"
	"github.com/nosignal0k/nosignal-token-port/internal/accounting"
	"github.com/nosignal0k/nosignal-token-port/internal/resilience"
	"github.com/nosignal0k/nosignal-token-port/internal/security"
	"github.com/nosignal0k/nosignal-token-port/internal/store"
	"github.com/nosignal0k/nosignal-token-port/pkg/quotamath"
	"github.com/nosignal0k/nosignal-token-port/pkg/spi"
)

const (
	maxUpstreamErrorBody = 64 * 1024
	debugPreviewCap      = 16 * 1024 + 1
)

// Pipeline is the high-performance microkernel HTTP/SSE data-plane handler.
type Pipeline struct {
	registry    *Registry
	snapshots   *SnapshotManager
	tracker     *resilience.Tracker
	credGuard   *resilience.ConcurrencyGuard
	keyGuard    *resilience.ConcurrencyGuard
	catalog     *ModelCatalog
	affinity    *ResponseAffinityCache
	authLimiter *security.AuthFailLimiter
	budget      *accounting.BudgetTracker
	bus         *accounting.Bus
	alerts      spi.AlertEmitter
	store       store.Store
	logger      *slog.Logger
}

// PipelineDeps bundles dependencies for Pipeline construction.
type PipelineDeps struct {
	Registry    *Registry
	Snapshots   *SnapshotManager
	Tracker     *resilience.Tracker
	CredGuard   *resilience.ConcurrencyGuard
	KeyGuard    *resilience.ConcurrencyGuard
	Catalog     *ModelCatalog
	Affinity    *ResponseAffinityCache
	AuthLimiter *security.AuthFailLimiter
	Budget      *accounting.BudgetTracker
	Bus         *accounting.Bus
	Alerts      spi.AlertEmitter
	Store       store.Store
	Logger      *slog.Logger
}

func NewPipeline(deps PipelineDeps) *Pipeline {
	if deps.Logger == nil {
		deps.Logger = slog.Default()
	}
	if deps.CredGuard == nil {
		deps.CredGuard = resilience.NewConcurrencyGuard()
	}
	if deps.KeyGuard == nil {
		deps.KeyGuard = resilience.NewConcurrencyGuard()
	}
	if deps.Catalog == nil {
		deps.Catalog = NewModelCatalog(deps.Registry, deps.Logger)
	}
	if deps.Affinity == nil {
		deps.Affinity = NewResponseAffinityCache(DefaultAffinityMaxEntries, DefaultAffinityTTL)
	}
	if deps.AuthLimiter == nil {
		deps.AuthLimiter = security.NewAuthFailLimiter(10, 60*time.Second)
	}
	return &Pipeline{
		registry:    deps.Registry,
		snapshots:   deps.Snapshots,
		tracker:     deps.Tracker,
		credGuard:   deps.CredGuard,
		keyGuard:    deps.KeyGuard,
		catalog:     deps.Catalog,
		affinity:    deps.Affinity,
		authLimiter: deps.AuthLimiter,
		budget:      deps.Budget,
		bus:         deps.Bus,
		alerts:      deps.Alerts,
		store:       deps.Store,
		logger:      deps.Logger,
	}
}

// ServeHTTP executes the microkernel request pipeline end-to-end.
func (p *Pipeline) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	startedAt := time.Now()
	reqID := generateRequestID()
	w.Header().Set("X-Request-Id", reqID)

	snap := p.snapshots.Load()
	if snap == nil {
		writeRawError(w, http.StatusServiceUnavailable, "application/json", []byte(`{"error":"gateway not initialized"}`))
		return
	}

	// 1. Enforce bounded request body (anti-OOM / zip-bomb guard).
	maxBytes := int64(snap.Config.Security.MaxRequestBodyMB) * 1024 * 1024
	if maxBytes > 0 && r.Body != nil {
		r.Body = http.MaxBytesReader(w, r.Body, maxBytes)
	}

	// 2. Match inbound ProtocolDialect.
	dialect, match, ok := p.registry.MatchDialect(r)
	if !ok {
		writeRawError(w, http.StatusNotFound, "application/json", []byte(`{"error":"unsupported endpoint"}`))
		return
	}

	// 3. Source IP 401 ban check + microsecond CRC32 pre-check + constant-time HMAC lookup.
	clientIP := security.ClientIP(r)
	if banned, rem := p.authLimiter.IsBanned(clientIP); banned {
		ct, body := dialect.FormatGatewayError(http.StatusTooManyRequests, "auth_rate_limited", fmt.Sprintf("too many failed authentication attempts; retry in %ds", int(rem.Seconds())+1))
		writeRawError(w, http.StatusTooManyRequests, ct, body)
		return
	}

	rawKey, hasKey := dialect.ExtractGatewayKey(r)
	if !hasKey || !security.ValidateAccessKeyFormat(rawKey) {
		p.authLimiter.RecordFailure(clientIP)
		ct, body := dialect.FormatGatewayError(http.StatusUnauthorized, "invalid_api_key", "invalid or malformed gateway access key")
		writeRawError(w, http.StatusUnauthorized, ct, body)
		return
	}

	digest := snap.MasterKeys.HMACAccessKey(rawKey)
	ak, found := snap.AccessKeysByHMAC[digest]
	if !found || !security.EqualHMAC(ak.HMAC, digest) || !ak.Enabled {
		p.authLimiter.RecordFailure(clientIP)
		ct, body := dialect.FormatGatewayError(http.StatusUnauthorized, "invalid_api_key", "unauthorized gateway access key")
		writeRawError(w, http.StatusUnauthorized, ct, body)
		return
	}
	p.authLimiter.RecordSuccess(clientIP)

	// 4. Per-AccessKey concurrency guardrail.
	releaseKeySlot, acquired := p.keyGuard.TryAcquire(ak.ID, ak.MaxConcurrency)
	if !acquired {
		ct, body := dialect.FormatGatewayError(http.StatusTooManyRequests, "concurrency_limit_exceeded", "access key max_concurrency reached")
		writeRawError(w, http.StatusTooManyRequests, ct, body)
		return
	}
	defer releaseKeySlot()

	// 5. Fast-path: GET /v1/models (vendor-agnostic deduplicated Logical Model Catalog).
	if match.Endpoint == spi.EndpointModels {
		models := p.catalog.ListModels(r.Context(), snap, dialect, ak)
		ct, payload, err := dialect.FormatModelsResponse(models)
		if err != nil {
			errCT, errBody := dialect.FormatGatewayError(http.StatusInternalServerError, "models_format_error", "failed to format models response")
			writeRawError(w, http.StatusInternalServerError, errCT, errBody)
			return
		}
		w.Header().Set("Content-Type", ct)
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(payload)
		return
	}

	// 6. Read bounded request body & extract logical model.
	var reqBody []byte
	if r.Body != nil && r.Method != http.MethodGet && r.Method != http.MethodHead {
		var err error
		reqBody, err = io.ReadAll(r.Body)
		if err != nil {
			var maxErr *http.MaxBytesError
			if errors.As(err, &maxErr) {
				ct, body := dialect.FormatGatewayError(http.StatusRequestEntityTooLarge, "request_too_large", "request body exceeds maximum allowed size")
				writeRawError(w, http.StatusRequestEntityTooLarge, ct, body)
				return
			}
			ct, body := dialect.FormatGatewayError(http.StatusBadRequest, "invalid_body", "failed to read request body")
			writeRawError(w, http.StatusBadRequest, ct, body)
			return
		}
	}

	logicalModel, err := dialect.ExtractModel(r, match, reqBody)
	if err != nil {
		ct, body := dialect.FormatGatewayError(http.StatusBadRequest, "invalid_model", err.Error())
		writeRawError(w, http.StatusBadRequest, ct, body)
		return
	}

	// 7. Enforce AccessKey.AllowedModels against logical requested model.
	if match.Endpoint != spi.EndpointResponseLookup && logicalModel != "" && !ak.AllowsModel(logicalModel) {
		ct, body := dialect.FormatGatewayError(http.StatusForbidden, "model_not_allowed", fmt.Sprintf("access key is not permitted to use model %q", logicalModel))
		writeRawError(w, http.StatusForbidden, ct, body)
		return
	}

	// 7.5 Lock-free atomic.Int64 budget guardrail (global daily kill-switch + per-Key daily/monthly budgets).
	budgetLimit := accounting.BudgetLimit{
		AccessKeyID:       ak.ID,
		AccessKeyName:     ak.Name,
		DailyBudgetNano:   ak.DailyBudgetNano,
		MonthlyBudgetNano: ak.MonthlyBudgetNano,
		Action:            ak.BudgetAction,
	}
	if match.Billable && p.budget != nil {
		if bRes := p.budget.Check(budgetLimit, snap.GlobalDailyBudgetNano); !bRes.Allowed {
			ct, body := dialect.FormatGatewayError(http.StatusTooManyRequests, bRes.ErrorCode, bRes.Message)
			writeRawError(w, http.StatusTooManyRequests, ct, body)
			return
		}
	}

	// 8. Middleware BeforeForward hooks.
	rc := &spi.RequestContext{
		RequestID:      reqID,
		Method:         r.Method,
		Path:           r.URL.Path,
		AccessKeyID:    ak.ID,
		AccessKeyName:  ak.Name,
		OwnerLabel:     ak.Owner,
		DialectName:    dialect.Name(),
		Endpoint:       match.Endpoint,
		ModelRequested: logicalModel,
		Headers:        r.Header,
		StartedAt:      startedAt,
	}
	middlewares := p.registry.Middlewares()
	for _, mw := range middlewares {
		if err := mw.BeforeForward(r.Context(), rc); err != nil {
			ct, body := dialect.FormatGatewayError(http.StatusForbidden, "middleware_rejected", security.RedactSecrets(err.Error()))
			writeRawError(w, http.StatusForbidden, ct, body)
			return
		}
	}
	if rc.CaptureDebug && len(reqBody) > 0 {
		n := len(reqBody)
		if n > debugPreviewCap {
			n = debugPreviewCap
		}
		rc.RequestBodyPreview = append([]byte(nil), reqBody[:n]...)
	}
	notifyComplete := func(status int, respPreview []byte, rec *spi.UsageRecord) {
		if len(middlewares) == 0 {
			return
		}
		rc.HTTPStatus = status
		if rc.CaptureDebug && len(respPreview) > 0 {
			n := len(respPreview)
			if n > debugPreviewCap {
				n = debugPreviewCap
			}
			rc.ResponsePreview = append([]byte(nil), respPreview[:n]...)
		}
		for _, mw := range middlewares {
			mw.AfterComplete(r.Context(), rc, rec)
		}
	}

	// 9. Build candidates and invoke pluggable RoutingPolicy.
	candidates := p.buildCandidates(snap, dialect.Name(), match, logicalModel)
	if policy := p.registry.RoutingPolicy(); policy != nil {
		routeReq := spi.RouteRequest{
			Dialect:      dialect.Name(),
			LogicalModel: logicalModel,
			AccessKeyID:  ak.ID,
			ResponseID:   match.ResponseID,
			Headers:      r.Header,
		}
		candidates = policy.Select(r.Context(), routeReq, candidates)
	}
	if len(candidates) == 0 {
		ct, body := dialect.FormatGatewayError(http.StatusServiceUnavailable, "no_available_channel", fmt.Sprintf("no enabled upstream channel supports model %q for dialect %q", logicalModel, dialect.Name()))
		writeRawError(w, http.StatusServiceUnavailable, ct, body)
		notifyComplete(http.StatusServiceUnavailable, body, nil)
		return
	}

	// 10. Pre-first-byte Failover Loop (strictly terminates once any response header/byte is sent).
	maxAttempts := snap.Config.Resilience.MaxFailoverAttempts
	if maxAttempts <= 0 {
		maxAttempts = 5
	}
	streamIdleTimeout := time.Duration(snap.Config.Timeouts.StreamIdleChunkSec) * time.Second
	downstreamWriteTimeout := time.Duration(snap.Config.Timeouts.DownstreamWriteSec) * time.Second

	var (
		attempts       int
		lastStatus     int
		lastCT         string
		lastErrBody    []byte
		translator     = p.registry.Translator()
		triedAny       bool
	)

	for _, cand := range candidates {
		if attempts >= maxAttempts {
			break
		}

		// Explicit ProtocolTranslator SPI check (0 overhead on homogeneous fast-path).
		if !strings.EqualFold(dialect.Name(), cand.Dialect) {
			if translator == nil || !translator.CanTranslate(dialect.Name(), cand.Dialect) {
				ct, body := dialect.FormatGatewayError(http.StatusNotImplemented, "protocol_mismatch", spi.ErrProtocolMismatch.Error())
				writeRawError(w, http.StatusNotImplemented, ct, body)
				notifyComplete(http.StatusNotImplemented, body, nil)
				return
			}
		}

		if !p.tracker.IsCredentialAvailable(cand.CredentialID) {
			continue
		}
		if cand.TargetModel != "" && !p.tracker.IsModelAvailable(cand.CredentialID, cand.TargetModel) {
			continue
		}
		allowed, isProbe := p.tracker.TryEnterChannel(cand.ChannelID)
		if !allowed {
			continue
		}

		releaseCred, credOK := p.credGuard.TryAcquire(cand.CredentialID, cand.MaxConcurrency)
		if !credOK {
			if isProbe {
				p.tracker.ReleaseProbeOnSkip(cand.ChannelID)
			}
			continue
		}

		auth, hasAuth := p.registry.Authenticator(cand.Secret.AuthType)
		if !hasAuth {
			if isProbe {
				p.tracker.ReleaseProbeOnSkip(cand.ChannelID)
			}
			releaseCred()
			continue
		}

		upReq, upBody, isStream, err := dialect.PrepareUpstreamRequest(r.Context(), r, match, reqBody, cand.BaseURL, cand.TargetModel)
		if err != nil {
			if isProbe {
				p.tracker.ReleaseProbeOnSkip(cand.ChannelID)
			}
			releaseCred()
			p.logger.Error("prepare upstream request failed", "request_id", reqID, "channel", cand.ChannelName, "err", security.RedactSecrets(err.Error()))
			continue
		}
		if err := auth.Apply(r.Context(), upReq, cand.Dialect, cand.Secret); err != nil {
			if isProbe {
				p.tracker.ReleaseProbeOnSkip(cand.ChannelID)
			}
			releaseCred()
			continue
		}

		attempts++
		triedAny = true
		rc.ChannelID = cand.ChannelID
		rc.CredentialID = cand.CredentialID
		rc.ModelActual = cand.TargetModel
		attemptStart := time.Now()

		resp, err := snap.UpstreamClient(cand.Secret.ProxyURL).Do(upReq)
		if err != nil {
			releaseCred()
			if r.Context().Err() != nil {
				// Downstream client cancelled before upstream responded.
				return
			}
			redactedErr := security.RedactSecrets(err.Error())
			if rc.CaptureDebug {
				rc.FailoverTrace = append(rc.FailoverTrace, spi.FailoverAttempt{
					ChannelName:    cand.ChannelName,
					CredentialName: cand.CredentialName,
					TargetModel:    cand.TargetModel,
					StatusCode:     http.StatusBadGateway,
					Action:         string(spi.ErrChannelFailure),
					Reason:         redactedErr,
					DurationMs:     time.Since(attemptStart).Milliseconds(),
				})
			}
			if p.tracker.RecordChannelFailure(cand.ChannelID, isProbe, redactedErr) {
				p.emitChannelOpen(cand, http.StatusBadGateway, redactedErr)
			}
			p.logger.Warn("upstream transport failed; failing over", "request_id", reqID, "channel", cand.ChannelName, "cred", cand.CredentialName, "err", redactedErr)
			lastStatus = http.StatusBadGateway
			lastCT, lastErrBody = dialect.FormatGatewayError(http.StatusBadGateway, "upstream_transport_error", redactedErr)
			continue
		}

		if resp.StatusCode < 200 || resp.StatusCode >= 300 {
			errBody, _ := io.ReadAll(io.LimitReader(resp.Body, maxUpstreamErrorBody))
			_ = resp.Body.Close()

			classified := dialect.ClassifyError(resp.StatusCode, resp.Header, errBody)
			redactedBody := []byte(security.RedactSecrets(string(errBody)))
			respCT := resp.Header.Get("Content-Type")
			if respCT == "" {
				respCT = "application/json"
			}
			if rc.CaptureDebug {
				rc.FailoverTrace = append(rc.FailoverTrace, spi.FailoverAttempt{
					ChannelName:    cand.ChannelName,
					CredentialName: cand.CredentialName,
					TargetModel:    cand.TargetModel,
					StatusCode:     resp.StatusCode,
					Action:         string(classified.Action),
					Reason:         classified.Reason,
					DurationMs:     time.Since(attemptStart).Milliseconds(),
				})
			}

			switch classified.Action {
			case spi.ErrClientPassThrough:
				if isProbe {
					if p.tracker.RecordSuccess(cand.ChannelID, cand.CredentialID) {
						p.emitChannelRecovered(cand)
					}
				}
				releaseCred()
				base.CopyFilteredHeaders(w.Header(), resp.Header)
				w.Header().Set("Content-Type", respCT)
				w.WriteHeader(resp.StatusCode)
				_, _ = w.Write(redactedBody)
				notifyComplete(resp.StatusCode, redactedBody, nil)
				return

			case spi.ErrModelLockout:
				if isProbe {
					p.tracker.ReleaseProbeOnSkip(cand.ChannelID)
				}
				p.tracker.RecordModelLockout(cand.CredentialID, cand.TargetModel, classified.RetryAfter, classified.Reason)
				releaseCred()
				p.logger.Warn("model locked out on credential; failing over", "request_id", reqID, "channel", cand.ChannelName, "cred", cand.CredentialName, "model", cand.TargetModel, "reason", classified.Reason)

			case spi.ErrCredCooldown:
				if isProbe {
					p.tracker.ReleaseProbeOnSkip(cand.ChannelID)
				}
				until := p.tracker.RecordCredCooldown(cand.CredentialID, classified.RetryAfter, classified.Reason)
				p.persistCredHealth(cand.CredentialID, resilience.StateCredCooldown, &until)
				releaseCred()
				p.logger.Warn("credential entered cooldown; failing over", "request_id", reqID, "channel", cand.ChannelName, "cred", cand.CredentialName, "reason", classified.Reason)

			case spi.ErrCredQuarantine:
				if isProbe {
					p.tracker.ReleaseProbeOnSkip(cand.ChannelID)
				}
				if p.tracker.RecordCredQuarantine(cand.CredentialID, classified.Reason) {
					p.emitCredQuarantined(cand, resp.StatusCode, classified.Reason)
				}
				p.persistCredHealth(cand.CredentialID, resilience.StateCredQuarantined, nil)
				releaseCred()
				p.logger.Error("credential quarantined; failing over", "request_id", reqID, "channel", cand.ChannelName, "cred", cand.CredentialName, "reason", classified.Reason)

			default: // ErrChannelFailure
				if p.tracker.RecordChannelFailure(cand.ChannelID, isProbe, classified.Reason) {
					p.emitChannelOpen(cand, resp.StatusCode, classified.Reason)
				}
				releaseCred()
				p.logger.Warn("upstream channel failure; failing over", "request_id", reqID, "channel", cand.ChannelName, "status", resp.StatusCode, "reason", classified.Reason)
			}

			lastStatus = resp.StatusCode
			lastCT = respCT
			lastErrBody = redactedBody
			continue
		}

		// 2xx Success: mark healthy, write downstream headers and stream zero-copy!
		// STRICT RULE: Once WriteHeader is called below, NEVER retry or failover.
		if p.tracker.RecordModelSuccess(cand.ChannelID, cand.CredentialID, cand.TargetModel) {
			p.emitChannelRecovered(cand)
		}

		// Detect SSE content-type in case upstream streams even when stream hint was absent.
		if strings.Contains(strings.ToLower(resp.Header.Get("Content-Type")), "text/event-stream") {
			isStream = true
		}

		tap := dialect.NewStreamTap(isStream, match.Endpoint, upBody)
		var previewTap *previewStreamTap
		activeTap := tap
		if rc.CaptureDebug {
			previewTap = &previewStreamTap{inner: tap, cap: debugPreviewCap}
			activeTap = previewTap
		}
		base.CopyFilteredHeaders(w.Header(), resp.Header)
		w.WriteHeader(resp.StatusCode)

		copyRes := base.StreamCopy(r.Context(), w, resp.Body, activeTap, streamIdleTimeout, downstreamWriteTimeout, isStream, startedAt)
		_ = resp.Body.Close()
		releaseCred()

		if rc.CaptureDebug {
			rc.FailoverTrace = append(rc.FailoverTrace, spi.FailoverAttempt{
				ChannelName:    cand.ChannelName,
				CredentialName: cand.CredentialName,
				TargetModel:    cand.TargetModel,
				StatusCode:     resp.StatusCode,
				Action:         "success",
				DurationMs:     time.Since(attemptStart).Milliseconds(),
			})
		}

		usage, respID, hasUsage := tap.Result()
		if respID != "" {
			p.affinity.Set(respID, AffinityTarget{
				ChannelID:    cand.ChannelID,
				CredentialID: cand.CredentialID,
			})
		}

		var rec *spi.UsageRecord
		if match.Billable {
			if !hasUsage || copyRes.ClientAborted || copyRes.IdleTimedOut {
				if !hasUsage {
					usage = tap.EstimateOnAbort(upBody)
				}
			}
			totalMs := time.Since(startedAt).Milliseconds()
			if totalMs < 0 {
				totalMs = 0
			}
			var costNano int64
			if price, ok := snap.ModelPrices[cand.TargetModel]; ok {
				costNano = quotamath.CalculateCostNano(usage, price, 0)
			}
			if p.budget != nil && costNano > 0 {
				p.budget.RecordSpend(budgetLimit, costNano, snap.GlobalDailyBudgetNano)
			}
			uRec := spi.UsageRecord{
				RequestID:      reqID,
				AccessKeyID:    ak.ID,
				ChannelID:      cand.ChannelID,
				CredentialID:   cand.CredentialID,
				DialectName:    dialect.Name(),
				ModelRequested: logicalModel,
				ModelActual:    cand.TargetModel,
				Usage:          usage,
				CostNanoUSD:    costNano,
				TTFTMs:         copyRes.TTFTMs,
				TotalMs:        totalMs,
				HTTPStatus:     resp.StatusCode,
				CreatedAt:      startedAt.UTC(),
			}
			rec = &uRec
			if p.bus != nil {
				p.bus.Emit(uRec)
			}
		}

		var respPreview []byte
		if previewTap != nil {
			respPreview = previewTap.buf
		}
		notifyComplete(resp.StatusCode, respPreview, rec)
		return
	}

	if triedAny && lastStatus > 0 {
		writeRawError(w, lastStatus, lastCT, lastErrBody)
		notifyComplete(lastStatus, lastErrBody, nil)
		return
	}
	ct, body := dialect.FormatGatewayError(http.StatusServiceUnavailable, "all_upstreams_unavailable", "all eligible upstream channels/credentials are currently cooling down, quarantined, or at max concurrency")
	writeRawError(w, http.StatusServiceUnavailable, ct, body)
	notifyComplete(http.StatusServiceUnavailable, body, nil)
}

type previewStreamTap struct {
	inner spi.StreamTap
	buf   []byte
	cap   int
}

func (p *previewStreamTap) OnChunk(chunk []byte) {
	p.inner.OnChunk(chunk)
	if len(p.buf) < p.cap {
		rem := p.cap - len(p.buf)
		if len(chunk) > rem {
			chunk = chunk[:rem]
		}
		p.buf = append(p.buf, chunk...)
	}
}

func (p *previewStreamTap) OnResponseBody(body []byte) {
	p.inner.OnResponseBody(body)
	if len(p.buf) < p.cap {
		rem := p.cap - len(p.buf)
		if len(body) > rem {
			body = body[:rem]
		}
		p.buf = append(p.buf, body...)
	}
}

func (p *previewStreamTap) Result() (spi.TokenUsage, string, bool) {
	return p.inner.Result()
}

func (p *previewStreamTap) EstimateOnAbort(reqBody []byte) spi.TokenUsage {
	return p.inner.EstimateOnAbort(reqBody)
}

func (p *Pipeline) buildCandidates(snap *RuntimeSnapshot, dialectName string, match spi.RouteMatch, logicalModel string) []spi.Candidate {
	channels := snap.ChannelsByDialect[dialectName]
	out := make([]spi.Candidate, 0)

	// Handle GET /v1/responses/{id} sticky affinity first.
	if match.Endpoint == spi.EndpointResponseLookup {
		var preferred *AffinityTarget
		if t, ok := p.affinity.Get(match.ResponseID); ok {
			preferred = &t
			if ch, ok := snap.ChannelsByID[t.ChannelID]; ok && ch.Enabled {
				if cr, ok := snap.CredentialsByID[t.CredentialID]; ok && cr.Enabled {
					out = append(out, spi.Candidate{
						ChannelID:          ch.ID,
						ChannelName:        ch.Name,
						Dialect:            ch.Dialect,
						BaseURL:            ch.BaseURL,
						ChannelPriority:    -1, // Always try sticky creator first.
						ChannelOrder:       0,
						CredentialID:       cr.ID,
						CredentialName:     cr.Name,
						CredentialPriority: -1,
						CredentialOrder:    0,
						MaxConcurrency:     cr.MaxConcurrency,
						Secret:             cr.Secret,
					})
				}
			}
		}
		for _, ch := range channels {
			if !ch.Enabled {
				continue
			}
			for _, cr := range ch.Credentials {
				if !cr.Enabled {
					continue
				}
				if preferred != nil && ch.ID == preferred.ChannelID && cr.ID == preferred.CredentialID {
					continue
				}
				out = append(out, toCandidate(ch, cr, ""))
			}
		}
		return out
	}

	for _, ch := range channels {
		if !ch.Enabled {
			continue
		}
		targetModel, ok := ch.SupportsModel(logicalModel)
		if !ok {
			continue
		}
		for _, cr := range ch.Credentials {
			if !cr.Enabled {
				continue
			}
			out = append(out, toCandidate(ch, cr, targetModel))
		}
	}
	return out
}

func toCandidate(ch *ChannelRuntime, cr *CredentialRuntime, targetModel string) spi.Candidate {
	return spi.Candidate{
		ChannelID:          ch.ID,
		ChannelName:        ch.Name,
		Dialect:            ch.Dialect,
		BaseURL:            ch.BaseURL,
		ChannelPriority:    ch.Priority,
		ChannelOrder:       ch.Order,
		CredentialID:       cr.ID,
		CredentialName:     cr.Name,
		CredentialPriority: cr.Priority,
		CredentialOrder:    cr.Order,
		TargetModel:        targetModel,
		MaxConcurrency:     cr.MaxConcurrency,
		Secret:             cr.Secret,
	}
}

func (p *Pipeline) persistCredHealth(credID, state string, until *time.Time) {
	if p.store == nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if err := p.store.UpdateCredentialHealth(ctx, credID, state, until); err != nil {
		p.logger.Warn("persist credential health failed", "cred_id", credID, "state", state, "err", err)
	}
}

func (p *Pipeline) emitCredQuarantined(cand spi.Candidate, statusCode int, reason string) {
	if p.alerts == nil {
		return
	}
	safeReason := security.RedactSecrets(reason)
	p.alerts.Emit(spi.AlertEvent{
		Type:     spi.AlertCredQuarantined,
		Severity: spi.AlertSeverityCritical,
		DedupKey: "cred_quarantined:" + cand.CredentialID,
		Title:    fmt.Sprintf("Credential Quarantined (%s / %s)", cand.ChannelName, cand.CredentialName),
		Message:  fmt.Sprintf("Upstream credential %q on channel %q entered CRED_QUARANTINED (HTTP %d: %s).", cand.CredentialName, cand.ChannelName, statusCode, safeReason),
		Metadata: map[string]any{
			"channel_id":      cand.ChannelID,
			"channel_name":    cand.ChannelName,
			"credential_id":   cand.CredentialID,
			"credential_name": cand.CredentialName,
			"dialect":         cand.Dialect,
			"http_status":     statusCode,
			"reason":          safeReason,
		},
	})
}

func (p *Pipeline) emitChannelOpen(cand spi.Candidate, statusCode int, reason string) {
	if p.alerts == nil {
		return
	}
	safeReason := security.RedactSecrets(reason)
	p.alerts.Emit(spi.AlertEvent{
		Type:     spi.AlertChannelOpen,
		Severity: spi.AlertSeverityCritical,
		DedupKey: "channel_open:" + cand.ChannelID,
		Title:    fmt.Sprintf("Channel Circuit Breaker Opened (%s)", cand.ChannelName),
		Message:  fmt.Sprintf("Upstream channel %q reached failure threshold and entered CHANNEL_OPEN (HTTP %d: %s).", cand.ChannelName, statusCode, safeReason),
		Metadata: map[string]any{
			"channel_id":   cand.ChannelID,
			"channel_name": cand.ChannelName,
			"dialect":      cand.Dialect,
			"http_status":  statusCode,
			"reason":       safeReason,
		},
	})
}

func (p *Pipeline) emitChannelRecovered(cand spi.Candidate) {
	if p.alerts == nil {
		return
	}
	p.alerts.Emit(spi.AlertEvent{
		Type:     spi.AlertChannelRecovered,
		Severity: spi.AlertSeverityInfo,
		DedupKey: "channel_recovered:" + cand.ChannelID,
		Title:    fmt.Sprintf("Channel Recovered (%s)", cand.ChannelName),
		Message:  fmt.Sprintf("Upstream channel %q passed its half-open probe and returned to HEALTHY.", cand.ChannelName),
		Metadata: map[string]any{
			"channel_id":   cand.ChannelID,
			"channel_name": cand.ChannelName,
			"dialect":      cand.Dialect,
		},
	})
}

func writeRawError(w http.ResponseWriter, status int, contentType string, body []byte) {
	if contentType == "" {
		contentType = "application/json"
	}
	w.Header().Set("Content-Type", contentType)
	w.WriteHeader(status)
	_, _ = w.Write(body)
}

func generateRequestID() string {
	var b [8]byte
	_, _ = rand.Read(b[:])
	return "req_" + hex.EncodeToString(b[:])
}

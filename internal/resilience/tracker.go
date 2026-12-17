package resilience

import (
	"sort"
	"sync"
	"time"
)

const (
	StateHealthy         = "HEALTHY"
	StateModelLocked     = "MODEL_LOCKED"
	StateCredCooldown    = "CRED_COOLDOWN"
	StateCredQuarantined = "CRED_QUARANTINED"
	StateChannelOpen     = "CHANNEL_OPEN"
	StateChannelHalfOpen = "CHANNEL_HALF_OPEN"

	// DefaultModelPermissionLock is the lockout duration for model-scoped 403/404 errors.
	DefaultModelPermissionLock = 15 * time.Minute
)

// Config controls circuit breaker and cooldown thresholds.
type Config struct {
	ChannelBreakerThreshold int
	ChannelBreakerOpen      time.Duration
	MaxChannelBreakerOpen   time.Duration
	DefaultCooldown         time.Duration
}

type channelState struct {
	state               string
	consecutiveFailures int
	openUntil           time.Time
	backoffShift        uint
	probeInFlight       bool
	lastReason          string
}

type credState struct {
	state         string
	cooldownUntil time.Time
	lastReason    string
}

type modelLockKey struct {
	credID string
	model  string
}

type modelLockState struct {
	lockedUntil time.Time
	reason      string
}

// ModelLockoutView is a read-only snapshot of a single (Credential, Model) lockout.
type ModelLockoutView struct {
	Model        string `json:"model"`
	RemainingSec int64  `json:"remaining_sec"`
	Reason       string `json:"reason,omitempty"`
}

// ChannelStatusView is a read-only snapshot for admin status reporting.
type ChannelStatusView struct {
	State               string `json:"state"`
	ConsecutiveFailures int    `json:"consecutive_failures"`
	OpenRemainingSec    int64  `json:"open_remaining_sec"`
	LastReason          string `json:"last_reason,omitempty"`
}

// CredentialStatusView is a read-only snapshot for admin status reporting.
type CredentialStatusView struct {
	State                string `json:"state"`
	CooldownRemainingSec int64  `json:"cooldown_remaining_sec"`
	LastReason           string `json:"last_reason,omitempty"`
}

// Tracker manages 3-tier resilience: (Credential, Model) lockout, credential cooldown/quarantine,
// and channel circuit breakers with lazy recovery.
type Tracker struct {
	mu         sync.Mutex
	cfg        Config
	channels   map[string]*channelState
	creds      map[string]*credState
	modelLocks map[modelLockKey]*modelLockState
	nowFn      func() time.Time
}

// NewTracker constructs a Tracker with safe defaults.
func NewTracker(cfg Config) *Tracker {
	cfg = normalizeConfig(cfg)
	return &Tracker{
		cfg:        cfg,
		channels:   make(map[string]*channelState),
		creds:      make(map[string]*credState),
		modelLocks: make(map[modelLockKey]*modelLockState),
		nowFn:      time.Now,
	}
}

func normalizeConfig(cfg Config) Config {
	if cfg.ChannelBreakerThreshold <= 0 {
		cfg.ChannelBreakerThreshold = 5
	}
	if cfg.ChannelBreakerOpen <= 0 {
		cfg.ChannelBreakerOpen = 30 * time.Second
	}
	if cfg.MaxChannelBreakerOpen <= 0 {
		cfg.MaxChannelBreakerOpen = 300 * time.Second
	}
	if cfg.DefaultCooldown <= 0 {
		cfg.DefaultCooldown = 60 * time.Second
	}
	return cfg
}

// UpdateConfig hot-updates thresholds without wiping active health state.
func (t *Tracker) UpdateConfig(cfg Config) {
	t.mu.Lock()
	t.cfg = normalizeConfig(cfg)
	t.mu.Unlock()
}

// TryEnterChannel checks if a channel can accept a request.
// When an OPEN breaker's window has expired, exactly one caller is admitted as a HALF_OPEN probe.
func (t *Tracker) TryEnterChannel(channelID string) (allowed bool, isProbe bool) {
	t.mu.Lock()
	defer t.mu.Unlock()

	st, ok := t.channels[channelID]
	if !ok || st.state == StateHealthy {
		return true, false
	}

	now := t.nowFn()
	switch st.state {
	case StateChannelOpen:
		if now.Before(st.openUntil) {
			return false, false
		}
		st.state = StateChannelHalfOpen
		st.probeInFlight = true
		return true, true
	case StateChannelHalfOpen:
		if st.probeInFlight {
			return false, false
		}
		st.probeInFlight = true
		return true, true
	default:
		return true, false
	}
}

// ReleaseProbeOnSkip releases a HALF_OPEN probe slot when the caller never actually called upstream
// (e.g., all credentials on the channel were busy or quarantined).
func (t *Tracker) ReleaseProbeOnSkip(channelID string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if st, ok := t.channels[channelID]; ok && st.state == StateChannelHalfOpen {
		st.probeInFlight = false
	}
}

// IsCredentialAvailable returns true if the credential is healthy or its cooldown expired lazily.
func (t *Tracker) IsCredentialAvailable(credID string) bool {
	t.mu.Lock()
	defer t.mu.Unlock()

	st, ok := t.creds[credID]
	if !ok || st.state == StateHealthy {
		return true
	}
	switch st.state {
	case StateCredQuarantined:
		return false
	case StateCredCooldown:
		if !t.nowFn().Before(st.cooldownUntil) {
			st.state = StateHealthy
			st.cooldownUntil = time.Time{}
			st.lastReason = ""
			return true
		}
		return false
	default:
		return true
	}
}

// IsModelAvailable returns true if (credID, model) is not locked or its lock expired lazily.
func (t *Tracker) IsModelAvailable(credID, model string) bool {
	if model == "" {
		return true
	}
	t.mu.Lock()
	defer t.mu.Unlock()

	key := modelLockKey{credID: credID, model: model}
	st, ok := t.modelLocks[key]
	if !ok {
		return true
	}
	if !t.nowFn().Before(st.lockedUntil) {
		delete(t.modelLocks, key)
		return true
	}
	return false
}

// RecordModelLockout isolates only (credID, model) so sibling models on the same credential stay healthy.
func (t *Tracker) RecordModelLockout(credID, model string, duration time.Duration, reason string) time.Time {
	if model == "" {
		return t.RecordCredCooldown(credID, duration, reason)
	}
	t.mu.Lock()
	defer t.mu.Unlock()

	if duration <= 0 {
		duration = t.cfg.DefaultCooldown
	}
	until := t.nowFn().Add(duration)
	t.modelLocks[modelLockKey{credID: credID, model: model}] = &modelLockState{
		lockedUntil: until,
		reason:      reason,
	}
	return until
}

// UnlockModel manually removes a single (credID, model) lockout.
func (t *Tracker) UnlockModel(credID, model string) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	key := modelLockKey{credID: credID, model: model}
	if _, ok := t.modelLocks[key]; !ok {
		return false
	}
	delete(t.modelLocks, key)
	return true
}

// CredentialModelLockouts returns active (non-expired) model lockouts for credID.
func (t *Tracker) CredentialModelLockouts(credID string) []ModelLockoutView {
	t.mu.Lock()
	defer t.mu.Unlock()

	now := t.nowFn()
	out := make([]ModelLockoutView, 0)
	for key, st := range t.modelLocks {
		if key.credID != credID {
			continue
		}
		if !now.Before(st.lockedUntil) {
			delete(t.modelLocks, key)
			continue
		}
		rem := int64(st.lockedUntil.Sub(now).Seconds())
		if rem == 0 {
			rem = 1
		}
		out = append(out, ModelLockoutView{
			Model:        key.model,
			RemainingSec: rem,
			Reason:       st.reason,
		})
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].Model < out[j].Model
	})
	return out
}

// RecordSuccess marks both channel and credential healthy and closes any half-open probe.
// Returns true when the channel transitioned from OPEN/HALF_OPEN back to HEALTHY.
func (t *Tracker) RecordSuccess(channelID, credID string) bool {
	return t.RecordModelSuccess(channelID, credID, "")
}

// RecordModelSuccess marks channel, credential, and (credID, model) healthy.
// Returns true when the channel transitioned from OPEN/HALF_OPEN back to HEALTHY.
func (t *Tracker) RecordModelSuccess(channelID, credID, model string) bool {
	t.mu.Lock()
	defer t.mu.Unlock()

	recovered := false
	if st, ok := t.channels[channelID]; ok {
		if st.state == StateChannelHalfOpen || st.state == StateChannelOpen {
			recovered = true
		}
		st.state = StateHealthy
		st.consecutiveFailures = 0
		st.openUntil = time.Time{}
		st.backoffShift = 0
		st.probeInFlight = false
		st.lastReason = ""
	}
	if st, ok := t.creds[credID]; ok && st.state != StateCredQuarantined {
		st.state = StateHealthy
		st.cooldownUntil = time.Time{}
		st.lastReason = ""
	}
	if model != "" {
		delete(t.modelLocks, modelLockKey{credID: credID, model: model})
	}
	return recovered
}

// RecordChannelFailure updates channel failure streaks and opens/extends the circuit breaker.
// Returns true when the channel transitioned from HEALTHY into CHANNEL_OPEN.
func (t *Tracker) RecordChannelFailure(channelID string, isProbe bool, reason string) bool {
	t.mu.Lock()
	defer t.mu.Unlock()

	now := t.nowFn()
	st, ok := t.channels[channelID]
	if !ok {
		st = &channelState{state: StateHealthy}
		t.channels[channelID] = st
	}
	prevState := st.state
	st.lastReason = reason

	if isProbe || st.state == StateChannelHalfOpen {
		st.probeInFlight = false
		st.state = StateChannelOpen
		st.backoffShift++
		dur := t.cfg.ChannelBreakerOpen << st.backoffShift
		if dur <= 0 || dur > t.cfg.MaxChannelBreakerOpen {
			dur = t.cfg.MaxChannelBreakerOpen
		}
		st.openUntil = now.Add(dur)
		return false
	}

	st.consecutiveFailures++
	if st.consecutiveFailures >= t.cfg.ChannelBreakerThreshold {
		st.state = StateChannelOpen
		st.backoffShift = 0
		st.openUntil = now.Add(t.cfg.ChannelBreakerOpen)
		return prevState != StateChannelOpen
	}
	return false
}

// RecordCredCooldown puts a credential into timed cooldown (e.g. HTTP 429).
func (t *Tracker) RecordCredCooldown(credID string, retryAfter time.Duration, reason string) time.Time {
	t.mu.Lock()
	defer t.mu.Unlock()

	if retryAfter <= 0 {
		retryAfter = t.cfg.DefaultCooldown
	}
	until := t.nowFn().Add(retryAfter)
	st, ok := t.creds[credID]
	if !ok {
		st = &credState{}
		t.creds[credID] = st
	}
	if st.state == StateCredQuarantined {
		return st.cooldownUntil
	}
	st.state = StateCredCooldown
	st.cooldownUntil = until
	st.lastReason = reason
	return until
}

// RecordCredQuarantine isolates a credential until reset or key rotation (e.g. 401/402/403).
// Returns true if the credential newly transitioned into CRED_QUARANTINED.
func (t *Tracker) RecordCredQuarantine(credID string, reason string) bool {
	t.mu.Lock()
	defer t.mu.Unlock()

	st, ok := t.creds[credID]
	if !ok {
		st = &credState{}
		t.creds[credID] = st
	}
	transitioned := st.state != StateCredQuarantined
	st.state = StateCredQuarantined
	st.cooldownUntil = time.Time{}
	st.lastReason = reason
	return transitioned
}

// ResetCredential restores a quarantined or cooling-down credential back to HEALTHY
// and clears all per-model lockouts belonging to that credential.
func (t *Tracker) ResetCredential(credID string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	delete(t.creds, credID)
	for key := range t.modelLocks {
		if key.credID == credID {
			delete(t.modelLocks, key)
		}
	}
}

// ChannelStatus returns the current status snapshot of a channel.
func (t *Tracker) ChannelStatus(channelID string) ChannelStatusView {
	t.mu.Lock()
	defer t.mu.Unlock()

	st, ok := t.channels[channelID]
	if !ok {
		return ChannelStatusView{State: StateHealthy}
	}
	now := t.nowFn()
	rem := int64(0)
	if st.state == StateChannelOpen && now.Before(st.openUntil) {
		rem = int64(st.openUntil.Sub(now).Seconds())
		if rem == 0 {
			rem = 1
		}
	}
	return ChannelStatusView{
		State:               st.state,
		ConsecutiveFailures: st.consecutiveFailures,
		OpenRemainingSec:    rem,
		LastReason:          st.lastReason,
	}
}

// CredentialStatus returns the current status snapshot of a credential.
func (t *Tracker) CredentialStatus(credID string) CredentialStatusView {
	t.mu.Lock()
	defer t.mu.Unlock()

	st, ok := t.creds[credID]
	if !ok {
		return CredentialStatusView{State: StateHealthy}
	}
	now := t.nowFn()
	if st.state == StateCredCooldown && !now.Before(st.cooldownUntil) {
		return CredentialStatusView{State: StateHealthy}
	}
	rem := int64(0)
	if st.state == StateCredCooldown && now.Before(st.cooldownUntil) {
		rem = int64(st.cooldownUntil.Sub(now).Seconds())
		if rem == 0 {
			rem = 1
		}
	}
	return CredentialStatusView{
		State:                st.state,
		CooldownRemainingSec: rem,
		LastReason:           st.lastReason,
	}
}

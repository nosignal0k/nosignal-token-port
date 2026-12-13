package debugtap

import (
	"context"
	"fmt"
	"net/http"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/nosignal0k/nosignal-token-port/internal/security"
	"github.com/nosignal0k/nosignal-token-port/pkg/spi"
)

const (
	DefaultCapacity   = 50
	MaxPreviewBytes   = 16 * 1024
	DefaultTTLMinutes = 30
	MaxTTLMinutes     = 120
)

// CapturedEntry is a RAM-only, sanitized diagnostic record kept in the ring buffer.
type CapturedEntry struct {
	ID              string                `json:"id"`
	Timestamp       string                `json:"timestamp"`
	RequestID       string                `json:"request_id"`
	Method          string                `json:"method"`
	Path            string                `json:"path"`
	AccessKeyID     string                `json:"access_key_id"`
	AccessKeyName   string                `json:"access_key_name"`
	OwnerLabel      string                `json:"owner_label"`
	DialectName     string                `json:"dialect_name"`
	ModelRequested  string                `json:"model_requested"`
	ModelActual     string                `json:"model_actual"`
	HTTPStatus      int                   `json:"http_status"`
	DurationMs      int64                 `json:"duration_ms"`
	HeadersRedacted string                `json:"headers_redacted"`
	RequestPreview  string                `json:"request_preview"`
	ResponsePreview string                `json:"response_preview"`
	FailoverTrace   []spi.FailoverAttempt `json:"failover_trace"`
}

// TapStatus summarizes the current live state of the in-memory debug ring buffer.
type TapStatus struct {
	Enabled      bool   `json:"enabled"`
	AccessKeyID  string `json:"access_key_id"`
	RemainingSec int64  `json:"remaining_sec"`
	EntryCount   int    `json:"entry_count"`
	Capacity     int    `json:"capacity"`
}

// RingTap implements spi.MiddlewareHook as an opt-in, RAM-only 50-entry debug capture ring.
// When disabled, BeforeForward and AfterComplete cost only a single atomic.Bool load.
type RingTap struct {
	enabled   atomic.Bool
	expiresAt atomic.Int64 // UnixNano

	mu          sync.RWMutex
	nowFn       func() time.Time
	targetKeyID string
	capacity    int
	ring        []CapturedEntry
	head        int
	count       int
	seq         uint64
}

// New constructs a disabled RingTap with the given capacity (defaults to 50).
func New(capacity int) *RingTap {
	if capacity <= 0 {
		capacity = DefaultCapacity
	}
	return &RingTap{
		nowFn:    time.Now,
		capacity: capacity,
		ring:     make([]CapturedEntry, capacity),
	}
}

func (t *RingTap) Name() string {
	return "debug_tap"
}

// Configure toggles debug capture dynamically with an automatic expiry deadline.
func (t *RingTap) Configure(enabled bool, accessKeyID string, ttlMinutes int) TapStatus {
	t.mu.Lock()
	if !enabled {
		t.enabled.Store(false)
		t.expiresAt.Store(0)
		t.targetKeyID = ""
		t.mu.Unlock()
		return t.Status()
	}

	if ttlMinutes <= 0 {
		ttlMinutes = DefaultTTLMinutes
	}
	if ttlMinutes > MaxTTLMinutes {
		ttlMinutes = MaxTTLMinutes
	}
	exp := t.nowFn().Add(time.Duration(ttlMinutes) * time.Minute).UnixNano()
	t.targetKeyID = strings.TrimSpace(accessKeyID)
	t.expiresAt.Store(exp)
	t.enabled.Store(true)
	t.mu.Unlock()
	return t.Status()
}

// Status reports whether capture is active, remaining countdown seconds, and current buffer occupancy.
func (t *RingTap) Status() TapStatus {
	t.checkExpiry()

	t.mu.RLock()
	defer t.mu.RUnlock()

	active := t.enabled.Load()
	var rem int64
	if active {
		exp := t.expiresAt.Load()
		diff := time.Duration(exp - t.nowFn().UnixNano())
		if diff > 0 {
			rem = int64(diff.Seconds())
			if rem == 0 {
				rem = 1
			}
		} else {
			active = false
		}
	}
	return TapStatus{
		Enabled:      active,
		AccessKeyID:  t.targetKeyID,
		RemainingSec: rem,
		EntryCount:   t.count,
		Capacity:     t.capacity,
	}
}

// Entries returns captured entries in newest-first order.
func (t *RingTap) Entries() []CapturedEntry {
	t.mu.RLock()
	defer t.mu.RUnlock()

	out := make([]CapturedEntry, 0, t.count)
	for i := 0; i < t.count; i++ {
		idx := (t.head - 1 - i + t.capacity) % t.capacity
		entry := t.ring[idx]
		entry.FailoverTrace = append([]spi.FailoverAttempt(nil), entry.FailoverTrace...)
		out = append(out, entry)
	}
	return out
}

// Clear wipes all in-memory captured entries immediately.
func (t *RingTap) Clear() {
	t.mu.Lock()
	defer t.mu.Unlock()
	for i := range t.ring {
		t.ring[i] = CapturedEntry{}
	}
	t.head = 0
	t.count = 0
}

// BeforeForward enables capture on rc ONLY when the tap is active and matches targetKeyID.
func (t *RingTap) BeforeForward(_ context.Context, rc *spi.RequestContext) error {
	if !t.enabled.Load() {
		return nil
	}
	if !t.checkExpiry() {
		return nil
	}

	t.mu.RLock()
	target := t.targetKeyID
	t.mu.RUnlock()

	if target == "" || target == rc.AccessKeyID {
		rc.CaptureDebug = true
	}
	return nil
}

// AfterComplete stores a sanitized, 16KB-capped entry in memory when rc.CaptureDebug is true.
func (t *RingTap) AfterComplete(_ context.Context, rc *spi.RequestContext, _ *spi.UsageRecord) {
	if !rc.CaptureDebug {
		return
	}

	durMs := time.Since(rc.StartedAt).Milliseconds()
	if durMs < 0 {
		durMs = 0
	}

	trace := make([]spi.FailoverAttempt, len(rc.FailoverTrace))
	for i, step := range rc.FailoverTrace {
		step.Reason = security.RedactSecrets(step.Reason)
		trace[i] = step
	}

	reqPreview := sanitizePreview(rc.RequestBodyPreview)
	respPreview := sanitizePreview(rc.ResponsePreview)
	hdrs := formatRedactedHeaders(rc.Method, rc.Path, rc.Headers)

	t.mu.Lock()
	defer t.mu.Unlock()

	t.seq++
	entry := CapturedEntry{
		ID:              fmt.Sprintf("tap_%06d", t.seq),
		Timestamp:       t.nowFn().UTC().Format(time.RFC3339),
		RequestID:       rc.RequestID,
		Method:          rc.Method,
		Path:            rc.Path,
		AccessKeyID:     rc.AccessKeyID,
		AccessKeyName:   rc.AccessKeyName,
		OwnerLabel:      rc.OwnerLabel,
		DialectName:     rc.DialectName,
		ModelRequested:  rc.ModelRequested,
		ModelActual:     rc.ModelActual,
		HTTPStatus:      rc.HTTPStatus,
		DurationMs:      durMs,
		HeadersRedacted: hdrs,
		RequestPreview:  reqPreview,
		ResponsePreview: respPreview,
		FailoverTrace:   trace,
	}

	t.ring[t.head] = entry
	t.head = (t.head + 1) % t.capacity
	if t.count < t.capacity {
		t.count++
	}
}

func (t *RingTap) checkExpiry() bool {
	if !t.enabled.Load() {
		return false
	}
	exp := t.expiresAt.Load()
	if exp > 0 && t.nowFn().UnixNano() >= exp {
		t.enabled.Store(false)
		return false
	}
	return true
}

func sanitizePreview(raw []byte) string {
	if len(raw) == 0 {
		return ""
	}
	truncated := false
	if len(raw) > MaxPreviewBytes {
		raw = raw[:MaxPreviewBytes]
		truncated = true
	}
	out := security.RedactSecrets(string(raw))
	if truncated {
		out += "\n...[truncated at 16KB]"
	}
	return out
}

func formatRedactedHeaders(method, path string, headers http.Header) string {
	var sb strings.Builder
	if method != "" || path != "" {
		sb.WriteString(strings.TrimSpace(method + " " + path))
		sb.WriteByte('\n')
	}
	if len(headers) == 0 {
		return strings.TrimSpace(sb.String())
	}
	keys := make([]string, 0, len(headers))
	for k := range headers {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	for _, k := range keys {
		lower := strings.ToLower(k)
		vals := headers[k]
		if lower == "authorization" || lower == "x-api-key" || lower == "x-goog-api-key" || lower == "api-key" || lower == "cookie" || lower == "set-cookie" {
			masked := "[REDACTED]"
			if len(vals) > 0 && vals[0] != "" {
				v := vals[0]
				if strings.HasPrefix(strings.ToLower(v), "bearer ") {
					masked = "Bearer " + security.MaskKey(strings.TrimSpace(v[7:])) + " [REDACTED]"
				} else {
					masked = security.MaskKey(v) + " [REDACTED]"
				}
			}
			sb.WriteString(k)
			sb.WriteString(": ")
			sb.WriteString(masked)
			sb.WriteByte('\n')
			continue
		}
		sb.WriteString(k)
		sb.WriteString(": ")
		sb.WriteString(security.RedactSecrets(strings.Join(vals, ", ")))
		sb.WriteByte('\n')
	}
	return strings.TrimSpace(sb.String())
}

package security

import (
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"time"
)

type failBucket struct {
	failures int
	banUntil time.Time
	lastSeen time.Time
}

// AuthFailLimiter penalizes source IPs that send repeated invalid credentials (HTTP 401).
type AuthFailLimiter struct {
	mu          sync.Mutex
	threshold   int
	banDuration time.Duration
	entries     map[string]*failBucket
	nowFn       func() time.Time
}

// NewAuthFailLimiter creates a per-IP consecutive 401 failure limiter.
func NewAuthFailLimiter(threshold int, banDuration time.Duration) *AuthFailLimiter {
	if threshold <= 0 {
		threshold = 10
	}
	if banDuration <= 0 {
		banDuration = 60 * time.Second
	}
	return &AuthFailLimiter{
		threshold:   threshold,
		banDuration: banDuration,
		entries:     make(map[string]*failBucket),
		nowFn:       time.Now,
	}
}

// IsBanned checks if the given IP is currently in a 401 penalty cooldown window.
func (l *AuthFailLimiter) IsBanned(ip string) (bool, time.Duration) {
	if ip == "" {
		return false, 0
	}
	l.mu.Lock()
	defer l.mu.Unlock()

	now := l.nowFn()
	b, ok := l.entries[ip]
	if !ok {
		return false, 0
	}
	if now.Before(b.banUntil) {
		return true, b.banUntil.Sub(now)
	}
	// Expired ban: reset failures lazily.
	if !b.banUntil.IsZero() {
		delete(l.entries, ip)
	}
	return false, 0
}

// RecordFailure increments the failure count for ip and activates a ban once threshold is hit.
func (l *AuthFailLimiter) RecordFailure(ip string) bool {
	if ip == "" {
		return false
	}
	l.mu.Lock()
	defer l.mu.Unlock()

	now := l.nowFn()
	// Lazy cap to prevent unbounded memory growth under distributed scans.
	if len(l.entries) > 10000 {
		for k, v := range l.entries {
			if now.Sub(v.lastSeen) > l.banDuration*2 && now.After(v.banUntil) {
				delete(l.entries, k)
			}
		}
	}

	b, ok := l.entries[ip]
	if !ok {
		b = &failBucket{}
		l.entries[ip] = b
	}
	if !b.banUntil.IsZero() && now.After(b.banUntil) {
		b.failures = 0
		b.banUntil = time.Time{}
	}
	b.failures++
	b.lastSeen = now
	if b.failures >= l.threshold {
		b.banUntil = now.Add(l.banDuration)
		return true
	}
	return false
}

// RecordSuccess clears any accumulated failure streak for ip after a valid authentication.
func (l *AuthFailLimiter) RecordSuccess(ip string) {
	if ip == "" {
		return
	}
	l.mu.Lock()
	delete(l.entries, ip)
	l.mu.Unlock()
}

// ClientIP extracts the caller IP. Proxy headers (X-Forwarded-For, X-Real-IP, Tailscale-User-Login)
// are trusted ONLY when r.RemoteAddr is a loopback address (such as tailscale serve on 127.0.0.1).
func ClientIP(r *http.Request) string {
	remoteHost := r.RemoteAddr
	if host, _, err := net.SplitHostPort(r.RemoteAddr); err == nil {
		remoteHost = host
	}
	addr, err := netip.ParseAddr(remoteHost)
	if err == nil && addr.Unmap().IsLoopback() {
		if xff := strings.TrimSpace(r.Header.Get("X-Forwarded-For")); xff != "" {
			if idx := strings.IndexByte(xff, ','); idx >= 0 {
				xff = strings.TrimSpace(xff[:idx])
			}
			if xff != "" {
				return xff
			}
		}
		if xri := strings.TrimSpace(r.Header.Get("X-Real-IP")); xri != "" {
			return xri
		}
		if tsUser := strings.TrimSpace(r.Header.Get("Tailscale-User-Login")); tsUser != "" {
			return "ts:" + tsUser
		}
	}
	return remoteHost
}

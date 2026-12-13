package admin

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/nosignal0k/nosignal-token-port/internal/security"
)

const (
	adminSessionCookieName = "ns_admin_session"
	adminSessionTTL        = 24 * time.Hour
	maxAdminSessions       = 64
)

type sessionStore struct {
	mu       sync.Mutex
	sessions map[string]time.Time
	nowFn    func() time.Time
}

func newSessionStore() *sessionStore {
	return &sessionStore{
		sessions: make(map[string]time.Time),
		nowFn:    time.Now,
	}
}

func (s *sessionStore) create() (string, error) {
	var b [32]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	id := hex.EncodeToString(b[:])

	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.nowFn()
	// Prune expired sessions first.
	for k, exp := range s.sessions {
		if !now.Before(exp) {
			delete(s.sessions, k)
		}
	}
	// Evict oldest session if capacity reached.
	if len(s.sessions) >= maxAdminSessions {
		var oldestKey string
		var oldestExp time.Time
		for k, exp := range s.sessions {
			if oldestKey == "" || exp.Before(oldestExp) {
				oldestKey = k
				oldestExp = exp
			}
		}
		if oldestKey != "" {
			delete(s.sessions, oldestKey)
		}
	}
	s.sessions[id] = now.Add(adminSessionTTL)
	return id, nil
}

func (s *sessionStore) validate(id string) bool {
	if len(id) != 64 {
		return false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	exp, ok := s.sessions[id]
	if !ok {
		return false
	}
	now := s.nowFn()
	if !now.Before(exp) {
		delete(s.sessions, id)
		return false
	}
	// Sliding expiration keeps active operators signed in seamlessly.
	s.sessions[id] = now.Add(adminSessionTTL)
	return true
}

func (s *sessionStore) delete(id string) {
	if id == "" {
		return
	}
	s.mu.Lock()
	delete(s.sessions, id)
	s.mu.Unlock()
}

func (s *Server) isAuthenticated(r *http.Request) bool {
	// 1. Constant-time Bearer token (backward-compatible with curl/scripts).
	auth := strings.TrimSpace(r.Header.Get("Authorization"))
	if len(auth) >= 7 && strings.EqualFold(auth[:7], "Bearer ") {
		provided := strings.TrimSpace(auth[7:])
		if security.ConstantTimeTokenEqual(s.deps.AdminToken, provided) {
			return true
		}
	}
	// 2. HttpOnly SameSite=Strict session cookie (browser console).
	if ck, err := r.Cookie(adminSessionCookieName); err == nil && ck.Value != "" {
		if s.sessions.validate(ck.Value) {
			return true
		}
	}
	return false
}

func (s *Server) requireAdminAuth(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !s.isAuthenticated(r) {
			writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized admin token"})
			return
		}
		next.ServeHTTP(w, r)
	})
}

func (s *Server) handleAuthSession(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{
		"authenticated": s.isAuthenticated(r),
	})
}

func (s *Server) handleAuthLogin(w http.ResponseWriter, r *http.Request) {
	clientIP := security.ClientIP(r)
	if banned, rem := s.loginLimiter.IsBanned(clientIP); banned {
		writeJSON(w, http.StatusTooManyRequests, map[string]any{
			"error":       "too many failed login attempts",
			"retry_after": int(rem.Seconds()) + 1,
		})
		return
	}

	var req struct {
		Token string `json:"token"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid login payload"})
		return
	}

	if !security.ConstantTimeTokenEqual(s.deps.AdminToken, strings.TrimSpace(req.Token)) {
		s.loginLimiter.RecordFailure(clientIP)
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "invalid admin token"})
		return
	}
	s.loginLimiter.RecordSuccess(clientIP)

	sid, err := s.sessions.create()
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "failed to create session"})
		return
	}

	isHTTPS := r.TLS != nil || strings.EqualFold(r.Header.Get("X-Forwarded-Proto"), "https")
	http.SetCookie(w, &http.Cookie{
		Name:     adminSessionCookieName,
		Value:    sid,
		Path:     "/",
		HttpOnly: true,
		Secure:   isHTTPS,
		SameSite: http.SameSiteStrictMode,
		MaxAge:   int(adminSessionTTL.Seconds()),
	})
	writeJSON(w, http.StatusOK, map[string]any{
		"authenticated": true,
	})
}

func (s *Server) handleAuthLogout(w http.ResponseWriter, r *http.Request) {
	if ck, err := r.Cookie(adminSessionCookieName); err == nil && ck.Value != "" {
		s.sessions.delete(ck.Value)
	}
	http.SetCookie(w, &http.Cookie{
		Name:     adminSessionCookieName,
		Value:    "",
		Path:     "/",
		HttpOnly: true,
		SameSite: http.SameSiteStrictMode,
		MaxAge:   -1,
	})
	writeJSON(w, http.StatusOK, map[string]any{
		"authenticated": false,
	})
}

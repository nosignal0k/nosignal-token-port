package webui

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestWebUIHandlerServesHTMLAndSkipsAdminAPI(t *testing.T) {
	h := NewHandler()

	// Root returns HTML (either built React index.html or graceful fallback page).
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/", nil))
	if rec.Code != http.StatusOK || !strings.Contains(rec.Header().Get("Content-Type"), "text/html") {
		t.Fatalf("expected 200 HTML for /, got %d %q", rec.Code, rec.Header().Get("Content-Type"))
	}

	// SPA deep link falls back to HTML.
	rec2 := httptest.NewRecorder()
	h.ServeHTTP(rec2, httptest.NewRequest(http.MethodGet, "/channels", nil))
	if rec2.Code != http.StatusOK || !strings.Contains(rec2.Header().Get("Content-Type"), "text/html") {
		t.Fatalf("expected 200 HTML for SPA route, got %d", rec2.Code)
	}

	// /admin/* paths are never masked by SPA fallback.
	rec3 := httptest.NewRecorder()
	h.ServeHTTP(rec3, httptest.NewRequest(http.MethodGet, "/admin/v1/unknown", nil))
	if rec3.Code != http.StatusNotFound {
		t.Fatalf("expected 404 for /admin/v1/unknown, got %d", rec3.Code)
	}
}

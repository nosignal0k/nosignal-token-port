package webui

import (
	"embed"
	"io/fs"
	"net/http"
	"path"
	"strings"
)

//go:embed all:dist
var embeddedFS embed.FS

const fallbackHTML = `<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>nosignal-token-port Admin</title>
<style>body{font-family:-apple-system,BlinkMacSystemFont,"SF Pro Text","PingFang SC",sans-serif;background:#F5F5F7;color:#1D1D1F;display:grid;place-items:center;min-height:100vh;margin:0}
.box{background:#fff;border-radius:18px;padding:32px 36px;max-width:460px;box-shadow:0 2px 14px rgba(0,0,0,.04)}
code{background:#F5F5F7;padding:2px 7px;border-radius:6px;font-family:"SF Mono",ui-monospace,monospace;font-size:13px}</style></head>
<body><div class="box"><h2 style="margin:0 0 8px">Web Console not built</h2>
<p style="color:#6E6E73;margin:0;line-height:1.6">Admin API is active on <code>/admin/v1/*</code>. Build the embedded console with <code>npm --prefix web run build</code> and rebuild the Go binary.</p></div></body></html>`

// NewHandler returns an HTTP handler serving the embedded React 19 SPA with clean fallback.
func NewHandler() http.Handler {
	sub, err := fs.Sub(embeddedFS, "dist")
	if err != nil {
		return fallbackHandler()
	}
	fileServer := http.FileServer(http.FS(sub))

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			http.NotFound(w, r)
			return
		}
		if strings.HasPrefix(r.URL.Path, "/admin/") || r.URL.Path == "/healthz" {
			http.NotFound(w, r)
			return
		}

		cleanPath := strings.TrimPrefix(path.Clean("/"+r.URL.Path), "/")
		if cleanPath != "" && cleanPath != ".gitkeep" {
			if info, statErr := fs.Stat(sub, cleanPath); statErr == nil && !info.IsDir() {
				if strings.HasPrefix(cleanPath, "assets/") {
					w.Header().Set("Cache-Control", "public, max-age=31536000, immutable")
				}
				fileServer.ServeHTTP(w, r)
				return
			}
		}

		indexBytes, readErr := fs.ReadFile(sub, "index.html")
		if readErr != nil {
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			w.Header().Set("Cache-Control", "no-cache")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(fallbackHTML))
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Cache-Control", "no-cache")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(indexBytes)
	})
}

func fallbackHandler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(fallbackHTML))
	})
}

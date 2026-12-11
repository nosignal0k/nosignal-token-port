package core

import (
	"context"
	"net/http"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/nosignal0k/nosignal-token-port/internal/config"
)

// DataServer wraps the HTTP server serving the AI API data plane (default 127.0.0.1:8080).
type DataServer struct {
	srv *http.Server
}

// NewDataServer constructs the data-plane HTTP server with Slowloris protection and ZERO WriteTimeout
// (streaming write deadlines are enforced per-chunk via http.ResponseController).
func NewDataServer(cfg *config.Config, handler http.Handler) *DataServer {
	r := chi.NewRouter()
	r.Handle("/*", handler)

	return &DataServer{
		srv: &http.Server{
			Addr:              cfg.Server.DataListen,
			Handler:           r,
			ReadHeaderTimeout: time.Duration(cfg.Timeouts.ReadHeaderSec) * time.Second,
			IdleTimeout:       time.Duration(cfg.Timeouts.IdleConnSec) * time.Second,
			// WriteTimeout MUST stay 0 so long-running SSE streams are never killed globally.
		},
	}
}

func (s *DataServer) ListenAndServe() error {
	return s.srv.ListenAndServe()
}

func (s *DataServer) Shutdown(ctx context.Context) error {
	return s.srv.Shutdown(ctx)
}

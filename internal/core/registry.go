package core

import (
	"net/http"
	"strings"
	"sync"

	"github.com/nosignal0k/nosignal-token-port/pkg/spi"
)

// Registry is the compile-time static assembly table for all six SPI extension points.
type Registry struct {
	mu             sync.RWMutex
	dialects       map[string]spi.ProtocolDialect
	dialectOrder   []spi.ProtocolDialect
	authenticators map[string]spi.CredentialAuthenticator
	routingPolicy  spi.RoutingPolicy
	middlewares    []spi.MiddlewareHook
	sinks          []spi.UsageSink
	translator     spi.ProtocolTranslator
}

// NewRegistry creates an empty Registry pre-wired with NoopTranslator.
func NewRegistry() *Registry {
	return &Registry{
		dialects:       make(map[string]spi.ProtocolDialect),
		authenticators: make(map[string]spi.CredentialAuthenticator),
		translator:     spi.NewNoopTranslator(),
	}
}

func (r *Registry) RegisterDialect(d spi.ProtocolDialect) {
	r.mu.Lock()
	defer r.mu.Unlock()
	name := strings.ToLower(d.Name())
	if _, exists := r.dialects[name]; !exists {
		r.dialectOrder = append(r.dialectOrder, d)
	}
	r.dialects[name] = d
}

func (r *Registry) Dialect(name string) (spi.ProtocolDialect, bool) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	d, ok := r.dialects[strings.ToLower(name)]
	return d, ok
}

func (r *Registry) RegisterAuthenticator(a spi.CredentialAuthenticator) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.authenticators[strings.ToLower(a.Type())] = a
}

func (r *Registry) Authenticator(authType string) (spi.CredentialAuthenticator, bool) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	if authType == "" {
		authType = "api_key"
	}
	a, ok := r.authenticators[strings.ToLower(authType)]
	return a, ok
}

func (r *Registry) SetRoutingPolicy(p spi.RoutingPolicy) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.routingPolicy = p
}

func (r *Registry) RoutingPolicy() spi.RoutingPolicy {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.routingPolicy
}

func (r *Registry) RegisterMiddleware(m spi.MiddlewareHook) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.middlewares = append(r.middlewares, m)
}

func (r *Registry) Middlewares() []spi.MiddlewareHook {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return append([]spi.MiddlewareHook(nil), r.middlewares...)
}

func (r *Registry) RegisterUsageSink(s spi.UsageSink) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.sinks = append(r.sinks, s)
}

func (r *Registry) UsageSinks() []spi.UsageSink {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return append([]spi.UsageSink(nil), r.sinks...)
}

func (r *Registry) SetTranslator(t spi.ProtocolTranslator) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if t == nil {
		t = spi.NewNoopTranslator()
	}
	r.translator = t
}

func (r *Registry) Translator() spi.ProtocolTranslator {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.translator
}

// MatchDialect resolves the inbound ProtocolDialect, explicitly disambiguating the shared
// GET /v1/models path using protocol fingerprint headers/query params:
//   - anthropic-version or x-api-key -> anthropic
//   - x-goog-api-key or ?key=        -> gemini
//   - otherwise                      -> openai
func (r *Registry) MatchDialect(req *http.Request) (spi.ProtocolDialect, spi.RouteMatch, bool) {
	r.mu.RLock()
	defer r.mu.RUnlock()

	if req.Method == http.MethodGet && req.URL.Path == "/v1/models" {
		target := "openai"
		if strings.TrimSpace(req.Header.Get("anthropic-version")) != "" || strings.TrimSpace(req.Header.Get("x-api-key")) != "" {
			target = "anthropic"
		} else if strings.TrimSpace(req.Header.Get("x-goog-api-key")) != "" || req.URL.Query().Has("key") {
			target = "gemini"
		}
		if d, ok := r.dialects[target]; ok {
			if m, matched := d.Match(req); matched {
				return d, m, true
			}
		}
	}

	for _, d := range r.dialectOrder {
		if m, ok := d.Match(req); ok {
			return d, m, true
		}
	}
	return nil, spi.RouteMatch{}, false
}

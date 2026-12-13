package main

import (
	"log/slog"
	"time"

	"github.com/nosignal0k/nosignal-token-port/dialects/anthropic"
	"github.com/nosignal0k/nosignal-token-port/dialects/gemini"
	"github.com/nosignal0k/nosignal-token-port/dialects/openai"
	"github.com/nosignal0k/nosignal-token-port/extensions/debugtap"
	"github.com/nosignal0k/nosignal-token-port/internal/accounting"
	"github.com/nosignal0k/nosignal-token-port/internal/core"
	"github.com/nosignal0k/nosignal-token-port/internal/store"
	"github.com/nosignal0k/nosignal-token-port/pkg/spi"
)

// BuiltinExtensions holds handles to built-in extensions referenced by the admin server.
type BuiltinExtensions struct {
	SQLiteSink *accounting.SQLiteBatchSink
	DebugTap   *debugtap.RingTap
}

// RegisterBuiltinExtensions wires all built-in SPI implementations at compile time.
// Teams extending nosignal-token-port with custom dialects, policies, middlewares,
// authenticators, sinks, or translators can register them right here without touching core.
func RegisterBuiltinExtensions(reg *core.Registry, st store.Store, loc *time.Location, logger *slog.Logger) BuiltinExtensions {
	// 1. Native ProtocolDialects (homogeneous passthrough).
	reg.RegisterDialect(openai.New())
	reg.RegisterDialect(anthropic.New())
	reg.RegisterDialect(gemini.New())

	// 2. Compliant CredentialAuthenticators.
	reg.RegisterAuthenticator(core.NewStaticAPIKeyAuthenticator())

	// 3. RoutingPolicy (strict priority relay).
	reg.SetRoutingPolicy(core.NewPriorityRelayPolicy())

	// 4. MiddlewareHooks (opt-in 50-entry RAM-only debug capture ring, disabled by default).
	tap := debugtap.New(debugtap.DefaultCapacity)
	reg.RegisterMiddleware(tap)

	// 5. ProtocolTranslator (NoopTranslator rejecting heterogeneous routes with HTTP 501).
	reg.SetTranslator(spi.NewNoopTranslator())

	// 6. UsageSinks (built-in SQLite WAL batch flusher).
	sqliteSink := accounting.NewSQLiteBatchSink(st, loc, accounting.DefaultBatchSize, accounting.DefaultFlushInterval, logger)
	reg.RegisterUsageSink(sqliteSink)

	return BuiltinExtensions{
		SQLiteSink: sqliteSink,
		DebugTap:   tap,
	}
}

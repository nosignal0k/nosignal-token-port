package main

import (
	"log/slog"
	"time"

	"github.com/nosignal0k/nosignal-token-port/dialects/anthropic"
	"github.com/nosignal0k/nosignal-token-port/dialects/gemini"
	"github.com/nosignal0k/nosignal-token-port/dialects/openai"
	"github.com/nosignal0k/nosignal-token-port/internal/accounting"
	"github.com/nosignal0k/nosignal-token-port/internal/core"
	"github.com/nosignal0k/nosignal-token-port/internal/store"
	"github.com/nosignal0k/nosignal-token-port/pkg/spi"
)

// RegisterBuiltinExtensions wires all built-in SPI implementations at compile time.
// Teams extending nosignal-token-port with custom dialects, policies, middlewares,
// authenticators, sinks, or translators can register them right here without touching core.
func RegisterBuiltinExtensions(reg *core.Registry, st store.Store, loc *time.Location, logger *slog.Logger) *accounting.SQLiteBatchSink {
	// 1. Native ProtocolDialects (homogeneous passthrough).
	reg.RegisterDialect(openai.New())
	reg.RegisterDialect(anthropic.New())
	reg.RegisterDialect(gemini.New())

	// 2. Compliant CredentialAuthenticators.
	reg.RegisterAuthenticator(core.NewStaticAPIKeyAuthenticator())

	// 3. RoutingPolicy (MVP: strict priority relay).
	reg.SetRoutingPolicy(core.NewPriorityRelayPolicy())

	// 4. ProtocolTranslator (MVP: NoopTranslator rejecting heterogeneous routes with HTTP 501).
	reg.SetTranslator(spi.NewNoopTranslator())

	// 5. UsageSinks (built-in SQLite WAL batch flusher).
	sqliteSink := accounting.NewSQLiteBatchSink(st, loc, accounting.DefaultBatchSize, accounting.DefaultFlushInterval, logger)
	reg.RegisterUsageSink(sqliteSink)

	return sqliteSink
}

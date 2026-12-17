package main

import (
	"log/slog"
	"time"

	"github.com/nosignal0k/nosignal-token-port/dialects/anthropic"
	"github.com/nosignal0k/nosignal-token-port/dialects/gemini"
	"github.com/nosignal0k/nosignal-token-port/dialects/openai"
	"github.com/nosignal0k/nosignal-token-port/extensions/debugtap"
	"github.com/nosignal0k/nosignal-token-port/extensions/webhook"
	"github.com/nosignal0k/nosignal-token-port/internal/accounting"
	"github.com/nosignal0k/nosignal-token-port/internal/alerting"
	"github.com/nosignal0k/nosignal-token-port/internal/core"
	"github.com/nosignal0k/nosignal-token-port/internal/security"
	"github.com/nosignal0k/nosignal-token-port/internal/store"
	"github.com/nosignal0k/nosignal-token-port/pkg/spi"
)

// BuiltinExtensions holds handles to built-in extensions referenced by the runtime & admin server.
type BuiltinExtensions struct {
	SQLiteSink    *accounting.SQLiteBatchSink
	DebugTap      *debugtap.RingTap
	TelegramAlert *webhook.TelegramSender
	GenericAlert  *webhook.GenericWebhookSender
}

// RegisterBuiltinExtensions wires all built-in SPI implementations at compile time.
// Teams extending nosignal-token-port with custom dialects, policies, middlewares,
// authenticators, sinks, alert channels, or translators can register them right here without touching core.
func RegisterBuiltinExtensions(
	reg *core.Registry,
	st store.Store,
	loc *time.Location,
	logger *slog.Logger,
	alerts *alerting.Dispatcher,
	getSSRF func() security.SSRFConfig,
) BuiltinExtensions {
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

	// 7. Alert channel senders (Telegram + Generic JSON Webhook).
	clientFactory := webhook.NewSafeClientFactory(getSSRF)
	tgSender := webhook.NewTelegramSender(clientFactory, loc)
	whSender := webhook.NewGenericWebhookSender(clientFactory, loc)
	if alerts != nil {
		alerts.RegisterSender(tgSender)
		alerts.RegisterSender(whSender)
	}

	return BuiltinExtensions{
		SQLiteSink:    sqliteSink,
		DebugTap:      tap,
		TelegramAlert: tgSender,
		GenericAlert:  whSender,
	}
}

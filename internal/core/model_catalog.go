package core

import (
	"context"
	"io"
	"log/slog"
	"sort"
	"sync"
	"time"

	"github.com/nosignal0k/nosignal-token-port/pkg/spi"
)

const (
	defaultModelsCacheTTL = 5 * time.Minute
	defaultModelsTimeout  = 3 * time.Second
	maxModelsBodyBytes    = 4 * 1024 * 1024
)

type cachedChannelModels struct {
	models    []string
	fetchedAt time.Time
}

// ModelCatalog aggregates deduplicated, vendor-agnostic logical models across enabled channels
// for a given inbound dialect and filters them by AccessKey.AllowedModels.
type ModelCatalog struct {
	registry     *Registry
	cacheTTL     time.Duration
	fetchTimeout time.Duration
	logger       *slog.Logger

	mu    sync.RWMutex
	cache map[string]cachedChannelModels
}

func NewModelCatalog(registry *Registry, logger *slog.Logger) *ModelCatalog {
	if logger == nil {
		logger = slog.Default()
	}
	return &ModelCatalog{
		registry:     registry,
		cacheTTL:     defaultModelsCacheTTL,
		fetchTimeout: defaultModelsTimeout,
		logger:       logger,
		cache:        make(map[string]cachedChannelModels),
	}
}

// ListModels returns sorted, deduplicated logical model IDs permitted for accessKey on dialect.
func (mc *ModelCatalog) ListModels(ctx context.Context, snap *RuntimeSnapshot, dialect spi.ProtocolDialect, ak *AccessKeyRuntime) []string {
	channels := snap.ChannelsByDialect[dialect.Name()]
	if len(channels) == 0 {
		return []string{}
	}

	var mu sync.Mutex
	seen := make(map[string]struct{})
	addModel := func(m string) {
		if m == "" {
			return
		}
		if ak != nil && !ak.AllowsModel(m) {
			return
		}
		mu.Lock()
		seen[m] = struct{}{}
		mu.Unlock()
	}

	var wg sync.WaitGroup
	for _, ch := range channels {
		if !ch.Enabled {
			continue
		}

		// Always expose model_mapping keys (external logical aliases).
		for alias := range ch.ModelMapping {
			addModel(alias)
		}

		// Determine if this channel needs upstream /models discovery.
		needsDiscovery := len(ch.Models) == 0 && len(ch.ModelMapping) == 0
		for _, m := range ch.Models {
			if HasWildcard(m) {
				needsDiscovery = true
			} else {
				addModel(m)
			}
		}

		if !needsDiscovery {
			continue
		}

		chCopy := ch
		wg.Add(1)
		go func() {
			defer wg.Done()
			upstreamModels := mc.getOrFetchChannelModels(ctx, snap, dialect, chCopy)
			for _, um := range upstreamModels {
				if len(chCopy.Models) == 0 {
					addModel(um)
					continue
				}
				for _, pat := range chCopy.Models {
					if MatchModelPattern(pat, um) {
						addModel(um)
						break
					}
				}
			}
		}()
	}
	wg.Wait()

	out := make([]string, 0, len(seen))
	for m := range seen {
		out = append(out, m)
	}
	sort.Strings(out)
	return out
}

func (mc *ModelCatalog) getOrFetchChannelModels(ctx context.Context, snap *RuntimeSnapshot, dialect spi.ProtocolDialect, ch *ChannelRuntime) []string {
	mc.mu.RLock()
	entry, ok := mc.cache[ch.ID]
	mc.mu.RUnlock()
	if ok && time.Since(entry.fetchedAt) < mc.cacheTTL {
		return entry.models
	}

	var cred *CredentialRuntime
	for _, c := range ch.Credentials {
		if c.Enabled {
			cred = c
			break
		}
	}
	if cred == nil {
		return entry.models
	}

	fetchCtx, cancel := context.WithTimeout(ctx, mc.fetchTimeout)
	defer cancel()

	req, err := dialect.UpstreamModelsRequest(fetchCtx, ch.BaseURL)
	if err != nil {
		mc.logger.Warn("build upstream models request failed", "channel", ch.Name, "err", err)
		return entry.models
	}
	auth, ok := mc.registry.Authenticator(cred.Secret.AuthType)
	if !ok {
		return entry.models
	}
	if err := auth.Apply(fetchCtx, req, dialect.Name(), cred.Secret); err != nil {
		return entry.models
	}

	resp, err := snap.UpstreamClient(cred.Secret.ProxyURL).Do(req)
	if err != nil {
		mc.logger.Warn("fetch upstream models failed; using stale cache if any", "channel", ch.Name, "err", err)
		return entry.models
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		mc.logger.Warn("upstream models non-2xx; using stale cache if any", "channel", ch.Name, "status", resp.StatusCode)
		return entry.models
	}

	body, err := io.ReadAll(io.LimitReader(resp.Body, maxModelsBodyBytes))
	if err != nil {
		return entry.models
	}
	models, err := dialect.ParseUpstreamModels(body)
	if err != nil {
		mc.logger.Warn("parse upstream models failed", "channel", ch.Name, "err", err)
		return entry.models
	}

	mc.mu.Lock()
	mc.cache[ch.ID] = cachedChannelModels{
		models:    models,
		fetchedAt: time.Now(),
	}
	mc.mu.Unlock()
	return models
}

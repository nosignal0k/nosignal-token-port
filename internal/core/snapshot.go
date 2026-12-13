package core

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"path"
	"sort"
	"strings"
	"sync/atomic"
	"time"

	"github.com/nosignal0k/nosignal-token-port/internal/config"
	"github.com/nosignal0k/nosignal-token-port/internal/security"
	"github.com/nosignal0k/nosignal-token-port/internal/store"
	"github.com/nosignal0k/nosignal-token-port/pkg/quotamath"
	"github.com/nosignal0k/nosignal-token-port/pkg/spi"
	"golang.org/x/net/proxy"
)

// AccessKeyRuntime is the immutable runtime representation of a gateway Access Key.
type AccessKeyRuntime struct {
	ID                string
	Name              string
	Owner             string
	KeyPrefix         string
	HMAC              string
	AllowedModels     []string
	MaxConcurrency    int
	DailyBudgetNano   int64
	MonthlyBudgetNano int64
	BudgetAction      string
	Enabled           bool
}

// AllowsModel checks whether logicalModel is permitted by AllowedModels (empty = allow all).
func (a *AccessKeyRuntime) AllowsModel(logicalModel string) bool {
	if len(a.AllowedModels) == 0 {
		return true
	}
	for _, pat := range a.AllowedModels {
		if MatchModelPattern(pat, logicalModel) {
			return true
		}
	}
	return false
}

// CredentialRuntime is the immutable runtime representation of an upstream credential.
type CredentialRuntime struct {
	ID             string
	ChannelID      string
	Name           string
	Priority       int
	Order          int
	MaxConcurrency int
	Enabled        bool
	Secret         spi.CredentialSecret
}

// ChannelRuntime is the immutable runtime representation of an upstream channel.
type ChannelRuntime struct {
	ID           string
	Name         string
	Dialect      string
	BaseURL      string
	Priority     int
	Order        int
	Enabled      bool
	Models       []string
	ModelMapping map[string]string
	Credentials  []*CredentialRuntime
}

// SupportsModel returns (actualUpstreamModel, true) if this channel serves logicalModel.
func (c *ChannelRuntime) SupportsModel(logicalModel string) (string, bool) {
	if mapped, ok := c.ModelMapping[logicalModel]; ok && mapped != "" {
		return mapped, true
	}
	if len(c.Models) == 0 && len(c.ModelMapping) == 0 {
		return logicalModel, true
	}
	for _, pat := range c.Models {
		if MatchModelPattern(pat, logicalModel) {
			return logicalModel, true
		}
	}
	return "", false
}

// RuntimeSnapshot is atomically swapped on config reload so hot-path reads are 100% wait-free.
type RuntimeSnapshot struct {
	Version               int64
	LoadedAt              time.Time
	Config                *config.Config
	MasterKeys            *security.MasterKeys
	Location              *time.Location
	AccessKeys            []*AccessKeyRuntime
	AccessKeysByHMAC      map[string]*AccessKeyRuntime
	Channels              []*ChannelRuntime
	ChannelsByDialect     map[string][]*ChannelRuntime
	ChannelsByID          map[string]*ChannelRuntime
	CredentialsByID       map[string]*CredentialRuntime
	ModelPrices           map[string]quotamath.ModelPriceNano
	GlobalDailyBudgetNano int64
	GatewayPublicBaseURL  string
	DirectClient          *http.Client
	ProxyClients          map[string]*http.Client
}

// UpstreamClient returns the http.Client configured for cred (direct safe SSRF client or proxy client).
func (s *RuntimeSnapshot) UpstreamClient(proxyURL string) *http.Client {
	if proxyURL != "" {
		if c, ok := s.ProxyClients[proxyURL]; ok {
			return c
		}
	}
	return s.DirectClient
}

// SnapshotManager holds an atomic.Pointer to the active RuntimeSnapshot.
type SnapshotManager struct {
	ptr     atomic.Pointer[RuntimeSnapshot]
	version atomic.Int64
}

func NewSnapshotManager() *SnapshotManager {
	return &SnapshotManager{}
}

func (m *SnapshotManager) Load() *RuntimeSnapshot {
	return m.ptr.Load()
}

// BuildAndStore compiles a new immutable RuntimeSnapshot directly from a config.Config
// (primarily used in unit tests without a SQLite database).
func (m *SnapshotManager) BuildAndStore(cfg *config.Config, keys *security.MasterKeys) (*RuntimeSnapshot, error) {
	bs := businessStateFromConfig(cfg, keys)
	snap, err := buildSnapshotFromState(cfg, keys, bs, m.version.Add(1))
	if err != nil {
		return nil, err
	}
	m.ptr.Store(snap)
	return snap, nil
}

// BuildAndStoreFromStore hydrates business configuration (channels, encrypted credentials,
// access keys, model prices, and global budget settings) from SQLite as the sole source of truth
// and atomically installs a new RuntimeSnapshot.
func (m *SnapshotManager) BuildAndStoreFromStore(ctx context.Context, cfg *config.Config, keys *security.MasterKeys, st store.Store) (*RuntimeSnapshot, error) {
	bs, err := st.LoadBusinessState(ctx, keys)
	if err != nil {
		return nil, fmt.Errorf("load business state from sqlite: %w", err)
	}
	snap, err := buildSnapshotFromState(cfg, keys, bs, m.version.Add(1))
	if err != nil {
		return nil, err
	}
	m.ptr.Store(snap)
	return snap, nil
}

func businessStateFromConfig(cfg *config.Config, keys *security.MasterKeys) *store.BusinessState {
	bs := &store.BusinessState{
		Channels:    make([]store.ChannelWithSecrets, 0, len(cfg.Channels)),
		AccessKeys:  make([]store.AccessKeyWithHMAC, 0, len(cfg.AccessKeys)),
		ModelPrices: make(map[string]quotamath.ModelPriceNano),
		Settings: store.SystemSettings{
			GlobalDailyBudgetNano: quotamath.USDToNano(cfg.Server.GlobalDailyBudgetUSD),
			GatewayPublicBaseURL:  strings.TrimRight(strings.TrimSpace(cfg.Server.PublicBaseURL), "/"),
		},
	}
	for _, ak := range cfg.AccessKeys {
		action := ak.BudgetAction
		if action == "" {
			action = "warn_only"
		}
		bs.AccessKeys = append(bs.AccessKeys, store.AccessKeyWithHMAC{
			ID:                ak.ID,
			Name:              ak.Name,
			OwnerLabel:        ak.Owner,
			KeyPrefix:         security.AccessKeyPrefix(ak.Key),
			KeyHMAC:           keys.HMACAccessKey(ak.Key),
			AllowedModels:     append([]string(nil), ak.AllowedModels...),
			MaxConcurrency:    ak.MaxConcurrency,
			DailyBudgetNano:   quotamath.USDToNano(ak.DailyBudgetUSD),
			MonthlyBudgetNano: quotamath.USDToNano(ak.MonthlyBudgetUSD),
			BudgetAction:      action,
			Enabled:           ak.IsEnabled(),
		})
	}
	for _, ch := range cfg.Channels {
		cws := store.ChannelWithSecrets{
			ID:           ch.ID,
			Name:         ch.Name,
			Dialect:      ch.Dialect,
			BaseURL:      ch.BaseURL,
			Models:       append([]string(nil), ch.Models...),
			ModelMapping: make(map[string]string, len(ch.ModelMapping)),
			Priority:     ch.Priority,
			Weight:       ch.Weight,
			Enabled:      ch.IsEnabled(),
			Credentials:  make([]store.CredentialSecretRecord, 0, len(ch.Credentials)),
		}
		for k, v := range ch.ModelMapping {
			cws.ModelMapping[k] = v
		}
		for _, cr := range ch.Credentials {
			cws.Credentials = append(cws.Credentials, store.CredentialSecretRecord{
				ID:             cr.ID,
				ChannelID:      ch.ID,
				Name:           cr.Name,
				AuthType:       cr.AuthType,
				AuthHeader:     cr.AuthHeader,
				APIKey:         cr.APIKey,
				ProxyURL:       cr.ProxyURL,
				Priority:       cr.Priority,
				MaxConcurrency: cr.MaxConcurrency,
				Enabled:        cr.IsEnabled(),
			})
		}
		bs.Channels = append(bs.Channels, cws)
	}
	return bs
}

func buildSnapshotFromState(cfg *config.Config, keys *security.MasterKeys, bs *store.BusinessState, version int64) (*RuntimeSnapshot, error) {
	dialTimeout := time.Duration(cfg.Timeouts.UpstreamDialSec) * time.Second
	respHeaderTimeout := time.Duration(cfg.Timeouts.UpstreamResponseHeaderSec) * time.Second

	safeDialer, err := security.NewSafeDialer(security.SSRFConfig{
		AllowPrivateUpstreams: cfg.Security.AllowPrivateUpstreams,
		AllowedPrivateCIDRs:   cfg.Security.AllowedPrivateCIDRs,
	}, dialTimeout)
	if err != nil {
		return nil, fmt.Errorf("build safe dialer: %w", err)
	}

	directClient := newStreamingHTTPClient(&http.Transport{
		DialContext:           safeDialer.DialContext,
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          256,
		MaxIdleConnsPerHost:   64,
		IdleConnTimeout:       90 * time.Second,
		TLSHandshakeTimeout:   10 * time.Second,
		ResponseHeaderTimeout: respHeaderTimeout,
		ExpectContinueTimeout: 1 * time.Second,
	})

	proxyClients := make(map[string]*http.Client)

	pricesCopy := make(map[string]quotamath.ModelPriceNano, len(bs.ModelPrices))
	for k, v := range bs.ModelPrices {
		pricesCopy[k] = v
	}

	publicURL := bs.Settings.GatewayPublicBaseURL
	if publicURL == "" {
		publicURL = strings.TrimRight(strings.TrimSpace(cfg.Server.PublicBaseURL), "/")
	}

	snap := &RuntimeSnapshot{
		Version:               version,
		LoadedAt:              time.Now().UTC(),
		Config:                cfg,
		MasterKeys:            keys,
		Location:              cfg.Location,
		AccessKeysByHMAC:      make(map[string]*AccessKeyRuntime, len(bs.AccessKeys)),
		ChannelsByDialect:     make(map[string][]*ChannelRuntime),
		ChannelsByID:          make(map[string]*ChannelRuntime, len(bs.Channels)),
		CredentialsByID:       make(map[string]*CredentialRuntime),
		ModelPrices:           pricesCopy,
		GlobalDailyBudgetNano: bs.Settings.GlobalDailyBudgetNano,
		GatewayPublicBaseURL:  publicURL,
		DirectClient:          directClient,
		ProxyClients:          proxyClients,
	}

	for _, ak := range bs.AccessKeys {
		action := ak.BudgetAction
		if action == "" {
			action = "warn_only"
		}
		rt := &AccessKeyRuntime{
			ID:                ak.ID,
			Name:              ak.Name,
			Owner:             ak.OwnerLabel,
			KeyPrefix:         ak.KeyPrefix,
			HMAC:              ak.KeyHMAC,
			AllowedModels:     append([]string(nil), ak.AllowedModels...),
			MaxConcurrency:    ak.MaxConcurrency,
			DailyBudgetNano:   ak.DailyBudgetNano,
			MonthlyBudgetNano: ak.MonthlyBudgetNano,
			BudgetAction:      action,
			Enabled:           ak.Enabled,
		}
		snap.AccessKeys = append(snap.AccessKeys, rt)
		snap.AccessKeysByHMAC[ak.KeyHMAC] = rt
	}

	for chIdx, ch := range bs.Channels {
		chRT := &ChannelRuntime{
			ID:           ch.ID,
			Name:         ch.Name,
			Dialect:      ch.Dialect,
			BaseURL:      ch.BaseURL,
			Priority:     ch.Priority,
			Order:        chIdx,
			Enabled:      ch.Enabled,
			Models:       append([]string(nil), ch.Models...),
			ModelMapping: make(map[string]string, len(ch.ModelMapping)),
		}
		for k, v := range ch.ModelMapping {
			chRT.ModelMapping[k] = v
		}

		for crIdx, cr := range ch.Credentials {
			crRT := &CredentialRuntime{
				ID:             cr.ID,
				ChannelID:      ch.ID,
				Name:           cr.Name,
				Priority:       cr.Priority,
				Order:          crIdx,
				MaxConcurrency: cr.MaxConcurrency,
				Enabled:        cr.Enabled,
				Secret: spi.CredentialSecret{
					ID:         cr.ID,
					AuthType:   cr.AuthType,
					AuthHeader: cr.AuthHeader,
					APIKey:     cr.APIKey,
					ProxyURL:   cr.ProxyURL,
				},
			}
			chRT.Credentials = append(chRT.Credentials, crRT)
			snap.CredentialsByID[cr.ID] = crRT

			if cr.ProxyURL != "" {
				if _, exists := proxyClients[cr.ProxyURL]; !exists {
					pc, err := buildProxyClient(cr.ProxyURL, dialTimeout, respHeaderTimeout)
					if err != nil {
						return nil, fmt.Errorf("build proxy client for %s: %w", cr.ID, err)
					}
					proxyClients[cr.ProxyURL] = pc
				}
			}
		}

		sort.SliceStable(chRT.Credentials, func(i, j int) bool {
			if chRT.Credentials[i].Priority != chRT.Credentials[j].Priority {
				return chRT.Credentials[i].Priority < chRT.Credentials[j].Priority
			}
			return chRT.Credentials[i].Order < chRT.Credentials[j].Order
		})

		snap.Channels = append(snap.Channels, chRT)
		snap.ChannelsByID[ch.ID] = chRT
		snap.ChannelsByDialect[ch.Dialect] = append(snap.ChannelsByDialect[ch.Dialect], chRT)
	}

	sortChannels := func(list []*ChannelRuntime) {
		sort.SliceStable(list, func(i, j int) bool {
			if list[i].Priority != list[j].Priority {
				return list[i].Priority < list[j].Priority
			}
			return list[i].Order < list[j].Order
		})
	}
	sortChannels(snap.Channels)
	for _, list := range snap.ChannelsByDialect {
		sortChannels(list)
	}

	return snap, nil
}

func newStreamingHTTPClient(tr *http.Transport) *http.Client {
	// CRITICAL: Never set Client.Timeout on streaming AI gateways;
	// only dial + response header + idle chunk timeouts apply.
	return &http.Client{
		Transport: tr,
		CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}

func buildProxyClient(rawProxy string, dialTimeout, respHeaderTimeout time.Duration) (*http.Client, error) {
	u, err := url.Parse(rawProxy)
	if err != nil {
		return nil, err
	}
	proxyDialer := security.NewProxyDialer(dialTimeout)
	tr := &http.Transport{
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          128,
		MaxIdleConnsPerHost:   32,
		IdleConnTimeout:       90 * time.Second,
		TLSHandshakeTimeout:   10 * time.Second,
		ResponseHeaderTimeout: respHeaderTimeout,
		ExpectContinueTimeout: 1 * time.Second,
	}

	switch u.Scheme {
	case "http", "https":
		tr.Proxy = http.ProxyURL(u)
		tr.DialContext = proxyDialer.DialContext
	case "socks5", "socks5h":
		d, err := proxy.FromURL(u, proxyDialer)
		if err != nil {
			return nil, fmt.Errorf("create socks5 dialer: %w", err)
		}
		if cd, ok := d.(proxy.ContextDialer); ok {
			tr.DialContext = cd.DialContext
		} else {
			tr.DialContext = func(_ context.Context, network, addr string) (net.Conn, error) {
				return d.Dial(network, addr)
			}
		}
	default:
		return nil, fmt.Errorf("unsupported proxy scheme %q", u.Scheme)
	}
	return newStreamingHTTPClient(tr), nil
}

// MatchModelPattern matches a logical model name against an exact or simple glob pattern (e.g. "claude-*", "*").
func MatchModelPattern(pattern, value string) bool {
	if pattern == "*" {
		return true
	}
	if !HasWildcard(pattern) {
		return pattern == value
	}
	ok, err := path.Match(pattern, value)
	if err != nil {
		return pattern == value
	}
	return ok
}

// HasWildcard reports whether s contains glob wildcard characters.
func HasWildcard(s string) bool {
	return strings.ContainsAny(s, "*?[")
}

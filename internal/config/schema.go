package config

import (
	"errors"
	"fmt"
	"net/url"
	"os"
	"regexp"
	"strings"
	"time"

	"github.com/nosignal0k/nosignal-token-port/internal/security"
	"gopkg.in/yaml.v3"
)

var (
	reEnvRef   = regexp.MustCompile(`\$\{([A-Za-z_][A-Za-z0-9_]*)\}`)
	reSlugBad  = regexp.MustCompile(`[^a-z0-9]+`)
	reDialect  = regexp.MustCompile(`^[a-z][a-z0-9_-]*$`)
)

// Config is the top-level declarative configuration loaded from config.yaml.
type Config struct {
	Server     ServerConfig      `yaml:"server"`
	Security   SecurityConfig    `yaml:"security"`
	Timeouts   TimeoutsConfig    `yaml:"timeouts"`
	Resilience ResilienceConfig  `yaml:"resilience"`
	AccessKeys []AccessKeyConfig `yaml:"access_keys"`
	Channels   []ChannelConfig   `yaml:"channels"`

	// Resolved runtime fields (not serialized).
	Location *time.Location `yaml:"-"`
}

type ServerConfig struct {
	DataListen           string  `yaml:"data_listen"`
	AdminListen          string  `yaml:"admin_listen"`
	AdminTokenEnv        string  `yaml:"admin_token_env"`
	MasterKeyEnv         string  `yaml:"master_key_env"`
	DBPath               string  `yaml:"db_path"`
	LogDir               string  `yaml:"log_dir"`
	Timezone             string  `yaml:"timezone"`
	LogLevel             string  `yaml:"log_level"`
	LogFormat            string  `yaml:"log_format"`
	GlobalDailyBudgetUSD float64 `yaml:"global_daily_budget_usd"`
	PublicBaseURL        string  `yaml:"public_base_url"`
}

type SecurityConfig struct {
	MaxRequestBodyMB      int      `yaml:"max_request_body_mb"`
	AllowPrivateUpstreams bool     `yaml:"allow_private_upstreams"`
	AllowedPrivateCIDRs   []string `yaml:"allowed_private_cidrs"`
	AuthFailBanThreshold  int      `yaml:"auth_fail_ban_threshold"`
	AuthFailBanSeconds    int      `yaml:"auth_fail_ban_seconds"`
}

type TimeoutsConfig struct {
	ReadHeaderSec             int `yaml:"read_header_sec"`
	IdleConnSec               int `yaml:"idle_conn_sec"`
	UpstreamDialSec           int `yaml:"upstream_dial_sec"`
	UpstreamResponseHeaderSec int `yaml:"upstream_response_header_sec"`
	StreamIdleChunkSec        int `yaml:"stream_idle_chunk_sec"`
	DownstreamWriteSec        int `yaml:"downstream_write_sec"`
}

type ResilienceConfig struct {
	ChannelBreakerThreshold int `yaml:"channel_breaker_threshold"`
	ChannelBreakerOpenSec   int `yaml:"channel_breaker_open_sec"`
	DefaultCooldownSec      int `yaml:"default_cooldown_sec"`
	MaxFailoverAttempts     int `yaml:"max_failover_attempts"`
}

type AccessKeyConfig struct {
	ID               string   `yaml:"id"`
	Name             string   `yaml:"name"`
	Owner            string   `yaml:"owner"`
	Key              string   `yaml:"key"`
	AllowedModels    []string `yaml:"allowed_models"`
	MaxConcurrency   int      `yaml:"max_concurrency"`
	DailyBudgetUSD   float64  `yaml:"daily_budget_usd"`
	MonthlyBudgetUSD float64  `yaml:"monthly_budget_usd"`
	BudgetAction     string   `yaml:"budget_action"`
	Enabled          *bool    `yaml:"enabled"`
}

func (a AccessKeyConfig) IsEnabled() bool {
	if a.Enabled == nil {
		return true
	}
	return *a.Enabled
}

type ChannelConfig struct {
	ID           string             `yaml:"id"`
	Name         string             `yaml:"name"`
	Dialect      string             `yaml:"dialect"`
	BaseURL      string             `yaml:"base_url"`
	Priority     int                `yaml:"priority"`
	Weight       int                `yaml:"weight"`
	Enabled      *bool              `yaml:"enabled"`
	Models       []string           `yaml:"models"`
	ModelMapping map[string]string  `yaml:"model_mapping"`
	Credentials  []CredentialConfig `yaml:"credentials"`
}

func (c ChannelConfig) IsEnabled() bool {
	if c.Enabled == nil {
		return true
	}
	return *c.Enabled
}

type CredentialConfig struct {
	ID             string `yaml:"id"`
	Name           string `yaml:"name"`
	AuthType       string `yaml:"auth_type"`
	AuthHeader     string `yaml:"auth_header"`
	Priority       int    `yaml:"priority"`
	APIKey         string `yaml:"api_key"`
	MaxConcurrency int    `yaml:"max_concurrency"`
	ProxyURL       string `yaml:"proxy_url"`
	Enabled        *bool  `yaml:"enabled"`
}

func (c CredentialConfig) IsEnabled() bool {
	if c.Enabled == nil {
		return true
	}
	return *c.Enabled
}

// LoadFile reads, parses, expands ${ENV_VAR} fields, applies defaults, and strictly validates config.yaml.
func LoadFile(path string) (*Config, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read config file %q: %w", path, err)
	}
	return Parse(data)
}

// Parse decodes YAML bytes into a validated Config.
func Parse(data []byte) (*Config, error) {
	var cfg Config
	if err := yaml.Unmarshal(data, &cfg); err != nil {
		return nil, fmt.Errorf("parse config yaml: %w", err)
	}
	cfg.applyDefaults()
	if err := cfg.expandEnvFields(); err != nil {
		return nil, err
	}
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	return &cfg, nil
}

func (c *Config) applyDefaults() {
	if c.Server.DataListen == "" {
		c.Server.DataListen = "127.0.0.1:8080"
	}
	if c.Server.AdminListen == "" {
		c.Server.AdminListen = "127.0.0.1:8081"
	}
	if c.Server.AdminTokenEnv == "" {
		c.Server.AdminTokenEnv = "NOSIGNAL_ADMIN_TOKEN"
	}
	if c.Server.MasterKeyEnv == "" {
		c.Server.MasterKeyEnv = "NOSIGNAL_MASTER_KEY"
	}
	if c.Server.DBPath == "" {
		c.Server.DBPath = "./data/nosignal-token-port.db"
	}
	if c.Server.Timezone == "" {
		c.Server.Timezone = "Asia/Shanghai"
	}
	if c.Server.LogLevel == "" {
		c.Server.LogLevel = "info"
	}
	if c.Server.LogFormat == "" {
		c.Server.LogFormat = "json"
	}

	if c.Security.MaxRequestBodyMB <= 0 {
		c.Security.MaxRequestBodyMB = 32
	}
	if c.Security.AuthFailBanThreshold <= 0 {
		c.Security.AuthFailBanThreshold = 10
	}
	if c.Security.AuthFailBanSeconds <= 0 {
		c.Security.AuthFailBanSeconds = 60
	}

	if c.Timeouts.ReadHeaderSec <= 0 {
		c.Timeouts.ReadHeaderSec = 10
	}
	if c.Timeouts.IdleConnSec <= 0 {
		c.Timeouts.IdleConnSec = 60
	}
	if c.Timeouts.UpstreamDialSec <= 0 {
		c.Timeouts.UpstreamDialSec = 10
	}
	if c.Timeouts.UpstreamResponseHeaderSec <= 0 {
		c.Timeouts.UpstreamResponseHeaderSec = 60
	}
	if c.Timeouts.StreamIdleChunkSec <= 0 {
		c.Timeouts.StreamIdleChunkSec = 120
	}
	if c.Timeouts.DownstreamWriteSec <= 0 {
		c.Timeouts.DownstreamWriteSec = 30
	}

	if c.Resilience.ChannelBreakerThreshold <= 0 {
		c.Resilience.ChannelBreakerThreshold = 5
	}
	if c.Resilience.ChannelBreakerOpenSec <= 0 {
		c.Resilience.ChannelBreakerOpenSec = 30
	}
	if c.Resilience.DefaultCooldownSec <= 0 {
		c.Resilience.DefaultCooldownSec = 60
	}
	if c.Resilience.MaxFailoverAttempts <= 0 {
		c.Resilience.MaxFailoverAttempts = 5
	}

	for i := range c.AccessKeys {
		ak := &c.AccessKeys[i]
		if ak.ID == "" && ak.Name != "" {
			ak.ID = "key-" + slugify(ak.Name)
		}
		if strings.TrimSpace(ak.BudgetAction) == "" {
			ak.BudgetAction = "warn_only"
		} else {
			ak.BudgetAction = strings.ToLower(strings.TrimSpace(ak.BudgetAction))
		}
	}
	for i := range c.Channels {
		ch := &c.Channels[i]
		if ch.ID == "" && ch.Name != "" {
			ch.ID = "ch-" + slugify(ch.Name)
		}
		if ch.Priority == 0 {
			ch.Priority = i + 1
		}
		if ch.Weight <= 0 {
			ch.Weight = 1
		}
		ch.Dialect = strings.ToLower(strings.TrimSpace(ch.Dialect))
		for j := range ch.Credentials {
			cr := &ch.Credentials[j]
			if cr.ID == "" && cr.Name != "" {
				cr.ID = "cred-" + slugify(ch.Name) + "-" + slugify(cr.Name)
			}
			if cr.AuthType == "" {
				cr.AuthType = "api_key"
			}
			if cr.Priority == 0 {
				cr.Priority = j + 1
			}
		}
	}
}

func (c *Config) expandEnvFields() error {
	var err error
	if c.Server.DBPath, err = expandEnvStrict("server.db_path", c.Server.DBPath); err != nil {
		return err
	}
	if c.Server.LogDir, err = expandEnvStrict("server.log_dir", c.Server.LogDir); err != nil {
		return err
	}
	for i := range c.AccessKeys {
		ak := &c.AccessKeys[i]
		if ak.Key, err = expandEnvStrict(fmt.Sprintf("access_keys[%d].key", i), ak.Key); err != nil {
			return err
		}
	}
	for i := range c.Channels {
		ch := &c.Channels[i]
		if ch.BaseURL, err = expandEnvStrict(fmt.Sprintf("channels[%d].base_url", i), ch.BaseURL); err != nil {
			return err
		}
		for j := range ch.Credentials {
			cr := &ch.Credentials[j]
			if cr.APIKey, err = expandEnvStrict(fmt.Sprintf("channels[%d].credentials[%d].api_key", i, j), cr.APIKey); err != nil {
				return err
			}
			if cr.ProxyURL, err = expandEnvStrict(fmt.Sprintf("channels[%d].credentials[%d].proxy_url", i, j), cr.ProxyURL); err != nil {
				return err
			}
		}
	}
	return nil
}

func expandEnvStrict(field, val string) (string, error) {
	if !strings.Contains(val, "${") {
		return val, nil
	}
	var missing []string
	out := reEnvRef.ReplaceAllStringFunc(val, func(match string) string {
		sub := reEnvRef.FindStringSubmatch(match)
		if len(sub) < 2 {
			return match
		}
		envVal, ok := os.LookupEnv(sub[1])
		if !ok {
			missing = append(missing, sub[1])
			return match
		}
		return envVal
	})
	if len(missing) > 0 {
		return "", fmt.Errorf("config field %s references unset environment variable(s): %s", field, strings.Join(missing, ", "))
	}
	return out, nil
}

// Validate checks structural integrity, timezone, CIDRs, URLs, and strict CRC32 Access Key format.
func (c *Config) Validate() error {
	loc, err := time.LoadLocation(c.Server.Timezone)
	if err != nil {
		return fmt.Errorf("invalid server.timezone %q: %w", c.Server.Timezone, err)
	}
	c.Location = loc

	if c.Server.GlobalDailyBudgetUSD < 0 {
		return fmt.Errorf("server.global_daily_budget_usd cannot be negative")
	}

	if _, err := security.ParseAllowedCIDRs(c.Security.AllowedPrivateCIDRs); err != nil {
		return fmt.Errorf("security.allowed_private_cidrs: %w", err)
	}

	seenKeyIDs := make(map[string]struct{}, len(c.AccessKeys))
	seenKeyNames := make(map[string]struct{}, len(c.AccessKeys))
	seenRawKeys := make(map[string]struct{}, len(c.AccessKeys))
	for i, ak := range c.AccessKeys {
		if strings.TrimSpace(ak.Name) == "" {
			return fmt.Errorf("access_keys[%d]: name is required", i)
		}
		if strings.TrimSpace(ak.ID) == "" {
			return fmt.Errorf("access_keys[%d]: id is required", i)
		}
		if _, dup := seenKeyIDs[ak.ID]; dup {
			return fmt.Errorf("access_keys[%d]: duplicate id %q", i, ak.ID)
		}
		seenKeyIDs[ak.ID] = struct{}{}
		if _, dup := seenKeyNames[ak.Name]; dup {
			return fmt.Errorf("access_keys[%d]: duplicate name %q", i, ak.Name)
		}
		seenKeyNames[ak.Name] = struct{}{}

		if !security.ValidateAccessKeyFormat(ak.Key) {
			return fmt.Errorf("access_keys[%d] (%s): key does not match strict sk-ns-<random>_<crc32> format; generate one with 'nosignal-token-port keygen'", i, ak.Name)
		}
		if _, dup := seenRawKeys[ak.Key]; dup {
			return fmt.Errorf("access_keys[%d] (%s): duplicate key material", i, ak.Name)
		}
		seenRawKeys[ak.Key] = struct{}{}
		if ak.MaxConcurrency < 0 {
			return fmt.Errorf("access_keys[%d] (%s): max_concurrency cannot be negative", i, ak.Name)
		}
		if ak.DailyBudgetUSD < 0 || ak.MonthlyBudgetUSD < 0 {
			return fmt.Errorf("access_keys[%d] (%s): budgets cannot be negative", i, ak.Name)
		}
		if ak.BudgetAction != "warn_only" && ak.BudgetAction != "block" {
			return fmt.Errorf("access_keys[%d] (%s): invalid budget_action %q (want warn_only or block)", i, ak.Name, ak.BudgetAction)
		}
	}

	seenChIDs := make(map[string]struct{}, len(c.Channels))
	seenChNames := make(map[string]struct{}, len(c.Channels))
	seenCredIDs := make(map[string]struct{})
	for i, ch := range c.Channels {
		if strings.TrimSpace(ch.Name) == "" {
			return fmt.Errorf("channels[%d]: name is required", i)
		}
		if strings.TrimSpace(ch.ID) == "" {
			return fmt.Errorf("channels[%d]: id is required", i)
		}
		if _, dup := seenChIDs[ch.ID]; dup {
			return fmt.Errorf("channels[%d]: duplicate id %q", i, ch.ID)
		}
		seenChIDs[ch.ID] = struct{}{}
		if _, dup := seenChNames[ch.Name]; dup {
			return fmt.Errorf("channels[%d]: duplicate name %q", i, ch.Name)
		}
		seenChNames[ch.Name] = struct{}{}
		if !reDialect.MatchString(ch.Dialect) {
			return fmt.Errorf("channels[%d] (%s): invalid dialect %q", i, ch.Name, ch.Dialect)
		}
		if err := validateHTTPURL(ch.BaseURL); err != nil {
			return fmt.Errorf("channels[%d] (%s) base_url: %w", i, ch.Name, err)
		}
		if len(ch.Credentials) == 0 {
			return fmt.Errorf("channels[%d] (%s): at least one credential is required", i, ch.Name)
		}
		for j, cr := range ch.Credentials {
			if strings.TrimSpace(cr.Name) == "" {
				return fmt.Errorf("channels[%d].credentials[%d]: name is required", i, j)
			}
			if strings.TrimSpace(cr.ID) == "" {
				return fmt.Errorf("channels[%d].credentials[%d]: id is required", i, j)
			}
			if _, dup := seenCredIDs[cr.ID]; dup {
				return fmt.Errorf("channels[%d].credentials[%d]: duplicate credential id %q", i, j, cr.ID)
			}
			seenCredIDs[cr.ID] = struct{}{}
			if strings.TrimSpace(cr.APIKey) == "" {
				return fmt.Errorf("channels[%d].credentials[%d] (%s): api_key is required", i, j, cr.Name)
			}
			if cr.ProxyURL != "" {
				if err := validateProxyURL(cr.ProxyURL); err != nil {
					return fmt.Errorf("channels[%d].credentials[%d] (%s) proxy_url: %w", i, j, cr.Name, err)
				}
			}
			if cr.MaxConcurrency < 0 {
				return fmt.Errorf("channels[%d].credentials[%d] (%s): max_concurrency cannot be negative", i, j, cr.Name)
			}
		}
	}

	return nil
}

// ResolveMasterKeys loads and strictly validates NOSIGNAL_MASTER_KEY from the configured env var.
func (c *Config) ResolveMasterKeys() (*security.MasterKeys, error) {
	raw := os.Getenv(c.Server.MasterKeyEnv)
	mk, err := security.DeriveMasterKeys(raw)
	if err != nil {
		return nil, fmt.Errorf("env %s: %w", c.Server.MasterKeyEnv, err)
	}
	return mk, nil
}

// ResolveAdminToken loads NOSIGNAL_ADMIN_TOKEN from the configured env var.
func (c *Config) ResolveAdminToken() (string, error) {
	tok := strings.TrimSpace(os.Getenv(c.Server.AdminTokenEnv))
	if tok == "" {
		return "", errors.New("admin token env " + c.Server.AdminTokenEnv + " is required and cannot be empty; generate one with: openssl rand -hex 32")
	}
	return tok, nil
}

func validateHTTPURL(raw string) error {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Scheme == "" || u.Host == "" {
		return fmt.Errorf("invalid url %q", raw)
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return fmt.Errorf("unsupported scheme %q (want http or https)", u.Scheme)
	}
	return nil
}

func validateProxyURL(raw string) error {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Scheme == "" || u.Host == "" {
		return fmt.Errorf("invalid proxy url %q", raw)
	}
	switch u.Scheme {
	case "http", "https", "socks5", "socks5h":
		return nil
	default:
		return fmt.Errorf("unsupported proxy scheme %q", u.Scheme)
	}
}

func slugify(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	s = reSlugBad.ReplaceAllString(s, "-")
	s = strings.Trim(s, "-")
	if s == "" {
		return "unnamed"
	}
	return s
}

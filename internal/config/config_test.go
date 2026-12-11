package config

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/nosignal0k/nosignal-token-port/internal/security"
)

func TestParseAndEnvExpansionAndStrictKeyCheck(t *testing.T) {
	validKey, err := security.GenerateAccessKey()
	if err != nil {
		t.Fatalf("GenerateAccessKey: %v", err)
	}
	t.Setenv("TEST_ALICE_KEY", validKey)
	t.Setenv("TEST_UPSTREAM_KEY", "sk-ant-real-key:with#special:chars")
	t.Setenv("TEST_MASTER_KEY", "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef")

	rawYAML := `
server:
  master_key_env: "TEST_MASTER_KEY"
  timezone: "Asia/Shanghai"
access_keys:
  - name: "alice-dev"
    owner: "alice"
    key: "${TEST_ALICE_KEY}"
    max_concurrency: 5
channels:
  - name: "anthropic-official"
    dialect: "anthropic"
    base_url: "https://api.anthropic.com"
    credentials:
      - name: "claude-1"
        api_key: "${TEST_UPSTREAM_KEY}"
`
	cfg, err := Parse([]byte(rawYAML))
	if err != nil {
		t.Fatalf("Parse failed: %v", err)
	}
	if cfg.AccessKeys[0].ID != "key-alice-dev" {
		t.Fatalf("unexpected default key id: %s", cfg.AccessKeys[0].ID)
	}
	if cfg.Channels[0].ID != "ch-anthropic-official" {
		t.Fatalf("unexpected default channel id: %s", cfg.Channels[0].ID)
	}
	if cfg.Channels[0].Credentials[0].APIKey != "sk-ant-real-key:with#special:chars" {
		t.Fatalf("env expansion failed: %q", cfg.Channels[0].Credentials[0].APIKey)
	}
	if _, err := cfg.ResolveMasterKeys(); err != nil {
		t.Fatalf("ResolveMasterKeys failed: %v", err)
	}

	// Missing master key must fail.
	t.Setenv("TEST_MASTER_KEY", "")
	if _, err := cfg.ResolveMasterKeys(); err == nil {
		t.Fatal("expected error when master key env is empty")
	}

	// Non-CRC32 key must fail strictly.
	badKeyYAML := strings.ReplaceAll(rawYAML, "${TEST_ALICE_KEY}", "sk-ns-dev-local-01")
	if _, err := Parse([]byte(badKeyYAML)); err == nil {
		t.Fatal("expected strict key format rejection for sk-ns-dev-local-01")
	}

	// Unset env var must fail explicitly.
	unsetYAML := strings.ReplaceAll(rawYAML, "${TEST_UPSTREAM_KEY}", "${UNSET_UPSTREAM_VAR_XYZ}")
	if _, err := Parse([]byte(unsetYAML)); err == nil || !strings.Contains(err.Error(), "UNSET_UPSTREAM_VAR_XYZ") {
		t.Fatalf("expected unset env var error, got %v", err)
	}
}

func TestWatcherHotReloadAndInvalidRollback(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.yaml")

	k1, _ := security.GenerateAccessKey()
	k2, _ := security.GenerateAccessKey()

	writeYAML := func(key string) {
		body := `
access_keys:
  - name: "dev"
    key: "` + key + `"
channels:
  - name: "openai-main"
    dialect: "openai"
    base_url: "https://api.openai.com"
    credentials:
      - name: "oai-1"
        api_key: "sk-proj-test123456"
`
		if err := os.WriteFile(cfgPath, []byte(body), 0o600); err != nil {
			t.Fatalf("write config: %v", err)
		}
	}

	writeYAML(k1)

	var reloads atomic.Int32
	var latestKey atomic.Value
	latestKey.Store(k1)

	w, err := NewWatcher(cfgPath, func(cfg *Config) error {
		reloads.Add(1)
		latestKey.Store(cfg.AccessKeys[0].Key)
		return nil
	}, nil)
	if err != nil {
		t.Fatalf("NewWatcher: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	w.Start(ctx)
	defer w.Close()

	// Write invalid YAML -> must NOT invoke callback, retains k1.
	if err := os.WriteFile(cfgPath, []byte("access_keys:\n  - name: dev\n    key: bad-key\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	time.Sleep(450 * time.Millisecond)
	if reloads.Load() != 0 {
		t.Fatalf("invalid config should not trigger reload, got %d", reloads.Load())
	}

	// Write valid updated config via atomic rename -> must trigger reload with k2.
	tmpPath := filepath.Join(dir, "config.yaml.tmp")
	valid2 := `
access_keys:
  - name: "dev"
    key: "` + k2 + `"
channels:
  - name: "openai-main"
    dialect: "openai"
    base_url: "https://api.openai.com"
    credentials:
      - name: "oai-1"
        api_key: "sk-proj-test123456"
`
	if err := os.WriteFile(tmpPath, []byte(valid2), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(tmpPath, cfgPath); err != nil {
		t.Fatal(err)
	}

	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if latestKey.Load().(string) == k2 {
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for hot reload; reloads=%d latestKey=%v", reloads.Load(), latestKey.Load())
}

func TestDeployConfigExampleValid(t *testing.T) {
	t.Setenv("ANTHROPIC_API_KEY", "sk-ant-test-example")
	t.Setenv("OPENAI_API_KEY", "sk-proj-test-example")
	t.Setenv("DEEPSEEK_API_KEY", "sk-ds-test-example")
	t.Setenv("ALIYUN_API_KEY", "sk-aliyun-test-example")
	t.Setenv("GEMINI_API_KEY", "AIzaSy-test-example")

	cfg, err := LoadFile(filepath.Join("..", "..", "deploy", "config.example.yaml"))
	if err != nil {
		t.Fatalf("deploy/config.example.yaml failed validation: %v", err)
	}
	if len(cfg.AccessKeys) == 0 || len(cfg.Channels) < 5 {
		t.Fatalf("unexpected example config counts: keys=%d channels=%d", len(cfg.AccessKeys), len(cfg.Channels))
	}
}

package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"sync"
	"syscall"
	"time"
	_ "time/tzdata"

	"github.com/nosignal0k/nosignal-token-port/extensions/archiver"
	"github.com/nosignal0k/nosignal-token-port/internal/accounting"
	"github.com/nosignal0k/nosignal-token-port/internal/admin"
	"github.com/nosignal0k/nosignal-token-port/internal/admin/webui"
	"github.com/nosignal0k/nosignal-token-port/internal/alerting"
	"github.com/nosignal0k/nosignal-token-port/internal/config"
	"github.com/nosignal0k/nosignal-token-port/internal/core"
	"github.com/nosignal0k/nosignal-token-port/internal/logging"
	"github.com/nosignal0k/nosignal-token-port/internal/resilience"
	"github.com/nosignal0k/nosignal-token-port/internal/security"
	"github.com/nosignal0k/nosignal-token-port/internal/store"
	"github.com/nosignal0k/nosignal-token-port/pkg/spi"
)

// Version is overridden at build time via -ldflags "-X main.Version=...".
var Version = "0.3.0-phase3"

func main() {
	args := os.Args[1:]
	if len(args) > 0 {
		switch args[0] {
		case "keygen":
			runKeygen()
			return
		case "version", "--version", "-v":
			fmt.Printf("nosignal-token-port %s\n", Version)
			return
		case "serve":
			args = args[1:]
		case "help", "--help", "-h":
			printUsage()
			return
		}
	}

	if err := runServe(args); err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		os.Exit(1)
	}
}

func printUsage() {
	fmt.Println("Usage:")
	fmt.Println("  nosignal-token-port serve --config ./data/config.yaml   Start data (:8080) and admin (:8081) servers")
	fmt.Println("  nosignal-token-port keygen                              Generate a compliant sk-ns-<random>_<crc32> Access Key")
	fmt.Println("  nosignal-token-port version                             Print version")
}

func runKeygen() {
	key, err := security.GenerateAccessKey()
	if err != nil {
		fmt.Fprintf(os.Stderr, "keygen failed: %v\n", err)
		os.Exit(1)
	}
	fmt.Println(key)
}

func runServe(args []string) error {
	fs := flag.NewFlagSet("serve", flag.ContinueOnError)
	cfgPath := fs.String("config", "./data/config.yaml", "path to config.yaml")
	if err := fs.Parse(args); err != nil {
		return err
	}

	cfg, err := config.LoadFile(*cfgPath)
	if err != nil {
		return fmt.Errorf("load config: %w", err)
	}

	var (
		logOut io.Writer = os.Stdout
		rotLog *logging.RotatingWriter
	)
	if strings.TrimSpace(cfg.Server.LogDir) != "" {
		rw, rerr := logging.NewRotatingWriter(cfg.Server.LogDir, cfg.Location, logging.DefaultMaxFileBytes)
		if rerr != nil {
			return fmt.Errorf("init rotating operational log: %w", rerr)
		}
		rotLog = rw
		defer func() { _ = rotLog.Close() }()
		logOut = io.MultiWriter(os.Stdout, rotLog)
	}

	logger := newLogger(cfg.Server.LogLevel, cfg.Server.LogFormat, logOut)
	slog.SetDefault(logger)

	masterKeys, err := cfg.ResolveMasterKeys()
	if err != nil {
		return err
	}
	adminToken, err := cfg.ResolveAdminToken()
	if err != nil {
		return err
	}

	st, err := store.OpenSQLite(cfg.Server.DBPath)
	if err != nil {
		return fmt.Errorf("open sqlite store: %w", err)
	}
	defer func() {
		if cerr := st.Close(); cerr != nil {
			logger.Error("close sqlite store failed", "err", cerr)
		}
	}()

	seeded, err := st.SeedIfEmpty(context.Background(), cfg, masterKeys)
	if err != nil {
		return fmt.Errorf("cold-start seed sqlite: %w", err)
	}
	if seeded {
		logger.Info("seeded empty sqlite database from config.yaml")
	}

	snaps := core.NewSnapshotManager()
	if _, err := snaps.BuildAndStoreFromStore(context.Background(), cfg, masterKeys, st); err != nil {
		return fmt.Errorf("build initial runtime snapshot from sqlite: %w", err)
	}

	getSSRF := func() security.SSRFConfig {
		cur := snaps.Load()
		if cur != nil && cur.Config != nil {
			return security.SSRFConfig{
				AllowPrivateUpstreams: cur.Config.Security.AllowPrivateUpstreams,
				AllowedPrivateCIDRs:   cur.Config.Security.AllowedPrivateCIDRs,
			}
		}
		return security.SSRFConfig{}
	}

	alertDisp := alerting.NewDispatcher(alerting.Options{
		Store:  st,
		Keys:   masterKeys,
		Logger: logger,
	})

	reg := core.NewRegistry()
	ext := RegisterBuiltinExtensions(reg, st, cfg.Location, logger, alertDisp, getSSRF)
	sqliteSink := ext.SQLiteSink

	if err := alertDisp.ReloadChannels(context.Background()); err != nil {
		logger.Warn("failed to load initial alert channels", "err", err)
	}

	bus := accounting.NewBus(accounting.DefaultBusBuffer, reg.UsageSinks(), logger)
	budget := accounting.NewBudgetTracker(cfg.Location, logger)
	budget.SetAlertEmitter(alertDisp)
	if err := budget.Hydrate(context.Background(), st); err != nil {
		return fmt.Errorf("hydrate budget tracker: %w", err)
	}

	arch := archiver.New(archiver.Options{
		Store:    st,
		Keys:     masterKeys,
		Location: cfg.Location,
		Logger:   logger,
		LogDir:   cfg.Server.LogDir,
		ActiveLogPath: func() string {
			if rotLog != nil {
				return rotLog.ActiveFilePath()
			}
			return ""
		},
		OnFailure: func(_ context.Context, run store.ArchiveRunRecord, cause error) {
			errMsg := run.ErrorMessage
			if errMsg == "" && cause != nil {
				errMsg = security.RedactSecrets(cause.Error())
			}
			alertDisp.Emit(spi.AlertEvent{
				Type:     spi.AlertArchiveFailed,
				Severity: spi.AlertSeverityCritical,
				DedupKey: fmt.Sprintf("archive_failed:%s:%s", run.Scope, run.TargetDay),
				Title:    "Cold Archive Failed",
				Message:  fmt.Sprintf("Cold archive (%s -> %s, day=%s) failed: %s", run.Scope, run.TargetType, run.TargetDay, errMsg),
				Metadata: map[string]any{
					"scope":       run.Scope,
					"target_type": run.TargetType,
					"target_day":  run.TargetDay,
					"trigger":     run.TriggerMode,
					"error":       errMsg,
				},
			})
		},
		HTTPClientFactory: func() *http.Client {
			cur := snaps.Load()
			dialSec := 10
			if cur != nil && cur.Config != nil && cur.Config.Timeouts.UpstreamDialSec > 0 {
				dialSec = cur.Config.Timeouts.UpstreamDialSec
			}
			dialer, derr := security.NewSafeDialer(getSSRF(), time.Duration(dialSec)*time.Second)
			if derr != nil {
				dialer = security.NewProxyDialer(time.Duration(dialSec) * time.Second)
			}
			return &http.Client{
				Timeout: 5 * time.Minute,
				Transport: &http.Transport{
					DialContext:           dialer.DialContext,
					ResponseHeaderTimeout: 60 * time.Second,
					IdleConnTimeout:       60 * time.Second,
				},
				CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
					return http.ErrUseLastResponse
				},
			}
		},
	})

	tracker := resilience.NewTracker(resilience.Config{
		ChannelBreakerThreshold: cfg.Resilience.ChannelBreakerThreshold,
		ChannelBreakerOpen:      time.Duration(cfg.Resilience.ChannelBreakerOpenSec) * time.Second,
		DefaultCooldown:         time.Duration(cfg.Resilience.DefaultCooldownSec) * time.Second,
	})
	credGuard := resilience.NewConcurrencyGuard()
	keyGuard := resilience.NewConcurrencyGuard()
	authLimiter := security.NewAuthFailLimiter(
		cfg.Security.AuthFailBanThreshold,
		time.Duration(cfg.Security.AuthFailBanSeconds)*time.Second,
	)

	var reloadMu sync.Mutex
	applyReload := func(ctx context.Context, newCfg *config.Config) (int64, error) {
		reloadMu.Lock()
		defer reloadMu.Unlock()

		newMK, err := newCfg.ResolveMasterKeys()
		if err != nil {
			return 0, err
		}
		snap, err := snaps.BuildAndStoreFromStore(ctx, newCfg, newMK, st)
		if err != nil {
			return 0, fmt.Errorf("build reloaded snapshot from sqlite: %w", err)
		}
		tracker.UpdateConfig(resilience.Config{
			ChannelBreakerThreshold: newCfg.Resilience.ChannelBreakerThreshold,
			ChannelBreakerOpen:      time.Duration(newCfg.Resilience.ChannelBreakerOpenSec) * time.Second,
			DefaultCooldown:         time.Duration(newCfg.Resilience.DefaultCooldownSec) * time.Second,
		})
		sqliteSink.SetLocation(newCfg.Location)
		budget.SetLocation(newCfg.Location)
		arch.SetLocation(newCfg.Location)
		ext.TelegramAlert.SetLocation(newCfg.Location)
		ext.GenericAlert.SetLocation(newCfg.Location)
		return snap.Version, nil
	}

	pipeline := core.NewPipeline(core.PipelineDeps{
		Registry:    reg,
		Snapshots:   snaps,
		Tracker:     tracker,
		CredGuard:   credGuard,
		KeyGuard:    keyGuard,
		AuthLimiter: authLimiter,
		Budget:      budget,
		Bus:         bus,
		Alerts:      alertDisp,
		Store:       st,
		Logger:      logger,
	})

	startedAt := time.Now().UTC()
	dataSrv := core.NewDataServer(cfg, pipeline)
	adminSrv := admin.NewServer(admin.ServerDeps{
		ListenAddr: cfg.Server.AdminListen,
		AdminToken: adminToken,
		Version:    Version,
		StartedAt:  startedAt,
		Snapshots:  snaps,
		Tracker:    tracker,
		CredGuard:  credGuard,
		KeyGuard:   keyGuard,
		Budget:     budget,
		DebugTap:   ext.DebugTap,
		Archiver:   arch,
		Alerts:     alertDisp,
		Store:      st,
		UIHandler:  webui.NewHandler(),
		OnReload: func(ctx context.Context) (int64, error) {
			newCfg, err := config.LoadFile(*cfgPath)
			if err != nil {
				return 0, err
			}
			return applyReload(ctx, newCfg)
		},
	})

	watcher, err := config.NewWatcher(*cfgPath, func(newCfg *config.Config) error {
		_, err := applyReload(context.Background(), newCfg)
		return err
	}, logger)
	if err != nil {
		return fmt.Errorf("create config watcher: %w", err)
	}

	rootCtx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	watcher.Start(rootCtx)
	alertDisp.Start(rootCtx)
	arch.Start(rootCtx)

	errCh := make(chan error, 2)
	go func() {
		logger.Info("starting data plane server", "listen", cfg.Server.DataListen, "version", Version)
		if err := dataSrv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			errCh <- fmt.Errorf("data server: %w", err)
		}
	}()
	go func() {
		logger.Info("starting admin plane server", "listen", cfg.Server.AdminListen)
		if err := adminSrv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			errCh <- fmt.Errorf("admin server: %w", err)
		}
	}()

	var runErr error
	select {
	case <-rootCtx.Done():
		logger.Info("shutdown signal received; draining connections and flushing accounting bus")
	case err := <-errCh:
		runErr = err
		logger.Error("server exited unexpectedly", "err", err)
	}

	// Graceful shutdown: stop watcher -> stop HTTP servers -> flush accounting bus -> close store (deferred).
	_ = watcher.Close()

	shutCtx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	if err := dataSrv.Shutdown(shutCtx); err != nil {
		logger.Error("data server shutdown error", "err", err)
	}
	if err := adminSrv.Shutdown(shutCtx); err != nil {
		logger.Error("admin server shutdown error", "err", err)
	}
	if err := bus.Close(shutCtx); err != nil {
		logger.Error("accounting bus flush error", "err", err)
	}
	if err := arch.Close(shutCtx); err != nil {
		logger.Error("archiver shutdown error", "err", err)
	}
	if err := alertDisp.Close(shutCtx); err != nil {
		logger.Error("alert dispatcher shutdown error", "err", err)
	}
	return runErr
}

func newLogger(levelStr, formatStr string, out io.Writer) *slog.Logger {
	if out == nil {
		out = os.Stdout
	}
	var lvl slog.Level
	switch strings.ToLower(strings.TrimSpace(levelStr)) {
	case "debug":
		lvl = slog.LevelDebug
	case "warn", "warning":
		lvl = slog.LevelWarn
	case "error":
		lvl = slog.LevelError
	default:
		lvl = slog.LevelInfo
	}
	opts := &slog.HandlerOptions{Level: lvl}
	if strings.EqualFold(strings.TrimSpace(formatStr), "text") {
		return slog.New(slog.NewTextHandler(out, opts))
	}
	return slog.New(slog.NewJSONHandler(out, opts))
}

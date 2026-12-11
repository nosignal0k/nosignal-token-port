package config

import (
	"context"
	"log/slog"
	"path/filepath"
	"sync"
	"time"

	"github.com/fsnotify/fsnotify"
)

// ReloadFunc is invoked whenever config.yaml changes and passes validation.
type ReloadFunc func(cfg *Config) error

// Watcher watches the parent directory of config.yaml so atomic editor saves (rename)
// trigger debounced hot reloads safely.
type Watcher struct {
	configPath string
	debounce   time.Duration
	onReload   ReloadFunc
	logger     *slog.Logger

	watcher *fsnotify.Watcher
	stopCh  chan struct{}
	once    sync.Once
	wg      sync.WaitGroup
}

// NewWatcher creates a debounced fsnotify config watcher.
func NewWatcher(configPath string, onReload ReloadFunc, logger *slog.Logger) (*Watcher, error) {
	absPath, err := filepath.Abs(configPath)
	if err != nil {
		return nil, err
	}
	fw, err := fsnotify.NewWatcher()
	if err != nil {
		return nil, err
	}
	dir := filepath.Dir(absPath)
	if err := fw.Add(dir); err != nil {
		fw.Close()
		return nil, err
	}
	if logger == nil {
		logger = slog.Default()
	}
	return &Watcher{
		configPath: filepath.Clean(absPath),
		debounce:   200 * time.Millisecond,
		onReload:   onReload,
		logger:     logger,
		watcher:    fw,
		stopCh:     make(chan struct{}),
	}, nil
}

// Start begins watching config changes in the background until ctx is cancelled or Close is called.
func (w *Watcher) Start(ctx context.Context) {
	w.wg.Add(1)
	go func() {
		defer w.wg.Done()
		var timer *time.Timer
		var timerCh <-chan time.Time

		trigger := func() {
			if timer == nil {
				timer = time.NewTimer(w.debounce)
				timerCh = timer.C
				return
			}
			if !timer.Stop() {
				select {
				case <-timer.C:
				default:
				}
			}
			timer.Reset(w.debounce)
		}

		for {
			select {
			case <-ctx.Done():
				if timer != nil {
					timer.Stop()
				}
				return
			case <-w.stopCh:
				if timer != nil {
					timer.Stop()
				}
				return
			case ev, ok := <-w.watcher.Events:
				if !ok {
					return
				}
				if filepath.Clean(ev.Name) != w.configPath {
					continue
				}
				if ev.Has(fsnotify.Write) || ev.Has(fsnotify.Create) || ev.Has(fsnotify.Rename) {
					trigger()
				}
			case err, ok := <-w.watcher.Errors:
				if !ok {
					return
				}
				w.logger.Error("config watcher error", "err", err)
			case <-timerCh:
				timerCh = nil
				timer = nil
				cfg, err := LoadFile(w.configPath)
				if err != nil {
					w.logger.Error("config hot-reload validation failed; retaining previous snapshot", "path", w.configPath, "err", err)
					continue
				}
				if err := w.onReload(cfg); err != nil {
					w.logger.Error("config hot-reload apply failed; retaining previous snapshot", "path", w.configPath, "err", err)
					continue
				}
				w.logger.Info("config hot-reload applied", "path", w.configPath)
			}
		}
	}()
}

// Close stops the watcher and waits for its goroutine to exit.
func (w *Watcher) Close() error {
	var err error
	w.once.Do(func() {
		close(w.stopCh)
		err = w.watcher.Close()
		w.wg.Wait()
	})
	return err
}

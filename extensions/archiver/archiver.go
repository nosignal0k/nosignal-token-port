package archiver

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/klauspost/compress/zstd"
	"github.com/nosignal0k/nosignal-token-port/internal/security"
	"github.com/nosignal0k/nosignal-token-port/internal/store"
)

const (
	DefaultBatchSize  = 2000
	DefaultBatchSleep = 50 * time.Millisecond
)

var (
	// ErrArchiveAlreadyRunning is returned when a manual or scheduled archive overlaps an active run.
	ErrArchiveAlreadyRunning = errors.New("cold archive job is already running")

	reAppLogFile = regexp.MustCompile(`^app-(\d{4}-\d{2}-\d{2})(?:\.\d+)?\.log$`)
)

// Options wires dependencies for the Zstd cold archiver extension.
type Options struct {
	Store             store.Store
	Keys              *security.MasterKeys
	Location          *time.Location
	Logger            *slog.Logger
	LogDir            string
	ActiveLogPath     func() string
	HTTPClientFactory func() *http.Client
	OnFailure         func(ctx context.Context, run store.ArchiveRunRecord, err error)
	BatchSize         int
	BatchSleep        time.Duration
}

// RunSummary summarizes a single RunNow invocation across eligible days and app logs.
type RunSummary struct {
	TriggerMode     string                   `json:"trigger_mode"`
	TargetType      string                   `json:"target_type"`
	Status          string                   `json:"status"`
	RowsArchived    int64                    `json:"rows_archived"`
	RowsDeleted     int64                    `json:"rows_deleted"`
	FilesArchived   int64                    `json:"files_archived"`
	RawBytes        int64                    `json:"raw_bytes"`
	CompressedBytes int64                    `json:"compressed_bytes"`
	DurationMs      int64                    `json:"duration_ms"`
	ErrorMessage    string                   `json:"error_message,omitempty"`
	Runs            []store.ArchiveRunRecord `json:"runs"`
}

// Archiver implements Archive-Before-Purge Zstd cold archiving for usage_logs and optional app logs.
type Archiver struct {
	store             store.Store
	keys              *security.MasterKeys
	logger            *slog.Logger
	logDir            string
	activeLogPathFn   func() string
	httpClientFactory func() *http.Client
	onFailure         func(ctx context.Context, run store.ArchiveRunRecord, err error)
	batchSize         int
	batchSleep        time.Duration

	mu       sync.RWMutex
	loc      *time.Location
	nowFn    func() time.Time
	running  atomic.Bool
	notifyCh chan struct{}
	stopCh   chan struct{}
	doneCh   chan struct{}
	started  atomic.Bool
}

// New constructs a cold Archiver extension instance.
func New(opts Options) *Archiver {
	loc := opts.Location
	if loc == nil {
		loc = time.UTC
	}
	logger := opts.Logger
	if logger == nil {
		logger = slog.Default()
	}
	batchSize := opts.BatchSize
	if batchSize <= 0 {
		batchSize = DefaultBatchSize
	}
	batchSleep := opts.BatchSleep
	if batchSleep < 0 {
		batchSleep = 0
	}
	if batchSleep == 0 && opts.BatchSize == 0 {
		batchSleep = DefaultBatchSleep
	}
	return &Archiver{
		store:             opts.Store,
		keys:              opts.Keys,
		logger:            logger,
		logDir:            strings.TrimSpace(opts.LogDir),
		activeLogPathFn:   opts.ActiveLogPath,
		httpClientFactory: opts.HTTPClientFactory,
		onFailure:         opts.OnFailure,
		batchSize:         batchSize,
		batchSleep:        batchSleep,
		loc:               loc,
		nowFn:             time.Now,
		notifyCh:          make(chan struct{}, 1),
		stopCh:            make(chan struct{}),
		doneCh:            make(chan struct{}),
	}
}

// SetLocation updates the natural-day timezone (called on config hot reload).
func (a *Archiver) SetLocation(loc *time.Location) {
	if loc == nil {
		return
	}
	a.mu.Lock()
	a.loc = loc
	a.mu.Unlock()
	a.NotifyConfigChanged()
}

// SetOnFailure registers or updates the failure callback (wired to the AlertDispatcher).
func (a *Archiver) SetOnFailure(fn func(ctx context.Context, run store.ArchiveRunRecord, err error)) {
	a.mu.Lock()
	a.onFailure = fn
	a.mu.Unlock()
}

// LogDirEnabled reports whether optional rotating operational log files are active.
func (a *Archiver) LogDirEnabled() bool {
	return a.logDir != ""
}

// IsRunning reports whether an archive job is currently executing.
func (a *Archiver) IsRunning() bool {
	return a.running.Load()
}

// NotifyConfigChanged wakes the background scheduler to recompute the next run time.
func (a *Archiver) NotifyConfigChanged() {
	select {
	case a.notifyCh <- struct{}{}:
	default:
	}
}

// Start launches the daily background archive scheduler until ctx is cancelled or Close is called.
func (a *Archiver) Start(ctx context.Context) {
	if !a.started.CompareAndSwap(false, true) {
		return
	}
	go a.schedulerLoop(ctx)
}

// Close stops the scheduler loop and waits for it to exit cleanly.
func (a *Archiver) Close(ctx context.Context) error {
	if !a.started.Load() {
		return nil
	}
	select {
	case <-a.stopCh:
	default:
		close(a.stopCh)
	}
	select {
	case <-a.doneCh:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (a *Archiver) location() *time.Location {
	a.mu.RLock()
	loc := a.loc
	a.mu.RUnlock()
	if loc == nil {
		return time.UTC
	}
	return loc
}

func (a *Archiver) now() time.Time {
	a.mu.RLock()
	fn := a.nowFn
	a.mu.RUnlock()
	if fn == nil {
		return time.Now()
	}
	return fn()
}

// CutoffBound returns the UTC timestamp prefix boundary (YYYY-MM-DDTHH:MM:SS) for rows
// strictly older than retentionDays complete natural days in the configured timezone.
func (a *Archiver) CutoffBound(retentionDays int) string {
	if retentionDays < 1 {
		retentionDays = 30
	}
	cutoffLocal := a.cutoffLocalMidnight(retentionDays)
	return cutoffLocal.UTC().Format("2006-01-02T15:04:05")
}

func (a *Archiver) cutoffLocalMidnight(retentionDays int) time.Time {
	loc := a.location()
	n := a.now().In(loc)
	todayStart := time.Date(n.Year(), n.Month(), n.Day(), 0, 0, 0, 0, loc)
	return todayStart.AddDate(0, 0, -retentionDays)
}

// NextScheduledRun computes the next scheduled execution timestamp if archiving is enabled.
func (a *Archiver) NextScheduledRun(settings *store.ArchiveSettings) *time.Time {
	if settings == nil || !settings.Enabled {
		return nil
	}
	next, err := computeNextSchedule(a.now(), a.location(), settings.ScheduleTime)
	if err != nil {
		return nil
	}
	return &next
}

func computeNextSchedule(now time.Time, loc *time.Location, hhmm string) (time.Time, error) {
	parts := strings.Split(strings.TrimSpace(hhmm), ":")
	if len(parts) != 2 {
		return time.Time{}, fmt.Errorf("invalid schedule_time %q", hhmm)
	}
	h, err1 := strconv.Atoi(parts[0])
	m, err2 := strconv.Atoi(parts[1])
	if err1 != nil || err2 != nil || h < 0 || h > 23 || m < 0 || m > 59 {
		return time.Time{}, fmt.Errorf("invalid schedule_time %q", hhmm)
	}
	localNow := now.In(loc)
	candidate := time.Date(localNow.Year(), localNow.Month(), localNow.Day(), h, m, 0, 0, loc)
	if !candidate.After(localNow) {
		candidate = candidate.AddDate(0, 0, 1)
	}
	return candidate, nil
}

func (a *Archiver) schedulerLoop(ctx context.Context) {
	defer close(a.doneCh)
	for {
		settings, err := a.store.GetArchiveSettings(ctx, a.keys)
		if err != nil {
			a.logger.Warn("archiver failed to load settings; retrying in 1m", "err", err)
			if !a.sleepOrWake(ctx, time.Minute) {
				return
			}
			continue
		}

		if !settings.Enabled {
			// Sleep until config changes or shutdown.
			select {
			case <-ctx.Done():
				return
			case <-a.stopCh:
				return
			case <-a.notifyCh:
				continue
			}
		}

		nextRun, err := computeNextSchedule(a.now(), a.location(), settings.ScheduleTime)
		if err != nil {
			a.logger.Warn("invalid archive schedule_time; retrying in 5m", "schedule_time", settings.ScheduleTime, "err", err)
			if !a.sleepOrWake(ctx, 5*time.Minute) {
				return
			}
			continue
		}

		wait := time.Until(nextRun)
		if wait < time.Second {
			wait = time.Second
		}
		a.logger.Info("cold archive scheduled", "next_run", nextRun.Format(time.RFC3339), "target", settings.TargetType, "retention_days", settings.RetentionDays)

		timer := time.NewTimer(wait)
		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case <-a.stopCh:
			timer.Stop()
			return
		case <-a.notifyCh:
			timer.Stop()
			continue
		case <-timer.C:
			if _, runErr := a.RunNow(ctx, "scheduled"); runErr != nil && !errors.Is(runErr, ErrArchiveAlreadyRunning) {
				a.logger.Error("scheduled cold archive run failed", "err", runErr)
			}
		}
	}
}

func (a *Archiver) sleepOrWake(ctx context.Context, d time.Duration) bool {
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-a.stopCh:
		return false
	case <-a.notifyCh:
		return true
	case <-timer.C:
		return true
	}
}

// TestS3 probes an S3-compatible endpoint with signed HEAD /{bucket}.
func (a *Archiver) TestS3(ctx context.Context, cfg S3Config) (time.Duration, error) {
	start := time.Now()
	target, err := NewS3Target(cfg, a.newHTTPClient())
	if err != nil {
		return time.Since(start), err
	}
	err = target.Probe(ctx)
	return time.Since(start), err
}

func (a *Archiver) newHTTPClient() *http.Client {
	if a.httpClientFactory != nil {
		if c := a.httpClientFactory(); c != nil {
			return c
		}
	}
	return &http.Client{
		Timeout: 5 * time.Minute,
		CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}

func (a *Archiver) buildTarget(settings *store.ArchiveSettingsWithSecret) (Target, error) {
	switch settings.TargetType {
	case "", "local":
		return NewLocalTarget(settings.LocalDir)
	case "s3":
		return NewS3Target(S3Config{
			Endpoint:        settings.S3Endpoint,
			Region:          settings.S3Region,
			Bucket:          settings.S3Bucket,
			Prefix:          settings.S3Prefix,
			AccessKeyID:     settings.S3AccessKeyID,
			SecretAccessKey: settings.S3SecretAccessKey,
			ForcePathStyle:  settings.S3ForcePathStyle,
		}, a.newHTTPClient())
	default:
		return nil, fmt.Errorf("unsupported archive target_type %q", settings.TargetType)
	}
}

// RunNow executes an Archive-Before-Purge pass immediately for all completed days older than retention_days.
func (a *Archiver) RunNow(ctx context.Context, triggerMode string) (*RunSummary, error) {
	if !a.running.CompareAndSwap(false, true) {
		return nil, ErrArchiveAlreadyRunning
	}
	defer a.running.Store(false)

	if triggerMode == "" {
		triggerMode = "manual"
	}
	overallStart := time.Now()
	summary := &RunSummary{
		TriggerMode: triggerMode,
		Status:      "noop",
		Runs:        make([]store.ArchiveRunRecord, 0),
	}

	settings, err := a.store.GetArchiveSettings(ctx, a.keys)
	if err != nil {
		return nil, fmt.Errorf("load archive settings: %w", err)
	}
	summary.TargetType = settings.TargetType

	target, err := a.buildTarget(settings)
	if err != nil {
		failedRun := a.recordImmediateFailure(ctx, triggerMode, "all", settings.TargetType, "", overallStart, err)
		summary.Status = "failed"
		summary.ErrorMessage = failedRun.ErrorMessage
		summary.Runs = append(summary.Runs, failedRun)
		summary.DurationMs = time.Since(overallStart).Milliseconds()
		return summary, err
	}

	loc := a.location()
	cutoffLocal := a.cutoffLocalMidnight(settings.RetentionDays)
	cutoffBound := cutoffLocal.UTC().Format("2006-01-02T15:04:05")

	var (
		anyDeleted bool
		anySuccess bool
		firstErr   error
	)

	// 1. Archive eligible completed natural days of usage_logs.
	oldestStr, err := a.store.GetOldestUsageLogCreatedAt(ctx, cutoffBound)
	if err != nil {
		failedRun := a.recordImmediateFailure(ctx, triggerMode, "usage_logs", target.Type(), "", overallStart, err)
		summary.Status = "failed"
		summary.ErrorMessage = failedRun.ErrorMessage
		summary.Runs = append(summary.Runs, failedRun)
		summary.DurationMs = time.Since(overallStart).Milliseconds()
		return summary, err
	}

	if oldestStr != "" {
		oldestTime, perr := parseUsageTimestamp(oldestStr)
		if perr != nil {
			failedRun := a.recordImmediateFailure(ctx, triggerMode, "usage_logs", target.Type(), "", overallStart, perr)
			summary.Status = "failed"
			summary.ErrorMessage = failedRun.ErrorMessage
			summary.Runs = append(summary.Runs, failedRun)
			summary.DurationMs = time.Since(overallStart).Milliseconds()
			return summary, perr
		}

		oldestLocal := oldestTime.In(loc)
		dayCursor := time.Date(oldestLocal.Year(), oldestLocal.Month(), oldestLocal.Day(), 0, 0, 0, 0, loc)
		for dayCursor.Before(cutoffLocal) {
			if ctx.Err() != nil {
				firstErr = ctx.Err()
				break
			}
			nextDay := dayCursor.AddDate(0, 0, 1)
			runRec, archived, dayErr := a.archiveUsageDay(ctx, triggerMode, target, dayCursor, nextDay)
			if runRec != nil {
				summary.Runs = append(summary.Runs, *runRec)
				summary.RowsArchived += runRec.RowsArchived
				summary.RowsDeleted += runRec.RowsDeleted
				summary.FilesArchived += runRec.FilesArchived
				summary.RawBytes += runRec.RawBytes
				summary.CompressedBytes += runRec.CompressedBytes
			}
			if dayErr != nil {
				if firstErr == nil {
					firstErr = dayErr
				}
			} else if archived {
				anySuccess = true
				anyDeleted = true
			}
			dayCursor = nextDay
		}
	}

	// Incremental vacuum & passive WAL checkpoint after purging hot usage_logs rows.
	if anyDeleted {
		if vacErr := a.store.IncrementalVacuumAndCheckpoint(ctx, a.batchSize); vacErr != nil {
			a.logger.Warn("incremental_vacuum after archive purge failed", "err", vacErr)
		}
	}

	// 2. Optional operational log file archiving (only when server.log_dir is configured & enabled).
	if a.logDir != "" && settings.ArchiveLogsEnabled && ctx.Err() == nil {
		logRuns, logArchived, logErr := a.archiveOldAppLogs(ctx, triggerMode, target, cutoffLocal)
		for _, r := range logRuns {
			summary.Runs = append(summary.Runs, r)
			summary.FilesArchived += r.FilesArchived
			summary.RawBytes += r.RawBytes
			summary.CompressedBytes += r.CompressedBytes
		}
		if logArchived {
			anySuccess = true
		}
		if logErr != nil && firstErr == nil {
			firstErr = logErr
		}
	}

	summary.DurationMs = time.Since(overallStart).Milliseconds()
	switch {
	case firstErr != nil && anySuccess:
		summary.Status = "partial"
		summary.ErrorMessage = security.RedactSecrets(firstErr.Error())
	case firstErr != nil:
		summary.Status = "failed"
		summary.ErrorMessage = security.RedactSecrets(firstErr.Error())
	case anySuccess:
		summary.Status = "completed"
	default:
		summary.Status = "noop"
		// Record an explicit noop audit entry for manual runs so operators see feedback in UI.
		if triggerMode == "manual" {
			nowStr := time.Now().UTC().Format(time.RFC3339)
			noopRun := store.ArchiveRunRecord{
				TriggerMode: triggerMode,
				Scope:       "all",
				TargetType:  target.Type(),
				Status:      "noop",
				TargetDay:   cutoffLocal.AddDate(0, 0, -1).Format("2006-01-02"),
				StartedAt:   overallStart.UTC().Format(time.RFC3339),
				FinishedAt:  nowStr,
				DurationMs:  summary.DurationMs,
			}
			if id, cerr := a.store.CreateArchiveRun(ctx, noopRun); cerr == nil {
				noopRun.ID = id
				summary.Runs = append(summary.Runs, noopRun)
			}
		}
	}

	return summary, firstErr
}

func (a *Archiver) archiveUsageDay(
	ctx context.Context,
	triggerMode string,
	target Target,
	dayStartLocal time.Time,
	dayEndLocal time.Time,
) (*store.ArchiveRunRecord, bool, error) {
	dayStr := dayStartLocal.Format("2006-01-02")
	monthStr := dayStartLocal.Format("2006-01")
	startBound := dayStartLocal.UTC().Format("2006-01-02T15:04:05")
	endBound := dayEndLocal.UTC().Format("2006-01-02T15:04:05")

	// Peek first batch before creating a run record so empty days are skipped cleanly.
	firstBatch, err := a.store.FetchUsageLogsForArchiveBatch(ctx, 0, startBound, endBound, a.batchSize)
	if err != nil {
		rec := a.recordImmediateFailure(ctx, triggerMode, "usage_logs", target.Type(), dayStr, time.Now(), err)
		return &rec, false, err
	}
	if len(firstBatch) == 0 {
		return nil, false, nil
	}

	dayTimer := time.Now()
	run := store.ArchiveRunRecord{
		TriggerMode: triggerMode,
		Scope:       "usage_logs",
		TargetType:  target.Type(),
		Status:      "running",
		TargetDay:   dayStr,
		StartedAt:   dayTimer.UTC().Format(time.RFC3339),
	}
	runID, err := a.store.CreateArchiveRun(ctx, run)
	if err != nil {
		return nil, false, fmt.Errorf("create archive_run for %s: %w", dayStr, err)
	}
	run.ID = runID

	failRun := func(cause error) (*store.ArchiveRunRecord, bool, error) {
		run.Status = "failed"
		run.ErrorMessage = security.RedactSecrets(cause.Error())
		run.FinishedAt = time.Now().UTC().Format(time.RFC3339)
		run.DurationMs = time.Since(dayTimer).Milliseconds()
		_ = a.store.UpdateArchiveRun(ctx, run)
		a.notifyFailure(ctx, run, cause)
		return &run, false, cause
	}

	// Stream all rows for this natural day into a temporary Zstd-compressed JSONL file.
	tmpFile, err := os.CreateTemp("", fmt.Sprintf("ns-usage-%s-*.jsonl.zst.tmp", dayStr))
	if err != nil {
		return failRun(fmt.Errorf("create temp archive file: %w", err))
	}
	tmpPath := tmpFile.Name()
	defer os.Remove(tmpPath)

	hasher := sha256.New()
	cw := &countingWriter{w: io.MultiWriter(tmpFile, hasher)}
	zw, err := zstd.NewWriter(cw, zstd.WithEncoderLevel(zstd.SpeedDefault))
	if err != nil {
		_ = tmpFile.Close()
		return failRun(fmt.Errorf("init zstd writer: %w", err))
	}

	var (
		totalRows int64
		rawBytes  int64
		maxID     int64
		batch     = firstBatch
	)
	for len(batch) > 0 {
		for _, row := range batch {
			line, merr := json.Marshal(row)
			if merr != nil {
				_ = zw.Close()
				_ = tmpFile.Close()
				return failRun(fmt.Errorf("marshal usage_log id=%d: %w", row.ID, merr))
			}
			line = append(line, '\n')
			if _, werr := zw.Write(line); werr != nil {
				_ = zw.Close()
				_ = tmpFile.Close()
				return failRun(fmt.Errorf("write zstd usage_log: %w", werr))
			}
			rawBytes += int64(len(line))
			totalRows++
			if row.ID > maxID {
				maxID = row.ID
			}
		}

		if len(batch) < a.batchSize {
			break
		}
		batch, err = a.store.FetchUsageLogsForArchiveBatch(ctx, maxID, startBound, endBound, a.batchSize)
		if err != nil {
			_ = zw.Close()
			_ = tmpFile.Close()
			return failRun(fmt.Errorf("fetch usage_logs page after id=%d: %w", maxID, err))
		}
	}

	if err := zw.Close(); err != nil {
		_ = tmpFile.Close()
		return failRun(fmt.Errorf("finalize zstd stream: %w", err))
	}
	if err := tmpFile.Close(); err != nil {
		return failRun(fmt.Errorf("close temp archive file: %w", err))
	}

	compressedBytes := cw.n
	shaHex := hex.EncodeToString(hasher.Sum(nil))
	relPath := fmt.Sprintf("usage/%s/usage_logs_%s.jsonl.zst", monthStr, dayStr)

	// Archive-Before-Purge: write & verify artifact before deleting a single row!
	artifactPath, err := target.PutAndVerify(ctx, relPath, tmpPath, compressedBytes, shaHex, "application/zstd")
	if err != nil {
		return failRun(fmt.Errorf("archive target write/verify failed: %w", err))
	}

	run.RowsArchived = totalRows
	run.FilesArchived = 1
	run.RawBytes = rawBytes
	run.CompressedBytes = compressedBytes
	run.SHA256 = shaHex
	run.ArtifactPath = artifactPath

	// Verification succeeded -> micro-batch purge hot rows with inter-batch sleep to avoid write lock contention.
	var totalDeleted int64
	for {
		deleted, derr := a.store.DeleteUsageLogsBatch(ctx, maxID, startBound, endBound, a.batchSize)
		if derr != nil {
			run.RowsDeleted = totalDeleted
			return failRun(fmt.Errorf("micro-batch purge usage_logs: %w", derr))
		}
		totalDeleted += deleted
		if deleted < int64(a.batchSize) {
			break
		}
		if a.batchSleep > 0 {
			select {
			case <-ctx.Done():
				run.RowsDeleted = totalDeleted
				return failRun(ctx.Err())
			case <-time.After(a.batchSleep):
			}
		}
	}

	run.RowsDeleted = totalDeleted
	run.Status = "completed"
	run.FinishedAt = time.Now().UTC().Format(time.RFC3339)
	run.DurationMs = time.Since(dayTimer).Milliseconds()
	if err := a.store.UpdateArchiveRun(ctx, run); err != nil {
		a.logger.Warn("failed to update completed archive_run", "id", run.ID, "err", err)
	}

	a.logger.Info("archived usage_logs day",
		"day", dayStr, "rows", totalRows, "deleted", totalDeleted,
		"raw_bytes", rawBytes, "compressed_bytes", compressedBytes,
		"sha256", shaHex[:12], "artifact", artifactPath)
	return &run, true, nil
}

func (a *Archiver) archiveOldAppLogs(
	ctx context.Context,
	triggerMode string,
	target Target,
	cutoffLocal time.Time,
) ([]store.ArchiveRunRecord, bool, error) {
	entries, err := os.ReadDir(a.logDir)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, false, nil
		}
		rec := a.recordImmediateFailure(ctx, triggerMode, "app_logs", target.Type(), "", time.Now(), err)
		return []store.ArchiveRunRecord{rec}, false, err
	}

	var activePath string
	if a.activeLogPathFn != nil {
		activePath = filepath.Clean(a.activeLogPathFn())
	}

	type candidateFile struct {
		name  string
		path  string
		day   string
		month string
	}
	var candidates []candidateFile
	loc := a.location()
	for _, entry := range entries {
		if entry.IsDir() {
			continue
		}
		m := reAppLogFile.FindStringSubmatch(entry.Name())
		if len(m) != 2 {
			continue
		}
		fileDay, perr := time.ParseInLocation("2006-01-02", m[1], loc)
		if perr != nil || !fileDay.Before(cutoffLocal) {
			continue
		}
		fullPath := filepath.Clean(filepath.Join(a.logDir, entry.Name()))
		if activePath != "" && fullPath == activePath {
			continue
		}
		candidates = append(candidates, candidateFile{
			name:  entry.Name(),
			path:  fullPath,
			day:   m[1],
			month: fileDay.Format("2006-01"),
		})
	}
	sort.Slice(candidates, func(i, j int) bool { return candidates[i].name < candidates[j].name })

	var (
		runs        []store.ArchiveRunRecord
		anyArchived bool
		firstErr    error
	)
	for _, c := range candidates {
		if ctx.Err() != nil {
			firstErr = ctx.Err()
			break
		}
		t0 := time.Now()
		run := store.ArchiveRunRecord{
			TriggerMode: triggerMode,
			Scope:       "app_logs",
			TargetType:  target.Type(),
			Status:      "running",
			TargetDay:   c.day,
			StartedAt:   t0.UTC().Format(time.RFC3339),
		}
		id, cerr := a.store.CreateArchiveRun(ctx, run)
		if cerr != nil {
			if firstErr == nil {
				firstErr = cerr
			}
			continue
		}
		run.ID = id

		rawBytes, compBytes, shaHex, tmpPath, compErr := compressFileZstd(c.path)
		if compErr != nil {
			run.Status = "failed"
			run.ErrorMessage = security.RedactSecrets(compErr.Error())
			run.FinishedAt = time.Now().UTC().Format(time.RFC3339)
			run.DurationMs = time.Since(t0).Milliseconds()
			_ = a.store.UpdateArchiveRun(ctx, run)
			a.notifyFailure(ctx, run, compErr)
			runs = append(runs, run)
			if firstErr == nil {
				firstErr = compErr
			}
			continue
		}

		relPath := fmt.Sprintf("logs/%s/%s.zst", c.month, c.name)
		artifactPath, putErr := target.PutAndVerify(ctx, relPath, tmpPath, compBytes, shaHex, "application/zstd")
		_ = os.Remove(tmpPath)
		if putErr != nil {
			run.Status = "failed"
			run.ErrorMessage = security.RedactSecrets(putErr.Error())
			run.FinishedAt = time.Now().UTC().Format(time.RFC3339)
			run.DurationMs = time.Since(t0).Milliseconds()
			_ = a.store.UpdateArchiveRun(ctx, run)
			a.notifyFailure(ctx, run, putErr)
			runs = append(runs, run)
			if firstErr == nil {
				firstErr = putErr
			}
			continue
		}

		// Verified in cold storage -> remove original plaintext log file.
		if remErr := os.Remove(c.path); remErr != nil && !os.IsNotExist(remErr) {
			run.Status = "failed"
			run.ErrorMessage = security.RedactSecrets(remErr.Error())
			run.FinishedAt = time.Now().UTC().Format(time.RFC3339)
			run.DurationMs = time.Since(t0).Milliseconds()
			_ = a.store.UpdateArchiveRun(ctx, run)
			a.notifyFailure(ctx, run, remErr)
			runs = append(runs, run)
			if firstErr == nil {
				firstErr = remErr
			}
			continue
		}

		run.Status = "completed"
		run.FilesArchived = 1
		run.RawBytes = rawBytes
		run.CompressedBytes = compBytes
		run.SHA256 = shaHex
		run.ArtifactPath = artifactPath
		run.FinishedAt = time.Now().UTC().Format(time.RFC3339)
		run.DurationMs = time.Since(t0).Milliseconds()
		_ = a.store.UpdateArchiveRun(ctx, run)
		runs = append(runs, run)
		anyArchived = true
	}

	return runs, anyArchived, firstErr
}

func compressFileZstd(srcPath string) (rawBytes, compBytes int64, shaHex, tmpPath string, err error) {
	src, err := os.Open(srcPath)
	if err != nil {
		return 0, 0, "", "", fmt.Errorf("open log file %q: %w", srcPath, err)
	}
	defer src.Close()

	tmpFile, err := os.CreateTemp("", "ns-applog-*.log.zst.tmp")
	if err != nil {
		return 0, 0, "", "", fmt.Errorf("create temp log archive: %w", err)
	}
	tmpPath = tmpFile.Name()
	cleanup := func() {
		_ = tmpFile.Close()
		_ = os.Remove(tmpPath)
	}

	hasher := sha256.New()
	cw := &countingWriter{w: io.MultiWriter(tmpFile, hasher)}
	zw, err := zstd.NewWriter(cw, zstd.WithEncoderLevel(zstd.SpeedDefault))
	if err != nil {
		cleanup()
		return 0, 0, "", "", fmt.Errorf("create zstd writer: %w", err)
	}
	br := bufio.NewReaderSize(src, 64*1024)
	rawBytes, err = io.Copy(zw, br)
	if err != nil {
		_ = zw.Close()
		cleanup()
		return 0, 0, "", "", fmt.Errorf("compress log file %q: %w", srcPath, err)
	}
	if err := zw.Close(); err != nil {
		cleanup()
		return 0, 0, "", "", fmt.Errorf("close zstd log stream: %w", err)
	}
	if err := tmpFile.Close(); err != nil {
		_ = os.Remove(tmpPath)
		return 0, 0, "", "", fmt.Errorf("close temp log archive: %w", err)
	}
	return rawBytes, cw.n, hex.EncodeToString(hasher.Sum(nil)), tmpPath, nil
}

func (a *Archiver) recordImmediateFailure(ctx context.Context, triggerMode, scope, targetType, targetDay string, started time.Time, cause error) store.ArchiveRunRecord {
	run := store.ArchiveRunRecord{
		TriggerMode:  triggerMode,
		Scope:        scope,
		TargetType:   targetType,
		Status:       "failed",
		TargetDay:    targetDay,
		ErrorMessage: security.RedactSecrets(cause.Error()),
		StartedAt:    started.UTC().Format(time.RFC3339),
		FinishedAt:   time.Now().UTC().Format(time.RFC3339),
		DurationMs:   time.Since(started).Milliseconds(),
	}
	if id, err := a.store.CreateArchiveRun(ctx, run); err == nil {
		run.ID = id
	}
	a.notifyFailure(ctx, run, cause)
	return run
}

func (a *Archiver) notifyFailure(ctx context.Context, run store.ArchiveRunRecord, err error) {
	a.mu.RLock()
	fn := a.onFailure
	a.mu.RUnlock()
	if fn != nil {
		fn(ctx, run, err)
	}
}

func parseUsageTimestamp(raw string) (time.Time, error) {
	if t, err := time.Parse(time.RFC3339Nano, raw); err == nil {
		return t, nil
	}
	if t, err := time.Parse(time.RFC3339, raw); err == nil {
		return t, nil
	}
	return time.Time{}, fmt.Errorf("parse usage_logs timestamp %q", raw)
}

type countingWriter struct {
	w io.Writer
	n int64
}

func (c *countingWriter) Write(p []byte) (int, error) {
	n, err := c.w.Write(p)
	c.n += int64(n)
	return n, err
}

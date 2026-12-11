package accounting

import (
	"context"
	"log/slog"
	"sync"
	"sync/atomic"
	"time"

	"github.com/nosignal0k/nosignal-token-port/internal/store"
	"github.com/nosignal0k/nosignal-token-port/pkg/spi"
)

const (
	DefaultBatchSize     = 100
	DefaultFlushInterval = 500 * time.Millisecond
)

// SQLiteBatchSink batches UsageRecords and persists them in single SQLite transactions.
type SQLiteBatchSink struct {
	store         store.Store
	batchSize     int
	flushInterval time.Duration
	loc           atomic.Pointer[time.Location]
	logger        *slog.Logger

	inCh      chan spi.UsageRecord
	closeOnce sync.Once
	wg        sync.WaitGroup
}

// NewSQLiteBatchSink creates and starts the built-in SQLite batch flusher UsageSink.
func NewSQLiteBatchSink(st store.Store, loc *time.Location, batchSize int, flushInterval time.Duration, logger *slog.Logger) *SQLiteBatchSink {
	if batchSize <= 0 {
		batchSize = DefaultBatchSize
	}
	if flushInterval <= 0 {
		flushInterval = DefaultFlushInterval
	}
	if loc == nil {
		loc = time.UTC
	}
	if logger == nil {
		logger = slog.Default()
	}
	s := &SQLiteBatchSink{
		store:         st,
		batchSize:     batchSize,
		flushInterval: flushInterval,
		logger:        logger,
		inCh:          make(chan spi.UsageRecord, batchSize*4),
	}
	s.loc.Store(loc)
	s.wg.Add(1)
	go s.run()
	return s
}

func (s *SQLiteBatchSink) Name() string {
	return "sqlite_batch"
}

// SetLocation hot-updates the rollup day timezone.
func (s *SQLiteBatchSink) SetLocation(loc *time.Location) {
	if loc != nil {
		s.loc.Store(loc)
	}
}

func (s *SQLiteBatchSink) Consume(ctx context.Context, rec spi.UsageRecord) error {
	select {
	case s.inCh <- rec:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (s *SQLiteBatchSink) run() {
	defer s.wg.Done()
	ticker := time.NewTicker(s.flushInterval)
	defer ticker.Stop()

	batch := make([]spi.UsageRecord, 0, s.batchSize)
	flush := func() {
		if len(batch) == 0 {
			return
		}
		if err := s.store.WriteUsageBatch(context.Background(), batch, s.loc.Load()); err != nil {
			s.logger.Error("sqlite batch flush failed", "count", len(batch), "err", err)
		}
		batch = batch[:0]
	}

	for {
		select {
		case rec, ok := <-s.inCh:
			if !ok {
				flush()
				return
			}
			batch = append(batch, rec)
			if len(batch) >= s.batchSize {
				flush()
			}
		case <-ticker.C:
			flush()
		}
	}
}

func (s *SQLiteBatchSink) Close(ctx context.Context) error {
	var err error
	s.closeOnce.Do(func() {
		close(s.inCh)
		done := make(chan struct{})
		go func() {
			s.wg.Wait()
			close(done)
		}()
		select {
		case <-done:
		case <-ctx.Done():
			err = ctx.Err()
		}
	})
	return err
}

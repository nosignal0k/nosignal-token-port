package accounting

import (
	"context"
	"log/slog"
	"sync"
	"sync/atomic"

	"github.com/nosignal0k/nosignal-token-port/pkg/spi"
)

const DefaultBusBuffer = 4096

// Bus asynchronously fans out UsageRecords to registered UsageSinks without blocking the data plane.
type Bus struct {
	ch      chan spi.UsageRecord
	sinks   []spi.UsageSink
	logger  *slog.Logger
	dropped atomic.Int64

	closed    atomic.Bool
	closeOnce sync.Once
	wg        sync.WaitGroup
}

// NewBus creates and starts an asynchronous accounting event bus.
func NewBus(bufferSize int, sinks []spi.UsageSink, logger *slog.Logger) *Bus {
	if bufferSize <= 0 {
		bufferSize = DefaultBusBuffer
	}
	if logger == nil {
		logger = slog.Default()
	}
	b := &Bus{
		ch:     make(chan spi.UsageRecord, bufferSize),
		sinks:  append([]spi.UsageSink(nil), sinks...),
		logger: logger,
	}
	b.wg.Add(1)
	go b.loop()
	return b
}

// Emit non-blockingly enqueues a UsageRecord. Returns false if the bus is full or closed.
func (b *Bus) Emit(rec spi.UsageRecord) bool {
	if b.closed.Load() {
		b.dropped.Add(1)
		return false
	}
	select {
	case b.ch <- rec:
		return true
	default:
		n := b.dropped.Add(1)
		if n == 1 || n%100 == 0 {
			b.logger.Warn("accounting bus buffer full; dropping usage record", "dropped_total", n, "request_id", rec.RequestID)
		}
		return false
	}
}

// Dropped returns the count of dropped usage records due to backpressure.
func (b *Bus) Dropped() int64 {
	return b.dropped.Load()
}

func (b *Bus) loop() {
	defer b.wg.Done()
	for rec := range b.ch {
		for _, sink := range b.sinks {
			if err := sink.Consume(context.Background(), rec); err != nil {
				b.logger.Error("usage sink consume failed", "sink", sink.Name(), "request_id", rec.RequestID, "err", err)
			}
		}
	}
}

// Close stops accepting new events, drains all buffered events to sinks, and closes every sink.
func (b *Bus) Close(ctx context.Context) error {
	var firstErr error
	b.closeOnce.Do(func() {
		b.closed.Store(true)
		close(b.ch)

		done := make(chan struct{})
		go func() {
			b.wg.Wait()
			close(done)
		}()

		select {
		case <-done:
		case <-ctx.Done():
			firstErr = ctx.Err()
		}

		for _, sink := range b.sinks {
			if err := sink.Close(ctx); err != nil && firstErr == nil {
				firstErr = err
			}
		}
	})
	return firstErr
}

package alerting

import (
	"context"
	"fmt"
	"log/slog"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/google/uuid"
	"github.com/nosignal0k/nosignal-token-port/internal/security"
	"github.com/nosignal0k/nosignal-token-port/internal/store"
	"github.com/nosignal0k/nosignal-token-port/pkg/spi"
)

const (
	DefaultQueueSize      = 256
	DefaultAttemptTimeout = 10 * time.Second
)

// ChannelSender delivers an AlertEvent to one configured channel type (e.g. "telegram", "webhook").
type ChannelSender interface {
	Type() string
	Send(ctx context.Context, ch store.AlertChannelWithSecret, evt spi.AlertEvent) (httpStatus int, err error)
}

type dedupKey struct {
	channelID string
	key       string
}

type dedupState struct {
	sentAt         time.Time
	loggedSuppress bool
}

// Options configures the asynchronous alert dispatcher.
type Options struct {
	Store          store.Store
	Keys           *security.MasterKeys
	Logger         *slog.Logger
	QueueSize      int
	AttemptTimeout time.Duration
	RetryDelays    []time.Duration
}

// Dispatcher provides non-blocking asynchronous alert fan-out with per-channel cooldown
// deduplication, bounded exponential retries, and delivery audit logging.
type Dispatcher struct {
	store          store.Store
	keys           *security.MasterKeys
	logger         *slog.Logger
	attemptTimeout time.Duration
	retryDelays    []time.Duration
	nowFn          func() time.Time

	ch        chan spi.AlertEvent
	stopCh    chan struct{}
	doneCh    chan struct{}
	started   atomic.Bool
	dropped   atomic.Int64
	mu        sync.RWMutex
	senders   map[string]ChannelSender
	sinks     []spi.AlertSink
	channels  []store.AlertChannelWithSecret
	dedup     map[dedupKey]*dedupState
}

// NewDispatcher creates a new non-blocking AlertDispatcher.
func NewDispatcher(opts Options) *Dispatcher {
	qSize := opts.QueueSize
	if qSize <= 0 {
		qSize = DefaultQueueSize
	}
	timeout := opts.AttemptTimeout
	if timeout <= 0 {
		timeout = DefaultAttemptTimeout
	}
	retryDelays := opts.RetryDelays
	if retryDelays == nil {
		retryDelays = []time.Duration{time.Second, 3 * time.Second}
	}
	logger := opts.Logger
	if logger == nil {
		logger = slog.Default()
	}
	return &Dispatcher{
		store:          opts.Store,
		keys:           opts.Keys,
		logger:         logger,
		attemptTimeout: timeout,
		retryDelays:    retryDelays,
		nowFn:          time.Now,
		ch:             make(chan spi.AlertEvent, qSize),
		stopCh:         make(chan struct{}),
		doneCh:         make(chan struct{}),
		senders:        make(map[string]ChannelSender),
		dedup:          make(map[dedupKey]*dedupState),
	}
}

// RegisterSender registers a built-in or custom channel sender by channel type (e.g. "telegram", "webhook").
func (d *Dispatcher) RegisterSender(sender ChannelSender) {
	if sender == nil {
		return
	}
	d.mu.Lock()
	d.senders[strings.ToLower(strings.TrimSpace(sender.Type()))] = sender
	d.mu.Unlock()
}

// RegisterSink mounts an extra compile-time spi.AlertSink extension.
func (d *Dispatcher) RegisterSink(sink spi.AlertSink) {
	if sink == nil {
		return
	}
	d.mu.Lock()
	d.sinks = append(d.sinks, sink)
	d.mu.Unlock()
}

// ReloadChannels loads decrypted alert channels from SQLite into the live in-memory dispatch list.
func (d *Dispatcher) ReloadChannels(ctx context.Context) error {
	if d.store == nil || d.keys == nil {
		return nil
	}
	channels, err := d.store.LoadAlertChannelsWithSecrets(ctx, d.keys)
	if err != nil {
		return fmt.Errorf("reload alert channels: %w", err)
	}
	d.mu.Lock()
	d.channels = channels
	d.mu.Unlock()
	return nil
}

// Start launches the background dispatch worker loop.
func (d *Dispatcher) Start(ctx context.Context) {
	if !d.started.CompareAndSwap(false, true) {
		return
	}
	go d.loop(ctx)
}

// Close stops accepting new events, drains pending queued alerts until ctx expires, and closes extra sinks.
func (d *Dispatcher) Close(ctx context.Context) error {
	if !d.started.Load() {
		return nil
	}
	select {
	case <-d.stopCh:
	default:
		close(d.stopCh)
	}
	select {
	case <-d.doneCh:
	case <-ctx.Done():
		return ctx.Err()
	}

	d.mu.RLock()
	sinks := append([]spi.AlertSink(nil), d.sinks...)
	d.mu.RUnlock()
	var firstErr error
	for _, s := range sinks {
		if err := s.Close(ctx); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
}

// DroppedCount returns how many alerts were dropped due to a full non-blocking queue.
func (d *Dispatcher) DroppedCount() int64 {
	return d.dropped.Load()
}

// Emit enqueues an alert event without ever blocking the caller.
func (d *Dispatcher) Emit(evt spi.AlertEvent) {
	if d == nil {
		return
	}
	if evt.ID == "" {
		evt.ID = "evt_" + strings.ReplaceAll(uuid.NewString(), "-", "")[:16]
	}
	if evt.OccurredAt.IsZero() {
		evt.OccurredAt = d.nowFn().UTC()
	}
	if evt.DedupKey == "" {
		evt.DedupKey = string(evt.Type)
	}
	select {
	case d.ch <- evt:
	default:
		n := d.dropped.Add(1)
		if n == 1 || n%100 == 0 {
			d.logger.Warn("alert dispatcher queue full; dropping alert event", "event_type", evt.Type, "dropped_total", n)
		}
	}
}

// SendTest synchronously delivers a test alert to a single stored channel (bypassing cooldown)
// and persists the outcome to alert_deliveries.
func (d *Dispatcher) SendTest(ctx context.Context, channelID string) (*store.AlertDeliveryRecord, error) {
	if d.store == nil || d.keys == nil {
		return nil, fmt.Errorf("alert store not configured")
	}
	ch, err := d.store.GetAlertChannelWithSecret(ctx, channelID, d.keys)
	if err != nil {
		return nil, err
	}
	sender := d.getSender(ch.Type)
	if sender == nil {
		return nil, fmt.Errorf("no sender registered for alert channel type %q", ch.Type)
	}

	evt := spi.AlertEvent{
		ID:         "evt_test_" + strings.ReplaceAll(uuid.NewString(), "-", "")[:12],
		Type:       spi.AlertTestNotification,
		Severity:   spi.AlertSeverityInfo,
		DedupKey:   "test:" + channelID,
		Title:      "nosignal-token-port Test Notification",
		Message:    fmt.Sprintf("Alert channel %q (%s) is connected and verified.", ch.Name, ch.Type),
		OccurredAt: d.nowFn().UTC(),
		Metadata: map[string]any{
			"channel_id":   ch.ID,
			"channel_name": ch.Name,
			"channel_type": ch.Type,
			"test":         true,
		},
	}

	rec := d.deliverOne(ctx, sender, *ch, evt, true, false)
	if d.store != nil {
		_ = d.store.InsertAlertDelivery(ctx, rec)
	}
	return &rec, nil
}

func (d *Dispatcher) loop(ctx context.Context) {
	defer close(d.doneCh)
	for {
		select {
		case evt := <-d.ch:
			d.processEvent(ctx, evt)
		case <-d.stopCh:
			d.drainRemaining()
			return
		case <-ctx.Done():
			d.drainRemaining()
			return
		}
	}
}

func (d *Dispatcher) drainRemaining() {
	drainCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	for {
		select {
		case evt := <-d.ch:
			d.processEvent(drainCtx, evt)
		default:
			return
		}
	}
}

func (d *Dispatcher) processEvent(ctx context.Context, evt spi.AlertEvent) {
	d.mu.RLock()
	channels := append([]store.AlertChannelWithSecret(nil), d.channels...)
	sinks := append([]spi.AlertSink(nil), d.sinks...)
	d.mu.RUnlock()

	var wg sync.WaitGroup
	for _, ch := range channels {
		if !ch.Enabled || !channelSubscribes(ch.Events, evt.Type) {
			continue
		}
		sender := d.getSender(ch.Type)
		if sender == nil {
			continue
		}

		// Cooldown deduplication (bypassed for recovery & explicit test events).
		if evt.Type != spi.AlertChannelRecovered && evt.Type != spi.AlertTestNotification {
			suppressed, shouldAudit := d.checkSuppressed(ch.ID, evt.DedupKey, ch.CooldownSec)
			if suppressed {
				if shouldAudit && d.store != nil {
					_ = d.store.InsertAlertDelivery(ctx, store.AlertDeliveryRecord{
						ChannelID:   ch.ID,
						ChannelName: ch.Name,
						ChannelType: ch.Type,
						EventType:   string(evt.Type),
						Severity:    string(evt.Severity),
						DedupKey:    evt.DedupKey,
						Title:       evt.Title,
						Status:      "suppressed",
						CreatedAt:   d.nowFn().UTC().Format(time.RFC3339),
					})
				}
				continue
			}
		}

		wg.Add(1)
		go func(target store.AlertChannelWithSecret, s ChannelSender) {
			defer wg.Done()
			rec := d.deliverOne(ctx, s, target, evt, false, true)
			if rec.Status == "sent" && evt.Type != spi.AlertChannelRecovered {
				d.markSent(target.ID, evt.DedupKey)
			}
			if d.store != nil {
				if err := d.store.InsertAlertDelivery(ctx, rec); err != nil {
					d.logger.Warn("failed to persist alert_delivery", "channel", target.Name, "err", err)
				}
			}
		}(ch, sender)
	}

	for _, sink := range sinks {
		wg.Add(1)
		go func(s spi.AlertSink) {
			defer wg.Done()
			sendCtx, cancel := context.WithTimeout(ctx, d.attemptTimeout)
			defer cancel()
			if err := s.Send(sendCtx, evt); err != nil {
				d.logger.Warn("custom alert sink failed", "sink", s.Name(), "event_type", evt.Type, "err", security.RedactSecrets(err.Error()))
			}
		}(sink)
	}

	wg.Wait()
}

func (d *Dispatcher) deliverOne(
	ctx context.Context,
	sender ChannelSender,
	ch store.AlertChannelWithSecret,
	evt spi.AlertEvent,
	isTest bool,
	allowRetry bool,
) store.AlertDeliveryRecord {
	rec := store.AlertDeliveryRecord{
		ChannelID:   ch.ID,
		ChannelName: ch.Name,
		ChannelType: ch.Type,
		EventType:   string(evt.Type),
		Severity:    string(evt.Severity),
		DedupKey:    evt.DedupKey,
		Title:       evt.Title,
		IsTest:      isTest,
		CreatedAt:   d.nowFn().UTC().Format(time.RFC3339),
	}

	maxAttempts := 1
	if allowRetry {
		maxAttempts = 1 + len(d.retryDelays)
	}

	var lastStatus int
	var lastErr error
	for attempt := 0; attempt < maxAttempts; attempt++ {
		if attempt > 0 {
			delay := d.retryDelays[attempt-1]
			if delay > 0 {
				timer := time.NewTimer(delay)
				select {
				case <-ctx.Done():
					timer.Stop()
					lastErr = ctx.Err()
					break
				case <-timer.C:
				}
			}
		}

		attemptCtx, cancel := context.WithTimeout(ctx, d.attemptTimeout)
		status, err := sender.Send(attemptCtx, ch, evt)
		cancel()
		lastStatus = status
		lastErr = err
		if err == nil {
			rec.Status = "sent"
			rec.HTTPStatus = status
			return rec
		}
		// Do not retry non-429 4xx client errors (bad token, bad chat_id, 404 URL).
		if status >= 400 && status < 500 && status != 429 {
			break
		}
	}

	rec.Status = "failed"
	rec.HTTPStatus = lastStatus
	if lastErr != nil {
		rec.ErrorMessage = security.RedactSecrets(lastErr.Error())
		d.logger.Warn("alert delivery failed", "channel", ch.Name, "type", ch.Type, "event_type", evt.Type, "status", lastStatus, "err", rec.ErrorMessage)
	}
	return rec
}

func (d *Dispatcher) getSender(chType string) ChannelSender {
	d.mu.RLock()
	s := d.senders[strings.ToLower(strings.TrimSpace(chType))]
	d.mu.RUnlock()
	return s
}

func (d *Dispatcher) checkSuppressed(channelID, key string, cooldownSec int) (suppressed bool, auditOnce bool) {
	if cooldownSec <= 0 {
		return false, false
	}
	k := dedupKey{channelID: channelID, key: key}
	now := d.nowFn()
	d.mu.Lock()
	defer d.mu.Unlock()

	st, ok := d.dedup[k]
	if !ok {
		return false, false
	}
	if now.Sub(st.sentAt) >= time.Duration(cooldownSec)*time.Second {
		delete(d.dedup, k)
		return false, false
	}
	if !st.loggedSuppress {
		st.loggedSuppress = true
		return true, true
	}
	return true, false
}

func (d *Dispatcher) markSent(channelID, key string) {
	d.mu.Lock()
	d.dedup[dedupKey{channelID: channelID, key: key}] = &dedupState{
		sentAt: d.nowFn(),
	}
	// Periodically keep map compact if many unique keys accumulate over months.
	if len(d.dedup) > 2048 {
		cutoff := d.nowFn().Add(-24 * time.Hour)
		for k, st := range d.dedup {
			if st.sentAt.Before(cutoff) {
				delete(d.dedup, k)
			}
		}
	}
	d.mu.Unlock()
}

func channelSubscribes(events []string, target spi.AlertEventType) bool {
	if target == spi.AlertTestNotification {
		return true
	}
	for _, ev := range events {
		if strings.EqualFold(ev, string(target)) {
			return true
		}
	}
	return false
}

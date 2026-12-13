package accounting

import (
	"context"
	"fmt"
	"log/slog"
	"sync"
	"sync/atomic"
	"time"

	"github.com/nosignal0k/nosignal-token-port/internal/store"
	"github.com/nosignal0k/nosignal-token-port/pkg/quotamath"
)

// BudgetLimit describes the per-AccessKey budget limits and enforcement action.
type BudgetLimit struct {
	AccessKeyID       string
	AccessKeyName     string
	DailyBudgetNano   int64
	MonthlyBudgetNano int64
	Action            string // "warn_only" | "block"
}

// BudgetCheckResult describes the decision returned by BudgetTracker.Check.
type BudgetCheckResult struct {
	Allowed   bool
	ErrorCode string
	Message   string
}

// BudgetSnapshot exposes live in-memory spend counters for admin dashboards.
type BudgetSnapshot struct {
	Day             string
	Month           string
	GlobalTodayNano int64
	KeyTodayNano    map[string]int64
	KeyMonthNano    map[string]int64
}

// BudgetTracker provides lock-free atomic.Int64 hot-path spend accounting and budget enforcement
// with lazy natural-day and natural-month rollover in the configured timezone.
type BudgetTracker struct {
	mu           sync.RWMutex
	loc          *time.Location
	logger       *slog.Logger
	nowFn        func() time.Time
	currentDay   string
	currentMonth string

	globalToday atomic.Int64
	keyToday    map[string]*atomic.Int64
	keyMonth    map[string]*atomic.Int64
	warned      map[string]struct{}
}

// NewBudgetTracker creates an initialized BudgetTracker for loc.
func NewBudgetTracker(loc *time.Location, logger *slog.Logger) *BudgetTracker {
	if loc == nil {
		loc = time.UTC
	}
	if logger == nil {
		logger = slog.Default()
	}
	now := time.Now().In(loc)
	return &BudgetTracker{
		loc:          loc,
		logger:       logger,
		nowFn:        time.Now,
		currentDay:   now.Format("2006-01-02"),
		currentMonth: now.Format("2006-01"),
		keyToday:     make(map[string]*atomic.Int64),
		keyMonth:     make(map[string]*atomic.Int64),
		warned:       make(map[string]struct{}),
	}
}

// SetLocation updates the natural day/month timezone.
func (b *BudgetTracker) SetLocation(loc *time.Location) {
	if loc == nil {
		return
	}
	b.mu.Lock()
	b.loc = loc
	b.mu.Unlock()
}

// Hydrate loads current-day and current-month cumulative Nano-USD spend from SQLite so
// process restarts preserve accurate budget watermarks.
func (b *BudgetTracker) Hydrate(ctx context.Context, st store.Store) error {
	if st == nil {
		return nil
	}
	b.mu.Lock()
	now := b.nowFn().In(b.loc)
	today := now.Format("2006-01-02")
	month := now.Format("2006-01")
	b.currentDay = today
	b.currentMonth = month
	b.mu.Unlock()

	globalToday, keyToday, keyMonth, err := st.GetBudgetHydration(ctx, today, month)
	if err != nil {
		return fmt.Errorf("hydrate budget from sqlite: %w", err)
	}

	b.mu.Lock()
	defer b.mu.Unlock()
	b.globalToday.Store(globalToday)
	b.keyToday = make(map[string]*atomic.Int64, len(keyToday))
	for k, v := range keyToday {
		c := new(atomic.Int64)
		c.Store(v)
		b.keyToday[k] = c
	}
	b.keyMonth = make(map[string]*atomic.Int64, len(keyMonth))
	for k, v := range keyMonth {
		c := new(atomic.Int64)
		c.Store(v)
		b.keyMonth[k] = c
	}
	b.warned = make(map[string]struct{})
	return nil
}

func (b *BudgetTracker) ensurePeriod() (day, month string) {
	b.mu.RLock()
	now := b.nowFn().In(b.loc)
	today := now.Format("2006-01-02")
	curMonth := now.Format("2006-01")
	same := today == b.currentDay && curMonth == b.currentMonth
	b.mu.RUnlock()
	if same {
		return today, curMonth
	}

	b.mu.Lock()
	defer b.mu.Unlock()
	now = b.nowFn().In(b.loc)
	today = now.Format("2006-01-02")
	curMonth = now.Format("2006-01")
	if today != b.currentDay {
		b.currentDay = today
		b.globalToday.Store(0)
		b.keyToday = make(map[string]*atomic.Int64)
		b.warned = make(map[string]struct{})
	}
	if curMonth != b.currentMonth {
		b.currentMonth = curMonth
		b.keyMonth = make(map[string]*atomic.Int64)
		b.warned = make(map[string]struct{})
	}
	return today, curMonth
}

func (b *BudgetTracker) getCounter(m map[string]*atomic.Int64, keyID string, create bool) *atomic.Int64 {
	b.mu.RLock()
	c := m[keyID]
	b.mu.RUnlock()
	if c != nil || !create {
		return c
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if c = m[keyID]; c == nil {
		c = new(atomic.Int64)
		m[keyID] = c
	}
	return c
}

// Check evaluates the global daily kill-switch and per-AccessKey daily/monthly budgets.
func (b *BudgetTracker) Check(limit BudgetLimit, globalDailyLimitNano int64) BudgetCheckResult {
	day, month := b.ensurePeriod()

	// 1. Global daily spend kill-switch (always hard-blocks once reached).
	if globalDailyLimitNano > 0 {
		spent := b.globalToday.Load()
		if spent >= globalDailyLimitNano {
			return BudgetCheckResult{
				Allowed:   false,
				ErrorCode: "global_daily_budget_exceeded",
				Message:   fmt.Sprintf("global daily spend cap ($%.2f) reached", quotamath.NanoToUSD(globalDailyLimitNano)),
			}
		}
	}

	// 2. Per-AccessKey daily budget.
	if limit.DailyBudgetNano > 0 {
		var spent int64
		if c := b.getCounter(b.keyToday, limit.AccessKeyID, false); c != nil {
			spent = c.Load()
		}
		if spent >= limit.DailyBudgetNano {
			if limit.Action == "block" {
				return BudgetCheckResult{
					Allowed:   false,
					ErrorCode: "access_key_daily_budget_exceeded",
					Message:   fmt.Sprintf("access key daily budget ($%.2f) reached", quotamath.NanoToUSD(limit.DailyBudgetNano)),
				}
			}
			b.warnOnce("day100:"+day+":"+limit.AccessKeyID, "access key daily budget reached (warn_only)",
				"access_key_id", limit.AccessKeyID, "access_key", limit.AccessKeyName,
				"spent_usd", fmt.Sprintf("%.4f", quotamath.NanoToUSD(spent)),
				"limit_usd", fmt.Sprintf("%.2f", quotamath.NanoToUSD(limit.DailyBudgetNano)))
		}
	}

	// 3. Per-AccessKey monthly budget.
	if limit.MonthlyBudgetNano > 0 {
		var spent int64
		if c := b.getCounter(b.keyMonth, limit.AccessKeyID, false); c != nil {
			spent = c.Load()
		}
		if spent >= limit.MonthlyBudgetNano {
			if limit.Action == "block" {
				return BudgetCheckResult{
					Allowed:   false,
					ErrorCode: "access_key_monthly_budget_exceeded",
					Message:   fmt.Sprintf("access key monthly budget ($%.2f) reached", quotamath.NanoToUSD(limit.MonthlyBudgetNano)),
				}
			}
			b.warnOnce("month100:"+month+":"+limit.AccessKeyID, "access key monthly budget reached (warn_only)",
				"access_key_id", limit.AccessKeyID, "access_key", limit.AccessKeyName,
				"spent_usd", fmt.Sprintf("%.4f", quotamath.NanoToUSD(spent)),
				"limit_usd", fmt.Sprintf("%.2f", quotamath.NanoToUSD(limit.MonthlyBudgetNano)))
		}
	}

	return BudgetCheckResult{Allowed: true}
}

// RecordSpend atomically accumulates costNano into global and per-key counters and logs 80%/100% warnings.
func (b *BudgetTracker) RecordSpend(limit BudgetLimit, costNano int64, globalDailyLimitNano int64) {
	if costNano <= 0 {
		return
	}
	day, month := b.ensurePeriod()

	gAfter := b.globalToday.Add(costNano)
	if globalDailyLimitNano > 0 {
		if gAfter >= globalDailyLimitNano {
			b.warnOnce("global100:"+day, "global daily budget kill-switch reached",
				"spent_usd", fmt.Sprintf("%.4f", quotamath.NanoToUSD(gAfter)),
				"limit_usd", fmt.Sprintf("%.2f", quotamath.NanoToUSD(globalDailyLimitNano)))
		} else if gAfter*10 >= globalDailyLimitNano*8 {
			b.warnOnce("global80:"+day, "global daily budget exceeded 80%",
				"spent_usd", fmt.Sprintf("%.4f", quotamath.NanoToUSD(gAfter)),
				"limit_usd", fmt.Sprintf("%.2f", quotamath.NanoToUSD(globalDailyLimitNano)))
		}
	}

	dayAfter := b.getCounter(b.keyToday, limit.AccessKeyID, true).Add(costNano)
	if limit.DailyBudgetNano > 0 && dayAfter*10 >= limit.DailyBudgetNano*8 {
		b.warnOnce("day80:"+day+":"+limit.AccessKeyID, "access key daily budget exceeded 80%",
			"access_key_id", limit.AccessKeyID, "access_key", limit.AccessKeyName,
			"spent_usd", fmt.Sprintf("%.4f", quotamath.NanoToUSD(dayAfter)),
			"limit_usd", fmt.Sprintf("%.2f", quotamath.NanoToUSD(limit.DailyBudgetNano)))
	}

	monthAfter := b.getCounter(b.keyMonth, limit.AccessKeyID, true).Add(costNano)
	if limit.MonthlyBudgetNano > 0 && monthAfter*10 >= limit.MonthlyBudgetNano*8 {
		b.warnOnce("month80:"+month+":"+limit.AccessKeyID, "access key monthly budget exceeded 80%",
			"access_key_id", limit.AccessKeyID, "access_key", limit.AccessKeyName,
			"spent_usd", fmt.Sprintf("%.4f", quotamath.NanoToUSD(monthAfter)),
			"limit_usd", fmt.Sprintf("%.2f", quotamath.NanoToUSD(limit.MonthlyBudgetNano)))
	}
}

// Snapshot returns a consistent copy of live in-memory spend counters.
func (b *BudgetTracker) Snapshot() BudgetSnapshot {
	day, month := b.ensurePeriod()
	b.mu.RLock()
	defer b.mu.RUnlock()

	kt := make(map[string]int64, len(b.keyToday))
	for k, c := range b.keyToday {
		kt[k] = c.Load()
	}
	km := make(map[string]int64, len(b.keyMonth))
	for k, c := range b.keyMonth {
		km[k] = c.Load()
	}
	return BudgetSnapshot{
		Day:             day,
		Month:           month,
		GlobalTodayNano: b.globalToday.Load(),
		KeyTodayNano:    kt,
		KeyMonthNano:    km,
	}
}

func (b *BudgetTracker) warnOnce(dedupKey, msg string, attrs ...any) {
	b.mu.RLock()
	_, seen := b.warned[dedupKey]
	b.mu.RUnlock()
	if seen {
		return
	}
	b.mu.Lock()
	if _, seen = b.warned[dedupKey]; seen {
		b.mu.Unlock()
		return
	}
	b.warned[dedupKey] = struct{}{}
	b.mu.Unlock()
	b.logger.Warn(msg, attrs...)
}

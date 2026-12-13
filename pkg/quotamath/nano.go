package quotamath

import (
	"math"
	"math/bits"

	"github.com/nosignal0k/nosignal-token-port/pkg/spi"
)

const (
	// NanoPerUSD defines 1 USD = 1,000,000,000 Nano-USD.
	NanoPerUSD int64 = 1_000_000_000

	// TokensPerMillion is the standard pricing denominator (1M tokens).
	TokensPerMillion uint64 = 1_000_000

	// DefaultMaxRequestClampNano caps a single request calculation at $10,000
	// to prevent any malformed payload from overflowing downstream counters.
	DefaultMaxRequestClampNano int64 = 10_000 * NanoPerUSD

	// MaxBudgetNano caps configured budgets/prices safely below math.MaxInt64.
	MaxBudgetNano int64 = 1_000_000_000 * NanoPerUSD
)

// USDToNano converts a non-negative USD floating-point amount to exact rounded Nano-USD.
func USDToNano(usd float64) int64 {
	if usd <= 0 || math.IsNaN(usd) || math.IsInf(usd, -1) {
		return 0
	}
	if math.IsInf(usd, 1) {
		return MaxBudgetNano
	}
	v := math.Round(usd * float64(NanoPerUSD))
	if v >= float64(MaxBudgetNano) {
		return MaxBudgetNano
	}
	return int64(v)
}

// NanoToUSD converts Nano-USD back to USD for API/UI presentation.
func NanoToUSD(nano int64) float64 {
	return float64(nano) / float64(NanoPerUSD)
}

// ModelPriceNano holds per-1M-token prices expressed in Nano-USD.
// Reserved for Phase 2 billing; MVP keeps this contract stable and unit-tested.
type ModelPriceNano struct {
	InputNanoPer1M      int64
	CacheReadNanoPer1M  int64
	CacheWriteNanoPer1M int64
	OutputNanoPer1M     int64
	ReasoningNanoPer1M  int64
}

// CalculateCostNano computes the exact 5-dimensional Nano-USD cost using 128-bit
// overflow-safe multiplication and saturating clamp.
func CalculateCostNano(usage spi.TokenUsage, price ModelPriceNano, maxClampNano int64) int64 {
	if maxClampNano <= 0 {
		maxClampNano = DefaultMaxRequestClampNano
	}

	var total uint64
	terms := [5]struct {
		tokens int64
		rate   int64
	}{
		{usage.InputTokens, price.InputNanoPer1M},
		{usage.CacheReadTokens, price.CacheReadNanoPer1M},
		{usage.CacheWriteTokens, price.CacheWriteNanoPer1M},
		{usage.OutputTokens, price.OutputNanoPer1M},
		{usage.ReasoningTokens, price.ReasoningNanoPer1M},
	}

	limit := uint64(maxClampNano)
	for _, t := range terms {
		if t.tokens <= 0 || t.rate <= 0 {
			continue
		}
		part := mulDivPerMillion(uint64(t.tokens), uint64(t.rate), limit)
		sum, carry := bits.Add64(total, part, 0)
		if carry > 0 || sum >= limit {
			return maxClampNano
		}
		total = sum
	}
	if total > math.MaxInt64 {
		return maxClampNano
	}
	return int64(total)
}

func mulDivPerMillion(tokens, ratePer1M, limit uint64) uint64 {
	hi, lo := bits.Mul64(tokens, ratePer1M)
	// If hi >= TokensPerMillion, bits.Div64 would overflow uint64, which definitely exceeds limit.
	if hi >= TokensPerMillion {
		return limit
	}
	q, _ := bits.Div64(hi, lo, TokensPerMillion)
	if q >= limit {
		return limit
	}
	return q
}

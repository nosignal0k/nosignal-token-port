package quotamath

import (
	"math"
	"testing"

	"github.com/nosignal0k/nosignal-token-port/pkg/spi"
)

func TestCalculateCostNano_Exact(t *testing.T) {
	// Input: $3/1M, CacheRead: $0.30/1M, CacheWrite: $3.75/1M, Output: $15/1M, Reasoning: $15/1M
	price := ModelPriceNano{
		InputNanoPer1M:      3 * NanoPerUSD,
		CacheReadNanoPer1M:  300_000_000,
		CacheWriteNanoPer1M: 3_750_000_000,
		OutputNanoPer1M:     15 * NanoPerUSD,
		ReasoningNanoPer1M:  15 * NanoPerUSD,
	}
	usage := spi.TokenUsage{
		InputTokens:      1_000,
		CacheReadTokens:  10_000,
		CacheWriteTokens: 2_000,
		OutputTokens:     500,
		ReasoningTokens:  200,
	}
	// Expected:
	// Input:      1000 * 3e9 / 1e6      =  3,000,000
	// CacheRead:  10000 * 3e8 / 1e6     =  3,000,000
	// CacheWrite: 2000 * 3.75e9 / 1e6   =  7,500,000
	// Output:     500 * 15e9 / 1e6      =  7,500,000
	// Reasoning:  200 * 15e9 / 1e6      =  3,000,000
	// Total = 24,000,000 Nano-USD ($0.024)
	got := CalculateCostNano(usage, price, 0)
	const want int64 = 24_000_000
	if got != want {
		t.Fatalf("got %d, want %d", got, want)
	}
}

func TestCalculateCostNano_TinyPricePrecision(t *testing.T) {
	// $0.01 / 1M tokens = 10 Nano-USD per token
	price := ModelPriceNano{InputNanoPer1M: 10_000_000}
	usage := spi.TokenUsage{InputTokens: 7}
	got := CalculateCostNano(usage, price, 0)
	if got != 70 {
		t.Fatalf("got %d, want 70", got)
	}
}

func TestCalculateCostNano_OverflowClampAndNegativeGuard(t *testing.T) {
	price := ModelPriceNano{
		InputNanoPer1M:  math.MaxInt64,
		OutputNanoPer1M: math.MaxInt64,
	}
	usage := spi.TokenUsage{
		InputTokens:  math.MaxInt64,
		OutputTokens: math.MaxInt64,
	}
	got := CalculateCostNano(usage, price, DefaultMaxRequestClampNano)
	if got != DefaultMaxRequestClampNano {
		t.Fatalf("expected clamp %d, got %d", DefaultMaxRequestClampNano, got)
	}

	negUsage := spi.TokenUsage{InputTokens: -100, OutputTokens: -50}
	if got := CalculateCostNano(negUsage, price, 0); got != 0 {
		t.Fatalf("expected 0 for negative tokens, got %d", got)
	}
}

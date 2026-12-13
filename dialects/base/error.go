package base

import (
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/nosignal0k/nosignal-token-port/pkg/spi"
)

// ParseRetryAfter extracts a cooldown duration from Retry-After and protocol-specific rate-limit headers.
func ParseRetryAfter(headers http.Header, extraHeaderNames ...string) time.Duration {
	names := make([]string, 0, 1+len(extraHeaderNames))
	names = append(names, "Retry-After")
	names = append(names, extraHeaderNames...)

	for _, name := range names {
		raw := strings.TrimSpace(headers.Get(name))
		if raw == "" {
			continue
		}
		if d := parseRetryValue(raw); d > 0 {
			return d
		}
	}
	return 0
}

func parseRetryValue(raw string) time.Duration {
	if secs, err := strconv.ParseFloat(raw, 64); err == nil && secs > 0 {
		return time.Duration(secs * float64(time.Second))
	}
	if d, err := time.ParseDuration(raw); err == nil && d > 0 {
		return d
	}
	if t, err := http.ParseTime(raw); err == nil {
		if d := time.Until(t); d > 0 {
			return d
		}
	}
	if t, err := time.Parse(time.RFC3339, raw); err == nil {
		if d := time.Until(t); d > 0 {
			return d
		}
	}
	return 0
}

// DefaultModelLockoutDuration is the fallback lockout duration for model-scoped 403/404 errors.
const DefaultModelLockoutDuration = 15 * time.Minute

// DefaultClassifyError classifies standard HTTP error statuses into 3-tier resilience actions.
// Under the anti-collateral-damage policy, standard HTTP 429 isolates only (Credential, Model).
func DefaultClassifyError(statusCode int, headers http.Header, body []byte, extraRateLimitHeaders ...string) spi.ClassifiedError {
	reason := fmt.Sprintf("upstream http %d", statusCode)
	switch {
	case statusCode == http.StatusTooManyRequests:
		return spi.ClassifiedError{
			Action:     spi.ErrModelLockout,
			RetryAfter: ParseRetryAfter(headers, extraRateLimitHeaders...),
			Reason:     reason,
		}
	case statusCode == http.StatusUnauthorized || statusCode == http.StatusPaymentRequired || statusCode == http.StatusForbidden:
		return spi.ClassifiedError{
			Action: spi.ErrCredQuarantine,
			Reason: reason,
		}
	case statusCode >= 500 || statusCode == 408 || statusCode == 529:
		return spi.ClassifiedError{
			Action: spi.ErrChannelFailure,
			Reason: reason,
		}
	default:
		return spi.ClassifiedError{
			Action: spi.ErrClientPassThrough,
			Reason: reason,
		}
	}
}

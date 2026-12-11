package security

import (
	"regexp"
	"strings"
)

var (
	reSecretKey     = regexp.MustCompile(`(?i)\b(sk-[a-z0-9_-]{8,}|AIza[a-z0-9_-]{16,})`)
	reBearerToken   = regexp.MustCompile(`(?i)(Bearer\s+)[A-Za-z0-9._~+/=-]{8,}`)
	reQueryKey      = regexp.MustCompile(`(?i)([?&]key=)[^&\s"']+`)
	rePrivateIPv4   = regexp.MustCompile(`\b(127\.\d{1,3}\.\d{1,3}\.\d{1,3}|10\.\d{1,3}\.\d{1,3}\.\d{1,3}|192\.168\.\d{1,3}\.\d{1,3}|172\.(1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3}|169\.254\.\d{1,3}\.\d{1,3})(:\d+)?\b`)
)

// MaskKey masks a secret key while keeping a short prefix and suffix for diagnostics.
func MaskKey(key string) string {
	k := strings.TrimSpace(key)
	if k == "" {
		return ""
	}
	if len(k) <= 8 {
		return "***"
	}
	if len(k) <= 14 {
		return k[:3] + "***" + k[len(k)-3:]
	}
	return k[:7] + "***" + k[len(k)-4:]
}

// RedactSecrets strips API keys, bearer tokens, ?key= query values, and internal RFC1918/loopback IPs
// from logs and upstream error payloads before returning them to callers.
func RedactSecrets(s string) string {
	if s == "" {
		return ""
	}
	out := reBearerToken.ReplaceAllString(s, "${1}[REDACTED]")
	out = reQueryKey.ReplaceAllString(out, "${1}[REDACTED]")
	out = reSecretKey.ReplaceAllStringFunc(out, func(m string) string {
		return MaskKey(m)
	})
	out = rePrivateIPv4.ReplaceAllString(out, "[INTERNAL_ADDR]")
	return out
}

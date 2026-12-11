package security

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"syscall"
	"time"
)

// ErrSSRFBlocked is returned when an upstream connection resolves to a prohibited private/internal IP.
var ErrSSRFBlocked = errors.New("ssrf protection: upstream resolved to prohibited private or loopback address")

var (
	cgnatPrefix    = netip.MustParsePrefix("100.64.0.0/10")
	metadataPrefix = netip.MustParsePrefix("169.254.169.254/32")
)

// SSRFConfig controls DNS-rebinding-safe dialer filtering for direct upstream connections.
type SSRFConfig struct {
	AllowPrivateUpstreams bool
	AllowedPrivateCIDRs   []string
}

// ParseAllowedCIDRs parses CIDR strings into netip.Prefix slices.
func ParseAllowedCIDRs(cidrs []string) ([]netip.Prefix, error) {
	prefixes := make([]netip.Prefix, 0, len(cidrs))
	for _, raw := range cidrs {
		p, err := netip.ParsePrefix(raw)
		if err != nil {
			return nil, fmt.Errorf("invalid allowed CIDR %q: %w", raw, err)
		}
		prefixes = append(prefixes, p)
	}
	return prefixes, nil
}

// IsBlockedAddr returns true if addr is loopback, RFC1918 private, link-local,
// cloud metadata (169.254.169.254), CGNAT, or unspecified, unless explicitly allowed.
func IsBlockedAddr(addr netip.Addr, allowed []netip.Prefix) bool {
	if !addr.IsValid() {
		return true
	}
	addr = addr.Unmap()
	for _, p := range allowed {
		if p.Contains(addr) {
			return false
		}
	}
	if addr.IsLoopback() ||
		addr.IsPrivate() ||
		addr.IsLinkLocalUnicast() ||
		addr.IsLinkLocalMulticast() ||
		addr.IsMulticast() ||
		addr.IsUnspecified() ||
		cgnatPrefix.Contains(addr) ||
		metadataPrefix.Contains(addr) {
		return true
	}
	return false
}

// NewSafeDialer returns a net.Dialer whose Control hook validates the resolved target IP
// right before TCP connect to defeat DNS rebinding SSRF attacks.
func NewSafeDialer(cfg SSRFConfig, dialTimeout time.Duration) (*net.Dialer, error) {
	if dialTimeout <= 0 {
		dialTimeout = 10 * time.Second
	}
	allowed, err := ParseAllowedCIDRs(cfg.AllowedPrivateCIDRs)
	if err != nil {
		return nil, err
	}

	d := &net.Dialer{
		Timeout:   dialTimeout,
		KeepAlive: 30 * time.Second,
	}
	if cfg.AllowPrivateUpstreams {
		return d, nil
	}

	d.Control = func(network, address string, _ syscall.RawConn) error {
		host, _, err := net.SplitHostPort(address)
		if err != nil {
			return fmt.Errorf("%w: parse address %q: %v", ErrSSRFBlocked, address, err)
		}
		addr, err := netip.ParseAddr(host)
		if err != nil {
			return fmt.Errorf("%w: parse ip %q: %v", ErrSSRFBlocked, host, err)
		}
		if IsBlockedAddr(addr, allowed) {
			return fmt.Errorf("%w: %s", ErrSSRFBlocked, addr.String())
		}
		return nil
	}
	return d, nil
}

// NewProxyDialer returns a standard dialer used solely for explicitly configured proxy_url endpoints
// so local outbound proxies (e.g. http://127.0.0.1:7890) are not blocked by SSRF rules.
func NewProxyDialer(dialTimeout time.Duration) *net.Dialer {
	if dialTimeout <= 0 {
		dialTimeout = 10 * time.Second
	}
	return &net.Dialer{
		Timeout:   dialTimeout,
		KeepAlive: 30 * time.Second,
	}
}

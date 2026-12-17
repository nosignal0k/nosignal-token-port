package webhook

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/nosignal0k/nosignal-token-port/internal/security"
	"golang.org/x/net/proxy"
)

// ClientFactory builds an outbound *http.Client for a given optional proxy URL.
type ClientFactory func(proxyURL string) (*http.Client, error)

// NewSafeClientFactory builds SSRF-protected direct HTTP clients (or explicit proxy clients
// when proxyURL is set) using live security settings from getSSRF.
func NewSafeClientFactory(getSSRF func() security.SSRFConfig) ClientFactory {
	return func(proxyURL string) (*http.Client, error) {
		proxyURL = strings.TrimSpace(proxyURL)
		if proxyURL != "" {
			tr, err := newProxyTransport(proxyURL)
			if err != nil {
				return nil, err
			}
			return &http.Client{
				Transport: tr,
				CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
					return http.ErrUseLastResponse
				},
			}, nil
		}

		var ssrfCfg security.SSRFConfig
		if getSSRF != nil {
			ssrfCfg = getSSRF()
		}
		dialer, err := security.NewSafeDialer(ssrfCfg, 10*time.Second)
		if err != nil {
			return nil, fmt.Errorf("init safe alert dialer: %w", err)
		}
		return &http.Client{
			Transport: &http.Transport{
				DialContext:           dialer.DialContext,
				ResponseHeaderTimeout: 10 * time.Second,
				IdleConnTimeout:       30 * time.Second,
			},
			CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
				return http.ErrUseLastResponse
			},
		}, nil
	}
}

func newProxyTransport(rawProxy string) (*http.Transport, error) {
	u, err := url.Parse(rawProxy)
	if err != nil || u.Scheme == "" || u.Host == "" {
		return nil, fmt.Errorf("invalid alert proxy_url %q", rawProxy)
	}
	dialer := security.NewProxyDialer(10 * time.Second)
	tr := &http.Transport{
		ResponseHeaderTimeout: 10 * time.Second,
		IdleConnTimeout:       30 * time.Second,
	}
	switch strings.ToLower(u.Scheme) {
	case "http", "https":
		tr.Proxy = http.ProxyURL(u)
		tr.DialContext = dialer.DialContext
	case "socks5", "socks5h":
		socksDialer, serr := proxy.FromURL(u, dialer)
		if serr != nil {
			return nil, fmt.Errorf("build socks5 proxy dialer: %w", serr)
		}
		if ctxDialer, ok := socksDialer.(proxy.ContextDialer); ok {
			tr.DialContext = ctxDialer.DialContext
		} else {
			tr.DialContext = func(_ context.Context, network, addr string) (net.Conn, error) {
				return socksDialer.Dial(network, addr)
			}
		}
	default:
		return nil, fmt.Errorf("unsupported alert proxy scheme %q", u.Scheme)
	}
	return tr, nil
}

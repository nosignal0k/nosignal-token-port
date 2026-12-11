package spi

import (
	"context"
	"net/http"
)

// CredentialSecret holds decrypted upstream credential parameters in memory only.
type CredentialSecret struct {
	ID         string
	AuthType   string
	AuthHeader string
	APIKey     string
	ProxyURL   string
}

// CredentialAuthenticator injects compliant upstream authentication onto outgoing requests.
type CredentialAuthenticator interface {
	// Type returns the credential auth_type identifier (e.g. "api_key").
	Type() string
	// Apply injects upstream authentication headers onto req.
	Apply(ctx context.Context, req *http.Request, dialectName string, cred CredentialSecret) error
}

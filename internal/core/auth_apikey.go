package core

import (
	"context"
	"errors"
	"net/http"
	"strings"

	"github.com/nosignal0k/nosignal-token-port/pkg/spi"
)

// StaticAPIKeyAuthenticator injects compliant static upstream API keys onto outgoing requests.
type StaticAPIKeyAuthenticator struct{}

func NewStaticAPIKeyAuthenticator() *StaticAPIKeyAuthenticator {
	return &StaticAPIKeyAuthenticator{}
}

func (a *StaticAPIKeyAuthenticator) Type() string {
	return "api_key"
}

func (a *StaticAPIKeyAuthenticator) Apply(_ context.Context, req *http.Request, dialectName string, cred spi.CredentialSecret) error {
	if strings.TrimSpace(cred.APIKey) == "" {
		return errors.New("empty upstream api key")
	}
	if h := strings.TrimSpace(cred.AuthHeader); h != "" {
		req.Header.Set(h, cred.APIKey)
		return nil
	}
	switch strings.ToLower(dialectName) {
	case "anthropic":
		req.Header.Set("x-api-key", cred.APIKey)
	case "gemini":
		req.Header.Set("x-goog-api-key", cred.APIKey)
	case "openai":
		req.Header.Set("Authorization", "Bearer "+cred.APIKey)
	default:
		req.Header.Set("Authorization", "Bearer "+cred.APIKey)
	}
	return nil
}

package spi

import (
	"context"
	"net/http"
)

// Candidate represents a single (Channel, Credential) target pair eligible for routing.
type Candidate struct {
	ChannelID          string
	ChannelName        string
	Dialect            string
	BaseURL            string
	ChannelPriority    int
	ChannelOrder       int
	CredentialID       string
	CredentialName     string
	CredentialPriority int
	CredentialOrder    int
	TargetModel        string
	MaxConcurrency     int
	Secret             CredentialSecret
}

// RouteRequest contains metadata passed to RoutingPolicy implementations.
type RouteRequest struct {
	Dialect      string
	LogicalModel string
	AccessKeyID  string
	ResponseID   string
	Headers      http.Header
}

// RoutingPolicy filters and orders candidate upstream targets.
type RoutingPolicy interface {
	Name() string
	Select(ctx context.Context, req RouteRequest, candidates []Candidate) []Candidate
}

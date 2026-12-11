package core

import (
	"context"
	"sort"

	"github.com/nosignal0k/nosignal-token-port/pkg/spi"
)

// PriorityRelayPolicy implements MVP's strict priority relay routing:
// always route to the lowest priority number (channel priority -> channel order -> credential priority -> credential order)
// and relay to the next API only when the higher-priority API is unavailable or exhausted.
type PriorityRelayPolicy struct{}

func NewPriorityRelayPolicy() *PriorityRelayPolicy {
	return &PriorityRelayPolicy{}
}

func (p *PriorityRelayPolicy) Name() string {
	return "priority_relay"
}

func (p *PriorityRelayPolicy) Select(_ context.Context, _ spi.RouteRequest, candidates []spi.Candidate) []spi.Candidate {
	out := make([]spi.Candidate, len(candidates))
	copy(out, candidates)
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].ChannelPriority != out[j].ChannelPriority {
			return out[i].ChannelPriority < out[j].ChannelPriority
		}
		if out[i].ChannelOrder != out[j].ChannelOrder {
			return out[i].ChannelOrder < out[j].ChannelOrder
		}
		if out[i].CredentialPriority != out[j].CredentialPriority {
			return out[i].CredentialPriority < out[j].CredentialPriority
		}
		return out[i].CredentialOrder < out[j].CredentialOrder
	})
	return out
}

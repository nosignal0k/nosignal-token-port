package core

import (
	"container/list"
	"sync"
	"time"
)

const (
	DefaultAffinityMaxEntries = 10_000
	DefaultAffinityTTL        = 1 * time.Hour
)

// AffinityTarget identifies the exact (Channel, Credential) that created a response ID.
type AffinityTarget struct {
	ChannelID    string
	CredentialID string
}

type affinityEntry struct {
	key       string
	target    AffinityTarget
	expiresAt time.Time
}

// ResponseAffinityCache is a bounded thread-safe TTL LRU for GET /v1/responses/{id}.
type ResponseAffinityCache struct {
	mu         sync.Mutex
	maxEntries int
	ttl        time.Duration
	ll         *list.List
	items      map[string]*list.Element
	nowFn      func() time.Time
}

func NewResponseAffinityCache(maxEntries int, ttl time.Duration) *ResponseAffinityCache {
	if maxEntries <= 0 {
		maxEntries = DefaultAffinityMaxEntries
	}
	if ttl <= 0 {
		ttl = DefaultAffinityTTL
	}
	return &ResponseAffinityCache{
		maxEntries: maxEntries,
		ttl:        ttl,
		ll:         list.New(),
		items:      make(map[string]*list.Element),
		nowFn:      time.Now,
	}
}

func (c *ResponseAffinityCache) Set(responseID string, target AffinityTarget) {
	if responseID == "" {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()

	exp := c.nowFn().Add(c.ttl)
	if el, ok := c.items[responseID]; ok {
		e := el.Value.(*affinityEntry)
		e.target = target
		e.expiresAt = exp
		c.ll.MoveToFront(el)
		return
	}

	el := c.ll.PushFront(&affinityEntry{
		key:       responseID,
		target:    target,
		expiresAt: exp,
	})
	c.items[responseID] = el

	for c.ll.Len() > c.maxEntries {
		back := c.ll.Back()
		if back == nil {
			break
		}
		e := back.Value.(*affinityEntry)
		delete(c.items, e.key)
		c.ll.Remove(back)
	}
}

func (c *ResponseAffinityCache) Get(responseID string) (AffinityTarget, bool) {
	if responseID == "" {
		return AffinityTarget{}, false
	}
	c.mu.Lock()
	defer c.mu.Unlock()

	el, ok := c.items[responseID]
	if !ok {
		return AffinityTarget{}, false
	}
	e := el.Value.(*affinityEntry)
	if c.nowFn().After(e.expiresAt) {
		delete(c.items, e.key)
		c.ll.Remove(el)
		return AffinityTarget{}, false
	}
	c.ll.MoveToFront(el)
	return e.target, true
}

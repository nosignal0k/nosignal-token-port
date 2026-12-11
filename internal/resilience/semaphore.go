package resilience

import "sync"

// ConcurrencyGuard tracks in-flight requests per key/credential ID and enforces optional concurrency limits.
type ConcurrencyGuard struct {
	mu       sync.Mutex
	inFlight map[string]int
}

func NewConcurrencyGuard() *ConcurrencyGuard {
	return &ConcurrencyGuard{
		inFlight: make(map[string]int),
	}
}

// TryAcquire attempts to reserve a concurrency slot for id.
// If limit <= 0, acquisition always succeeds while still tracking active in-flight count.
func (g *ConcurrencyGuard) TryAcquire(id string, limit int) (release func(), ok bool) {
	g.mu.Lock()
	cur := g.inFlight[id]
	if limit > 0 && cur >= limit {
		g.mu.Unlock()
		return nil, false
	}
	g.inFlight[id] = cur + 1
	g.mu.Unlock()

	var once sync.Once
	return func() {
		once.Do(func() {
			g.mu.Lock()
			if g.inFlight[id] <= 1 {
				delete(g.inFlight, id)
			} else {
				g.inFlight[id]--
			}
			g.mu.Unlock()
		})
	}, true
}

// InFlight returns the number of currently active requests for id.
func (g *ConcurrencyGuard) InFlight(id string) int {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.inFlight[id]
}

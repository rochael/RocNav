package app

import (
	"sync"
	"time"
)

type rateWindow struct {
	attempts []time.Time
	expires  time.Time
}

type rateLimiter struct {
	mu        sync.Mutex
	store     map[string]rateWindow
	nextSweep time.Time
}

func newRateLimiter() *rateLimiter {
	return &rateLimiter{store: make(map[string]rateWindow)}
}

// reserve charges a request before processing it, including in-flight requests.
// A nonzero lockout blocks the entire account from the last allowed attempt.
func (r *rateLimiter) reserve(key string, limit int, span, lockout time.Duration) time.Duration {
	r.mu.Lock()
	defer r.mu.Unlock()
	now := time.Now()
	if !now.Before(r.nextSweep) {
		for k, entry := range r.store {
			if !now.Before(entry.expires) {
				delete(r.store, k)
			}
		}
		r.nextSweep = now.Add(time.Minute)
	}

	entry := r.store[key]
	if len(entry.attempts) >= limit && lockout > 0 && now.Before(entry.expires) {
		return entry.expires.Sub(now)
	}
	hits := entry.attempts
	for len(hits) > 0 && !hits[0].After(now.Add(-span)) {
		hits = hits[1:]
	}
	if len(hits) >= limit {
		return hits[0].Add(span).Sub(now)
	}
	entry.attempts = append(hits, now)
	entry.expires = now.Add(span)
	if len(entry.attempts) == limit && lockout > 0 {
		entry.expires = now.Add(lockout)
	}
	r.store[key] = entry
	return 0
}

func (r *rateLimiter) reset(key string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	delete(r.store, key)
}

package ratelimit

import (
	"sync"
	"time"
)

type bucket struct {
	started time.Time
	seen    time.Time
	count   int
}

type Limiter struct {
	mu      sync.Mutex
	entries map[string]bucket
	limit   int
	window  time.Duration
	maxKeys int
}

func New(limit int, window time.Duration, maxKeys int) *Limiter {
	if limit < 1 {
		limit = 1
	}
	if window <= 0 {
		window = time.Minute
	}
	if maxKeys < 1 {
		maxKeys = 1
	}
	return &Limiter{entries: make(map[string]bucket), limit: limit, window: window, maxKeys: maxKeys}
}

func (l *Limiter) Allow(key string, now time.Time) bool {
	if key == "" {
		key = "unknown"
	}
	l.mu.Lock()
	defer l.mu.Unlock()

	current, exists := l.entries[key]
	if !exists {
		if len(l.entries) >= l.maxKeys {
			for candidate, entry := range l.entries {
				if now.Sub(entry.seen) >= l.window {
					delete(l.entries, candidate)
				}
			}
			if len(l.entries) >= l.maxKeys {
				return false
			}
		}
		current = bucket{started: now}
	} else if now.Sub(current.started) >= l.window || now.Before(current.started) {
		current = bucket{started: now}
	}
	current.seen = now
	if current.count >= l.limit {
		l.entries[key] = current
		return false
	}
	current.count++
	l.entries[key] = current
	return true
}

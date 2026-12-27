package server

import (
	"sync"
	"time"
)

// windowLimiter counts events per key in fixed windows.
//
// ponytail: in-memory and per-process, so limits reset on restart and a burst
// across a window edge can reach twice the limit. That matches the SQLite
// store, which is single-instance too; use Redis counters if that changes.
type windowLimiter struct {
	window time.Duration
	mu     sync.Mutex
	hits   map[string]windowCount
}

type windowCount struct {
	start time.Time
	n     int
}

func newWindowLimiter(window time.Duration) *windowLimiter {
	return &windowLimiter{window: window, hits: map[string]windowCount{}}
}

// allow counts one event for key and reports whether it is within limit. When
// it is not, retry is the time left until the window resets.
func (l *windowLimiter) allow(key string, limit int) (ok bool, retry time.Duration) {
	now := time.Now()
	l.mu.Lock()
	defer l.mu.Unlock()
	c, seen := l.hits[key]
	if !seen || now.Sub(c.start) >= l.window {
		if len(l.hits) >= 10_000 {
			for k, v := range l.hits {
				if now.Sub(v.start) >= l.window {
					delete(l.hits, k)
				}
			}
		}
		c = windowCount{start: now}
	}
	if c.n >= limit {
		return false, l.window - now.Sub(c.start)
	}
	c.n++
	l.hits[key] = c
	return true, 0
}

// reset forgets the events counted for key.
func (l *windowLimiter) reset(key string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	delete(l.hits, key)
}

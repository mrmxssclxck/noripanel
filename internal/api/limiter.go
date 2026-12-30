package api

import (
	"sync"
	"time"
)

// failureLimiter locks a key for one window after repeated failures.
// shortcoming: in-memory per process, reset on restart; move to SQLite if multiple instances or restarts are abused.
type failureLimiter struct {
	mu      sync.Mutex
	max     int
	window  time.Duration
	now     func() time.Time
	entries map[string]*failureEntry
}

type failureEntry struct {
	count int
	first time.Time
	until time.Time
}

func newFailureLimiter(max int, window time.Duration, now func() time.Time) *failureLimiter {
	return &failureLimiter{max: max, window: window, now: now, entries: map[string]*failureEntry{}}
}

func (l *failureLimiter) blocked(key string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	e, ok := l.entries[key]
	if !ok {
		return false
	}
	now := l.now()
	if !e.until.IsZero() {
		if now.Before(e.until) {
			return true
		}
		delete(l.entries, key)
		return false
	}
	if now.Sub(e.first) > l.window {
		delete(l.entries, key)
	}
	return false
}

func (l *failureLimiter) fail(key string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.now()
	e, ok := l.entries[key]
	if !ok || now.Sub(e.first) > l.window {
		e = &failureEntry{first: now}
		l.entries[key] = e
	}
	e.count++
	if e.count >= l.max {
		e.until = now.Add(l.window)
	}
	if len(l.entries) > 1024 {
		for k, v := range l.entries {
			if now.Sub(v.first) > l.window || (!v.until.IsZero() && now.After(v.until)) {
				delete(l.entries, k)
			}
		}
	}
}

func (l *failureLimiter) reset(key string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	delete(l.entries, key)
}

package relay

import (
	"sync"
	"time"
)

// failLimiter blocks an IP for a while after too many failed authentications.
type failLimiter struct {
	mu     sync.Mutex
	m      map[string]*failEntry
	max    int
	window time.Duration
}

type failEntry struct {
	n     int
	start time.Time
}

func newFailLimiter(max int, window time.Duration) *failLimiter {
	return &failLimiter{m: map[string]*failEntry{}, max: max, window: window}
}

func (l *failLimiter) blocked(ip string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	e := l.m[ip]
	if e == nil {
		return false
	}
	if time.Since(e.start) > l.window {
		delete(l.m, ip)
		return false
	}
	return e.n >= l.max
}

func (l *failLimiter) fail(ip string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	e := l.m[ip]
	if e == nil || time.Since(e.start) > l.window {
		e = &failEntry{start: time.Now()}
		l.m[ip] = e
	}
	e.n++
}

func (l *failLimiter) gc() {
	l.mu.Lock()
	defer l.mu.Unlock()
	for ip, e := range l.m {
		if time.Since(e.start) > l.window {
			delete(l.m, ip)
		}
	}
}

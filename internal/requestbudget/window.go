// Package requestbudget bounds process-local request rates without retaining
// expired keys or trusting caller-provided addresses.
package requestbudget

import (
	"sync"
	"time"
)

type bucket struct {
	count int
	until time.Time
}

// Window gives each key limit requests per duration. At most maxKeys keys are
// tracked; while the table is full, new keys share one overflow budget of the
// same size, so a flood of new keys cannot lock every new client out.
type Window struct {
	mu       sync.Mutex
	buckets  map[string]bucket
	overflow bucket
	sweep    time.Time
	duration time.Duration
	limit    int
	maxKeys  int
}

func New(limit, maxKeys int, duration time.Duration) *Window {
	return &Window{buckets: make(map[string]bucket), limit: limit, maxKeys: maxKeys, duration: duration}
}

func (w *Window) Allow(key string, now time.Time) bool {
	w.mu.Lock()
	defer w.mu.Unlock()
	if !now.Before(w.sweep) {
		for key, existing := range w.buckets {
			if !now.Before(existing.until) {
				delete(w.buckets, key)
			}
		}
		w.sweep = now.Add(w.duration)
	}
	b, exists := w.buckets[key]
	if !exists && len(w.buckets) >= w.maxKeys {
		return w.take(&w.overflow, now)
	}
	if !w.take(&b, now) {
		return false
	}
	w.buckets[key] = b
	return true
}

func (w *Window) take(b *bucket, now time.Time) bool {
	if !now.Before(b.until) {
		*b = bucket{until: now.Add(w.duration)}
	}
	if b.count >= w.limit {
		return false
	}
	b.count++
	return true
}

// Peer is the admission key of a TCP peer (host:port). It ignores forwarded
// headers. Unparseable peers share one bucket ("").
func Peer(remote string) string {
	a, ok := peerAddr(remote)
	if !ok {
		return ""
	}
	return Key(a)
}

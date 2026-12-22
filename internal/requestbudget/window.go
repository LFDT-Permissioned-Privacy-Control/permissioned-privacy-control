// Package requestbudget bounds process-local request rates without retaining
// expired keys or trusting caller-provided addresses.
package requestbudget

import (
	"net"
	"net/netip"
	"sync"
	"time"
)

type bucket struct {
	count int
	until time.Time
}

type Window struct {
	mu       sync.Mutex
	buckets  map[string]bucket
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
		return false
	}
	if !now.Before(b.until) {
		b = bucket{until: now.Add(w.duration)}
	}
	if b.count >= w.limit {
		return false
	}
	b.count++
	w.buckets[key] = b
	return true
}

// Peer ignores forwarded headers. Unparseable peers share one bucket.
func Peer(remote string) string {
	host, _, err := net.SplitHostPort(remote)
	if err != nil {
		return ""
	}
	address, err := netip.ParseAddr(host)
	if err != nil {
		return ""
	}
	return address.Unmap().WithZone("").String()
}

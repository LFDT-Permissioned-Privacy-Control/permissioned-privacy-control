package rpcactivity

import (
	"fmt"
	"log/slog"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"

	"privacy-proxy/internal/requestbudget"
)

const (
	preauthSummaryInterval = time.Minute
	// preauthSummaryClients bounds the clients counted by name per interval;
	// rejections from further clients are counted together as unlisted.
	preauthSummaryClients = 1024
	preauthSummaryTop     = 5
)

// preauthSummary records requests rejected before authentication without
// writing activity rows. The first rejection of an interval schedules one
// summary line for the end of that interval, so a burst is logged with its
// total and its top clients even when no later rejection arrives.
type preauthSummary struct {
	mu       sync.Mutex
	log      *slog.Logger
	interval time.Duration
	schedule func(time.Duration, func())
	count    uint64
	unlisted uint64
	clients  map[string]uint64
	pending  bool
}

func newPreauthSummary(log *slog.Logger, interval time.Duration, schedule func(time.Duration, func())) *preauthSummary {
	return &preauthSummary{log: log, interval: interval, schedule: schedule, clients: make(map[string]uint64)}
}

func defaultPreauthSummary() *preauthSummary {
	return newPreauthSummary(slog.Default(), preauthSummaryInterval, func(d time.Duration, f func()) { time.AfterFunc(d, f) })
}

func (p *preauthSummary) add(client string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.count++
	if _, known := p.clients[client]; known || len(p.clients) < preauthSummaryClients {
		p.clients[client]++
	} else {
		p.unlisted++
	}
	if !p.pending {
		p.pending = true
		p.schedule(p.interval, p.flush)
	}
}

func (p *preauthSummary) flush() {
	p.mu.Lock()
	count, unlisted, clients := p.count, p.unlisted, p.clients
	p.count, p.unlisted, p.clients, p.pending = 0, 0, make(map[string]uint64), false
	p.mu.Unlock()
	if count == 0 {
		return
	}
	keys := make([]string, 0, len(clients))
	for k := range clients {
		keys = append(keys, k)
	}
	slices.SortFunc(keys, func(a, b string) int {
		if clients[a] != clients[b] {
			if clients[a] > clients[b] {
				return -1
			}
			return 1
		}
		return strings.Compare(a, b)
	})
	top := make([]string, 0, preauthSummaryTop)
	for _, k := range keys[:min(len(keys), preauthSummaryTop)] {
		name := k
		if name == "" {
			name = "unknown"
		}
		top = append(top, fmt.Sprintf("%s=%d", name, clients[k]))
	}
	p.log.Info("requests rejected before authentication", "interval", p.interval.String(), "count", count, "clients", len(clients), "unlisted", unlisted, "top", strings.Join(top, ","))
}

// countPreauthRejection counts a request rejected before authentication by
// its admission client (requestbudget.Client). It writes no activity row.
func (s *Service) countPreauthRejection(r *http.Request) {
	if s.preauth != nil {
		s.preauth.add(requestbudget.Client(r))
	}
}

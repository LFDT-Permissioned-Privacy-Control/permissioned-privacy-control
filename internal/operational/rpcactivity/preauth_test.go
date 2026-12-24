package rpcactivity

import (
	"bytes"
	"fmt"
	"log/slog"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"privacy-proxy/internal/requestbudget"
)

// Requests rejected before authentication write no audit row. One summary
// line per interval still records how many there were and which clients sent
// most of them, including a burst after which no further rejection arrives.
func TestPreauthRejectionSummaryNamesTheBurstSources(t *testing.T) {
	var out bytes.Buffer
	var scheduled []func()
	var delays []time.Duration
	p := newPreauthSummary(slog.New(slog.NewTextHandler(&out, nil)), time.Minute, func(d time.Duration, f func()) {
		delays = append(delays, d)
		scheduled = append(scheduled, f)
	})
	s := &Service{preauth: p}
	reject := func(client string, n int) {
		for range n {
			r := httptest.NewRequest("POST", "/rpc/org", nil)
			r.RemoteAddr = "10.1.2.3:443"
			r = r.WithContext(requestbudget.WithClient(r.Context(), client))
			s.countPreauthRejection(r)
		}
	}
	reject("203.0.113.9", 900)
	reject("2001:db8::/64", 40)
	reject("198.51.100.4", 1)
	if out.Len() != 0 || len(scheduled) != 1 || delays[0] != time.Minute {
		t.Fatalf("want one scheduled summary and no line yet: lines=%q scheduled=%d", out.String(), len(scheduled))
	}
	scheduled[0]()
	line := strings.TrimSpace(out.String())
	for _, want := range []string{"requests rejected before authentication", "count=941", "clients=3", "203.0.113.9=900", "2001:db8::/64=40", "198.51.100.4=1"} {
		if !strings.Contains(line, want) {
			t.Fatalf("summary %q lacks %q", line, want)
		}
	}
	if strings.Index(line, "203.0.113.9=900") > strings.Index(line, "2001:db8::/64=40") {
		t.Fatalf("top clients not ordered by count: %s", line)
	}
	// The next rejection opens a new interval with its own summary.
	out.Reset()
	reject("203.0.113.9", 1)
	if len(scheduled) != 2 {
		t.Fatalf("scheduled = %d, want a second interval", len(scheduled))
	}
	scheduled[1]()
	if line := out.String(); !strings.Contains(line, "count=1 ") || strings.Contains(line, "=900") {
		t.Fatalf("second interval carried the first one's counts: %s", line)
	}
}

// The per-interval client table is bounded; clients beyond it are counted
// together, and only the top few are logged.
func TestPreauthRejectionSummaryIsBounded(t *testing.T) {
	var out bytes.Buffer
	var flush func()
	p := newPreauthSummary(slog.New(slog.NewTextHandler(&out, nil)), time.Minute, func(_ time.Duration, f func()) { flush = f })
	for i := range preauthSummaryClients + 10 {
		p.add(fmt.Sprintf("client-%d", i))
	}
	if len(p.clients) != preauthSummaryClients || p.unlisted != 10 {
		t.Fatalf("table = %d unlisted = %d", len(p.clients), p.unlisted)
	}
	flush()
	line := out.String()
	if !strings.Contains(line, fmt.Sprintf("count=%d", preauthSummaryClients+10)) || !strings.Contains(line, "unlisted=10") || strings.Count(line, "client-") != preauthSummaryTop {
		t.Fatalf("bounded summary = %s", line)
	}
}

// A Service built without a summary (tests, partial wiring) does not panic.
func TestPreauthRejectionWithoutSummary(t *testing.T) {
	r := httptest.NewRequest("POST", "/rpc/org", nil)
	(&Service{}).countPreauthRejection(r)
}

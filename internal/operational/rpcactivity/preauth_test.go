package rpcactivity

import (
	"bytes"
	"log/slog"
	"net/http/httptest"
	"strings"
	"testing"

	"privacy-proxy/internal/requestbudget"
)

// Requests rejected before authentication write no audit row. The sampled
// log line still names where they came from: the TCP peer and the client a
// trusted ingress resolved.
func TestPreauthRejectionLogNamesItsSource(t *testing.T) {
	var out bytes.Buffer
	previous := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&out, nil)))
	defer slog.SetDefault(previous)
	r := httptest.NewRequest("POST", "/rpc/org", nil)
	r.RemoteAddr = "10.1.2.3:443"
	r = r.WithContext(requestbudget.WithClient(r.Context(), "203.0.113.9"))
	s := &Service{}
	s.countPreauthRejection(r)
	s.countPreauthRejection(r)
	s.countPreauthRejection(r)
	lines := strings.Split(strings.TrimSpace(out.String()), "\n")
	if len(lines) != 2 {
		t.Fatalf("sampled lines = %d, want 2 (first and second rejection): %q", len(lines), out.String())
	}
	for _, line := range lines {
		if !strings.Contains(line, "peer=10.1.2.3") || !strings.Contains(line, "client=203.0.113.9") {
			t.Fatalf("rejection log without its source: %s", line)
		}
	}
}

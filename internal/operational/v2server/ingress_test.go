package v2server

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"privacy-proxy/internal/requestbudget"
)

// Behind a trusted ingress each client keeps its own request budget, and the
// key reaches the handlers behind the edge. An untrusted peer cannot choose
// its key with X-Forwarded-For.
func TestPeerBudgetKeysOnTheClientBehindATrustedIngress(t *testing.T) {
	proxies, err := requestbudget.ParseTrustedProxies([]string{"10.0.0.0/8"})
	if err != nil {
		t.Fatal(err)
	}
	var seen []string
	s := &Server{peerBudget: requestbudget.New(1, 16, time.Minute), trustedProxies: proxies,
		active: &runtimeGeneration{handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { seen = append(seen, requestbudget.Client(r)) })}}
	h := s.Handler()
	call := func(remote, forwarded string) int {
		r := httptest.NewRequest("GET", "/api/v2/self", nil)
		r.RemoteAddr = remote
		if forwarded != "" {
			r.Header.Set("X-Forwarded-For", forwarded)
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w.Code
	}
	if call("10.1.1.1:443", "203.0.113.1") != 200 || call("10.1.1.1:443", "203.0.113.2") != 200 {
		t.Fatal("two clients behind one trusted proxy shared a budget")
	}
	if call("10.1.1.1:443", "203.0.113.1") != http.StatusTooManyRequests {
		t.Fatal("a client's own budget was not applied behind the proxy")
	}
	if call("198.51.100.9:5000", "203.0.113.3") != 200 || call("198.51.100.9:5000", "203.0.113.4") != http.StatusTooManyRequests {
		t.Fatal("an untrusted peer chose its admission key")
	}
	if len(seen) != 3 || seen[0] != "203.0.113.1" || seen[1] != "203.0.113.2" || seen[2] != "198.51.100.9" {
		t.Fatalf("resolved keys reaching handlers = %v", seen)
	}
}

// A server-side Explorer sends every user's request from one address. Listed
// in ingress.trustedProxies, it names each user in X-Forwarded-For; the edge
// budget then applies per user, an entry with a port still names its user,
// and one IPv6 host rotating inside its /64 stays one client.
func TestPeerBudgetAppliesPerUserAnExplorerForwards(t *testing.T) {
	proxies, err := requestbudget.ParseTrustedProxies([]string{"10.2.0.5"})
	if err != nil {
		t.Fatal(err)
	}
	var seen []string
	s := &Server{peerBudget: requestbudget.New(1, 16, time.Minute), trustedProxies: proxies,
		active: &runtimeGeneration{handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { seen = append(seen, requestbudget.Client(r)) })}}
	h := s.Handler()
	call := func(forwarded string) int {
		r := httptest.NewRequest("GET", "/api/v2/explorer/blocks", nil)
		r.RemoteAddr = "10.2.0.5:40000"
		r.Header.Set("X-Forwarded-For", forwarded)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w.Code
	}
	if call("203.0.113.1:51234") != 200 || call("[2001:db8:1:2::1]:443") != 200 || call("2001:db8:1:3::1") != 200 {
		t.Fatal("distinct users behind the Explorer shared a budget")
	}
	if call("203.0.113.1:60000") != http.StatusTooManyRequests || call("2001:db8:1:2::2") != http.StatusTooManyRequests {
		t.Fatal("a user escaped its budget by changing port or rotating inside its /64")
	}
	if len(seen) != 3 || seen[0] != "203.0.113.1" || seen[1] != "2001:db8:1:2::/64" || seen[2] != "2001:db8:1:3::/64" {
		t.Fatalf("resolved keys reaching handlers = %v", seen)
	}
}

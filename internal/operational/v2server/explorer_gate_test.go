package v2server

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	f "privacy-proxy/internal/brokertest"
	df "privacy-proxy/internal/disclosuretest"
	"privacy-proxy/internal/identity"
	"privacy-proxy/internal/operational/rpcactivity"
	"privacy-proxy/internal/selfhttp"
)

// A sealed generation is served through the Explorer token gate on both the
// fixed and the reloadable serving path.
func TestGenerationServesThroughExplorerGateOnBothPaths(t *testing.T) {
	core := f.Snapshot(t, nil)
	now := time.Now().Unix()
	explorer := f.HumanAccess(t, core, identity.ExplorerAudience("core"), now, "Reader")
	coreToken := f.HumanAccess(t, core, "core", now, "Reader")
	mux := http.NewServeMux()
	reached := map[string]int{}
	for name, pattern := range map[string]string{"self": selfhttp.Path, "rpc": rpcactivity.OrganizationPattern, "access-logs": "GET /api/v2/orgs/{orgId}/access-logs"} {
		name := name
		mux.HandleFunc(pattern, func(w http.ResponseWriter, _ *http.Request) { reached[name]++; w.WriteHeader(299) })
	}
	g := &runtimeGeneration{core: core, mux: mux}
	if err := g.sealRoutes(time.Now); err != nil {
		t.Fatal(err)
	}
	fixed := &Server{active: g}
	reloadable := &Server{reloadDirectory: t.TempDir(), active: g}
	reloadable.gate.active = g
	rpc := func(method string) []byte {
		raw, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": 1, "method": method, "params": []any{}})
		return raw
	}
	for name, server := range map[string]*Server{"fixed": fixed, "reloadable": reloadable} {
		t.Run(name, func(t *testing.T) {
			for _, tc := range []struct {
				method, path, token string
				body                []byte
				want                int
			}{
				{"GET", selfhttp.Path, explorer, nil, 299},
				{"POST", "/rpc/" + df.Org, explorer, rpc("eth_chainId"), 299},
				{"POST", "/rpc/" + df.Org, explorer, rpc("eth_sendRawTransaction"), http.StatusForbidden},
				{"GET", "/api/v2/orgs/" + df.Org + "/access-logs", explorer, nil, http.StatusForbidden},
				{"POST", "/rpc/" + df.Org, coreToken, rpc("eth_sendRawTransaction"), 299},
				{"GET", "/api/v2/orgs/" + df.Org + "/access-logs", coreToken, nil, 299},
			} {
				r := httptest.NewRequest(tc.method, "https://ops.test"+tc.path, bytes.NewReader(tc.body))
				r.Header.Set("Authorization", "Bearer "+tc.token)
				w := httptest.NewRecorder()
				server.Handler().ServeHTTP(w, r)
				if w.Code != tc.want {
					t.Fatalf("%s %s: status %d, want %d", tc.method, tc.path, w.Code, tc.want)
				}
			}
		})
	}
	if reached["self"] != 2 || reached["rpc"] != 4 || reached["access-logs"] != 2 {
		t.Fatal("unexpected handler calls", reached)
	}
}

package selfhttp

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	f "privacy-proxy/internal/brokertest"
	"privacy-proxy/internal/identity"
)

// Own self serves the Explorer read token; the method catalog does not, even
// when a request reaches the handler without the route gate.
func TestExplorerTokenReadsOwnSelfButNotTheMethodCatalog(t *testing.T) {
	snapshot := f.Snapshot(t, nil)
	h, err := New(Config{Snapshot: snapshot, Origin: "https://ops.test", Clock: func() time.Time { return time.Unix(testNow, 0) }})
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewTLSServer(h)
	defer server.Close()
	explorer := f.HumanAccess(t, snapshot, identity.ExplorerAudience("core"), testNow, "Admin")
	core := f.HumanAccess(t, snapshot, "core", testNow, "Admin")
	for _, tc := range []struct {
		path, token string
		want        int
	}{{Path, explorer, 200}, {MethodCatalogPath, explorer, 401}, {MethodCatalogPath, core, 200}} {
		r, _ := http.NewRequest("GET", server.URL+tc.path, nil)
		r.Host = "ops.test"
		r.Header.Set("Authorization", "Bearer "+tc.token)
		res, err := server.Client().Do(r)
		if err != nil {
			t.Fatal(err)
		}
		res.Body.Close()
		if res.StatusCode != tc.want {
			t.Fatalf("%s status %d, want %d", tc.path, res.StatusCode, tc.want)
		}
	}
}

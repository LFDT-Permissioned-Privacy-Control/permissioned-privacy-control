package rpcengine

import (
	"testing"
	"time"

	f "privacy-proxy/internal/disclosuretest"
	"privacy-proxy/internal/runtimepolicy"
)

// The engine check limits an Explorer read token on the RPC route to the
// shared list. Explorer page operations choose a fixed method themselves and
// are exempt; only this package can mark a read as such.
func TestExplorerMethodAllowedOnlyForListOrPageReads(t *testing.T) {
	snapshot := f.Snapshot(t, nil)
	factory, err := runtimepolicy.NewFactory(snapshot, func() time.Time { return time.Unix(f.Now, 0) })
	if err != nil {
		t.Fatal(err)
	}
	explorer, err := factory.BuildAllowingExplorer(f.ExplorerToken(t, snapshot, f.Subject, "Auditor"))
	if err != nil || !explorer.ExplorerRead() {
		t.Fatal("Explorer view", err)
	}
	core, err := factory.Build(f.Token(t, snapshot, f.Subject, "Auditor"))
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		view   *runtimepolicy.View
		method string
		page   bool
		want   bool
	}{
		{explorer, "eth_call", false, true},
		{explorer, "eth_getLogs", false, false},
		{explorer, "eth_blockNumber", false, false},
		{explorer, "ETH_CALL", false, false},
		{explorer, "eth_blockNumber", true, true},
		{core, "eth_getLogs", false, true},
		{core, "eth_blockNumber", false, true},
	} {
		if got := explorerMethodAllowed(tc.view, tc.method, tc.page); got != tc.want {
			t.Fatalf("%s page=%v explorer=%v: got %v", tc.method, tc.page, tc.view.ExplorerRead(), got)
		}
	}
	for _, values := range [][]string{nil, {"Bearer x"}, {"bearer x"}, {"Bearer a", "Bearer b"}} {
		if MetadataAuthorization(values).page {
			t.Fatal("request headers marked a page read")
		}
	}
	if a := MetadataAuthorization([]string{"Bearer x"}).explorerPage(); !a.page || a.token != "x" || a.kind != 2 {
		t.Fatal("page marker changed the assertion")
	}
}

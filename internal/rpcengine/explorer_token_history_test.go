package rpcengine_test

import (
	"bytes"
	"encoding/json"
	"testing"

	f "privacy-proxy/internal/disclosuretest"
)

// History reads return the same filtered result for the Explorer read token
// as for the user's Core token: the token changes where it is accepted, not
// what the actor may see.
func TestHistoryEngineExplorerTokenSeesExactlyTheCoreResult(t *testing.T) {
	x := newHistoryEngineFixture(t, false, false, historyABI)
	e := x.engine(t)
	core := f.Token(t, x.config.Snapshot, f.Subject, "Auditor")
	explorer := f.ExplorerToken(t, x.config.Snapshot, f.Subject, "Auditor")
	for _, tc := range []struct{ method, params string }{
		{"eth_getTransactionByHash", `["` + x.txs[0].Hash().Hex() + `"]`},
		{"eth_getTransactionReceipt", `["` + x.txs[0].Hash().Hex() + `"]`},
		{"eth_getBlockByNumber", `["latest",false]`},
		{"eth_getTransactionByHash", `["` + x.txs[1].Hash().Hex() + `"]`},
	} {
		t.Run(tc.method, func(t *testing.T) {
			got := historyResponse(t, e, explorer, f.Org, tc.method, tc.params, `1`)
			want := historyResponse(t, e, core, f.Org, tc.method, tc.params, `1`)
			if got["error"] != nil || !bytes.Equal(got["result"], want["result"]) {
				t.Fatal("Explorer token history result differs", string(got["error"]), string(got["result"]), string(want["result"]))
			}
		})
	}
}

// History methods outside the shared Explorer list are refused at the engine
// for an Explorer read token; the Core token keeps them.
func TestHistoryEngineRefusesUnlistedMethodsForExplorerToken(t *testing.T) {
	x := newHistoryEngineFixture(t, false, false, historyABI)
	e := x.engine(t)
	core := f.Token(t, x.config.Snapshot, f.Subject, "Auditor")
	explorer := f.ExplorerToken(t, x.config.Snapshot, f.Subject, "Auditor")
	hash := x.node.Hash().Hex()
	for _, tc := range []struct{ method, params string }{
		{"eth_getLogs", `[{"fromBlock":"0x1","toBlock":"0x1"}]`},
		{"eth_getBlockByHash", `["` + hash + `",true]`},
		{"eth_getBlockReceipts", `["0x1"]`},
		{"eth_getTransactionByBlockNumberAndIndex", `["0x1","0x0"]`},
	} {
		t.Run(tc.method, func(t *testing.T) {
			got := historyResponse(t, e, explorer, f.Org, tc.method, tc.params, `1`)
			var refusal struct {
				Code int `json:"code"`
			}
			if got["error"] == nil || json.Unmarshal(got["error"], &refusal) != nil || refusal.Code != -32001 || got["result"] != nil {
				t.Fatal("Explorer token read an unlisted history method", string(got["result"]))
			}
			if want := historyResponse(t, e, core, f.Org, tc.method, tc.params, `1`); want["error"] != nil {
				t.Fatal("Core token lost a history method", string(want["error"]))
			}
		})
	}
}

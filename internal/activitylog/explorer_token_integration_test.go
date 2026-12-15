package activitylog_test

import (
	"encoding/hex"
	"encoding/json"
	"math/big"
	"strings"
	"testing"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/crypto"

	"privacy-proxy/internal/identity"
	"privacy-proxy/internal/identitytest"
	"privacy-proxy/internal/rpcengine"
	"privacy-proxy/internal/rpcexecution"
)

// The native engine serves simulation and submission. An Explorer read token
// may simulate (eth_call, eth_estimateGas) but never reaches node signing or
// raw submission, even when a request bypasses the HTTP route gate.
func TestExplorerTokenSimulatesButNeverSignsOrSubmits(t *testing.T) {
	d := rawPostgres(t)
	if _, err := d.owner.Exec(t.Context(), `CREATE ROLE raw_observer LOGIN PASSWORD 'raw-test-only';CREATE ROLE raw_facts LOGIN PASSWORD 'raw-test-only'`); err != nil {
		t.Fatal(err)
	}
	f := utilityFixture()
	f.groups[0].AllowedMethods = append(f.groups[0].AllowedMethods, "eth_call", "eth_sendRawTransaction")
	u := &utilityActivityNode{t: t}
	n := &node{utility: u, nonce: "0x9"}
	engine, core, _, _ := mountedRawEngine(t, f, n, d, false, creationMountOptions{configure: func(o *rpcengine.RawOptions) {
		o.Utilities = &rpcengine.ExecutionUtilityOptions{NodeSigning: true, Limits: rpcexecution.DefaultUtilityLimits()}
	}})
	defer engine.Close()
	explorer, err := identitytest.WithAudience(core, identity.ExplorerAudience("core"), "k1", signingKey())
	if err != nil {
		t.Fatal(err)
	}
	decode := func(raw []byte, err error) *rpcengine.RPCError {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
		var wire struct {
			Result json.RawMessage
			Error  *rpcengine.RPCError
		}
		if json.Unmarshal(raw, &wire) != nil {
			t.Fatal(string(raw))
		}
		return wire.Error
	}
	broadcasts := func() int {
		methods, _ := n.counts()
		count := 0
		for _, name := range methods {
			if name == "eth_sendRawTransaction" {
				count++
			}
		}
		return count
	}
	body := func(method string) []byte {
		return []byte(`{"id":1,"method":"` + method + `","params":[{"from":"` + signedValue(t, 9).Signer().Hex() + `","to":"` + addressA + `","input":"0x0102","gas":"0x186a0"}]}`)
	}
	utility := func(token, method string) (*rpcengine.RPCError, rpcengine.CompletionClass) {
		t.Helper()
		result := engine.UtilityObserved(t.Context(), token, orgA, body(method))
		m, err := result.MetadataFor(engine)
		if err != nil {
			t.Fatal(err)
		}
		return decode(result.MarshalResponseFor(engine)), m.Class
	}
	if e, _ := utility(explorer, "eth_estimateGas"); e != nil {
		t.Fatal("Explorer token could not estimate gas", e)
	}
	if e, class := utility(explorer, "eth_sendTransaction"); e == nil || class != rpcengine.UnauthenticatedCompletion || u.signs != 0 || broadcasts() != 0 {
		t.Fatal("Explorer token reached node signing", e, class, u.signs)
	}
	key, _ := crypto.HexToECDSA(strings.Repeat("0", 63) + "1")
	tx, err := types.SignTx(types.NewTransaction(9, common.HexToAddress(addressA), big.NewInt(1), 100000, big.NewInt(1), []byte{1, 2}), types.LatestSignerForChainID(big.NewInt(1)), key)
	if err != nil {
		t.Fatal(err)
	}
	encoded, _ := tx.MarshalBinary()
	raw := []byte(`{"jsonrpc":"2.0","id":2,"method":"eth_sendRawTransaction","params":["0x` + hex.EncodeToString(encoded) + `"]}`)
	submit := engine.SubmitRawObserved(t.Context(), explorer, orgA, raw)
	m, err := submit.MetadataFor(engine)
	if e := decode(submit.MarshalResponseFor(engine)); err != nil || e == nil || m.Class != rpcengine.UnauthenticatedCompletion || broadcasts() != 0 {
		t.Fatal("Explorer token submitted a raw transaction", e, m.Class, err)
	}
	call := engine.CallObserved(t.Context(), explorer, orgA, []byte(`{"jsonrpc":"2.0","id":3,"method":"eth_call","params":[{"to":"`+addressA+`","input":"0x0102"},"latest"]}`))
	m, err = call.MetadataFor(engine)
	if err != nil || m.Class == rpcengine.UnauthenticatedCompletion || m.ActorID == "" {
		t.Fatal("Explorer token could not authenticate eth_call", m.Class, err)
	}
	// The same node-signed request with the Core token is unchanged.
	if e, _ := utility(core, "eth_sendTransaction"); e != nil || u.signs != 1 || broadcasts() != 1 {
		t.Fatal("Core token node signing changed", e, u.signs)
	}
}

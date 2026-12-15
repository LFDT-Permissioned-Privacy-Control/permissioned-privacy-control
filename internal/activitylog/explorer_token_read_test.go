package activitylog_test

import (
	"sync/atomic"
	"testing"

	d "privacy-proxy/internal/disclosuretest"
	"privacy-proxy/internal/identity"
	"privacy-proxy/internal/identitytest"
	"privacy-proxy/internal/rpcengine"
)

// The metadata and state engines serve the Explorer's chain reads with the
// same authority for the Explorer read token as for the user's Core token.
func TestExplorerTokenReadsMetadataAndAccountState(t *testing.T) {
	n := newMetadataNode(t)
	f := metadataFixture()
	snapshot := f.load(t)
	var clock atomic.Int64
	clock.Store(now)
	metadata := metadataEngine(t, metadataConfig(t, n, snapshot, &clock, []string{}))
	core := token(t, snapshot, []string{reader})
	explorer, err := identitytest.WithAudience(core, identity.ExplorerAudience("core"), "k1", signingKey())
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct{ method, params string }{{"eth_chainId", "[]"}, {"net_version", "[]"}, {"eth_gasPrice", "[]"}, {"eth_maxPriorityFeePerGas", "[]"}, {"eth_feeHistory", `[1,"latest",[]]`}} {
		t.Run(tc.method, func(t *testing.T) {
			r, wire := metadataQuery(t, metadata, []string{"Bearer " + explorer}, orgA, metadataRequest(tc.method, tc.params))
			m, _ := r.MetadataFor(metadata)
			c, _ := metadataQuery(t, metadata, []string{"Bearer " + core}, orgA, metadataRequest(tc.method, tc.params))
			cm, _ := c.MetadataFor(metadata)
			if m.Class != rpcengine.SuccessfulCompletion || m.ActorID != cm.ActorID || m.OrganizationID != cm.OrganizationID {
				t.Fatal("Explorer token metadata read", m, string(wire))
			}
		})
	}
	sn := stateNode(t)
	var stateClock atomic.Int64
	stateClock.Store(d.Now)
	stateSnapshot := stateReadSnapshot(t, nil)
	state := stateEngine(t, stateConfig(t, sn, stateSnapshot, &stateClock))
	stateExplorer := d.ExplorerToken(t, stateSnapshot, d.Subject, "Admin")
	for _, method := range []string{"eth_getBalance", "eth_getCode", "eth_getTransactionCount"} {
		t.Run(method, func(t *testing.T) {
			r, wire := stateQuery(t, state, []string{"Bearer " + stateExplorer}, d.Org, method, `["`+addressA+`","latest"]`)
			m, _ := r.MetadataFor(state)
			if m.Class != rpcengine.SuccessfulCompletion || m.ActorID != d.Actor(d.Subject) || m.OrganizationID != d.Org {
				t.Fatal("Explorer token state read", m, string(wire))
			}
		})
	}
}

// Methods outside the shared Explorer list are refused at the engine for an
// Explorer read token, even when the HTTP route gate is bypassed. The Core
// token keeps its access.
func TestExplorerTokenRefusedForUnlistedMetadataAndStateMethods(t *testing.T) {
	n := newMetadataNode(t)
	f := metadataFixture()
	snapshot := f.load(t)
	var clock atomic.Int64
	clock.Store(now)
	metadata := metadataEngine(t, metadataConfig(t, n, snapshot, &clock, []string{}))
	core := token(t, snapshot, []string{reader})
	explorer, err := identitytest.WithAudience(core, identity.ExplorerAudience("core"), "k1", signingKey())
	if err != nil {
		t.Fatal(err)
	}
	for _, method := range []string{"eth_blockNumber", "eth_syncing", "eth_accounts", "web3_clientVersion", "ETH_CHAINID"} {
		t.Run(method, func(t *testing.T) {
			before := n.count()
			r, wire := metadataQuery(t, metadata, []string{"Bearer " + explorer}, orgA, metadataRequest(method, "[]"))
			m, _ := r.MetadataFor(metadata)
			if m.Class != rpcengine.DeniedCompletion || n.count() != before {
				t.Fatal("Explorer token reached an unlisted metadata method", m.Class, string(wire))
			}
			requireMetadataCode(t, wire, -32001)
			c, _ := metadataQuery(t, metadata, []string{"Bearer " + core}, orgA, metadataRequest(method, "[]"))
			if cm, _ := c.MetadataFor(metadata); cm.Class == rpcengine.DeniedCompletion || cm.Class == rpcengine.UnauthenticatedCompletion {
				t.Fatal("Core token lost a metadata method", cm.Class)
			}
		})
	}
	sn := stateNode(t)
	var stateClock atomic.Int64
	stateClock.Store(d.Now)
	stateSnapshot := stateReadSnapshot(t, nil)
	state := stateEngine(t, stateConfig(t, sn, stateSnapshot, &stateClock))
	for _, tc := range []struct{ method, params string }{{"eth_getStorageAt", `["` + addressA + `","` + stateInfra + `","latest"]`}, {"eth_getProof", `["` + addressA + `",[],"latest"]`}} {
		t.Run(tc.method, func(t *testing.T) {
			before := sn.count()
			r, wire := stateQuery(t, state, []string{"Bearer " + d.ExplorerToken(t, stateSnapshot, d.Subject, "Admin")}, d.Org, tc.method, tc.params)
			m, _ := r.MetadataFor(state)
			if m.Class != rpcengine.DeniedCompletion || sn.count() != before {
				t.Fatal("Explorer token reached an unlisted state method", m.Class, string(wire))
			}
			c, _ := stateQuery(t, state, []string{"Bearer " + d.Token(t, stateSnapshot, d.Subject, "Admin")}, d.Org, tc.method, tc.params)
			if cm, _ := c.MetadataFor(state); cm.Class != rpcengine.SuccessfulCompletion {
				t.Fatal("Core token lost a state method", cm.Class)
			}
		})
	}
}

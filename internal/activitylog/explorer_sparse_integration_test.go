package activitylog_test

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/crypto"
	"github.com/google/uuid"
	"privacy-proxy/internal/activitymethoddata"
	a "privacy-proxy/internal/admission"
	f "privacy-proxy/internal/disclosuretest"
	"privacy-proxy/internal/historyfacts"
	"privacy-proxy/internal/indexertest"
	"privacy-proxy/internal/operational/admissionsql"
	"privacy-proxy/internal/operational/rpcactivity"
	"privacy-proxy/internal/policybundle"
	"privacy-proxy/internal/rpcengine"
	"privacy-proxy/internal/rpcexecution"
	"privacy-proxy/internal/rpchistorypolicy"
	"privacy-proxy/internal/rpcmetadatapolicy"
	"privacy-proxy/internal/rpcstatepolicy"
)

// A viewer who can see a few old transactions behind many newer hidden ones
// must still reach them by paging the network-wide list, as in V1.
func TestExplorerActualSparseVisibleHistoryBehindHiddenRows(t *testing.T) {
	hidden := common.HexToAddress("0x987654")
	token := common.HexToAddress("0x7777")
	own := crypto.PubkeyToAddress(f.HistoryKey(1).PublicKey)
	contract := common.HexToAddress("0x123456")
	for _, test := range []struct {
		name          string
		strict, admin bool
		newerHidden   uint64
		newerTo       common.Address
		wantPositions []int
		maxPages      int
	}{
		// Control: with nothing hidden in front, today's single raw page already
		// finds every visible row. It proves the fixture, not the fix.
		{"standard-control", false, false, 0, hidden, []int{6, 5, 4, 3, 2, 1, 0}, 1},
		{"standard", false, false, 150, hidden, []int{6, 5, 4, 3, 2, 1, 0}, 1},
		{"strict", true, false, 150, hidden, []int{4, 3, 2, 1, 0}, 1},
		// Outsiders calling a contract the viewer may read but does not
		// administer: G10 drops those rows, so they must not be fetched either.
		// One page, no empty pages that would reveal their volume.
		{"standard-granted-contract-traffic", false, false, 150, contract, []int{6, 5, 4, 3, 2, 1, 0}, 1},
		// An org admin keeps them (the G10 admin exemption): every row is listed,
		// including a block with more candidates than one parent batch (256).
		{"standard-admin-contract-traffic", false, true, 300, contract, nil, 13},
	} {
		t.Run(test.name, func(t *testing.T) {
			// tx_index order (oldest first): five own rows, a hidden-sender tx
			// whose token Transfer pays the viewer, a row shared with the viewer,
			// then newer rows from an outsider.
			var txs []*types.Transaction
			for n := uint64(0); n < 5; n++ {
				txs = append(txs, f.HistoryTransaction(t, 1, n, hidden))
			}
			txs = append(txs, f.HistoryTransaction(t, 3, 0, token), f.HistoryTransaction(t, 2, 0, hidden))
			for n := uint64(1); n <= test.newerHidden; n++ {
				txs = append(txs, f.HistoryTransaction(t, 3, n, test.newerTo))
			}
			positions := test.wantPositions
			if positions == nil {
				for i := len(txs) - 1; i >= 0; i-- {
					positions = append(positions, i)
				}
			}
			want := []string{}
			for _, i := range positions {
				want = append(want, strings.ToLower(txs[i].Hash().Hex()))
			}
			get := sparseExplorerFixture(t, test.strict, test.admin, txs, own, hidden, token, contract, 5, 6)
			got, pages := walkExplorerTransactions(t, get, 25)
			if strings.Join(got, ",") != strings.Join(want, ",") {
				t.Fatalf("visible history behind hidden rows\n got %v\nwant %v", got, want)
			}
			if pages > test.maxPages {
				t.Fatalf("%d pages for %d rows: hidden rows were paged over", pages, len(got))
			}
		})
	}
}

// The default limit (100) is larger than one page can carry. A viewer who sees
// every row must still receive a continuation and reach every row once.
func TestExplorerActualLimitAbovePageCapacityContinues(t *testing.T) {
	hidden := common.HexToAddress("0x987654")
	own := crypto.PubkeyToAddress(f.HistoryKey(1).PublicKey)
	var txs []*types.Transaction
	for n := uint64(0); n < 120; n++ {
		txs = append(txs, f.HistoryTransaction(t, 1, n, hidden))
	}
	get := sparseExplorerFixture(t, false, false, txs, own, hidden, common.Address{}, common.Address{}, -1, -1)
	got, _ := walkExplorerTransactions(t, get, 100)
	if len(got) != len(txs) {
		t.Fatalf("walked %d of %d visible rows", len(got), len(txs))
	}
	seen := map[string]bool{}
	for _, h := range got {
		if seen[h] {
			t.Fatal("row returned twice", h)
		}
		seen[h] = true
	}
}

type explorerGet func(path string) (int, []byte)

// walkExplorerTransactions follows continuations until the server stops
// offering one, returning every row hash in delivery order and the page count.
func walkExplorerTransactions(t *testing.T, get explorerGet, limit int) ([]string, int) {
	t.Helper()
	path := "/api/v2/explorer/transactions?limit=" + itoa(limit)
	out := []string{}
	for pages := 0; ; pages++ {
		if pages > 50 {
			t.Fatal("pagination did not terminate")
		}
		status, body := get(path)
		var page struct {
			Items []struct{ Hash string }
			Page  struct {
				Next    string
				HasMore *bool
			}
		}
		if status != 200 || json.Unmarshal(body, &page) != nil {
			t.Fatal("transactions page", status, string(body))
		}
		for _, item := range page.Items {
			out = append(out, item.Hash)
		}
		if page.Page.Next == "" {
			if page.Page.HasMore == nil || *page.Page.HasMore {
				t.Fatal("terminal page must say hasMore=false", string(body))
			}
			return out, pages + 1
		}
		if len(page.Items) == 0 {
			t.Fatal("empty page with a continuation reveals hidden rows", string(body))
		}
		path = "/api/v2/explorer/transactions?limit=" + itoa(limit) + "&cursor=" + url.QueryEscape(page.Page.Next)
	}
}

func itoa(n int) string {
	raw, _ := json.Marshal(n)
	return string(raw)
}

// sparseExplorerFixture serves the given transactions in block 1 (tx_index =
// slice position) through the real indexer, wallet, share store and node.
// HistoryKey(1) is the viewer's linked wallet. unionAt, when >= 0, is a
// transaction to the other organization's registered token whose Transfer
// event pays the viewer. sharedAt, when >= 0, is shared with the viewer.
// granted, when non-zero, is an org contract the Auditor group may read but
// does not administer. admin selects an org-admin viewer instead of Auditor.
func sparseExplorerFixture(t *testing.T, strict, admin bool, txs []*types.Transaction, own, hidden, token, granted common.Address, unionAt, sharedAt int) explorerGet {
	t.Helper()
	indexertest.Require(t)
	d := rawPostgres(t)
	ctx := t.Context()
	for _, role := range []string{"history_observer", "history_facts"} {
		if _, err := d.owner.Exec(ctx, `CREATE ROLE `+role+` LOGIN NOINHERIT PASSWORD 'raw-test-only'`); err != nil {
			t.Fatal(err)
		}
	}
	if err := admissionsql.MigrateCreationObserver(ctx, d.ownerDSN, "raw_app", "raw_reader", "raw_retention", "history_observer", "history_facts"); err != nil {
		t.Fatal(err)
	}
	transferSig := crypto.Keccak256Hash([]byte("Transfer(address,address,uint256)"))
	transfer := &types.Log{Address: token, Topics: []common.Hash{transferSig, common.BytesToHash(hidden.Bytes()), common.BytesToHash(own.Bytes())}, Data: common.LeftPadBytes([]byte{0xab}, 32)}
	logsByTx := make([][]*types.Log, len(txs))
	if unionAt >= 0 {
		logsByTx[unionAt] = []*types.Log{transfer}
	}
	node := f.NewHistoryNode(t, txs, logsByTx)
	network := node.Network()
	var instant atomic.Int64
	instant.Store(f.Now)
	clock := func() time.Time { return time.Unix(instant.Load(), 0) }
	src := f.DefaultStateFixture(t)
	src.HistoryConsumer = true
	if strict {
		src.ReadProfile = "strict"
	}
	if unionAt >= 0 {
		other := f.ReadContract(token.Hex())
		other.ABI = json.RawMessage(`[{"anonymous":false,"type":"event","name":"Transfer","inputs":[{"name":"from","type":"address","indexed":true},{"name":"to","type":"address","indexed":true},{"name":"value","type":"uint256","indexed":false}]}]`)
		other.ID = "77777777-7777-7777-7777-777777777777"
		other.ReadGrants = []policybundle.ReadGrant{}
		src.Contracts[f.OtherOrg] = append(src.Contracts[f.OtherOrg], other)
	}
	if granted != (common.Address{}) {
		src.Contracts[f.Org] = append(src.Contracts[f.Org], f.ReadContract(granted.Hex()))
	}
	snapshot := f.StateSnapshot(t, src)
	subject, role := f.Subject, "Auditor"
	if admin {
		subject, role = f.AdminSubject, "Admin"
	}
	tok := f.Token(t, snapshot, subject, role)
	if _, err := d.owner.Exec(ctx, `CREATE DATABASE history_wallet_test`); err != nil {
		t.Fatal(err)
	}
	walletURL, _ := url.Parse(d.ownerDSN)
	walletURL.Path = "/history_wallet_test"
	wallet := f.ActualWalletFixture(t, ctx, walletURL.String(), snapshot, network, clock)
	wallet.Link(t, ctx, tok, f.HistoryKey(1))
	state := a.ExpectedState{Generation: uuid.NewString(), Coverage: admissionsql.EmptyCoverage()}
	nb := a.NetworkBinding{Environment: network.Environment, ChainID: network.ChainID, GenesisHash: network.GenesisHash, DeploymentID: network.DeploymentID}
	if err := admissionsql.BootstrapEmpty(ctx, d.ownerDSN, nb, state.Generation); err != nil {
		t.Fatal(err)
	}
	app, err := admissionsql.Open(ctx, d.appDSN)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(app.Close)
	readerURL, _ := url.Parse(d.ownerDSN)
	readerURL.User = url.UserPassword("raw_reader", "raw-test-only")
	readerStore, err := admissionsql.OpenReader(ctx, readerURL.String())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(readerStore.Close)
	shareBinding := historyfacts.ShareBinding{Network: network, State: state, SchemaProfile: historyfacts.ShareSchemaProfile}
	shares, err := admissionsql.NewShareReader(readerStore, shareBinding)
	if err != nil {
		t.Fatal(err)
	}
	if sharedAt >= 0 {
		key, _ := nb.Key()
		recipients, digest, _ := a.NormalizeRecipients([]string{f.Actor(subject)})
		scope := a.Scope{Network: key, Hash: txs[sharedAt].Hash(), Actor: f.Actor(f.Subject), Organization: f.Org, State: state}
		share := a.Share{Network: key, Hash: scope.Hash, Actor: scope.Actor, Organization: scope.Organization, Recipients: recipients, RecipientDigest: digest, DeclaredAt: clock(), Witness: a.Witness{AnchorHash: node.Hash(), AnchorNumber: 1, AnchorTimestamp: uint64(f.Now), ManifestDigest: a.Digest{2}, WalletVersion: a.Digest{3}, WalletEvidenceAt: clock()}}
		receipt, err := app.WithRawTransaction(ctx, scope, func(tx a.RawTx) (a.CommitKind, error) { return a.CommitAllow, tx.PutShare(share) })
		if err != nil || !receipt.Committed {
			t.Fatal("actual immutable share commit", err)
		}
	}
	policyRaw, _ := json.Marshal(rpchistorypolicy.Source{APIVersion: rpchistorypolicy.APIVersion, Kind: rpchistorypolicy.Kind, BundleManifestDigest: string(snapshot.Metadata().ManifestDigest), AnonymousMethods: []string{}})
	policy, err := rpchistorypolicy.Compile(policyRaw, rpchistorypolicy.Digest(sha256.Sum256(policyRaw)))
	if err != nil {
		t.Fatal(err)
	}
	limits := rpcexecution.DefaultHistoryReadLimits()
	client := func(org string) *rpcexecution.HistoryReadClient {
		c, err := rpcexecution.NewHistoryReadClient(node.Transport(), node.Source(org), rpcexecution.Credential{}, limits)
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	history, err := rpcengine.NewHistory(rpcengine.HistoryConfig{Snapshot: snapshot, Policy: policy, Network: network, Default: client(""), Clients: map[rpcengine.HistoryBindingKey]*rpcexecution.HistoryReadClient{{OrganizationID: f.Org}: client(f.Org), {OrganizationID: f.OtherOrg}: client(f.OtherOrg)}, Wallets: wallet.Resolver, WalletBinding: wallet.Binding, WalletState: wallet.State, Shares: shares, ShareExpected: shareBinding, QueryLimits: limits, Clock: clock})
	if err != nil {
		t.Fatal(err)
	}
	metadataRaw, _ := json.Marshal(rpcmetadatapolicy.Source{APIVersion: rpcmetadatapolicy.APIVersion, Kind: rpcmetadatapolicy.Kind, BundleManifestDigest: string(snapshot.Metadata().ManifestDigest), AnonymousMethods: []string{}})
	metadataPolicy, err := rpcmetadatapolicy.Compile(metadataRaw, rpcmetadatapolicy.Digest(sha256.Sum256(metadataRaw)))
	if err != nil {
		t.Fatal(err)
	}
	metaClient, err := rpcexecution.NewMetadataClient(node.Transport(), rpcexecution.MetadataSource{Network: network, URL: node.Source("").URL, AllowUnauthenticated: true}, rpcexecution.Credential{}, rpcexecution.DefaultMetadataLimits())
	if err != nil {
		t.Fatal(err)
	}
	metadata, err := rpcengine.NewMetadata(rpcengine.MetadataConfig{Snapshot: snapshot, Policy: metadataPolicy, Network: network, Default: metaClient, Clients: map[rpcengine.MetadataBindingKey]*rpcexecution.MetadataClient{{OrganizationID: f.Org}: metaClient, {OrganizationID: f.OtherOrg}: metaClient}, QueryLimits: rpcexecution.DefaultMetadataLimits(), Clock: clock})
	if err != nil {
		t.Fatal(err)
	}
	activity := setupActivityDatabase(t, network)
	stateRaw, _ := json.Marshal(rpcstatepolicy.Source{APIVersion: rpcstatepolicy.APIVersion, Kind: rpcstatepolicy.Kind, BundleManifestDigest: string(snapshot.Metadata().ManifestDigest), AnonymousMethods: []string{}, PreRegisteredAddresses: []rpcstatepolicy.PreRegisteredAddress{}})
	statePolicy, err := rpcstatepolicy.Compile(stateRaw, rpcstatepolicy.Digest(sha256.Sum256(stateRaw)))
	if err != nil {
		t.Fatal(err)
	}
	stateClient, err := rpcexecution.NewStateClient(node.Transport(), rpcexecution.MetadataSource{Network: network, URL: node.Source("").URL, AllowUnauthenticated: true}, rpcexecution.Credential{}, rpcexecution.DefaultStateLimits())
	if err != nil {
		t.Fatal(err)
	}
	stateEngine, err := rpcengine.NewState(rpcengine.StateConfig{Snapshot: snapshot, Policy: statePolicy, Network: network, Default: stateClient, Clients: map[rpcengine.StateBindingKey]*rpcexecution.StateClient{{OrganizationID: f.Org}: stateClient, {OrganizationID: f.OtherOrg}: stateClient}, QueryLimits: rpcexecution.DefaultStateLimits(), Clock: clock})
	if err != nil {
		t.Fatal(err)
	}
	index, indexOwner, binding := actualExplorerIndex(t, d.owner, d.ownerDSN, network, nil, false)
	if _, err = indexOwner.Exec(ctx, `UPDATE blocks SET hash=$1,gas_used=$2,transaction_count=$3 WHERE number=1`, strings.ToLower(node.Hash().Hex()), 21000*len(txs), len(txs)); err != nil {
		t.Fatal(err)
	}
	for i, tx := range txs {
		sender, err := types.Sender(types.LatestSignerForChainID(tx.ChainId()), tx)
		if err != nil {
			t.Fatal(err)
		}
		_, err = indexOwner.Exec(ctx, `INSERT INTO transactions(hash,block_number,tx_index,from_address,to_address,value,gas_used,gas_price,status,input_data,nonce)VALUES($1,1,$2,$3,$4,$5,21000,1,1,$6,$7)`, strings.ToLower(tx.Hash().Hex()), i, strings.ToLower(sender.Hex()), strings.ToLower(tx.To().Hex()), tx.Value().String(), common.Bytes2Hex(tx.Data()), int64(tx.Nonce()))
		if err != nil {
			t.Fatal(err)
		}
	}
	if unionAt >= 0 {
		hash := strings.ToLower(txs[unionAt].Hash().Hex())
		topics := []any{strings.ToLower(transfer.Topics[0].Hex()), strings.ToLower(transfer.Topics[1].Hex()), strings.ToLower(transfer.Topics[2].Hex()), nil}
		if _, err = indexOwner.Exec(ctx, `INSERT INTO logs(tx_hash,log_index,address,topic0,topic1,topic2,topic3,data,block_number,timestamp,removed) VALUES($1,0,$2,$3,$4,$5,$6,$7,1,$8,false)`, hash, strings.ToLower(token.Hex()), topics[0], topics[1], topics[2], topics[3], common.Bytes2Hex(transfer.Data), f.Now); err != nil {
			t.Fatal(err)
		}
		if _, err = indexOwner.Exec(ctx, `INSERT INTO token_transfers(tx_hash,log_index,token_address,from_address,to_address,value,block_number,timestamp)VALUES($1,0,$2,$3,$4,171,1,$5)`, hash, strings.ToLower(token.Hex()), strings.ToLower(hidden.Hex()), strings.ToLower(own.Hex()), f.Now); err != nil {
			t.Fatal(err)
		}
	}
	explorer, err := rpcengine.NewExplorer(rpcengine.ExplorerConfig{Snapshot: snapshot, History: history, State: stateEngine, Metadata: metadata, Index: index, IndexExpected: binding, CursorKey: bytes.Repeat([]byte{13}, 32), PseudonymKey: bytes.Repeat([]byte{14}, 32)})
	if err != nil {
		t.Fatal(err)
	}
	methods := append(history.OperationBinding().Methods, metadata.OperationBinding().Methods...)
	methods = append(methods, stateEngine.OperationBinding().Methods...)
	methods = append(methods, activitymethoddata.ExplorerLabels()...)
	recorder := rpcRecorder(t, activity, clock, func(uint64) error { return nil }, methods...)
	service, err := rpcactivity.New(rpcactivity.Config{Snapshot: snapshot, Clock: clock, History: history, State: stateEngine, Metadata: metadata, Explorer: explorer, Recorder: recorder, Network: network})
	if err != nil {
		t.Fatal(err)
	}
	handler, err := service.ExplorerHandler(f.Org)
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewTLSServer(handler)
	t.Cleanup(server.Close)
	return func(path string) (int, []byte) {
		req, _ := http.NewRequestWithContext(t.Context(), "GET", server.URL+path, nil)
		req.Header.Set("Authorization", "Bearer "+tok)
		response, err := server.Client().Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer response.Body.Close()
		raw, err := io.ReadAll(response.Body)
		if err != nil {
			t.Fatal(err)
		}
		return response.StatusCode, raw
	}
}

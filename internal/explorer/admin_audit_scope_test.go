package explorer

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/crypto"

	"privacy-proxy/internal/rbac"
)

// stubAuditScope is an AdminScopeResolver for unit tests. all=true makes
// every requested address that is not a contract a member's address (every
// row in scope); members lists member addresses.
type stubAuditScope struct {
	all           bool
	contracts     map[string]bool
	members       map[string]bool
	err           error
	calls         int // ResolveAdminAuditScope
	contractCalls int // ResolveAdministeredContracts
	requested     []string
}

func (s *stubAuditScope) ResolveAdministeredContracts(_ context.Context, _ string, addrs []string) (map[string]bool, error) {
	s.contractCalls++
	if s.err != nil {
		return nil, s.err
	}
	out := map[string]bool{}
	for _, a := range addrs {
		if adm, ok := s.contracts[strings.ToLower(a)]; ok {
			out[strings.ToLower(a)] = adm
		}
	}
	return out, nil
}

func (s *stubAuditScope) ResolveAdminAuditScope(_ context.Context, _ string, addrs []string) (AdminAuditScope, error) {
	s.calls++
	s.requested = append(s.requested, addrs...)
	if s.err != nil {
		return AdminAuditScope{}, s.err
	}
	out := AdminAuditScope{Contracts: map[string]bool{}, Members: map[string]bool{}}
	for _, a := range addrs {
		a = strings.ToLower(a)
		if adm, ok := s.contracts[a]; ok {
			out.Contracts[a] = adm
			continue
		}
		if s.all || s.members[a] {
			out.Members[a] = true
		}
	}
	return out, nil
}

// allInAuditScope wires a resolver under which every row is in the viewer's
// audit scope, and the given parent transactions for internal calls.
func allInAuditScope(e *RedactionEngine, parents ...Transaction) *RedactionEngine {
	e.SetAdminScopeResolver(&stubAuditScope{all: true})
	if len(parents) > 0 {
		e.SetTxDataResolver(parentTxData(parents...))
	}
	return e
}

func parentTxData(parents ...Transaction) *countingBatchTxData {
	d := &countingBatchTxData{countingTxData: countingTxData{txs: map[string]*Transaction{}}}
	for i := range parents {
		p := parents[i]
		d.txs[strings.ToLower(p.Hash)] = &p
	}
	return d
}

const (
	auditEOA1     = "0xa0d1000000000000000000000000000000000001"
	auditEOA2     = "0xa0d1000000000000000000000000000000000002" // unlinked (neutral)
	auditEOA3     = "0xa0d1000000000000000000000000000000000003" // another organization's user (neutral)
	auditOwnC     = "0xa0d10000000000000000000000000000000000c1" // a contract of the viewer's org
	auditOtherC   = "0xa0d10000000000000000000000000000000000c2" // another org's contract
	auditOwnToken = "0xa0d10000000000000000000000000000000000e1"
	auditOthToken = "0xa0d10000000000000000000000000000000000e2"
	auditUnregC   = "0xa0d10000000000000000000000000000000000f9" // unregistered contract
)

func auditEngine(resolver AdminScopeResolver) *RedactionEngine {
	e := newEngine(VisibilityMap{
		auditEOA1:     VisibilityHidden,
		auditEOA2:     VisibilityHidden,
		auditEOA3:     VisibilityHidden,
		auditOwnC:     VisibilityFull,
		auditOtherC:   VisibilityRedacted,
		auditOwnToken: VisibilityFull,
		auditOthToken: VisibilityRedacted,
		auditUnregC:   VisibilityHidden,
	})
	if resolver != nil {
		e.SetAdminScopeResolver(resolver)
	}
	return e
}

var auditFlagOn = RedactOpts{ViewerIsAdmin: true, OrgAdminViewUserTxs: true}

// The scope decides per row: a registered contract decides alone (another
// org's contract is out even when a party is a member); otherwise at least one
// party must be a member's address.
func TestAdminAuditScope_Transactions_RD1711(t *testing.T) {
	scope := &stubAuditScope{
		contracts: map[string]bool{auditOwnC: true, auditOtherC: false},
		members:   map[string]bool{auditEOA1: true},
	}
	created := strings.ToLower(crypto.CreateAddress(common.HexToAddress(auditEOA1), 9).Hex())
	nonce := uint64(9)
	txs := []Transaction{
		{Hash: "0x01", From: auditEOA2, To: strPtr(auditOwnC), Value: "1"},                // own contract: in (value kept)
		{Hash: "0x02", From: auditEOA1, To: strPtr(auditOtherC), Value: "2"},              // member, other org's contract: out
		{Hash: "0x03", From: auditEOA1, To: strPtr(auditEOA2), Value: "3"},                // member party: in
		{Hash: "0x04", From: auditEOA2, To: strPtr(auditEOA1), Value: "4"},                // member recipient: in
		{Hash: "0x05", From: auditEOA2, To: strPtr(auditEOA2), Value: "5"},                // no member: out
		{Hash: "0x06", From: auditEOA1, Value: "6", Nonce: &nonce},                        // member deploys unregistered contract: in
		{Hash: "0x07", From: auditEOA1, Value: "7"},                                       // deploy, created contract unknown: out
		{Hash: "0x08", From: auditEOA1, Value: "8", ContractAddress: strPtr(auditOtherC)}, // creates another org's contract: out
		{Hash: "0x09", From: auditEOA1, To: strPtr(auditEOA3), Value: "9"},                // member pays another org's user: in
	}
	stats := &RedactStats{}
	opts := auditFlagOn
	opts.Stats = stats
	got, err := auditEngine(scope).RedactTransactions(context.Background(), txs, "did:admin", opts)
	if err != nil {
		t.Fatal(err)
	}
	gotValues := map[string]string{}
	for _, tx := range got {
		gotValues[tx.Hash] = string(tx.Value)
	}
	want := map[string]string{"0x01": "1", "0x03": "3", "0x04": "4", "0x06": "6", "0x09": "9"}
	if len(gotValues) != len(want) {
		t.Fatalf("rows = %v, want %v", gotValues, want)
	}
	for h, v := range want {
		if gotValues[h] != v {
			t.Errorf("%s: value = %q, want %q (all rows: %v)", h, gotValues[h], v, gotValues)
		}
	}
	if stats.AdminUserTxsRevealed != 4 {
		t.Errorf("AdminUserTxsRevealed = %d, want 4 (0x03, 0x04, 0x06, 0x09; 0x01 was visible anyway)", stats.AdminUserTxsRevealed)
	}
	if scope.calls != 1 {
		t.Errorf("scope resolved %d times, want once per pass", scope.calls)
	}
	if !containsFold(scope.requested, created) {
		t.Errorf("the computed CREATE address %s must be resolved, requested %v", created, scope.requested)
	}
}

func TestAdminAuditScope_Transfers_RD1711(t *testing.T) {
	scope := &stubAuditScope{
		contracts: map[string]bool{auditOwnToken: true, auditOthToken: false, auditOwnC: true},
		members:   map[string]bool{auditEOA1: true},
	}
	unregistered := auditUnregC
	transfers := []TokenTransfer{
		{ID: 1, TokenAddress: auditOwnToken, From: auditEOA2, To: auditEOA2, Value: "1"}, // own token: in
		{ID: 2, TokenAddress: auditOthToken, From: auditEOA1, To: auditEOA2, Value: "2"}, // other org's token, member party: out
		{ID: 3, TokenAddress: unregistered, From: auditEOA1, To: auditEOA2, Value: "3"},  // unregistered token, member: in
		{ID: 4, TokenAddress: unregistered, From: auditEOA2, To: auditEOA2, Value: "4"},  // unregistered token, no member: out
		{ID: 5, TokenAddress: auditOthToken, From: auditEOA2, To: auditOwnC, Value: "5"}, // into own contract, other org's token: kept (visible side), amount cleared
		{ID: 6, TokenAddress: unregistered, From: auditEOA1, To: auditEOA3, Value: "6"},  // unregistered token, member to another org's user: in
	}
	stats := &RedactStats{}
	opts := auditFlagOn
	opts.Stats = stats
	got, err := auditEngine(scope).RedactTransfers(context.Background(), transfers, "did:admin", opts)
	if err != nil {
		t.Fatal(err)
	}
	gotValues := map[int64]string{}
	for _, tr := range got {
		gotValues[tr.ID] = string(tr.Value)
	}
	want := map[int64]string{1: "1", 3: "3", 5: "", 6: "6"}
	if len(gotValues) != len(want) {
		t.Fatalf("rows = %v, want %v", gotValues, want)
	}
	for id, v := range want {
		if gotValues[id] != v {
			t.Errorf("transfer %d: value = %q, want %q", id, gotValues[id], v)
		}
	}
	if stats.AdminUserTxsRevealed != 3 {
		t.Errorf("AdminUserTxsRevealed = %d, want 3", stats.AdminUserTxsRevealed)
	}
}

// An internal call is in scope only when its parent is, and when every
// registered contract the call touches is administered. Unknown parent: out.
func TestAdminAuditScope_InternalCalls_RD1711(t *testing.T) {
	scope := &stubAuditScope{
		contracts: map[string]bool{auditOwnC: true, auditOtherC: false},
		members:   map[string]bool{auditEOA1: true},
	}
	ownParent := Transaction{Hash: "0xaa", From: auditEOA2, To: strPtr(auditOwnC)}     // decided by the own contract
	otherParent := Transaction{Hash: "0xbb", From: auditEOA1, To: strPtr(auditOtherC)} // another org's contract
	memberParent := Transaction{Hash: "0xdd", From: auditEOA1, To: strPtr(auditEOA2)}  // decided by its parties
	itxs := []InternalTransaction{
		{ID: 1, TxHash: "0xaa", From: auditEOA2, To: strPtr(auditEOA2), Value: "1"},     // own parent, no contract: in
		{ID: 2, TxHash: "0xaa", From: auditOwnC, To: strPtr(auditEOA2), Value: "2"},     // own parent, own contract: in (visible anyway)
		{ID: 3, TxHash: "0xaa", From: auditOwnC, To: strPtr(auditOtherC), Value: "3"},   // own parent, touches other org: value cleared
		{ID: 4, TxHash: "0xaa", From: auditOtherC, To: strPtr(auditEOA2), Value: "4"},   // own parent, other org's call: out
		{ID: 5, TxHash: "0xbb", From: auditEOA1, To: strPtr(auditEOA2), Value: "5"},     // other org's parent: out
		{ID: 6, TxHash: "0xcc", From: auditEOA1, To: strPtr(auditEOA2), Value: "6"},     // unknown parent: out
		{ID: 7, TxHash: "0xdd", From: auditEOA2, To: strPtr(auditEOA3), Value: "7"},     // member parent, pays another org's user: in
		{ID: 8, TxHash: "0xdd", From: auditEOA2, To: strPtr(auditEOA1), Value: "8"},     // member parent, pays a member: in
		{ID: 9, TxHash: "0xaa", From: auditOwnC, To: strPtr(auditEOA3), Value: "9"},     // own contract pays anyone: its own ledger, in
		{ID: 10, TxHash: "0xaa", From: auditUnregC, To: strPtr(auditEOA3), Value: "10"}, // own parent, no registered contract: in
	}
	e := auditEngine(scope)
	data := parentTxData(ownParent, otherParent, memberParent)
	e.SetTxDataResolver(data)
	stats := &RedactStats{}
	opts := auditFlagOn
	opts.Stats = stats
	got, err := e.RedactInternalTransactions(context.Background(), itxs, "did:admin", opts)
	if err != nil {
		t.Fatal(err)
	}
	gotValues := map[int64]string{}
	for _, itx := range got {
		gotValues[itx.ID] = string(itx.Value)
	}
	want := map[int64]string{1: "1", 2: "2", 3: "", 7: "7", 8: "8", 9: "9", 10: "10"}
	if len(gotValues) != len(want) {
		t.Fatalf("rows = %v, want %v", gotValues, want)
	}
	for id, v := range want {
		if gotValues[id] != v {
			t.Errorf("call %d: value = %q, want %q", id, gotValues[id], v)
		}
	}
	if stats.AdminUserTxsRevealed != 4 {
		t.Errorf("AdminUserTxsRevealed = %d, want 4 (calls 1, 7, 8, 10)", stats.AdminUserTxsRevealed)
	}
	if data.batchTxs != 1 || data.perTx != 0 {
		t.Errorf("parents looked up %d batched + %d single, want one batch", data.batchTxs, data.perTx)
	}
}

// Each address is resolved at most once per request across passes that share
// the cache, and a pass in which no row needs an audit decision resolves
// nothing.
func TestAdminAuditScope_CachedPerRequestAndLazy_RD1711(t *testing.T) {
	scope := &stubAuditScope{all: true}
	e := auditEngine(scope)
	opts := auditFlagOn
	opts.AdminScopeCache = NewAdminScopeCache()
	page := []Transaction{{Hash: "0x01", From: auditEOA1, To: strPtr(auditEOA2), Value: "1"}}
	for i := 0; i < 3; i++ {
		if _, err := e.RedactTransactions(context.Background(), page, "did:admin", opts); err != nil {
			t.Fatal(err)
		}
	}
	if scope.calls != 1 {
		t.Errorf("three passes over the same addresses resolved %d times, want 1", scope.calls)
	}
	// Both sides visible: no row reaches the audit decision.
	visible := []Transaction{{Hash: "0x02", From: auditOwnC, To: strPtr(auditOwnToken), Value: "1"}}
	fresh := &stubAuditScope{all: true}
	e = auditEngine(fresh)
	if _, err := e.RedactTransactions(context.Background(), visible, "did:admin", auditFlagOn); err != nil {
		t.Fatal(err)
	}
	if fresh.calls != 0 {
		t.Errorf("a pass with no audit decision resolved %d times, want 0", fresh.calls)
	}
}

// The per-request cache: a pass asks only for addresses not resolved yet, a
// failed lookup withholds the view for the rest of the request, and a cache
// started for one viewer is never used for another.
func TestAdminAuditScope_CacheRules_RD1711(t *testing.T) {
	row := func(from, to string) []Transaction {
		return []Transaction{{Hash: "0x01", From: from, To: strPtr(to), Value: "1"}}
	}
	t.Run("only missing addresses", func(t *testing.T) {
		scope := &stubAuditScope{all: true}
		e := auditEngine(scope)
		opts := auditFlagOn
		opts.AdminScopeCache = NewAdminScopeCache()
		if _, err := e.RedactTransactions(context.Background(), row(auditEOA1, auditEOA2), "did:admin", opts); err != nil {
			t.Fatal(err)
		}
		scope.requested = nil
		if _, err := e.RedactTransactions(context.Background(), row(auditEOA1, auditEOA3), "did:admin", opts); err != nil {
			t.Fatal(err)
		}
		if len(scope.requested) != 1 || !strings.EqualFold(scope.requested[0], auditEOA3) {
			t.Errorf("second pass requested %v, want only %s", scope.requested, auditEOA3)
		}
	})
	t.Run("failure is sticky", func(t *testing.T) {
		scope := &stubAuditScope{all: true, err: errors.New("db down")}
		e := auditEngine(scope)
		opts := auditFlagOn
		opts.AdminScopeCache = NewAdminScopeCache()
		if got, _ := e.RedactTransactions(context.Background(), row(auditEOA1, auditEOA2), "did:admin", opts); len(got) != 0 {
			t.Fatalf("failed lookup must drop, got %v", got)
		}
		scope.err = nil
		if got, _ := e.RedactTransactions(context.Background(), row(auditEOA1, auditEOA2), "did:admin", opts); len(got) != 0 {
			t.Errorf("a later pass of the same request must not retry, got %v", got)
		}
		if scope.calls != 1 {
			t.Errorf("resolver called %d times, want 1", scope.calls)
		}
	})
	t.Run("other viewer", func(t *testing.T) {
		scope := &stubAuditScope{all: true}
		e := auditEngine(scope)
		opts := auditFlagOn
		opts.AdminScopeCache = NewAdminScopeCache()
		if got, _ := e.RedactTransactions(context.Background(), row(auditEOA1, auditEOA2), "did:admin", opts); len(got) != 1 {
			t.Fatalf("first viewer keeps the row, got %v", got)
		}
		if got, _ := e.RedactTransactions(context.Background(), row(auditEOA1, auditEOA2), "did:other", opts); len(got) != 0 {
			t.Errorf("a cache started for another viewer must not apply, got %v", got)
		}
	})
}

// Fail closed: no resolver, a failing resolver, or no parent data → every row
// gets the flag-off treatment.
func TestAdminAuditScope_FailClosed_RD1711(t *testing.T) {
	tx := []Transaction{{Hash: "0x01", From: auditEOA1, To: strPtr(auditEOA2), Value: "1"}}
	tr := []TokenTransfer{{ID: 1, TokenAddress: auditOwnToken, From: auditEOA1, To: auditEOA2, Value: "1"}}
	itx := []InternalTransaction{{ID: 1, TxHash: "0x01", From: auditEOA1, To: strPtr(auditEOA2), Value: "1"}}
	for name, resolver := range map[string]AdminScopeResolver{
		"no resolver":     nil,
		"resolver errors": &stubAuditScope{all: true, err: errors.New("db down")},
	} {
		t.Run(name, func(t *testing.T) {
			e := auditEngine(resolver)
			e.SetTxDataResolver(parentTxData(tx[0]))
			stats := &RedactStats{}
			opts := auditFlagOn
			opts.Stats = stats
			gotTx, err := e.RedactTransactions(context.Background(), tx, "did:admin", opts)
			if err != nil || len(gotTx) != 0 {
				t.Errorf("tx: got %v, err %v; want dropped", gotTx, err)
			}
			gotTr, err := e.RedactTransfers(context.Background(), tr, "did:admin", opts)
			if err != nil || len(gotTr) != 0 {
				t.Errorf("transfer: got %v, err %v; want dropped", gotTr, err)
			}
			gotItx, err := e.RedactInternalTransactions(context.Background(), itx, "did:admin", opts)
			if err != nil || len(gotItx) != 0 {
				t.Errorf("internal: got %v, err %v; want dropped", gotItx, err)
			}
			if stats.AdminUserTxsRevealed != 0 {
				t.Errorf("AdminUserTxsRevealed = %d, want 0", stats.AdminUserTxsRevealed)
			}
		})
	}
	t.Run("no parent data", func(t *testing.T) {
		e := auditEngine(&stubAuditScope{all: true})
		got, err := e.RedactInternalTransactions(context.Background(), itx, "did:admin", auditFlagOn)
		if err != nil || len(got) != 0 {
			t.Errorf("internal: got %v, err %v; want dropped without a resolvable parent", got, err)
		}
	})
}

// Flag off, a non-admin, or the strict profile: the scope is never resolved,
// so those paths issue no new lookups and behave exactly as before.
func TestAdminAuditScope_NotResolvedWhenViewOff_RD1711(t *testing.T) {
	tx := []Transaction{{Hash: "0x01", From: auditEOA1, To: strPtr(auditOwnC), Value: "1"}}
	tr := []TokenTransfer{{ID: 1, TokenAddress: auditOwnToken, From: auditEOA1, To: auditEOA2, Value: "1"}}
	itx := []InternalTransaction{{ID: 1, TxHash: "0x01", From: auditEOA1, To: strPtr(auditEOA2), Value: "1"}}
	for name, c := range map[string]struct {
		opts    RedactOpts
		profile rbac.ReadProfile
	}{
		"flag off":  {RedactOpts{ViewerIsAdmin: true}, rbac.ReadProfileStandard},
		"non-admin": {RedactOpts{OrgAdminViewUserTxs: true}, rbac.ReadProfileStandard},
		"strict":    {auditFlagOn, rbac.ReadProfileStrict},
	} {
		t.Run(name, func(t *testing.T) {
			scope := &stubAuditScope{all: true}
			e := auditEngine(scope)
			e.readProfile = c.profile
			data := parentTxData(tx[0])
			e.SetTxDataResolver(data)
			if _, err := e.RedactTransactions(context.Background(), tx, "did:admin", c.opts); err != nil {
				t.Fatal(err)
			}
			if _, err := e.RedactTransfers(context.Background(), tr, "did:admin", c.opts); err != nil {
				t.Fatal(err)
			}
			if _, err := e.RedactInternalTransactions(context.Background(), itx, "did:admin", c.opts); err != nil {
				t.Fatal(err)
			}
			if scope.calls != 0 {
				t.Errorf("scope resolved %d times, want 0", scope.calls)
			}
			if c.profile.Strict() {
				return // strict resolves parents for its own participant rule
			}
			if data.batchTxs != 0 || data.perTx != 0 {
				t.Errorf("parent lookups = %d batched + %d single, want none", data.batchTxs, data.perTx)
			}
		})
	}
}

func containsFold(list []string, want string) bool {
	for _, s := range list {
		if strings.EqualFold(s, want) {
			return true
		}
	}
	return false
}

// RD-1715, flag off: the admin exemptions (G10, the event-access strip, the
// transfer-count strip) cover only rows of contracts the viewer administers.
func TestAdminExemptions_RowsOfAdministeredContracts_RD1715(t *testing.T) {
	const precompile = "0x0000000000000000000000000000000000000001"
	const zero = "0x0000000000000000000000000000000000000000"
	engine := func(resolver AdminScopeResolver) *RedactionEngine {
		e := newEngine(VisibilityMap{
			auditEOA2:     VisibilityHidden,
			auditOwnC:     VisibilityFull,
			auditOtherC:   VisibilityRedacted,
			auditOwnToken: VisibilityFull,
			auditOthToken: VisibilityRedacted,
			precompile:    VisibilityFull,
		})
		if resolver != nil {
			e.SetAdminScopeResolver(resolver)
		}
		return e
	}
	admin := RedactOpts{ViewerIsAdmin: true}
	txs := []Transaction{
		{Hash: "0x01", From: auditEOA2, To: strPtr(auditOwnC), Value: "1"},  // calls an administered contract: kept
		{Hash: "0x02", From: auditEOA2, To: strPtr(precompile), Value: "2"}, // calls a precompile: G10 drop
		{Hash: "0x03", From: auditOwnC, To: strPtr(auditEOA2), Value: "3"},  // from an administered contract: kept
	}
	transfers := []TokenTransfer{
		{ID: 1, TokenAddress: auditOthToken, From: zero, To: auditEOA2, Value: "1"},      // another org's mint: dropped
		{ID: 2, TokenAddress: auditOwnToken, From: zero, To: auditEOA2, Value: "2"},      // own token's mint: kept
		{ID: 3, TokenAddress: auditOthToken, From: auditEOA2, To: auditOwnC, Value: "3"}, // into an administered contract: kept
	}
	hashes := func(got []Transaction) []string {
		out := []string{}
		for _, tx := range got {
			out = append(out, tx.Hash)
		}
		return out
	}
	ids := func(got []TokenTransfer) []int64 {
		out := []int64{}
		for _, tr := range got {
			out = append(out, tr.ID)
		}
		return out
	}

	scope := &stubAuditScope{contracts: map[string]bool{auditOwnC: true, auditOwnToken: true, auditOtherC: false, auditOthToken: false}}
	e := engine(scope)
	gotTx, err := e.RedactTransactions(context.Background(), txs, "did:admin", admin)
	if err != nil {
		t.Fatal(err)
	}
	if got := hashes(gotTx); strings.Join(got, ",") != "0x01,0x03" {
		t.Errorf("transactions = %v, want 0x01,0x03", got)
	}
	gotTr, err := e.RedactTransfers(context.Background(), transfers, "did:admin", admin)
	if err != nil {
		t.Fatal(err)
	}
	if got := ids(gotTr); len(got) != 2 || got[0] != 2 || got[1] != 3 {
		t.Errorf("transfers = %v, want [2 3]", got)
	}
	if scope.calls != 0 || scope.contractCalls != 2 {
		t.Errorf("lookups: %d audit, %d contracts; want 0 and one per pass", scope.calls, scope.contractCalls)
	}

	// The transfer count of a row whose `to` is another org's token is
	// stripped; an administered token keeps it.
	counted := []Transaction{
		{Hash: "0x11", From: auditEOA2, To: strPtr(auditOthToken), TokenTransferCount: 2, TxCategories: []string{"token_transfer"}},
		{Hash: "0x12", From: auditEOA2, To: strPtr(auditOwnToken), TokenTransferCount: 2, TxCategories: []string{"token_transfer"}},
	}
	kept := admin
	kept.VisibleTxHashes = map[string]bool{"0x11": true} // kept by the transfer union
	gotTx, err = engine(scope).RedactTransactions(context.Background(), counted, "did:admin", kept)
	if err != nil {
		t.Fatal(err)
	}
	if len(gotTx) != 2 || gotTx[0].TokenTransferCount != 0 || gotTx[1].TokenTransferCount != 2 {
		t.Errorf("transfer counts = %+v, want 0 for another org's token, 2 for the own token", gotTx)
	}

	// Fail closed: without a resolver, or when it fails, the admin gets the
	// non-admin answer.
	for name, resolver := range map[string]AdminScopeResolver{
		"no resolver":     nil,
		"resolver errors": &stubAuditScope{err: errors.New("db down")},
	} {
		gotTx, err := engine(resolver).RedactTransactions(context.Background(), txs, "did:admin", admin)
		if err != nil {
			t.Fatal(err)
		}
		if len(gotTx) != 0 {
			t.Errorf("%s: transactions = %v, want none (non-admin answer)", name, hashes(gotTx))
		}
		gotTr, err := engine(resolver).RedactTransfers(context.Background(), transfers, "did:admin", admin)
		if err != nil {
			t.Fatal(err)
		}
		if len(gotTr) != 0 {
			t.Errorf("%s: transfers = %v, want none (non-admin answer)", name, ids(gotTr))
		}
	}

	// Non-admins and the strict profile never look anything up.
	for name, c := range map[string]struct {
		opts    RedactOpts
		profile rbac.ReadProfile
	}{"non-admin": {RedactOpts{}, rbac.ReadProfileStandard}, "strict": {admin, rbac.ReadProfileStrict}} {
		s := &stubAuditScope{contracts: map[string]bool{auditOwnC: true}}
		e := engine(s)
		e.readProfile = c.profile
		if _, err := e.RedactTransactions(context.Background(), txs, "did:admin", c.opts); err != nil {
			t.Fatal(err)
		}
		if _, err := e.RedactTransfers(context.Background(), transfers, "did:admin", c.opts); err != nil {
			t.Fatal(err)
		}
		if s.calls+s.contractCalls != 0 {
			t.Errorf("%s: %d lookups, want 0", name, s.calls+s.contractCalls)
		}
	}
}

// A request's cache keeps one entry per address and lookup kind: contracts
// resolved for the admin exemptions are not asked again, and a later audit
// lookup asks only for what it lacks (the members of those addresses).
func TestAdminScopeCache_PerKind_RD1715(t *testing.T) {
	scope := &stubAuditScope{contracts: map[string]bool{auditOwnC: true}, members: map[string]bool{auditEOA1: true}}
	e := auditEngine(scope)
	cache := NewAdminScopeCache()
	set := func() map[string]bool { return map[string]bool{auditOwnC: true, auditEOA1: true} }
	for i := 0; i < 2; i++ {
		got := e.administeredContracts(context.Background(), "did:admin", set, cache)
		if !got[auditOwnC] || got[auditEOA1] {
			t.Fatalf("administered = %v", got)
		}
	}
	if scope.contractCalls != 1 {
		t.Errorf("contracts resolved %d times, want 1", scope.contractCalls)
	}
	full := e.adminAuditScope(context.Background(), "did:admin", set, cache)
	if full == nil || !full.Contracts[auditOwnC] || !full.Members[auditEOA1] {
		t.Fatalf("audit scope = %+v", full)
	}
	if scope.calls != 1 {
		t.Errorf("audit scope resolved %d times, want 1 (members were not known yet)", scope.calls)
	}
	_ = e.adminAuditScope(context.Background(), "did:admin", set, cache)
	_ = e.administeredContracts(context.Background(), "did:admin", set, cache)
	if scope.calls != 1 || scope.contractCalls != 1 {
		t.Errorf("after both kinds are known: %d audit and %d contract lookups, want 1 and 1", scope.calls, scope.contractCalls)
	}
}

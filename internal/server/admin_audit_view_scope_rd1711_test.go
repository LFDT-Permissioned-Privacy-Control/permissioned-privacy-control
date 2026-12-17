package server

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/crypto"
	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"privacy-proxy/internal/auth"
	"privacy-proxy/internal/db"
	"privacy-proxy/internal/explorer"
	"privacy-proxy/internal/rbac"
	"privacy-proxy/internal/viewscope"
)

// RD-1711: the ORG_ADMIN_VIEW_USER_TXS audit view keeps a row only when it
// belongs to an organization the viewer administers. One database, production
// wiring (wireExplorerRedactor), every explorer surface the view acts on.
//
// Orgs S, A, B. Contracts: S token/router (S), A token/router (A). Users bob and
// eve (A), carol (S), dave (B), sam (S and A); every user also sits in the
// default org's landing group, like a self-onboarded user. U is an unlinked
// address, X is linked to both carol and bob, R was eve's and is revoked.
//
//	txA      bob -> A router (7);   transfer A token bob->eve (100); frame A router->eve (5)
//	txS      carol -> S router (9); transfer S token carol->bob (50); frame S router->bob (3)
//	txCA     carol -> A router (4)                      member of S, contract of A
//	txCB     carol -> bob (11)                          plain value, S member -> A member
//	txBE     bob -> eve (12)                            plain value, A only
//	txDE     dave -> U (13)                             plain value, B member
//	txDC     carol deploys (6), created contract unregistered
//	txDCA    carol deploys (6), created contract registered to A
//	txA2     bob -> A router (8);   transfer A token bob->S router (77); frame A router->S router (2)
//	txCU     carol -> U (14)                            plain value, S member
//	txSU     sam -> U (15)                              member of S and of A
//	txXU     X -> U (16)                                address shared by an S and an A member
//	txRC     R -> carol (17)                            revoked link, S member
const (
	r1711AToken  = "0xa70ce00000000000000000000000000000000a01"
	r1711ARouter = "0xa70ce00000000000000000000000000000000a02"
	r1711SToken  = "0x5070ce0000000000000000000000000000000501"
	r1711SRouter = "0x5070ce0000000000000000000000000000000502"

	r1711Bob   = "0xb0b0000000000000000000000000000000001711"
	r1711Eve   = "0xe7e0000000000000000000000000000000001711"
	r1711Carol = "0xca70000000000000000000000000000000001711"
	r1711Dave  = "0xda7e000000000000000000000000000000001711"
	r1711Sam   = "0x5a30000000000000000000000000000000001711"
	r1711U     = "0xdead000000000000000000000000000000001711" // unlinked
	r1711X     = "0x5aed000000000000000000000000000000001711" // linked to carol and bob
	r1711R     = "0x7e70000000000000000000000000000000001711" // eve's, revoked

	r1711TxA   = "0x1711000000000000000000000000000000000000000000000000000000000a01"
	r1711TxS   = "0x1711000000000000000000000000000000000000000000000000000000000a02"
	r1711TxCA  = "0x1711000000000000000000000000000000000000000000000000000000000a03"
	r1711TxCB  = "0x1711000000000000000000000000000000000000000000000000000000000a04"
	r1711TxBE  = "0x1711000000000000000000000000000000000000000000000000000000000a05"
	r1711TxDE  = "0x1711000000000000000000000000000000000000000000000000000000000a06"
	r1711TxDC  = "0x1711000000000000000000000000000000000000000000000000000000000a07"
	r1711TxDCA = "0x1711000000000000000000000000000000000000000000000000000000000a08"
	r1711TxA2  = "0x1711000000000000000000000000000000000000000000000000000000000a09"
	r1711TxCU  = "0x1711000000000000000000000000000000000000000000000000000000000a10"
	r1711TxSU  = "0x1711000000000000000000000000000000000000000000000000000000000a11"
	r1711TxXU  = "0x1711000000000000000000000000000000000000000000000000000000000a12"
	r1711TxRC  = "0x1711000000000000000000000000000000000000000000000000000000000a13"
)

var r1711AllTxs = []string{r1711TxA, r1711TxS, r1711TxCA, r1711TxCB, r1711TxBE, r1711TxDE, r1711TxDC, r1711TxDCA, r1711TxA2, r1711TxCU, r1711TxSU, r1711TxXU, r1711TxRC}

// r1711Contracts are the registered contracts of the fixture.
var r1711Contracts = []string{r1711AToken, r1711ARouter, r1711SToken, r1711SRouter}

type r1711Fixture struct {
	srv     *Server
	db      *db.DB
	conn    *sql.DB
	router  *gin.Engine
	viewers map[string]string // name -> DID
	orgS    string
}

func setupR1711Fixture(t *testing.T) *r1711Fixture {
	t.Helper()
	srv, database, conn := setupTestServerForExplorerTransactions(t)
	_, err := conn.ExecContext(context.Background(), explorerCoherenceExtraSchema)
	require.NoError(t, err)
	t.Cleanup(func() {
		_, _ = conn.ExecContext(context.Background(),
			"DROP TABLE IF EXISTS logs; DROP TABLE IF EXISTS internal_transactions; DROP TABLE IF EXISTS token_transfers")
	})
	ctx := context.Background()
	f := &r1711Fixture{srv: srv, db: database, conn: conn, viewers: map[string]string{}}

	newOrg := func(id, slug string) string {
		require.NoError(t, database.CreateOrganization(ctx, &rbac.Organization{ID: id, Slug: slug, Name: slug, Settings: map[string]any{}}))
		return id
	}
	orgS := newOrg(uuid.New().String(), "r1711-s")
	orgA := newOrg(uuid.New().String(), "r1711-a")
	orgB := newOrg(uuid.New().String(), "r1711-b")
	// The default org and its landing group, where every self-onboarded user lands.
	newOrg(rbac.DefaultOrgID, "r1711-default")
	require.NoError(t, database.CreateGroup(ctx, &rbac.Group{
		ID: rbac.DefaultGroupID, OrgID: rbac.DefaultOrgID, Slug: "default", Name: "default", Path: "default",
	}))

	f.orgS = orgS
	aTokenID := wiringCreateContractWithABI(t, database, orgA, r1711AToken, "AToken", erc20ABI)
	wiringCreateContract(t, database, orgA, r1711ARouter, "ARouter")
	sTokenID := wiringCreateContractWithABI(t, database, orgS, r1711SToken, "SToken", erc20ABI)
	wiringCreateContract(t, database, orgS, r1711SRouter, "SRouter")
	// txDCA's created contract: carol's CREATE address at nonce 4, registered to A.
	wiringCreateContract(t, database, orgA, r1711CreateAddress(r1711Carol, 4), "ACreated")

	gS := wiringCreateGroup(t, database, orgS, "r1711-s-users", nil, false)
	gA := wiringCreateGroup(t, database, orgA, "r1711-a-users", nil, false)
	gB := wiringCreateGroup(t, database, orgB, "r1711-b-users", nil, false)
	gSAdmin := wiringCreateGroup(t, database, orgS, "r1711-s-admins", nil, true)
	gAAdmin := wiringCreateGroup(t, database, orgA, "r1711-a-admins", nil, true)
	gBAdmin := wiringCreateGroup(t, database, orgB, "r1711-b-admins", nil, true)
	gDefaultAdmin := wiringCreateGroup(t, database, rbac.DefaultOrgID, "r1711-default-admins", nil, true)
	// Tier 3: the admin claim, granted on the S token only. A grant of that
	// group on A's token crosses organizations and confers nothing.
	gST3 := wiringCreateGroup(t, database, orgS, "r1711-s-t3", []rbac.Claim{rbac.ClaimAdmin}, false)
	wiringCreateGrant(t, database, sTokenID, gST3, nil)
	wiringCreateGrant(t, database, aTokenID, gST3, nil)
	// Read-only admins of S.
	gSRO := uuid.New().String()
	require.NoError(t, database.CreateGroup(ctx, &rbac.Group{
		ID: gSRO, OrgID: orgS, Slug: "r1711-s-ro", Name: "r1711-s-ro", Path: "r1711-s-ro", IsOrgReadonlyAdmin: true,
	}))
	require.NoError(t, database.CreateGroupAccess(ctx, &rbac.GroupAccess{
		ID: uuid.New().String(), GroupID: gSRO, AllowedMethods: []string{"eth_call"},
	}))

	addMember := func(uid, groupID string) {
		require.NoError(t, database.CreateMembership(ctx, &rbac.UserMembership{
			ID: uuid.New().String(), UserID: uid, GroupID: groupID, Source: rbac.MembershipSourceAdmin,
		}))
	}
	uids := map[string]string{}
	user := func(name, group, addr string, extra ...string) {
		did := "did:test:rd1711:" + name
		uid := wiringCreateUserInGroup(t, database, did, group)
		uids[name] = uid
		addMember(uid, rbac.DefaultGroupID)
		for _, g := range extra {
			addMember(uid, g)
		}
		if addr != "" {
			require.NoError(t, database.SystemLinkEthAddress(ctx, did, addr))
		}
		f.viewers[name] = did
	}
	user("bob", gA, r1711Bob)
	user("eve", gA, r1711Eve)
	user("carol", gS, r1711Carol)
	user("dave", gB, r1711Dave)
	user("admin_s", gSAdmin, "0xad50000000000000000000000000000000001711")
	user("admin_a", gAAdmin, "0xada0000000000000000000000000000000001711")
	user("admin_sb", gSAdmin, "0xad5b000000000000000000000000000000001711", gBAdmin)
	user("admin_default", gDefaultAdmin, "0xadd0000000000000000000000000000000001711")
	user("t3_s", gST3, "0x7350000000000000000000000000000000001711")
	user("member_s", gS, "0x3e50000000000000000000000000000000001711")
	user("ro_s", gSRO, "0x7050000000000000000000000000000000001711")
	user("sam", gS, r1711Sam, gA)
	// Member of S and admin of A: the View as target.
	user("dual", gS, "0xd0a1000000000000000000000000000000001711", gAAdmin)
	// Admin of A whose admin membership in S has expired.
	user("admin_a_exs", gAAdmin, "0xadae000000000000000000000000000000001711")
	expired := time.Now().Add(-time.Hour)
	require.NoError(t, database.CreateMembership(ctx, &rbac.UserMembership{
		ID: uuid.New().String(), UserID: uids["admin_a_exs"], GroupID: gSAdmin, Source: rbac.MembershipSourceAdmin, ExpiresAt: &expired,
	}))
	require.NoError(t, database.SystemLinkEthAddress(ctx, f.viewers["carol"], r1711X))
	require.NoError(t, database.SystemLinkEthAddress(ctx, f.viewers["bob"], r1711X))
	require.NoError(t, database.SystemLinkEthAddress(ctx, f.viewers["eve"], r1711R))
	_, err = conn.ExecContext(ctx, `UPDATE eth_address_links SET revoked = true WHERE eth_address = $1`, r1711R)
	require.NoError(t, err)

	block := seedExplorerBlock(t, conn)
	tx := func(hash, from string, to *string, value, nonce int) {
		_, err := conn.ExecContext(ctx,
			`INSERT INTO transactions (hash, block_number, tx_index, from_address, to_address, value, gas_used, gas_price, nonce, status, input_data)
			 VALUES ($1, $2, 0, $3, $4, $5, 21000, 1000000000, $6, 1, '0x')`, hash, block, from, to, value, nonce)
		require.NoError(t, err)
	}
	transfer := func(hash string, logIndex int, token, from, to string, value int) {
		_, err := conn.ExecContext(ctx, `INSERT INTO token_transfers (tx_hash, log_index, token_address, from_address, to_address, value, block_number)
			VALUES ($1, $2, $3, $4, $5, $6, $7)`, hash, logIndex, token, from, to, value, block)
		require.NoError(t, err)
	}
	frame := func(hash, trace, from, to string, value int) {
		_, err := conn.ExecContext(ctx, `INSERT INTO internal_transactions (tx_hash, block_number, trace_address, from_address, to_address, value, call_type)
			VALUES ($1, $2, $3, $4, $5, $6, 'CALL')`, hash, block, trace, from, to, value)
		require.NoError(t, err)
	}
	p := func(s string) *string { return &s }

	tx(r1711TxA, r1711Bob, p(r1711ARouter), 7, 1)
	transfer(r1711TxA, 0, r1711AToken, r1711Bob, r1711Eve, 100)
	frame(r1711TxA, "0", r1711ARouter, r1711Eve, 5)

	tx(r1711TxS, r1711Carol, p(r1711SRouter), 9, 1)
	transfer(r1711TxS, 0, r1711SToken, r1711Carol, r1711Bob, 50)
	frame(r1711TxS, "0", r1711SRouter, r1711Bob, 3)

	tx(r1711TxCA, r1711Carol, p(r1711ARouter), 4, 2)
	tx(r1711TxCB, r1711Carol, p(r1711Bob), 11, 5)
	tx(r1711TxBE, r1711Bob, p(r1711Eve), 12, 2)
	tx(r1711TxDE, r1711Dave, p(r1711U), 13, 1)
	tx(r1711TxDC, r1711Carol, nil, 6, 3)
	tx(r1711TxDCA, r1711Carol, nil, 6, 4)

	tx(r1711TxA2, r1711Bob, p(r1711ARouter), 8, 3)
	transfer(r1711TxA2, 0, r1711AToken, r1711Bob, r1711SRouter, 77)
	frame(r1711TxA2, "0", r1711ARouter, r1711SRouter, 2)

	tx(r1711TxCU, r1711Carol, p(r1711U), 14, 6)
	tx(r1711TxSU, r1711Sam, p(r1711U), 15, 1)
	tx(r1711TxXU, r1711X, p(r1711U), 16, 1)
	tx(r1711TxRC, r1711R, p(r1711Carol), 17, 1)

	gin.SetMode(gin.TestMode)
	f.router = gin.New()
	g := f.router.Group("/api/v1/explorer")
	g.Use(auth.OptionalJWTAuthMiddleware(srv.jwtService, srv.db))
	srv.bindExplorerEndpoints(g, g)
	return f
}

// r1711CreateAddress is the CREATE address of a top-level deploy by from at nonce.
func r1711CreateAddress(from string, nonce uint64) string {
	return strings.ToLower(crypto.CreateAddress(common.HexToAddress(from), nonce).Hex())
}

// r1711Norm lower-cases a hex address and leaves the [PRIVATE] mask as is.
func r1711Norm(s string) string {
	if strings.HasPrefix(s, "0x") || strings.HasPrefix(s, "0X") {
		return strings.ToLower(s)
	}
	return s
}

// wire installs a production-wired redaction engine with the profile and flag.
func (f *r1711Fixture) wire(profile rbac.ReadProfile, flag bool) {
	engine := explorer.NewRedactionEngine(f.srv.explorerStore, f.db, profile)
	wireExplorerRedactor(engine, f.db, f.srv.rbacAccessCtrl, f.srv.explorerStore, nil)
	f.srv.explorerRedactor = engine
	f.srv.config.ReadProfile = profile
	f.srv.config.OrgAdminViewUserTxs = flag
}

func (f *r1711Fixture) get(t *testing.T, viewer, path string) (int, []byte) {
	t.Helper()
	req := httptest.NewRequest(http.MethodGet, path, nil)
	if did := f.viewers[viewer]; did != "" {
		req.Header.Set("Authorization", "Bearer "+issueTestJWT(t, f.srv, did))
	}
	w := httptest.NewRecorder()
	f.router.ServeHTTP(w, req)
	return w.Code, w.Body.Bytes()
}

// r1711Row is one rendered row: value plus its two sides.
type r1711Row struct{ From, To, Value string }

func (f *r1711Fixture) tx(t *testing.T, viewer, hash string) (r1711Row, bool) {
	t.Helper()
	code, body := f.get(t, viewer, "/api/v1/explorer/transactions/"+hash)
	if code == http.StatusNotFound {
		return r1711Row{}, false
	}
	require.Equal(t, http.StatusOK, code, string(body))
	var tx explorer.Transaction
	require.NoError(t, json.Unmarshal(body, &tx))
	to := ""
	if tx.To != nil {
		to = r1711Norm(*tx.To)
	}
	return r1711Row{From: r1711Norm(tx.From), To: to, Value: string(tx.Value)}, true
}

// transfers reads a transfer list; key names the field holding the rows
// ("" for a bare array).
func (f *r1711Fixture) transfers(t *testing.T, viewer, path, key string) []r1711Row {
	t.Helper()
	var rows []explorer.TokenTransfer
	f.list(t, viewer, path, key, &rows)
	out := []r1711Row{}
	for _, r := range rows {
		out = append(out, r1711Row{From: r1711Norm(r.From), To: r1711Norm(r.To), Value: string(r.Value)})
	}
	return out
}

func (f *r1711Fixture) internals(t *testing.T, viewer, path, key string) []r1711Row {
	t.Helper()
	var rows []explorer.InternalTransaction
	f.list(t, viewer, path, key, &rows)
	out := []r1711Row{}
	for _, r := range rows {
		to := ""
		if r.To != nil {
			to = r1711Norm(*r.To)
		}
		out = append(out, r1711Row{From: r1711Norm(r.From), To: to, Value: string(r.Value)})
	}
	return out
}

func (f *r1711Fixture) list(t *testing.T, viewer, path, key string, rows any) {
	t.Helper()
	code, body := f.get(t, viewer, path)
	require.Equal(t, http.StatusOK, code, string(body))
	if key == "" {
		require.NoError(t, json.Unmarshal(body, rows))
		return
	}
	var page map[string]json.RawMessage
	require.NoError(t, json.Unmarshal(body, &page))
	require.Contains(t, page, key, string(body))
	require.NoError(t, json.Unmarshal(page[key], rows))
}

func (f *r1711Fixture) auditRows(t *testing.T, viewer string) int {
	t.Helper()
	var n int
	require.NoError(t, f.conn.QueryRowContext(context.Background(),
		`SELECT COUNT(*) FROM rbac_audit_log WHERE actor_external_id = $1 AND resource_type = $2`,
		f.viewers[viewer], rbac.ResourceTypeExplorerUserTxs).Scan(&n))
	return n
}

const r1711P = "[PRIVATE]"

// r1711Expect is what one viewer sees on the by-hash surfaces of one tx.
// tx == nil: GET /transactions/:hash is 404.
type r1711Expect struct {
	tx        *r1711Row
	transfers []r1711Row
	internals []r1711Row
}

func r1711RowPtr(from, to, value string) *r1711Row {
	return &r1711Row{From: from, To: to, Value: value}
}

// r1711FlagOnExpectations: flag on, standard profile.
func r1711FlagOnExpectations() map[string]map[string]r1711Expect {
	none := r1711Expect{}
	allNone := func() map[string]r1711Expect {
		m := map[string]r1711Expect{}
		for _, h := range r1711AllTxs {
			m[h] = none
		}
		return m
	}
	with := func(base map[string]r1711Expect, extra map[string]r1711Expect) map[string]r1711Expect {
		for k, v := range extra {
			base[k] = v
		}
		return base
	}
	adminS := with(allNone(), map[string]r1711Expect{
		r1711TxS: {
			tx:        r1711RowPtr(r1711P, r1711SRouter, "9"),
			transfers: []r1711Row{{r1711P, r1711P, "50"}},
			internals: []r1711Row{{r1711SRouter, r1711P, "3"}},
		},
		// txCA: carol is S's member, but the contract is A's; txDCA: the created
		// contract is A's. Both none: a registered contract decides alone.
		r1711TxDC: {tx: r1711RowPtr(r1711P, "", "6")},
		// At least one party is S's member: the payee's organization does not
		// matter (a missing row would reveal it).
		r1711TxCB: {tx: r1711RowPtr(r1711P, r1711P, "11")},
		r1711TxSU: {tx: r1711RowPtr(r1711P, r1711P, "15")}, // sam is in S and A: a member of each
		r1711TxXU: {tx: r1711RowPtr(r1711P, r1711P, "16")}, // X is linked to carol (S) and bob (A)
		// Kept by the transfer union (a transfer into the S router) but the
		// transaction is A's: no audit view, value cleared.
		r1711TxA2: {
			tx:        r1711RowPtr(r1711P, r1711P, ""),
			transfers: []r1711Row{{r1711P, r1711SRouter, ""}},
			internals: []r1711Row{{r1711P, r1711SRouter, ""}},
		},
		r1711TxCU: {tx: r1711RowPtr(r1711P, r1711P, "14")},
		// A revoked link is nobody's: carol decides.
		r1711TxRC: {tx: r1711RowPtr(r1711P, r1711P, "17")},
	})
	adminA := with(allNone(), map[string]r1711Expect{
		r1711TxA: {
			tx:        r1711RowPtr(r1711P, r1711ARouter, "7"),
			transfers: []r1711Row{{r1711P, r1711P, "100"}},
			internals: []r1711Row{{r1711ARouter, r1711P, "5"}},
		},
		r1711TxCA:  {tx: r1711RowPtr(r1711P, r1711ARouter, "4")},
		r1711TxCB:  {tx: r1711RowPtr(r1711P, r1711P, "11")},
		r1711TxBE:  {tx: r1711RowPtr(r1711P, r1711P, "12")},
		r1711TxSU:  {tx: r1711RowPtr(r1711P, r1711P, "15")},
		r1711TxXU:  {tx: r1711RowPtr(r1711P, r1711P, "16")},
		r1711TxDCA: {tx: r1711RowPtr(r1711P, "", "6")},
		r1711TxA2: {
			tx:        r1711RowPtr(r1711P, r1711ARouter, "8"),
			transfers: []r1711Row{{r1711P, r1711P, "77"}}, // A's token
			// The frame calls S's router: not all of its contracts are A's.
			internals: []r1711Row{{r1711ARouter, r1711P, ""}},
		},
	})
	return map[string]map[string]r1711Expect{
		"admin_s": adminS,
		// Multi-org admin of S and B: the union of both scopes.
		"admin_sb": with(with(allNone(), adminS), map[string]r1711Expect{r1711TxDE: {tx: r1711RowPtr(r1711P, r1711P, "13")}}),
		"admin_a":  adminA,
		// An expired admin membership in S adds nothing.
		"admin_a_exs": with(allNone(), adminA),
		// Tier 3: admin of the S token only — no org-wide scope, no members.
		"t3_s": with(allNone(), map[string]r1711Expect{r1711TxS: {transfers: []r1711Row{{r1711P, r1711P, "50"}}}}),
		// Admin of the default org: the landing group is not an organization's
		// membership, so no plain-value row of the other orgs' users.
		"admin_default": allNone(),
		// No admin (a read-only admin is not one): the flag is inert.
		"member_s": allNone(),
		"ro_s":     allNone(),
	}
}

func (f *r1711Fixture) assertByHash(t *testing.T, viewer, hash string, want r1711Expect) {
	t.Helper()
	got, ok := f.tx(t, viewer, hash)
	if want.tx == nil {
		assert.False(t, ok, "%s %s: by-hash must be 404, got %+v", viewer, hash, got)
	} else if assert.True(t, ok, "%s %s: by-hash must be 200", viewer, hash) {
		assert.Equal(t, *want.tx, got, "%s %s: by-hash row", viewer, hash)
	}
	wantT := want.transfers
	if wantT == nil {
		wantT = []r1711Row{}
	}
	assert.ElementsMatch(t, wantT, f.transfers(t, viewer, "/api/v1/explorer/transactions/"+hash+"/transfers", ""), "%s %s: transfers", viewer, hash)
	wantI := want.internals
	if wantI == nil {
		wantI = []r1711Row{}
	}
	assert.ElementsMatch(t, wantI, f.internals(t, viewer, "/api/v1/explorer/transactions/"+hash+"/internal", ""), "%s %s: internal", viewer, hash)
}

func TestAdminAuditView_ScopedToAdministeredOrgs_RD1711(t *testing.T) {
	f := setupR1711Fixture(t)
	f.wire(rbac.ReadProfileStandard, true)

	for viewer, perTx := range r1711FlagOnExpectations() {
		for _, hash := range r1711AllTxs {
			t.Run(fmt.Sprintf("%s/%s", viewer, hash[len(hash)-3:]), func(t *testing.T) {
				f.assertByHash(t, viewer, hash, perTx[hash])
			})
		}
	}

	// Address-scoped lists of the S router: the A transaction's transfer and
	// frame touch it, but they are A's activity — no preserved value. S's own
	// frame keeps its value.
	t.Run("admin_s/address-scoped", func(t *testing.T) {
		assert.ElementsMatch(t, []r1711Row{{r1711P, r1711SRouter, ""}},
			f.transfers(t, "admin_s", "/api/v1/explorer/addresses/"+r1711SRouter+"/transfers", "transfers"))
		assert.ElementsMatch(t, []r1711Row{{r1711SRouter, r1711P, "3"}, {r1711P, r1711SRouter, ""}},
			f.internals(t, "admin_s", "/api/v1/explorer/addresses/"+r1711SRouter+"/internal", "data"))
		assert.ElementsMatch(t, []r1711Row{{r1711P, r1711P, "50"}},
			f.transfers(t, "admin_s", "/api/v1/explorer/tokens/"+r1711SToken+"/transfers", "data"))
	})
}

// An audit-log entry is written only when an in-scope row is revealed.
func TestAdminAuditView_AuditLogOnlyForRevealedRows_RD1711(t *testing.T) {
	f := setupR1711Fixture(t)
	f.wire(rbac.ReadProfileStandard, true)

	for _, sub := range []string{"", "/transfers", "/internal"} {
		f.get(t, "admin_s", "/api/v1/explorer/transactions/"+r1711TxA+sub)
		f.get(t, "admin_s", "/api/v1/explorer/transactions/"+r1711TxBE+sub)
	}
	assert.Zero(t, f.auditRows(t, "admin_s"), "no row of another organization was revealed")

	code, body := f.get(t, "admin_s", "/api/v1/explorer/transactions/"+r1711TxS+"/transfers")
	require.Equal(t, http.StatusOK, code, string(body))
	assert.Equal(t, 1, f.auditRows(t, "admin_s"), "the in-scope transfer reveal is audited")
}

// Flag off: every admin gets exactly the default privacy behaviour.
func TestAdminAuditView_FlagOffUnchanged_RD1711(t *testing.T) {
	f := setupR1711Fixture(t)
	f.wire(rbac.ReadProfileStandard, false)

	none := r1711Expect{}
	want := map[string]map[string]r1711Expect{
		"admin_s": {
			r1711TxA:  none,
			r1711TxS:  {tx: r1711RowPtr(r1711P, r1711SRouter, ""), internals: []r1711Row{{r1711SRouter, r1711P, ""}}},
			r1711TxCB: none,
			r1711TxDC: none,
			r1711TxA2: {
				tx:        r1711RowPtr(r1711P, r1711P, ""),
				transfers: []r1711Row{{r1711P, r1711SRouter, ""}},
				internals: []r1711Row{{r1711P, r1711SRouter, ""}},
			},
		},
		"admin_a": {
			r1711TxA: {tx: r1711RowPtr(r1711P, r1711ARouter, ""), internals: []r1711Row{{r1711ARouter, r1711P, ""}}},
			r1711TxS: none,
		},
		"t3_s": {r1711TxS: none, r1711TxCB: none},
	}
	for viewer, perTx := range want {
		for hash, w := range perTx {
			t.Run(fmt.Sprintf("%s/%s", viewer, hash[len(hash)-3:]), func(t *testing.T) {
				f.assertByHash(t, viewer, hash, w)
			})
		}
	}
	for _, v := range []string{"admin_s", "admin_a", "t3_s"} {
		assert.Zero(t, f.auditRows(t, v), "flag off: no audit-view entry for %s", v)
	}
}

// Strict: the flag has no effect; admins who are not participants see nothing.
func TestAdminAuditView_StrictUnchanged_RD1711(t *testing.T) {
	f := setupR1711Fixture(t)
	f.wire(rbac.ReadProfileStrict, true)
	for _, viewer := range []string{"admin_s", "admin_a", "t3_s"} {
		for _, hash := range r1711AllTxs {
			t.Run(fmt.Sprintf("%s/%s", viewer, hash[len(hash)-3:]), func(t *testing.T) {
				f.assertByHash(t, viewer, hash, r1711Expect{})
			})
		}
	}
}

// View as never applies the audit view: an S admin viewing as a member of S
// who administers A must not get A's rows or values through the target's
// scope, and no audit-view entry is written.
func TestAdminAuditView_NotAppliedUnderViewAs_RD1711(t *testing.T) {
	f := setupR1711Fixture(t)
	f.wire(rbac.ReadProfileStandard, true)

	// Directly, the target administers A and gets A's audit view.
	f.assertByHash(t, "dual", r1711TxA, r1711Expect{
		tx:        r1711RowPtr(r1711P, r1711ARouter, "7"),
		transfers: []r1711Row{{r1711P, r1711P, "100"}},
		internals: []r1711Row{{r1711ARouter, r1711P, "5"}},
	})
	_, err := f.conn.ExecContext(context.Background(), `DELETE FROM rbac_audit_log`)
	require.NoError(t, err)

	// Viewed as by an S admin in org S: the impersonation gate's context,
	// then the production explorer handlers.
	viewAs := gin.New()
	g := viewAs.Group("/api/v1/explorer")
	g.Use(func(c *gin.Context) {
		setImpersonationContext(c, f.viewers["dual"], f.viewers["admin_s"], f.orgS)
		c.Next()
	})
	f.srv.bindExplorerEndpoints(g, g)
	viewAsRouter := f.router
	f.router = viewAs
	defer func() { f.router = viewAsRouter }()

	f.assertByHash(t, "", r1711TxA, r1711Expect{
		tx:        r1711RowPtr(r1711P, r1711ARouter, ""),
		internals: []r1711Row{{r1711ARouter, r1711P, ""}},
	})
	f.assertByHash(t, "", r1711TxBE, r1711Expect{})
	assert.Zero(t, f.auditRows(t, "dual"))
	assert.Zero(t, f.auditRows(t, "admin_s"))
}

// The administered contracts are the admin set the JSON-RPC layer uses for
// the event-rule bypass (tier 2 and tier 3, same organization only).
func TestAdminAuditView_ContractScopeMatchesRPCAdminSet_RD1711(t *testing.T) {
	f := setupR1711Fixture(t)
	ctx := context.Background()
	rpcAdmin := newDBAdminContractsResolver(f.srv.rbacAccessCtrl)
	contracts := append(append([]string{}, r1711Contracts...), r1711CreateAddress(r1711Carol, 4))
	for _, viewer := range []string{"admin_s", "admin_a", "admin_sb", "admin_a_exs", "admin_default", "t3_s", "member_s", "ro_s", "dual"} {
		scope, err := f.db.ResolveAdminAuditScope(ctx, f.viewers[viewer], contracts)
		require.NoError(t, err)
		want := rpcAdmin.Resolve(ctx, f.viewers[viewer], contracts)
		for _, c := range contracts {
			administered, registered := scope.Contracts[c]
			assert.True(t, registered, "%s: %s is registered", viewer, c)
			assert.Equal(t, want[c], administered, "%s: %s administered", viewer, c)
		}
		// The contracts-only lookup (RD-1715 admin exemptions) is the same set.
		only, err := f.db.ResolveAdministeredContracts(ctx, f.viewers[viewer], contracts)
		require.NoError(t, err)
		assert.Equal(t, scope.Contracts, only, "%s: contracts-only lookup", viewer)
	}
}

// ResolveAdminAuditScope edge cases: an organization view scope, an expired
// membership, a link whose DID has no user, membership in a system group (not
// an organization membership: sys stays S's member only).
func TestAdminAuditView_ResolverEdgeCases_RD1711(t *testing.T) {
	f := setupR1711Fixture(t)
	ctx := context.Background()
	var orgA, gS string
	require.NoError(t, f.conn.QueryRowContext(ctx, `SELECT id::text FROM organizations WHERE slug = 'r1711-a'`).Scan(&orgA))
	require.NoError(t, f.conn.QueryRowContext(ctx, `SELECT id::text FROM groups WHERE slug = 'r1711-s-users'`).Scan(&gS))

	const (
		gone  = "0x6000000000000000000000000000000000001711" // only S membership expired
		ghost = "0x6100000000000000000000000000000000001711" // linked DID without a user
		sys   = "0x6200000000000000000000000000000000001711" // S member, also in A's system group
	)
	expired := time.Now().Add(-time.Hour)
	goneUID := uuid.New().String()
	require.NoError(t, f.db.CreateUser(ctx, &rbac.User{ID: goneUID, ExternalID: "did:test:rd1711:gone", Metadata: map[string]any{}}))
	require.NoError(t, f.db.CreateMembership(ctx, &rbac.UserMembership{
		ID: uuid.New().String(), UserID: goneUID, GroupID: gS, Source: rbac.MembershipSourceAdmin, ExpiresAt: &expired,
	}))
	require.NoError(t, f.db.SystemLinkEthAddress(ctx, "did:test:rd1711:gone", gone))
	require.NoError(t, f.db.SystemLinkEthAddress(ctx, "did:test:rd1711:ghost", ghost))
	gSys := wiringCreateGroup(t, f.db, orgA, "r1711-a-system", nil, false)
	_, err := f.conn.ExecContext(ctx, `UPDATE groups SET is_system = true WHERE id = $1`, gSys)
	require.NoError(t, err)
	sysUID := wiringCreateUserInGroup(t, f.db, "did:test:rd1711:sys", gS)
	require.NoError(t, f.db.CreateMembership(ctx, &rbac.UserMembership{
		ID: uuid.New().String(), UserID: sysUID, GroupID: gSys, Source: rbac.MembershipSourceAdmin,
	}))
	require.NoError(t, f.db.SystemLinkEthAddress(ctx, "did:test:rd1711:sys", sys))

	addrs := []string{r1711Carol, r1711Dave, r1711U, gone, ghost, sys, r1711SRouter, r1711ARouter}
	scope, err := f.db.ResolveAdminAuditScope(ctx, f.viewers["admin_sb"], addrs)
	require.NoError(t, err)
	assert.Equal(t, map[string]bool{r1711Carol: true, r1711Dave: true, sys: true}, scope.Members)
	assert.Equal(t, map[string]bool{r1711SRouter: true, r1711ARouter: false}, scope.Contracts)

	// Pinned to S: B no longer counts, so dave is not a member.
	scope, err = f.db.ResolveAdminAuditScope(viewscope.WithOrg(ctx, f.orgS), f.viewers["admin_sb"], addrs)
	require.NoError(t, err)
	assert.Equal(t, map[string]bool{r1711Carol: true, sys: true}, scope.Members)
	assert.True(t, scope.Contracts[r1711SRouter])

	// An empty scope administers nothing.
	scope, err = f.db.ResolveAdminAuditScope(viewscope.WithOrg(ctx, ""), f.viewers["admin_sb"], addrs)
	require.NoError(t, err)
	assert.Empty(t, scope.Members)
	for a, v := range scope.Contracts {
		assert.False(t, v, "empty scope: %s", a)
	}
}

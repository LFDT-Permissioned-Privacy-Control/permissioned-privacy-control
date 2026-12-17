package server

import (
	"context"
	"encoding/json"
	"net/http"
	"testing"

	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"privacy-proxy/internal/explorer"
	"privacy-proxy/internal/rbac"
)

// RD-1715: with ORG_ADMIN_VIEW_USER_TXS off, the explorer's admin exemptions
// (the G10 non-participant drop and the event-access strip) apply only to rows
// of contracts the viewer administers — the JSON-RPC admin set — not to every
// row for an admin of any organization.
//
// On the RD-1711 fixture (orgs S, A, B), plus:
//
//	txMintA  bob -> A token;  transfer A token 0x0 -> bob (500)        A's mint to A's user
//	txPre    bob -> 0x..01                                            A's user calls a precompile
//	txT      bob -> A token;  transfer A token bob -> S router (21)   kept for S's admin by the transfer union
//	txMintS  carol -> S token; transfer S token 0x0 -> carol (30)     S's own mint
//	txAR     bob -> A token;  transfer A token bob -> A router (33)   into A's router
//	txPreC   carol -> 0x..01                                          S's member calls a precompile
//	txUT     carol -> unregistered token; transfer carol -> bob (44)
//	txAM     bob -> A token;  transfer A token 0x0 -> A router (55)   mint into A's router
//	txSRM    carol -> S router; transfer S token 0x0 -> carol (66)     S-token mint inside a call to S's router
//
// mr is an org admin of S who is also a plain member of A with grants (no
// admin claim) on A's router and, with event access, on A's token: they see
// both, but administer neither.
const (
	r1715Pre    = "0x0000000000000000000000000000000000000001"
	r1715Zero   = "0x0000000000000000000000000000000000000000"
	r1715UToken = "0x7070000000000000000000000000000000001715"

	r1715TxMintA = "0x1715000000000000000000000000000000000000000000000000000000000b01"
	r1715TxPre   = "0x1715000000000000000000000000000000000000000000000000000000000b02"
	r1715TxT     = "0x1715000000000000000000000000000000000000000000000000000000000b03"
	r1715TxMintS = "0x1715000000000000000000000000000000000000000000000000000000000b04"
	r1715TxAR    = "0x1715000000000000000000000000000000000000000000000000000000000b05"
	r1715TxPreC  = "0x1715000000000000000000000000000000000000000000000000000000000b06"
	r1715TxUT    = "0x1715000000000000000000000000000000000000000000000000000000000b07"
	r1715TxAM    = "0x1715000000000000000000000000000000000000000000000000000000000b08"
	r1715TxSRM   = "0x1715000000000000000000000000000000000000000000000000000000000b09"
)

func setupR1715Fixture(t *testing.T) *r1711Fixture {
	t.Helper()
	f := setupR1711Fixture(t)
	ctx := context.Background()

	var orgA, gSAdmin, aRouterID, aTokenID string
	require.NoError(t, f.conn.QueryRowContext(ctx, `SELECT id::text FROM organizations WHERE slug = 'r1711-a'`).Scan(&orgA))
	require.NoError(t, f.conn.QueryRowContext(ctx, `SELECT id::text FROM groups WHERE slug = 'r1711-s-admins'`).Scan(&gSAdmin))
	require.NoError(t, f.conn.QueryRowContext(ctx, `SELECT id::text FROM contracts WHERE address = $1`, r1711ARouter).Scan(&aRouterID))
	require.NoError(t, f.conn.QueryRowContext(ctx, `SELECT id::text FROM contracts WHERE address = $1`, r1711AToken).Scan(&aTokenID))
	gAR := wiringCreateGroup(t, f.db, orgA, "r1715-a-router-users", nil, false)
	wiringCreateGrant(t, f.db, aRouterID, gAR, nil)
	wiringCreateGrant(t, f.db, aTokenID, gAR, &rbac.EventRulesField{Wildcard: true})
	did := "did:test:rd1715:mr"
	uid := wiringCreateUserInGroup(t, f.db, did, gSAdmin)
	require.NoError(t, f.db.CreateMembership(ctx, &rbac.UserMembership{
		ID: uuid.New().String(), UserID: uid, GroupID: gAR, Source: rbac.MembershipSourceAdmin,
	}))
	require.NoError(t, f.db.SystemLinkEthAddress(ctx, did, "0x3a00000000000000000000000000000000001715"))
	f.viewers["mr"] = did

	block := seedExplorerBlock(t, f.conn)
	tx := func(hash, from, to string, value, nonce int) {
		_, err := f.conn.ExecContext(ctx,
			`INSERT INTO transactions (hash, block_number, tx_index, from_address, to_address, value, gas_used, gas_price, nonce, status, input_data)
			 VALUES ($1, $2, 0, $3, $4, $5, 21000, 1000000000, $6, 1, '0x')`, hash, block, from, to, value, nonce)
		require.NoError(t, err)
	}
	transfer := func(hash, token, from, to string, value int) {
		_, err := f.conn.ExecContext(ctx, `INSERT INTO token_transfers (tx_hash, log_index, token_address, from_address, to_address, value, block_number)
			VALUES ($1, 0, $2, $3, $4, $5, $6)`, hash, token, from, to, value, block)
		require.NoError(t, err)
	}
	tx(r1715TxMintA, r1711Bob, r1711AToken, 0, 11)
	transfer(r1715TxMintA, r1711AToken, r1715Zero, r1711Bob, 500)
	tx(r1715TxPre, r1711Bob, r1715Pre, 1, 12)
	tx(r1715TxT, r1711Bob, r1711AToken, 0, 13)
	transfer(r1715TxT, r1711AToken, r1711Bob, r1711SRouter, 21)
	tx(r1715TxMintS, r1711Carol, r1711SToken, 0, 11)
	transfer(r1715TxMintS, r1711SToken, r1715Zero, r1711Carol, 30)
	tx(r1715TxAR, r1711Bob, r1711AToken, 0, 14)
	transfer(r1715TxAR, r1711AToken, r1711Bob, r1711ARouter, 33)
	tx(r1715TxPreC, r1711Carol, r1715Pre, 2, 12)
	tx(r1715TxUT, r1711Carol, r1715UToken, 0, 13)
	transfer(r1715TxUT, r1715UToken, r1711Carol, r1711Bob, 44)
	tx(r1715TxAM, r1711Bob, r1711AToken, 0, 15)
	transfer(r1715TxAM, r1711AToken, r1715Zero, r1711ARouter, 55)
	tx(r1715TxSRM, r1711Carol, r1711SRouter, 0, 14)
	transfer(r1715TxSRM, r1711SToken, r1715Zero, r1711Carol, 66)
	return f
}

// r1715TxCount returns the by-hash row's transfer count and categories, or
// ok=false on 404.
func r1715TxCount(t *testing.T, f *r1711Fixture, viewer, hash string) (count int, categories []string, ok bool) {
	t.Helper()
	code, body := f.get(t, viewer, "/api/v1/explorer/transactions/"+hash+"?with_categories=true")
	if code == http.StatusNotFound {
		return 0, nil, false
	}
	require.Equal(t, http.StatusOK, code, string(body))
	var tx explorer.Transaction
	require.NoError(t, json.Unmarshal(body, &tx))
	return tx.TokenTransferCount, tx.TxCategories, true
}

// Flag off: the three RD-1715 rows reach no admin who does not administer
// their contract; rows of administered contracts keep the admin exemptions.
func TestAdminExemptions_ScopedToAdministeredContracts_RD1715(t *testing.T) {
	f := setupR1715Fixture(t)
	f.wire(rbac.ReadProfileStandard, false)
	transfers := func(viewer, hash string) []r1711Row {
		return f.transfers(t, viewer, "/api/v1/explorer/transactions/"+hash+"/transfers", "")
	}
	mint := []r1711Row{{r1715Zero, r1711P, ""}}

	// (a) A's mint to A's user: only A's admin (who administers the token).
	for _, v := range []string{"admin_s", "t3_s", "mr", "member_s"} {
		assert.Empty(t, transfers(v, r1715TxMintA), "%s: another organization's mint", v)
	}
	assert.Equal(t, mint, transfers("admin_a", r1715TxMintA))

	// (b) A user's precompile call: nobody administers a precompile (the
	// JSON-RPC answer is null for every non-participant).
	for _, v := range []string{"admin_s", "admin_a", "t3_s", "mr", "member_s"} {
		_, ok := f.tx(t, v, r1715TxPre)
		assert.False(t, ok, "%s: precompile call of another user", v)
	}
	code, body := f.get(t, "admin_s", "/api/v1/explorer/addresses/"+r1715Pre+"/transactions")
	require.Equal(t, http.StatusOK, code, string(body))
	assert.NotContains(t, string(body), r1715TxPre, "address list of the precompile")

	// (c) The transfer count of a row whose `to` is another organization's
	// token is stripped (the admin has no event access to that token).
	count, cats, ok := r1715TxCount(t, f, "admin_s", r1715TxT)
	require.True(t, ok, "kept by the transfer union (a transfer into S's router)")
	assert.Zero(t, count)
	assert.NotContains(t, cats, "token_transfer")
	// The transfer into S's router itself stays (an administered party).
	assert.Equal(t, []r1711Row{{r1711P, r1711SRouter, ""}}, transfers("admin_s", r1715TxT))

	// Own rows keep the exemptions: S's mint and its parent, with the count.
	for _, v := range []string{"admin_s", "t3_s"} {
		count, cats, ok = r1715TxCount(t, f, v, r1715TxMintS)
		require.True(t, ok, "%s: a call to an administered token", v)
		assert.Equal(t, 1, count, v)
		assert.Contains(t, cats, "token_transfer", v)
		assert.Equal(t, mint, transfers(v, r1715TxMintS), v)
	}
	_, ok = f.tx(t, "member_s", r1715TxMintS)
	assert.False(t, ok)
	assert.Empty(t, transfers("member_s", r1715TxMintS))

	// An admin of S who merely sees A's router (a plain grant) is treated like
	// any other grant holder there: no G10 exemption, no transfer union.
	for _, h := range []string{r1711TxA, r1715TxAR} {
		_, ok := f.tx(t, "mr", h)
		assert.False(t, ok, "mr: %s", h)
		assert.Empty(t, transfers("mr", h), "mr: %s", h)
	}
	_, ok = f.tx(t, "admin_a", r1715TxAR)
	assert.True(t, ok, "A's admin keeps the call to A's token")

	// ...and like any grant holder, they keep a transfer whose two sides they
	// see on a token their grant gives event access to, with its parent
	// (the both-sides-visible union, now also run for admins).
	assert.Equal(t, []r1711Row{{r1715Zero, r1711ARouter, "55"}}, transfers("mr", r1715TxAM))
	_, ok = f.tx(t, "mr", r1715TxAM)
	assert.True(t, ok, "mr: the mint's parent is kept by the both-sides-visible union")

	// A transfer of an administered token inside a call the admin does not
	// administer keeps its row while the parent stays hidden — as on
	// JSON-RPC, where the token's admin reads its Transfer log but not the
	// transaction (G28 (2)).
	assert.Equal(t, []r1711Row{{r1715Zero, r1711P, ""}}, transfers("t3_s", r1715TxSRM))
	_, ok = f.tx(t, "t3_s", r1715TxSRM)
	assert.False(t, ok, "t3_s does not administer S's router")

	// Global transfers of S's admin: of A's token, only the transfers into S's
	// router.
	var page struct {
		Data []explorer.TokenTransfer `json:"data"`
	}
	code, body = f.get(t, "admin_s", "/api/v1/explorer/transfers?limit=100")
	require.Equal(t, http.StatusOK, code, string(body))
	require.NoError(t, json.Unmarshal(body, &page))
	aRows := 0
	for _, tr := range page.Data {
		if r1711Norm(tr.TokenAddress) == r1711AToken {
			aRows++
			assert.Equal(t, r1711SRouter, r1711Norm(tr.To), "admin_s: A-token row %+v", tr)
		}
	}
	assert.Equal(t, 2, aRows, "the A-token transfers into S's router (txA2, txT)")
}

// Flag on: rows the audit view keeps are not dropped by the narrowed
// exemptions (a member's precompile call, a transfer of an unregistered token).
func TestAdminExemptions_AuditViewRowsKept_RD1715(t *testing.T) {
	f := setupR1715Fixture(t)
	f.wire(rbac.ReadProfileStandard, true)

	got, ok := f.tx(t, "admin_s", r1715TxPreC)
	require.True(t, ok, "S's member's precompile call, in S's audit scope")
	assert.Equal(t, r1711Row{From: r1711P, To: r1715Pre, Value: "2"}, got)
	_, ok = f.tx(t, "admin_a", r1715TxPreC)
	assert.False(t, ok, "not in A's scope")

	for _, v := range []string{"admin_s", "admin_a"} { // carol is S's, bob is A's member
		assert.Equal(t, []r1711Row{{r1711P, r1711P, "44"}},
			f.transfers(t, v, "/api/v1/explorer/transactions/"+r1715TxUT+"/transfers", ""), v)
	}
	// The transaction row counts transfers of its `to` token only for an admin
	// of that token: S's admin sees the audit-kept transfer, not the count.
	count, cats, ok := r1715TxCount(t, f, "admin_s", r1715TxUT)
	require.True(t, ok, "S's member's call, in S's audit scope")
	assert.Zero(t, count)
	assert.NotContains(t, cats, "token_transfer")
	assert.Empty(t, f.transfers(t, "member_s", "/api/v1/explorer/transactions/"+r1715TxUT+"/transfers", ""))
}

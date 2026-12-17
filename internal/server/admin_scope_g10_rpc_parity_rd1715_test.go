package server

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"privacy-proxy/internal/explorer"
	"privacy-proxy/internal/rbac"
)

// RD-1715: on one database, JSON-RPC and the explorer agree for admins on the
// rows the admin exemptions decide: eth_getTransactionByHash is non-null
// exactly when GET /transactions/:hash is 200, and an admin's eth_getLogs
// returns a token's Transfer exactly when /transactions/:hash/transfers
// returns its row. Org O owns token C; X is another organization.
//
//	rpTx1    E -> C (O's token), the read-profile fixture's transaction
//	pre      Q -> 0x..01        another user's precompile call
//	mint     Q -> C; Transfer(0x0, R, 9) on C
//
// Not covered, documented divergences (REDACTION_SPEC G10): a transaction sent
// by an administered contract (a top-level sender is a wallet), and a transfer
// of another organization's token into or out of an administered contract,
// which the explorer keeps for the contract's admin while eth_getLogs applies
// the token's own rules.
func TestAdminExemptions_RPCExplorerParity_RD1715(t *testing.T) {
	f := setupRPFixture(t)
	router := f.explorerRouter()
	ctx := context.Background()

	// An org admin of the other organization X.
	gXAdmin := wiringCreateGroup(t, f.db, f.otherID, "rp-x-admins", nil, true)
	did := "did:test:rp:other_admin"
	uid := wiringCreateUserInGroup(t, f.db, did, gXAdmin)
	require.NoError(t, f.db.SystemLinkEthAddress(ctx, did, "0xad0e000000000000000000000000000000001715"))
	f.viewers["other_admin"] = rpViewer{name: "other_admin", did: did, uuid: uid, org: f.otherID, addr: "0xad0e000000000000000000000000000000001715"}

	const (
		pre      = "0x1715000000000000000000000000000000000000000000000000000000000c01"
		mint     = "0x1715000000000000000000000000000000000000000000000000000000000c02"
		precomp  = "0x0000000000000000000000000000000000000001"
		zeroAddr = "0x0000000000000000000000000000000000000000"
	)
	for _, tx := range []struct{ hash, to string }{{pre, precomp}, {mint, rpC}} {
		_, err := f.conn.ExecContext(ctx,
			`INSERT INTO transactions (hash, block_number, tx_index, from_address, to_address, value, gas_used, gas_price, nonce, status, input_data)
			 VALUES ($1, $2, 1, $3, $4, 0, 21000, 1000000000, 3, 1, '0x')`, tx.hash, f.block, rpQ, tx.to)
		require.NoError(t, err)
	}
	_, err := f.conn.ExecContext(ctx, `INSERT INTO token_transfers (tx_hash, log_index, token_address, from_address, to_address, value, block_number)
		VALUES ($1, 0, $2, $3, $4, 9, $5)`, mint, rpC, zeroAddr, rpR, f.block)
	require.NoError(t, err)

	f.wireExplorer(rbac.ReadProfileStandard)
	f.srv.config.OrgAdminViewUserTxs = false
	p := f.rpProcessor(rbac.ReadProfileStandard)

	txBody := func(hash, from, to string) []byte {
		obj := rpTxObject(hash, from, "0x")
		obj["to"] = to
		return rpEnvelope(t, obj)
	}
	txs := []struct {
		hash, from, to string
	}{{rpTx1, rpE, rpC}, {pre, rpQ, precomp}, {mint, rpQ, rpC}}
	// payee is left out: the explorer also counts calldata participation,
	// which JSON-RPC does not (unrelated to the admin exemptions).
	viewers := []string{"participant", "ordinary", "contract_admin", "org_admin", "visibleto", "other_org", "other_admin", "anonymous"}
	for _, name := range viewers {
		v := f.viewers[name]
		for _, tx := range txs {
			t.Run(fmt.Sprintf("tx/%s/%s", name, tx.hash[len(tx.hash)-3:]), func(t *testing.T) {
				rpc := string(rpResult(t, f.call(t, p, v, rbac.MethodGetTransactionByHash, []any{tx.hash}, txBody(tx.hash, tx.from, tx.to))))
				code, body := f.explorerGet(t, router, v, "/api/v1/explorer/transactions/"+tx.hash)
				assert.Equal(t, rpc != "null", code == http.StatusOK, "rpc=%s explorer=%d %s", rpc, code, body)
			})
		}
	}

	mintLog := rpEnvelope(t, []map[string]any{{
		"address": rpC, "topics": []string{rpT0, zeroPadAddrToTopic(zeroAddr), zeroPadAddrToTopic(rpR)}, "data": rpValueWord(9),
		"blockNumber": "0x1", "transactionHash": mint, "logIndex": "0x0", "removed": false,
	}})
	for _, name := range []string{"org_admin", "contract_admin", "other_admin"} {
		v := f.viewers[name]
		t.Run("mint/"+name, func(t *testing.T) {
			var rpcLogs []json.RawMessage
			require.NoError(t, json.Unmarshal(rpResult(t, f.call(t, p, v, rbac.MethodGetLogs, []any{map[string]any{"address": rpC}}, mintLog)), &rpcLogs))
			code, body := f.explorerGet(t, router, v, "/api/v1/explorer/transactions/"+mint+"/transfers")
			require.Equal(t, http.StatusOK, code, string(body))
			var rows []explorer.TokenTransfer
			require.NoError(t, json.Unmarshal(body, &rows))
			assert.Equal(t, len(rpcLogs), len(rows), "eth_getLogs %d vs /transfers %s", len(rpcLogs), body)
			assert.Equal(t, name != "other_admin", len(rows) == 1, "only the token's admins: %s", body)
		})
	}
}

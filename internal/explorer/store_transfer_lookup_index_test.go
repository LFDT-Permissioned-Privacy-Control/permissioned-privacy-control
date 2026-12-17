package explorer

import (
	"context"
	"database/sql"
	"strings"
	"testing"
)

// The transfer-union lookups run on every transaction-list request and every
// home-page stats refresh. The indexer stores addresses lowercase (ops-indexer
// migration 005) and indexes token_transfers by from_address, to_address and
// token_address. The lookups must compare those columns directly, so the
// indexes apply; LOWER(column) forces a scan of every transfer.
func TestTransferLookupsUseAddressIndexes(t *testing.T) {
	dbURL, cleanup := setupTestContainer(t)
	defer cleanup()
	sqlDB, err := sql.Open("pgx", dbURL)
	if err != nil {
		t.Fatalf("open sql db: %v", err)
	}
	defer sqlDB.Close()
	setupExplorerSchema(t, sqlDB)
	seedTransferParticipantFixtures(t, sqlDB)
	ctx := context.Background()
	if _, err := sqlDB.ExecContext(ctx, `
		CREATE INDEX IF NOT EXISTS idx_transfer_token ON token_transfers(token_address, block_number DESC);
		CREATE INDEX IF NOT EXISTS idx_transfer_from ON token_transfers(from_address, block_number DESC);
		CREATE INDEX IF NOT EXISTS idx_transfer_to ON token_transfers(to_address, block_number DESC);
		ANALYZE token_transfers;`); err != nil {
		t.Fatalf("create indexes: %v", err)
	}

	conn, err := sqlDB.Conn(ctx)
	if err != nil {
		t.Fatalf("conn: %v", err)
	}
	defer conn.Close()
	// With sequential and plain index scans off, the only remaining path is a
	// bitmap scan whose index condition is the address predicate itself, so
	// the plan proves the predicates can use the address indexes. (On a tiny
	// table the planner would otherwise walk the tx_hash index for ORDER BY.)
	if _, err := conn.ExecContext(ctx, `SET enable_seqscan = off; SET enable_indexscan = off; SET enable_indexonlyscan = off`); err != nil {
		t.Fatalf("restrict scans: %v", err)
	}
	explain := func(t *testing.T, query string, args []any) string {
		t.Helper()
		rows, err := conn.QueryContext(ctx, "EXPLAIN "+query, args...)
		if err != nil {
			t.Fatalf("explain: %v", err)
		}
		defer rows.Close()
		var lines []string
		for rows.Next() {
			var line string
			if err := rows.Scan(&line); err != nil {
				t.Fatalf("scan plan: %v", err)
			}
			lines = append(lines, line)
		}
		return strings.Join(lines, "\n")
	}

	t.Run("participant lookup", func(t *testing.T) {
		query, args := transferParticipantQuery([]string{"0xadmin_visible_orgmate"}, nil, 10000)
		got := explain(t, query, args)
		if strings.Contains(got, "Seq Scan on token_transfers") ||
			!strings.Contains(got, "idx_transfer_from") || !strings.Contains(got, "idx_transfer_to") {
			t.Fatalf("participant lookup does not use the address indexes:\n%s", got)
		}
	})
	t.Run("between lookup", func(t *testing.T) {
		query, args := transferBetweenQuery([]string{"0xadmin_visible_orgmate"}, []string{"0xtoken"}, nil, 10000)
		got := explain(t, query, args)
		if strings.Contains(got, "Seq Scan on token_transfers") || !strings.Contains(got, "idx_transfer_") {
			t.Fatalf("between lookup does not use an address index:\n%s", got)
		}
	})

	store, err := NewStore(dbURL)
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	defer store.Close()
	t.Run("mixed-case input still matches the lowercase rows", func(t *testing.T) {
		got, err := store.FindTransferParticipantTxs(ctx, []string{" 0xADMIN_VISIBLE_ORGMATE "}, nil, 100)
		if err != nil {
			t.Fatalf("FindTransferParticipantTxs: %v", err)
		}
		if !got["0xtx_visible_recipient"] {
			t.Fatalf("expected 0xtx_visible_recipient, got %v", got)
		}
	})
}

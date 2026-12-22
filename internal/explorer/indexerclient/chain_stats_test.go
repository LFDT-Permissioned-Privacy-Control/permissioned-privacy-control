package indexerclient

import (
	"context"
	"database/sql"
	"errors"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	indexerv1 "privacy-proxy/gen/go/chain_indexer/v1"
	"privacy-proxy/internal/db"
	"privacy-proxy/internal/explorer"
)

type statsIndexerClient struct {
	indexerv1.IndexerServiceClient
	stats func(context.Context) (*indexerv1.ChainStats, error)
}

func (f statsIndexerClient) GetChainStats(ctx context.Context, _ *indexerv1.Empty, _ ...grpc.CallOption) (*indexerv1.ChainStats, error) {
	return f.stats(ctx)
}

var allChainStatsFields = []string{"totalBlocks", "totalTransactions", "totalAddresses", "totalTokens", "avgBlockTime"}

// scopedFilter is a resolved viewer scope: one visible address, listed twice
// with different case to prove the address total counts distinct addresses.
func scopedFilter() *explorer.VisibilityFilter {
	return &explorer.VisibilityFilter{
		ChainStatsVisibilityKnown: true,
		VisibleAddresses:          []string{"owner", "OWNER"},
	}
}

// grpcOnlyBackend has no SQL store. Any fallback to the indexer database
// dereferences the nil *Store and fails the test.
func grpcOnlyBackend(source func(context.Context) (*indexerv1.ChainStats, error)) *Backend {
	return &Backend{client: statsIndexerClient{stats: source}}
}

func TestChainStatsFromIndexerGRPC(t *testing.T) {
	raw := &indexerv1.ChainStats{
		TotalBlocks: 123, TotalTransactions: 987, TotalAddresses: 654, AvgBlockTimeSeconds: 4,
	}
	healthy := grpcOnlyBackend(func(context.Context) (*indexerv1.ChainStats, error) { return raw, nil })

	t.Run("unfiltered caller gets the indexer's public figures", func(t *testing.T) {
		stats, err := healthy.GetChainStatsFiltered(t.Context(), nil)
		require.NoError(t, err)
		require.Equal(t, &explorer.ChainStats{
			TotalBlocks: 123, TotalTransactions: 987, TotalAddresses: 654, AvgBlockTime: 4,
			PrivacyEnabled: true, Unavailable: []string{"totalTokens"},
		}, stats)
	})
	t.Run("scoped viewer without a transaction counter gets public block facts and no transaction total", func(t *testing.T) {
		stats, err := healthy.GetChainStatsFiltered(t.Context(), scopedFilter())
		require.NoError(t, err)
		require.Equal(t, &explorer.ChainStats{
			TotalBlocks: 123, TotalAddresses: 1, AvgBlockTime: 4,
			PrivacyEnabled: true, Unavailable: []string{"totalTokens", "totalTransactions"},
		}, stats)
	})
	t.Run("unresolved scope yields no exact-looking private value", func(t *testing.T) {
		stats, err := healthy.GetChainStatsFiltered(t.Context(), &explorer.VisibilityFilter{})
		require.NoError(t, err)
		require.EqualValues(t, 123, stats.TotalBlocks)
		require.Zero(t, stats.TotalTransactions)
		require.Zero(t, stats.TotalAddresses)
		require.Zero(t, stats.TotalTokens)
		require.ElementsMatch(t, []string{"totalAddresses", "totalTransactions", "totalTokens"}, stats.Unavailable)
	})
	t.Run("indexer error marks every metric unavailable without touching SQL", func(t *testing.T) {
		outage := grpcOnlyBackend(func(context.Context) (*indexerv1.ChainStats, error) {
			return nil, status.Error(codes.Unavailable, "indexer unavailable")
		})
		stats, err := outage.GetChainStatsFiltered(t.Context(), scopedFilter())
		require.NoError(t, err)
		require.Zero(t, stats.TotalBlocks)
		require.Zero(t, stats.AvgBlockTime)
		require.EqualValues(t, 1, stats.TotalAddresses, "the scoped address total does not come from the indexer")
		require.ElementsMatch(t, []string{"totalBlocks", "totalTransactions", "totalTokens", "avgBlockTime"}, stats.Unavailable)

		unfiltered, err := outage.GetChainStatsFiltered(t.Context(), nil)
		require.NoError(t, err)
		require.Equal(t, &explorer.ChainStats{PrivacyEnabled: true, Unavailable: allChainStatsFields}, unfiltered)
	})
	t.Run("a slow indexer is waited for, not cut short", func(t *testing.T) {
		slow := grpcOnlyBackend(func(ctx context.Context) (*indexerv1.ChainStats, error) {
			select {
			case <-time.After(400 * time.Millisecond):
				return raw, nil
			case <-ctx.Done():
				return nil, status.FromContextError(ctx.Err()).Err()
			}
		})
		stats, err := slow.GetChainStatsFiltered(t.Context(), nil)
		require.NoError(t, err)
		require.EqualValues(t, 123, stats.TotalBlocks)
		require.Equal(t, []string{"totalTokens"}, stats.Unavailable)
	})
	t.Run("a hung indexer stops at the caller deadline without touching SQL", func(t *testing.T) {
		hung := grpcOnlyBackend(func(ctx context.Context) (*indexerv1.ChainStats, error) {
			<-ctx.Done()
			return nil, status.FromContextError(ctx.Err()).Err()
		})
		ctx, stop := context.WithTimeout(t.Context(), 100*time.Millisecond)
		defer stop()
		stats, err := hung.GetChainStatsFiltered(ctx, scopedFilter())
		require.ErrorIs(t, err, context.DeadlineExceeded)
		require.Nil(t, stats)
	})
	t.Run("caller cancellation never returns partial data", func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		interrupted := grpcOnlyBackend(func(context.Context) (*indexerv1.ChainStats, error) {
			cancel()
			return raw, nil
		})
		stats, err := interrupted.GetChainStatsFiltered(ctx, scopedFilter())
		require.ErrorIs(t, err, context.Canceled)
		require.Nil(t, stats)
	})
	t.Run("incomplete totals and a missing average stay unavailable", func(t *testing.T) {
		backfilling := grpcOnlyBackend(func(context.Context) (*indexerv1.ChainStats, error) {
			return &indexerv1.ChainStats{
				TotalBlocks: 123, TotalTransactions: 987, TotalAddresses: 654, StatsIncomplete: true,
			}, nil
		})
		stats, err := backfilling.GetChainStatsFiltered(t.Context(), scopedFilter())
		require.NoError(t, err)
		require.Zero(t, stats.TotalBlocks)
		require.Zero(t, stats.TotalTransactions)
		require.Zero(t, stats.AvgBlockTime)
		require.EqualValues(t, 1, stats.TotalAddresses)
		require.ElementsMatch(t, []string{"totalBlocks", "totalTransactions", "totalTokens", "avgBlockTime"}, stats.Unavailable)
	})
}

// TestChainStatsLegacySQLStore covers the SQL store's own chain statistics,
// which the gRPC backend overrides; it pins them until those store readers
// are removed. The store keeps its existing row counts and reads no other
// indexer table.
func TestChainStatsLegacySQLStore(t *testing.T) {
	dsn, cleanup := db.SetupTestContainer(t)
	t.Cleanup(cleanup)
	store, err := explorer.NewStore(dsn)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, store.Close()) })
	conn, err := sql.Open("pgx", dsn)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, conn.Close()) })
	_, err = conn.ExecContext(t.Context(), `
		CREATE TABLE blocks (number bigint PRIMARY KEY, timestamp bigint);
		INSERT INTO blocks SELECT n, CASE WHEN n < 5 THEN n ELSE 100000 + 2*n END
			FROM generate_series(1, 105) n;
		CREATE TABLE transactions (hash text PRIMARY KEY, from_address text, to_address text);
		INSERT INTO transactions VALUES ('own-in', 'other', 'owner'), ('own-create', 'owner', NULL),
			('hidden', 'other', 'private');
		CREATE TABLE address_stats (address text PRIMARY KEY);
		INSERT INTO address_stats VALUES ('owner'), ('other'), ('private');
		CREATE TABLE token_transfers (token_address text);
		INSERT INTO token_transfers VALUES ('token-a'), ('token-a'), ('token-b');
		-- Indexer bookkeeping that OPS must not read: wrong counters and an
		-- unfinished backfill would change the result if they were consulted.
		CREATE TABLE chain_counters (name text PRIMARY KEY, count bigint);
		INSERT INTO chain_counters VALUES ('blocks_total', 999), ('transactions_total', 444),
			('addresses_total', 555), ('tokens_total', 666);
		CREATE TABLE stats_backfill (id int PRIMARY KEY, completed_at timestamptz);
		INSERT INTO stats_backfill VALUES (1, NULL);
	`)
	require.NoError(t, err)

	t.Run("unfiltered caller gets row counts and the indexer's block-time formula", func(t *testing.T) {
		stats, err := store.GetChainStats(t.Context())
		require.NoError(t, err)
		require.Equal(t, &explorer.ChainStats{
			TotalBlocks: 105, TotalTransactions: 3, TotalAddresses: 3, TotalTokens: 2,
			AvgBlockTime: 2, PrivacyEnabled: true,
		}, stats)
	})
	t.Run("a slow full count is waited for, not cut short", func(t *testing.T) {
		lock, err := conn.BeginTx(t.Context(), nil)
		require.NoError(t, err)
		_, err = lock.ExecContext(t.Context(), "LOCK TABLE transactions IN ACCESS EXCLUSIVE MODE")
		require.NoError(t, err)
		release := time.AfterFunc(400*time.Millisecond, func() { _ = lock.Rollback() })
		defer release.Stop()

		stats, err := store.GetChainStats(t.Context())
		require.NoError(t, err)
		require.EqualValues(t, 105, stats.TotalBlocks)
		require.EqualValues(t, 3, stats.TotalTransactions)
		require.EqualValues(t, 2, stats.AvgBlockTime)
		require.Empty(t, stats.Unavailable)
	})
	t.Run("scoped viewer reads no raw address or token totals", func(t *testing.T) {
		lock, err := conn.BeginTx(t.Context(), nil)
		require.NoError(t, err)
		defer lock.Rollback()
		_, err = lock.ExecContext(t.Context(), "LOCK TABLE address_stats, token_transfers IN ACCESS EXCLUSIVE MODE")
		require.NoError(t, err)

		stats, err := store.GetChainStatsFiltered(t.Context(), scopedFilter())
		require.NoError(t, err)
		require.Equal(t, &explorer.ChainStats{
			TotalBlocks: 105, TotalTransactions: 2, TotalAddresses: 1, AvgBlockTime: 2,
			PrivacyEnabled: true, Unavailable: []string{"totalTokens"},
		}, stats)
	})
	t.Run("transactions shared by hash are counted like the transaction page", func(t *testing.T) {
		filter := scopedFilter()
		filter.VisibleTxHashes = []string{"hidden"}
		want, err := store.CountTransactionsFiltered(t.Context(), filter)
		require.NoError(t, err)
		require.EqualValues(t, 3, want)

		withIndexer := &Backend{Store: store, client: statsIndexerClient{stats: func(context.Context) (*indexerv1.ChainStats, error) {
			return &indexerv1.ChainStats{TotalBlocks: 123, AvgBlockTimeSeconds: 4}, nil
		}}}
		for name, backend := range map[string]explorer.ExplorerBackend{"store": store, "indexer": withIndexer} {
			stats, err := backend.GetChainStatsFiltered(t.Context(), filter)
			require.NoError(t, err, name)
			require.Equal(t, want, stats.TotalTransactions, name)
			require.NotContains(t, stats.Unavailable, "totalTransactions", name)
		}
	})
	t.Run("scoped viewer gets the transaction page count on both backends", func(t *testing.T) {
		raw := &indexerv1.ChainStats{TotalBlocks: 123, TotalTransactions: 987, TotalAddresses: 654, AvgBlockTimeSeconds: 4}
		withIndexer := &Backend{Store: store, client: statsIndexerClient{stats: func(context.Context) (*indexerv1.ChainStats, error) {
			return raw, nil
		}}}
		stats, err := withIndexer.GetChainStatsFiltered(t.Context(), scopedFilter())
		require.NoError(t, err)
		require.Equal(t, &explorer.ChainStats{
			TotalBlocks: 123, TotalTransactions: 2, TotalAddresses: 1, AvgBlockTime: 4,
			PrivacyEnabled: true, Unavailable: []string{"totalTokens"},
		}, stats)

		stats, err = store.GetChainStatsFiltered(t.Context(), scopedFilter())
		require.NoError(t, err)
		require.Equal(t, &explorer.ChainStats{
			TotalBlocks: 105, TotalTransactions: 2, TotalAddresses: 1, AvgBlockTime: 2,
			PrivacyEnabled: true, Unavailable: []string{"totalTokens"},
		}, stats)
	})
	t.Run("scoped count does not depend on the indexer answering", func(t *testing.T) {
		outage := &Backend{Store: store, client: statsIndexerClient{stats: func(context.Context) (*indexerv1.ChainStats, error) {
			return nil, status.Error(codes.Unavailable, "indexer unavailable")
		}}}
		stats, err := outage.GetChainStatsFiltered(t.Context(), scopedFilter())
		require.NoError(t, err)
		require.EqualValues(t, 2, stats.TotalTransactions)
		require.EqualValues(t, 1, stats.TotalAddresses)
		require.ElementsMatch(t, []string{"totalBlocks", "totalTokens", "avgBlockTime"}, stats.Unavailable)
	})
	t.Run("empty scope is an exact zero without a query", func(t *testing.T) {
		lock, err := conn.BeginTx(t.Context(), nil)
		require.NoError(t, err)
		defer lock.Rollback()
		_, err = lock.ExecContext(t.Context(), "LOCK TABLE transactions IN ACCESS EXCLUSIVE MODE")
		require.NoError(t, err)

		filter := scopedFilter()
		filter.VisibleAddresses = nil
		stats, err := store.GetChainStatsFiltered(t.Context(), filter)
		require.NoError(t, err)
		require.Zero(t, stats.TotalTransactions)
		require.Zero(t, stats.TotalAddresses)
		require.Equal(t, []string{"totalTokens"}, stats.Unavailable)
	})
	t.Run("scoped count error is reported unavailable and keeps the other figures", func(t *testing.T) {
		failing := func(context.Context, *explorer.VisibilityFilter) (int64, error) {
			return 0, errors.New("count failed")
		}
		stats, err := explorer.ApplyChainStatsVisibility(t.Context(), failing,
			explorer.ChainStats{TotalBlocks: 105, AvgBlockTime: 2, PrivacyEnabled: true}, scopedFilter())
		require.NoError(t, err)
		require.EqualValues(t, 105, stats.TotalBlocks)
		require.EqualValues(t, 2, stats.AvgBlockTime)
		require.EqualValues(t, 1, stats.TotalAddresses)
		require.Zero(t, stats.TotalTransactions)
		require.ElementsMatch(t, []string{"totalTokens", "totalTransactions"}, stats.Unavailable)
	})
	t.Run("a count blocked past the caller deadline returns the context error", func(t *testing.T) {
		lock, err := conn.BeginTx(t.Context(), nil)
		require.NoError(t, err)
		defer lock.Rollback()
		_, err = lock.ExecContext(t.Context(), "LOCK TABLE transactions IN ACCESS EXCLUSIVE MODE")
		require.NoError(t, err)

		ctx, stop := context.WithTimeout(t.Context(), 200*time.Millisecond)
		defer stop()
		stats, err := store.GetChainStatsFiltered(ctx, scopedFilter())
		require.ErrorIs(t, err, context.DeadlineExceeded)
		require.Nil(t, stats)
	})
	t.Run("blocks without distinct timestamps have no average", func(t *testing.T) {
		tx, err := conn.BeginTx(t.Context(), nil)
		require.NoError(t, err)
		defer tx.Rollback()
		_, err = tx.ExecContext(t.Context(), "UPDATE blocks SET timestamp = 1")
		require.NoError(t, err)
		require.NoError(t, tx.Commit())
		t.Cleanup(func() {
			cleanupCtx, stop := context.WithTimeout(context.WithoutCancel(t.Context()), time.Second)
			defer stop()
			_, err := conn.ExecContext(cleanupCtx,
				"UPDATE blocks SET timestamp = CASE WHEN number < 5 THEN number ELSE 100000 + 2*number END")
			require.NoError(t, err)
		})

		stats, err := store.GetChainStats(t.Context())
		require.NoError(t, err)
		require.Zero(t, stats.AvgBlockTime)
		require.Equal(t, []string{"avgBlockTime"}, stats.Unavailable)
	})
	t.Run("caller cancellation never returns partial data", func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		cancel()
		stats, err := store.GetChainStatsFiltered(ctx, scopedFilter())
		require.ErrorIs(t, err, context.Canceled)
		require.Nil(t, stats)
	})
}

package indexerclient

import (
	"context"
	"database/sql"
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

func TestViewerChainStatsSources(t *testing.T) {
	dsn, cleanup := db.SetupTestContainer(t)
	t.Cleanup(cleanup)
	store, err := explorer.NewStore(dsn)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, store.Close()) })
	conn, err := sql.Open("pgx", dsn)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, conn.Close()) })
	ctx := t.Context()
	_, err = conn.ExecContext(ctx, `
		CREATE TABLE chain_counters (name text PRIMARY KEY, count bigint);
		INSERT INTO chain_counters VALUES ('blocks_total', 999), ('transactions_total', 444),
			('addresses_total', 555), ('tokens_total', 666);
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
	`)
	require.NoError(t, err)

	exact := &explorer.VisibilityFilter{
		AllPrivate: true, ChainStatsVisibilityKnown: true, ChainStatsTransactionsExact: true,
		VisibleAddresses: []string{"owner", "OWNER"},
	}
	raw := &indexerv1.ChainStats{
		TotalBlocks: 123, TotalTransactions: 987, TotalAddresses: 654, AvgBlockTimeSeconds: 4,
	}
	backend := func(source func(context.Context) (*indexerv1.ChainStats, error)) *Backend {
		return &Backend{Store: store, client: statsIndexerClient{stats: source}}
	}
	healthy := backend(func(context.Context) (*indexerv1.ChainStats, error) { return raw, nil })

	t.Run("uses gRPC public facts and only scoped private values", func(t *testing.T) {
		stats, err := healthy.GetChainStatsFiltered(t.Context(), exact)
		require.NoError(t, err)
		require.Equal(t, &explorer.ChainStats{
			TotalBlocks: 123, TotalTransactions: 2, TotalAddresses: 1, AvgBlockTime: 4,
			PrivacyEnabled: true, Unavailable: []string{"totalTokens"},
		}, stats)
	})
	t.Run("unknown visibility yields no exact-looking private value", func(t *testing.T) {
		stats, err := healthy.GetChainStatsFiltered(t.Context(), &explorer.VisibilityFilter{AllPrivate: true})
		require.NoError(t, err)
		require.EqualValues(t, 123, stats.TotalBlocks)
		require.Zero(t, stats.TotalTransactions)
		require.Zero(t, stats.TotalAddresses)
		require.Zero(t, stats.TotalTokens)
		require.ElementsMatch(t, []string{"totalAddresses", "totalTransactions", "totalTokens"}, stats.Unavailable)
	})
	t.Run("standard candidate set without exact parity is unavailable", func(t *testing.T) {
		filter := *exact
		filter.ChainStatsTransactionsExact = false
		stats, err := healthy.GetChainStatsFiltered(t.Context(), &filter)
		require.NoError(t, err)
		require.Zero(t, stats.TotalTransactions)
		require.EqualValues(t, 1, stats.TotalAddresses)
		require.ElementsMatch(t, []string{"totalTransactions", "totalTokens"}, stats.Unavailable)
	})
	t.Run("verified empty scope has exact zero", func(t *testing.T) {
		filter := *exact
		filter.VisibleAddresses = nil
		stats, err := healthy.GetChainStatsFiltered(t.Context(), &filter)
		require.NoError(t, err)
		require.Zero(t, stats.TotalTransactions)
		require.Zero(t, stats.TotalAddresses)
		require.Equal(t, []string{"totalTokens"}, stats.Unavailable)
	})
	t.Run("gRPC outage falls back to maintained counters", func(t *testing.T) {
		outage := backend(func(context.Context) (*indexerv1.ChainStats, error) {
			return nil, status.Error(codes.Unavailable, "indexer unavailable")
		})
		stats, err := outage.GetChainStatsFiltered(t.Context(), exact)
		require.NoError(t, err)
		require.EqualValues(t, 999, stats.TotalBlocks)
		require.EqualValues(t, 2, stats.AvgBlockTime)
		require.EqualValues(t, 2, stats.TotalTransactions)
		require.EqualValues(t, 1, stats.TotalAddresses)
		require.Zero(t, stats.TotalTokens)
		require.Equal(t, []string{"totalTokens"}, stats.Unavailable)
	})
	t.Run("gRPC deadline discards late results", func(t *testing.T) {
		late := backend(func(ctx context.Context) (*indexerv1.ChainStats, error) {
			<-ctx.Done()
			return raw, nil
		})
		stats, err := late.GetChainStatsFiltered(t.Context(), exact)
		require.NoError(t, err)
		require.EqualValues(t, 999, stats.TotalBlocks)
	})
	t.Run("private SQL timeout keeps public facts", func(t *testing.T) {
		lock, err := conn.BeginTx(t.Context(), nil)
		require.NoError(t, err)
		defer lock.Rollback()
		_, err = lock.ExecContext(t.Context(), "LOCK TABLE transactions IN ACCESS EXCLUSIVE MODE")
		require.NoError(t, err)

		stats, err := healthy.GetChainStatsFiltered(t.Context(), exact)
		require.NoError(t, err)
		require.EqualValues(t, 123, stats.TotalBlocks)
		require.EqualValues(t, 4, stats.AvgBlockTime)
		require.EqualValues(t, 1, stats.TotalAddresses)
		require.Zero(t, stats.TotalTransactions)
		require.ElementsMatch(t, []string{"totalTransactions", "totalTokens"}, stats.Unavailable)
	})
	t.Run("caller cancellation never returns partial data", func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		interrupted := backend(func(context.Context) (*indexerv1.ChainStats, error) {
			cancel()
			return raw, nil
		})
		stats, err := interrupted.GetChainStatsFiltered(ctx, exact)
		require.ErrorIs(t, err, context.Canceled)
		require.Nil(t, stats)
	})
	t.Run("incomplete source totals and a missing average stay unavailable", func(t *testing.T) {
		backfilling := backend(func(context.Context) (*indexerv1.ChainStats, error) {
			return &indexerv1.ChainStats{
				TotalBlocks: 123, TotalTransactions: 987, TotalAddresses: 654, StatsIncomplete: true,
			}, nil
		})
		stats, err := backfilling.GetChainStatsFiltered(t.Context(), exact)
		require.NoError(t, err)
		require.Zero(t, stats.TotalBlocks)
		require.Zero(t, stats.TotalTransactions)
		require.Zero(t, stats.AvgBlockTime)
		require.EqualValues(t, 1, stats.TotalAddresses)
		require.ElementsMatch(t, []string{"totalBlocks", "totalTransactions", "totalTokens", "avgBlockTime"}, stats.Unavailable)

		tx, err := conn.BeginTx(t.Context(), nil)
		require.NoError(t, err)
		defer tx.Rollback()
		_, err = tx.ExecContext(t.Context(), `
			CREATE TABLE stats_backfill (id int PRIMARY KEY, completed_at timestamptz);
			CREATE TABLE stats_backfill_balance_keys (address text);
			INSERT INTO stats_backfill VALUES (1, now());
			INSERT INTO stats_backfill_balance_keys VALUES ('pending');
			UPDATE blocks SET timestamp = 1;
		`)
		require.NoError(t, err)
		require.NoError(t, tx.Commit())
		t.Cleanup(func() {
			cleanupCtx, stop := context.WithTimeout(context.WithoutCancel(t.Context()), time.Second)
			defer stop()
			_, err := conn.ExecContext(cleanupCtx, `
				DROP TABLE stats_backfill, stats_backfill_balance_keys;
				UPDATE blocks SET timestamp = CASE WHEN number < 5 THEN number ELSE 100000 + 2*number END;
			`)
			require.NoError(t, err)
		})
		stats, err = store.GetChainStatsFiltered(t.Context(), exact)
		require.NoError(t, err)
		require.Zero(t, stats.TotalBlocks)
		require.Zero(t, stats.TotalTransactions)
		require.Zero(t, stats.AvgBlockTime)
		require.EqualValues(t, 1, stats.TotalAddresses)
		require.ElementsMatch(t, []string{"totalBlocks", "totalTransactions", "totalTokens", "avgBlockTime"}, stats.Unavailable)
	})
	t.Run("old SQL schema uses bounded legacy reads", func(t *testing.T) {
		_, err := conn.ExecContext(t.Context(), "DROP TABLE chain_counters")
		require.NoError(t, err)
		stats, err := store.GetChainStats(t.Context())
		require.NoError(t, err)
		require.Equal(t, &explorer.ChainStats{
			TotalBlocks: 105, TotalTransactions: 3, TotalAddresses: 3, TotalTokens: 2,
			AvgBlockTime: 2, PrivacyEnabled: true,
		}, stats)
		scoped, err := store.GetChainStatsFiltered(t.Context(), exact)
		require.NoError(t, err)
		require.EqualValues(t, 105, scoped.TotalBlocks)
		require.EqualValues(t, 2, scoped.TotalTransactions)
		require.EqualValues(t, 1, scoped.TotalAddresses)
		require.Zero(t, scoped.TotalTokens)
		require.Equal(t, []string{"totalTokens"}, scoped.Unavailable)
	})
}

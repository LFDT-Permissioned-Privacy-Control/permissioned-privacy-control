package explorer

import (
	"context"
	"database/sql"
	"errors"
	"log/slog"
	"slices"
	"strings"
	"time"

	"github.com/jackc/pgx/v5/pgconn"
)

const (
	ChainStatsSourceTimeout = 125 * time.Millisecond
	ChainStatsCountTimeout  = 225 * time.Millisecond
)

// GetChainStats returns unfiltered stats for callers that are allowed to see them.
func (s *Store) GetChainStats(ctx context.Context) (*ChainStats, error) {
	return s.readChainStats(ctx, true)
}

func (s *Store) GetChainStatsFiltered(ctx context.Context, filter *VisibilityFilter) (*ChainStats, error) {
	stats, err := s.readChainStats(ctx, !isFilterActive(filter))
	if err != nil {
		return nil, err
	}
	return s.ApplyChainStatsVisibility(ctx, *stats, filter)
}

func (s *Store) readChainStats(ctx context.Context, includePrivate bool) (*ChainStats, error) {
	stats := &ChainStats{PrivacyEnabled: true}
	var stored [4]sql.NullInt64
	counterCtx, stop := context.WithTimeout(ctx, ChainStatsSourceTimeout)
	defer stop()

	// A filtered request reads only the public block counter from SQL. The
	// comparison to NULL also distinguishes a missing maintained counter from
	// a real zero in a newly initialized database.
	err := s.db.QueryRowContext(counterCtx, `
		SELECT
			(SELECT count FROM chain_counters WHERE name = 'blocks_total'),
			CASE WHEN $1 THEN (SELECT count FROM chain_counters WHERE name = 'transactions_total') END,
			CASE WHEN $1 THEN (SELECT count FROM chain_counters WHERE name = 'addresses_total') END,
			CASE WHEN $1 THEN (SELECT count FROM chain_counters WHERE name = 'tokens_total') END
	`, includePrivate).Scan(&stored[0], &stored[1], &stored[2], &stored[3])
	legacySchema := hasSQLState(err, "42P01") || hasSQLState(err, "42501")

	var incomplete bool
	// Older indexer schemas lack historical backfill state. A missing table
	// is expected on those deployments; other errors leave the totals unknown.
	backfillErr := s.db.QueryRowContext(counterCtx, `
		SELECT EXISTS (
			SELECT 1 FROM stats_backfill WHERE id = 1
			AND (completed_at IS NULL OR EXISTS (SELECT 1 FROM stats_backfill_balance_keys))
		)
	`).Scan(&incomplete)
	if hasSQLState(backfillErr, "42P01") {
		backfillErr = nil
	}

	counters := []struct {
		field string
		dst   *int64
		query string
	}{
		{"totalBlocks", &stats.TotalBlocks, "SELECT COUNT(*) FROM blocks"},
		{"totalTransactions", &stats.TotalTransactions, "SELECT COUNT(*) FROM transactions"},
		{"totalAddresses", &stats.TotalAddresses, "SELECT COUNT(*) FROM address_stats"},
		{"totalTokens", &stats.TotalTokens, "SELECT COUNT(DISTINCT token_address) FROM token_transfers"},
	}
	if !includePrivate {
		counters = counters[:1]
		if incomplete || backfillErr != nil {
			stats.recordUnavailable("totalTransactions", backfillErr)
		}
	}
	for i, counter := range counters {
		if incomplete || backfillErr != nil {
			stats.recordUnavailable(counter.field, backfillErr)
			continue
		}
		if err != nil && !legacySchema {
			stats.recordUnavailable(counter.field, err)
			continue
		}
		if stored[i].Valid {
			*counter.dst = stored[i].Int64
			continue
		}
		// Old or partially initialized schemas retain their existing count
		// semantics, but all legacy queries share the source deadline.
		var count int64
		if err := s.db.QueryRowContext(counterCtx, counter.query).Scan(&count); err != nil {
			stats.recordUnavailable(counter.field, err)
		} else {
			*counter.dst = count
		}
	}
	var average sql.NullFloat64
	// Keep the newest 100 intervals, including the predecessor of the oldest,
	// without running the window function over the entire block history.
	if err := s.db.QueryRowContext(counterCtx, `
		SELECT AVG(diff) FROM (
			SELECT timestamp - LAG(timestamp) OVER (ORDER BY number) AS diff
			FROM (SELECT number, timestamp FROM blocks ORDER BY number DESC LIMIT 101) recent
		) samples WHERE diff > 0
	`).Scan(&average); err != nil {
		stats.recordUnavailable("avgBlockTime", err)
	} else if average.Valid {
		stats.AvgBlockTime = average.Float64
	} else {
		stats.recordUnavailable("avgBlockTime", nil)
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return stats, nil
}

func hasSQLState(err error, code string) bool {
	var pgErr *pgconn.PgError
	return errors.As(err, &pgErr) && pgErr.Code == code
}

// ApplyChainStatsVisibility combines public chain facts from the SQL or gRPC
// source with independently bounded private counts. Raw source counts are
// discarded before evaluating the viewer's filter.
func (s *Store) ApplyChainStatsVisibility(ctx context.Context, stats ChainStats, filter *VisibilityFilter) (*ChainStats, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if !isFilterActive(filter) {
		return &stats, nil
	}

	stats.TotalTransactions = 0
	stats.TotalAddresses = 0
	stats.TotalTokens = 0
	stats.recordUnavailable("totalTokens", nil)

	if !filter.ChainStatsVisibilityKnown {
		stats.recordUnavailable("totalAddresses", nil)
		stats.recordUnavailable("totalTransactions", nil)
		return &stats, nil
	}

	if filter.AllPrivate {
		visible := make(map[string]struct{}, len(filter.VisibleAddresses))
		for _, address := range filter.VisibleAddresses {
			visible[strings.ToLower(address)] = struct{}{}
		}
		stats.Unavailable = slices.DeleteFunc(stats.Unavailable, func(field string) bool { return field == "totalAddresses" })
		stats.TotalAddresses = int64(len(visible))
	} else {
		// The production handler always builds an allowlist. It has no exact
		// address count for callers supplying a legacy blocklist filter.
		stats.recordUnavailable("totalAddresses", nil)
	}

	if !filter.ChainStatsTransactionsExact || !filter.AllPrivate || len(filter.VisibleTxHashes) > 0 {
		stats.recordUnavailable("totalTransactions", nil)
	} else if len(filter.VisibleAddresses) > 0 && !slices.Contains(stats.Unavailable, "totalTransactions") {
		countCtx, stopCount := context.WithTimeout(ctx, ChainStatsCountTimeout)
		defer stopCount()
		count, err := s.CountTransactionsFiltered(countCtx, filter)
		if err != nil {
			stats.recordUnavailable("totalTransactions", err)
		} else {
			stats.TotalTransactions = count
		}
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return &stats, nil
}

func (stats *ChainStats) recordUnavailable(field string, err error) {
	if slices.Contains(stats.Unavailable, field) {
		return
	}
	if err != nil {
		slog.Debug("explorer stats unavailable", "field", field, "error", err)
	}
	stats.Unavailable = append(stats.Unavailable, field)
}

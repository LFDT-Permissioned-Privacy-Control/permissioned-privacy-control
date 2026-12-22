package explorer

import (
	"context"
	"database/sql"
	"errors"
	"log/slog"
	"slices"
	"strings"
)

// TransactionCounter counts the transactions a visibility filter admits.
type TransactionCounter func(ctx context.Context, filter *VisibilityFilter) (int64, error)

// chainStatsFields lists every metric of ChainStats by its JSON name.
var chainStatsFields = []string{"totalBlocks", "totalTransactions", "totalAddresses", "totalTokens", "avgBlockTime"}

// UnavailableChainStats returns stats whose every metric is a placeholder.
func UnavailableChainStats() *ChainStats {
	return &ChainStats{PrivacyEnabled: true, Unavailable: slices.Clone(chainStatsFields)}
}

// GetChainStats returns unfiltered stats for callers that are allowed to see them.
func (s *Store) GetChainStats(ctx context.Context) (*ChainStats, error) {
	return s.readChainStats(ctx, true)
}

// GetChainStatsFiltered returns public block statistics and the totals the
// viewer's filter allows. For scoped viewers, the only private total counted
// in SQL is the transaction total of the viewer's filter.
func (s *Store) GetChainStatsFiltered(ctx context.Context, filter *VisibilityFilter) (*ChainStats, error) {
	stats, err := s.readChainStats(ctx, !isFilterActive(filter))
	if err != nil {
		return nil, err
	}
	return ApplyChainStatsVisibility(ctx, s.CountTransactionsFiltered, *stats, filter)
}

// readChainStats is the SQL store's own chain statistics. The explorer API
// always runs on the indexer gRPC backend, which overrides GetChainStats and
// GetChainStatsFiltered, so it does not reach this path; it stays until the
// overridden store readers are removed. It keeps the store's existing row
// counts; a scoped request reads only the blocks.
func (s *Store) readChainStats(ctx context.Context, includePrivate bool) (*ChainStats, error) {
	stats := &ChainStats{PrivacyEnabled: true}

	// The newest-100 sample uses the same span-per-interval formula as the
	// indexer. Every query runs under the caller's deadline only.
	var average sql.NullFloat64
	err := s.db.QueryRowContext(ctx, `
		SELECT (MAX(timestamp) - MIN(timestamp))::float8 / NULLIF(COUNT(*) - 1, 0)
		FROM (SELECT timestamp FROM blocks ORDER BY number DESC LIMIT 100) recent
	`).Scan(&average)
	switch {
	case err != nil:
		stats.recordUnavailable(ctx, "avgBlockTime", err)
	case average.Valid && average.Float64 > 0:
		stats.AvgBlockTime = average.Float64
	default:
		stats.recordUnavailable(ctx, "avgBlockTime", nil)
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
	}
	for _, counter := range counters {
		if err := s.db.QueryRowContext(ctx, counter.query).Scan(counter.dst); err != nil {
			*counter.dst = 0
			stats.recordUnavailable(ctx, counter.field, err)
		}
	}

	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return stats, nil
}

// ApplyChainStatsVisibility reduces public chain statistics to what the
// viewer's filter allows. A scoped viewer gets the public block facts, the
// number of visible addresses and no token total, because the source totals
// include rows the viewer cannot see. The transaction total is count applied
// to the viewer's filter: the same count as the total of the viewer's
// transaction list. It does not depend on the source of the public facts.
func ApplyChainStatsVisibility(ctx context.Context, count TransactionCounter, stats ChainStats, filter *VisibilityFilter) (*ChainStats, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if !isFilterActive(filter) {
		return &stats, nil
	}

	stats.Unavailable = slices.Clone(stats.Unavailable)
	stats.TotalTransactions = 0
	stats.TotalAddresses = 0
	stats.TotalTokens = 0
	stats.recordUnavailable(ctx, "totalTokens", nil)
	stats.recordUnavailable(ctx, "totalTransactions", nil)

	// Only a resolved allowlist names every address the viewer can see.
	if !filter.ChainStatsVisibilityKnown {
		stats.recordUnavailable(ctx, "totalAddresses", nil)
		return &stats, nil
	}
	visible := make(map[string]struct{}, len(filter.VisibleAddresses))
	for _, address := range filter.VisibleAddresses {
		visible[strings.ToLower(address)] = struct{}{}
	}
	stats.markAvailable("totalAddresses")
	stats.TotalAddresses = int64(len(visible))

	switch {
	case len(visible) == 0 && len(filter.VisibleTxHashes) == 0:
		stats.markAvailable("totalTransactions")
	case count != nil:
		total, err := count(ctx, filter)
		if err != nil {
			slog.Log(ctx, ChainStatsFailureLogLevel(err), "explorer stats unavailable", "field", "totalTransactions", "error", err)
		} else {
			stats.TotalTransactions = total
			stats.markAvailable("totalTransactions")
		}
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return &stats, nil
}

func (stats *ChainStats) markAvailable(field string) {
	stats.Unavailable = slices.DeleteFunc(stats.Unavailable, func(listed string) bool { return listed == field })
}

func (stats *ChainStats) recordUnavailable(ctx context.Context, field string, err error) {
	if slices.Contains(stats.Unavailable, field) {
		return
	}
	if err != nil {
		slog.Log(ctx, ChainStatsFailureLogLevel(err), "explorer stats unavailable", "field", field, "error", err)
	}
	stats.Unavailable = append(stats.Unavailable, field)
}

// ChainStatsFailureLogLevel keeps cancellations and budget expiry at Debug
// while making operational failures visible at the normal log level.
func ChainStatsFailureLogLevel(err error) slog.Level {
	if errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled) {
		return slog.LevelDebug
	}
	return slog.LevelWarn
}

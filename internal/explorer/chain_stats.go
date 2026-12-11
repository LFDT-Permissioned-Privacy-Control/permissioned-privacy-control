package explorer

import (
	"context"
	"database/sql"
	"errors"
	"log/slog"
	"slices"
	"strings"
	"time"
)

// ChainStatsSourceTimeout bounds the read of public chain statistics, from the
// indexer's gRPC API or from the legacy SQL store.
const ChainStatsSourceTimeout = 125 * time.Millisecond

// ChainStatsCountTimeout bounds a strict-profile viewer's transaction count.
const ChainStatsCountTimeout = 225 * time.Millisecond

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
// in SQL is the strict-profile transaction total.
func (s *Store) GetChainStatsFiltered(ctx context.Context, filter *VisibilityFilter) (*ChainStats, error) {
	stats, err := s.readChainStats(ctx, !isFilterActive(filter))
	if err != nil {
		return nil, err
	}
	return ApplyChainStatsVisibility(ctx, s.CountTransactionsFiltered, *stats, filter)
}

// readChainStats serves deployments without the indexer gRPC API. It keeps
// the store's existing row counts; a scoped request reads only the blocks.
func (s *Store) readChainStats(ctx context.Context, includePrivate bool) (*ChainStats, error) {
	stats := &ChainStats{PrivacyEnabled: true}
	sourceCtx, stop := context.WithTimeout(ctx, ChainStatsSourceTimeout)
	defer stop()

	// Read the indexed newest-100 sample before a full count can exhaust the
	// source budget. Use the same span-per-interval formula as the indexer.
	var average sql.NullFloat64
	err := s.db.QueryRowContext(sourceCtx, `
		SELECT (MAX(timestamp) - MIN(timestamp))::float8 / NULLIF(COUNT(*) - 1, 0)
		FROM (SELECT timestamp FROM blocks ORDER BY number DESC LIMIT 100) recent
	`).Scan(&average)
	switch {
	case err != nil:
		stats.recordUnavailable(sourceCtx, "avgBlockTime", err)
	case average.Valid && average.Float64 > 0:
		stats.AvgBlockTime = average.Float64
	default:
		stats.recordUnavailable(sourceCtx, "avgBlockTime", nil)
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
		if err := s.db.QueryRowContext(sourceCtx, counter.query).Scan(counter.dst); err != nil {
			*counter.dst = 0
			stats.recordUnavailable(sourceCtx, counter.field, err)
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
// include rows the viewer cannot see. The transaction total is counted with
// count only when the filter is exact (strict read profile) and is otherwise
// unavailable. The count does not depend on the source of the public facts.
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
	if !filter.ChainStatsVisibilityKnown || !filter.AllPrivate {
		stats.recordUnavailable(ctx, "totalAddresses", nil)
		return &stats, nil
	}
	visible := make(map[string]struct{}, len(filter.VisibleAddresses))
	for _, address := range filter.VisibleAddresses {
		visible[strings.ToLower(address)] = struct{}{}
	}
	stats.markAvailable("totalAddresses")
	stats.TotalAddresses = int64(len(visible))

	if filter.ChainStatsTransactionsExact && len(filter.VisibleTxHashes) == 0 {
		switch {
		case len(visible) == 0:
			stats.markAvailable("totalTransactions")
		case count != nil:
			countCtx, stop := context.WithTimeout(ctx, ChainStatsCountTimeout)
			total, err := count(countCtx, filter)
			stop()
			if err != nil {
				slog.Log(ctx, ChainStatsFailureLogLevel(err), "explorer stats unavailable", "field", "totalTransactions", "error", err)
			} else {
				stats.TotalTransactions = total
				stats.markAvailable("totalTransactions")
			}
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

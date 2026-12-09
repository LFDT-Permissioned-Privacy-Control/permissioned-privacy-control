package explorer

import (
	"context"
	"database/sql"
	"log/slog"
	"slices"
	"strings"
	"time"
)

// ChainStatsSourceTimeout bounds the read of public chain statistics, from the
// indexer's gRPC API or from the legacy SQL store.
const ChainStatsSourceTimeout = 125 * time.Millisecond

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
// viewer's filter allows. A scoped viewer's totals are never counted in SQL.
func (s *Store) GetChainStatsFiltered(ctx context.Context, filter *VisibilityFilter) (*ChainStats, error) {
	stats, err := s.readChainStats(ctx, !isFilterActive(filter))
	if err != nil {
		return nil, err
	}
	return ApplyChainStatsVisibility(ctx, *stats, filter)
}

// readChainStats serves deployments without the indexer gRPC API. It keeps
// the store's existing row counts; a scoped request reads only the blocks.
func (s *Store) readChainStats(ctx context.Context, includePrivate bool) (*ChainStats, error) {
	stats := &ChainStats{PrivacyEnabled: true}
	sourceCtx, stop := context.WithTimeout(ctx, ChainStatsSourceTimeout)
	defer stop()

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
			stats.recordUnavailable(counter.field, err)
		}
	}

	// Same formula as the indexer's GetChainStats: the span of the newest 100
	// blocks divided by the intervals between them.
	var average sql.NullFloat64
	err := s.db.QueryRowContext(sourceCtx, `
		SELECT (MAX(timestamp) - MIN(timestamp))::float8 / NULLIF(COUNT(*) - 1, 0)
		FROM (SELECT timestamp FROM blocks ORDER BY number DESC LIMIT 100) recent
	`).Scan(&average)
	switch {
	case err != nil:
		stats.recordUnavailable("avgBlockTime", err)
	case average.Valid && average.Float64 > 0:
		stats.AvgBlockTime = average.Float64
	default:
		stats.recordUnavailable("avgBlockTime", nil)
	}

	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return stats, nil
}

// ApplyChainStatsVisibility reduces public chain statistics to what the
// viewer's filter allows. It reads no data: a scoped viewer gets the public
// block facts, the number of visible addresses, and no transaction or token
// totals, because the source totals include rows the viewer cannot see.
func ApplyChainStatsVisibility(ctx context.Context, stats ChainStats, filter *VisibilityFilter) (*ChainStats, error) {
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
	stats.recordUnavailable("totalTokens", nil)
	stats.recordUnavailable("totalTransactions", nil)

	// Only a resolved allowlist names every address the viewer can see.
	if !filter.ChainStatsVisibilityKnown || !filter.AllPrivate {
		stats.recordUnavailable("totalAddresses", nil)
		return &stats, nil
	}
	visible := make(map[string]struct{}, len(filter.VisibleAddresses))
	for _, address := range filter.VisibleAddresses {
		visible[strings.ToLower(address)] = struct{}{}
	}
	stats.Unavailable = slices.DeleteFunc(stats.Unavailable, func(field string) bool { return field == "totalAddresses" })
	stats.TotalAddresses = int64(len(visible))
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

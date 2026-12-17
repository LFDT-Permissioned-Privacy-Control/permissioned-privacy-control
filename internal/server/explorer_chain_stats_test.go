package server

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/require"

	"privacy-proxy/internal/explorer"
)

type chainStatsBackend struct {
	explorer.ExplorerBackend
	stats func(context.Context, *explorer.VisibilityFilter) (*explorer.ChainStats, error)
}

func (b chainStatsBackend) GetChainStatsFiltered(ctx context.Context, filter *explorer.VisibilityFilter) (*explorer.ChainStats, error) {
	return b.stats(ctx, filter)
}

func TestExplorerChainStatsViewAsUsesOnlyPublicFacts(t *testing.T) {
	s := &Server{explorerStore: chainStatsBackend{stats: func(ctx context.Context, filter *explorer.VisibilityFilter) (*explorer.ChainStats, error) {
		require.True(t, filter.AllPrivate)
		require.False(t, filter.ChainStatsVisibilityKnown)
		require.Empty(t, filter.VisibleAddresses)
		deadline, ok := ctx.Deadline()
		require.True(t, ok)
		require.LessOrEqual(t, time.Until(deadline), explorerStatsTimeout)
		return explorer.ApplyChainStatsVisibility(ctx, nil, explorer.ChainStats{
			TotalBlocks: 11, AvgBlockTime: 2, PrivacyEnabled: true,
			TotalTransactions: 42, TotalAddresses: 23, TotalTokens: 32,
		}, filter)
	}}}
	response := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(response)
	c.Request = httptest.NewRequest(http.MethodGet, "/api/v1/explorer/stats", nil)
	setImpersonationContext(c, "did:example:target", "did:example:actor", "org-a")

	s.getExplorerStats(c)

	require.Equal(t, http.StatusOK, response.Code)
	require.Equal(t, "private, no-store", response.Header().Get("Cache-Control"))
	var stats explorer.ChainStats
	require.NoError(t, json.Unmarshal(response.Body.Bytes(), &stats))
	require.EqualValues(t, 11, stats.TotalBlocks)
	require.EqualValues(t, 2, stats.AvgBlockTime)
	require.Zero(t, stats.TotalTransactions)
	require.Zero(t, stats.TotalAddresses)
	require.Zero(t, stats.TotalTokens)
	require.ElementsMatch(t, []string{"totalTransactions", "totalAddresses", "totalTokens"}, stats.Unavailable)
}

func TestExplorerChainStatsDeadlineReturnsUnavailable(t *testing.T) {
	saved := explorerStatsTimeout
	explorerStatsTimeout = 50 * time.Millisecond
	t.Cleanup(func() { explorerStatsTimeout = saved })
	s := &Server{explorerStore: chainStatsBackend{stats: func(ctx context.Context, _ *explorer.VisibilityFilter) (*explorer.ChainStats, error) {
		_, hasDeadline := ctx.Deadline()
		require.True(t, hasDeadline)
		<-ctx.Done()
		require.ErrorIs(t, ctx.Err(), context.DeadlineExceeded)
		return nil, ctx.Err()
	}}}
	response := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(response)
	c.Request = httptest.NewRequest(http.MethodGet, "/api/v1/explorer/stats", nil)
	setImpersonationContext(c, "did:example:target", "did:example:actor", "org-a")

	s.getExplorerStats(c)

	require.Equal(t, http.StatusOK, response.Code)
	var stats explorer.ChainStats
	require.NoError(t, json.Unmarshal(response.Body.Bytes(), &stats))
	require.Equal(t, explorer.ChainStats{
		PrivacyEnabled: true,
		Unavailable:    []string{"totalBlocks", "totalTransactions", "totalAddresses", "totalTokens", "avgBlockTime"},
	}, stats)
}

func TestExplorerChainStatsCallerCancellationReturnsNoData(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()

	s := &Server{explorerStore: chainStatsBackend{stats: func(context.Context, *explorer.VisibilityFilter) (*explorer.ChainStats, error) {
		cancel()
		return &explorer.ChainStats{TotalBlocks: 11, AvgBlockTime: 2, PrivacyEnabled: true}, nil
	}}}
	response := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(response)
	c.Request = httptest.NewRequest(http.MethodGet, "/api/v1/explorer/stats", nil).WithContext(ctx)
	setImpersonationContext(c, "did:example:target", "did:example:actor", "org-a")

	s.getExplorerStats(c)

	require.False(t, c.Writer.Written())
	require.Empty(t, response.Body.Bytes())
}

// The request cap is a safety net against a hung query, not a performance
// target: slow but working sources are waited for, so it must leave seconds,
// not milliseconds, for large chains on modest hardware.
func TestExplorerChainStatsTimeoutIsASafetyNet(t *testing.T) {
	require.GreaterOrEqual(t, explorerStatsTimeout, 5*time.Second)
}

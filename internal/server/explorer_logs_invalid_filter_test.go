package server

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/require"
	grpccodes "google.golang.org/grpc/codes"
	grpcstatus "google.golang.org/grpc/status"

	"privacy-proxy/internal/explorer"
)

type logsErrBackend struct {
	explorer.ExplorerBackend
	err error
}

func (b logsErrBackend) GetLogs(context.Context, *string, *string, *uint64, *uint64, int) ([]explorer.Log, error) {
	return nil, b.err
}

// A log query the indexer rejects as invalid (for example one with no address,
// topic or block range) is the caller's error: 400 with a fixed message. Any
// other store failure stays a 500. Neither answer carries the store's error text.
func TestExplorerLogsRejectedQueryIsBadRequest(t *testing.T) {
	cases := map[string]struct {
		err  error
		code int
	}{
		"indexer rejects the query": {grpcstatus.Error(grpccodes.InvalidArgument, "ListLogs: filter required (backend detail)"), http.StatusBadRequest},
		"other store failure":       {errors.New("query failed (backend detail)"), http.StatusInternalServerError},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			s := &Server{explorerStore: logsErrBackend{err: tc.err}}
			rec := httptest.NewRecorder()
			c, _ := gin.CreateTestContext(rec)
			c.Request = httptest.NewRequest(http.MethodGet, "/api/v1/explorer/logs", nil)

			s.getExplorerLogs(c)

			require.Equal(t, tc.code, rec.Code, rec.Body.String())
			require.NotContains(t, rec.Body.String(), "backend detail")
		})
	}
}

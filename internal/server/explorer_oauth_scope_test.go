package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"privacy-proxy/internal/apimodels"
	"privacy-proxy/internal/auth"
	"privacy-proxy/internal/metrics"

	"github.com/stretchr/testify/require"
)

func TestExplorerOAuthScope_Routes(t *testing.T) {
	f := setupImpersonationFixture(t)
	s := f.srv.Server
	s.metrics = metrics.New("test")
	s.authRateLimiter = NewAuthRateLimiter(DevAuthRateLimiterConfig())
	t.Cleanup(s.authRateLimiter.Stop)
	s.config.FrontendURL = "http://localhost:5173"
	s.jsonrpcProcessor = newEnvelopeCanaryProcessor(f.srv.testServerRBAC, newEnvelopeCanaryNode(t))
	router := s.setupRouter()

	walletPage := httptest.NewRecorder()
	router.ServeHTTP(walletPage, httptest.NewRequest(http.MethodGet, "http://localhost:8080/oauth/wallet-management", nil))
	require.Equal(t, http.StatusFound, walletPage.Code)
	require.Equal(t, "http://localhost:5173/link-wallet", walletPage.Header().Get("Location"))

	readToken, err := s.jwtService.IssueExplorerAccessToken(f.adminDID, true)
	require.NoError(t, err)
	memberToken, err := s.jwtService.IssueExplorerAccessToken(f.userDID, true)
	require.NoError(t, err)
	coreToken, err := s.jwtService.IssueAccessToken(f.adminDID, true)
	require.NoError(t, err)

	impersonatedRead := impersonatePath(f.userDID, f.orgID, "/api/v1/explorer/chain-id")
	tests := []struct {
		name, token, method, path, body string
		status                          int
	}{
		{name: "chain read", token: readToken, method: "GET", path: "/api/v1/explorer/chain-id", status: 200},
		{name: "wallet list", token: readToken, method: "GET", path: "/eth/addresses", status: 200},
		{name: "View-as read", token: readToken, method: "GET", path: impersonatedRead, status: 200},
		{name: "View-as requires admin", token: memberToken, method: "GET", path: impersonatedRead, status: 403},
		{name: "View-as target is checked", token: readToken, method: "GET", path: impersonatePath(f.otherOrgUserDID, f.orgID, "/api/v1/explorer/chain-id"), status: 404},
		{name: "admin read", token: readToken, method: "GET", path: "/api/v1/admin/status", status: 401},
		{name: "wallet change", token: readToken, method: "POST", path: "/eth/link/challenge", status: 401},
		{name: "indexing write", token: readToken, method: "POST", path: "/api/v1/explorer/index/block/1", status: 401},
		{name: "chain height RPC", token: readToken, method: "POST", path: "/", body: `{"jsonrpc":"2.0","id":1,"method":"eth_blockNumber","params":[]}`, status: 200},
		{name: "RPC with full transactions", token: readToken, method: "POST", path: "/rpc", body: `{"jsonrpc":"2.0","id":1,"method":"eth_getBlockByNumber","params":["latest",true]}`, status: 404},
		{name: "unneeded RPC method", token: readToken, method: "POST", path: "/rpc", body: `{"jsonrpc":"2.0","id":1,"method":"eth_chainId","params":[]}`, status: 404},
		{name: "core wallet read", token: coreToken, method: "GET", path: "/api/v1/eth/addresses", status: 200},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			req := httptest.NewRequest(tt.method, tt.path, strings.NewReader(tt.body))
			req.RemoteAddr = "127.0.0.1:1234"
			req.Header.Set("Authorization", "Bearer "+tt.token)
			rec := httptest.NewRecorder()
			router.ServeHTTP(rec, req)
			require.Equal(t, tt.status, rec.Code, rec.Body.String())
		})
	}
}

func TestExplorerOAuthScope_IntrospectReportsAudience(t *testing.T) {
	f := setupImpersonationFixture(t)
	s := f.srv.Server
	s.metrics = metrics.New("test")
	s.authRateLimiter = NewAuthRateLimiter(DevAuthRateLimiterConfig())
	t.Cleanup(s.authRateLimiter.Stop)
	router := s.setupRouter()

	explorerAccess, err := s.jwtService.IssueExplorerAccessToken(f.userDID, true)
	require.NoError(t, err)
	explorerRefresh, err := s.jwtService.IssueExplorerRefreshToken(f.userDID)
	require.NoError(t, err)
	require.NoError(t, s.db.SaveRefreshToken(t.Context(), auth.HashToken(explorerRefresh), f.userDID, time.Now().Add(time.Hour)))
	coreAccess, err := s.jwtService.IssueAccessToken(f.userDID, true)
	require.NoError(t, err)

	introspect := func(t *testing.T, token string) apimodels.IntrospectResponse {
		t.Helper()
		req := httptest.NewRequest(http.MethodPost, "/api/v1/introspect", strings.NewReader(url.Values{"token": {token}}.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		rec := httptest.NewRecorder()
		router.ServeHTTP(rec, req)
		require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
		var resp apimodels.IntrospectResponse
		require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &resp))
		require.True(t, resp.Active)
		return resp
	}

	require.Equal(t, []string{"ops:explorer:read"}, introspect(t, explorerAccess).Aud)
	require.Equal(t, []string{"ops:explorer:read"}, introspect(t, explorerRefresh).Aud)
	require.Empty(t, introspect(t, coreAccess).Aud)
}

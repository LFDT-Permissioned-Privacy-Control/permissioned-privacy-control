package server

// Proves banned parity on GET /api/v1/me/admin-status through the actual
// pinned handler, the real JWT middleware and the real RBAC store: a full
// org admin is answered with their administered organizations, and a banned
// user with a still-valid access token is refused 403 "user is banned" —
// the same refusal the stock admin surface applies.
import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestMyAdminStatusBannedParity(t *testing.T) {
	srv, router := setupTieredAdminTestServer(t, "")
	userDID, orgID, _ := createOrgAndAdminUser(t, srv)

	token, err := srv.jwtService.IssueAccessToken(userDID, true)
	require.NoError(t, err)

	probe := func() *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodGet, "/api/v1/me/admin-status", nil)
		req.Header.Set("Authorization", "Bearer "+token)
		resp := httptest.NewRecorder()
		router.ServeHTTP(resp, req)
		return resp
	}

	// Eligible full org admin: the authorization answer carries the org.
	resp := probe()
	require.Equal(t, http.StatusOK, resp.Code, resp.Body.String())
	var body map[string]any
	require.NoError(t, json.Unmarshal(resp.Body.Bytes(), &body))
	assert.Equal(t, true, body["is_admin"])
	assert.Contains(t, body["admin_org_ids"], orgID)

	// Ban the same user while the access token is still valid.
	user, err := srv.db.GetUserByExternalID(t.Context(), userDID)
	require.NoError(t, err)
	user.Banned = true
	require.NoError(t, srv.db.UpdateUser(t.Context(), user))

	// The patched guard refuses the still-valid banned session with the
	// admin surface's exact refusal.
	resp = probe()
	require.Equal(t, http.StatusForbidden, resp.Code, resp.Body.String())
	require.Contains(t, resp.Body.String(), "user is banned")
}

// Package explorerscope limits where the Explorer's read-only token is
// accepted. The SSO handoff gives the Explorer a token for a distinct audience;
// this gate admits a request carrying such a token only when the token
// verifies and the server's own ServeMux resolves the request to an
// allowlisted read route, and, on the organization RPC route, only for a
// method on the shared Explorer list. Every other route, including routes
// added later, refuses it. Requests with Core tokens or no token pass through
// unchanged.
//
// The gate is the route policy. It is not the only check: operations that are
// not explicitly opted in verify tokens for the Core audience only, and the
// RPC engines apply the same method list, so they reject an Explorer token
// even if a request reached them.
package explorerscope

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"slices"
	"strings"
	"unicode/utf8"

	"privacy-proxy/internal/disclosurehttp"
	"privacy-proxy/internal/identity"
	"privacy-proxy/internal/operational/rpcactivity"
	"privacy-proxy/internal/policybundle"
	"privacy-proxy/internal/rpcmethoddata"
	"privacy-proxy/internal/selfhttp"
	"privacy-proxy/internal/strictjson"
	"privacy-proxy/internal/wallethttp"
)

// Route is one ServeMux pattern an Explorer read token may reach, with the
// single HTTP method it may use there.
type Route struct {
	Pattern string
	Method  string
	// RPC routes additionally require one JSON-RPC call to an allowlisted
	// read method.
	RPC bool
}

// routes are the exact patterns the server registers for the Explorer's
// read flows. A pattern absent here refuses an Explorer token.
var routes = []Route{
	{Pattern: selfhttp.Path, Method: http.MethodGet},
	{Pattern: rpcactivity.ExplorerPattern, Method: http.MethodGet},
	{Pattern: wallethttp.OwnAddressesPattern, Method: http.MethodGet},
	{Pattern: disclosurehttp.ListCasesPattern, Method: http.MethodGet},
	{Pattern: disclosurehttp.CasePattern, Method: http.MethodGet},
	{Pattern: disclosurehttp.CaseAuditPattern, Method: http.MethodGet},
	{Pattern: disclosurehttp.CaseReadPattern, Method: http.MethodPost},
	{Pattern: rpcactivity.OrganizationPattern, Method: http.MethodPost, RPC: true},
}

// Routes returns a copy of the route allowlist.
func Routes() []Route { return slices.Clone(routes) }

// RPCMethods returns a copy of the JSON-RPC method allowlist. The list is
// shared with the RPC engines, which enforce it again for Explorer tokens.
func RPCMethods() []string { return rpcmethoddata.ExplorerMethods() }

// Refusal bodies. The code tells the Explorer to send the user to the OPS
// console for the operation.
const Code = "explorer_token_not_permitted"

var refused = []byte(`{"error":"` + Code + `"}` + "\n")
var refusedRPC = []byte(`{"jsonrpc":"2.0","id":null,"error":{"code":-32001,"message":"` + Code + `"}}` + "\n")

const maxRPCDepth = 64

// maxRPCBytes bounds an Explorer RPC body; it matches the Explorer's own
// request limit and is below the general RPC limit.
const maxRPCBytes = 256 << 10

var ErrInvalid = errors.New("invalid Explorer scope gate")

type Config struct {
	// Mux is the server's own route table. The gate asks it which pattern
	// would serve a request, so routing and policy cannot disagree.
	Mux *http.ServeMux
	// Snapshot selects the identity catalog whose token limits apply.
	Snapshot *policybundle.CatalogSnapshot
	Clock    identity.Clock
	Log      *slog.Logger
}

type Gate struct {
	mux      *http.ServeMux
	verifier *identity.Verifier
	log      *slog.Logger
	routes   map[string]Route
}

func New(c Config) (*Gate, error) {
	if c.Mux == nil || c.Snapshot == nil || c.Clock == nil {
		return nil, ErrInvalid
	}
	catalog, ok := c.Snapshot.Identity()
	if !ok {
		return nil, ErrInvalid
	}
	verifier, err := identity.NewVerifier(catalog, c.Clock)
	if err != nil {
		return nil, ErrInvalid
	}
	log := c.Log
	if log == nil {
		log = slog.Default()
	}
	g := &Gate{mux: c.Mux, verifier: verifier, log: log, routes: map[string]Route{}}
	for _, r := range routes {
		g.routes[r.Pattern] = r
	}
	return g, nil
}

func (g *Gate) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if !g.explorer(r.Header.Values("Authorization")) {
		g.mux.ServeHTTP(w, r)
		return
	}
	_, pattern := g.mux.Handler(r)
	route, ok := g.routes[pattern]
	// An unverifiable token is refused quietly: anyone can send one, so it
	// must not be able to flood the log.
	if !g.verified(r.Header.Values("Authorization")) {
		g.refuse(w, r, pattern, route.RPC, slog.LevelDebug)
		return
	}
	if !ok || r.Method != route.Method {
		g.refuse(w, r, pattern, route.RPC, slog.LevelWarn)
		return
	}
	if route.RPC {
		// The token is verified before any body byte is read, and the body is
		// capped at the Explorer's own request limit.
		raw, err := io.ReadAll(io.LimitReader(r.Body, maxRPCBytes+1))
		if err != nil || len(raw) > maxRPCBytes || !readCall(raw) {
			g.refuse(w, r, pattern, true, slog.LevelWarn)
			return
		}
		r.Body = io.NopCloser(bytes.NewReader(raw))
		r.ContentLength = int64(len(raw))
		r.TransferEncoding = nil
	}
	g.mux.ServeHTTP(w, r)
}

// explorer reports whether any credential-shaped field of any Authorization
// value claims the Explorer audience. Parsing is deliberately broader than
// any handler's bearer parsing, so no handler can extract a token that the
// gate did not see.
func (g *Gate) explorer(values []string) bool {
	for _, value := range values {
		for _, field := range strings.FieldsFunc(value, func(r rune) bool { return r == ',' || r == ' ' || r == '\t' }) {
			if g.verifier.ClaimsExplorerAudience(field) {
				return true
			}
		}
	}
	return false
}

// verified requires exactly one Bearer credential that verifies as an
// Explorer read token. The operation behind the route verifies it again.
func (g *Gate) verified(values []string) bool {
	if len(values) != 1 {
		return false
	}
	scheme, token, ok := strings.Cut(values[0], " ")
	if !ok || !strings.EqualFold(scheme, "Bearer") {
		return false
	}
	principal, err := g.verifier.VerifyAccessAllowingExplorer(token)
	return err == nil && principal.ExplorerRead()
}

// readCall accepts exactly one JSON-RPC 2.0 request object: jsonrpc "2.0",
// an id, a method from the shared Explorer list compared byte for byte, and
// optionally params as an array. Duplicate or other members and batches are
// refused.
func readCall(raw []byte) bool {
	if len(raw) == 0 || !utf8.Valid(raw) {
		return false
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.UseNumber()
	value, err := strictjson.ReadValue(d, 0, maxRPCDepth)
	if err != nil {
		return false
	}
	if _, err = d.Token(); err != io.EOF {
		return false
	}
	call, ok := value.(map[string]any)
	if !ok {
		return false
	}
	for key := range call {
		switch key {
		case "jsonrpc", "id", "method", "params":
		default:
			return false
		}
	}
	if params, present := call["params"]; present {
		if _, isArray := params.([]any); !isArray {
			return false
		}
	}
	version, _ := call["jsonrpc"].(string)
	_, hasID := call["id"]
	method, isString := call["method"].(string)
	return version == "2.0" && hasID && isString && rpcmethoddata.ExplorerMethod(method)
}

// methodLabels bounds the logged HTTP method; anything else is "other".
var methodLabels = map[string]bool{http.MethodGet: true, http.MethodHead: true, http.MethodPost: true, http.MethodPut: true, http.MethodPatch: true, http.MethodDelete: true, http.MethodOptions: true, http.MethodConnect: true, http.MethodTrace: true}

// refuse logs only bounded labels: the registered pattern the server's own
// route table resolved (or "unmatched") and a known HTTP method (or "other").
// The token and request contents are never logged.
func (g *Gate) refuse(w http.ResponseWriter, r *http.Request, pattern string, rpc bool, level slog.Level) {
	if pattern == "" {
		pattern = "unmatched"
	}
	method := r.Method
	if !methodLabels[method] {
		method = "other"
	}
	g.log.Log(r.Context(), level, "Explorer token refused", "route", pattern, "method", method)
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(http.StatusForbidden)
	if rpc {
		_, _ = w.Write(refusedRPC)
		return
	}
	_, _ = w.Write(refused)
}

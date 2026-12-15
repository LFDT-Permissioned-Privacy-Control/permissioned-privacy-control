package explorerscope_test

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ethereum/go-ethereum/common"

	f "privacy-proxy/internal/brokertest"
	"privacy-proxy/internal/disclosurehttp"
	df "privacy-proxy/internal/disclosuretest"
	"privacy-proxy/internal/explorerscope"
	"privacy-proxy/internal/identity"
	"privacy-proxy/internal/operational/rpcactivity"
	"privacy-proxy/internal/policybundle"
	"privacy-proxy/internal/selfhttp"
	"privacy-proxy/internal/wallethttp"
	"privacy-proxy/internal/walletops"
)

const testNow = int64(1800000000)
const caseID = "77777777-7777-7777-7777-777777777777"

// wallets is an empty in-memory wallet store. Ownership writes are recorded
// so a test can prove that a denied request never reached the store.
type wallets struct {
	mu     sync.Mutex
	writes int
}

func (s *wallets) WithActorTransaction(context.Context, walletops.Namespace, walletops.ExpectedState, string, func(walletops.ActorTx) error) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.writes++
	return walletops.ErrUnavailable
}
func (s *wallets) LoadActive(context.Context, walletops.Namespace, walletops.ExpectedState, string, int) ([]walletops.OwnershipFact, error) {
	return nil, nil
}
func (s *wallets) ResolveActiveActors(context.Context, walletops.Namespace, walletops.ExpectedState, common.Address, int) ([]string, error) {
	return nil, nil
}

type stack struct {
	server  *httptest.Server
	core    *policybundle.CatalogSnapshot
	reached map[string]int
	bodies  map[string][]byte
	store   *wallets
	logs    *bytes.Buffer
	mu      sync.Mutex
}

func (s *stack) stub(name string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		s.mu.Lock()
		s.reached[name]++
		s.bodies[name] = raw
		s.mu.Unlock()
		w.WriteHeader(299)
	})
}

// newStack mounts the real self and wallet handlers plus recording stubs at
// the exact patterns the V2 composition registers, behind the gate.
func newStack(t *testing.T) *stack {
	t.Helper()
	core := f.Snapshot(t, nil)
	clock := func() time.Time { return time.Unix(testNow, 0) }
	s := &stack{core: core, reached: map[string]int{}, bodies: map[string][]byte{}, store: &wallets{}, logs: &bytes.Buffer{}}
	mux := http.NewServeMux()
	self, err := selfhttp.New(selfhttp.Config{Snapshot: core, Origin: "https://ops.test", Clock: clock})
	if err != nil {
		t.Fatal(err)
	}
	self.Register(mux)
	service, err := walletops.New(walletops.Config{Snapshot: core, Clock: clock, Binding: walletops.ServiceBinding{ServiceOrigin: "https://ops.test", Environment: core.Metadata().Environment, ChainID: core.Metadata().ChainID, GenesisHash: "0x" + strings.Repeat("ab", 32), DeploymentID: "gate-test"}, State: walletops.ExpectedState{Generation: "88888888-8888-4888-8888-888888888888"}, Store: s.store})
	if err != nil {
		t.Fatal(err)
	}
	wallet, err := wallethttp.New(service)
	if err != nil {
		t.Fatal(err)
	}
	wallet.RegisterLinks(mux)
	for name, pattern := range map[string]string{
		"explorer": rpcactivity.ExplorerPattern, "rpc-org": rpcactivity.OrganizationPattern, "rpc": "POST /rpc", "rpc-root": "POST /{$}",
		"case-list": disclosurehttp.ListCasesPattern, "case": disclosurehttp.CasePattern, "case-audit": disclosurehttp.CaseAuditPattern, "case-read": disclosurehttp.CaseReadPattern,
		"case-create": "POST /api/v1/disclosure/cases", "case-revoke": "POST /api/v1/disclosure/cases/{id}/revoke",
		"compliance-create": "POST /api/v2/orgs/{orgId}/compliance/travel-rule-records", "compliance-list": "GET /api/v2/orgs/{orgId}/compliance/travel-rule-records",
		"access-logs": "GET /api/v2/orgs/{orgId}/access-logs", "configuration": "/api/v2/configuration/sources", "diagnostics": selfhttp.DiagnosticsPattern,
		"sso-authorize": "/api/v2/sso/authorize", "sso-flow": "/api/v2/sso/flow", "sso-token": "/api/v2/sso/token", "auth": "/api/v2/auth/",
		"health": "GET /health/ready",
	} {
		mux.Handle(pattern, s.stub(name))
	}
	gate, err := explorerscope.New(explorerscope.Config{Mux: mux, Snapshot: core, Clock: clock, Log: slog.New(slog.NewJSONHandler(s.logs, nil))})
	if err != nil {
		t.Fatal(err)
	}
	s.server = httptest.NewTLSServer(gate)
	t.Cleanup(s.server.Close)
	return s
}

func (s *stack) do(t *testing.T, method, path string, body []byte, tokens ...string) (int, []byte) {
	t.Helper()
	r, err := http.NewRequest(method, s.server.URL+path, bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	r.Host = "ops.test"
	if body != nil {
		r.Header.Set("Content-Type", "application/json")
	}
	for _, token := range tokens {
		r.Header.Add("Authorization", "Bearer "+token)
	}
	client := s.server.Client()
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	res, err := client.Do(r)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	raw, _ := io.ReadAll(res.Body)
	return res.StatusCode, raw
}

func (s *stack) count(name string) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.reached[name]
}

func rpcBody(t *testing.T, method string) []byte {
	t.Helper()
	raw, err := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": 7, "method": method, "params": []any{}})
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func explorerToken(t *testing.T, core *policybundle.CatalogSnapshot) string {
	return f.HumanAccess(t, core, identity.ExplorerAudience("core"), testNow, "Reader")
}

func TestExplorerTokenReachesOnlyAllowlistedReads(t *testing.T) {
	s := newStack(t)
	token := explorerToken(t, s.core)
	for _, tc := range []struct{ method, path, stub string }{
		{"GET", "/api/v2/explorer/transactions?limit=1", "explorer"},
		{"GET", "/api/v2/explorer/addresses/0x" + strings.Repeat("1", 40) + "/balance", "explorer"},
		{"GET", "/api/v1/disclosure/cases?role=recipient", "case-list"},
		{"GET", "/api/v1/disclosure/cases/" + caseID, "case"},
		{"GET", "/api/v1/disclosure/cases/" + caseID + "/audit", "case-audit"},
		{"POST", "/api/v1/disclosure/cases/" + caseID + "/read", "case-read"},
	} {
		t.Run(tc.method+" "+tc.path, func(t *testing.T) {
			before := s.count(tc.stub)
			if status, raw := s.do(t, tc.method, tc.path, nil, token); status != 299 || s.count(tc.stub) != before+1 {
				t.Fatalf("allowlisted read refused: %d %s", status, raw)
			}
		})
	}
	// JSON-RPC 2.0 allows a request without params.
	if status, raw := s.do(t, "POST", "/rpc/"+df.Org, []byte(`{"jsonrpc":"2.0","id":1,"method":"eth_chainId"}`), token); status != 299 {
		t.Fatalf("RPC read without params refused: %d %s", status, raw)
	}
	if status, raw := s.do(t, "GET", selfhttp.Path, nil, token); status != 200 || !bytes.Contains(raw, []byte(`"expiresAt":1800000300`)) {
		t.Fatalf("own self refused for Explorer token: %d %s", status, raw)
	}
	if status, raw := s.do(t, "GET", "/api/v2/eth/addresses", nil, token); status != 200 || strings.TrimSpace(string(raw)) != "[]" {
		t.Fatalf("own wallet list refused for Explorer token: %d %s", status, raw)
	}
	for _, method := range explorerscope.RPCMethods() {
		t.Run(method, func(t *testing.T) {
			body := rpcBody(t, method)
			before := s.count("rpc-org")
			if status, raw := s.do(t, "POST", "/rpc/"+df.Org, body, token); status != 299 || s.count("rpc-org") != before+1 {
				t.Fatalf("allowlisted RPC read refused: %d %s", status, raw)
			}
			s.mu.Lock()
			forwarded := s.bodies["rpc-org"]
			s.mu.Unlock()
			if !bytes.Equal(forwarded, body) {
				t.Fatal("RPC body changed by the gate")
			}
		})
	}
}

func denied(t *testing.T, s *stack, status int, raw []byte, rpc bool) {
	t.Helper()
	want := `{"error":"explorer_token_not_permitted"}`
	if rpc {
		want = `{"jsonrpc":"2.0","id":null,"error":{"code":-32001,"message":"explorer_token_not_permitted"}}`
	}
	if status != http.StatusForbidden || strings.TrimSpace(string(raw)) != want {
		t.Fatalf("not refused by the gate: %d %s", status, raw)
	}
}

func TestExplorerTokenIsRefusedEverywhereElse(t *testing.T) {
	s := newStack(t)
	token := explorerToken(t, s.core)
	address := "0x" + strings.Repeat("1", 40)
	for _, tc := range []struct {
		method, path string
		body         []byte
	}{
		{"POST", "/api/v2/eth/link/challenge", []byte(`{"address":"` + address + `"}`)},
		{"POST", "/api/v2/eth/link/verify", []byte(`{}`)},
		{"DELETE", "/api/v2/eth/addresses/" + address, nil},
		{"POST", "/api/v2/eth/addresses/" + address + "/refresh-ens", nil},
		{"HEAD", "/api/v2/eth/addresses", nil},
		{"POST", "/api/v1/disclosure/cases", []byte(`{}`)},
		{"POST", "/api/v1/disclosure/cases/" + caseID + "/revoke", []byte(`{"reason":"x"}`)},
		{"POST", "/api/v2/orgs/" + df.Org + "/compliance/travel-rule-records", []byte(`{}`)},
		{"GET", "/api/v2/orgs/" + df.Org + "/compliance/travel-rule-records", nil},
		{"GET", "/api/v2/orgs/" + df.Org + "/access-logs", nil},
		{"GET", "/api/v2/configuration/sources", nil},
		{"GET", "/api/v2/orgs/" + df.Org + "/diagnostics", nil},
		{"GET", selfhttp.MethodCatalogPath, nil},
		{"POST", selfhttp.Path, nil},
		{"HEAD", selfhttp.Path, nil},
		{"GET", "/api/v2/sso/authorize?client_id=explorer", nil},
		{"POST", "/api/v2/sso/flow", []byte(`{"action":"complete"}`)},
		{"POST", "/api/v2/sso/token", []byte("grant_type=authorization_code")},
		{"POST", "/api/v2/auth/session/renew", nil},
		{"GET", "/api/v2/auth/session", nil},
		{"POST", "/api/v2/explorer/transactions", nil},
		{"GET", "/api/v2/explorer/../configuration/sources", nil},
		{"GET", "/api/v2/unknown", nil},
		{"GET", "/health/ready", nil},
	} {
		t.Run(tc.method+" "+tc.path, func(t *testing.T) {
			before := map[string]int{}
			s.mu.Lock()
			for k, v := range s.reached {
				before[k] = v
			}
			writes := s.store.writes
			s.mu.Unlock()
			status, raw := s.do(t, tc.method, tc.path, tc.body, token)
			if tc.method == "HEAD" {
				if status != http.StatusForbidden {
					t.Fatalf("HEAD not refused: %d", status)
				}
			} else {
				denied(t, s, status, raw, false)
			}
			s.mu.Lock()
			defer s.mu.Unlock()
			for k, v := range s.reached {
				if v != before[k] {
					t.Fatalf("refused request reached %s", k)
				}
			}
			if s.store.writes != writes {
				t.Fatal("refused request reached the wallet store")
			}
		})
	}
	for _, path := range []string{"/rpc", "/"} {
		status, raw := s.do(t, "POST", path, rpcBody(t, "eth_chainId"), token)
		denied(t, s, status, raw, false)
	}
}

func TestExplorerTokenRPCAllowsOnlyReadMethods(t *testing.T) {
	s := newStack(t)
	token := explorerToken(t, s.core)
	for name, body := range map[string][]byte{
		"send raw":             rpcBody(t, "eth_sendRawTransaction"),
		"node signing":         rpcBody(t, "eth_sendTransaction"),
		"sign":                 rpcBody(t, "eth_sign"),
		"sign transaction":     rpcBody(t, "eth_signTransaction"),
		"personal sign":        rpcBody(t, "personal_sign"),
		"typed data":           rpcBody(t, "eth_signTypedData_v4"),
		"trace transaction":    rpcBody(t, "debug_traceTransaction"),
		"trace call":           rpcBody(t, "debug_traceCall"),
		"admin":                rpcBody(t, "admin_addPeer"),
		"unlisted read":        rpcBody(t, "eth_getLogs"),
		"filter":               rpcBody(t, "eth_newFilter"),
		"case variant":         rpcBody(t, "ETH_CALL"),
		"batch":                []byte(`[{"jsonrpc":"2.0","id":1,"method":"eth_call","params":[]},{"jsonrpc":"2.0","id":2,"method":"eth_sendRawTransaction","params":["0x"]}]`),
		"duplicate method":     []byte(`{"jsonrpc":"2.0","id":1,"method":"eth_call","method":"eth_sendRawTransaction","params":[]}`),
		"escaped duplicate":    []byte(`{"jsonrpc":"2.0","id":1,"method":"eth_call","\u006dethod":"eth_sendRawTransaction","params":[]}`),
		"escaped key only":     []byte(`{"jsonrpc":"2.0","id":1,"\u006dethod":"eth_sendRawTransaction","params":[]}`),
		"case alias key":       []byte(`{"jsonrpc":"2.0","id":1,"method":"eth_call","Method":"eth_sendRawTransaction","params":[]}`),
		"alias only":           []byte(`{"jsonrpc":"2.0","id":1,"METHOD":"eth_call","params":[]}`),
		"extra member":         []byte(`{"jsonrpc":"2.0","id":1,"method":"eth_call","params":[],"visibleTo":[]}`),
		"method not string":    []byte(`{"jsonrpc":"2.0","id":1,"method":["eth_call"],"params":[]}`),
		"missing method":       []byte(`{"jsonrpc":"2.0","id":1,"params":[]}`),
		"notification":         []byte(`{"jsonrpc":"2.0","method":"eth_call","params":[]}`),
		"params object":        []byte(`{"jsonrpc":"2.0","id":1,"method":"eth_call","params":{}}`),
		"params null":          []byte(`{"jsonrpc":"2.0","id":1,"method":"eth_chainId","params":null}`),
		"old version":          []byte(`{"jsonrpc":"1.0","id":1,"method":"eth_call","params":[]}`),
		"trailing value":       []byte(`{"jsonrpc":"2.0","id":1,"method":"eth_call","params":[]}{"method":"eth_sendRawTransaction"}`),
		"invalid JSON":         []byte(`{"method":"eth_call"`),
		"empty":                []byte(``),
		"oversized":            append(append([]byte(`{"jsonrpc":"2.0","id":1,"method":"eth_call","params":["`), bytes.Repeat([]byte("a"), 256<<10)...), []byte(`"]}`)...),
		"invalid UTF-8":        append([]byte(`{"jsonrpc":"2.0","id":1,"method":"eth_call","params":["`), 0xff, '"', ']', '}'),
		"null":                 []byte(`null`),
		"string":               []byte(`"eth_call"`),
		"nested too deep":      []byte(`{"jsonrpc":"2.0","id":1,"method":"eth_call","params":` + strings.Repeat("[", 200) + strings.Repeat("]", 200) + `}`),
		"escaped send in raw":  []byte(`{"jsonrpc":"2.0","id":1,"method":"eth_send\u0052awTransaction","params":[]}`),
		"escaped duplicate id": []byte(`{"jsonrpc":"2.0","id":1,"method":"eth_call","params":[],"\u0069d":2}`),
	} {
		t.Run(name, func(t *testing.T) {
			before := s.count("rpc-org")
			status, raw := s.do(t, "POST", "/rpc/"+df.Org, body, token)
			denied(t, s, status, raw, true)
			if s.count("rpc-org") != before {
				t.Fatal("refused RPC reached the engine")
			}
		})
	}
}

func TestCoreTokenAndAnonymousRequestsAreUnchanged(t *testing.T) {
	s := newStack(t)
	core := f.HumanAccess(t, s.core, "core", testNow, "Reader")
	for _, tc := range []struct {
		method, path, stub string
		body               []byte
	}{
		{"POST", "/rpc/" + df.Org, "rpc-org", rpcBody(t, "eth_sendRawTransaction")},
		{"POST", "/rpc", "rpc", rpcBody(t, "eth_sendRawTransaction")},
		{"POST", "/api/v1/disclosure/cases", "case-create", []byte(`{}`)},
		{"POST", "/api/v1/disclosure/cases/" + caseID + "/revoke", "case-revoke", []byte(`{}`)},
		{"GET", "/api/v2/orgs/" + df.Org + "/access-logs", "access-logs", nil},
		{"POST", "/api/v2/sso/flow", "sso-flow", []byte(`{}`)},
		{"GET", "/api/v2/configuration/sources", "configuration", nil},
	} {
		for _, tokens := range [][]string{{core}, {}} {
			before := s.count(tc.stub)
			if status, raw := s.do(t, tc.method, tc.path, tc.body, tokens...); status != 299 || s.count(tc.stub) != before+1 {
				t.Fatalf("%s %s with %d tokens changed by the gate: %d %s", tc.method, tc.path, len(tokens), status, raw)
			}
			s.mu.Lock()
			forwarded := s.bodies[tc.stub]
			s.mu.Unlock()
			if !bytes.Equal(forwarded, tc.body) && !(len(forwarded) == 0 && len(tc.body) == 0) {
				t.Fatal("body changed by the gate")
			}
		}
	}
	if status, _ := s.do(t, "GET", selfhttp.Path, nil, core); status != 200 {
		t.Fatal("Core token refused on own self", status)
	}
	// The real wallet handler still receives Core-token link requests.
	writes := s.store.writes
	if status, raw := s.do(t, "POST", "/api/v2/eth/link/challenge", []byte(`{"address":"0x`+strings.Repeat("1", 40)+`"}`), core); status == http.StatusForbidden || s.store.writes != writes+1 {
		t.Fatalf("Core token link refused: %d %s", status, raw)
	}
}

// unreadable fails the test if the gate reads a request body.
type unreadable struct{ t *testing.T }

func (u unreadable) Read([]byte) (int, error) {
	u.t.Error("gate read the body of an unverified request")
	return 0, io.EOF
}

func TestEveryAuthorizationValueIsInspected(t *testing.T) {
	s := newStack(t)
	explorer := explorerToken(t, s.core)
	core := f.HumanAccess(t, s.core, "core", testNow, "Reader")
	status, raw := s.do(t, "POST", "/api/v1/disclosure/cases", []byte(`{}`), core, explorer)
	denied(t, s, status, raw, false)
	// An unverifiable token that claims the Explorer audience is still refused
	// before any non-allowlisted handler runs.
	parts := strings.Split(explorer, ".")
	forged := parts[0] + "." + parts[1] + "." + strings.Repeat("A", len(parts[2]))
	status, raw = s.do(t, "GET", "/api/v2/orgs/"+df.Org+"/access-logs", nil, forged)
	denied(t, s, status, raw, false)
	// On an allowlisted read the gate verifies the token before any handler
	// runs or any body byte is read.
	if status, raw := s.do(t, "GET", selfhttp.Path, nil, forged); status != http.StatusForbidden {
		t.Fatal("forged Explorer token passed the gate on own self", status, string(raw))
	}
	before := s.count("rpc-org")
	status, raw = s.do(t, "POST", "/rpc/"+df.Org, rpcBody(t, "eth_chainId"), forged)
	denied(t, s, status, raw, true)
	if s.count("rpc-org") != before {
		t.Fatal("forged Explorer token reached the RPC handler")
	}
	expired := f.HumanAccess(t, s.core, identity.ExplorerAudience("core"), testNow-300, "Reader")
	status, raw = s.do(t, "POST", "/rpc/"+df.Org, rpcBody(t, "eth_chainId"), expired)
	denied(t, s, status, raw, true)
	status, raw = s.do(t, "GET", selfhttp.Path, nil, explorer, explorer)
	denied(t, s, status, raw, false)
	for _, header := range []string{"bearer " + explorer, "Bearer  " + explorer, "Bearer " + explorer + ",x", "Token " + explorer} {
		r, _ := http.NewRequest("GET", s.server.URL+"/api/v2/orgs/"+df.Org+"/access-logs", nil)
		r.Host = "ops.test"
		r.Header.Set("Authorization", header)
		res, err := s.server.Client().Do(r)
		if err != nil {
			t.Fatal(err)
		}
		raw, _ := io.ReadAll(res.Body)
		res.Body.Close()
		denied(t, s, res.StatusCode, raw, false)
	}
	rpcOnly := http.NewServeMux()
	reached := false
	rpcOnly.HandleFunc(rpcactivity.OrganizationPattern, func(http.ResponseWriter, *http.Request) { reached = true })
	gate, err := explorerscope.New(explorerscope.Config{Mux: rpcOnly, Snapshot: s.core, Clock: func() time.Time { return time.Unix(testNow, 0) }})
	if err != nil {
		t.Fatal(err)
	}
	for _, token := range []string{forged, expired} {
		r := httptest.NewRequest("POST", "https://ops.test/rpc/"+df.Org, unreadable{t})
		r.Header.Set("Authorization", "Bearer "+token)
		w := httptest.NewRecorder()
		gate.ServeHTTP(w, r)
		if w.Code != http.StatusForbidden || reached {
			t.Fatal("unverified token on the RPC route not refused before the body", w.Code)
		}
	}
	// The same route with a verified Explorer token reads the body and passes.
	r := httptest.NewRequest("POST", "https://ops.test/rpc/"+df.Org, bytes.NewReader(rpcBody(t, "eth_chainId")))
	r.Header.Set("Authorization", "Bearer "+explorer)
	w := httptest.NewRecorder()
	gate.ServeHTTP(w, r)
	if !reached {
		t.Fatal("verified Explorer RPC read refused", w.Code)
	}
	if strings.Contains(s.logs.String(), parts[1]) || !strings.Contains(s.logs.String(), "Explorer token refused") {
		t.Fatal("refusal log missing or contains the token")
	}
}

// Refusal logs carry only bounded labels: a registered route pattern or
// "unmatched", and a known HTTP method or "other". Unverified tokens are
// logged at Debug so they cannot flood the default log.
func TestRefusalLogsAreBoundedAndUnverifiedTokensQuiet(t *testing.T) {
	s := newStack(t)
	explorer := explorerToken(t, s.core)
	long := strings.Repeat("X", 20000)
	status, _ := s.do(t, long, "/api/v2/orgs/"+df.Org+"/access-logs", nil, explorer)
	if status != http.StatusForbidden {
		t.Fatal("oversized method not refused", status)
	}
	logs := s.logs.String()
	if strings.Contains(logs, "XXXX") || !strings.Contains(logs, `"method":"other"`) || !strings.Contains(logs, `"route":"unmatched"`) {
		t.Fatal("refusal log is not bounded", len(logs))
	}
	before := s.logs.Len()
	parts := strings.Split(explorer, ".")
	forged := parts[0] + "." + parts[1] + "." + strings.Repeat("A", len(parts[2]))
	for range 20 {
		status, _ = s.do(t, "GET", "/api/v2/orgs/"+df.Org+"/access-logs", nil, forged)
		if status != http.StatusForbidden {
			t.Fatal("forged token not refused", status)
		}
	}
	if s.logs.Len() != before {
		t.Fatal("unverified token refusals logged above Debug")
	}
	status, _ = s.do(t, "POST", "/api/v1/disclosure/cases", []byte(`{}`), explorer)
	if status != http.StatusForbidden || !strings.Contains(s.logs.String()[before:], `"route":"POST /api/v1/disclosure/cases"`) {
		t.Fatal("verified Explorer token refusal not logged with its route")
	}
}

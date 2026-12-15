package v2server

import (
	"context"
	"fmt"
	"log/slog"
	"net/http"
	"time"

	"privacy-proxy/internal/explorerscope"
	"privacy-proxy/internal/operational/configurationviewer"
	"privacy-proxy/internal/operational/ssohttp"
	"privacy-proxy/internal/policybundle"
	"privacy-proxy/internal/selfhttp"
	"privacy-proxy/internal/ssopolicy"
	"privacy-proxy/internal/version"
	"privacy-proxy/internal/wallethttp"
	"privacy-proxy/internal/walletops"
)

// runtimeGeneration owns the immutable Core snapshot and all handlers and
// engines that refer to it. Its resources are closed after its last request.
// Routes are registered on mux; every request is served through handler, the
// Explorer token gate over mux.
type runtimeGeneration struct {
	core             *policybundle.CatalogSnapshot
	mux              *http.ServeMux
	handler          http.Handler
	config           Config
	cursorEpoch      [32]byte
	data             *dataPlane
	close            []func()
	readyChecks      []func(context.Context) error
	ready            *readiness
	readyNodes       map[[32]byte]bool
	nodeObservations map[[32]byte]*observedNode
	diagnosticNodes  map[string][]*observedNode
}

func (g *runtimeGeneration) release() {
	for i := len(g.close) - 1; i >= 0; i-- {
		g.close[i]()
	}
}

func (s *Server) buildGeneration(ctx context.Context, c Config, core *policybundle.CatalogSnapshot, cursorEpoch [32]byte) (*runtimeGeneration, error) {
	g := &runtimeGeneration{core: core, mux: http.NewServeMux(), config: c, cursorEpoch: cursorEpoch, readyChecks: append([]func(context.Context) error(nil), s.readyChecks...)}
	fail := func(stage string) (*runtimeGeneration, error) {
		g.release()
		return nil, fmt.Errorf("%s generation assembly failed", stage)
	}
	r := s.resources
	coreIDs, ok := core.Identity()
	if !ok {
		return fail("Core identity")
	}
	r.browser.Register(g.mux)
	r.web.Register(g.mux)
	viewer, e := configurationviewer.New(configurationviewer.Config{Settings: c.ConfigurationViewer, Snapshot: core, Origin: r.origin, Clock: time.Now})
	if e != nil {
		return fail("configuration viewer settings")
	}
	viewer.Register(g.mux)
	self, e := selfhttp.New(selfhttp.Config{Snapshot: core, Origin: r.origin, Clock: time.Now})
	if e != nil {
		return fail("self HTTP")
	}
	self.Register(g.mux)
	wallet, e := walletops.New(walletops.Config{Snapshot: core, Clock: time.Now, Binding: r.walletBinding, State: r.walletState, Store: r.walletStore})
	if e != nil {
		return fail("wallet")
	}
	walletHTTP, e := wallethttp.New(wallet)
	if e != nil {
		return fail("wallet HTTP")
	}
	walletHTTP.RegisterLinks(g.mux)
	clientBytes, e := readPinned(c.SSO.Clients, 256<<10)
	if e != nil {
		return fail("SSO clients")
	}
	clients, e := ssopolicy.Compile(clientBytes, coreIDs, references{core})
	if e != nil {
		return fail("SSO clients catalog")
	}
	runtimeBytes, e := readPinned(c.SSO.Runtime, 64<<10)
	if e != nil {
		return fail("SSO runtime")
	}
	runtimeDigest, e := digest(c.SSO.Runtime.Digest)
	if e != nil {
		return fail("SSO runtime digest")
	}
	var runtime ssohttp.RuntimeSource
	if jsonDecodeRuntime(runtimeBytes, &runtime) != nil {
		return fail("SSO runtime source")
	}
	contextKey, e := binarySecret(runtime.ContextKey.FromEnv, 32)
	if e != nil {
		return fail("SSO context key")
	}
	grantKey, e := binarySecret(runtime.GrantKey.FromEnv, 32)
	if e != nil {
		return fail("SSO grant key")
	}
	clientSecrets := []ssohttp.SecretBinding{}
	seen := map[string]bool{}
	for _, client := range clients.Clients() {
		ref := client.Source().Secret.FromEnv
		if !seen[ref] {
			value, e := secret(ref)
			if e != nil {
				return fail("SSO client secret")
			}
			seen[ref] = true
			clientSecrets = append(clientSecrets, ssohttp.SecretBinding{FromEnv: ref, Value: []byte(value)})
		}
	}
	sso, e := ssohttp.New(ssohttp.Config{CoreSnapshot: core, BrokerSnapshot: r.brokerSnapshot, Broker: r.broker, Store: r.ssoStore, Clients: clients, RuntimeSourceJSON: runtimeBytes, ExpectedSourceSHA256: runtimeDigest, EncryptionBindings: []ssohttp.SecretBinding{{FromEnv: runtime.ContextKey.FromEnv, Value: contextKey}, {FromEnv: runtime.GrantKey.FromEnv, Value: grantKey}}, ClientSecretBindings: clientSecrets, Clock: time.Now, SecurityLog: slog.Default()})
	if e != nil {
		return fail("SSO HTTP")
	}
	sso.Register(g.mux)
	g.data, e = g.buildData(r.data, r.walletBinding, r.walletState)
	if e != nil {
		return fail("data plane")
	}
	if g.data.recorder == nil {
		if e = s.openRecorder(ctx, g.data); e != nil {
			return fail("activity recorder")
		}
	}
	if e = g.mountRPC(g.data); e != nil {
		return fail("RPC HTTP")
	}
	if e = g.mountAccessLogs(g.data); e != nil {
		return fail("access logs")
	}
	if e = g.mountProtected(ctx, g.data, r.walletBinding, r.walletState); e != nil {
		return fail("protected data")
	}
	g.ready = newReadiness(func() error {
		if s.closed.Load() {
			return ErrInvalid
		}
		return g.data.recorder.Healthy()
	}, g.readyChecks)
	diagnostics := newDiagnosticsSampler(g.ready, g.diagnosticNodes)
	diagnosticsHTTP, e := selfhttp.NewDiagnostics(selfhttp.DiagnosticsConfig{Config: selfhttp.Config{Snapshot: core, Origin: r.origin, Clock: time.Now}, Build: selfhttp.BuildIdentity{Version: version.Version, Commit: version.Commit, BuiltAt: version.BuildTime}, Sample: diagnostics.sample})
	if e != nil {
		return fail("diagnostics HTTP")
	}
	diagnosticsHTTP.Register(g.mux)
	g.mux.HandleFunc("GET /health/ready", g.ready.handler)
	g.mux.HandleFunc("GET /health/live", live)
	if e = g.sealRoutes(time.Now); e != nil {
		return fail("Explorer token gate")
	}
	return g, nil
}

// sealRoutes puts the Explorer token gate in front of the finished route
// table. The Explorer read token reaches only its allowlisted read routes;
// the gate wraps the whole table, so routes added later refuse it. Both the
// fixed and the reloadable server serve g.handler, never g.mux.
func (g *runtimeGeneration) sealRoutes(clock func() time.Time) error {
	gate, e := explorerscope.New(explorerscope.Config{Mux: g.mux, Snapshot: g.core, Clock: clock, Log: slog.Default()})
	if e != nil {
		return e
	}
	g.handler = gate
	return nil
}

func live(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusNoContent)
}

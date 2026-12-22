package v2server

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/netip"
	"os"
	"sync"
	"sync/atomic"
	"time"

	"github.com/cloudflare/circl/sign/mldsa/mldsa65"

	"privacy-proxy/internal/activitylog"
	"privacy-proxy/internal/audit"
	b "privacy-proxy/internal/identitybroker"
	"privacy-proxy/internal/identitybroker/azure"
	"privacy-proxy/internal/identityhttp"
	"privacy-proxy/internal/operational/identitysql"
	"privacy-proxy/internal/operational/identityweb"
	"privacy-proxy/internal/operational/ssosql"
	"privacy-proxy/internal/operational/walletsql"
	"privacy-proxy/internal/policybundle"
	"privacy-proxy/internal/policyprofiles"
	"privacy-proxy/internal/requestbudget"
	m "privacy-proxy/internal/ssotransaction"
	"privacy-proxy/internal/walletops"
)

// Server owns the listener and shared state. Every runtime generation uses
// the same broker, transports, stores, recorder and background workers.
type Server struct {
	config          Config
	certificate     tls.Certificate
	close           []func()
	once            sync.Once
	closed          atomic.Bool
	readyChecks     []func(context.Context) error
	resources       servingResources
	active          *runtimeGeneration
	activeConfig    File
	reloadDirectory string
	reloadMu        sync.Mutex
	gate            generationGate
	peerBudget      *requestbudget.Window
	trustedProxies  []netip.Prefix
}

type servingResources struct {
	brokerSnapshot *policybundle.CatalogSnapshot
	broker         *b.Service
	browser        *identityhttp.Handler
	web            *identityweb.Handler
	origin         string
	walletBinding  walletops.ServiceBinding
	walletState    walletops.ExpectedState
	walletStore    *walletsql.Store
	ssoStore       *ssosql.Store
	data           *dataResources
}

func (s *Server) Close() {
	if s != nil {
		s.closed.Store(true)
		s.once.Do(func() {
			s.reloadMu.Lock()
			defer s.reloadMu.Unlock()
			if s.active != nil {
				s.active.release()
			}
			for i := len(s.close) - 1; i >= 0; i-- {
				s.close[i]()
			}
		})
	}
}
func (s *Server) Handler() http.Handler {
	var next http.Handler
	if s.reloadDirectory != "" {
		next = &s.gate
	} else {
		next = s.active.handler
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Admission keys on the TCP peer, or on the client a trusted ingress
		// names. Handlers further in read the same key (requestbudget.Client).
		client := requestbudget.ClientKey(r.RemoteAddr, r.Header.Values("X-Forwarded-For"), s.trustedProxies)
		r = r.WithContext(requestbudget.WithClient(r.Context(), client))
		switch r.URL.Path {
		case "/health/live", "/health/ready":
		default:
			if s.peerBudget != nil && !s.peerBudget.Allow(client, time.Now()) {
				w.Header().Set("Cache-Control", "no-store")
				w.Header().Set("Retry-After", "10")
				http.Error(w, "request limit reached", http.StatusTooManyRequests)
				return
			}
		}
		next.ServeHTTP(w, r)
	})
}

func load(ctx context.Context, s Selection, profile string) (*policybundle.CatalogSnapshot, error) {
	if _, e := digest(s.ManifestDigest); e != nil {
		return nil, e
	}
	options, _, e := policyprofiles.Options(profile)
	if profile == policybundle.RuntimeCreationObservedProfileID {
		options, _, e = policyprofiles.DeliveryOptions(profile)
	}
	if e != nil {
		return nil, e
	}
	return policybundle.LoadDirectory(ctx, policybundle.Selection{Directory: s.Directory, ExpectedManifestDigest: policybundle.Digest(s.ManifestDigest), ExpectedEnvironment: s.Environment, ExpectedChainID: s.ChainID}, options)
}

func Open(parent context.Context, c Config) (*Server, error) {
	return open(parent, c, [32]byte{})
}

func open(parent context.Context, c Config, cursorEpoch [32]byte) (*Server, error) {
	if parent == nil {
		return nil, ErrInvalid
	}
	s := &Server{config: c, peerBudget: requestbudget.New(2400, 16384, 10*time.Second), trustedProxies: c.TrustedProxies()}
	fail := func(stage string) (*Server, error) { s.Close(); return nil, fmt.Errorf("%s startup failed", stage) }
	ctx, cancel := context.WithTimeout(parent, 60*time.Second)
	defer cancel()
	core, e := load(ctx, c.Core, policybundle.RuntimeCreationObservedProfileID)
	if e != nil {
		return fail("Core bundle")
	}
	if c.ExplorerOrganizationID != "" && !(references{core}).Organization(c.ExplorerOrganizationID) {
		return fail("Explorer organization")
	}
	brokerSnapshot, e := load(ctx, c.BrokerSelection, policybundle.BrokerMultiProfileID)
	if e != nil {
		return fail("broker bundle")
	}
	coreIDs, ok := core.Identity()
	if !ok {
		return fail("Core identity")
	}
	brokerIDs, ok := brokerSnapshot.Identity()
	if !ok || coreIDs.Digest() != brokerIDs.Digest() || core.Metadata().Environment != brokerSnapshot.Metadata().Environment || core.Metadata().ChainID != brokerSnapshot.Metadata().ChainID {
		return fail("identity binding")
	}
	cert, e := readFile(c.TLSCertificateFile, 1<<20)
	if e != nil {
		return fail("TLS certificate")
	}
	key, e := readFile(c.TLSPrivateKeyFile, 64<<10)
	if e != nil {
		return fail("TLS key")
	}
	s.certificate, e = tls.X509KeyPair(cert, key)
	if e != nil {
		return fail("TLS pair")
	}
	auth, ok := brokerSnapshot.AuthBroker()
	if !ok {
		return fail("broker catalog")
	}
	source, ok := auth.MultiSource()
	if !ok {
		return fail("broker profile")
	}
	binding := b.ServiceBinding{Environment: brokerSnapshot.Metadata().Environment, DeploymentID: c.Broker.DeploymentID, Origin: source.WebOrigin}
	ns, e := binding.Namespace(auth.Issuer().Issuer)
	if e != nil {
		return fail("broker namespace")
	}
	scope := b.Scope{Namespace: ns, State: b.ExpectedState{RecoveryEpoch: c.Broker.RecoveryEpoch}}
	dsn, e := secret(c.Broker.AppDSNEnv)
	if e != nil {
		return fail("broker DSN")
	}
	app, e := identitysql.OpenPrivateV2(ctx, dsn, scope, time.Now)
	if e != nil {
		return fail("broker store")
	}
	s.close = append(s.close, app.Close)
	dsn, e = secret(c.Broker.ProofDSNEnv)
	if e != nil {
		return fail("proof DSN")
	}
	proof, e := identitysql.OpenProofV2(ctx, dsn, scope, time.Now)
	if e != nil {
		return fail("proof store")
	}
	s.close = append(s.close, proof.Close)
	s.readyChecks = append(s.readyChecks, app.CheckReady, proof.CheckReady)
	azureSecrets := map[string]string{}
	for _, profile := range source.AzureProfiles {
		if profile.ClientSecret != nil {
			value, e := secret(profile.ClientSecret.FromEnv)
			if e != nil {
				return fail("Azure secret")
			}
			azureSecrets[profile.ClientSecret.FromEnv] = value
		}
	}
	provider, e := azure.New(ctx, azure.Config{Catalog: auth, Clock: time.Now, ClientSecrets: azureSecrets})
	if e != nil {
		return fail("Azure provider")
	}
	s.close = append(s.close, provider.Close)
	signingSeed, e := binarySecret(c.Broker.SigningPrivateKeyEnv, mldsa65.SeedSize)
	if e != nil {
		return fail("access signing key")
	}
	_, private := mldsa65.NewKeyFromSeed((*[mldsa65.SeedSize]byte)(signingSeed))
	clear(signingSeed)
	renewal, e := keyBindings(source.RenewalKeys)
	if e != nil {
		return fail("renewal keys")
	}
	encryption, e := keyBindings(source.EncryptionKeys)
	if e != nil {
		return fail("broker encryption keys")
	}
	var rpcSecrets []b.RPCSecretBinding
	rpcSeen := map[string]bool{}
	for _, network := range source.PrivadoNetworks {
		if network.Credential != nil && !rpcSeen[network.Credential.FromEnv] {
			value, e := secret(network.Credential.FromEnv)
			if e != nil {
				return fail("Privado RPC secret")
			}
			rpcSecrets = append(rpcSecrets, b.RPCSecretBinding{FromEnv: network.Credential.FromEnv, Value: value})
			rpcSeen[network.Credential.FromEnv] = true
		}
	}
	broker, e := b.NewMulti(b.MultiConfig{Snapshot: brokerSnapshot, Clock: time.Now, Store: app, PublicProofStore: proof, AzureProvider: provider, AccessSigningBinding: b.AccessSigningBinding{IssuerID: source.IssuerID, KeyID: source.AccessKeyID, FromEnv: c.Broker.SigningPrivateKeyEnv, PrivateKey: private}, RenewalKeyBindings: renewal, EncryptionKeyBindings: encryption, ServiceBinding: binding, ExpectedState: scope.State, PrivadoRPCSecretBindings: rpcSecrets})
	if e != nil {
		return fail("broker")
	}
	s.close = append(s.close, broker.Close)
	browser, e := identityhttp.NewMulti(identityhttp.Config{Snapshot: brokerSnapshot, Service: broker, Clock: time.Now})
	if e != nil {
		return fail("broker HTTP")
	}
	web, e := identityweb.New(identityweb.Config{Snapshot: brokerSnapshot, Files: os.DirFS(c.WebDirectory)})
	if e != nil {
		return fail("browser assets")
	}
	coverage, e := walletsql.Digest(c.Wallet.CoverageDigest)
	if e != nil {
		return fail("wallet coverage")
	}
	walletBinding := walletops.ServiceBinding{ServiceOrigin: c.Wallet.ServiceOrigin, Environment: core.Metadata().Environment, ChainID: core.Metadata().ChainID, GenesisHash: c.Wallet.GenesisHash, DeploymentID: c.Wallet.DeploymentID}
	walletState := walletops.ExpectedState{Generation: c.Wallet.Generation, Coverage: coverage}
	dsn, e = secret(c.Wallet.AppDSNEnv)
	if e != nil {
		return fail("wallet DSN")
	}
	walletStore, e := walletsql.Open(ctx, dsn)
	if e != nil {
		return fail("wallet store")
	}
	s.close = append(s.close, walletStore.Close)
	walletNS, e := walletBinding.Namespace()
	if e != nil {
		return fail("wallet namespace")
	}
	s.readyChecks = append(s.readyChecks, func(ctx context.Context) error { return walletStore.CheckReady(ctx, walletNS, walletState) })
	ssoNS, e := m.NamespaceFor(m.Digest(ns), source.WebOrigin)
	if e != nil {
		return fail("SSO namespace")
	}
	ssoScope := m.Scope{Namespace: ssoNS, Epoch: c.SSO.RecoveryEpoch, BrokerNamespace: m.Digest(ns), BrokerRecoveryEpoch: scope.State.RecoveryEpoch}
	dsn, e = secret(c.SSO.AppDSNEnv)
	if e != nil {
		return fail("SSO DSN")
	}
	ssoStore, e := ssosql.OpenApp(ctx, ssosql.Config{DSN: dsn, Expected: ssoScope, Clock: time.Now})
	if e != nil {
		return fail("SSO store")
	}
	s.close = append(s.close, ssoStore.Close)
	s.readyChecks = append(s.readyChecks, ssoStore.CheckReady)
	s.resources = servingResources{brokerSnapshot: brokerSnapshot, broker: broker, browser: browser, web: web, origin: source.WebOrigin,
		walletBinding: walletBinding, walletState: walletState, walletStore: walletStore, ssoStore: ssoStore}
	s.resources.data, e = s.openDataResources(ctx, core, walletBinding, walletState)
	if e != nil {
		return fail("data resources")
	}
	if e = s.openProtected(ctx, s.resources.data); e != nil {
		return fail("protected stores")
	}
	s.active, e = s.buildGeneration(ctx, c, core, cursorEpoch)
	if e != nil {
		s.Close()
		return nil, e
	}

	return s, nil
}

type references struct{ snapshot *policybundle.CatalogSnapshot }

func (r references) Organization(id string) bool {
	for _, org := range r.snapshot.Organizations() {
		if org.ID == id {
			return true
		}
	}
	return false
}
func (r references) Group(org, id string) bool { _, ok := r.snapshot.Group(org, id); return ok }

func (s *Server) Serve(ctx context.Context) error {
	// The approved delivery profile advertises actual data consumers. Do not
	// start a partial identity-only listener under that profile while they are
	// still being composed; no placeholder route stands in for those services.
	if s.resources.data == nil {
		return errors.New("Core delivery consumers are not configured")
	}
	if ctx == nil || s.resources.data == nil || s.resources.data.recorder == nil || s.resources.data.recorder.CheckHealth() != nil {
		return ErrInvalid
	}
	// The sealer and feed outlive the HTTP drain. Request cancellation is not a
	// reason to close SQL/Pebble underneath a still-owned completion operation.
	workers, stopWorkers := context.WithCancel(context.Background())
	defer stopWorkers()
	if s.resources.data.feed != nil {
		if e := s.resources.data.feed.Start(workers); e != nil {
			return e
		}
	}
	go func() {
		if e := s.resources.data.recorder.Run(workers); e != nil && !s.closed.Load() {
			slog.Error("activity recorder stopped")
		}
	}()
	auditContext, stopAudit := context.WithCancel(workers)
	defer stopAudit()
	var auditDone chan struct{}
	if reader := s.resources.data.activityReader; reader != nil {
		auditDone = make(chan struct{})
		go func() {
			defer close(auditDone)
			verifyActivityOnSchedule(auditContext, reader.VerifyRetainedChain, activityVerifyInterval, s.resources.data.activityTamper)
		}()
	}
	server := &http.Server{Addr: s.config.Listen, Handler: s.Handler(), ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 30 * time.Second, WriteTimeout: 35 * time.Second, IdleTimeout: time.Minute, MaxHeaderBytes: 32 << 10, TLSConfig: &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{s.certificate}}}
	done := make(chan struct{})
	shutdownDone := make(chan struct{})
	go func() {
		defer close(shutdownDone)
		select {
		case <-ctx.Done():
			shutdown, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			if err := server.Shutdown(shutdown); err != nil {
				_ = server.Close()
			}
		case <-done:
		}
	}()
	err := server.ListenAndServeTLS("", "")
	close(done)
	<-shutdownDone
	stopAudit()
	if auditDone != nil {
		<-auditDone
	}
	s.Close()
	if errors.Is(err, http.ErrServerClosed) {
		return nil
	}
	return err
}

// activityVerifyInterval matches the legacy audit-chain verifier's cadence.
const activityVerifyInterval = 15 * time.Minute

// verifyActivityOnSchedule checks the retained activity chain at start and
// then on every interval. Tampering is logged and sent to the optional tamper
// notifier; a pass that cannot read the database is only logged.
func verifyActivityOnSchedule(ctx context.Context, verify func(context.Context) error, interval time.Duration, notifier audit.Notifier) {
	tick := time.NewTicker(interval)
	defer tick.Stop()
	for {
		pass, cancel := context.WithTimeout(ctx, 2*time.Minute)
		err := verify(pass)
		cancel()
		if ctx.Err() != nil {
			return
		}
		reportActivityVerification(ctx, err, notifier)
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
	}
}

func reportActivityVerification(ctx context.Context, err error, notifier audit.Notifier) {
	var violation *activitylog.ChainViolation
	switch {
	case err == nil:
		slog.Debug("activity chain verified intact")
	case errors.As(err, &violation):
		slog.Error("activity chain integrity violation detected",
			"chain", violation.Chain,
			"reason", violation.Reason,
			"row_id", violation.RowID,
			"scanned_rows", violation.Scanned)
		if notifier != nil {
			notifier.Notify(ctx, &audit.Result{
				Chain:               audit.ChainName(violation.Chain),
				FirstMismatchID:     violation.RowID,
				FirstMismatchReason: violation.Reason,
				ScannedRows:         violation.Scanned,
				FinishedAt:          time.Now().UTC(),
			})
		}
	default:
		slog.Error("scheduled activity chain verification could not complete", "err", err)
	}
}

// activityTamperNotifier builds the optional tamper webhook from an
// environment variable name. The URL passes the same SSRF guard as the legacy
// tamper webhook; an invalid value refuses startup instead of silently
// disabling the alert.
func activityTamperNotifier(ref string) (audit.Notifier, error) {
	if ref == "" {
		return nil, nil
	}
	url, err := secret(ref)
	if err != nil {
		return nil, ErrInvalid
	}
	notifier, err := audit.NewWebhookNotifier(url)
	if err != nil {
		return nil, ErrInvalid
	}
	return notifier, nil
}

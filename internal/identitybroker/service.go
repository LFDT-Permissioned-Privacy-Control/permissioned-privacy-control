package identitybroker

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"math"
	"time"

	"github.com/cloudflare/circl/sign/mldsa/mldsa65"

	"privacy-proxy/internal/brokerpolicy"
	"privacy-proxy/internal/identity"
	"privacy-proxy/internal/identitybroker/azure"
	"privacy-proxy/internal/identitybroker/privado"
	"privacy-proxy/internal/policybundle"
)

type AccessSigningBinding struct {
	IssuerID, KeyID string
	FromEnv         string
	PrivateKey      *mldsa65.PrivateKey
}
type Config struct {
	Snapshot                                  *policybundle.CatalogSnapshot
	Clock                                     identity.Clock
	Store                                     Store
	AzureProvider                             *azure.ProviderSet
	AccessSigningBinding                      AccessSigningBinding
	RenewalKeyBindings, EncryptionKeyBindings []SecretBinding
	ServiceBinding                            ServiceBinding
	ExpectedState                             ExpectedState
}
type Metadata struct {
	ManifestDigest, IdentityDigest, BrokerDigest, Namespace string
	Binding                                                 ServiceBinding
	RecoveryEpoch                                           string
}
type Service struct {
	snapshot   *policybundle.CatalogSnapshot
	identity   *identity.Catalog
	broker     *brokerpolicy.Catalog
	clock      identity.Clock
	store      Store
	provider   *azure.ProviderSet
	multi      bool
	privado    *privado.Provider
	app        MultiStore
	proofStore PrivadoProofStore
	httpSlots  chan struct{}
	httpPeers  httpPeerAdmissions
	scope      Scope
	metadata   Metadata
	issuer     identity.Issuer
	keyID      string
	signingRef string
	private    *mldsa65.PrivateKey
	mac, aes   *keyring
	verifier   *identity.Verifier
}

func New(c Config) (*Service, error) { return newService(c, false) }
func newService(c Config, multi bool) (*Service, error) {
	if c.Snapshot == nil || c.Clock == nil || c.Store == nil || !multi && c.AzureProvider == nil || !c.ExpectedState.Valid() || c.AccessSigningBinding.PrivateKey == nil || len(c.AccessSigningBinding.PrivateKey.Seed()) != mldsa65.SeedSize {
		return nil, ErrInvalid
	}
	broker, ok := c.Snapshot.AuthBroker()
	if !ok {
		return nil, ErrInvalid
	}
	identities, ok := c.Snapshot.Identity()
	if !ok {
		return nil, ErrInvalid
	}
	source := broker.CommonSettings()
	issuer := broker.Issuer()
	meta := c.Snapshot.Metadata()
	if (!multi && meta.Profile != policybundle.BrokerProfileID || multi && meta.Profile != policybundle.BrokerMultiProfileID) || meta.Environment != c.ServiceBinding.Environment || c.ServiceBinding.Origin != source.WebOrigin || c.AccessSigningBinding.IssuerID != issuer.ID || c.AccessSigningBinding.KeyID != source.AccessKeyID {
		return nil, ErrInvalid
	}
	providerValid := len(broker.Profiles()) == 0 && c.AzureProvider == nil
	if c.AzureProvider != nil {
		providerMeta := c.AzureProvider.Metadata()
		providerValid = providerMeta.BrokerDigest == broker.Digest() && providerMeta.IdentityDigest == identities.Digest()
	}
	if !providerValid {
		return nil, ErrInvalid
	}
	seed := c.AccessSigningBinding.PrivateKey.Seed()
	if bytes.Equal(seed, make([]byte, mldsa65.SeedSize)) {
		return nil, ErrInvalid
	}
	_, private := mldsa65.NewKeyFromSeed((*[mldsa65.SeedSize]byte)(seed))
	public := private.Public().(*mldsa65.PublicKey).Bytes()
	matched := false
	for _, key := range issuer.Keys {
		if key.Kid == source.AccessKeyID {
			raw, err := base64.RawURLEncoding.Strict().DecodeString(key.Pub)
			matched = err == nil && bytes.Equal(public, raw)
		}
	}
	if !matched {
		return nil, ErrInvalid
	}
	mac, aes, err := newCommonKeyrings(source, c.RenewalKeyBindings, c.EncryptionKeyBindings, c.AccessSigningBinding.PrivateKey)
	if err != nil {
		return nil, err
	}
	namespace, err := c.ServiceBinding.Namespace(issuer.Issuer)
	if err != nil {
		return nil, err
	}
	verifier, err := identity.NewVerifier(identities, c.Clock)
	if err != nil {
		return nil, ErrInvalid
	}
	return &Service{snapshot: c.Snapshot, identity: identities, broker: broker, clock: c.Clock, store: c.Store, provider: c.AzureProvider, multi: multi, scope: Scope{namespace, c.ExpectedState}, metadata: Metadata{string(meta.ManifestDigest), identities.Digest(), broker.Digest(), namespace.String(), c.ServiceBinding, c.ExpectedState.RecoveryEpoch}, issuer: issuer, keyID: source.AccessKeyID, signingRef: c.AccessSigningBinding.FromEnv, private: private, mac: mac, aes: aes, verifier: verifier}, nil
}
func (s *Service) Metadata() Metadata { return s.metadata }
func brokerOperation(ctx context.Context) (context.Context, context.CancelFunc) {
	return context.WithTimeout(ctx, 20*time.Second)
}
func (s *Service) now() (time.Time, error) {
	now := s.clock().UTC().Truncate(time.Microsecond)
	if now.Unix() < 0 || now.Unix() > 253402300799-int64(FamilyLifetime.Seconds()) {
		return time.Time{}, ErrUnavailable
	}
	return now, nil
}

type ResultMetadata struct {
	ActorID                                  string
	Kind                                     identity.Kind
	ExpiresAt                                time.Time
	ManifestDigest, ProfileID, ProfileDigest string
}
type AccessResult struct {
	service       *Service
	token         string
	metadata      ResultMetadata
	grantStart    time.Time
	familyExpires *time.Time
	sessionID     string
	valid         bool
	proof         *privado.VerifiedProof
}

func (r *AccessResult) Metadata() ResultMetadata {
	if r == nil {
		return ResultMetadata{}
	}
	return r.metadata
}
func (r *AccessResult) RequireDeliverable() error {
	if r == nil || !r.valid || r.service == nil {
		return ErrUnauthorized
	}
	now, err := r.service.now()
	if err != nil {
		return err
	}
	if now.Before(r.grantStart) || !now.Before(r.metadata.ExpiresAt) || r.familyExpires != nil && !now.Before(*r.familyExpires) {
		return ErrUnauthorized
	}
	digest, ok := r.service.identity.ProfileDigest(r.metadata.ProfileID)
	if !ok || digest != r.metadata.ProfileDigest || r.metadata.ManifestDigest != r.service.metadata.ManifestDigest {
		return ErrUnauthorized
	}
	if r.proof != nil {
		if r.service.privado == nil || r.service.privado.RequireProof(r.proof) != nil {
			return ErrUnauthorized
		}
	}
	if _, err := r.service.verifier.VerifyAccess(r.token); err != nil {
		return ErrUnauthorized
	}
	return nil
}
func (r *AccessResult) Credentials() (string, error) {
	if err := r.RequireDeliverable(); err != nil {
		return "", err
	}
	return r.token, nil
}

type CommittedLogin struct {
	access  *AccessResult
	refresh string
	valid   bool
}
type CommittedRenewal struct {
	access  *AccessResult
	refresh string
	valid   bool
}

type BrowserSession struct {
	ID, ActorID       string
	AbsoluteExpiresAt time.Time
}

func (r *AccessResult) sessionInfo() (BrowserSession, error) {
	if err := r.RequireDeliverable(); err != nil {
		return BrowserSession{}, err
	}
	if r.metadata.Kind != identity.Human || !ValidUUID(r.sessionID) || r.familyExpires == nil {
		return BrowserSession{}, ErrUnauthorized
	}
	now, err := r.service.now()
	if err != nil {
		return BrowserSession{}, err
	}
	// Refresh proofs encode integral Unix expiry; a rounded-down already-expired
	// handle must not be published in the family's final fractional second.
	if !now.Before(time.Unix(r.familyExpires.Unix(), 0)) {
		return BrowserSession{}, ErrUnauthorized
	}
	return BrowserSession{ID: r.sessionID, ActorID: r.metadata.ActorID, AbsoluteExpiresAt: *r.familyExpires}, nil
}
func (r *CommittedLogin) SessionInfo() (BrowserSession, error) {
	if err := r.RequireDeliverable(); err != nil {
		return BrowserSession{}, err
	}
	return r.access.sessionInfo()
}
func (r *CommittedRenewal) SessionInfo() (BrowserSession, error) {
	if err := r.RequireDeliverable(); err != nil {
		return BrowserSession{}, err
	}
	return r.access.sessionInfo()
}

func (r *CommittedLogin) Metadata() ResultMetadata {
	if r == nil {
		return ResultMetadata{}
	}
	return r.access.Metadata()
}
func (r *CommittedRenewal) Metadata() ResultMetadata {
	if r == nil {
		return ResultMetadata{}
	}
	return r.access.Metadata()
}
func (r *CommittedLogin) RequireDeliverable() error {
	if r == nil || !r.valid {
		return ErrUnauthorized
	}
	return r.access.RequireDeliverable()
}
func (r *CommittedRenewal) RequireDeliverable() error {
	if r == nil || !r.valid {
		return ErrUnauthorized
	}
	return r.access.RequireDeliverable()
}
func (r *CommittedLogin) Credentials() (string, string, error) {
	if err := r.RequireDeliverable(); err != nil {
		return "", "", err
	}
	return r.access.token, r.refresh, nil
}
func (r *CommittedRenewal) Credentials() (string, string, error) {
	if err := r.RequireDeliverable(); err != nil {
		return "", "", err
	}
	return r.access.token, r.refresh, nil
}
func (s *Service) buildAccess(evidence azure.Evidence, grantStart time.Time) (*AccessResult, error) {
	if !evidence.Valid() {
		return nil, ErrUnauthorized
	}
	source := evidence.Identity()
	profile, ok := s.broker.Profile(source.ProfileID)
	if !ok || profile.Digest != evidence.ProfileDigest() {
		return nil, ErrUnauthorized
	}
	now, err := s.now()
	if err != nil {
		return nil, err
	}
	if now.Before(grantStart) {
		return nil, ErrUnavailable
	}
	providerIssued, providerExpires, observed := evidence.Times()
	if observed > now.Unix()+30 || observed < grantStart.Unix() || providerExpires <= now.Unix() {
		return nil, ErrUnauthorized
	}
	claimsAsOf := grantStart.Unix()
	if source.Kind == identity.Service {
		claimsAsOf = min(providerIssued, now.Unix())
	}
	if claimsAsOf < 0 || claimsAsOf > math.MaxInt64-300 {
		return nil, ErrUnauthorized
	}
	expires := min(now.Unix()+300, claimsAsOf+300, providerExpires)
	if expires <= now.Unix() {
		return nil, ErrUnauthorized
	}
	actor, err := s.identity.SourceActorID(source)
	if err != nil {
		return nil, ErrUnauthorized
	}
	jti, err := randomToken()
	if err != nil {
		return nil, err
	}
	claims := identity.AccessClaims{Issuer: s.issuer.Issuer, Audience: s.issuer.Audience, Subject: actor, ID: jti, IssuedAt: now.Unix(), NotBefore: now.Unix(), Expires: expires, PrincipalKind: source.Kind, SourceProfile: source.ProfileID, SourceProfileDigest: profile.Digest, IdentityAuthority: source.Authority, SourceSubject: source.Subject, SourceTenant: source.Tenant, SourceVerifiedAt: observed, ClaimsAsOf: claimsAsOf, SourceNotAfter: &providerExpires, Facts: evidence.Facts()}
	return s.signAccessClaims(claims, grantStart)
}

// signAccessClaims is private to the two actual, qualified provider adapters.
// No public constructor accepts facts or a restored verifier flag.
func (s *Service) signAccessClaims(claims identity.AccessClaims, grantStart time.Time) (*AccessResult, error) {
	token, err := s.sign(claims)
	if err != nil {
		return nil, err
	}
	principal, err := s.verifier.VerifyAccess(token)
	if err != nil || principal.ActorID() != claims.Subject || principal.Kind() != claims.PrincipalKind {
		return nil, ErrUnauthorized
	}
	return &AccessResult{service: s, token: token, metadata: ResultMetadata{claims.Subject, claims.PrincipalKind, time.Unix(claims.Expires, 0).UTC(), s.metadata.ManifestDigest, claims.SourceProfile, claims.SourceProfileDigest}, grantStart: grantStart, valid: true}, nil
}
func (s *Service) sign(claims identity.AccessClaims) (string, error) {
	header, err := json.Marshal(identity.AccessHeader{Typ: "ops-access+jwt", Alg: identity.AccessAlgorithm, Kid: s.keyID})
	if err != nil {
		return "", ErrUnavailable
	}
	payload, err := json.Marshal(claims)
	if err != nil {
		return "", ErrUnavailable
	}
	encoded := base64.RawURLEncoding.EncodeToString(header) + "." + base64.RawURLEncoding.EncodeToString(payload)
	var signature [mldsa65.SignatureSize]byte
	if err := mldsa65.SignTo(s.private, []byte(encoded), nil, true, signature[:]); err != nil {
		return "", ErrUnavailable
	}
	return encoded + "." + base64.RawURLEncoding.EncodeToString(signature[:]), nil
}

// ExplorerAudience returns the audience of the Explorer read-only token for
// this issuer, or ErrInvalid when it would exceed the audience claim limit.
func (s *Service) ExplorerAudience() (string, error) {
	if s == nil {
		return "", ErrInvalid
	}
	audience := identity.ExplorerAudience(s.issuer.Audience)
	if len(audience) > identity.MaxAudienceBytes {
		return "", ErrInvalid
	}
	return audience, nil
}

// MintExplorerAccess returns the Explorer read-only token for a verified Core
// access token: the same actor, source evidence, facts and expiry, signed for
// the Explorer audience. Only routes that opt in accept it. An Explorer token
// is never accepted as the source, and the result never outlives original.
func (s *Service) MintExplorerAccess(original string) (string, time.Time, error) {
	if s == nil || s.verifier == nil {
		return "", time.Time{}, ErrInvalid
	}
	source, err := s.verifier.VerifyAccess(original)
	if err != nil {
		return "", time.Time{}, ErrUnauthorized
	}
	jti, err := randomToken()
	if err != nil {
		return "", time.Time{}, err
	}
	claims, err := s.verifier.ExplorerClaims(original, jti)
	if err != nil {
		return "", time.Time{}, ErrUnauthorized
	}
	token, err := s.sign(claims)
	if err != nil {
		return "", time.Time{}, err
	}
	principal, err := s.verifier.VerifyAccessAllowingExplorer(token)
	if err != nil || !principal.ExplorerRead() || principal.ActorID() != source.ActorID() || principal.Kind() != source.Kind() || !principal.ExpiresAt().Equal(source.ExpiresAt()) {
		return "", time.Time{}, ErrUnauthorized
	}
	return token, principal.ExpiresAt(), nil
}

func (s *Service) ExchangeAzureService(ctx context.Context, profileID, rawToken string) (*AccessResult, error) {
	if s.provider == nil {
		return nil, ErrInvalid
	}
	ctx, cancel := brokerOperation(ctx)
	defer cancel()
	at, err := s.now()
	if err != nil {
		return nil, err
	}
	evidence, err := s.provider.VerifyService(ctx, profileID, rawToken)
	if err != nil {
		return nil, providerError(err)
	}
	result, err := s.buildAccess(evidence, at)
	if err != nil {
		return nil, err
	}
	if ctx.Err() != nil {
		return nil, ErrUnavailable
	}
	if err := result.RequireDeliverable(); err != nil {
		return nil, err
	}
	return result, nil
}
func providerError(err error) error {
	switch err {
	case azure.ErrRelogin:
		return ErrRelogin
	case azure.ErrEvidence, azure.ErrInvalid:
		return ErrUnauthorized
	default:
		return ErrUnavailable
	}
}

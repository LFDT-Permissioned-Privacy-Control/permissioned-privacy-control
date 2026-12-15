package identity_test

import (
	"encoding/base64"
	"encoding/json"
	"slices"
	"strings"
	"testing"
	"time"

	"privacy-proxy/internal/identity"
)

func signedClaims(t *testing.T, c identity.AccessClaims) string {
	t.Helper()
	return signRaw(t, raw(t, map[string]any{"typ": "ops-access+jwt", "alg": identity.AccessAlgorithm, "kid": "k1"}), raw(t, c), privateKey())
}

func verifierAt(t *testing.T, c *identity.Catalog, at int64) *identity.Verifier {
	t.Helper()
	v, e := identity.NewVerifier(c, func() time.Time { return time.Unix(at, 0) })
	if e != nil {
		t.Fatal(e)
	}
	return v
}

func deniedAllowingExplorer(t *testing.T, v *identity.Verifier, s string) {
	t.Helper()
	p, e := v.VerifyAccessAllowingExplorer(s)
	if e == nil || p != nil {
		t.Fatal("unexpected Explorer-aware grant", p, e)
	}
	if _, ok := e.(*identity.Error); !ok {
		t.Fatalf("untyped error %T", e)
	}
}

func TestExplorerAudienceIsRejectedByCoreVerification(t *testing.T) {
	c := compile(t, fixture(), identity.DefaultLimits())
	v := verifier(t, c)
	if identity.ExplorerAudience("ops-core") != "ops-core#explorer-read" {
		t.Fatal("Explorer audience changed", identity.ExplorerAudience("ops-core"))
	}
	m := claims(t, c, "azure")
	m["aud"] = identity.ExplorerAudience("ops-core")
	explorer := token(t, m)
	denied(t, v, explorer)
	p, e := v.VerifyAccessAllowingExplorer(explorer)
	if e != nil || !p.ExplorerRead() || p.ActorID() != azureActor || p.ExpiresAt().Unix() != now+300 || !slices.Equal(p.Groups(org), []string{group}) {
		t.Fatal("Explorer token lost its actor, groups or expiry", e)
	}
	core := token(t, claims(t, c, "azure"))
	for _, verify := range []func(string) (*identity.RequestPrincipal, error){v.VerifyAccess, v.VerifyAccessAllowingExplorer} {
		p, e = verify(core)
		if e != nil || p.ExplorerRead() {
			t.Fatal("Core token rejected or marked Explorer", e)
		}
	}
	for _, audience := range []string{"ops-core#explorer", "ops-core#explorer-read#explorer-read", "ops-core#admin", "explorer-read", "#explorer-read", "ops-core#EXPLORER-READ", "ops-core #explorer-read"} {
		t.Run(audience, func(t *testing.T) {
			m := claims(t, c, "azure")
			m["aud"] = audience
			s := token(t, m)
			denied(t, v, s)
			deniedAllowingExplorer(t, v, s)
		})
	}
	// Changing the audience of a signed token in either direction breaks the signature.
	parts := strings.Split(explorer, ".")
	payload, _ := base64.RawURLEncoding.DecodeString(parts[1])
	swapped := strings.Replace(string(payload), `"aud":"ops-core#explorer-read"`, `"aud":"ops-core"`, 1)
	if swapped == string(payload) {
		t.Fatal("fixture audience not found")
	}
	tampered := parts[0] + "." + base64.RawURLEncoding.EncodeToString([]byte(swapped)) + "." + parts[2]
	denied(t, v, tampered)
	deniedAllowingExplorer(t, v, tampered)
	parts = strings.Split(core, ".")
	payload, _ = base64.RawURLEncoding.DecodeString(parts[1])
	widened := strings.Replace(string(payload), `"aud":"ops-core"`, `"aud":"ops-core#explorer-read"`, 1)
	tampered = parts[0] + "." + base64.RawURLEncoding.EncodeToString([]byte(widened)) + "." + parts[2]
	denied(t, v, tampered)
	deniedAllowingExplorer(t, v, tampered)
}

func TestExplorerClaimsKeepIdentityAndNeverExtendExpiry(t *testing.T) {
	c := compile(t, fixture(), identity.DefaultLimits())
	v := verifierAt(t, c, now+100)
	for _, id := range []string{"azure", "role"} {
		t.Run(id, func(t *testing.T) {
			source := claims(t, c, id)
			var original identity.AccessClaims
			if e := json.Unmarshal(raw(t, source), &original); e != nil {
				t.Fatal(e)
			}
			out, e := v.ExplorerClaims(token(t, source), "explorer-1")
			if e != nil {
				t.Fatal(e)
			}
			want := original
			want.Audience, want.ID = "ops-core#explorer-read", "explorer-1"
			if got := raw(t, out); string(got) != string(raw(t, want)) {
				t.Fatalf("derived claims changed beyond audience and jti:\n%s", got)
			}
			p, e := v.VerifyAccessAllowingExplorer(signedClaims(t, out))
			if e != nil || !p.ExplorerRead() || p.ExpiresAt().Unix() != original.Expires || p.ActorID() != original.Subject || !slices.Equal(p.Facts(), original.Facts) {
				t.Fatal("derived Explorer token does not verify as the same actor and expiry", e)
			}
			denied(t, v, signedClaims(t, out))
			if _, e = v.ExplorerClaims(signedClaims(t, out), "explorer-2"); e == nil {
				t.Fatal("Explorer token accepted as a source for another Explorer token")
			}
		})
	}
	m := claims(t, c, "azure")
	if _, e := verifierAt(t, c, now+300).ExplorerClaims(token(t, m), "explorer-1"); e == nil {
		t.Fatal("expired Core token derived an Explorer token")
	}
	for _, jti := range []string{"", "has space", strings.Repeat("j", 129)} {
		if _, e := v.ExplorerClaims(token(t, m), jti); e == nil {
			t.Fatalf("invalid jti %q accepted", jti)
		}
	}
}

func TestCatalogRefusesCoreAudienceWithoutRoomForExplorerAudience(t *testing.T) {
	longest := strings.Repeat("a", identity.MaxAudienceBytes-len(identity.ExplorerAudienceSuffix))
	s := fixture()
	s.Issuers[0].Audience = longest
	compile(t, s, identity.DefaultLimits())
	for _, audience := range []string{longest + "a", strings.Repeat("a", identity.MaxAudienceBytes), "core" + identity.ExplorerAudienceSuffix} {
		s := fixture()
		s.Issuers[0].Audience = audience
		if _, e := identity.Compile(s, &groupIndex{}, identity.DefaultLimits()); e == nil {
			t.Fatalf("Core audience %q accepted", audience)
		}
	}
}

func TestClaimsExplorerAudienceParsesLikeVerification(t *testing.T) {
	c := compile(t, fixture(), identity.DefaultLimits())
	v := verifier(t, c)
	m := claims(t, c, "azure")
	m["aud"] = identity.ExplorerAudience("ops-core")
	explorer := token(t, m)
	parts := strings.Split(explorer, ".")
	unsigned := parts[0] + "." + parts[1] + "." + strings.Repeat("A", len(parts[2]))
	for _, s := range []string{explorer, unsigned} {
		if !v.ClaimsExplorerAudience(s) {
			t.Fatal("Explorer audience claim not detected")
		}
	}
	m["aud"] = "foreign#explorer-read"
	if !v.ClaimsExplorerAudience(token(t, m)) {
		t.Fatal("detection must be conservative for any Explorer suffix")
	}
	core := token(t, claims(t, c, "azure"))
	duplicate := strings.Replace(string(raw(t, claims(t, c, "azure"))), `"aud":"ops-core"`, `"aud":"ops-core#explorer-read","aud":"ops-core"`, 1)
	for _, s := range []string{core, "", "not-a-token", core + ".x", signRaw(t, raw(t, map[string]any{"typ": "ops-access+jwt", "alg": identity.AccessAlgorithm, "kid": "k1"}), []byte(duplicate), privateKey())} {
		if v.ClaimsExplorerAudience(s) {
			t.Fatal("non-Explorer token detected as Explorer")
		}
	}
	// A payload the detector cannot parse is rejected by verification as well.
	denied(t, v, signRaw(t, raw(t, map[string]any{"typ": "ops-access+jwt", "alg": identity.AccessAlgorithm, "kid": "k1"}), []byte(duplicate), privateKey()))
}

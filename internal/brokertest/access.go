package brokertest

import (
	"testing"

	"github.com/golang-jwt/jwt/v5"

	"privacy-proxy/internal/identity"
	"privacy-proxy/internal/identitytest"
	"privacy-proxy/internal/policybundle"
)

// HumanAccess signs a fixture human access token valid from now for 300
// seconds. audience selects the Core ("core") or Explorer read audience.
func HumanAccess(t testing.TB, snapshot *policybundle.CatalogSnapshot, audience string, now int64, roles ...string) string {
	t.Helper()
	c, ok := snapshot.Identity()
	if !ok {
		t.Fatal("snapshot has no identity catalog")
	}
	var p identity.Profile
	for _, v := range c.Source().Profiles {
		if v.ID == HumanProfile {
			p = v
		}
	}
	source := identity.SourceIdentity{ProfileID: HumanProfile, Kind: identity.Human, Authority: p.Issuer, Subject: "cccccccc-1111-1111-1111-111111111111", Tenant: &p.TenantID}
	actor, err := c.SourceActorID(source)
	if err != nil {
		t.Fatal(err)
	}
	digest, _ := c.ProfileDigest(HumanProfile)
	facts := []identity.Fact{}
	for _, role := range roles {
		facts = append(facts, identity.Fact{Kind: "azure.role", Value: role})
	}
	claims := jwt.MapClaims{"iss": "https://ops.test", "aud": audience, "sub": actor, "jti": "fixture-access", "iat": now, "nbf": now, "exp": now + 300, "principal_kind": identity.Human, "source_profile": HumanProfile, "source_profile_digest": digest, "identity_authority": p.Issuer, "source_subject": source.Subject, "source_tenant": p.TenantID, "source_verified_at": now, "claims_as_of": now, "source_not_after": now + 3600, "facts": facts}
	raw, err := identitytest.Token(claims, "test", SigningKey())
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

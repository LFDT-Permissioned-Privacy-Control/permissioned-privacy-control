package identity

import "strings"

// ExplorerAudienceSuffix turns an issuer's Core audience into the audience of
// the Explorer's read-only token. A distinct audience keeps the claim set
// unchanged: every verifier that compares the audience exactly rejects the
// Explorer token, so only consumers that explicitly opt in accept it.
const ExplorerAudienceSuffix = "#explorer-read"

// MaxAudienceBytes is the largest audience claim an access token may carry.
const MaxAudienceBytes = 256

// ExplorerAudience returns the Explorer read audience for a Core audience.
func ExplorerAudience(core string) string { return core + ExplorerAudienceSuffix }

// ExplorerClaims verifies a Core access token and returns the claims of the
// matching Explorer read token: identical to the original, including issue
// time and expiry, except for the audience and a new jti. The result is
// therefore never valid for longer than the original. An Explorer token is not
// accepted as the source. The caller signs the returned claims.
func (v *Verifier) ExplorerClaims(compact, jti string) (AccessClaims, error) {
	var c accessClaims
	if _, err := v.verify(compact, false, &c); err != nil {
		return AccessClaims{}, err
	}
	if !ascii(jti, 128) {
		return AccessClaims{}, invalid("claims", "jti")
	}
	now := v.clock().Unix()
	if c.Expires <= now {
		return AccessClaims{}, invalid("time", "token")
	}
	c.Audience = ExplorerAudience(c.Audience)
	if !text(c.Audience, MaxAudienceBytes) {
		return AccessClaims{}, invalid("limit", "aud")
	}
	c.ID = jti
	return c, nil
}

// ClaimsExplorerAudience reports, without verifying the signature, whether
// compact names an Explorer read audience. The payload is parsed exactly as
// verification parses it, so false means no verifier accepts compact as an
// Explorer token. Route gates use it to refuse such tokens before any handler
// runs; an operation that opts in still verifies the token in full.
func (v *Verifier) ClaimsExplorerAudience(compact string) bool {
	if v == nil {
		return false
	}
	l := v.catalog.limits
	if len(compact) > l.MaxCompactAccessBytes || strings.Count(compact, ".") != 2 {
		return false
	}
	_, rest, _ := strings.Cut(compact, ".")
	payloadPart, _, _ := strings.Cut(rest, ".")
	payload, err := decodeSegment(payloadPart, l.MaxDecodedPayloadBytes)
	if err != nil {
		return false
	}
	value, err := jsonValue(payload, l.MaxTokenJSONDepth)
	if err != nil {
		return false
	}
	object, ok := value.(map[string]any)
	if !ok {
		return false
	}
	audience, ok := object["aud"].(string)
	return ok && strings.HasSuffix(audience, ExplorerAudienceSuffix)
}

// Package identitytest provides synthetic assertions for tests of V2 consumers.
package identitytest

import (
	"encoding/base64"

	"github.com/cloudflare/circl/sign/mldsa/mldsa65"
	"github.com/golang-jwt/jwt/v5"

	"privacy-proxy/internal/identity"
)

func Key(fill byte) *mldsa65.PrivateKey {
	var seed [mldsa65.SeedSize]byte
	for i := range seed {
		seed[i] = fill
	}
	_, private := mldsa65.NewKeyFromSeed(&seed)
	return private
}

func Token(claims jwt.Claims, kid string, private *mldsa65.PrivateKey) (string, error) {
	token := &jwt.Token{Claims: claims, Header: map[string]any{"alg": identity.AccessAlgorithm, "typ": "ops-access+jwt", "kid": kid}}
	encoded, err := token.SigningString()
	if err != nil {
		return "", err
	}
	var signature [mldsa65.SignatureSize]byte
	if err = mldsa65.SignTo(private, []byte(encoded), nil, false, signature[:]); err != nil {
		return "", err
	}
	return encoded + "." + base64.RawURLEncoding.EncodeToString(signature[:]), nil
}

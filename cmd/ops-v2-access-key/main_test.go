package main

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"testing"

	"github.com/cloudflare/circl/sign/mldsa/mldsa65"

	"privacy-proxy/internal/identity"
)

func TestGeneratedSeedMatchesPublishedKeyAndCannotBeOverwritten(t *testing.T) {
	file := filepath.Join(t.TempDir(), "private")
	args := []string{"-private-file", file, "-kid", "access-test"}
	var out bytes.Buffer
	if err := run(args, &out, io.Discard); err != nil {
		t.Fatal(err)
	}
	var jwk identity.PublicKey
	if err := json.Unmarshal(out.Bytes(), &jwk); err != nil {
		t.Fatal(err)
	}
	stat, err := os.Stat(file)
	if err != nil {
		t.Fatal(err)
	}
	if stat.Mode().Perm() != 0600 {
		t.Fatalf("seed permissions = %v", stat.Mode().Perm())
	}
	encoded, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	seed, err := base64.RawURLEncoding.Strict().DecodeString(string(encoded))
	if err != nil || len(seed) != mldsa65.SeedSize {
		t.Fatal("invalid seed encoding")
	}
	pub, _ := mldsa65.NewKeyFromSeed((*[mldsa65.SeedSize]byte)(seed))
	want := identity.PublicKey{Kid: "access-test", Alg: identity.AccessAlgorithm, Kty: identity.AccessKeyType, Pub: base64.RawURLEncoding.EncodeToString(pub.Bytes())}
	if jwk != want {
		t.Fatal("public JWK does not match the stored seed")
	}
	if err := run(args, io.Discard, io.Discard); err == nil {
		t.Fatal("existing seed was overwritten")
	}
	after, err := os.ReadFile(file)
	if err != nil || !bytes.Equal(encoded, after) {
		t.Fatal("existing seed changed")
	}
}

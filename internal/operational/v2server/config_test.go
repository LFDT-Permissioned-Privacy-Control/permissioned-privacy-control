package v2server

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"privacy-proxy/internal/operational/configurationviewer"
)

func TestPinnedRuntimeSelectionIsClosedBeforeOpeningServices(t *testing.T) {
	c := Config{APIVersion: "ops.server/v2", Kind: "OperationalServer", Listen: "127.0.0.1:8443", TLSCertificateFile: "tls.crt", TLSPrivateKeyFile: "tls.key", WebDirectory: "frontend/dist-v2", Core: Selection{Directory: "core", ManifestDigest: "sha256:" + strings.Repeat("a", 64), Environment: "bank", ChainID: "1"}, BrokerSelection: Selection{Directory: "broker", ManifestDigest: "sha256:" + strings.Repeat("b", 64), Environment: "bank", ChainID: "1"}, Broker: Broker{DeploymentID: "broker", RecoveryEpoch: "11111111-1111-1111-1111-111111111111", AppDSNEnv: "BROKER_APP_DSN", ProofDSNEnv: "BROKER_PROOF_DSN", SigningPrivateKeyEnv: "BROKER_SIGNING_KEY"}, Wallet: Wallet{AppDSNEnv: "WALLET_APP_DSN", ServiceOrigin: "https://ops.test", DeploymentID: "wallet", GenesisHash: "0x" + strings.Repeat("1", 64), Generation: "11111111-1111-1111-1111-111111111111", CoverageDigest: "sha256:" + strings.Repeat("c", 64)}, SSO: SSO{AppDSNEnv: "SSO_APP_DSN", RecoveryEpoch: "11111111-1111-1111-1111-111111111111", Clients: File{"clients.json", "sha256:" + strings.Repeat("d", 64)}, Runtime: File{"sso.json", "sha256:" + strings.Repeat("e", 64)}}}
	c.Data.Nodes = []Node{}
	c.Protected.Nodes = []ProtectedNode{}
	raw, err := json.Marshal(c)
	if err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(t.TempDir(), "runtime.json")
	check := func(b []byte) (Config, error) {
		t.Helper()
		if err := os.WriteFile(file, b, 0600); err != nil {
			t.Fatal(err)
		}
		sum := sha256.Sum256(b)
		return ReadConfig(file, "sha256:"+hex.EncodeToString(sum[:]))
	}
	got, err := check(raw)
	if err != nil || got.Broker.AppDSNEnv != c.Broker.AppDSNEnv {
		t.Fatal("valid deployment selection", err)
	}
	for _, bad := range [][]byte{[]byte(strings.Replace(string(raw), `"kind":"OperationalServer"`, `"kind":"OperationalServer","kind":"OperationalServer"`, 1)), []byte(strings.Replace(string(raw), `"kind":"OperationalServer"`, `"kind":"OperationalServer","users":[]`, 1)), append(append([]byte{}, raw...), []byte(`{}`)...)} {
		if _, err := check(bad); err == nil {
			t.Fatal("ambiguous or mutable-authority configuration accepted")
		}
	}
	c.ConfigurationViewer = &configurationviewer.Settings{Directory: filepath.Join(t.TempDir(), "not-materialized"), Layout: "folders", Audience: configurationviewer.Audience{OwnerOrganizationIDs: []string{"11111111-1111-1111-1111-111111111111"}}, FolderAudiences: map[string]configurationviewer.Audience{"private-candidate": {}}}
	viewerRaw, err := json.Marshal(c)
	if err != nil {
		t.Fatal(err)
	}
	viewerConfig, err := check(viewerRaw)
	if err != nil || viewerConfig.ConfigurationViewer == nil || viewerConfig.ConfigurationViewer.Directory != c.ConfigurationViewer.Directory {
		t.Fatal("optional viewer syntax rejected or external directory read during config loading", err)
	}
	for _, bad := range []string{
		strings.Replace(string(viewerRaw), `"layout":"folders"`, `"layout":"guess"`, 1),
		strings.Replace(string(viewerRaw), `"layout":"folders"`, `"layout":"folders","write":true`, 1),
		strings.Replace(string(viewerRaw), `"ownerOrganizationIds":["11111111-1111-1111-1111-111111111111"]`, `"ownerOrganizationIds":["admin"]`, 1),
	} {
		if _, err := check([]byte(bad)); err == nil {
			t.Fatal("unsafe viewer deployment setting accepted")
		}
	}
	if err := os.WriteFile(file, raw, 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadConfig(file, "sha256:"+strings.Repeat("0", 64)); err == nil {
		t.Fatal("unpinned runtime configuration accepted")
	}
}

// The optional ingress section names the proxies whose X-Forwarded-For entry
// keys request admission. It is closed: addresses or canonical prefixes only.
func TestIngressTrustedProxiesAreOptionalAndClosed(t *testing.T) {
	base := Config{APIVersion: "ops.server/v2", Kind: "OperationalServer", Listen: "127.0.0.1:8443", TLSCertificateFile: "tls.crt", TLSPrivateKeyFile: "tls.key", WebDirectory: "frontend/dist-v2", Core: Selection{Directory: "core", ManifestDigest: "sha256:" + strings.Repeat("a", 64), Environment: "bank", ChainID: "1"}, BrokerSelection: Selection{Directory: "broker", ManifestDigest: "sha256:" + strings.Repeat("b", 64), Environment: "bank", ChainID: "1"}, Broker: Broker{DeploymentID: "broker", RecoveryEpoch: "11111111-1111-1111-1111-111111111111", AppDSNEnv: "BROKER_APP_DSN", ProofDSNEnv: "BROKER_PROOF_DSN", SigningPrivateKeyEnv: "BROKER_SIGNING_KEY"}, Wallet: Wallet{AppDSNEnv: "WALLET_APP_DSN", ServiceOrigin: "https://ops.test", DeploymentID: "wallet", GenesisHash: "0x" + strings.Repeat("1", 64), Generation: "11111111-1111-1111-1111-111111111111", CoverageDigest: "sha256:" + strings.Repeat("c", 64)}, SSO: SSO{AppDSNEnv: "SSO_APP_DSN", RecoveryEpoch: "11111111-1111-1111-1111-111111111111", Clients: File{"clients.json", "sha256:" + strings.Repeat("d", 64)}, Runtime: File{"sso.json", "sha256:" + strings.Repeat("e", 64)}}}
	base.Data.Nodes = []Node{}
	base.Protected.Nodes = []ProtectedNode{}
	file := filepath.Join(t.TempDir(), "runtime.json")
	load := func(c Config) (Config, error) {
		t.Helper()
		b, err := json.Marshal(c)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(file, b, 0600); err != nil {
			t.Fatal(err)
		}
		sum := sha256.Sum256(b)
		return ReadConfig(file, "sha256:"+hex.EncodeToString(sum[:]))
	}
	if got, err := load(base); err != nil || got.Ingress != nil {
		t.Fatal("configuration without an ingress section", err)
	}
	with := base
	with.Ingress = &Ingress{TrustedProxies: []string{"10.0.0.0/8", "192.0.2.7"}}
	got, err := load(with)
	if err != nil || got.Ingress == nil || len(got.TrustedProxies()) != 2 {
		t.Fatal("valid ingress section rejected", err)
	}
	for _, bad := range [][]string{{}, {"proxy.internal"}, {"10.0.0.1/8"}, {"10.0.0.0/8", "10.0.0.0/8"}} {
		c := base
		c.Ingress = &Ingress{TrustedProxies: bad}
		if _, err := load(c); err == nil {
			t.Fatalf("ingress trusted proxies %v accepted", bad)
		}
	}
}

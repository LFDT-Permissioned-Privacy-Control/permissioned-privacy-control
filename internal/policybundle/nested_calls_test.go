package policybundle_test

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/ethereum/go-ethereum/common"

	"privacy-proxy/internal/policybundle"
	"privacy-proxy/internal/policycore"
)

const (
	ledgerID      = "55555555-5555-4555-8555-555555555555"
	ledgerAddress = "0x5555555555555555555555555555555555555555"
	foreignOrg    = "66666666-6666-4666-8666-666666666666"
)

// nestedFixture registers a second contract (Ledger) next to the fixture's
// Vault. Vault's checkNestedCalls is set to vault; Ledger always checks.
func nestedFixture(t *testing.T, f fixture, vault any) fixture {
	t.Helper()
	var abiValue any
	d := json.NewDecoder(strings.NewReader(contractABI))
	d.UseNumber()
	if err := d.Decode(&abiValue); err != nil {
		t.Fatal(err)
	}
	f.edit(t, "registry.json", func(doc map[string]any) {
		contract(doc)["checkNestedCalls"] = vault
		ledger := map[string]any{"id": ledgerID, "address": ledgerAddress, "name": "Ledger", "abi": abiValue, "allowVisibleToUnlock": false, "eventsAllowDynamicPayload": false, "readGrants": []any{}, "checkNestedCalls": true}
		spec(doc)["contracts"] = append(spec(doc)["contracts"].([]any), ledger)
	})
	return f
}

func nestedFrame(callType policycore.CallType, caller, code, storage string, depth uint64, calldata []byte) policycore.Frame {
	return policycore.Frame{CallType: callType, CallerAddress: common.HexToAddress(caller), CodeAddress: common.HexToAddress(code), StorageAddress: common.HexToAddress(storage), Depth: depth, Calldata: calldata, CodeKind: policycore.CodeContract, CodeAccessible: true, CodeOrg: orgID, StorageOrg: orgID, CallerOrg: orgID}
}

func evaluateNested(t *testing.T, s *policybundle.CatalogSnapshot, frame policycore.Frame) policycore.Decision {
	t.Helper()
	program, ok := s.Execution(orgID)
	if !ok {
		t.Fatal("organization has no execution program")
	}
	return program.Evaluate(policycore.Context{Org: orgID, Groups: []string{groupID}}, []policycore.Frame{frame})
}

func TestCheckNestedCallsIsRequiredOnEveryContract(t *testing.T) {
	for name, edit := range map[string]func(map[string]any){
		"missing": func(c map[string]any) { delete(c, "checkNestedCalls") },
		"null":    func(c map[string]any) { c["checkNestedCalls"] = nil },
		"string":  func(c map[string]any) { c["checkNestedCalls"] = "false" },
	} {
		t.Run(name, func(t *testing.T) {
			f := nestedFixture(t, runtimeFixture(t), true)
			f.edit(t, "registry.json", func(doc map[string]any) { edit(contract(doc)) })
			if err := reject(t, f.write(t), f.options, t.Context()); err.Code != policybundle.InvalidSchema {
				t.Fatalf("%s checkNestedCalls was not refused as invalid schema: %v", name, err)
			}
		})
	}
}

func TestUncheckedNestedCallsNeedARuntimeProfile(t *testing.T) {
	f := nestedFixture(t, baseFixture(t), false)
	if err := reject(t, f.write(t), f.options, t.Context()); err.Code != policybundle.UnsupportedFeature {
		t.Fatalf("checkNestedCalls false on a profile without frame classes was not refused: %v", err)
	}
	load(t, nestedFixture(t, baseFixture(t), true))
}

func TestCheckNestedCallsControlsOnlyCallsMadeByThatContract(t *testing.T) {
	strict := load(t, nestedFixture(t, runtimeFixture(t), true))
	open := load(t, nestedFixture(t, runtimeFixture(t), false))
	selector := []byte{0xa9, 0x05, 0x9c, 0xbb}
	upgrade := append([]byte{0x36, 0x59, 0xcf, 0xe6}, common.LeftPadBytes(common.HexToAddress(ledgerAddress).Bytes(), 32)...)

	vaultCallsLedger := nestedFrame(policycore.CallTypeCall, address, ledgerAddress, ledgerAddress, 1, selector)
	if d := evaluateNested(t, strict, vaultCallsLedger); d.Allowed {
		t.Fatal("checked contract's nested call passed without a rule")
	}
	// A DELEGATECALL inherits its parent's caller; Vault made it when it runs
	// against Vault's storage.
	vaultDelegates := nestedFrame(policycore.CallTypeDelegateCall, signer, ledgerAddress, address, 1, selector)
	allowed := map[string]policycore.Frame{
		"call":         vaultCallsLedger,
		"staticcall":   nestedFrame(policycore.CallTypeStaticCall, address, ledgerAddress, ledgerAddress, 1, selector),
		"callcode":     nestedFrame(policycore.CallTypeCallCode, address, ledgerAddress, address, 1, selector),
		"deep call":    nestedFrame(policycore.CallTypeCall, address, ledgerAddress, ledgerAddress, 3, selector),
		"delegatecall": vaultDelegates,
	}
	for name, frame := range allowed {
		if d := evaluateNested(t, open, frame); !d.Allowed {
			t.Fatalf("%s from an unchecked contract was denied: %s", name, d.Reason)
		}
	}

	foreign := vaultCallsLedger
	foreign.CodeOrg, foreign.StorageOrg = foreignOrg, foreignOrg
	denied := map[string]policycore.Frame{
		"call made by a checked contract": nestedFrame(policycore.CallTypeCall, ledgerAddress, address, address, 1, selector),
		// Ledger delegates while its inherited caller is Vault: Ledger made it.
		"delegatecall made by a checked contract": nestedFrame(policycore.CallTypeDelegateCall, address, address, ledgerAddress, 1, selector),
		"top-level frame":                         nestedFrame(policycore.CallTypeCall, address, ledgerAddress, ledgerAddress, 0, selector),
		"another organization's contract":         foreign,
		"upgrade without allowUpgrade":            nestedFrame(policycore.CallTypeCall, address, ledgerAddress, ledgerAddress, 1, upgrade),
		"nested deployment":                       {CallType: policycore.CallTypeCreate, CallerAddress: common.HexToAddress(address), CodeAddress: common.HexToAddress(signer), StorageAddress: common.HexToAddress(signer), Depth: 1, Calldata: selector, CodeKind: policycore.CodeContract, CallerOrg: orgID},
	}
	for name, frame := range denied {
		if d := evaluateNested(t, open, frame); d.Allowed {
			t.Fatalf("%s passed through an unchecked contract", name)
		}
	}
	// The setting never changes why an unrelated frame is denied.
	unknown := []byte{0xde, 0xad, 0xbe, 0xef}
	for name, frame := range map[string]policycore.Frame{"nested": nestedFrame(policycore.CallTypeCall, ledgerAddress, address, address, 1, unknown), "top level": nestedFrame(policycore.CallTypeCall, signer, ledgerAddress, ledgerAddress, 0, unknown)} {
		if a, b := evaluateNested(t, strict, frame), evaluateNested(t, open, frame); a.Allowed || b.Allowed || a.Code != b.Code || a.Code != policycore.DenialNoMatchingRule {
			t.Fatalf("%s denial changed: checked %q, unchecked %q", name, a.Code, b.Code)
		}
	}
	// Two unchecked contracts in one organization, next to an explicit org rule.
	f := nestedFixture(t, runtimeFixture(t), false)
	f.edit(t, "registry.json", func(doc map[string]any) {
		spec(doc)["contracts"].([]any)[1].(map[string]any)["checkNestedCalls"] = false
	})
	f.edit(t, "execution.json", func(doc map[string]any) {
		binding := spec(doc)["policy"].(map[string]any)["bindings"].([]any)[0].(map[string]any)
		binding["allow"] = append(binding["allow"].([]any), map[string]any{"targetClass": "org", "storageAddress": "", "selector": "*", "abiDigest": "", "minDepth": 2})
	})
	both := load(t, f)
	for name, frame := range map[string]policycore.Frame{"vault": vaultCallsLedger, "ledger": nestedFrame(policycore.CallTypeCall, ledgerAddress, address, address, 1, selector)} {
		if d := evaluateNested(t, both, frame); !d.Allowed {
			t.Fatalf("%s's nested call was denied with two unchecked contracts: %s", name, d.Reason)
		}
	}
}

func TestUncheckedNestedCallsKeepTheReviewedPolicyIdentity(t *testing.T) {
	digest := func(s *policybundle.CatalogSnapshot) string {
		for _, document := range s.Metadata().Documents {
			if document.Kind == policybundle.ExecutionRules {
				return document.PolicyDigest
			}
		}
		t.Fatal("no execution document identity")
		return ""
	}
	strict := load(t, nestedFixture(t, runtimeFixture(t), true))
	open := load(t, nestedFixture(t, runtimeFixture(t), false))
	if digest(strict) == "" || digest(strict) != digest(open) {
		t.Fatal("the generated nested-call rule changed the execution document's identity")
	}
}

func TestSharedInfrastructureMustCheckNestedCalls(t *testing.T) {
	shared := func(vault bool) fixture {
		f := nestedFixture(t, runtimeFixture(t), vault)
		var source map[string]any
		d := json.NewDecoder(strings.NewReader(string(f.docs["runtime.json"])))
		d.UseNumber()
		if err := d.Decode(&source); err != nil {
			t.Fatal(err)
		}
		source["sharedInfrastructure"] = []any{map[string]any{"address": address}}
		f.docs["runtime.json"] = encode(t, source)
		f.manifest.RuntimeCatalog.SHA256 = policybundle.RawDigest(f.docs["runtime.json"])
		f.manifest.RequiredCapabilities = append(f.manifest.RequiredCapabilities, policybundle.CapabilitySharedCode)
		return f
	}
	load(t, shared(true))
	f := shared(false)
	if err := reject(t, f.write(t), f.options, t.Context()); err.Code != policybundle.UnsupportedFeature || !strings.Contains(err.Error(), "shared infrastructure must check nested calls") {
		t.Fatalf("unchecked shared infrastructure was not refused: %v", err)
	}
}

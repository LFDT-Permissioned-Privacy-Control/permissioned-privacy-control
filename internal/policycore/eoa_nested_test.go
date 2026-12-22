package policycore

import (
	"strings"
	"testing"
)

// nestedEOARule is the only accepted any-input shape of the eoa class: an inner
// CALL (never STATICCALL) to an account with no code, carrying any calldata.
func nestedEOARule() FrameRule {
	one := 1
	return FrameRule{TargetClass: "eoa", Selector: "*", MinDepth: &one, CallTypes: []CallType{CallTypeCall}}
}

func eoaFrame(callType CallType, depth uint64, data []byte) Frame {
	f := vaultCall(data)
	f.CallType, f.Depth = callType, depth
	f.CodeKind, f.CodeOrg, f.StorageOrg = CodeEOA, "", ""
	return f
}

func TestNativeV2EOAAnyInputRuleRequiresNestedCallOnly(t *testing.T) {
	zero, two := 0, 2
	valid := []FrameRule{
		nestedEOARule(),
		{TargetClass: "eoa", Selector: "*", MinDepth: &two, CallTypes: []CallType{CallTypeCall}},
	}
	for i, rule := range valid {
		if _, err := ValidateNativeV2(nativeV2Policy(rule), testCatalog(t)); err != nil {
			t.Fatalf("valid rule %d refused: %v", i, err)
		}
	}
	one := 1
	invalid := map[string]FrameRule{
		"no minDepth":           {TargetClass: "eoa", Selector: "*", CallTypes: []CallType{CallTypeCall}},
		"minDepth zero":         {TargetClass: "eoa", Selector: "*", MinDepth: &zero, CallTypes: []CallType{CallTypeCall}},
		"default call types":    {TargetClass: "eoa", Selector: "*", MinDepth: &one},
		"staticcall included":   {TargetClass: "eoa", Selector: "*", MinDepth: &one, CallTypes: []CallType{CallTypeCall, CallTypeStaticCall}},
		"staticcall only":       {TargetClass: "eoa", Selector: "*", MinDepth: &one, CallTypes: []CallType{CallTypeStaticCall}},
		"exact selector":        {TargetClass: "eoa", Selector: "0xa9059cbb", MinDepth: &one, CallTypes: []CallType{CallTypeCall}},
		"nested with upgrade":   {TargetClass: "eoa", Selector: "*", MinDepth: &one, CallTypes: []CallType{CallTypeCall}, AllowUpgrade: true},
		"transfer with upgrade": {TargetClass: "eoa", Selector: "0x", AllowUpgrade: true},
	}
	for name, rule := range invalid {
		if _, err := ValidateNativeV2(nativeV2Policy(rule), testCatalog(t)); err == nil {
			t.Fatalf("%s: eoa rule with calldata must be refused", name)
		}
	}
	// The legacy grammar has no minDepth, so the any-input shape cannot exist there.
	legacy := nativeV2Policy(nestedEOARule())
	legacy.APIVersion = APIVersion
	if _, err := Validate(legacy, testCatalog(t)); err == nil || !strings.Contains(err.Error(), "minDepth") {
		t.Fatalf("legacy source must refuse minDepth: %v", err)
	}
}

func TestNativeV2NestedCallWithDataToCodelessAccount(t *testing.T) {
	p := nativeV2Policy(FrameRule{TargetClass: "eoa", Selector: "0x"})
	p.Bindings[0].Allow = append(p.Bindings[0].Allow, nestedEOARule())
	v, err := ValidateNativeV2(p, testCatalog(t))
	if err != nil {
		t.Fatalf("plain-transfer and nested-call eoa rules must coexist: %v", err)
	}
	data := []byte{0x70, 0xa0, 0x82, 0x31, 0, 0}
	allowed := map[string]Frame{
		"nested call with data":       eoaFrame(CallTypeCall, 1, data),
		"deeper nested call":          eoaFrame(CallTypeCall, 3, data),
		"nested plain transfer":       eoaFrame(CallTypeCall, 1, nil),
		"top-level plain transfer":    eoaFrame(CallTypeCall, 0, nil),
		"nested staticcall, no input": eoaFrame(CallTypeStaticCall, 1, nil),
	}
	for name, f := range allowed {
		if d := v.Evaluate(memberCtx(), []Frame{f}); !d.Allowed {
			t.Fatalf("%s must be allowed: %+v", name, d)
		}
	}
	precompile := eoaFrame(CallTypeCall, 1, data)
	precompile.CodeKind = CodePrecompile
	delegated := eoaFrame(CallTypeCall, 1, data) // EIP-7702 designator: the account has code
	delegated.CodeKind = CodeContract
	registered := eoaFrame(CallTypeCall, 1, data) // registered address without code
	registered.CodeOrg, registered.StorageOrg = orgID, orgID
	denied := map[string]Frame{
		"top-level call with data":    eoaFrame(CallTypeCall, 0, data),
		"nested staticcall with data": eoaFrame(CallTypeStaticCall, 1, data),
		"precompile":                  precompile,
		"delegated account":           delegated,
		"registered address":          registered,
	}
	for name, f := range denied {
		if d := v.Evaluate(memberCtx(), []Frame{f}); d.Allowed {
			t.Fatalf("%s must stay denied: %+v", name, d)
		}
	}
}

// The V1 server's transaction path let a contract call an account without code
// with any calldata (internal/rbac/trace_validator.go, signed-preflight
// value recipients). The native conversion keeps that for inner CALLs only.
func TestNativeV2LegacyConverterKeepsNestedCallsWithDataToCodelessAccounts(t *testing.T) {
	cat := testCatalog(t)
	snapshot := LegacySnapshot{Groups: []LegacyGroup{{ID: groupID, Grants: []LegacyGrant{{Address: vaultAddr}}}}}
	for _, scoped := range []bool{false, true} {
		p, _, err := ImportLegacyNativeV2(snapshot, cat, NewLegacyAdmissionProfile(scoped))
		if err != nil {
			t.Fatal(err)
		}
		v, err := ValidateNativeV2(p, cat)
		if err != nil {
			t.Fatal(err)
		}
		data := []byte{0x70, 0xa0, 0x82, 0x31, 0, 0}
		if d := v.Evaluate(memberCtx(), []Frame{eoaFrame(CallTypeCall, 1, data)}); !d.Allowed {
			t.Fatalf("scoped=%v: nested call with data to a codeless account must be allowed: %+v", scoped, d)
		}
		for name, f := range map[string]Frame{
			"top-level call with data":    eoaFrame(CallTypeCall, 0, data),
			"nested staticcall with data": eoaFrame(CallTypeStaticCall, 1, data),
		} {
			if d := v.Evaluate(memberCtx(), []Frame{f}); d.Allowed {
				t.Fatalf("scoped=%v: %s must stay denied: %+v", scoped, name, d)
			}
		}
	}
}

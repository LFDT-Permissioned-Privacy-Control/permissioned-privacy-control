package policycore

import (
	"testing"

	"github.com/ethereum/go-ethereum/common"
)

// uncheckedPrograms builds one program per native version that allows only the
// top-level library call, with the library's nested calls unchecked.
func uncheckedPrograms(t *testing.T) map[string]*Validated {
	t.Helper()
	library := FrameRule{StorageAddress: libraryAddr.Hex(), Selector: "*"}
	programs := map[string]*Validated{}
	for _, version := range []string{NativeV2APIVersion, NativeV3APIVersion, NativeV4APIVersion} {
		p := nativeV2Policy(library)
		p.APIVersion = version
		var v *Validated
		var err error
		switch version {
		case NativeV2APIVersion:
			v, err = ValidateNativeV2(p, testCatalog(t))
		case NativeV3APIVersion:
			v, err = ValidateNativeV3(p, testCatalog(t), nil)
		default:
			v, err = ValidateNativeV4(p, testCatalog(t), nil)
		}
		if err != nil {
			t.Fatal(version, err)
		}
		programs[version] = v
	}
	return programs
}

func TestUncheckedNestedCallsAreBoundToTheCallingContract(t *testing.T) {
	vault := common.HexToAddress(vaultAddr)
	signer := common.HexToAddress(relayAddr)
	balanceOf := common.FromHex(selBalanceOf + "000000000000000000000000" + signer.Hex()[2:])
	upgrade := append(common.FromHex("0x3659cfe6"), common.LeftPadBytes(vault.Bytes(), 32)...)
	ctx := Context{Org: orgID, Groups: []string{groupID}}
	call := Frame{CallType: CallTypeCall, CallerAddress: libraryAddr, CodeAddress: vault, StorageAddress: vault, Depth: 1, Calldata: balanceOf, CodeKind: CodeContract, CodeOrg: orgID, StorageOrg: orgID, CallerOrg: orgID, StorageRuntimeHasCode: true}
	// A DELEGATECALL inherits its parent's caller; the library made it when it
	// runs against the library's storage.
	delegate := call
	delegate.CallType, delegate.CallerAddress, delegate.StorageAddress = CallTypeDelegateCall, signer, libraryAddr

	change := func(f Frame, edit func(*Frame)) Frame { edit(&f); return f }
	allowed := map[string]Frame{
		"call":         call,
		"staticcall":   change(call, func(f *Frame) { f.CallType = CallTypeStaticCall }),
		"callcode":     change(call, func(f *Frame) { f.CallType, f.StorageAddress = CallTypeCallCode, libraryAddr }),
		"delegatecall": delegate,
	}
	denied := map[string]Frame{
		"top level":                       change(call, func(f *Frame) { f.Depth = 0 }),
		"constructor or delegated caller": change(call, func(f *Frame) { f.CallerOrg = "" }),
		"another caller":                  change(call, func(f *Frame) { f.CallerAddress = signer }),
		"another caller's delegatecall":   change(delegate, func(f *Frame) { f.CallerAddress, f.StorageAddress = libraryAddr, vault }),
		"foreign code":                    change(call, func(f *Frame) { f.CodeOrg = "org-b" }),
		"foreign storage":                 change(call, func(f *Frame) { f.StorageOrg = "org-b" }),
		"shared code delegation":          change(delegate, func(f *Frame) { f.CodeShared = true }),
		"upgrade":                         change(call, func(f *Frame) { f.Calldata = upgrade }),
		"deployment": change(call, func(f *Frame) {
			f.CallType, f.StorageOrg, f.CodeOrg, f.CreationNamespace = CallTypeCreate, "", "", orgID
		}),
	}
	for version, checked := range uncheckedPrograms(t) {
		open := checked.WithUncheckedNestedCalls([]common.Address{libraryAddr})
		for name, f := range allowed {
			if checked.Evaluate(ctx, []Frame{f}).Allowed {
				t.Fatalf("%s %s passed without a rule while checked", version, name)
			}
			if d := open.Evaluate(ctx, []Frame{f}); !d.Allowed {
				t.Fatalf("%s %s from an unchecked contract was denied: %s", version, name, d.Reason)
			}
			if open.Evaluate(Context{Org: orgID, Groups: []string{"grp_unbound"}}, []Frame{f}).Allowed {
				t.Fatalf("%s %s passed for a principal without a bound group", version, name)
			}
		}
		for name, f := range denied {
			a, b := checked.Evaluate(ctx, []Frame{f}), open.Evaluate(ctx, []Frame{f})
			if b.Allowed {
				t.Fatalf("%s %s passed through an unchecked contract", version, name)
			}
			if a.Code != b.Code {
				t.Fatalf("%s %s denial changed from %q to %q", version, name, a.Code, b.Code)
			}
		}
	}
	// Under v4 a constructor's context has no runtime code yet.
	v4 := uncheckedPrograms(t)[NativeV4APIVersion].WithUncheckedNestedCalls([]common.Address{libraryAddr})
	if v4.Evaluate(ctx, []Frame{change(delegate, func(f *Frame) { f.StorageRuntimeHasCode = false })}).Allowed {
		t.Fatal("v4 delegatecall from a constructor context passed")
	}
}

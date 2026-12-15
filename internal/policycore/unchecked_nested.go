package policycore

import "github.com/ethereum/go-ethereum/common"

// WithUncheckedNestedCalls returns a copy of the program in which calls made by
// the listed contracts to contracts of the same organization need no rule of
// their own, as in V1. The listed addresses must be this organization's
// registered contracts. The source document is unchanged.
//
// A frame is made by contract C when C's storage is the executing context of
// its parent frame: the immediate caller for CALL, STATICCALL and CALLCODE, and
// the inherited storage account for DELEGATECALL (whose caller is inherited
// from the parent). For CALL, STATICCALL and CALLCODE, C must also hold its own
// deployed code in this organization (Frame.CallerOrg), so a constructor or a
// delegated EOA running at C's address is not trusted; a DELEGATECALL needs C's
// runtime code where the program checks it. The top-level frame, deployments,
// upgrade operations, shared code under delegation and every target outside
// the organization still need an explicit rule.
func (v *Validated) WithUncheckedNestedCalls(callers []common.Address) *Validated {
	if v == nil || len(callers) == 0 {
		return v
	}
	copy := *v
	copy.unchecked = make(map[common.Address]struct{}, len(callers))
	for _, caller := range callers {
		copy.unchecked[caller] = struct{}{}
	}
	return &copy
}

// uncheckedNestedCall reports whether a frame no rule matched is permitted
// because an unchecked contract made it. It never changes a denial's reason.
func (v *Validated) uncheckedNestedCall(ctx Context, f Frame) bool {
	if len(v.unchecked) == 0 || f.Depth == 0 {
		return false
	}
	parent := f.CallerAddress
	switch f.CallType {
	case CallTypeCall, CallTypeStaticCall, CallTypeCallCode:
		if f.CallerOrg != ctx.Org {
			return false
		}
	case CallTypeDelegateCall:
		parent = f.StorageAddress
	default:
		return false
	}
	if _, ok := v.unchecked[parent]; !ok {
		return false
	}
	if f.CodeShared && (f.CallType == CallTypeDelegateCall || f.CallType == CallTypeCallCode) {
		return false
	}
	bound := false
	for _, group := range ctx.Groups {
		if _, ok := v.byGroup[group]; ok {
			bound = true
			break
		}
	}
	if !bound {
		return false
	}
	// Reuse the org target class with no upgrade authority, so ownership and
	// upgrade checks are exactly those of an explicit org rule.
	key := frameKey{targetClass: "org", selectorMode: selectorAny}
	rule := &compiledRule{selectorMode: selectorAny}
	if v.policy.APIVersion == NativeV4APIVersion {
		if !key.matchesTargetV4(ctx.Org, f) {
			return false
		}
		_, err := rule.checkAuthorityV4(ctx, f, 0, 0, key)
		return err == nil
	}
	if !key.matchesTarget(ctx.Org, f) {
		return false
	}
	_, err := rule.checkAuthority(ctx, f, 0, key)
	return err == nil
}

package policybundle

import (
	"maps"
	"reflect"
	"slices"
)

// AllowsReadGrantReload compares two fully validated serving snapshots. All
// policy except grants on existing registered contracts must remain equivalent.
func AllowsReadGrantReload(active, next *CatalogSnapshot) bool {
	if active == nil || next == nil || active.metadata.Profile != RuntimeCreationObservedProfileID ||
		!slices.Equal(active.organizations, next.organizations) || !reflect.DeepEqual(active.requirements, next.requirements) ||
		active.historyConsumer != next.historyConsumer || active.disclosureConsumer != next.disclosureConsumer {
		return false
	}
	if !reflect.DeepEqual(nonRegistryMetadata(active), nonRegistryMetadata(next)) {
		return false
	}
	runtime, ok := active.Runtime()
	if !ok || runtime.RawSubmissionMode() != RawSubmissionOPSPreflight {
		// The guarded approval worker has its own delivery lifetime.
		return false
	}
	for _, org := range active.organizations {
		oldContracts, newContracts := active.contracts[org.ID], next.contracts[org.ID]
		if len(oldContracts) != len(newContracts) {
			return false
		}
		for address, old := range oldContracts {
			candidate, found := newContracts[address]
			if !found || !sameContractWithoutGrants(old, candidate, runtime.IntraOrgGrantTracing()) {
				return false
			}
		}
	}
	return true
}

func nonRegistryMetadata(s *CatalogSnapshot) BundleMetadata {
	m := s.Metadata()
	m.ManifestDigest = ""
	m.SourceRevision = ""
	m.Documents = slices.DeleteFunc(m.Documents, func(d DocumentIdentity) bool { return d.Kind == ContractRegistry })
	return m
}

func sameContractWithoutGrants(active, next Contract, tracing bool) bool {
	if tracing && !maps.Equal(readGrantGroups(active.ReadGrants), readGrantGroups(next.ReadGrants)) {
		return false
	}
	active.ReadGrants, next.ReadGrants = nil, nil
	return reflect.DeepEqual(active, next)
}

func readGrantGroups(grants []ReadGrant) map[string]struct{} {
	groups := make(map[string]struct{}, len(grants))
	for _, grant := range grants {
		groups[grant.GroupID] = struct{}{}
	}
	return groups
}

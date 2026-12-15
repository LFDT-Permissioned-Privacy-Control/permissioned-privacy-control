package runtimepolicy_test

import (
	"slices"
	"strings"
	"testing"
	"time"

	"privacy-proxy/internal/identity"
	"privacy-proxy/internal/identitytest"
	"privacy-proxy/internal/policybundle"
)

// explorerAccess re-signs the fixture Core token for the Explorer audience.
func explorerAccess(t *testing.T, snapshot *policybundle.CatalogSnapshot, facts ...string) string {
	t.Helper()
	compact, e := identitytest.WithAudience(access(t, snapshot, facts...), identity.ExplorerAudience("core"), "k1", key())
	if e != nil {
		t.Fatal(e)
	}
	return compact
}

func TestBuildRejectsExplorerTokenUnlessCallerOptsIn(t *testing.T) {
	snapshot := newFixture().load(t)
	factory := makeFactory(t, snapshot, func() time.Time { return time.Unix(now, 0) })
	explorer := explorerAccess(t, snapshot, "Reader")
	if v, e := factory.Build(explorer); e == nil || v != nil {
		t.Fatal("default Build accepted an Explorer read token")
	}
	v, e := factory.BuildAllowingExplorer(explorer)
	if e != nil || !v.ExplorerRead() {
		t.Fatal("opted-in Build rejected an Explorer read token", e)
	}
	core, e := factory.Build(access(t, snapshot, "Reader"))
	if e != nil || core.ExplorerRead() {
		t.Fatal("Core token rejected or marked Explorer", e)
	}
	o, _ := v.Org(orgA)
	c, _ := core.Org(orgA)
	if v.ActorID() != core.ActorID() || !v.ExpiresAt().Equal(core.ExpiresAt()) || !slices.Equal(o.Groups(), c.Groups()) || !slices.Equal(v.OrgIDs(), core.OrgIDs()) {
		t.Fatal("Explorer token changed actor, expiry or groups")
	}
	parts := strings.Split(explorer, ".")
	if _, e = factory.BuildAllowingExplorer(parts[0] + "." + parts[1] + "." + strings.Repeat("A", len(parts[2]))); e == nil {
		t.Fatal("forged Explorer token accepted")
	}
}

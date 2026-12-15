package identity

import (
	"slices"
	"sort"
	"time"
)

type RequestPrincipal struct {
	actor    string
	kind     Kind
	expires  time.Time
	facts    []Fact
	profile  string
	explorer bool
	catalog  *Catalog
}

func (p *RequestPrincipal) ActorID() string      { return p.actor }
func (p *RequestPrincipal) Kind() Kind           { return p.kind }
func (p *RequestPrincipal) ExpiresAt() time.Time { return p.expires }
func (p *RequestPrincipal) Facts() []Fact        { return slices.Clone(p.facts) }

// ExplorerRead reports that the token was issued for the Explorer's read-only
// audience rather than the Core audience.
func (p *RequestPrincipal) ExplorerRead() bool { return p != nil && p.explorer }

// SourceProfile returns the immutable profile used to verify this token.
func (p *RequestPrincipal) SourceProfile() (id, digest string) {
	if p == nil || p.catalog == nil {
		return "", ""
	}
	digest, ok := p.catalog.ProfileDigest(p.profile)
	if !ok {
		return "", ""
	}
	return p.profile, digest
}
func (p *RequestPrincipal) Groups(org string) []string {
	set := map[string]bool{}
	groups := []string{}
	for _, fact := range p.facts {
		for _, group := range p.catalog.mappings[mappingKey{p.profile, org, p.kind, fact}] {
			if !set[group] {
				set[group] = true
				groups = append(groups, group)
			}
		}
	}
	sort.Strings(groups)
	return groups
}

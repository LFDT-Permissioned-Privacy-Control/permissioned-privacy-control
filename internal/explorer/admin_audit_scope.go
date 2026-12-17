package explorer

import (
	"context"
	"log/slog"
	"sync"

	"privacy-proxy/internal/explorerprivacy"
)

// AdminScopeResolver resolves which of a batch of addresses fall inside what
// a viewer administers. The redactors use it for an admin viewer only, and
// only for addresses the request has not resolved yet (AdminScopeCache):
//
//   - ResolveAdministeredContracts: the registered contracts among the
//     addresses, mapped to whether the viewer administers them — the admin set
//     of the JSON-RPC layer (tier 2 org admin of the owning organization, or a
//     tier 3 admin claim through a group of that organization holding a grant
//     on it). The admin exemptions of the G10 drop and the event-access strip
//     apply only to rows of such contracts (REDACTION_SPEC G10, RD-1715).
//   - ResolveAdminAuditScope: those contracts plus the member addresses, for
//     the ORG_ADMIN_VIEW_USER_TXS audit view (§3.8, RD-1711).
//
// Implementations must fail closed: on an error the caller treats every row
// as not administered (the non-admin behaviour) and outside the audit view.
type AdminScopeResolver interface {
	ResolveAdministeredContracts(ctx context.Context, viewerDID string, addresses []string) (map[string]bool, error)
	ResolveAdminAuditScope(ctx context.Context, viewerDID string, addresses []string) (AdminAuditScope, error)
}

// AdminAuditScope, AdminScopeCache: see explorerprivacy. The engine resolves
// the scope; the renderers there apply it to each row.
type AdminAuditScope = explorerprivacy.AdminAuditScope
type AdminScopeCache = explorerprivacy.AdminScopeCache

// NewAdminScopeCache returns an empty per-request scope cache.
func NewAdminScopeCache() *AdminScopeCache { return explorerprivacy.NewAdminScopeCache() }

// adminAuditScope resolves the viewer's audit scope over the addresses set
// returns, through cache (a fresh one when nil). nil — the audit view withheld
// — without a resolver or viewer, for a cache of another viewer, or after a
// failed lookup.
func (r *RedactionEngine) adminAuditScope(ctx context.Context, viewerDID string, set func() map[string]bool, cache *AdminScopeCache) *AdminAuditScope {
	if r.adminScopeResolver == nil || viewerDID == "" {
		return nil
	}
	if cache == nil {
		cache = NewAdminScopeCache()
	}
	return cache.AuditScope(viewerDID, set, func(missing []string) (AdminAuditScope, error) {
		got, err := r.adminScopeResolver.ResolveAdminAuditScope(ctx, viewerDID, missing)
		if err != nil {
			slog.WarnContext(ctx, "explorer: admin scope lookup failed; admin exemptions and audit view withheld for this request", "error", err)
		}
		return got, err
	})
}

// administeredContracts resolves which of the addresses set returns are
// contracts the viewer administers, through cache (a fresh one when nil). nil
// — no admin exemption — without a resolver or viewer, for a cache of another
// viewer, or after a failed lookup.
func (r *RedactionEngine) administeredContracts(ctx context.Context, viewerDID string, set func() map[string]bool, cache *AdminScopeCache) map[string]bool {
	if r.adminScopeResolver == nil || viewerDID == "" {
		return nil
	}
	if cache == nil {
		cache = NewAdminScopeCache()
	}
	return cache.AdministeredContracts(viewerDID, set, func(missing []string) (map[string]bool, error) {
		got, err := r.adminScopeResolver.ResolveAdministeredContracts(ctx, viewerDID, missing)
		if err != nil {
			slog.WarnContext(ctx, "explorer: admin scope lookup failed; admin exemptions and audit view withheld for this request", "error", err)
		}
		return got, err
	})
}

// lazyAdminAuditScope defers adminAuditScope until a row first needs an audit
// decision, so a page where no row does resolves nothing.
func (r *RedactionEngine) lazyAdminAuditScope(ctx context.Context, viewerDID string, set func() map[string]bool, cache *AdminScopeCache) func() *AdminAuditScope {
	return sync.OnceValue(func() *AdminAuditScope {
		return r.adminAuditScope(ctx, viewerDID, set, cache)
	})
}

// lazyAdministeredContracts defers administeredContracts until a row first
// needs an admin-exemption decision.
func (r *RedactionEngine) lazyAdministeredContracts(ctx context.Context, viewerDID string, set func() map[string]bool, cache *AdminScopeCache) func() map[string]bool {
	return sync.OnceValue(func() map[string]bool {
		return r.administeredContracts(ctx, viewerDID, set, cache)
	})
}

// SetAdminScopeResolver wires the admin scope resolver (RD-1711, RD-1715).
// Without it an admin gets no admin exemption and the audit view keeps and
// reveals nothing: every row gets the non-admin, flag-off treatment.
// Production server startup wires it.
func (r *RedactionEngine) SetAdminScopeResolver(resolver AdminScopeResolver) {
	r.adminScopeResolver = resolver
}

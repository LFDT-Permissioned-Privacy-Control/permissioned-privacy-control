package explorer

import (
	"context"
	"log/slog"
	"strings"
	"sync"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/crypto"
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

// AdminAuditScope is the viewer's audit scope over a batch of addresses. Keys
// are lowercase addresses; an address in neither map is neutral (an
// unregistered contract, an unlinked EOA, or another user's address).
type AdminAuditScope struct {
	// Contracts holds every registered contract among the addresses, mapped to
	// whether the viewer administers it: org admin of its owning organization,
	// or an admin claim through a group of that organization holding a grant on
	// it.
	Contracts map[string]bool
	// Members holds the addresses linked (not revoked) to a member of an
	// organization the viewer is an org admin of. A user of several
	// organizations is a member of each; the default landing group and system
	// groups are not memberships.
	Members map[string]bool
}

// anchored reports whether any of addrs is a registered contract, and whether
// every registered one among them is administered by the viewer.
func (s *AdminAuditScope) anchored(addrs ...string) (anchored, administered bool) {
	administered = true
	for _, a := range addrs {
		if a == "" {
			continue
		}
		if adm, ok := s.Contracts[strings.ToLower(a)]; ok {
			anchored = true
			administered = administered && adm
		}
	}
	return anchored, anchored && administered
}

// partiesInScope reports whether a row with no deciding contract belongs to
// the viewer's organizations: at least one party is the viewer's own (a
// member's address or an administered contract) and no party is a contract
// of another organization. Other users' addresses are neutral: rejecting them
// would reveal, by the missing row, that the counterparty is outside the
// viewer's organizations.
func (s *AdminAuditScope) partiesInScope(addrs ...string) bool {
	own := false
	for _, a := range addrs {
		if a == "" {
			continue
		}
		a = strings.ToLower(a)
		if adm, ok := s.Contracts[a]; ok {
			if !adm {
				return false
			}
			own = true
			continue
		}
		if s.Members[a] {
			own = true
		}
	}
	return own
}

// coversTransaction reports whether a transaction belongs to an organization
// the viewer administers. When it calls or creates a registered contract,
// that contract decides; otherwise its parties do (partiesInScope). A
// deployment whose created contract cannot be determined is out of scope.
func (s *AdminAuditScope) coversTransaction(tx *Transaction) bool {
	if s == nil || tx == nil {
		return false
	}
	to := ""
	if tx.HasRecipient() {
		to = *tx.To
	}
	anchors := []string{to, tx.From}
	if tx.IsContractCreation() {
		created := createdContract(tx)
		if created == "" {
			return false
		}
		anchors = append(anchors, created)
	}
	if anchored, administered := s.anchored(anchors...); anchored {
		return administered
	}
	return s.partiesInScope(tx.From, to)
}

// coversTransfer reports whether a token transfer belongs to an organization
// the viewer administers: a registered token decides (the row renders that
// token's Transfer event); for an unregistered token the parties do.
func (s *AdminAuditScope) coversTransfer(t *TokenTransfer) bool {
	if s == nil || t == nil {
		return false
	}
	if anchored, administered := s.anchored(t.TokenAddress); anchored {
		return administered
	}
	return s.partiesInScope(t.From, t.To)
}

// coversInternal reports whether an internal call belongs to an organization
// the viewer administers: its parent transaction is in scope and every
// registered contract the call touches is administered. An unknown parent is
// out of scope.
func (s *AdminAuditScope) coversInternal(t *InternalTransaction, parent *Transaction) bool {
	if s == nil || t == nil || !s.coversTransaction(parent) {
		return false
	}
	to := ""
	if t.To != nil {
		to = *t.To
	}
	anchored, administered := s.anchored(t.From, to)
	return !anchored || administered
}

// createdContract is the contract a top-level deployment created: the
// recorded address, else the CREATE address of (from, nonce) — the SQL
// explorer store records no contract address. "" when neither is known.
func createdContract(tx *Transaction) string {
	if tx.ContractAddress != nil && *tx.ContractAddress != "" {
		return strings.ToLower(*tx.ContractAddress)
	}
	if tx.Nonce != nil && common.IsHexAddress(tx.From) {
		return strings.ToLower(crypto.CreateAddress(common.HexToAddress(tx.From), *tx.Nonce).Hex())
	}
	return ""
}

// transactionScopeAddresses adds the addresses transactionScope reads.
func transactionScopeAddresses(set map[string]bool, tx *Transaction) {
	if tx == nil {
		return
	}
	addScopeAddress(set, tx.From)
	if tx.HasRecipient() {
		addScopeAddress(set, *tx.To)
	}
	if tx.IsContractCreation() {
		addScopeAddress(set, createdContract(tx))
	}
}

func addScopeAddress(set map[string]bool, a string) {
	if a != "" {
		set[strings.ToLower(a)] = true
	}
}

// AdminScopeCache carries what an admin viewer's scope lookups resolved for
// one request across its redaction passes (list handlers that count across
// pages redact many pages per request), so each address is resolved at most
// once per request and kind. Created by the server for admin viewers; safe to
// share between the copies of RedactOpts. A failed lookup withholds the admin
// exemptions and the audit view for the rest of the request.
type AdminScopeCache struct {
	mu            sync.Mutex
	viewerDID     string
	failed        bool
	scope         AdminAuditScope
	seenContracts map[string]bool // addresses whose contract status is resolved
	seenMembers   map[string]bool // addresses whose member status is resolved
}

// NewAdminScopeCache returns an empty per-request scope cache.
func NewAdminScopeCache() *AdminScopeCache {
	return &AdminScopeCache{}
}

// usableLocked reports whether the cache may be used for viewerDID: not
// failed and not started for another viewer. The caller holds c.mu.
func (c *AdminScopeCache) usableLocked(viewerDID string) bool {
	if c.viewerDID == "" {
		c.viewerDID = viewerDID
	}
	if c.failed || c.viewerDID != viewerDID {
		return false
	}
	if c.seenContracts == nil {
		c.seenContracts = map[string]bool{}
		c.seenMembers = map[string]bool{}
		c.scope = AdminAuditScope{Contracts: map[string]bool{}, Members: map[string]bool{}}
	}
	return true
}

func (c *AdminScopeCache) mergeContracts(got map[string]bool, asked []string) {
	for a, v := range got {
		c.scope.Contracts[strings.ToLower(a)] = v
	}
	for _, a := range asked {
		c.seenContracts[a] = true
	}
}

// adminAuditScope resolves the audit scope over the addresses set returns,
// reusing and extending the request's cache. It returns nil — every row out of
// scope, the flag-off behaviour — when no resolver is wired, the request's
// cache belongs to another viewer, or a lookup failed; set is not called then.
func (r *RedactionEngine) adminAuditScope(ctx context.Context, viewerDID string, set func() map[string]bool, cache *AdminScopeCache) *AdminAuditScope {
	if r.adminScopeResolver == nil || viewerDID == "" {
		return nil
	}
	if cache == nil {
		cache = NewAdminScopeCache()
	}
	cache.mu.Lock()
	defer cache.mu.Unlock()
	if !cache.usableLocked(viewerDID) {
		return nil
	}
	addrs := set()
	var missing []string
	for a := range addrs {
		if !cache.seenMembers[a] || !cache.seenContracts[a] {
			missing = append(missing, a)
		}
	}
	if len(missing) > 0 {
		got, err := r.adminScopeResolver.ResolveAdminAuditScope(ctx, viewerDID, missing)
		if err != nil {
			cache.failed = true
			slog.WarnContext(ctx, "explorer: admin scope lookup failed; admin exemptions and audit view withheld for this request", "error", err)
			return nil
		}
		cache.mergeContracts(got.Contracts, missing)
		for a, v := range got.Members {
			if v {
				cache.scope.Members[strings.ToLower(a)] = true
			}
		}
		for _, a := range missing {
			cache.seenMembers[a] = true
		}
	}
	scope := AdminAuditScope{Contracts: make(map[string]bool, len(addrs)), Members: make(map[string]bool, len(addrs))}
	for a := range addrs {
		if v, ok := cache.scope.Contracts[a]; ok {
			scope.Contracts[a] = v
		}
		if cache.scope.Members[a] {
			scope.Members[a] = true
		}
	}
	return &scope
}

// administeredContracts resolves which addresses set returns are contracts
// the viewer administers (true entries only), reusing and extending the
// request's cache. It returns nil — nothing administered, the non-admin
// behaviour — when no resolver is wired, the cache belongs to another viewer,
// or a lookup failed; set is not called then.
func (r *RedactionEngine) administeredContracts(ctx context.Context, viewerDID string, set func() map[string]bool, cache *AdminScopeCache) map[string]bool {
	if r.adminScopeResolver == nil || viewerDID == "" {
		return nil
	}
	if cache == nil {
		cache = NewAdminScopeCache()
	}
	cache.mu.Lock()
	defer cache.mu.Unlock()
	if !cache.usableLocked(viewerDID) {
		return nil
	}
	addrs := set()
	var missing []string
	for a := range addrs {
		if !cache.seenContracts[a] {
			missing = append(missing, a)
		}
	}
	if len(missing) > 0 {
		got, err := r.adminScopeResolver.ResolveAdministeredContracts(ctx, viewerDID, missing)
		if err != nil {
			cache.failed = true
			slog.WarnContext(ctx, "explorer: admin scope lookup failed; admin exemptions and audit view withheld for this request", "error", err)
			return nil
		}
		cache.mergeContracts(got, missing)
	}
	out := make(map[string]bool, len(addrs))
	for a := range addrs {
		if cache.scope.Contracts[a] {
			out[a] = true
		}
	}
	return out
}

// lazyAdminAuditScope defers adminAuditScope until a row first needs an audit
// decision, so a pass in which no row reaches one issues no lookup.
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

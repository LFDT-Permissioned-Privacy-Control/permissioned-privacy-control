package explorer

import (
	"context"
	"log/slog"
	"strings"
	"sync"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/crypto"
)

// AdminAuditScopeResolver resolves which of a batch of addresses fall inside
// the organizations a viewer administers, for the ORG_ADMIN_VIEW_USER_TXS
// audit view (REDACTION_SPEC §3.8, RD-1711). The redactors call it only while
// the audit view is on, and only for addresses the request has not resolved
// yet (AdminAuditScopeCache).
//
// Implementations must fail closed: an error makes the caller treat every row
// as outside the scope (the flag-off behaviour).
type AdminAuditScopeResolver interface {
	ResolveAdminAuditScope(ctx context.Context, viewerDID string, addresses []string) (AdminAuditScope, error)
}

// AdminAuditScope is the viewer's audit scope over a batch of addresses. Keys
// are lowercase addresses; an address in neither map is neutral (an
// unregistered contract or an unlinked EOA).
type AdminAuditScope struct {
	// Contracts holds every registered contract among the addresses, mapped to
	// whether the viewer administers it: org admin of its owning organization,
	// or an admin claim through a group of that organization holding a grant on
	// it.
	Contracts map[string]bool
	// Linked holds every address linked (not revoked) to a user, mapped to
	// whether it belongs to the viewer's organizations: every user it is linked
	// to is a member of an organization the viewer is an org admin of, and of no
	// other organization. The default landing group and system groups do not
	// count as memberships.
	Linked map[string]bool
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
// the viewer's organizations: no party is another organization's (a contract
// the viewer does not administer, or an address of someone outside the
// viewer's organizations), and at least one party is the viewer's
// organizations' own (an administered contract or a member's address).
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
		if member, ok := s.Linked[a]; ok {
			if !member {
				return false
			}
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
	inScope, _ := s.transactionScope(tx)
	return inScope
}

// transactionScope is coversTransaction plus whether a contract decided it.
func (s *AdminAuditScope) transactionScope(tx *Transaction) (inScope, contractAnchored bool) {
	if s == nil || tx == nil {
		return false, false
	}
	to := ""
	if tx.HasRecipient() {
		to = *tx.To
	}
	anchors := []string{to, tx.From}
	if tx.IsContractCreation() {
		created := createdContract(tx)
		if created == "" {
			return false, false
		}
		anchors = append(anchors, created)
	}
	if anchored, administered := s.anchored(anchors...); anchored {
		return administered, true
	}
	return s.partiesInScope(tx.From, to), false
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
// the viewer administers: its parent transaction is in scope, every
// registered contract the call touches is administered, and no party of the
// call is another organization's address — unless a contract decided the
// parent and the call itself moves value in or out of an administered
// contract (that contract's own ledger). An unknown parent is out of scope.
func (s *AdminAuditScope) coversInternal(t *InternalTransaction, parent *Transaction) bool {
	if s == nil || t == nil {
		return false
	}
	parentInScope, contractAnchored := s.transactionScope(parent)
	if !parentInScope {
		return false
	}
	to := ""
	if t.To != nil {
		to = *t.To
	}
	anchored, administered := s.anchored(t.From, to)
	if anchored && !administered {
		return false
	}
	if !contractAnchored || !anchored {
		for _, a := range []string{t.From, to} {
			if member, ok := s.Linked[strings.ToLower(a)]; ok && !member {
				return false
			}
		}
	}
	return true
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

// AdminAuditScopeCache carries the audit scope resolved for one request across
// its redaction passes (list handlers that count across pages redact many
// pages per request), so each address is resolved at most once per request.
// Created by the server only while the audit view is in effect; safe to share
// between the copies of RedactOpts. A failed lookup withholds the audit view
// for the rest of the request.
type AdminAuditScopeCache struct {
	mu        sync.Mutex
	viewerDID string
	failed    bool
	scope     AdminAuditScope
	seen      map[string]bool // addresses already resolved
}

// NewAdminAuditScopeCache returns an empty per-request scope cache.
func NewAdminAuditScopeCache() *AdminAuditScopeCache {
	return &AdminAuditScopeCache{}
}

// adminAuditScope resolves the audit scope over the addresses set returns,
// reusing and extending the request's cache. It returns nil — every row out of
// scope, the flag-off behaviour — when no resolver is wired, the request's
// cache belongs to another viewer, or a lookup failed; set is not called then.
func (r *RedactionEngine) adminAuditScope(ctx context.Context, viewerDID string, set func() map[string]bool, cache *AdminAuditScopeCache) *AdminAuditScope {
	if r.adminAuditScopeResolver == nil || viewerDID == "" {
		return nil
	}
	if cache == nil {
		cache = NewAdminAuditScopeCache()
	}
	cache.mu.Lock()
	defer cache.mu.Unlock()
	if cache.viewerDID == "" {
		cache.viewerDID = viewerDID
	}
	if cache.failed || cache.viewerDID != viewerDID {
		return nil
	}
	if cache.seen == nil {
		cache.seen = map[string]bool{}
		cache.scope = AdminAuditScope{Contracts: map[string]bool{}, Linked: map[string]bool{}}
	}
	addrs := set()
	var missing []string
	for a := range addrs {
		if !cache.seen[a] {
			missing = append(missing, a)
		}
	}
	if len(missing) > 0 {
		got, err := r.adminAuditScopeResolver.ResolveAdminAuditScope(ctx, viewerDID, missing)
		if err != nil {
			cache.failed = true
			slog.WarnContext(ctx, "explorer: admin audit scope lookup failed; audit view withheld for this request", "error", err)
			return nil
		}
		for a, v := range got.Contracts {
			cache.scope.Contracts[strings.ToLower(a)] = v
		}
		for a, v := range got.Linked {
			cache.scope.Linked[strings.ToLower(a)] = v
		}
		for _, a := range missing {
			cache.seen[a] = true
		}
	}
	scope := AdminAuditScope{Contracts: make(map[string]bool, len(addrs)), Linked: make(map[string]bool, len(addrs))}
	for a := range addrs {
		if v, ok := cache.scope.Contracts[a]; ok {
			scope.Contracts[a] = v
		}
		if v, ok := cache.scope.Linked[a]; ok {
			scope.Linked[a] = v
		}
	}
	return &scope
}

// lazyAdminAuditScope defers adminAuditScope until a row first needs an audit
// decision, so a pass in which no row reaches one issues no lookup.
func (r *RedactionEngine) lazyAdminAuditScope(ctx context.Context, viewerDID string, set func() map[string]bool, cache *AdminAuditScopeCache) func() *AdminAuditScope {
	return sync.OnceValue(func() *AdminAuditScope {
		return r.adminAuditScope(ctx, viewerDID, set, cache)
	})
}

// SetAdminAuditScopeResolver wires the ORG_ADMIN_VIEW_USER_TXS scope resolver
// (RD-1711). Without it the audit view keeps and reveals nothing: every row
// gets the flag-off treatment. Production server startup wires it.
func (r *RedactionEngine) SetAdminAuditScopeResolver(resolver AdminAuditScopeResolver) {
	r.adminAuditScopeResolver = resolver
}

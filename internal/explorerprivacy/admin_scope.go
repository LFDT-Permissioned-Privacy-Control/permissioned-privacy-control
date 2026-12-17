package explorerprivacy

import (
	"strings"
	"sync"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/crypto"
)

// Admin scope (RD-1711, RD-1715). An admin viewer's exemptions apply only to
// what the viewer administers; the caller resolves that scope before rendering
// and passes it in through the row inputs. Nothing here performs I/O: the
// cache only remembers what the caller's lookups returned within one request.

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

// CoversTransaction reports whether a transaction belongs to an organization
// the viewer administers. When it calls or creates a registered contract,
// that contract decides; otherwise its parties do (partiesInScope). A
// deployment whose created contract cannot be determined is out of scope.
func (s *AdminAuditScope) CoversTransaction(tx *Transaction) bool {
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

// CoversTransfer reports whether a token transfer belongs to an organization
// the viewer administers: a registered token decides (the row renders that
// token's Transfer event); for an unregistered token the parties do.
func (s *AdminAuditScope) CoversTransfer(t *TokenTransfer) bool {
	if s == nil || t == nil {
		return false
	}
	if anchored, administered := s.anchored(t.TokenAddress); anchored {
		return administered
	}
	return s.partiesInScope(t.From, t.To)
}

// CoversInternal reports whether an internal call belongs to an organization
// the viewer administers: its parent transaction is in scope and every
// registered contract the call touches is administered. An unknown parent is
// out of scope.
func (s *AdminAuditScope) CoversInternal(t *InternalTransaction, parent *Transaction) bool {
	if s == nil || t == nil || !s.CoversTransaction(parent) {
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

// TransactionScopeAddresses adds the addresses CoversTransaction reads.
func TransactionScopeAddresses(set map[string]bool, tx *Transaction) {
	if tx == nil {
		return
	}
	AddScopeAddress(set, tx.From)
	if tx.HasRecipient() {
		AddScopeAddress(set, *tx.To)
	}
	if tx.IsContractCreation() {
		AddScopeAddress(set, createdContract(tx))
	}
}

// AddScopeAddress adds a non-empty address to set, lowercased.
func AddScopeAddress(set map[string]bool, a string) {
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

// AuditScope returns the viewer's audit scope over the addresses set returns
// (lowercase), collected only once the cache is usable, asking
// resolve only for addresses this request has not resolved yet. nil when the
// cache belongs to another viewer or a lookup failed: the audit view is then
// withheld (fail closed).
func (c *AdminScopeCache) AuditScope(viewerDID string, set func() map[string]bool, resolve func(missing []string) (AdminAuditScope, error)) *AdminAuditScope {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.usableLocked(viewerDID) {
		return nil
	}
	addrs := set()
	var missing []string
	for a := range addrs {
		if !c.seenMembers[a] || !c.seenContracts[a] {
			missing = append(missing, a)
		}
	}
	if len(missing) > 0 {
		got, err := resolve(missing)
		if err != nil {
			c.failed = true
			return nil
		}
		c.mergeContracts(got.Contracts, missing)
		for a, v := range got.Members {
			if v {
				c.scope.Members[strings.ToLower(a)] = true
			}
		}
		for _, a := range missing {
			c.seenMembers[a] = true
		}
	}
	scope := AdminAuditScope{Contracts: make(map[string]bool, len(addrs)), Members: make(map[string]bool, len(addrs))}
	for a := range addrs {
		if v, ok := c.scope.Contracts[a]; ok {
			scope.Contracts[a] = v
		}
		if c.scope.Members[a] {
			scope.Members[a] = true
		}
	}
	return &scope
}

// AdministeredContracts returns the contracts among the addresses set returns
// (lowercase, collected only once the cache is usable) the viewer administers,
// asking resolve only for addresses this request has not
// resolved yet. nil when the cache belongs to another viewer or a lookup
// failed: no row is then treated as administered (fail closed).
func (c *AdminScopeCache) AdministeredContracts(viewerDID string, set func() map[string]bool, resolve func(missing []string) (map[string]bool, error)) map[string]bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.usableLocked(viewerDID) {
		return nil
	}
	addrs := set()
	var missing []string
	for a := range addrs {
		if !c.seenContracts[a] {
			missing = append(missing, a)
		}
	}
	if len(missing) > 0 {
		got, err := resolve(missing)
		if err != nil {
			c.failed = true
			return nil
		}
		c.mergeContracts(got, missing)
	}
	out := make(map[string]bool, len(addrs))
	for a := range addrs {
		if c.scope.Contracts[a] {
			out[a] = true
		}
	}
	return out
}

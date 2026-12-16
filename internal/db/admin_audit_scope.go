package db

import (
	"context"
	"fmt"
	"strings"

	"privacy-proxy/internal/explorer"
	"privacy-proxy/internal/rbac"
	"privacy-proxy/internal/viewscope"
)

var _ explorer.AdminScopeResolver = (*DB)(nil)

// ResolveAdminAuditScope resolves the ORG_ADMIN_VIEW_USER_TXS audit scope of a
// viewer over a batch of addresses (REDACTION_SPEC §3.8, RD-1711). Only
// current memberships count (expires_at unset or in the future):
//
//   - Administered organizations: those where the viewer is a member of an
//     is_org_admin group (tier 2), system organizations excluded. A multi-org
//     admin gets the union.
//   - Contracts: every registered contract among the addresses, administered
//     when its owning organization is administered, or when the viewer is a
//     member of a group of that same organization whose claims include admin
//     and which holds a grant on it (tier 3, per contract — the admin set the
//     JSON-RPC layer uses for the event-rule bypass).
//   - Members: the addresses among them linked (not revoked) to a user with a
//     membership in an administered organization. A user of several
//     organizations is a member of each. The default landing group and system
//     groups are not memberships here. Tier 3 adds no members.
//
// Under an organization view scope (RD-1308) only that organization counts;
// an empty scope administers nothing. Three queries, none per address.
func (d *DB) ResolveAdminAuditScope(ctx context.Context, viewerDID string, addresses []string) (explorer.AdminAuditScope, error) {
	scope := explorer.AdminAuditScope{Contracts: map[string]bool{}, Members: map[string]bool{}}
	addrs := normalizeScopeAddresses(addresses)
	if viewerDID == "" || len(addrs) == 0 {
		return scope, nil
	}
	adminOrgs, allowed, err := d.administeredOrgs(ctx, viewerDID)
	if err != nil {
		return scope, err
	}
	if err := d.administeredContracts(ctx, scope.Contracts, viewerDID, addrs, adminOrgs, allowed); err != nil {
		return scope, err
	}
	if len(adminOrgs) == 0 {
		return scope, nil
	}
	// A member address is linked to at least one member of an administered
	// organization; an address linked to several users (migration 027)
	// qualifies through any of them.
	members, err := queryStrings(ctx, d, `
		SELECT DISTINCT LOWER(l.eth_address)
		FROM eth_address_links l
		JOIN users u ON u.external_id = l.did
		JOIN user_memberships m ON m.user_id = u.id
		JOIN groups g ON g.id = m.group_id
		WHERE LOWER(l.eth_address) = ANY($1::text[])
		  AND l.revoked = false
		  AND g.org_id::text = ANY($2::text[])
		  AND g.id::text <> $3
		  AND g.is_system = false
		  AND (m.expires_at IS NULL OR m.expires_at > NOW())`, addrs, adminOrgs, rbac.DefaultGroupID)
	if err != nil {
		return scope, fmt.Errorf("admin audit scope: members: %w", err)
	}
	for _, a := range members {
		scope.Members[a] = true
	}
	return scope, nil
}

// ResolveAdministeredContracts returns the registered contracts among the
// addresses, mapped to whether the viewer administers them — the
// Contracts part of ResolveAdminAuditScope, without the member lookup. Used
// for the explorer admin exemptions (RD-1715). Two queries, none per address.
func (d *DB) ResolveAdministeredContracts(ctx context.Context, viewerDID string, addresses []string) (map[string]bool, error) {
	out := map[string]bool{}
	addrs := normalizeScopeAddresses(addresses)
	if viewerDID == "" || len(addrs) == 0 {
		return out, nil
	}
	adminOrgs, allowed, err := d.administeredOrgs(ctx, viewerDID)
	if err != nil {
		return out, err
	}
	return out, d.administeredContracts(ctx, out, viewerDID, addrs, adminOrgs, allowed)
}

func normalizeScopeAddresses(addresses []string) []string {
	seen := make(map[string]bool, len(addresses))
	addrs := make([]string, 0, len(addresses))
	for _, a := range addresses {
		a = strings.ToLower(a)
		if a != "" && !seen[a] {
			seen[a] = true
			addrs = append(addrs, a)
		}
	}
	return addrs
}

// administeredOrgs returns the organizations where the viewer is a current
// member of an is_org_admin group (system organizations excluded), restricted
// to the organization view scope when one is set (RD-1308). allowed is false
// under an empty scope, which administers nothing.
func (d *DB) administeredOrgs(ctx context.Context, viewerDID string) (orgs []string, allowed bool, err error) {
	scopeOrg, scoped := viewscope.Org(ctx)
	if scoped && scopeOrg == "" {
		return []string{}, false, nil
	}
	all, err := queryStrings(ctx, d, `
		SELECT DISTINCT g.org_id::text
		FROM user_memberships m
		JOIN users u ON u.id = m.user_id
		JOIN groups g ON g.id = m.group_id
		JOIN organizations o ON o.id = g.org_id
		WHERE u.external_id = $1
		  AND g.is_org_admin = true
		  AND o.is_system = false
		  AND (m.expires_at IS NULL OR m.expires_at > NOW())`, viewerDID)
	if err != nil {
		return nil, false, fmt.Errorf("admin scope: administered orgs: %w", err)
	}
	orgs = []string{}
	for _, org := range all {
		if !scoped || org == scopeOrg {
			orgs = append(orgs, org)
		}
	}
	return orgs, true, nil
}

// administeredContracts fills out with every registered contract among addrs,
// mapped to whether the viewer administers it: its owning organization is in
// adminOrgs, or the viewer is a current member of a group of that same
// organization whose claims include admin and which holds a grant on it (tier
// 3 — the admin set the JSON-RPC layer uses for the event-rule bypass).
// Contract addresses are unique across organizations (migration 035);
// BOOL_AND still requires every registration to be administered.
func (d *DB) administeredContracts(ctx context.Context, out map[string]bool, viewerDID string, addrs, adminOrgs []string, allowed bool) error {
	scopeOrg, _ := viewscope.Org(ctx)
	if err := d.scanAddressFlags(ctx, out, `
		SELECT LOWER(c.address),
		       BOOL_AND(
		         $2::boolean
		         AND ($3::text = '' OR c.org_id::text = $3::text)
		         AND (
		           c.org_id::text = ANY($4::text[])
		           OR EXISTS (
		             SELECT 1
		             FROM contract_grants cg
		             JOIN groups g ON g.id = cg.group_id AND g.org_id = c.org_id
		             JOIN group_access ga ON ga.group_id = g.id
		             JOIN user_memberships m ON m.group_id = g.id
		             JOIN users u ON u.id = m.user_id
		             WHERE cg.contract_id = c.id
		               AND 'admin' = ANY(ga.claims)
		               AND u.external_id = $5
		               AND (m.expires_at IS NULL OR m.expires_at > NOW())
		           )
		         )
		       )
		FROM contracts c
		WHERE LOWER(c.address) = ANY($1::text[])
		GROUP BY LOWER(c.address)`, addrs, allowed, scopeOrg, adminOrgs, viewerDID); err != nil {
		return fmt.Errorf("admin scope: contracts: %w", err)
	}
	return nil
}

// scanAddressFlags runs a query returning (address, bool) rows into out.
func (d *DB) scanAddressFlags(ctx context.Context, out map[string]bool, query string, args ...any) error {
	rows, err := d.conn.QueryContext(ctx, query, args...)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var addr string
		var flag bool
		if err := rows.Scan(&addr, &flag); err != nil {
			return err
		}
		out[addr] = flag
	}
	return rows.Err()
}

// queryStrings runs a single-column text query.
func queryStrings(ctx context.Context, d *DB, query string, args ...any) ([]string, error) {
	rows, err := d.conn.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var s string
		if err := rows.Scan(&s); err != nil {
			return nil, err
		}
		out = append(out, s)
	}
	return out, rows.Err()
}

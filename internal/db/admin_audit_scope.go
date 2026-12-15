package db

import (
	"context"
	"fmt"
	"strings"

	"privacy-proxy/internal/explorer"
	"privacy-proxy/internal/rbac"
	"privacy-proxy/internal/viewscope"
)

var _ explorer.AdminAuditScopeResolver = (*DB)(nil)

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
//   - Linked: every address among them linked (not revoked) to a user, marked
//     as the viewer's organizations' own when every user it is linked to has a
//     membership in an administered organization and none in any other
//     organization. The default landing group and system groups are not
//     memberships here. Tier 3 adds no members.
//
// Under an organization view scope (RD-1308) only that organization counts;
// an empty scope administers nothing. Three queries, none per address.
func (d *DB) ResolveAdminAuditScope(ctx context.Context, viewerDID string, addresses []string) (explorer.AdminAuditScope, error) {
	scope := explorer.AdminAuditScope{Contracts: map[string]bool{}, Linked: map[string]bool{}}
	if viewerDID == "" || len(addresses) == 0 {
		return scope, nil
	}
	seen := make(map[string]bool, len(addresses))
	addrs := make([]string, 0, len(addresses))
	for _, a := range addresses {
		a = strings.ToLower(a)
		if a != "" && !seen[a] {
			seen[a] = true
			addrs = append(addrs, a)
		}
	}
	if len(addrs) == 0 {
		return scope, nil
	}
	scopeOrg, scoped := viewscope.Org(ctx)
	allowed := !scoped || scopeOrg != ""

	adminOrgs := []string{}
	if allowed {
		orgs, err := queryStrings(ctx, d, `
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
			return scope, fmt.Errorf("admin audit scope: administered orgs: %w", err)
		}
		for _, org := range orgs {
			if !scoped || org == scopeOrg {
				adminOrgs = append(adminOrgs, org)
			}
		}
	}

	// Contract addresses are unique across organizations (migration 035);
	// BOOL_AND still requires every registration to be administered.
	if err := d.scanAddressFlags(ctx, scope.Contracts, `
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
		return scope, fmt.Errorf("admin audit scope: contracts: %w", err)
	}

	// An address can be linked to several users (migration 027): every one of
	// them must belong only to administered organizations. A link whose DID has
	// no user row never qualifies.
	if err := d.scanAddressFlags(ctx, scope.Linked, `
		WITH owners AS (
		  SELECT LOWER(l.eth_address) AS addr, u.id AS user_id
		  FROM eth_address_links l
		  LEFT JOIN users u ON u.external_id = l.did
		  WHERE LOWER(l.eth_address) = ANY($1::text[])
		    AND l.revoked = false
		),
		member_orgs AS (
		  SELECT DISTINCT m.user_id, g.org_id::text AS org_id
		  FROM user_memberships m
		  JOIN groups g ON g.id = m.group_id
		  WHERE m.user_id IN (SELECT user_id FROM owners WHERE user_id IS NOT NULL)
		    AND g.id::text <> $3
		    AND g.is_system = false
		    AND (m.expires_at IS NULL OR m.expires_at > NOW())
		)
		SELECT o.addr,
		       BOOL_AND(
		         o.user_id IS NOT NULL
		         AND EXISTS (SELECT 1 FROM member_orgs x WHERE x.user_id = o.user_id AND x.org_id = ANY($2::text[]))
		         AND NOT EXISTS (SELECT 1 FROM member_orgs x WHERE x.user_id = o.user_id AND NOT (x.org_id = ANY($2::text[])))
		       )
		FROM owners o
		GROUP BY o.addr`, addrs, adminOrgs, rbac.DefaultGroupID); err != nil {
		return scope, fmt.Errorf("admin audit scope: linked addresses: %w", err)
	}
	return scope, nil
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

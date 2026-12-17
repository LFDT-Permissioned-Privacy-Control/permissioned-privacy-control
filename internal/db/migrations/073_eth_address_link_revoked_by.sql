-- 073_eth_address_link_revoked_by.sql
-- RD-1704: a user who unlinked their own ETH address could never link it again.
--
-- ── WHAT THIS MIGRATION DOES ─────────────────────────────────────────────────
--   Adds eth_address_links.revoked_by, recording who revoked a link, and a
--   CHECK that limits it to 'user' (the owner unlinked it through
--   DELETE /api/v1/eth/addresses/{address}) or 'admin'. A BEFORE UPDATE
--   trigger drops 'user' from a row that is revoked again while already
--   revoked, so an operator's later revocation always wins.
--
-- ── WHY ──────────────────────────────────────────────────────────────────────
--   Audit finding 5.2 (Feb 2026): a link revoked by an administrator must not
--   be undone by the owner re-linking it. The fix blocked re-linking of every
--   revoked row, so a user's own unlink became a lock that only direct SQL
--   could lift. With revoked_by the application re-activates a link only when
--   the same DID unlinked it itself; every other revoked row stays blocked.
--
-- ── WHAT IT DELIBERATELY DOES NOT DO ─────────────────────────────────────────
--   It does not rewrite existing rows. Revoked rows written before this
--   migration keep revoked_by = NULL, which the application treats as
--   "not revoked by the owner": they stay blocked (fail-closed), because a
--   legacy self-unlink cannot be told apart from an operator's SQL revocation.
--
-- ── AFFECTED ROWS / MANUAL FIX ───────────────────────────────────────────────
--   Legacy revoked links an operator may review, and lift if they were the
--   owner's own unlink:
--
--     SELECT id, did, eth_address, revoked_at
--       FROM eth_address_links
--      WHERE revoked = true AND revoked_by IS NULL
--      ORDER BY revoked_at;
--
--   To let the owner re-link one of them, mark it as a self-unlink (scope it
--   to the DID; the same address may be linked to several DIDs):
--
--     UPDATE eth_address_links SET revoked_by = 'user'
--      WHERE did = '<did>' AND eth_address = '<0x… lowercase>'
--        AND revoked = true AND revoked_by IS NULL;
--
--   To revoke a link as an administrator so the owner cannot re-link it:
--
--     UPDATE eth_address_links
--        SET revoked = true, revoked_at = CURRENT_TIMESTAMP, revoked_by = 'admin'
--      WHERE did = '<did>' AND eth_address = '<0x… lowercase>';
--
-- ── AUTHORITATIVE RECORD / AUDIT ─────────────────────────────────────────────
--   Schema-only change; no security-relevant rows are rewritten and nothing is
--   written to rbac_audit_log. The record of this change is this file (git
--   history) + the PR review + tern's schema_version table.
--
-- ── ROLE-SEPARATION (RD-858) CHECK ───────────────────────────────────────────
--   No new table is created here; privacy_proxy_app already has
--   SELECT, INSERT, UPDATE, DELETE on eth_address_links (migration 058).
--
-- ── EXPAND-ONLY ──────────────────────────────────────────────────────────────
--   ADD COLUMN and ADD CONSTRAINT are additive. The DOWN section is for
--   development only.

ALTER TABLE eth_address_links
    ADD COLUMN IF NOT EXISTS revoked_by TEXT;

ALTER TABLE eth_address_links
    ADD CONSTRAINT eth_address_links_revoked_by_chk
    CHECK (revoked_by IS NULL OR revoked_by IN ('user', 'admin'));

-- A self-unlinked row (revoked_by = 'user') that is updated again while it
-- stays revoked — e.g. an operator revoking an address the owner had already
-- unlinked, with `SET revoked = true` and no revoked_by — must not stay
-- re-linkable, so the trigger drops the 'user' marker (fail-closed). Setting
-- revoked_by to 'user' on a row that did not have it (the operator's lift
-- below) is left alone. The application never updates a revoked row except to
-- re-activate it (revoked = false).
CREATE OR REPLACE FUNCTION eth_address_links_guard_revoked_by()
RETURNS trigger
LANGUAGE plpgsql
AS $$
BEGIN
    IF NEW.revoked IS TRUE
       AND OLD.revoked IS TRUE
       AND OLD.revoked_by IS NOT DISTINCT FROM 'user'
       AND NEW.revoked_by IS NOT DISTINCT FROM 'user' THEN
        NEW.revoked_by := NULL;
    END IF;
    RETURN NEW;
END;
$$;

DROP TRIGGER IF EXISTS eth_address_links_guard_revoked_by ON eth_address_links;
CREATE TRIGGER eth_address_links_guard_revoked_by
    BEFORE UPDATE ON eth_address_links
    FOR EACH ROW
    EXECUTE FUNCTION eth_address_links_guard_revoked_by();

---- create above / drop below ----

DROP TRIGGER IF EXISTS eth_address_links_guard_revoked_by ON eth_address_links;
DROP FUNCTION IF EXISTS eth_address_links_guard_revoked_by();
ALTER TABLE eth_address_links DROP CONSTRAINT IF EXISTS eth_address_links_revoked_by_chk;
ALTER TABLE eth_address_links DROP COLUMN IF EXISTS revoked_by;

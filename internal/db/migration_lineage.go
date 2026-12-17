package db

import (
	"context"
	"fmt"
	"io/fs"
	"strings"

	"github.com/jackc/pgx/v5"

	"privacy-proxy/internal/db/migrations"
)

// V1 and V2 share the main-schema migrations up to sharedV1Version; V2's own
// migrations follow it. Before V2 took in V1's migration 073, V2 numbered its
// own migrations from 073 to preSyncV2Last.
const (
	sharedV1Version  = 73
	preSyncV2Last    = 84
	sharedV1File     = "073_eth_address_link_revoked_by.sql"
	v2MarkerTable    = "execution_policy_revisions"
	sharedV1Column   = "revoked_by"
	sharedV1Table    = "eth_address_links"
	ternDownSplitter = "---- create above / drop below ----"
)

// alignMainSchemaLineage runs before the main-schema migrations. Tern records
// only a version number, so a database migrated with V2's earlier numbering
// would skip V1's 073 and re-run V2's last migration. Such a database (V2
// tables present, V1's 073 column absent, version 73 to 84) gets V1's 073
// applied and its version moved up by one, which is where those migrations sit
// now. A V1 database is upgraded by the ordinary sequence. A V1 database at a
// version past the shared ones is refused: its later V1 migrations would share
// numbers with V2's.
func alignMainSchemaLineage(ctx context.Context, conn *pgx.Conn, current int32) error {
	if current < sharedV1Version {
		return nil
	}
	var hasV2, hasSharedV1 bool
	if err := conn.QueryRow(ctx, `SELECT to_regclass($1) IS NOT NULL`, v2MarkerTable).Scan(&hasV2); err != nil {
		return fmt.Errorf("failed to inspect the schema before migrating: %w", err)
	}
	if err := conn.QueryRow(ctx, `
		SELECT EXISTS (
			SELECT 1 FROM information_schema.columns
			 WHERE table_schema = current_schema() AND table_name = $1 AND column_name = $2)`,
		sharedV1Table, sharedV1Column).Scan(&hasSharedV1); err != nil {
		return fmt.Errorf("failed to inspect the schema before migrating: %w", err)
	}
	switch {
	case !hasV2 && current > sharedV1Version:
		return fmt.Errorf("database schema version %d is a V1 schema newer than this build supports (V1 migrations up to %d)", current, sharedV1Version)
	case hasV2 && !hasSharedV1 && current <= preSyncV2Last:
		return applySharedV1Migration(ctx, conn, current)
	}
	return nil
}

func applySharedV1Migration(ctx context.Context, conn *pgx.Conn, current int32) error {
	raw, err := fs.ReadFile(migrations.FS, sharedV1File)
	if err != nil {
		return fmt.Errorf("failed to read %s: %w", sharedV1File, err)
	}
	up, _, _ := strings.Cut(string(raw), ternDownSplitter)
	tx, err := conn.Begin(ctx)
	if err != nil {
		return fmt.Errorf("failed to align the schema version: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if _, err := tx.Exec(ctx, up); err != nil {
		return fmt.Errorf("failed to apply %s to a database with the earlier V2 numbering: %w", sharedV1File, err)
	}
	tag, err := tx.Exec(ctx, `UPDATE schema_version SET version = $1 WHERE version = $2`, current+1, current)
	if err != nil {
		return fmt.Errorf("failed to align the schema version: %w", err)
	}
	if tag.RowsAffected() != 1 {
		return fmt.Errorf("failed to align the schema version: version %d changed during the upgrade", current)
	}
	return tx.Commit(ctx)
}

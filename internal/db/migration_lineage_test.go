package db

import (
	"context"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/tern/v2/migrate"
	"github.com/stretchr/testify/require"

	"privacy-proxy/internal/db/migrations"
)

// lineageDB returns a connection to an isolated database migrated to version
// to with the current numbering, and the database's DSN.
func lineageDB(t *testing.T, to int32) (*pgx.Conn, string) {
	t.Helper()
	dsn, cleanup := SetupTestContainer(t)
	t.Cleanup(cleanup)
	if strings.Contains(dsn, "privacy_proxy_test") {
		t.Skip("needs an isolated, non-migrated database (testcontainers unavailable)")
	}
	ctx := context.Background()
	conn, err := pgx.Connect(ctx, dsn)
	require.NoError(t, err)
	t.Cleanup(func() { conn.Close(ctx) })
	m, err := migrate.NewMigrator(ctx, conn, "schema_version")
	require.NoError(t, err)
	require.NoError(t, m.LoadMigrations(migrations.FS))
	require.Equal(t, sharedV1File, m.Migrations[sharedV1Version-1].Name)
	require.Equal(t, "074_execution_policy_revisions.sql", m.Migrations[sharedV1Version].Name)
	require.Len(t, m.Migrations, preSyncV2Last+1)
	require.NoError(t, m.MigrateTo(ctx, to))
	return conn, dsn
}

// asPreSyncV2 turns a database migrated with the current numbering into one
// migrated with the earlier V2 numbering: without V1's 073, and its version one
// lower for the same V2 migrations.
func asPreSyncV2(t *testing.T, conn *pgx.Conn, version int32) {
	t.Helper()
	ctx := context.Background()
	for _, q := range []string{
		`DROP TRIGGER eth_address_links_guard_revoked_by ON eth_address_links`,
		`DROP FUNCTION eth_address_links_guard_revoked_by()`,
		`ALTER TABLE eth_address_links DROP CONSTRAINT eth_address_links_revoked_by_chk`,
		`ALTER TABLE eth_address_links DROP COLUMN revoked_by`,
	} {
		_, err := conn.Exec(ctx, q)
		require.NoError(t, err, q)
	}
	_, err := conn.Exec(ctx, `UPDATE schema_version SET version = $1`, version)
	require.NoError(t, err)
}

func schemaState(t *testing.T, conn *pgx.Conn) (version int32, revokedBy, guard, v2 bool) {
	t.Helper()
	ctx := context.Background()
	require.NoError(t, conn.QueryRow(ctx, `SELECT version FROM schema_version`).Scan(&version))
	require.NoError(t, conn.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM information_schema.columns
		WHERE table_schema = current_schema() AND table_name = 'eth_address_links' AND column_name = 'revoked_by')`).Scan(&revokedBy))
	require.NoError(t, conn.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM pg_trigger
		WHERE tgname = 'eth_address_links_guard_revoked_by')`).Scan(&guard))
	require.NoError(t, conn.QueryRow(ctx, `SELECT to_regclass('execution_policy_revisions') IS NOT NULL`).Scan(&v2))
	return version, revokedBy, guard, v2
}

func migrateMain(t *testing.T, dsn string) error {
	t.Helper()
	d, err := NewWithoutMigrate(dsn)
	require.NoError(t, err)
	defer d.Close()
	return d.Migrate(context.Background())
}

// A database migrated with the earlier V2 numbering gets V1's 073 and the V2
// migrations it lacks, and ends at the current last version.
func TestMigrateAlignsPreSyncV2Numbering(t *testing.T) {
	for _, tc := range []struct {
		name string
		// current-numbering version the database is built to; the
		// pre-sync database is one lower.
		built int32
	}{
		{"all V2 migrations applied", preSyncV2Last + 1},
		{"some V2 migrations pending", 79},
		{"first V2 migration only", sharedV1Version + 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			conn, dsn := lineageDB(t, tc.built)
			asPreSyncV2(t, conn, tc.built-1)
			_, err := conn.Exec(context.Background(), `INSERT INTO eth_address_links(did,eth_address,signature,message_hash,revoked,revoked_at)
				VALUES('did:lineage','0x1111111111111111111111111111111111111111','sig','hash',true,'2026-01-01')`)
			require.NoError(t, err)

			require.NoError(t, migrateMain(t, dsn))

			version, revokedBy, guard, v2 := schemaState(t, conn)
			require.Equal(t, int32(preSyncV2Last+1), version)
			require.True(t, revokedBy, "V1's 073 column")
			require.True(t, guard, "V1's 073 trigger")
			require.True(t, v2)
			var legacy *string
			require.NoError(t, conn.QueryRow(context.Background(),
				`SELECT revoked_by FROM eth_address_links WHERE did = 'did:lineage'`).Scan(&legacy))
			require.Nil(t, legacy, "existing revoked rows stay unmarked (blocked)")
			require.NoError(t, migrateMain(t, dsn), "a second start is a no-op")
		})
	}
}

// A V1 database at the shared version is upgraded by the ordinary sequence.
func TestMigrateUpgradesV1AtSharedVersion(t *testing.T) {
	conn, dsn := lineageDB(t, sharedV1Version)
	require.NoError(t, migrateMain(t, dsn))
	version, revokedBy, guard, v2 := schemaState(t, conn)
	require.Equal(t, int32(preSyncV2Last+1), version)
	require.True(t, revokedBy)
	require.True(t, guard)
	require.True(t, v2)
}

// A V1 database past the shared migrations is refused before anything runs.
func TestMigrateRefusesNewerV1Schema(t *testing.T) {
	conn, dsn := lineageDB(t, sharedV1Version)
	_, err := conn.Exec(context.Background(), `UPDATE schema_version SET version = $1`, sharedV1Version+1)
	require.NoError(t, err)
	err = migrateMain(t, dsn)
	require.ErrorContains(t, err, "V1 schema newer than this build supports")
	version, _, _, v2 := schemaState(t, conn)
	require.Equal(t, int32(sharedV1Version+1), version)
	require.False(t, v2)
}

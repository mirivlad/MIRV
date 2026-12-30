// SPDX-License-Identifier: AGPL-3.0-or-later
package main

import (
	"context"
	"crypto/sha256"
	"embed"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"regexp"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

//go:embed migrations/*.sql
var migrationFiles embed.FS

var migrationNames = []string{"migrations/001_foundation.sql", "migrations/002_identity.sql", "migrations/003_org_management.sql", "migrations/004_org_purge.sql", "migrations/005_runbooks.sql", "migrations/006_attachments.sql", "migrations/007_runbooks_lifecycle.sql", "migrations/008_accounts.sql", "migrations/009_runbooks_acl.sql", "migrations/010_password_rotation.sql", "migrations/011_runbooks_templates.sql", "migrations/012_runbooks_bundle.sql", "migrations/013_mcp_credentials.sql", "migrations/014_oauth.sql", "migrations/015_directory.sql", "migrations/016_vault.sql", "migrations/017_vault_catalog.sql", "migrations/018_vault_acl.sql", "migrations/019_vault_runbook_refs.sql", "migrations/020_directory_all.sql", "migrations/021_runbooks_standalone.sql", "migrations/022_runbooks_scope_change.sql", "migrations/023_integration_scopes.sql", "migrations/024_vault_setup.sql", "migrations/025_inventory.sql", "migrations/026_inventory_composition.sql", "migrations/027_inventory_disposition_simplify.sql", "migrations/028_inventory_stock.sql", "migrations/029_stock_auto_destination.sql", "migrations/030_inventory_transfer.sql", "migrations/031_inventory_software.sql", "migrations/032_inventory_exchange.sql", "migrations/033_inventory_mcp.sql", "migrations/034_inventory_links.sql", "migrations/035_agent_core.sql", "migrations/036_agent_schedules_commands.sql", "migrations/037_agent_snapshots_observations.sql", "migrations/038_agent_artifacts_audit.sql", "migrations/039_agent_schedule_hardening.sql", "migrations/040_agent_single_snapshot.sql", "migrations/041_agent_command_lease_renewal.sql", "migrations/042_agent_requests.sql", "migrations/043_agent_snapshot_history.sql", "migrations/044_agent_inventory_matching.sql", "migrations/045_agent_primary_inventory.sql", "migrations/046_agent_identity_duplicates_conflicts.sql", "migrations/047_agent_composition_reconciliation.sql", "migrations/048_agent_incomplete_multiplicity_manual.sql", "migrations/049_inventory_identity_uniqueness.sql", "migrations/050_inventory_identity_review_fixes.sql", "migrations/051_agent_unsigned_artifacts.sql", "migrations/052_inventory_mcp_parity.sql", "migrations/053_runbooks_mcp_parity.sql", "migrations/054_agent_keyless_enrollment.sql", "migrations/055_agent_inventory_status_links.sql", "migrations/056_inventory_pc_adoption.sql", "migrations/057_inventory_pc_review_fixes.sql", "migrations/058_inventory_pc_identity_fixes.sql", "migrations/059_agent_linux_memory_facts.sql"}

var schemaVersion = len(migrationNames)

const runtimeRole = "mirv_runtime"

func ownerConfig() (*pgxpool.Config, error) {
	host, err := requiredEnv("MIRV_DB_HOST")
	if err != nil {
		return nil, err
	}
	user, err := requiredEnv("MIRV_DB_OWNER_USER")
	if err != nil {
		return nil, err
	}
	pass, err := requiredEnv("MIRV_DB_OWNER_PASSWORD")
	if err != nil {
		return nil, err
	}
	name, err := requiredEnv("MIRV_DB_NAME")
	if err != nil {
		return nil, err
	}
	mode := envDefault("MIRV_DB_SSLMODE", "require")
	if !regexp.MustCompile("^(disable|require|verify-ca|verify-full)$").MatchString(mode) {
		return nil, errors.New("invalid TLS mode")
	}
	if user == runtimeRole {
		return nil, errors.New("owner and runtime must differ")
	}
	return makeDBConfig(host, user, pass, name, mode)
}

func validateRole(ctx context.Context, tx pgx.Tx, role string) error {
	var safe bool
	err := tx.QueryRow(ctx, `SELECT NOT (rolsuper OR rolcreatedb OR rolcreaterole OR rolreplication OR rolbypassrls OR rolinherit)
 AND rolcanlogin AND NOT EXISTS (SELECT 1 FROM pg_auth_members WHERE member=r.oid)
 AND NOT EXISTS (SELECT 1 FROM pg_database WHERE datname=current_database() AND datdba=r.oid)
 AND NOT EXISTS (SELECT 1 FROM pg_namespace WHERE nspowner=r.oid AND nspname IN ('mirv','mirv_auth','mirv_kb','mirv_dir','mirv_vault','mirv_inv','mirv_agent','public'))
 AND NOT EXISTS (SELECT 1 FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname IN ('mirv','mirv_auth','mirv_kb','mirv_dir','mirv_vault','mirv_inv','mirv_agent','public') AND c.relowner=r.oid)
 FROM pg_roles r WHERE rolname=$1`, role).Scan(&safe)
	if err != nil || !safe {
		return errors.New("runtime role missing or has unsafe privileges")
	}
	return nil
}

func applyMigrations(ctx context.Context, pool *pgxpool.Pool, password string) error {
	if len(password) < 24 || len(password) > 512 {
		return errors.New("runtime DB password must be 24–512 bytes")
	}
	tx, err := pool.Begin(ctx)
	if err != nil {
		return errors.New("migration connection unavailable")
	}
	defer tx.Rollback(context.Background())
	if _, err = tx.Exec(ctx, "SELECT pg_advisory_xact_lock(736420109)"); err != nil {
		return errors.New("migration lock failed")
	}
	var exists bool
	if err = tx.QueryRow(ctx, "SELECT EXISTS (SELECT 1 FROM pg_roles WHERE rolname=$1)", runtimeRole).Scan(&exists); err != nil {
		return errors.New("runtime role lookup failed")
	}
	if !exists {
		if _, err = tx.Exec(ctx, "CREATE ROLE mirv_runtime LOGIN NOINHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS"); err != nil {
			return errors.New("runtime role creation failed")
		}
	}
	if err = validateRole(ctx, tx, runtimeRole); err != nil {
		return err
	}
	// Use PostgreSQL's literal quoting, never interpolate untrusted passwords.
	var ddl string
	if err = tx.QueryRow(ctx, "SELECT format('ALTER ROLE mirv_runtime PASSWORD %L', $1::text)", password).Scan(&ddl); err != nil {
		return errors.New("runtime password preparation failed")
	}
	if _, err = tx.Exec(ctx, ddl); err != nil {
		return errors.New("runtime password update failed")
	}
	if _, err = tx.Exec(ctx, `REVOKE CREATE ON SCHEMA public FROM PUBLIC;
 CREATE TABLE IF NOT EXISTS public.mirv_schema_migrations (version integer PRIMARY KEY, checksum text NOT NULL, applied_at timestamptz NOT NULL DEFAULT now());
 REVOKE ALL ON public.mirv_schema_migrations FROM PUBLIC;
 GRANT SELECT ON public.mirv_schema_migrations TO mirv_runtime;`); err != nil {
		return errors.New("migration metadata initialization failed")
	}
	var highest int
	if err = tx.QueryRow(ctx, "SELECT coalesce(max(version),0) FROM public.mirv_schema_migrations").Scan(&highest); err != nil {
		return errors.New("migration metadata read failed")
	}
	if highest > schemaVersion {
		return errors.New("database schema is newer than this binary")
	}
	for i := 1; i <= schemaVersion; i++ {
		name := migrationNames[i-1]
		sql, err := migrationFiles.ReadFile(name)
		if err != nil {
			return errors.New("embedded migration missing")
		}
		digest := sha256.Sum256(sql)
		checksum := hex.EncodeToString(digest[:])
		var old string
		err = tx.QueryRow(ctx, "SELECT checksum FROM public.mirv_schema_migrations WHERE version=$1", i).Scan(&old)
		if err == nil {
			if old != checksum {
				return errors.New("migration checksum mismatch")
			}
			continue
		}
		if !errors.Is(err, pgx.ErrNoRows) || i <= highest {
			return errors.New("migration history invalid")
		}
		if _, err = tx.Exec(ctx, string(sql)); err != nil {
			return fmt.Errorf("migration %d failed: %w", i, err)
		}
		if _, err = tx.Exec(ctx, "INSERT INTO public.mirv_schema_migrations(version,checksum) VALUES ($1,$2)", i, checksum); err != nil {
			return errors.New("migration metadata write failed")
		}
	}
	if err = backfillStoredMemoryFacts(ctx, tx); err != nil {
		return fmt.Errorf("stored snapshot memory backfill failed: %w", err)
	}
	if _, err = tx.Exec(ctx, `GRANT USAGE ON SCHEMA mirv TO mirv_runtime;
 GRANT SELECT ON mirv.users,mirv.organizations,mirv.memberships,mirv.audit_events TO mirv_runtime;
 GRANT INSERT (org_id,actor_id,action,object_type,object_id) ON mirv.audit_events TO mirv_runtime;`); err != nil {
		return errors.New("runtime grant failed")
	}
	return tx.Commit(ctx)
}

func migrate() error {
	if os.Getenv("MIRV_DB_USER") != runtimeRole {
		return errors.New("MIRV_DB_USER must be mirv_runtime")
	}
	password, err := requiredEnv("MIRV_DB_PASSWORD")
	if err != nil {
		return err
	}
	cfg, err := ownerConfig()
	if err != nil {
		return err
	}
	if cfg.ConnConfig.Password == password {
		return errors.New("owner and runtime passwords must differ")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		return errors.New("migration pool initialization failed")
	}
	defer pool.Close()
	return applyMigrations(ctx, pool, password)
}

func ready(ctx context.Context, pool *pgxpool.Pool) error {
	tx, err := pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(context.Background())
	var role string
	if err = tx.QueryRow(ctx, "SELECT current_user").Scan(&role); err != nil || role != runtimeRole {
		return errors.New("unexpected runtime role")
	}
	if err = validateRole(ctx, tx, role); err != nil {
		return err
	}
	var highest int
	if err = tx.QueryRow(ctx, "SELECT coalesce(max(version),0) FROM public.mirv_schema_migrations").Scan(&highest); err != nil || highest != schemaVersion {
		return errors.New("schema not ready")
	}
	for i, name := range migrationNames {
		sql, err := migrationFiles.ReadFile(name)
		if err != nil {
			return errors.New("embedded migration missing")
		}
		digest := sha256.Sum256(sql)
		var checksum string
		if err := tx.QueryRow(ctx, "SELECT checksum FROM public.mirv_schema_migrations WHERE version=$1", i+1).Scan(&checksum); err != nil || checksum != hex.EncodeToString(digest[:]) {
			return errors.New("schema history not ready")
		}
	}
	return tx.Commit(ctx)
}

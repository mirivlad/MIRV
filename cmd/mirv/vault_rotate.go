// SPDX-License-Identifier: AGPL-3.0-or-later
package main

import (
	"context"
	"errors"
	"os"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
)

// Offline operator command. The new key must already exist separately.
// Never overwrite either file: DB commit and file installation are separate
// recoverable operator steps, and the old key remains available for rollback.
func configuredRoot(dir, id, path string) (*vaultRoot, error) {
	if id != "" || path != "" {
		return loadVaultRoot(id, path)
	}
	if dir == "" {
		return nil, errVaultUnavailable
	}
	return managedRoot(dir)
}
func rotateVault() error {
	old, e := configuredRoot(os.Getenv("MIRV_VAULT_MANAGED_DIR"), os.Getenv("MIRV_VAULT_ROOT_ID"), os.Getenv("MIRV_VAULT_ROOT_FILE"))
	if e != nil || old == nil {
		return errors.New("old root unavailable")
	}
	defer clear(old.key[:])
	next, e := configuredRoot(os.Getenv("MIRV_VAULT_ROTATE_NEW_DIR"), os.Getenv("MIRV_VAULT_ROTATE_NEW_ID"), os.Getenv("MIRV_VAULT_ROTATE_NEW_FILE"))
	if e != nil || next == nil {
		return errors.New("new root unavailable")
	}
	defer clear(next.key[:])
	if old.id == next.id || old.key == next.key {
		return errors.New("new root must differ")
	}
	cfg, e := ownerConfig()
	if e != nil {
		return errors.New("owner configuration required")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	pool, e := pgxpool.NewWithConfig(ctx, cfg)
	if e != nil {
		return errors.New("database unavailable")
	}
	defer pool.Close()
	tx, e := pool.Begin(ctx)
	if e != nil {
		return errors.New("database unavailable")
	}
	defer tx.Rollback(context.Background())
	if _, e = tx.Exec(ctx, "SELECT pg_advisory_xact_lock(736420111)"); e != nil {
		return errors.New("Vault lock unavailable")
	}
	p, e := probeRoot(ctx, tx)
	if e != nil || p.id != old.id || !rootCheck(old, p.envelope) {
		return errors.New("old root does not match enrolled Vault")
	}
	rows, e := tx.Query(ctx, "SELECT org_id::text,generation,root_key_id::text,envelope FROM mirv_vault.keys ORDER BY org_id,generation FOR UPDATE")
	if e != nil {
		return errors.New("could not load wrapped keys")
	}
	type rewrapped struct {
		org        string
		generation int32
		envelope   []byte
	}
	var updates []rewrapped
	for rows.Next() {
		var org, id string
		var generation int32
		var envelope []byte
		if e = rows.Scan(&org, &generation, &id, &envelope); e != nil || id != old.id || generation < 1 {
			rows.Close()
			return errors.New("incompatible key generation")
		}
		wrapped, e := rewrapVaultKey(&old.key, &next.key, vaultKeyContext{org, old.id, uint32(generation)}, vaultKeyContext{org, next.id, uint32(generation)}, envelope)
		if e != nil {
			rows.Close()
			return errors.New("wrapped key authentication failed")
		}
		updates = append(updates, rewrapped{org, generation, wrapped})
	}
	e = rows.Err()
	rows.Close()
	if e != nil {
		return errors.New("could not read wrapped keys")
	}
	for _, u := range updates {
		tag, e := tx.Exec(ctx, "UPDATE mirv_vault.keys SET root_key_id=$1::uuid,envelope=$2 WHERE org_id=$3::uuid AND generation=$4 AND root_key_id=$5::uuid", next.id, u.envelope, u.org, u.generation, old.id)
		if e != nil || tag.RowsAffected() != 1 {
			return errors.New("could not update wrapped key")
		}
	}
	envelope, e := rootEnvelope(next)
	if e != nil {
		return errors.New("could not authenticate new root")
	}
	tag, e := tx.Exec(ctx, "UPDATE mirv_vault.root_binding SET root_id=$1::uuid,check_envelope=$2 WHERE root_id=$3::uuid", next.id, envelope, old.id)
	if e != nil || tag.RowsAffected() != 1 {
		return errors.New("could not update root binding")
	}
	if _, e = tx.Exec(ctx, "INSERT INTO mirv_vault.root_events(action,old_root_id,new_root_id) VALUES('rotate',$1::uuid,$2::uuid)", old.id, next.id); e != nil {
		return errors.New("could not audit rotation")
	}
	if e = tx.Commit(ctx); e != nil {
		return errors.New("rotation commit uncertain; retain both key files and verify binding")
	}
	return nil
}

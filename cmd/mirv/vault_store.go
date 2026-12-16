// SPDX-License-Identifier: AGPL-3.0-or-later
package main

import (
	"context"
	"strings"
	"unicode/utf8"

	"github.com/jackc/pgx/v5/pgxpool"
)

// This internal service intentionally has no HTTP/MCP route yet. Callers must
// supply an actual browser session digest, never a user ID or MCP credential.
type vaultStore struct {
	pool *pgxpool.Pool
	root *vaultRoot
}

func validVaultRequest(session []byte, org, id string) bool {
	_, orgErr := vaultUUID(org)
	_, idErr := vaultUUID(id)
	return len(session) == 32 && orgErr == nil && idErr == nil
}

// The payload is an opaque, bounded serialized KV document. No plaintext is
// passed to SQL; the caller owns the input and must not log or persist it.
func (v *vaultStore) write(ctx context.Context, session []byte, org, id string, expected int64, label string, payload []byte) (int64, error) {
	if v == nil || v.root == nil || v.pool == nil {
		return 0, errVaultUnavailable
	}
	if !validVaultRequest(session, org, id) || expected < 0 || expected == int64(1<<63-1) || len(payload) == 0 || len(payload) > vaultMaxPayload ||
		!utf8.ValidString(label) || len(strings.TrimSpace(label)) == 0 || utf8.RuneCountInString(label) > 255 || strings.ContainsRune(label, 0) {
		return 0, errVaultEnvelope
	}
	// Use an independent candidate DEK only if this is the first org record.
	// PostgreSQL atomically chooses an existing key or stores the candidate.
	candidate, err := newVaultKey()
	if err != nil {
		return 0, err
	}
	defer clear(candidate[:])
	wrapped, err := wrapVaultKey(&v.root.key, vaultKeyContext{org, v.root.id, 1}, &candidate)
	if err != nil {
		return 0, err
	}
	tx, err := v.pool.Begin(ctx)
	if err != nil {
		return 0, err
	}
	defer tx.Rollback(context.Background())
	var generation int32
	var rootID string
	var keyEnvelope []byte
	err = tx.QueryRow(ctx, "SELECT generation,root_key_id::text,envelope FROM mirv_vault.write_key($1,$2::uuid,$3::uuid,$4,$5::uuid,$6)", session, org, id, expected, v.root.id, wrapped).Scan(&generation, &rootID, &keyEnvelope)
	if err != nil {
		return 0, err
	}
	if generation < 1 || rootID != v.root.id {
		return 0, errVaultUnavailable
	}
	key, err := unwrapVaultKey(&v.root.key, vaultKeyContext{org, rootID, uint32(generation)}, keyEnvelope)
	if err != nil {
		return 0, errVaultUnavailable
	}
	defer clear(key[:])
	ciphertext, err := sealVaultRecord(&key, vaultRecordContext{org, id, uint32(generation), uint64(expected + 1)}, payload)
	if err != nil {
		return 0, err
	}
	var rev int64
	err = tx.QueryRow(ctx, "SELECT mirv_vault.put_record($1,$2::uuid,$3::uuid,$4,$5,$6,$7)", session, org, id, expected, label, generation, ciphertext).Scan(&rev)
	if err != nil {
		return 0, err
	}
	if rev != expected+1 {
		return 0, errVaultEnvelope
	}
	if err = tx.Commit(ctx); err != nil {
		return 0, err
	}
	return rev, nil
}

// A successful response is possible only after both AEAD verifications and
// audit commit. No cache of unwrapped DEKs or plaintext is retained here.
func (v *vaultStore) reveal(ctx context.Context, session []byte, org, id, purpose string) ([]byte, error) {
	return v.revealLinked(ctx, session, org, id, purpose, "")
}
func (v *vaultStore) revealLinked(ctx context.Context, session []byte, org, id, purpose, doc string) ([]byte, error) {
	if doc != "" {
		if _, err := vaultUUID(doc); err != nil {
			return nil, errVaultEnvelope
		}
	}

	if v == nil || v.root == nil || v.pool == nil {
		return nil, errVaultUnavailable
	}
	if !validVaultRequest(session, org, id) || (purpose != "view" && purpose != "copy") {
		return nil, errVaultEnvelope
	}
	tx, err := v.pool.Begin(ctx)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback(context.Background())
	if doc != "" {
		if _, err = tx.Exec(ctx, "SELECT mirv_vault.check_runbook_ref($1,$2::uuid,$3::uuid,$4::uuid)", session, org, id, doc); err != nil {
			return nil, err
		}
	}

	var revision int64
	var generation int32
	var rootID string
	var keyEnvelope, ciphertext []byte
	err = tx.QueryRow(ctx, "SELECT revision,generation,root_key_id::text,key_envelope,record_envelope FROM mirv_vault.reveal($1,$2::uuid,$3::uuid,$4)", session, org, id, purpose).Scan(&revision, &generation, &rootID, &keyEnvelope, &ciphertext)
	if err != nil {
		return nil, err
	}
	if revision < 1 || generation < 1 || rootID != v.root.id {
		return nil, errVaultUnavailable
	}
	key, err := unwrapVaultKey(&v.root.key, vaultKeyContext{org, rootID, uint32(generation)}, keyEnvelope)
	if err != nil {
		return nil, errVaultUnavailable
	}
	defer clear(key[:])
	plain, err := openVaultRecord(&key, vaultRecordContext{org, id, uint32(generation), uint64(revision)}, ciphertext)
	if err != nil {
		return nil, errVaultUnavailable
	}
	if err = tx.Commit(ctx); err != nil {
		clear(plain)
		return nil, err
	}
	return plain, nil
}

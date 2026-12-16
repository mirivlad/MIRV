// SPDX-License-Identifier: AGPL-3.0-or-later
package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"

	"github.com/jackc/pgx/v5"
)

const managedRootName = "root.bin"
const rootCheckText = "MIRV vault root check v1"

type vaultConfig struct{ dir, id, path string }
type vaultState struct {
	Configured    bool   `json:"configured"`
	State         string `json:"state"`
	CanInitialize bool   `json:"can_initialize"`
}

func managedDirOK(dir string) bool {
	if !filepath.IsAbs(dir) {
		return false
	}
	info, e := os.Lstat(dir)
	return e == nil && info.IsDir() && info.Mode().Perm() == 0700
}
func managedRoot(dir string) (*vaultRoot, error) {
	if !managedDirOK(dir) {
		return nil, errVaultUnavailable
	}
	path := filepath.Join(dir, managedRootName)
	before, e := os.Lstat(path)
	if e != nil {
		return nil, e
	}
	if !before.Mode().IsRegular() || before.Mode().Perm() != 0600 || before.Size() != 48 {
		return nil, errVaultUnavailable
	}
	f, e := os.Open(path)
	if e != nil {
		return nil, e
	}
	defer f.Close()
	after, e := f.Stat()
	if e != nil || !os.SameFile(before, after) {
		return nil, errVaultUnavailable
	}
	var raw [48]byte
	defer clear(raw[:])
	if n, e := io.ReadFull(f, raw[:]); n != len(raw) || e != nil {
		return nil, errVaultUnavailable
	}
	id := fmt.Sprintf("%s-%s-%s-%s-%s", hex.EncodeToString(raw[0:4]), hex.EncodeToString(raw[4:6]), hex.EncodeToString(raw[6:8]), hex.EncodeToString(raw[8:10]), hex.EncodeToString(raw[10:16]))
	if _, e = vaultUUID(id); e != nil {
		return nil, errVaultUnavailable
	}
	root := &vaultRoot{id: id}
	copy(root.key[:], raw[16:])
	var nz byte
	for _, x := range root.key {
		nz |= x
	}
	if nz == 0 {
		return nil, errVaultUnavailable
	}
	return root, nil
}
func createManagedRoot(dir string) (*vaultRoot, error) {
	if !managedDirOK(dir) {
		return nil, errVaultUnavailable
	}
	var raw [48]byte
	defer clear(raw[:])
	if _, e := rand.Read(raw[:]); e != nil {
		return nil, e
	}
	raw[6] = (raw[6] & 15) | 64
	raw[8] = (raw[8] & 63) | 128
	f, e := os.CreateTemp(dir, ".root-")
	if e != nil {
		return nil, e
	}
	defer os.Remove(f.Name())
	defer f.Close()
	if _, e = f.Write(raw[:]); e != nil {
		return nil, e
	}
	if e = f.Sync(); e != nil {
		return nil, e
	}
	if e = f.Close(); e != nil {
		return nil, e
	}
	if e = os.Link(f.Name(), filepath.Join(dir, managedRootName)); e != nil {
		return nil, e
	}
	d, e := os.Open(dir)
	if e != nil {
		return nil, e
	}
	defer d.Close()
	if e = d.Sync(); e != nil {
		return nil, e
	}
	return managedRoot(dir)
}

type rootProbe struct {
	id       string
	envelope []byte
	keys     bool
}

func probeRoot(ctx context.Context, q interface {
	QueryRow(context.Context, string, ...any) pgx.Row
}) (rootProbe, error) {
	var p rootProbe
	e := q.QueryRow(ctx, "SELECT root_id,check_envelope,has_keys FROM mirv_vault.root_probe()").Scan(&p.id, &p.envelope, &p.keys)
	return p, e
}
func rootCheck(r *vaultRoot, envelope []byte) bool {
	plain, e := vaultOpen(&r.key, []byte("MIRV vault root "+r.id), envelope)
	defer clear(plain)
	return e == nil && string(plain) == rootCheckText
}
func rootEnvelope(r *vaultRoot) ([]byte, error) {
	return vaultSeal(&r.key, []byte("MIRV vault root "+r.id), []byte(rootCheckText))
}
func (s *identity) setVaultRoot(root *vaultRoot) {
	if s.vault != nil && s.vault.root != nil && s.vault.root != root {
		clear(s.vault.root.key[:])
	}
	if root == nil {
		s.vault = nil
		return
	}
	s.vault = &vaultStore{pool: s.pool, root: root}
}

// Called with vaultMu held. Reload and verify the actual key, never send its
// bytes to the browser or write them to SQL.
func (s *identity) vaultAvailability(ctx context.Context) vaultState {
	unavailable := func(state string, can bool) vaultState { s.setVaultRoot(nil); return vaultState{false, state, can} }
	p, e := probeRoot(ctx, s.pool)
	if e != nil {
		return unavailable("unavailable", false)
	}
	var root *vaultRoot
	external := s.vaultConfig.id != "" || s.vaultConfig.path != ""
	if external {
		root, e = loadVaultRoot(s.vaultConfig.id, s.vaultConfig.path)
	} else if s.vaultConfig.dir != "" {
		root, e = managedRoot(s.vaultConfig.dir)
	} else if s.vault != nil {
		root = s.vault.root
	}
	if e != nil || root == nil {
		if p.id != "" || p.keys {
			return unavailable("key_error", false)
		}
		if external {
			return unavailable("configuration_error", false)
		}
		if e != nil && !errors.Is(e, os.ErrNotExist) {
			return unavailable("configuration_error", false)
		}
		return unavailable("not_configured", managedDirOK(s.vaultConfig.dir))
	}
	if p.id == "" && !external && s.vaultConfig.dir != "" {
		clear(root.key[:])
		return unavailable("pending", !p.keys)
	}
	if p.id != "" {
		if p.id != root.id || !rootCheck(root, p.envelope) {
			clear(root.key[:])
			return unavailable("key_error", false)
		}
	} else if external {
		rows, e := s.pool.Query(ctx, "SELECT org_id,generation,root_id,envelope FROM mirv_vault.root_legacy_keys()")
		if e != nil {
			clear(root.key[:])
			return unavailable("unavailable", false)
		}
		valid := true
		for rows.Next() {
			var org, id string
			var generation int32
			var envelope []byte
			if rows.Scan(&org, &generation, &id, &envelope) != nil || id != root.id || generation < 1 {
				valid = false
				break
			}
			key, e := unwrapVaultKey(&root.key, vaultKeyContext{org, id, uint32(generation)}, envelope)
			clear(key[:])
			if e != nil {
				valid = false
				break
			}
		}
		if rows.Err() != nil {
			valid = false
		}
		rows.Close()
		if !valid {
			clear(root.key[:])
			return unavailable("key_error", false)
		}
		envelope, e := rootEnvelope(root)
		if e != nil {
			clear(root.key[:])
			return unavailable("unavailable", false)
		}
		if _, e = s.pool.Exec(ctx, "SELECT mirv_vault.root_register(NULL,$1::uuid,$2,true)", root.id, envelope); e != nil {
			again, err := probeRoot(ctx, s.pool)
			if err != nil || again.id != root.id || !rootCheck(root, again.envelope) {
				clear(root.key[:])
				return unavailable("key_error", false)
			}
		}
	}
	s.setVaultRoot(root)
	return vaultState{true, "ready", false}
}
func (s *identity) vaultInitialize(w http.ResponseWriter, r *http.Request) {
	if !s.mutation(w, r) {
		return
	}
	u, digest, ok := s.session(w, r)
	if !ok {
		return
	}
	if !u.InstanceAdmin {
		failure(w, 403, "forbidden")
		return
	}
	var in struct {
		Confirmed bool `json:"confirmed"`
	}
	if decodeJSON(w, r, &in) != nil || !in.Confirmed {
		failure(w, 400, "invalid_input")
		return
	}
	s.vaultMu.Lock()
	defer s.vaultMu.Unlock()
	status := s.vaultAvailability(r.Context())
	if status.Configured {
		jsonResponse(w, 200, status)
		return
	}
	if !status.CanInitialize {
		failure(w, 409, "vault_setup_blocked")
		return
	}
	tx, e := s.pool.Begin(r.Context())
	if e != nil {
		failure(w, 503, "unavailable")
		return
	}
	defer tx.Rollback(context.Background())
	if _, e = tx.Exec(r.Context(), "SELECT pg_advisory_xact_lock(736420111)"); e != nil {
		failure(w, 503, "unavailable")
		return
	}
	p, e := probeRoot(r.Context(), tx)
	if e != nil || p.id != "" || p.keys {
		failure(w, 409, "vault_setup_blocked")
		return
	}
	root, e := managedRoot(s.vaultConfig.dir)
	if errors.Is(e, os.ErrNotExist) {
		root, e = createManagedRoot(s.vaultConfig.dir)
	}
	if e != nil {
		failure(w, 503, "vault_setup_blocked")
		return
	}
	defer clear(root.key[:])
	envelope, e := rootEnvelope(root)
	if e != nil {
		failure(w, 503, "unavailable")
		return
	}
	if _, e = tx.Exec(r.Context(), "SELECT mirv_vault.root_register($1,$2::uuid,$3,false)", digest, root.id, envelope); e != nil {
		kbError(w, e)
		return
	}
	if e = tx.Commit(r.Context()); e != nil {
		failure(w, 503, "unavailable")
		return
	}
	jsonResponse(w, 200, s.vaultAvailability(r.Context()))
}

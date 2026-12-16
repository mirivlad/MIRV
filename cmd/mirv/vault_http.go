// SPDX-License-Identifier: AGPL-3.0-or-later
package main

import (
	"encoding/json"
	"errors"
	"net/http"
	"strconv"
)

func (s *identity) registerVault(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/v1/vault/status", s.vaultStatus)
	mux.HandleFunc("POST /api/v1/vault/initialize", s.vaultInitialize)
	mux.HandleFunc("GET /api/v1/vault/catalog", s.vaultCatalog)
	mux.HandleFunc("GET /api/v1/vault/acl", s.vaultACL)
	mux.HandleFunc("POST /api/v1/vault/acl", s.vaultSetACL)
	mux.HandleFunc("POST /api/v1/vault/write", s.vaultWrite)
	mux.HandleFunc("POST /api/v1/vault/reveal", s.vaultReveal)
}
func (s *identity) vaultStatus(w http.ResponseWriter, r *http.Request) {
	u, _, ok := s.session(w, r)
	if !ok {
		return
	}
	s.vaultMu.Lock()
	defer s.vaultMu.Unlock()
	status := s.vaultAvailability(r.Context())
	status.CanInitialize = status.CanInitialize && u.InstanceAdmin
	jsonResponse(w, 200, status)
}
func (s *identity) vaultCatalog(w http.ResponseWriter, r *http.Request) {
	_, digest, ok := s.session(w, r)
	if !ok {
		return
	}
	s.vaultMu.Lock()
	defer s.vaultMu.Unlock()
	if !s.vaultAvailability(r.Context()).Configured {
		failure(w, 503, "vault_disabled")
		return
	}
	q := r.URL.Query()
	org, orgOK := optionalUUID(q.Get("org"))
	offset := 0
	var err error
	if q.Get("offset") != "" {
		offset, err = strconv.Atoi(q.Get("offset"))
	}
	if !orgOK || err != nil || offset < 0 || offset > 100000 {
		failure(w, 400, "invalid_input")
		return
	}
	var out json.RawMessage
	if err = s.pool.QueryRow(r.Context(), "SELECT mirv_vault.catalog($1,$2::uuid,$3)", digest, org, offset).Scan(&out); err != nil {
		kbError(w, err)
		return
	}
	jsonResponse(w, 200, out)
}

// Write accepts a complete replacement of the encrypted KV document.
// A client-supplied stable record UUID and expected revision prevent accidental
// duplicate creation or blind overwrite; ambiguous retries require a refresh.
func (s *identity) vaultWrite(w http.ResponseWriter, r *http.Request) {
	if !s.mutation(w, r) {
		return
	}
	_, digest, ok := s.session(w, r)
	if !ok {
		return
	}
	s.vaultMu.Lock()
	defer s.vaultMu.Unlock()
	if !s.vaultAvailability(r.Context()).Configured {
		failure(w, 503, "vault_disabled")
		return
	}
	var in struct {
		Org      string       `json:"org_id"`
		ID       string       `json:"id"`
		Label    string       `json:"label"`
		Revision *int64       `json:"revision"`
		Fields   []vaultField `json:"fields"`
	}
	if decodeJSONLimit(w, r, &in, 128*1024) != nil || !validVaultRequest(digest, in.Org, in.ID) || in.Revision == nil || *in.Revision < 0 || *in.Revision >= 9007199254740991 {
		failure(w, 400, "invalid_input")
		return
	}
	raw, err := encodeVaultPayload(vaultPayload{in.Fields})
	if err != nil {
		failure(w, 400, "invalid_input")
		return
	}
	defer clear(raw)
	rev, err := s.vault.write(r.Context(), digest, in.Org, in.ID, *in.Revision, in.Label, raw)
	if err != nil {
		vaultHTTPError(w, err)
		return
	}
	jsonResponse(w, 200, map[string]any{"id": in.ID, "revision": rev})
}

// Disclosure is a same-origin, explicit POST for exactly one record.
// Neither list loading nor MCP credentials invoke this handler.
func (s *identity) vaultReveal(w http.ResponseWriter, r *http.Request) {
	if !s.mutation(w, r) {
		return
	}
	_, digest, ok := s.session(w, r)
	if !ok {
		return
	}
	s.vaultMu.Lock()
	defer s.vaultMu.Unlock()
	if !s.vaultAvailability(r.Context()).Configured {
		failure(w, 503, "vault_disabled")
		return
	}
	var in struct {
		Org      string `json:"org_id"`
		ID       string `json:"id"`
		Purpose  string `json:"purpose"`
		Document string `json:"document_id"`
	}
	if decodeJSON(w, r, &in) != nil || !validVaultRequest(digest, in.Org, in.ID) || (in.Purpose != "view" && in.Purpose != "copy") {
		failure(w, 400, "invalid_input")
		return
	}
	raw, err := s.vault.revealLinked(r.Context(), digest, in.Org, in.ID, in.Purpose, in.Document)
	if err != nil {
		vaultHTTPError(w, err)
		return
	}
	defer clear(raw)
	var p vaultPayload
	if json.Unmarshal(raw, &p) != nil {
		failure(w, 503, "unavailable")
		return
	}
	checked, err := encodeVaultPayload(p)
	if err != nil {
		failure(w, 503, "unavailable")
		return
	}
	defer clear(checked)
	jsonResponse(w, 200, json.RawMessage(checked))
}
func vaultHTTPError(w http.ResponseWriter, err error) {
	if errors.Is(err, errVaultEnvelope) {
		failure(w, 400, "invalid_input")
		return
	}
	kbError(w, err)
}

func (s *identity) vaultACL(w http.ResponseWriter, r *http.Request) {
	_, digest, ok := s.session(w, r)
	if !ok {
		return
	}
	s.vaultMu.Lock()
	defer s.vaultMu.Unlock()
	if !s.vaultAvailability(r.Context()).Configured {
		failure(w, 503, "vault_disabled")
		return
	}
	q := r.URL.Query()
	org, id := q.Get("org"), q.Get("id")
	offset := 0
	var err error
	if q.Get("offset") != "" {
		offset, err = strconv.Atoi(q.Get("offset"))
	}
	if !validVaultRequest(digest, org, id) || err != nil || offset < 0 || offset > 100000 {
		failure(w, 400, "invalid_input")
		return
	}
	var out json.RawMessage
	if err = s.pool.QueryRow(r.Context(), "SELECT mirv_vault.acl($1,$2::uuid,$3::uuid,$4)", digest, org, id, offset).Scan(&out); err != nil {
		vaultHTTPError(w, err)
		return
	}
	jsonResponse(w, 200, out)
}

func (s *identity) vaultSetACL(w http.ResponseWriter, r *http.Request) {
	if !s.mutation(w, r) {
		return
	}
	_, digest, ok := s.session(w, r)
	if !ok {
		return
	}
	s.vaultMu.Lock()
	defer s.vaultMu.Unlock()
	if !s.vaultAvailability(r.Context()).Configured {
		failure(w, 503, "vault_disabled")
		return
	}
	var in struct {
		Org         string `json:"org_id"`
		ID          string `json:"id"`
		User        string `json:"user_id"`
		Permissions *int   `json:"permissions"`
		Version     int64  `json:"version"`
	}
	if decodeJSON(w, r, &in) != nil || !validVaultRequest(digest, in.Org, in.ID) || in.Permissions == nil || *in.Permissions < 0 || *in.Permissions > 15 || in.Version < 1 || in.Version >= 9007199254740991 {
		failure(w, 400, "invalid_input")
		return
	}
	if _, err := vaultUUID(in.User); err != nil {
		failure(w, 400, "invalid_input")
		return
	}
	var version int64
	if err := s.pool.QueryRow(r.Context(), "SELECT mirv_vault.set_grant($1,$2::uuid,$3::uuid,$4::uuid,$5,$6)", digest, in.Org, in.ID, in.User, *in.Permissions, in.Version).Scan(&version); err != nil {
		vaultHTTPError(w, err)
		return
	}
	jsonResponse(w, 200, map[string]int64{"version": version})
}

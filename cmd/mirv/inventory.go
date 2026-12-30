// SPDX-License-Identifier: AGPL-3.0-or-later
package main

import (
	"encoding/json"
	"net/http"
	"strings"
)

func (s *identity) registerInventory(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/v1/inventory/assets", s.inventoryList)
	mux.HandleFunc("GET /api/v1/inventory/assets/{id}/links", s.inventoryLinks)
	mux.HandleFunc("GET /api/v1/inventory/assets/{id}/link-targets", s.inventoryLinks)
	mux.HandleFunc("POST /api/v1/inventory/link", s.inventoryLinkWrite)
	mux.HandleFunc("GET /api/v1/inventory/export", s.exportCards)
	mux.HandleFunc("POST /api/v1/inventory/import", s.importCards)
	mux.HandleFunc("GET /api/v1/inventory/software/expiring", s.softwareExpiring)
	mux.HandleFunc("GET /api/v1/inventory/assets/{id}", s.inventoryDetail)
	mux.HandleFunc("GET /api/v1/inventory/assets/{id}/history", s.inventoryDetail)
	mux.HandleFunc("GET /api/v1/inventory/assets/{id}/agent", s.inventoryAgentContext)
	mux.HandleFunc("POST /api/v1/inventory/write", s.inventoryWrite)
	mux.HandleFunc("GET /api/v1/inventory/assets/{id}/components", s.inventoryRelated)
	mux.HandleFunc("GET /api/v1/inventory/assets/{id}/targets", s.inventoryRelated)
	mux.HandleFunc("POST /api/v1/inventory/lifecycle", s.inventoryLifecycle)
	mux.HandleFunc("GET /api/v1/inventory/stock", s.stockList)
	mux.HandleFunc("GET /api/v1/inventory/stock/{id}", s.stockDetail)
	mux.HandleFunc("GET /api/v1/inventory/stock/{id}/lots", s.stockDetail)
	mux.HandleFunc("GET /api/v1/inventory/stock/{id}/history", s.stockDetail)
	mux.HandleFunc("POST /api/v1/inventory/stock/write", s.stockWrite)
}

func (s *identity) inventoryList(w http.ResponseWriter, r *http.Request) {
	_, digest, ok := s.session(w, r)
	if !ok {
		return
	}
	q := r.URL.Query()
	org, valid := optionalUUID(q.Get("org"))
	offset, pageValid := pageOffset(r)
	for _, key := range []string{"unassigned", "archived", "stock"} {
		if v := q.Get(key); v != "" && v != "0" && v != "1" {
			failure(w, 400, "invalid_input")
			return
		}
	}
	unassigned := q.Get("unassigned") == "1"
	if !valid || !pageValid || (unassigned && org != nil) || len([]rune(q.Get("q"))) > 255 || strings.ContainsRune(q.Get("q"), 0) {
		failure(w, 400, "invalid_input")
		return
	}
	var out json.RawMessage
	if err := s.pool.QueryRow(r.Context(), "SELECT mirv_inv.read($1,$2::uuid,$3,$4,$5,$6,$7,$8,$9)", digest, org, unassigned, q.Get("archived") == "1", q.Get("stock") == "1", q.Get("kind"), q.Get("allocation"), q.Get("q"), offset).Scan(&out); err != nil {
		kbError(w, err)
		return
	}
	jsonResponse(w, 200, out)
}
func (s *identity) inventoryDetail(w http.ResponseWriter, r *http.Request) {
	_, digest, ok := s.session(w, r)
	if !ok {
		return
	}
	id := r.PathValue("id")
	offset, valid := pageOffset(r)
	if !valid || !orgIDPattern.MatchString(id) {
		failure(w, 400, "invalid_input")
		return
	}
	history := strings.HasSuffix(r.URL.Path, "/history")
	var out json.RawMessage
	if err := s.pool.QueryRow(r.Context(), "SELECT mirv_inv.detail($1,$2::uuid,$3,$4)", digest, id, history, offset).Scan(&out); err != nil {
		kbError(w, err)
		return
	}
	jsonResponse(w, 200, out)
}
func (s *identity) inventoryWrite(w http.ResponseWriter, r *http.Request) {
	if !s.mutation(w, r) {
		return
	}
	_, digest, ok := s.session(w, r)
	if !ok {
		return
	}
	var in struct {
		OrgID   string             `json:"org_id"`
		ID      string             `json:"id"`
		Action  string             `json:"action"`
		Version int                `json:"version"`
		Key     string             `json:"request_key"`
		Fields  map[string]*string `json:"fields"`
	}
	if decodeJSONLimit(w, r, &in, 32768) != nil || !orgIDPattern.MatchString(in.OrgID) || !keyPattern.MatchString(in.Key) || in.Version < 0 || in.Version >= 2147483647 {
		failure(w, 400, "invalid_input")
		return
	}
	id, valid := optionalUUID(in.ID)
	if !valid {
		failure(w, 400, "invalid_input")
		return
	}
	if in.Fields == nil {
		in.Fields = map[string]*string{}
	}
	for k, v := range in.Fields {
		if strings.ContainsRune(k, 0) || (v != nil && strings.ContainsRune(*v, 0)) {
			failure(w, 400, "invalid_input")
			return
		}
	}
	fields, err := json.Marshal(in.Fields)
	if err != nil {
		failure(w, 400, "invalid_input")
		return
	}
	var out json.RawMessage
	if err = s.pool.QueryRow(r.Context(), "SELECT mirv_inv.write($1,$2::uuid,$3::uuid,$4,$5,$6,$7::jsonb)", digest, in.OrgID, id, in.Action, in.Version, in.Key, fields).Scan(&out); err != nil {
		kbError(w, err)
		return
	}
	jsonResponse(w, 200, out)
}

func (s *identity) inventoryRelated(w http.ResponseWriter, r *http.Request) {
	_, digest, ok := s.session(w, r)
	if !ok {
		return
	}
	id := r.PathValue("id")
	offset, valid := pageOffset(r)
	query := r.URL.Query().Get("q")
	if !valid || !orgIDPattern.MatchString(id) || len([]rune(query)) > 255 || strings.ContainsRune(query, 0) {
		failure(w, 400, "invalid_input")
		return
	}
	var out json.RawMessage
	if err := s.pool.QueryRow(r.Context(), "SELECT mirv_inv.related($1,$2::uuid,$3,$4,$5)", digest, id, strings.HasSuffix(r.URL.Path, "/targets"), query, offset).Scan(&out); err != nil {
		kbError(w, err)
		return
	}
	jsonResponse(w, 200, out)
}

func (s *identity) inventoryLifecycle(w http.ResponseWriter, r *http.Request) {
	if !s.mutation(w, r) {
		return
	}
	_, digest, ok := s.session(w, r)
	if !ok {
		return
	}
	var in struct {
		OrgID   string          `json:"org_id"`
		ID      string          `json:"id"`
		Action  string          `json:"action"`
		Version int             `json:"version"`
		Key     string          `json:"request_key"`
		Fields  json.RawMessage `json:"fields"`
	}
	if decodeJSONLimit(w, r, &in, 1048576) != nil || !orgIDPattern.MatchString(in.OrgID) || !orgIDPattern.MatchString(in.ID) || !keyPattern.MatchString(in.Key) || in.Version < 1 || in.Version >= 2147483647 || len(in.Fields) == 0 {
		failure(w, 400, "invalid_input")
		return
	}
	var out json.RawMessage
	query := "SELECT mirv_inv.lifecycle($1,$2::uuid,$3::uuid,$4,$5,$6,$7::jsonb)"
	if in.Action == "transfer" {
		query = "SELECT mirv_inv.transfer($1,$2::uuid,$3::uuid,$4,$5,$6,$7::jsonb)"
	}
	if err := s.pool.QueryRow(r.Context(), query, digest, in.OrgID, in.ID, in.Version, in.Key, in.Action, in.Fields).Scan(&out); err != nil {
		kbError(w, err)
		return
	}
	jsonResponse(w, 200, out)
}

func (s *identity) softwareExpiring(w http.ResponseWriter, r *http.Request) {
	_, digest, ok := s.session(w, r)
	if !ok {
		return
	}
	var out json.RawMessage
	if err := s.pool.QueryRow(r.Context(), "SELECT mirv_inv.expiring_software($1)", digest).Scan(&out); err != nil {
		kbError(w, err)
		return
	}
	jsonResponse(w, 200, out)
}

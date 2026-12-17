// SPDX-License-Identifier: AGPL-3.0-or-later
package main

import (
	"encoding/json"
	"net/http"
	"strings"
)

func (s *identity) stockList(w http.ResponseWriter, r *http.Request) {
	_, digest, ok := s.session(w, r)
	if !ok {
		return
	}
	q := r.URL.Query()
	org, valid := optionalUUID(q.Get("org"))
	offset, pageValid := pageOffset(r)
	for _, key := range []string{"unassigned", "archived", "low"} {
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
	if err := s.pool.QueryRow(r.Context(), "SELECT mirv_inv.stock_read($1,$2::uuid,$3,$4,$5,$6,$7)", digest, org, unassigned, q.Get("archived") == "1", q.Get("q"), offset, q.Get("low") == "1").Scan(&out); err != nil {
		kbError(w, err)
		return
	}
	jsonResponse(w, 200, out)
}
func (s *identity) stockDetail(w http.ResponseWriter, r *http.Request) {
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
	view := "detail"
	if strings.HasSuffix(r.URL.Path, "/lots") {
		view = "lots"
	} else if strings.HasSuffix(r.URL.Path, "/history") {
		view = "history"
	}
	var out json.RawMessage
	if err := s.pool.QueryRow(r.Context(), "SELECT mirv_inv.stock_detail($1,$2::uuid,$3,$4)", digest, id, view, offset).Scan(&out); err != nil {
		kbError(w, err)
		return
	}
	jsonResponse(w, 200, out)
}
func (s *identity) stockWrite(w http.ResponseWriter, r *http.Request) {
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
		Version int                `json:"version"`
		Action  string             `json:"action"`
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
	if err = s.pool.QueryRow(r.Context(), "SELECT mirv_inv.stock_write($1,$2::uuid,$3::uuid,$4,$5,$6,$7::jsonb)", digest, in.OrgID, id, in.Version, in.Key, in.Action, fields).Scan(&out); err != nil {
		kbError(w, err)
		return
	}
	jsonResponse(w, 200, out)
}

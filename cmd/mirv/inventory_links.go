// SPDX-License-Identifier: AGPL-3.0-or-later
package main

import (
	"encoding/json"
	"net/http"
	"strings"
)

func (s *identity) inventoryLinks(w http.ResponseWriter, r *http.Request) {
	_, digest, ok := s.session(w, r)
	if !ok {
		return
	}
	id := r.PathValue("id")
	offset, valid := pageOffset(r)
	q := r.URL.Query().Get("q")
	kind := r.URL.Query().Get("kind")
	if !valid || !orgIDPattern.MatchString(id) || len([]rune(q)) > 255 || strings.ContainsRune(q, 0) {
		failure(w, 400, "invalid_input")
		return
	}
	var out json.RawMessage
	if e := s.pool.QueryRow(r.Context(), "SELECT mirv_inv.read_links($1,$2::uuid,$3,$4,$5,$6)", digest, id, kind, q, offset, strings.HasSuffix(r.URL.Path, "/link-targets")).Scan(&out); e != nil {
		kbError(w, e)
		return
	}
	jsonResponse(w, 200, out)
}
func (s *identity) inventoryLinkWrite(w http.ResponseWriter, r *http.Request) {
	if !s.mutation(w, r) {
		return
	}
	_, digest, ok := s.session(w, r)
	if !ok {
		return
	}
	var in struct {
		Source        string `json:"id"`
		Version       int    `json:"version"`
		Target        string `json:"target_id"`
		TargetVersion *int64 `json:"target_version"`
		Kind          string `json:"kind"`
		Action        string `json:"action"`
		Key           string `json:"request_key"`
	}
	if decodeJSONLimit(w, r, &in, 8192) != nil || !orgIDPattern.MatchString(in.Source) || !orgIDPattern.MatchString(in.Target) || !keyPattern.MatchString(in.Key) || in.Version < 1 || in.Version >= 2147483647 {
		failure(w, 400, "invalid_input")
		return
	}
	var out json.RawMessage
	if e := s.pool.QueryRow(r.Context(), "SELECT mirv_inv.write_link($1,$2::uuid,$3,$4::uuid,$5,$6,$7,$8)", digest, in.Source, in.Version, in.Target, in.TargetVersion, in.Kind, in.Action, in.Key).Scan(&out); e != nil {
		kbError(w, e)
		return
	}
	jsonResponse(w, 200, out)
}

// SPDX-License-Identifier: AGPL-3.0-or-later
package main

import (
	"encoding/json"
	"net/http"
	"strings"
)

func directoryKind(k string) bool { return k == "staff" || k == "department" || k == "location" }
func (s *identity) directoryRead(w http.ResponseWriter, r *http.Request) {
	_, digest, ok := s.session(w, r)
	if !ok {
		return
	}
	q := r.URL.Query()
	org, ok := optionalUUID(q.Get("org"))
	book, bok := optionalUUID(q.Get("book"))
	n, nok := pageOffset(r)
	archive := q.Get("archived")
	kind := q.Get("kind")
	all := q.Get("all") == "1"
	if !ok || !bok || !nok || (all && (org != nil || book != nil)) || (!all && (org == nil) == (book == nil)) || !directoryKind(kind) || (archive != "" && archive != "0" && archive != "1") || len([]rune(q.Get("q"))) > 255 {
		failure(w, 400, "invalid_input")
		return
	}
	var out json.RawMessage
	if e := s.pool.QueryRow(r.Context(), "SELECT mirv_dir.read($1,$2::uuid,$3::uuid,$4,$5,$6,$7)", digest, org, book, kind, archive == "1", q.Get("q"), n).Scan(&out); e != nil {
		kbError(w, e)
		return
	}
	jsonResponse(w, 200, out)
}
func (s *identity) directoryUnassigned(w http.ResponseWriter, r *http.Request) {
	_, digest, ok := s.session(w, r)
	if !ok {
		return
	}
	var out json.RawMessage
	if e := s.pool.QueryRow(r.Context(), "SELECT mirv_dir.unassigned($1)", digest).Scan(&out); e != nil {
		kbError(w, e)
		return
	}
	jsonResponse(w, 200, out)
}
func (s *identity) directoryWrite(w http.ResponseWriter, r *http.Request) {
	if !s.mutation(w, r) {
		return
	}
	_, digest, ok := s.session(w, r)
	if !ok {
		return
	}
	var in struct {
		Org      string `json:"org_id"`
		Action   string `json:"action"`
		ID       string `json:"id"`
		Kind     string `json:"kind"`
		Name     string `json:"name"`
		Code     string `json:"code"`
		Parent   string `json:"parent_id"`
		Position string `json:"position"`
		Contact  string `json:"contact"`
		Notes    string `json:"notes"`
		Version  int    `json:"version"`
		Key      string `json:"request_key"`
	}
	if decodeJSONLimit(w, r, &in, 32768) != nil || !orgIDPattern.MatchString(in.Org) || !directoryKind(in.Kind) || !keyPattern.MatchString(in.Key) || in.Version < 0 || in.Version >= 2147483647 {
		failure(w, 400, "invalid_input")
		return
	}
	id, ok := optionalUUID(in.ID)
	parent, pok := optionalUUID(in.Parent)
	if !ok || !pok {
		failure(w, 400, "invalid_input")
		return
	}
	for _, v := range []string{in.Name, in.Code, in.Position, in.Contact, in.Notes} {
		if strings.ContainsRune(v, 0) {
			failure(w, 400, "invalid_input")
			return
		}
	}
	var out json.RawMessage
	if e := s.pool.QueryRow(r.Context(), "SELECT mirv_dir.write($1,$2::uuid,$3,$4::uuid,$5,$6,$7,$8::uuid,$9,$10,$11,$12,$13)", digest, in.Org, in.Action, id, in.Kind, strings.TrimSpace(in.Name), strings.TrimSpace(in.Code), parent, strings.TrimSpace(in.Position), strings.TrimSpace(in.Contact), in.Notes, in.Version, in.Key).Scan(&out); e != nil {
		kbError(w, e)
		return
	}
	jsonResponse(w, 200, out)
}
func (s *identity) directoryAssign(w http.ResponseWriter, r *http.Request) {
	if !s.mutation(w, r) {
		return
	}
	_, digest, ok := s.session(w, r)
	if !ok {
		return
	}
	var in struct {
		Book string `json:"book_id"`
		Org  string `json:"org_id"`
	}
	if decodeJSON(w, r, &in) != nil || !orgIDPattern.MatchString(in.Book) || !orgIDPattern.MatchString(in.Org) {
		failure(w, 400, "invalid_input")
		return
	}
	if _, e := s.pool.Exec(r.Context(), "SELECT mirv_dir.assign($1,$2::uuid,$3::uuid)", digest, in.Book, in.Org); e != nil {
		kbError(w, e)
		return
	}
	jsonResponse(w, 200, map[string]string{"status": "ok"})
}

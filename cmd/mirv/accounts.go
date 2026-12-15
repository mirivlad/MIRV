// SPDX-License-Identifier: AGPL-3.0-or-later
package main

import (
	"encoding/json"
	"net/http"
	"strconv"
	"strings"
)

func pageOffset(r *http.Request) (int, bool) {
	v := r.URL.Query().Get("offset")
	if v == "" {
		return 0, true
	}
	n, e := strconv.Atoi(v)
	return n, e == nil && n >= 0 && n <= 100000
}
func (s *identity) accounts(w http.ResponseWriter, r *http.Request) {
	u, digest, ok := s.session(w, r)
	if !ok {
		return
	}
	if !u.InstanceAdmin {
		failure(w, 403, "forbidden")
		return
	}
	n, ok := pageOffset(r)
	q := r.URL.Query().Get("q")
	if !ok || len([]rune(q)) > 255 {
		failure(w, 400, "invalid_input")
		return
	}
	var out json.RawMessage
	if err := s.pool.QueryRow(r.Context(), "SELECT mirv_auth.directory($1,$2,$3)", digest, q, n).Scan(&out); err != nil {
		kbError(w, err)
		return
	}
	jsonResponse(w, 200, out)
}
func (s *identity) accountCreate(w http.ResponseWriter, r *http.Request) {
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
		Username    string `json:"username"`
		DisplayName string `json:"display_name"`
		Password    string `json:"password"`
		RequestKey  string `json:"request_key"`
	}
	if decodeJSON(w, r, &in) != nil {
		failure(w, 400, "invalid_input")
		return
	}
	in.DisplayName = strings.TrimSpace(in.DisplayName)
	if !usernamePattern.MatchString(in.Username) || in.DisplayName == "" || len([]rune(in.DisplayName)) > 255 || len(in.Password) < 12 || len(in.Password) > 1024 || !keyPattern.MatchString(in.RequestKey) {
		failure(w, 400, "invalid_input")
		return
	}
	select {
	case s.slots <- struct{}{}:
		defer func() { <-s.slots }()
	default:
		failure(w, 429, "try_later")
		return
	}
	encoded, err := hashPassword(in.Password)
	if err != nil {
		failure(w, 503, "unavailable")
		return
	}
	var out json.RawMessage
	if err = s.pool.QueryRow(r.Context(), "SELECT mirv_auth.account_create($1,$2,$3,$4,$5)", digest, in.Username, in.DisplayName, encoded, in.RequestKey).Scan(&out); err != nil {
		kbError(w, err)
		return
	}
	jsonResponse(w, 200, out)
}
func (s *identity) accountChange(w http.ResponseWriter, r *http.Request) {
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
		Action      string `json:"action"`
		DisplayName string `json:"display_name"`
	}
	id := r.PathValue("id")
	if !orgIDPattern.MatchString(id) || decodeJSON(w, r, &in) != nil || len([]rune(in.DisplayName)) > 255 {
		failure(w, 400, "invalid_input")
		return
	}
	if _, err := s.pool.Exec(r.Context(), "SELECT mirv_auth.account_change($1,$2::uuid,$3,$4)", digest, id, in.Action, in.DisplayName); err != nil {
		kbError(w, err)
		return
	}
	jsonResponse(w, 200, map[string]string{"status": "ok"})
}
func (s *identity) members(w http.ResponseWriter, r *http.Request) {
	_, digest, ok := s.session(w, r)
	if !ok {
		return
	}
	id := r.PathValue("id")
	n, ok := pageOffset(r)
	if !ok || !orgIDPattern.MatchString(id) {
		failure(w, 400, "invalid_input")
		return
	}
	var out json.RawMessage
	if err := s.pool.QueryRow(r.Context(), "SELECT mirv_auth.members($1,$2::uuid,$3)", digest, id, n).Scan(&out); err != nil {
		kbError(w, err)
		return
	}
	jsonResponse(w, 200, out)
}
func (s *identity) memberChange(w http.ResponseWriter, r *http.Request) {
	if !s.mutation(w, r) {
		return
	}
	_, digest, ok := s.session(w, r)
	if !ok {
		return
	}
	var in struct {
		Username string `json:"username"`
		Role     string `json:"role"`
		Expected string `json:"expected"`
	}
	id := r.PathValue("id")
	if !orgIDPattern.MatchString(id) || decodeJSON(w, r, &in) != nil || !usernamePattern.MatchString(in.Username) {
		failure(w, 400, "invalid_input")
		return
	}
	if _, err := s.pool.Exec(r.Context(), "SELECT mirv_auth.member_change($1,$2::uuid,$3,$4,$5)", digest, id, in.Username, in.Role, in.Expected); err != nil {
		kbError(w, err)
		return
	}
	jsonResponse(w, 200, map[string]string{"status": "ok"})
}

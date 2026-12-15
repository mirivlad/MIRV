// SPDX-License-Identifier: AGPL-3.0-or-later
package main

import "net/http"

func (s *identity) changePassword(w http.ResponseWriter, r *http.Request) {
	if !s.mutation(w, r) {
		return
	}
	u, digest, ok := s.session(w, r)
	if !ok {
		return
	}
	target := r.PathValue("id")
	if target != "" && (!orgIDPattern.MatchString(target) || target == u.ID) {
		failure(w, 400, "invalid_input")
		return
	}
	if target != "" && !u.InstanceAdmin {
		failure(w, 403, "forbidden")
		return
	}
	var in struct {
		Current string `json:"current_password"`
		New     string `json:"new_password"`
	}
	if decodeJSON(w, r, &in) != nil || len(in.Current) < 1 || len(in.Current) > 1024 || len(in.New) < 12 || len(in.New) > 1024 || in.Current == in.New {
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
	var allowed bool
	if err := s.pool.QueryRow(r.Context(), "SELECT mirv_auth.consume_login_budget()").Scan(&allowed); err != nil {
		failure(w, 503, "unavailable")
		return
	}
	if !allowed {
		failure(w, 429, "try_later")
		return
	}
	var encoded string
	if err := s.pool.QueryRow(r.Context(), "SELECT password_hash FROM mirv_auth.lookup_login($1)", u.Username).Scan(&encoded); err != nil {
		failure(w, 401, "unauthenticated")
		return
	}
	if !verifyPassword(in.Current, encoded) {
		failure(w, 403, "invalid_credentials")
		return
	}
	next, err := hashPassword(in.New)
	if err != nil {
		failure(w, 503, "unavailable")
		return
	}
	var id any
	if target != "" {
		id = target
	}
	if _, err = s.pool.Exec(r.Context(), "SELECT mirv_auth.password_change($1,$2::uuid,$3,$4)", digest, id, encoded, next); err != nil {
		kbError(w, err)
		return
	}
	if target == "" {
		s.setCookie(w, "", -1)
	}
	jsonResponse(w, 200, map[string]string{"status": "ok"})
}

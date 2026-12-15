// SPDX-License-Identifier: AGPL-3.0-or-later
package main

import (
	"encoding/json"
	"net/http"
	"strings"
)

func (s *identity) kbTemplate(w http.ResponseWriter, r *http.Request) {
	if !s.mutation(w, r) {
		return
	}
	_, digest, ok := s.session(w, r)
	if !ok {
		return
	}
	var in struct {
		Action     string `json:"action"`
		ID         string `json:"id"`
		Title      string `json:"title"`
		Version    int    `json:"version"`
		RequestKey string `json:"request_key"`
	}
	if decodeJSON(w, r, &in) != nil || !orgIDPattern.MatchString(in.ID) || in.Version < 1 || in.Version >= 2147483647 || !keyPattern.MatchString(in.RequestKey) || len([]rune(in.Title)) > 255 {
		failure(w, 400, "invalid_input")
		return
	}
	var out json.RawMessage
	if err := s.pool.QueryRow(r.Context(), "SELECT mirv_kb.template_write($1,$2,$3::uuid,$4,$5,$6)", digest, in.Action, in.ID, strings.TrimSpace(in.Title), in.Version, in.RequestKey).Scan(&out); err != nil {
		kbError(w, err)
		return
	}
	jsonResponse(w, 200, out)
}

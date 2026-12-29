// SPDX-License-Identifier: AGPL-3.0-or-later
package main

import (
	"encoding/json"
	"net/http"
)

func (s *identity) agentEnrollmentsList(w http.ResponseWriter, r *http.Request) {
	_, digest, ok := s.session(w, r)
	if !ok {
		return
	}
	offset, valid := queryOffsetValid(r.URL.Query().Get("offset"))
	if !valid {
		failure(w, 400, "invalid_input")
		return
	}
	var out json.RawMessage
	if err := s.pool.QueryRow(r.Context(), "SELECT mirv_agent.enrollments_list($1,$2)", digest, offset).Scan(&out); err != nil {
		kbError(w, err)
		return
	}
	jsonResponse(w, 200, out)
}

func (s *identity) agentEnrollmentApprove(w http.ResponseWriter, r *http.Request) {
	if !s.mutation(w, r) {
		return
	}
	_, digest, ok := s.session(w, r)
	if !ok {
		return
	}
	id := r.PathValue("id")
	var in struct {
		OrgID      string `json:"org_id"`
		RequestKey string `json:"request_key"`
	}
	if !agentDecodeJSON(w, r, &in, 8192) {
		return
	}
	if !orgIDPattern.MatchString(id) || !orgIDPattern.MatchString(in.OrgID) || !keyPattern.MatchString(in.RequestKey) {
		failure(w, 400, "invalid_input")
		return
	}
	var out json.RawMessage
	if err := s.pool.QueryRow(r.Context(), "SELECT mirv_agent.enrollment_approve($1,$2::uuid,$3::uuid,$4)",
		digest, id, in.OrgID, in.RequestKey).Scan(&out); err != nil {
		kbError(w, err)
		return
	}
	jsonResponse(w, 200, out)
}

func (s *identity) agentEnrollmentReject(w http.ResponseWriter, r *http.Request) {
	if !s.mutation(w, r) {
		return
	}
	_, digest, ok := s.session(w, r)
	if !ok {
		return
	}
	id := r.PathValue("id")
	var in struct {
		RequestKey string `json:"request_key"`
	}
	if !agentDecodeJSON(w, r, &in, 8192) {
		return
	}
	if !orgIDPattern.MatchString(id) || !keyPattern.MatchString(in.RequestKey) {
		failure(w, 400, "invalid_input")
		return
	}
	var out json.RawMessage
	if err := s.pool.QueryRow(r.Context(), "SELECT mirv_agent.enrollment_reject($1,$2::uuid,$3)",
		digest, id, in.RequestKey).Scan(&out); err != nil {
		kbError(w, err)
		return
	}
	jsonResponse(w, 200, out)
}

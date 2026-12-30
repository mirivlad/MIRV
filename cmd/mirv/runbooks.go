// SPDX-License-Identifier: AGPL-3.0-or-later
package main

import (
	"encoding/json"
	"errors"
	"github.com/jackc/pgx/v5/pgconn"
	"net/http"
	"strconv"
	"strings"
)

func kbError(w http.ResponseWriter, err error) {
	var pe *pgconn.PgError
	if errors.As(err, &pe) {
		switch pe.Code {
		case "42501":
			failure(w, 403, "forbidden")
			return
		case "22023", "22P02", "22007", "22008", "22003", "22P05", "23514":
			failure(w, 400, "invalid_input")
			return
		case "23505":
			switch pe.ConstraintName {
			case "inv_assets_serial_unique":
				failure(w, 409, "duplicate_serial_number")
			case "inv_assets_inventory_unique":
				failure(w, 409, "duplicate_inventory_number")
			default:
				failure(w, 409, "request_key_conflict")
			}
			return
		case "M0040":
			failure(w, 409, "duplicate_serial_number")
			return
		case "M0041":
			failure(w, 409, "duplicate_inventory_number")
			return
		case "M0010":
			failure(w, 404, "not_found")
			return
		case "M0030":
			failure(w, 403, "organization_archived")
			return
		case "M0031":
			failure(w, 401, "invalid_credential")
			return
		case "M0034":
			failure(w, 409, "snapshot_conflict")
			return
		case "M0035":
			failure(w, 409, "result_conflict")
			return
		case "M0036":
			failure(w, 401, "invalid_registration_key")
			return
		case "M0038":
			failure(w, 429, "rate_limited")
			return
		case "M0042":
			failure(w, 401, "invalid_enrollment_challenge")
			return
		case "M0043":
			failure(w, 400, "organization_required")
			return
		case "M0015":
			failure(w, 410, "request_unavailable")
			return
		case "M0029":
			failure(w, 409, "ambiguous_stock_destination")
			return
		case "M0028":
			failure(w, 409, "insufficient_stock")
			return
		case "M0027":
			failure(w, 409, "foreign_vault_reference")
			return
		case "M0025":
			failure(w, 409, "invalid_parent")
			return
		case "M0026":
			failure(w, 409, "active_dependents")
			return
		case "M0020":
			failure(w, 409, "owner_required")
			return
		case "M0024":
			failure(w, 409, "template_unavailable")
			return
		case "M0023":
			failure(w, 409, "credential_changed")
			return
		case "M0022":
			failure(w, 409, "invalid_member")
			return
		case "M0021":
			failure(w, 409, "account_disabled")
			return
		case "M0014":
			failure(w, 409, "lifecycle_conflict")
			return
		case "M0013":
			failure(w, 409, "attachment_quota")
			return
		case "M0011":
			failure(w, 409, "revision_conflict")
			return
		}
	}
	failure(w, 503, "unavailable")
}
func optionalUUID(v string) (any, bool) {
	if v == "" {
		return nil, true
	}
	return v, orgIDPattern.MatchString(v)
}
func (s *identity) kbRead(w http.ResponseWriter, r *http.Request) {
	_, digest, ok := s.session(w, r)
	if !ok {
		return
	}
	q := r.URL.Query()
	kind := r.PathValue("kind")
	id, ok := optionalUUID(q.Get("id"))
	scope, ok2 := optionalUUID(q.Get("org"))
	offset := 0
	var err error
	if q.Get("offset") != "" {
		offset, err = strconv.Atoi(q.Get("offset"))
	}
	if !ok || !ok2 || err != nil || offset < 0 || offset > 100000 || len([]rune(q.Get("q"))) > 512 {
		failure(w, 400, "invalid_input")
		return
	}
	if outside := q.Get("outside"); outside != "" {
		if outside != "1" || scope != nil || (kind != "collections" && kind != "archived-collections" && kind != "documents" && kind != "archived-documents") {
			failure(w, 400, "invalid_input")
			return
		}
		kind = "outside-" + kind
	} else if strings.HasPrefix(kind, "outside-") {
		failure(w, 400, "invalid_input")
		return
	}
	var out json.RawMessage
	err = s.pool.QueryRow(r.Context(), "SELECT mirv_kb.read($1,$2,$3::uuid,$4,$5::uuid,$6)", digest, kind, id, q.Get("q"), scope, offset).Scan(&out)
	if err != nil {
		kbError(w, err)
		return
	}
	jsonResponse(w, 200, out)
}
func (s *identity) kbWrite(w http.ResponseWriter, r *http.Request) {
	if !s.mutation(w, r) {
		return
	}
	_, digest, ok := s.session(w, r)
	if !ok {
		return
	}
	var in struct {
		Action       string `json:"action"`
		ID           string `json:"id"`
		CollectionID string `json:"collection_id"`
		OrgID        string `json:"org_id"`
		Title        string `json:"title"`
		Body         string `json:"body"`
		Revision     int    `json:"revision"`
		RequestKey   string `json:"request_key"`
	}
	if decodeJSONLimit(w, r, &in, 7<<20) != nil {
		failure(w, 400, "invalid_input")
		return
	}
	id, ok := optionalUUID(in.ID)
	col, ok2 := optionalUUID(in.CollectionID)
	org, ok3 := optionalUUID(in.OrgID)
	in.Title = strings.TrimSpace(in.Title)
	if !ok || !ok2 || !ok3 || in.Title == "" || len([]rune(in.Title)) > 255 || len(in.Body) > 1048576 || !keyPattern.MatchString(in.RequestKey) {
		failure(w, 400, "invalid_input")
		return
	}
	switch in.Action {
	case "collection.create":
		if org == nil || id != nil || col != nil || in.Body != "" || in.Revision != 0 {
			failure(w, 400, "invalid_input")
			return
		}
	case "collection.create_shared", "collection.create_restricted":
		if org != nil || id != nil || col != nil || in.Body != "" || in.Revision != 0 {
			failure(w, 400, "invalid_input")
			return
		}
	case "collection.assign":
		if org == nil || col == nil || id != nil || in.Body != "" || in.Revision != 0 {
			failure(w, 400, "invalid_input")
			return
		}
	case "document.create":
		if col == nil || id != nil || org != nil || in.Revision != 0 {
			failure(w, 400, "invalid_input")
			return
		}
	case "document.update":
		if id == nil || col != nil || org != nil || in.Revision < 1 || in.Revision >= 2147483647 {
			failure(w, 400, "invalid_input")
			return
		}
	default:
		failure(w, 400, "invalid_input")
		return
	}
	var out json.RawMessage
	err := s.pool.QueryRow(r.Context(), "SELECT mirv_kb.write($1,$2,$3::uuid,$4::uuid,$5::uuid,$6,$7,$8,$9)", digest, in.Action, id, col, org, in.Title, in.Body, in.Revision, in.RequestKey).Scan(&out)
	if err != nil {
		kbError(w, err)
		return
	}
	jsonResponse(w, 200, out)
}

func (s *identity) kbImpact(w http.ResponseWriter, r *http.Request) {
	_, digest, ok := s.session(w, r)
	if !ok {
		return
	}
	id := r.URL.Query().Get("id")
	if !orgIDPattern.MatchString(id) {
		failure(w, 400, "invalid_input")
		return
	}
	var out json.RawMessage
	err := s.pool.QueryRow(r.Context(), "SELECT mirv_kb.purge_impact($1,$2::uuid)", digest, id).Scan(&out)
	if err != nil {
		kbError(w, err)
		return
	}
	jsonResponse(w, 200, out)
}

func (s *identity) kbManage(w http.ResponseWriter, r *http.Request) {
	if !s.mutation(w, r) {
		return
	}
	_, digest, ok := s.session(w, r)
	if !ok {
		return
	}
	var in struct {
		Action      string `json:"action"`
		ID          string `json:"id"`
		Destination string `json:"destination"`
		Name        string `json:"name"`
		Version     int    `json:"version"`
		RequestKey  string `json:"request_key"`
		Confirmed   bool   `json:"confirmed"`
	}
	if decodeJSON(w, r, &in) != nil {
		failure(w, 400, "invalid_input")
		return
	}
	mode := ""
	if in.Action == "collection.move" && (in.Destination == "shared" || in.Destination == "restricted") {
		mode = in.Destination
		in.Destination = ""
	}
	dest, ok := optionalUUID(in.Destination)
	if !ok || !orgIDPattern.MatchString(in.ID) || in.Version < 1 || in.Version >= 2147483647 || !keyPattern.MatchString(in.RequestKey) || len([]rune(in.Name)) > 255 {
		failure(w, 400, "invalid_input")
		return
	}
	var out json.RawMessage
	var err error
	if mode != "" {
		err = s.pool.QueryRow(r.Context(), "SELECT mirv_kb.change_scope($1,$2::uuid,$3,NULL,$4,$5,$6)", digest, in.ID, mode, in.Version, in.Confirmed, in.RequestKey).Scan(&out)
	} else {
		err = s.pool.QueryRow(r.Context(), "SELECT mirv_kb.manage($1,$2,$3::uuid,$4::uuid,$5,$6,$7,$8)", digest, in.Action, in.ID, dest, strings.TrimSpace(in.Name), in.Version, in.RequestKey, in.Confirmed).Scan(&out)
	}
	if err != nil {
		kbError(w, err)
		return
	}
	jsonResponse(w, 200, out)
}

func (s *identity) kbACLRead(w http.ResponseWriter, r *http.Request) {
	_, digest, ok := s.session(w, r)
	if !ok {
		return
	}
	id, kind := r.URL.Query().Get("id"), r.URL.Query().Get("kind")
	if !orgIDPattern.MatchString(id) || (kind != "collection" && kind != "document") {
		failure(w, 400, "invalid_input")
		return
	}
	var out json.RawMessage
	var err error
	if value := r.URL.Query().Get("candidates"); value != "" {
		offset, e := strconv.Atoi(value)
		if e != nil || offset < 0 || offset > 100000 {
			failure(w, 400, "invalid_input")
			return
		}
		err = s.pool.QueryRow(r.Context(), "SELECT mirv_kb.acl_candidates($1,$2,$3::uuid,$4)", digest, kind, id, offset).Scan(&out)
	} else {
		err = s.pool.QueryRow(r.Context(), "SELECT mirv_kb.acl_read($1,$2,$3::uuid)", digest, kind, id).Scan(&out)
	}
	if err != nil {
		kbError(w, err)
		return
	}
	jsonResponse(w, 200, out)
}
func (s *identity) kbACLWrite(w http.ResponseWriter, r *http.Request) {
	if !s.mutation(w, r) {
		return
	}
	_, digest, ok := s.session(w, r)
	if !ok {
		return
	}
	var in struct {
		Kind       string   `json:"kind"`
		ID         string   `json:"id"`
		Restricted *bool    `json:"restricted"`
		Users      []string `json:"users"`
		Editors    []string `json:"editors"`
		Version    int      `json:"version"`
	}
	if decodeJSONLimit(w, r, &in, 65536) != nil || !orgIDPattern.MatchString(in.ID) || (in.Kind != "collection" && in.Kind != "document") || in.Restricted == nil || in.Users == nil || len(in.Users) > 1000 || in.Version < 1 || in.Version >= 2147483647 {
		failure(w, 400, "invalid_input")
		return
	}
	if in.Editors == nil {
		in.Editors = []string{}
	}
	if len(in.Editors) > 1000 {
		failure(w, 400, "invalid_input")
		return
	}
	for _, u := range append(append([]string{}, in.Users...), in.Editors...) {
		if !orgIDPattern.MatchString(u) {
			failure(w, 400, "invalid_input")
			return
		}
	}
	var out json.RawMessage
	if err := s.pool.QueryRow(r.Context(), "SELECT mirv_kb.acl_write($1,$2,$3::uuid,$4,$5::uuid[],$6,$7::uuid[])", digest, in.Kind, in.ID, *in.Restricted, in.Users, in.Version, in.Editors).Scan(&out); err != nil {
		kbError(w, err)
		return
	}
	jsonResponse(w, 200, out)
}

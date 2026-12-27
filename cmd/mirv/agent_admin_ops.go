// SPDX-License-Identifier: AGPL-3.0-or-later
package main

import (
	"bytes"
	"encoding/json"
	"net/http"
	"strings"
)

func agentQuery(q map[string][]string, key string) string {
	if vals := q[key]; len(vals) > 0 {
		return vals[0]
	}
	return ""
}

func (s *identity) agentRequestsList(w http.ResponseWriter, r *http.Request) {
	_, digest, ok := s.session(w, r)
	if !ok {
		return
	}
	q := r.URL.Query()
	org, validOrg := optQueryUUID(q.Get("org_id"))
	agentID, validAgent := optQueryUUID(q.Get("agent_id"))
	offset, validOffset := queryOffsetValid(q.Get("offset"))
	state, kind := q.Get("state"), q.Get("kind")
	validState := state == "" || state == "pending" || state == "running" ||
		state == "succeeded" || state == "failed" || state == "canceled"
	validKind := kind == "" || kind == "inventory" || kind == "config" || kind == "diagnostics" || kind == "update"
	if !validOrg || !validAgent || !validOffset || !validState || !validKind {
		failure(w, 400, "invalid_input")
		return
	}
	var out json.RawMessage
	if err := s.pool.QueryRow(r.Context(), "SELECT mirv_agent.requests_list($1,$2::uuid,$3::uuid,$4,$5,$6)",
		digest, org, agentID, state, kind, offset).Scan(&out); err != nil {
		kbError(w, err)
		return
	}
	jsonResponse(w, 200, out)
}

func (s *identity) agentRequestDetail(w http.ResponseWriter, r *http.Request) {
	_, digest, ok := s.session(w, r)
	if !ok {
		return
	}
	id := r.PathValue("id")
	if !orgIDPattern.MatchString(id) {
		failure(w, 400, "invalid_input")
		return
	}
	var out json.RawMessage
	if err := s.pool.QueryRow(r.Context(), "SELECT mirv_agent.request_detail($1,$2::uuid)", digest, id).Scan(&out); err != nil {
		kbError(w, err)
		return
	}
	jsonResponse(w, 200, out)
}

func agentRequestKey(in string) bool { return keyPattern.MatchString(in) }

func (s *identity) agentRequestCancel(w http.ResponseWriter, r *http.Request) {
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
	if !orgIDPattern.MatchString(id) || !agentRequestKey(in.RequestKey) {
		failure(w, 400, "invalid_input")
		return
	}
	var out json.RawMessage
	if err := s.pool.QueryRow(r.Context(), "SELECT mirv_agent.request_cancel($1,$2::uuid,$3)", digest, id, in.RequestKey).Scan(&out); err != nil {
		kbError(w, err)
		return
	}
	jsonResponse(w, 200, out)
}

func (s *identity) agentRequestsBulk(w http.ResponseWriter, r *http.Request) {
	if !s.mutation(w, r) {
		return
	}
	_, digest, ok := s.session(w, r)
	if !ok {
		return
	}
	var in struct {
		OrgID         string          `json:"org_id"`
		AgentIDs      []string        `json:"agent_ids"`
		Kind          string          `json:"kind"`
		Reason        string          `json:"reason"`
		Payload       json.RawMessage `json:"payload"`
		JitterSeconds *int            `json:"jitter_seconds"`
		RequestKey    string          `json:"request_key"`
	}
	if !agentDecodeJSON(w, r, &in, 96<<10) {
		return
	}
	if !orgIDPattern.MatchString(in.OrgID) || len(in.AgentIDs) < 1 || len(in.AgentIDs) > 100 ||
		(in.Kind != "inventory" && in.Kind != "config" && in.Kind != "diagnostics") ||
		(in.Reason != "" && in.Reason != "bulk") || !agentRequestKey(in.RequestKey) {
		failure(w, 400, "invalid_input")
		return
	}
	seen := make(map[string]bool, len(in.AgentIDs))
	for _, id := range in.AgentIDs {
		if !orgIDPattern.MatchString(id) || seen[strings.ToLower(id)] {
			failure(w, 400, "invalid_input")
			return
		}
		seen[strings.ToLower(id)] = true
	}
	payload, ok := compactObjectJSON(in.Payload, 65536)
	if !ok {
		failure(w, 400, "invalid_input")
		return
	}
	jitter := 0
	if in.JitterSeconds != nil {
		jitter = *in.JitterSeconds
	}
	if jitter < 0 || jitter > 3600 {
		failure(w, 400, "invalid_input")
		return
	}
	var out json.RawMessage
	if err := s.pool.QueryRow(r.Context(), "SELECT mirv_agent.requests_bulk($1,$2::uuid,$3::uuid[],$4,$5,$6::jsonb,$7,$8)",
		digest, in.OrgID, in.AgentIDs, in.Kind, "bulk", payload, jitter, in.RequestKey).Scan(&out); err != nil {
		kbError(w, err)
		return
	}
	jsonResponse(w, 200, out)
}

func (s *identity) agentRequestsCancelBulk(w http.ResponseWriter, r *http.Request) {
	if !s.mutation(w, r) {
		return
	}
	_, digest, ok := s.session(w, r)
	if !ok {
		return
	}
	var in struct {
		IDs        []string `json:"ids"`
		RequestKey string   `json:"request_key"`
	}
	if !agentDecodeJSON(w, r, &in, 32768) {
		return
	}
	if len(in.IDs) < 1 || len(in.IDs) > 100 || !agentRequestKey(in.RequestKey) {
		failure(w, 400, "invalid_input")
		return
	}
	seen := make(map[string]bool, len(in.IDs))
	for _, id := range in.IDs {
		if !orgIDPattern.MatchString(id) || seen[strings.ToLower(id)] {
			failure(w, 400, "invalid_input")
			return
		}
		seen[strings.ToLower(id)] = true
	}
	var out json.RawMessage
	if err := s.pool.QueryRow(r.Context(), "SELECT mirv_agent.requests_cancel_bulk($1,$2::uuid[],$3)", digest, in.IDs, in.RequestKey).Scan(&out); err != nil {
		kbError(w, err)
		return
	}
	jsonResponse(w, 200, out)
}

func (s *identity) agentDiscoveredList(w http.ResponseWriter, r *http.Request) {
	_, digest, ok := s.session(w, r)
	if !ok {
		return
	}
	q := r.URL.Query()
	org, validOrg := optQueryUUID(q.Get("org_id"))
	offset, validOffset := queryOffsetValid(q.Get("offset"))
	match := q.Get("match_state")
	if match == "" {
		match = q.Get("match")
	}
	query := q.Get("q")
	validMatch := match == "" || match == "unmatched" || match == "matched" || match == "ambiguous" || match == "conflict" || match == "ignored"
	if !validOrg || !validOffset || !validMatch || len([]rune(query)) > 255 || strings.ContainsRune(query, 0) {
		failure(w, 400, "invalid_input")
		return
	}
	var out json.RawMessage
	if err := s.pool.QueryRow(r.Context(), "SELECT mirv_agent.discovered_list($1,$2::uuid,$3,$4,$5)",
		digest, org, match, query, offset).Scan(&out); err != nil {
		kbError(w, err)
		return
	}
	jsonResponse(w, 200, out)
}

func (s *identity) agentDiscoveredDetail(w http.ResponseWriter, r *http.Request) {
	_, digest, ok := s.session(w, r)
	if !ok {
		return
	}
	id := r.PathValue("id")
	if !orgIDPattern.MatchString(id) {
		failure(w, 400, "invalid_input")
		return
	}
	var out json.RawMessage
	if err := s.pool.QueryRow(r.Context(), "SELECT mirv_agent.discovered_detail($1,$2::uuid)", digest, id).Scan(&out); err != nil {
		kbError(w, err)
		return
	}
	jsonResponse(w, 200, out)
}

func (s *identity) agentDiscoveredMatch(w http.ResponseWriter, r *http.Request) {
	if !s.mutation(w, r) {
		return
	}
	_, digest, ok := s.session(w, r)
	if !ok {
		return
	}
	id := r.PathValue("id")
	var in struct {
		Action     string  `json:"action"`
		AssetID    *string `json:"asset_id"`
		RequestKey string  `json:"request_key"`
		Version    *int    `json:"version"`
	}
	if !agentDecodeJSON(w, r, &in, 16384) {
		return
	}
	version := 0
	if in.Version != nil {
		version = *in.Version
	}
	if !orgIDPattern.MatchString(id) ||
		(in.Action != "link_existing" && in.Action != "create_asset" && in.Action != "ignore" && in.Action != "unlink") ||
		!agentRequestKey(in.RequestKey) || version < 0 || version > 2147483646 {
		failure(w, 400, "invalid_input")
		return
	}
	var assetArg any
	if in.Action == "link_existing" {
		if in.AssetID == nil || !orgIDPattern.MatchString(*in.AssetID) {
			failure(w, 400, "invalid_input")
			return
		}
		assetArg = *in.AssetID
	} else if in.AssetID != nil && *in.AssetID != "" {
		failure(w, 400, "invalid_input")
		return
	}
	var out json.RawMessage
	if err := s.pool.QueryRow(r.Context(), "SELECT mirv_agent.discovered_match($1,$2::uuid,$3,$4::uuid,$5,$6)",
		digest, id, in.Action, assetArg, in.RequestKey, version).Scan(&out); err != nil {
		kbError(w, err)
		return
	}
	jsonResponse(w, 200, out)
}

func (s *identity) agentDiscrepanciesList(w http.ResponseWriter, r *http.Request) {
	_, digest, ok := s.session(w, r)
	if !ok {
		return
	}
	q := r.URL.Query()
	org, validOrg := optQueryUUID(q.Get("org_id"))
	offset, validOffset := queryOffsetValid(q.Get("offset"))
	status := q.Get("status")
	validStatus := status == "" || status == "open" || status == "acknowledged" || status == "ignored"
	if !validOrg || !validOffset || !validStatus {
		failure(w, 400, "invalid_input")
		return
	}
	var out json.RawMessage
	if err := s.pool.QueryRow(r.Context(), "SELECT mirv_agent.discrepancies_list($1,$2::uuid,$3,$4)",
		digest, org, status, offset).Scan(&out); err != nil {
		kbError(w, err)
		return
	}
	jsonResponse(w, 200, out)
}

type agentResolveInput struct {
	Action     string `json:"action"`
	RequestKey string `json:"request_key"`
	Version    *int   `json:"version"`
}

func (s *identity) agentDiscrepancyResolve(w http.ResponseWriter, r *http.Request) {
	if !s.mutation(w, r) {
		return
	}
	_, digest, ok := s.session(w, r)
	if !ok {
		return
	}
	id := r.PathValue("id")
	var in agentResolveInput
	if !agentDecodeJSON(w, r, &in, 8192) {
		return
	}
	version := 0
	if in.Version != nil {
		version = *in.Version
	}
	if !orgIDPattern.MatchString(id) ||
		(in.Action != "acknowledge" && in.Action != "ignore" && in.Action != "open") ||
		!agentRequestKey(in.RequestKey) || version < 0 || version > 2147483646 {
		failure(w, 400, "invalid_input")
		return
	}
	var out json.RawMessage
	if err := s.pool.QueryRow(r.Context(), "SELECT mirv_agent.discrepancy_resolve($1,$2::uuid,$3,$4,$5)",
		digest, id, in.Action, in.RequestKey, version).Scan(&out); err != nil {
		kbError(w, err)
		return
	}
	jsonResponse(w, 200, out)
}

func (s *identity) agentStockSuggestionsList(w http.ResponseWriter, r *http.Request) {
	_, digest, ok := s.session(w, r)
	if !ok {
		return
	}
	q := r.URL.Query()
	org, validOrg := optQueryUUID(q.Get("org_id"))
	offset, validOffset := queryOffsetValid(q.Get("offset"))
	status := q.Get("status")
	validStatus := status == "" || status == "suggested" || status == "confirmed" || status == "rejected" || status == "stale"
	if !validOrg || !validOffset || !validStatus {
		failure(w, 400, "invalid_input")
		return
	}
	var out json.RawMessage
	if err := s.pool.QueryRow(r.Context(), "SELECT mirv_agent.stock_suggestions_list($1,$2::uuid,$3,$4)",
		digest, org, status, offset).Scan(&out); err != nil {
		kbError(w, err)
		return
	}
	jsonResponse(w, 200, out)
}

func (s *identity) agentStockSuggestionResolve(w http.ResponseWriter, r *http.Request) {
	if !s.mutation(w, r) {
		return
	}
	_, digest, ok := s.session(w, r)
	if !ok {
		return
	}
	id := r.PathValue("id")
	var in agentResolveInput
	if !agentDecodeJSON(w, r, &in, 8192) {
		return
	}
	version := 0
	if in.Version != nil {
		version = *in.Version
	}
	if !orgIDPattern.MatchString(id) || (in.Action != "confirm" && in.Action != "reject") ||
		!agentRequestKey(in.RequestKey) || version < 0 || version > 2147483646 {
		failure(w, 400, "invalid_input")
		return
	}
	var out json.RawMessage
	if err := s.pool.QueryRow(r.Context(), "SELECT mirv_agent.stock_suggestion_resolve($1,$2::uuid,$3,$4,$5)",
		digest, id, in.Action, in.RequestKey, version).Scan(&out); err != nil {
		kbError(w, err)
		return
	}
	var result struct {
		Status string `json:"status"`
	}
	if json.Unmarshal(out, &result) == nil && result.Status == "stale" {
		failure(w, 409, "lifecycle_conflict")
		return
	}
	jsonResponse(w, 200, out)
}

func (s *identity) agentImportPreview(w http.ResponseWriter, r *http.Request) {
	if !s.mutation(w, r) {
		return
	}
	_, digest, ok := s.session(w, r)
	if !ok {
		return
	}
	in, err := decodeSnapshotImportBody(w, r, false)
	if err != nil {
		snapshotHTTPError(w, err)
		return
	}
	snap, err := parseAgentSnapshot(in.Snapshot, "offline", "")
	if err != nil {
		snapshotHTTPError(w, err)
		return
	}
	strong, err := json.Marshal(snap.Strong)
	if err != nil {
		failure(w, 503, "unavailable")
		return
	}
	var raw json.RawMessage
	if err = s.pool.QueryRow(r.Context(), "SELECT mirv_agent.import_preview($1,$2::uuid,$3::uuid,$4,$5::jsonb)",
		digest, in.OrgID, snap.SampleID, snap.ContentSHA256, string(strong)).Scan(&raw); err != nil {
		kbError(w, err)
		return
	}
	out, err := snapshotPreviewJSON(snap, raw)
	if err != nil {
		failure(w, 503, "unavailable")
		return
	}
	jsonResponse(w, 200, out)
}

func (s *identity) agentImport(w http.ResponseWriter, r *http.Request) {
	if !s.mutation(w, r) {
		return
	}
	_, digest, ok := s.session(w, r)
	if !ok {
		return
	}
	in, err := decodeSnapshotImportBody(w, r, true)
	if err != nil {
		snapshotHTTPError(w, err)
		return
	}
	snap, err := parseAgentSnapshot(in.Snapshot, "offline", "")
	if err != nil {
		snapshotHTTPError(w, err)
		return
	}
	var expected any
	if in.ContentHash != "" {
		b, valid := sha256HexBytes(in.ContentHash)
		if !valid || !bytes.Equal(b, snap.ContentSHA256) {
			failure(w, 422, "invalid_snapshot")
			return
		}
		expected = b
	}
	var raw json.RawMessage
	if err = s.pool.QueryRow(r.Context(),
		"SELECT mirv_agent.import_snapshot($1,$2::uuid,$3,$4::uuid,$5,$6,$7,$8,$9::bytea,$10::bytea,$11::bytea,$12,$13,$14::jsonb,$15::jsonb)",
		digest, in.OrgID, in.RequestKey, snap.SampleID, snap.CollectedAt, snap.AgentVersion, snap.CollectorVer,
		snap.ContentSHA256, snap.StateSHA256, expected, snap.PayloadGzip, snap.PayloadBytes, snap.Uncompressed, snap.Summary, snap.Observations).Scan(&raw); err != nil {
		kbError(w, err)
		return
	}
	var result struct {
		Status string `json:"status"`
	}
	_ = json.Unmarshal(raw, &result)
	status := http.StatusCreated
	if result.Status == "duplicate" {
		status = http.StatusOK
	}
	out, err := snapshotPreviewJSON(snap, raw)
	if err != nil {
		failure(w, 503, "unavailable")
		return
	}
	jsonResponse(w, status, out)
}
func (s *identity) agentInventorySuggestionsList(w http.ResponseWriter, r *http.Request) {
	_, digest, ok := s.session(w, r)
	if !ok {
		return
	}
	q := r.URL.Query()
	org, validOrg := optQueryUUID(q.Get("org_id"))
	offset, validOffset := queryOffsetValid(q.Get("offset"))
	status := q.Get("status")
	validStatus := status == "" || status == "suggested" || status == "confirmed" || status == "rejected" || status == "stale"
	if !validOrg || !validOffset || !validStatus {
		failure(w, 400, "invalid_input")
		return
	}
	var out json.RawMessage
	if err := s.pool.QueryRow(r.Context(), "SELECT mirv_agent.inventory_suggestions_list($1,$2::uuid,$3,$4)",
		digest, org, status, offset).Scan(&out); err != nil {
		kbError(w, err)
		return
	}
	jsonResponse(w, 200, out)
}

func (s *identity) agentInventorySuggestionResolve(w http.ResponseWriter, r *http.Request) {
	if !s.mutation(w, r) {
		return
	}
	_, digest, ok := s.session(w, r)
	if !ok {
		return
	}
	id := r.PathValue("id")
	var in agentResolveInput
	if !agentDecodeJSON(w, r, &in, 8192) {
		return
	}
	version := 0
	if in.Version != nil {
		version = *in.Version
	}
	if !orgIDPattern.MatchString(id) || (in.Action != "confirm" && in.Action != "reject") ||
		!agentRequestKey(in.RequestKey) || version < 0 || version > 2147483646 {
		failure(w, 400, "invalid_input")
		return
	}
	var out json.RawMessage
	if err := s.pool.QueryRow(r.Context(), "SELECT mirv_agent.inventory_suggestion_resolve($1,$2::uuid,$3,$4,$5)",
		digest, id, in.Action, in.RequestKey, version).Scan(&out); err != nil {
		kbError(w, err)
		return
	}
	var result struct {
		Status string `json:"status"`
	}
	if json.Unmarshal(out, &result) == nil && (result.Status == "stale" || result.Status == "incomplete_snapshot") {
		failure(w, 409, "lifecycle_conflict")
		return
	}
	jsonResponse(w, 200, out)
}

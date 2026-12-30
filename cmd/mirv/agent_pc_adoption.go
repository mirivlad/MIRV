// SPDX-License-Identifier: AGPL-3.0-or-later
package main

import (
	"encoding/json"
	"net/http"
	"strings"
)

func (s *identity) agentDiscoveredSystems(w http.ResponseWriter, r *http.Request) {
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
	if err := s.pool.QueryRow(r.Context(), "SELECT mirv_agent.discovered_systems($1,$2::uuid,$3,$4,$5)",
		digest, org, match, query, offset).Scan(&out); err != nil {
		kbError(w, err)
		return
	}
	jsonResponse(w, 200, out)
}

func (s *identity) agentDiscoveredComponents(w http.ResponseWriter, r *http.Request) {
	_, digest, ok := s.session(w, r)
	if !ok {
		return
	}
	q := r.URL.Query()
	org, validOrg := optQueryUUID(q.Get("org_id"))
	offset, validOffset := queryOffsetValid(q.Get("offset"))
	class := q.Get("class")
	query := q.Get("q")
	if !validOrg || !validOffset || (class != "" && class != "internal" && class != "peripheral") ||
		len([]rune(query)) > 255 || strings.ContainsRune(query, 0) {
		failure(w, 400, "invalid_input")
		return
	}
	var out json.RawMessage
	if err := s.pool.QueryRow(r.Context(), "SELECT mirv_agent.discovered_components($1,$2::uuid,$3,$4,$5)",
		digest, org, class, query, offset).Scan(&out); err != nil {
		kbError(w, err)
		return
	}
	jsonResponse(w, 200, out)
}

func (s *identity) agentAdoptionPreview(w http.ResponseWriter, r *http.Request) {
	_, digest, ok := s.session(w, r)
	if !ok {
		return
	}
	id := r.PathValue("id")
	asset, validAsset := optQueryUUID(r.URL.Query().Get("asset_id"))
	if !orgIDPattern.MatchString(id) || !validAsset {
		failure(w, 400, "invalid_input")
		return
	}
	var out json.RawMessage
	if err := s.pool.QueryRow(r.Context(), "SELECT mirv_agent.discovered_adoption_preview($1,$2::uuid,$3::uuid)",
		digest, id, asset).Scan(&out); err != nil {
		kbError(w, err)
		return
	}
	jsonResponse(w, 200, out)
}

type agentAdoptPeripheral struct {
	ObservationID   string  `json:"observation_id"`
	Include         bool    `json:"include"`
	InventoryNumber *string `json:"inventory_number"`
	AssetID         *string `json:"asset_id"`
	CreateNew       *bool   `json:"create_new,omitempty"`
}

func (s *identity) agentAdopt(w http.ResponseWriter, r *http.Request) {
	if !s.mutation(w, r) {
		return
	}
	_, digest, ok := s.session(w, r)
	if !ok {
		return
	}
	id := r.PathValue("id")
	var in struct {
		Version     *int                   `json:"version"`
		RequestKey  string                 `json:"request_key"`
		AssetID     *string                `json:"asset_id"`
		Fields      map[string]*string     `json:"fields"`
		Peripherals []agentAdoptPeripheral `json:"peripherals"`
	}
	if !agentDecodeJSON(w, r, &in, 131072) {
		return
	}
	version := 0
	if in.Version != nil {
		version = *in.Version
	}
	if !orgIDPattern.MatchString(id) || !agentRequestKey(in.RequestKey) || version < 1 || version > 2147483646 {
		failure(w, 400, "invalid_input")
		return
	}
	var assetArg any
	if in.AssetID != nil && *in.AssetID != "" {
		if !orgIDPattern.MatchString(*in.AssetID) {
			failure(w, 400, "invalid_input")
			return
		}
		assetArg = *in.AssetID
	}
	if in.Fields == nil {
		in.Fields = map[string]*string{}
	}
	if in.Peripherals == nil {
		in.Peripherals = []agentAdoptPeripheral{}
	}
	for _, item := range in.Peripherals {
		if !orgIDPattern.MatchString(item.ObservationID) {
			failure(w, 400, "invalid_input")
			return
		}
		if item.AssetID != nil && *item.AssetID != "" && !orgIDPattern.MatchString(*item.AssetID) {
			failure(w, 400, "invalid_input")
			return
		}
		if item.InventoryNumber != nil && len([]rune(*item.InventoryNumber)) > 128 {
			failure(w, 400, "invalid_input")
			return
		}
	}
	for key, value := range in.Fields {
		if value != nil && (strings.ContainsRune(key, 0) || strings.ContainsRune(*value, 0)) {
			failure(w, 400, "invalid_input")
			return
		}
	}
	fieldsJSON, err := json.Marshal(in.Fields)
	if err != nil {
		failure(w, 400, "invalid_input")
		return
	}
	peripheralsJSON, err := json.Marshal(in.Peripherals)
	if err != nil {
		failure(w, 400, "invalid_input")
		return
	}
	var out json.RawMessage
	if err := s.pool.QueryRow(r.Context(),
		"SELECT mirv_agent.discovered_adopt($1,$2::uuid,$3::uuid,$4::jsonb,$5::jsonb,$6,$7)",
		digest, id, assetArg, fieldsJSON, peripheralsJSON, in.RequestKey, version).Scan(&out); err != nil {
		kbError(w, err)
		return
	}
	jsonResponse(w, 200, out)
}

func (s *identity) inventoryAgentContext(w http.ResponseWriter, r *http.Request) {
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
	if err := s.pool.QueryRow(r.Context(), "SELECT mirv_inv.asset_agent_context($1,$2::uuid)",
		digest, id).Scan(&out); err != nil {
		kbError(w, err)
		return
	}
	jsonResponse(w, 200, out)
}

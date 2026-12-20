// SPDX-License-Identifier: AGPL-3.0-or-later
package main

import (
	"encoding/json"
	"net/http"
	"strings"
)

func (s *identity) agentGroupsList(w http.ResponseWriter, r *http.Request) {
	_, digest, ok := s.session(w, r)
	if !ok {
		return
	}
	q := r.URL.Query()
	org, valid := optQueryUUID(q.Get("org_id"))
	offset, offValid := queryOffsetValid(q.Get("offset"))
	if !valid || !offValid {
		failure(w, 400, "invalid_input")
		return
	}
	var out json.RawMessage
	if err := s.pool.QueryRow(r.Context(), "SELECT mirv_agent.groups_list($1,$2::uuid,$3)", digest, org, offset).Scan(&out); err != nil {
		kbError(w, err)
		return
	}
	jsonResponse(w, 200, out)
}

func (s *identity) agentGroupCreate(w http.ResponseWriter, r *http.Request) {
	if !s.mutation(w, r) {
		return
	}
	_, digest, ok := s.session(w, r)
	if !ok {
		return
	}
	var in struct {
		OrgID       string `json:"org_id"`
		Name        string `json:"name"`
		Description string `json:"description"`
		RequestKey  string `json:"request_key"`
	}
	if !agentDecodeJSON(w, r, &in, 16384) {
		return
	}
	name := strings.TrimSpace(in.Name)
	if !orgIDPattern.MatchString(in.OrgID) || name == "" || len([]rune(name)) > 100 ||
		len([]rune(in.Description)) > 4000 || !keyPattern.MatchString(in.RequestKey) {
		failure(w, 400, "invalid_input")
		return
	}
	var out json.RawMessage
	if err := s.pool.QueryRow(r.Context(), "SELECT mirv_agent.group_create($1,$2::uuid,$3,$4,$5)", digest, in.OrgID, name, in.Description, in.RequestKey).Scan(&out); err != nil {
		kbError(w, err)
		return
	}
	jsonResponse(w, 200, out)
}

func (s *identity) agentGroupDetail(w http.ResponseWriter, r *http.Request) {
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
	if err := s.pool.QueryRow(r.Context(), "SELECT mirv_agent.group_detail($1,$2::uuid)", digest, id).Scan(&out); err != nil {
		kbError(w, err)
		return
	}
	jsonResponse(w, 200, out)
}

func (s *identity) agentGroupWrite(w http.ResponseWriter, r *http.Request) {
	if !s.mutation(w, r) {
		return
	}
	_, digest, ok := s.session(w, r)
	if !ok {
		return
	}
	id := r.PathValue("id")
	var in struct {
		Action      string  `json:"action"`
		Name        *string `json:"name"`
		Description *string `json:"description"`
		Version     *int    `json:"version"`
		RequestKey  string  `json:"request_key"`
	}
	if !agentDecodeJSON(w, r, &in, 16384) {
		return
	}
	if !orgIDPattern.MatchString(id) || (in.Action != "update" && in.Action != "delete") ||
		in.Version == nil || *in.Version < 1 || *in.Version > 2147483646 || !keyPattern.MatchString(in.RequestKey) {
		failure(w, 400, "invalid_input")
		return
	}
	var nameArg, descArg any
	if in.Action == "update" {
		if in.Name == nil || in.Description == nil {
			failure(w, 400, "invalid_input")
			return
		}
		name := strings.TrimSpace(*in.Name)
		if name == "" || len([]rune(name)) > 100 || len([]rune(*in.Description)) > 4000 {
			failure(w, 400, "invalid_input")
			return
		}
		nameArg, descArg = name, *in.Description
	}
	var out json.RawMessage
	if err := s.pool.QueryRow(r.Context(), "SELECT mirv_agent.group_write($1,$2::uuid,$3,$4,$5,$6,$7)",
		digest, id, in.Action, nameArg, descArg, *in.Version, in.RequestKey).Scan(&out); err != nil {
		kbError(w, err)
		return
	}
	jsonResponse(w, 200, out)
}

func (s *identity) agentGroupMember(w http.ResponseWriter, r *http.Request) {
	if !s.mutation(w, r) {
		return
	}
	_, digest, ok := s.session(w, r)
	if !ok {
		return
	}
	id := r.PathValue("id")
	var in struct {
		AgentID    string `json:"agent_id"`
		Action     string `json:"action"`
		RequestKey string `json:"request_key"`
	}
	if !agentDecodeJSON(w, r, &in, 8192) {
		return
	}
	if !orgIDPattern.MatchString(id) || !orgIDPattern.MatchString(in.AgentID) ||
		(in.Action != "add" && in.Action != "remove") || !keyPattern.MatchString(in.RequestKey) {
		failure(w, 400, "invalid_input")
		return
	}
	var out json.RawMessage
	if err := s.pool.QueryRow(r.Context(), "SELECT mirv_agent.group_member($1,$2::uuid,$3::uuid,$4,$5)",
		digest, id, in.AgentID, in.Action, in.RequestKey).Scan(&out); err != nil {
		kbError(w, err)
		return
	}
	jsonResponse(w, 200, out)
}

type agentScheduleInput struct {
	Kind            *string `json:"kind"`
	IntervalSeconds *int    `json:"interval_seconds"`
	TimeOfDay       *string `json:"time_of_day"`
	Cron            *string `json:"cron"`
	CronExpr        *string `json:"cron_expr"`
	Timezone        *string `json:"timezone"`
	JitterSeconds   *int    `json:"jitter_seconds"`
	Enabled         *bool   `json:"enabled"`
}

func cleanScheduleCron(in agentScheduleInput) (string, bool) {
	if in.Cron != nil && in.CronExpr != nil && *in.Cron != *in.CronExpr {
		return "", false
	}
	if in.CronExpr != nil {
		return *in.CronExpr, true
	}
	if in.Cron != nil {
		return *in.Cron, true
	}
	return "", true
}

func (s *identity) agentSchedulesList(w http.ResponseWriter, r *http.Request) {
	_, digest, ok := s.session(w, r)
	if !ok {
		return
	}
	q := r.URL.Query()
	org, valid := optQueryUUID(q.Get("org_id"))
	scopeID, scopeValid := optQueryUUID(q.Get("scope_id"))
	offset, offValid := queryOffsetValid(q.Get("offset"))
	scopeType := q.Get("scope_type")
	validType := scopeType == "" || scopeType == "global" || scopeType == "org" || scopeType == "group" || scopeType == "agent"
	if !valid || !scopeValid || !offValid || !validType {
		failure(w, 400, "invalid_input")
		return
	}
	var out json.RawMessage
	if err := s.pool.QueryRow(r.Context(), "SELECT mirv_agent.schedules_list($1,$2::uuid,$3,$4::uuid,$5)",
		digest, org, scopeType, scopeID, offset).Scan(&out); err != nil {
		kbError(w, err)
		return
	}
	jsonResponse(w, 200, out)
}

func (s *identity) agentScheduleCreate(w http.ResponseWriter, r *http.Request) {
	if !s.mutation(w, r) {
		return
	}
	_, digest, ok := s.session(w, r)
	if !ok {
		return
	}
	var in struct {
		ScopeType  string `json:"scope_type"`
		ScopeID    string `json:"scope_id"`
		OrgID      string `json:"org_id"`
		RequestKey string `json:"request_key"`
		agentScheduleInput
	}
	if !agentDecodeJSON(w, r, &in, 16384) {
		return
	}
	if (in.ScopeType != "global" && in.ScopeType != "org" && in.ScopeType != "group" && in.ScopeType != "agent") ||
		in.Kind == nil || !keyPattern.MatchString(in.RequestKey) {
		failure(w, 400, "invalid_input")
		return
	}
	scopeID, valid := optionalUUID(in.ScopeID)
	org, validOrg := optionalUUID(in.OrgID)
	if !valid || !validOrg {
		failure(w, 400, "invalid_input")
		return
	}
	cron, validCron := cleanScheduleCron(in.agentScheduleInput)
	if !validCron {
		failure(w, 400, "invalid_input")
		return
	}
	timezone := "UTC"
	if in.Timezone != nil {
		timezone = strings.TrimSpace(*in.Timezone)
	}
	if len(timezone) < 1 || len(timezone) > 64 {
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
	enabled := true
	if in.Enabled != nil {
		enabled = *in.Enabled
	}
	var intervalArg, timeArg, cronArg any
	switch *in.Kind {
	case "interval":
		if in.IntervalSeconds == nil || *in.IntervalSeconds < 1 || *in.IntervalSeconds > 31536000 {
			failure(w, 400, "invalid_input")
			return
		}
		if in.TimeOfDay != nil || cron != "" {
			failure(w, 400, "invalid_input")
			return
		}
		intervalArg = *in.IntervalSeconds
	case "time":
		if in.TimeOfDay == nil || *in.TimeOfDay == "" || in.IntervalSeconds != nil || cron != "" {
			failure(w, 400, "invalid_input")
			return
		}
		timeArg = *in.TimeOfDay
	case "cron":
		if cron == "" || in.IntervalSeconds != nil || in.TimeOfDay != nil || len(cron) > 100 {
			failure(w, 400, "invalid_input")
			return
		}
		cronArg = cron
	default:
		failure(w, 400, "invalid_input")
		return
	}
	if in.ScopeType == "global" && (scopeID != nil || org != nil) {
		failure(w, 400, "invalid_input")
		return
	}
	if in.ScopeType == "org" && (org == nil || (scopeID != nil && scopeID != org)) {
		failure(w, 400, "invalid_input")
		return
	}
	if (in.ScopeType == "group" || in.ScopeType == "agent") && (scopeID == nil || org == nil) {
		failure(w, 400, "invalid_input")
		return
	}
	var out json.RawMessage
	if err := s.pool.QueryRow(r.Context(), "SELECT mirv_agent.schedule_create($1,$2,$3::uuid,$4::uuid,$5,$6,$7,$8,$9,$10,$11,$12)",
		digest, in.ScopeType, scopeID, org, *in.Kind, intervalArg, timeArg, cronArg, timezone, jitter, enabled, in.RequestKey).Scan(&out); err != nil {
		kbError(w, err)
		return
	}
	jsonResponse(w, 200, out)
}

func (s *identity) agentScheduleWrite(w http.ResponseWriter, r *http.Request) {
	if !s.mutation(w, r) {
		return
	}
	_, digest, ok := s.session(w, r)
	if !ok {
		return
	}
	id := r.PathValue("id")
	var in struct {
		Action     string         `json:"action"`
		Version    *int           `json:"version"`
		RequestKey string         `json:"request_key"`
		Fields     map[string]any `json:"fields"`
		agentScheduleInput
	}
	if !agentDecodeJSON(w, r, &in, 16384) {
		return
	}
	if !orgIDPattern.MatchString(id) || (in.Action != "update" && in.Action != "delete") ||
		in.Version == nil || *in.Version < 1 || *in.Version > 2147483646 || !keyPattern.MatchString(in.RequestKey) {
		failure(w, 400, "invalid_input")
		return
	}
	fields := map[string]any{}
	for k, v := range in.Fields {
		fields[k] = v
	}
	add := func(k string, v any) bool {
		if existing, exists := fields[k]; exists {
			a, _ := json.Marshal(existing)
			b, _ := json.Marshal(v)
			return string(a) == string(b)
		}
		fields[k] = v
		return true
	}
	if in.Kind != nil && !add("kind", *in.Kind) {
		failure(w, 400, "invalid_input")
		return
	}
	if in.IntervalSeconds != nil && !add("interval_seconds", *in.IntervalSeconds) {
		failure(w, 400, "invalid_input")
		return
	}
	if in.TimeOfDay != nil && !add("time_of_day", *in.TimeOfDay) {
		failure(w, 400, "invalid_input")
		return
	}
	if in.Cron != nil || in.CronExpr != nil {
		cron, valid := cleanScheduleCron(in.agentScheduleInput)
		if !valid || !add("cron_expr", cron) {
			failure(w, 400, "invalid_input")
			return
		}
		delete(fields, "cron")
	}
	if in.Timezone != nil && !add("timezone", *in.Timezone) {
		failure(w, 400, "invalid_input")
		return
	}
	if in.JitterSeconds != nil && !add("jitter_seconds", *in.JitterSeconds) {
		failure(w, 400, "invalid_input")
		return
	}
	if in.Enabled != nil && !add("enabled", *in.Enabled) {
		failure(w, 400, "invalid_input")
		return
	}
	if v, ok := fields["cron"]; ok {
		if _, exists := fields["cron_expr"]; exists {
			failure(w, 400, "invalid_input")
			return
		}
		fields["cron_expr"] = v
		delete(fields, "cron")
	}
	if in.Action == "delete" && len(fields) != 0 {
		failure(w, 400, "invalid_input")
		return
	}
	encoded, err := json.Marshal(fields)
	if err != nil || len(encoded) > 8192 {
		failure(w, 400, "invalid_input")
		return
	}
	var out json.RawMessage
	if err := s.pool.QueryRow(r.Context(), "SELECT mirv_agent.schedule_write($1,$2::uuid,$3,$4::jsonb,$5,$6)",
		digest, id, in.Action, string(encoded), *in.Version, in.RequestKey).Scan(&out); err != nil {
		kbError(w, err)
		return
	}
	jsonResponse(w, 200, out)
}

func (s *identity) agentPolicyGet(w http.ResponseWriter, r *http.Request) {
	_, digest, ok := s.session(w, r)
	if !ok {
		return
	}
	org := r.PathValue("org_id")
	if !orgIDPattern.MatchString(org) {
		failure(w, 400, "invalid_input")
		return
	}
	var out json.RawMessage
	if err := s.pool.QueryRow(r.Context(), "SELECT mirv_agent.agent_policy_get($1,$2::uuid)", digest, org).Scan(&out); err != nil {
		kbError(w, err)
		return
	}
	jsonResponse(w, 200, out)
}

func (s *identity) agentPolicyPut(w http.ResponseWriter, r *http.Request) {
	if !s.mutation(w, r) {
		return
	}
	_, digest, ok := s.session(w, r)
	if !ok {
		return
	}
	org := r.PathValue("org_id")
	var in struct {
		AutoCreate    *bool  `json:"auto_create_unrecorded"`
		RetentionDays *int   `json:"retention_days"`
		Version       *int   `json:"version"`
		RequestKey    string `json:"request_key"`
	}
	if !agentDecodeJSON(w, r, &in, 8192) {
		return
	}
	if !orgIDPattern.MatchString(org) || in.AutoCreate == nil || in.RetentionDays == nil ||
		*in.RetentionDays < 1 || *in.RetentionDays > 3650 || in.Version == nil ||
		*in.Version < 0 || *in.Version > 2147483646 || !keyPattern.MatchString(in.RequestKey) {
		failure(w, 400, "invalid_input")
		return
	}
	var out json.RawMessage
	if err := s.pool.QueryRow(r.Context(), "SELECT mirv_agent.agent_policy_put($1,$2::uuid,$3,$4,$5,$6)",
		digest, org, *in.AutoCreate, *in.RetentionDays, *in.Version, in.RequestKey).Scan(&out); err != nil {
		kbError(w, err)
		return
	}
	jsonResponse(w, 200, out)
}

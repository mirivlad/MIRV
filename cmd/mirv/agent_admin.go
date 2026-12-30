// SPDX-License-Identifier: AGPL-3.0-or-later
package main

import (
	"bytes"
	"compress/gzip"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
)

func (s *identity) registerAgentAdmin(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/v1/agents", s.agentsList)
	mux.HandleFunc("/api/v1/agents/", s.agentAdminDispatch)
}

func (s *identity) agentAdminDispatch(w http.ResponseWriter, r *http.Request) {
	const prefix = "/api/v1/agents/"
	if !strings.HasPrefix(r.URL.Path, prefix) {
		failure(w, 404, "not_found")
		return
	}
	rest := strings.TrimPrefix(r.URL.Path, prefix)
	segs := strings.Split(rest, "/")
	for _, seg := range segs {
		if seg == "" {
			failure(w, 404, "not_found")
			return
		}
	}
	method := r.Method
	notFound := func() { failure(w, 404, "not_found") }
	if len(segs) == 1 {
		switch segs[0] {
		case "overview":
			if method == "GET" {
				s.agentOverview(w, r)
				return
			}
			notFound()
			return
		case "registration-keys":
			if method == "GET" {
				s.registrationKeysList(w, r)
				return
			}
			if method == "POST" {
				s.registrationKeyCreate(w, r)
				return
			}
			notFound()
			return
		case "enrollments":
			if method == "GET" {
				s.agentEnrollmentsList(w, r)
				return
			}
			notFound()
			return
		case "install-packages":
			if method == "POST" {
				s.agentConfiguredPackageDownload(w, r)
				return
			}
			notFound()
			return
		case "groups":
			if method == "GET" {
				s.agentGroupsList(w, r)
				return
			}
			if method == "POST" {
				s.agentGroupCreate(w, r)
				return
			}
			notFound()
			return
		case "schedules":
			if method == "GET" {
				s.agentSchedulesList(w, r)
				return
			}
			if method == "POST" {
				s.agentScheduleCreate(w, r)
				return
			}
			notFound()
			return
		case "requests":
			if method == "GET" {
				s.agentRequestsList(w, r)
				return
			}
			if method == "POST" {
				s.agentRequestCreateAny(w, r)
				return
			}
			notFound()
			return
		case "discovered":
			if method == "GET" {
				s.agentDiscoveredList(w, r)
				return
			}
			notFound()
			return
		case "discovered-systems":
			if method == "GET" {
				s.agentDiscoveredSystems(w, r)
				return
			}
			notFound()
			return
		case "discovered-components":
			if method == "GET" {
				s.agentDiscoveredComponents(w, r)
				return
			}
			notFound()
			return
		case "discrepancies":
			if method == "GET" {
				s.agentDiscrepanciesList(w, r)
				return
			}
			notFound()
			return
		case "stock-suggestions":
			if method == "GET" {
				s.agentStockSuggestionsList(w, r)
				return
			}
			notFound()
			return
		case "inventory-suggestions":
			if method == "GET" {
				s.agentInventorySuggestionsList(w, r)
				return
			}
			notFound()
			return
		case "import":
			if method == "POST" {
				s.agentImport(w, r)
				return
			}
			notFound()
			return
		case "artifacts":
			if method == "GET" {
				s.agentAdminArtifacts(w, r)
				return
			}
			notFound()
			return
		case "policies":
			notFound()
			return
		}
		if method == "GET" {
			r.SetPathValue("id", segs[0])
			s.agentDetail(w, r)
			return
		}
		notFound()
		return
	}
	switch segs[0] {
	case "enrollments":
		if len(segs) == 3 && method == "POST" {
			r.SetPathValue("id", segs[1])
			switch segs[2] {
			case "approve":
				s.agentEnrollmentApprove(w, r)
				return
			case "reject":
				s.agentEnrollmentReject(w, r)
				return
			}
		}
	case "registration-keys":
		if len(segs) == 2 && method == "GET" {
			r.SetPathValue("id", segs[1])
			s.registrationKeyGet(w, r)
			return
		}
		if len(segs) == 3 && segs[2] == "revoke" && method == "POST" {
			r.SetPathValue("id", segs[1])
			s.registrationKeyRevoke(w, r)
			return
		}
	case "groups":
		if len(segs) == 2 && method == "GET" {
			r.SetPathValue("id", segs[1])
			s.agentGroupDetail(w, r)
			return
		}
		if len(segs) == 3 && method == "POST" {
			r.SetPathValue("id", segs[1])
			switch segs[2] {
			case "write":
				s.agentGroupWrite(w, r)
				return
			case "member", "members":
				s.agentGroupMember(w, r)
				return
			}
		}
	case "schedules":
		if len(segs) == 3 && segs[2] == "write" && method == "POST" {
			r.SetPathValue("id", segs[1])
			s.agentScheduleWrite(w, r)
			return
		}
	case "policies":
		if len(segs) == 2 {
			r.SetPathValue("org_id", segs[1])
			if method == "GET" {
				s.agentPolicyGet(w, r)
				return
			}
			if method == "PUT" || method == "POST" {
				s.agentPolicyPut(w, r)
				return
			}
		}
	case "requests":
		if len(segs) == 2 {
			if segs[1] == "bulk" {
				if method == "POST" {
					s.agentRequestsBulk(w, r)
					return
				}
			} else if segs[1] == "cancel-bulk" {
				if method == "POST" {
					s.agentRequestsCancelBulk(w, r)
					return
				}
			} else if method == "GET" {
				r.SetPathValue("id", segs[1])
				s.agentRequestDetail(w, r)
				return
			}
		}
		if len(segs) == 3 && segs[2] == "cancel" && method == "POST" {
			r.SetPathValue("id", segs[1])
			s.agentRequestCancel(w, r)
			return
		}
	case "discovered":
		if len(segs) == 2 && method == "GET" {
			r.SetPathValue("id", segs[1])
			s.agentDiscoveredDetail(w, r)
			return
		}
		if len(segs) == 3 && segs[2] == "match" && method == "POST" {
			r.SetPathValue("id", segs[1])
			s.agentDiscoveredMatch(w, r)
			return
		}
		if len(segs) == 3 && segs[2] == "adoption-preview" && method == "GET" {
			r.SetPathValue("id", segs[1])
			s.agentAdoptionPreview(w, r)
			return
		}
		if len(segs) == 3 && segs[2] == "adopt" && method == "POST" {
			r.SetPathValue("id", segs[1])
			s.agentAdopt(w, r)
			return
		}
	case "discrepancies":
		if len(segs) == 3 && segs[2] == "resolve" && method == "POST" {
			r.SetPathValue("id", segs[1])
			s.agentDiscrepancyResolve(w, r)
			return
		}
	case "stock-suggestions":
		if len(segs) == 3 && segs[2] == "resolve" && method == "POST" {
			r.SetPathValue("id", segs[1])
			s.agentStockSuggestionResolve(w, r)
			return
		}
	case "inventory-suggestions":
		if len(segs) == 3 && segs[2] == "resolve" && method == "POST" {
			r.SetPathValue("id", segs[1])
			s.agentInventorySuggestionResolve(w, r)
			return
		}
	case "import":
		if len(segs) == 2 && segs[1] == "preview" && method == "POST" {
			s.agentImportPreview(w, r)
			return
		}
	case "artifacts":
		if len(segs) == 2 && segs[1] == "sync" && method == "POST" {
			s.agentAdminArtifactsSync(w, r)
			return
		}
	default:
		r.SetPathValue("id", segs[0])
		if len(segs) == 2 {
			if segs[1] == "history" && method == "GET" {
				s.agentHistory(w, r)
				return
			}
			if segs[1] == "snapshots" && method == "GET" {
				s.agentSnapshots(w, r)
				return
			}
			if method == "POST" {
				switch segs[1] {
				case "requests":
					s.agentRequestCreate(w, r)
					return
				case "revoke":
					s.agentRevoke(w, r)
					return
				case "rotate-credential":
					s.agentRotate(w, r)
					return
				case "archive", "restore":
					s.agentArchive(w, r)
					return
				}
			}
		}
		if len(segs) == 3 && segs[1] == "snapshots" && method == "GET" {
			r.SetPathValue("sample_id", segs[2])
			s.agentSnapshotDetail(w, r)
			return
		}
	}
	notFound()
}

func optQueryUUID(q string) (any, bool) {
	if q == "" {
		return nil, true
	}
	if !orgIDPattern.MatchString(q) {
		return nil, false
	}
	return q, true
}

func queryOffsetValid(v string) (int, bool) {
	if v == "" {
		return 0, true
	}
	n, err := strconv.Atoi(v)
	return n, err == nil && n >= 0 && n <= 100000
}

func (s *identity) agentOverview(w http.ResponseWriter, r *http.Request) {
	_, digest, ok := s.session(w, r)
	if !ok {
		return
	}
	org, valid := optQueryUUID(r.URL.Query().Get("org_id"))
	if !valid {
		failure(w, 400, "invalid_input")
		return
	}
	var out json.RawMessage
	if err := s.pool.QueryRow(r.Context(), "SELECT mirv_agent.agents_overview($1,$2::uuid)", digest, org).Scan(&out); err != nil {
		kbError(w, err)
		return
	}
	jsonResponse(w, 200, out)
}

func (s *identity) agentsList(w http.ResponseWriter, r *http.Request) {
	_, digest, ok := s.session(w, r)
	if !ok {
		return
	}
	q := r.URL.Query()
	org, valid := optQueryUUID(q.Get("org_id"))
	group, groupValid := optQueryUUID(q.Get("group_id"))
	offset, offValid := queryOffsetValid(q.Get("offset"))
	status := q.Get("status")
	allowedStatus := status == "" || status == "online" || status == "degraded" || status == "offline" || status == "never_seen"
	if !valid || !groupValid || !offValid || !allowedStatus || len([]rune(q.Get("os"))) > 128 || len([]rune(q.Get("q"))) > 255 || strings.ContainsRune(q.Get("q"), 0) {
		failure(w, 400, "invalid_input")
		return
	}
	var out json.RawMessage
	if err := s.pool.QueryRow(r.Context(), "SELECT mirv_agent.agents_list($1,$2::uuid,$3,$4,$5::uuid,$6,$7)", digest, org, status, q.Get("os"), group, q.Get("q"), offset).Scan(&out); err != nil {
		kbError(w, err)
		return
	}
	jsonResponse(w, 200, out)
}

func (s *identity) agentDetail(w http.ResponseWriter, r *http.Request) {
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
	if err := s.pool.QueryRow(r.Context(), "SELECT mirv_agent.agent_detail($1,$2::uuid)", digest, id).Scan(&out); err != nil {
		kbError(w, err)
		return
	}
	jsonResponse(w, 200, out)
}

func (s *identity) agentHistory(w http.ResponseWriter, r *http.Request) {
	_, digest, ok := s.session(w, r)
	if !ok {
		return
	}
	id := r.PathValue("id")
	offset, valid := queryOffsetValid(r.URL.Query().Get("offset"))
	if !orgIDPattern.MatchString(id) || !valid {
		failure(w, 400, "invalid_input")
		return
	}
	var out json.RawMessage
	if err := s.pool.QueryRow(r.Context(), "SELECT mirv_agent.agent_history($1,$2::uuid,$3)", digest, id, offset).Scan(&out); err != nil {
		kbError(w, err)
		return
	}
	jsonResponse(w, 200, out)
}

func (s *identity) agentSnapshots(w http.ResponseWriter, r *http.Request) {
	_, digest, ok := s.session(w, r)
	if !ok {
		return
	}
	id := r.PathValue("id")
	offset, valid := queryOffsetValid(r.URL.Query().Get("offset"))
	if !orgIDPattern.MatchString(id) || !valid {
		failure(w, 400, "invalid_input")
		return
	}
	var out json.RawMessage
	if err := s.pool.QueryRow(r.Context(), "SELECT mirv_agent.admin_snapshots_list($1,$2::uuid,$3)", digest, id, offset).Scan(&out); err != nil {
		kbError(w, err)
		return
	}
	jsonResponse(w, 200, out)
}

func (s *identity) agentSnapshotDetail(w http.ResponseWriter, r *http.Request) {
	_, digest, ok := s.session(w, r)
	if !ok {
		return
	}
	id, sample := r.PathValue("id"), r.PathValue("sample_id")
	if !orgIDPattern.MatchString(id) || !orgIDPattern.MatchString(sample) {
		failure(w, 400, "invalid_input")
		return
	}
	var raw json.RawMessage
	if err := s.pool.QueryRow(r.Context(), "SELECT mirv_agent.admin_snapshot_detail($1,$2::uuid,$3::uuid)", digest, id, sample).Scan(&raw); err != nil {
		kbError(w, err)
		return
	}
	var obj map[string]json.RawMessage
	if err := json.Unmarshal(raw, &obj); err != nil {
		failure(w, 503, "unavailable")
		return
	}
	var b64 string
	if err := json.Unmarshal(obj["payload_gzip_base64"], &b64); err != nil {
		failure(w, 503, "unavailable")
		return
	}
	compressed, err := base64.StdEncoding.DecodeString(b64)
	if err != nil {
		failure(w, 503, "unavailable")
		return
	}
	zr, err := gzip.NewReader(bytes.NewReader(compressed))
	if err != nil {
		failure(w, 503, "unavailable")
		return
	}
	payload, err := io.ReadAll(io.LimitReader(zr, agentSnapshotMaxBytes+1))
	closeErr := zr.Close()
	if err != nil || closeErr != nil || len(payload) > agentSnapshotMaxBytes {
		failure(w, 503, "unavailable")
		return
	}
	var payloadView any
	if err := json.Unmarshal(payload, &payloadView); err != nil {
		failure(w, 503, "unavailable")
		return
	}
	delete(obj, "payload_gzip_base64")
	encodedPayload, _ := json.Marshal(payloadView)
	obj["payload"] = encodedPayload
	jsonResponse(w, 200, obj)
}

func (s *identity) agentRequestCreate(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if !orgIDPattern.MatchString(id) {
		if !s.mutation(w, r) {
			return
		}
		_, _, ok := s.session(w, r)
		if ok {
			failure(w, 400, "invalid_input")
		}
		return
	}
	s.agentRequestCreateFor(w, r, id)
}

func (s *identity) agentRequestCreateAny(w http.ResponseWriter, r *http.Request) {
	s.agentRequestCreateFor(w, r, "")
}

func (s *identity) agentRequestCreateFor(w http.ResponseWriter, r *http.Request, pathAgent string) {
	if !s.mutation(w, r) {
		return
	}
	_, digest, ok := s.session(w, r)
	if !ok {
		return
	}
	var in struct {
		AgentID    string          `json:"agent_id"`
		Kind       string          `json:"kind"`
		Reason     string          `json:"reason"`
		Payload    json.RawMessage `json:"payload"`
		RequestKey string          `json:"request_key"`
	}
	if !agentDecodeJSON(w, r, &in, 96<<10) {
		return
	}
	agentID := pathAgent
	if agentID == "" {
		agentID = in.AgentID
	}
	if !orgIDPattern.MatchString(agentID) || !keyPattern.MatchString(in.RequestKey) ||
		(in.Kind != "inventory" && in.Kind != "config" && in.Kind != "diagnostics" && in.Kind != "update") {
		failure(w, 400, "invalid_input")
		return
	}
	if in.Reason == "" {
		in.Reason = "manual"
	}
	if in.Reason != "manual" && in.Reason != "bulk" {
		failure(w, 400, "invalid_input")
		return
	}
	payload, ok := compactObjectJSON(in.Payload, 65536)
	if !ok {
		failure(w, 400, "invalid_input")
		return
	}
	var out json.RawMessage
	if err := s.pool.QueryRow(r.Context(), "SELECT mirv_agent.request_create($1,$2::uuid,$3,$4,$5::jsonb,$6)",
		digest, agentID, in.Kind, in.Reason, payload, in.RequestKey).Scan(&out); err != nil {
		kbError(w, err)
		return
	}
	jsonResponse(w, 200, out)
}

func compactObjectJSON(raw json.RawMessage, limit int) (string, bool) {
	if len(raw) == 0 || string(bytes.TrimSpace(raw)) == "null" {
		return "{}", true
	}
	var obj map[string]any
	if err := json.Unmarshal(raw, &obj); err != nil {
		return "", false
	}
	if obj == nil {
		obj = map[string]any{}
	}
	encoded, err := json.Marshal(obj)
	if err != nil || len(encoded) > limit {
		return "", false
	}
	return string(encoded), true
}

func (s *identity) agentRevoke(w http.ResponseWriter, r *http.Request) {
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
	if err := s.pool.QueryRow(r.Context(), "SELECT mirv_agent.agent_revoke($1,$2::uuid,$3)", digest, id, in.RequestKey).Scan(&out); err != nil {
		kbError(w, err)
		return
	}
	jsonResponse(w, 200, out)
}

func (s *identity) agentRotate(w http.ResponseWriter, r *http.Request) {
	if !s.mutation(w, r) {
		return
	}
	_, digest, ok := s.session(w, r)
	if !ok {
		return
	}
	id := r.PathValue("id")
	var in struct {
		RequestKey     string `json:"request_key"`
		OverlapSeconds *int   `json:"overlap_seconds"`
	}
	if !agentDecodeJSON(w, r, &in, 8192) {
		return
	}
	overlap := 0
	if in.OverlapSeconds != nil {
		overlap = *in.OverlapSeconds
	}
	if !orgIDPattern.MatchString(id) || !keyPattern.MatchString(in.RequestKey) || overlap < 0 || overlap > 86400 {
		failure(w, 400, "invalid_input")
		return
	}
	secret, secretDigest, err := randomAgentSecret("mirva_")
	if err != nil {
		failure(w, 503, "unavailable")
		return
	}
	var out json.RawMessage
	if err = s.pool.QueryRow(r.Context(), "SELECT mirv_agent.agent_rotate_credential($1,$2::uuid,$3,$4,$5)", digest, id, in.RequestKey, overlap, secretDigest).Scan(&out); err != nil {
		kbError(w, err)
		return
	}
	var obj map[string]any
	if err = json.Unmarshal(out, &obj); err != nil {
		failure(w, 503, "unavailable")
		return
	}
	created, _ := obj["created"].(bool)
	if created {
		obj["credential"] = secret
		delete(obj, "created")
	} else {
		delete(obj, "created")
	}
	jsonResponse(w, 200, obj)
}

func (s *identity) agentArchive(w http.ResponseWriter, r *http.Request) {
	if !s.mutation(w, r) {
		return
	}
	_, digest, ok := s.session(w, r)
	if !ok {
		return
	}
	id := r.PathValue("id")
	action := "archive"
	if strings.HasSuffix(r.URL.Path, "/restore") {
		action = "restore"
	}
	var in struct {
		RequestKey string `json:"request_key"`
		Version    *int   `json:"version"`
	}
	if !agentDecodeJSON(w, r, &in, 8192) {
		return
	}
	version := 0
	if in.Version != nil {
		version = *in.Version
	}
	if !orgIDPattern.MatchString(id) || !keyPattern.MatchString(in.RequestKey) || version < 0 || version > 2147483646 {
		failure(w, 400, "invalid_input")
		return
	}
	var out json.RawMessage
	if err := s.pool.QueryRow(r.Context(), "SELECT mirv_agent.agent_set_archived($1,$2::uuid,$3,$4,$5)", digest, id, action, in.RequestKey, version).Scan(&out); err != nil {
		kbError(w, err)
		return
	}
	jsonResponse(w, 200, out)
}

func parseOptionalTime(v string) (any, bool) {
	if v == "" {
		return nil, true
	}
	t, err := time.Parse(time.RFC3339Nano, v)
	if err != nil {
		return nil, false
	}
	return t, true
}

func sha256HexBytes(v string) ([]byte, bool) {
	if len(v) != 64 {
		return nil, false
	}
	b, err := hex.DecodeString(v)
	if err != nil || len(b) != 32 || strings.ToLower(v) != v {
		return nil, false
	}
	return b, true
}

func (s *identity) registrationKeysList(w http.ResponseWriter, r *http.Request) {
	_, digest, ok := s.session(w, r)
	if !ok {
		return
	}
	q := r.URL.Query()
	org, valid := optQueryUUID(q.Get("org_id"))
	offset, offValid := queryOffsetValid(q.Get("offset"))
	scope, state := q.Get("scope"), q.Get("state")
	validScope := scope == "" || scope == "instance" || scope == "org"
	validState := state == "" || state == "active" || state == "revoked" || state == "expired" || state == "exhausted"
	if !valid || !offValid || !validScope || !validState {
		failure(w, 400, "invalid_input")
		return
	}
	var out json.RawMessage
	if err := s.pool.QueryRow(r.Context(), "SELECT mirv_agent.registration_keys_list($1,$2::uuid,$3,$4,$5)", digest, org, scope, state, offset).Scan(&out); err != nil {
		kbError(w, err)
		return
	}
	jsonResponse(w, 200, out)
}

func escapeShellArg(v string) string {
	return "'" + strings.ReplaceAll(v, "'", "'\\''") + "'"
}

func installCommands(origin, secret, orgID, deptID, locID string) map[string]string {
	shell := "curl -fsSL " + escapeShellArg(origin+"/api/v1/mirv-agent/artifacts/install.sh") + " | sh -s -- --url " + escapeShellArg(origin) + " --key " + escapeShellArg(secret)
	ps := "Invoke-WebRequest " + escapeShellArg(origin+"/api/v1/mirv-agent/artifacts/install.ps1") + " -OutFile install.ps1; .\\install.ps1 -ServerUrl " + escapeShellArg(origin) + " -Key " + escapeShellArg(secret)
	if orgID != "" {
		shell += " --org " + escapeShellArg(orgID)
		ps += " -Org " + escapeShellArg(orgID)
	}
	if deptID != "" {
		shell += " --department " + escapeShellArg(deptID)
		ps += " -Department " + escapeShellArg(deptID)
	}
	if locID != "" {
		shell += " --location " + escapeShellArg(locID)
		ps += " -Location " + escapeShellArg(locID)
	}
	return map[string]string{
		"warning":    "Registration key is a secret shown once; do not log, publish or share it.",
		"shell":      shell,
		"deb":        shell + " --format deb",
		"rpm":        shell + " --format rpm",
		"powershell": ps,
		"msi":        ps + " -Format msi",
		"exe":        ps + " -Format exe",
	}
}

func (s *identity) registrationKeyCreate(w http.ResponseWriter, r *http.Request) {
	if !s.mutation(w, r) {
		return
	}
	_, digest, ok := s.session(w, r)
	if !ok {
		return
	}
	var in struct {
		Scope   string `json:"scope"`
		OrgID   string `json:"org_id"`
		Label   string `json:"label"`
		Binding struct {
			DepartmentID string `json:"department_id"`
			LocationID   string `json:"location_id"`
		} `json:"binding"`
		ExpiresAt  string `json:"expires_at"`
		MaxUses    *int   `json:"max_uses"`
		RequestKey string `json:"request_key"`
	}
	if !agentDecodeJSON(w, r, &in, 16384) {
		return
	}
	label := strings.TrimSpace(in.Label)
	if (in.Scope != "org" && in.Scope != "instance") || label == "" || len([]rune(label)) > 100 ||
		!keyPattern.MatchString(in.RequestKey) || (in.MaxUses != nil && (*in.MaxUses < 1 || *in.MaxUses > 100000)) {
		failure(w, 400, "invalid_input")
		return
	}
	org, validOrg := optionalUUID(in.OrgID)
	dept, validDept := optionalUUID(in.Binding.DepartmentID)
	loc, validLoc := optionalUUID(in.Binding.LocationID)
	expires, validExp := parseOptionalTime(in.ExpiresAt)
	if !validOrg || !validDept || !validLoc || !validExp || (in.Scope == "org" && org == nil) {
		failure(w, 400, "invalid_input")
		return
	}
	if in.Scope == "instance" && in.OrgID != "" && org == nil {
		failure(w, 400, "invalid_input")
		return
	}
	secret, keyDigest, err := randomAgentSecret("mirvk_")
	if err != nil {
		failure(w, 503, "unavailable")
		return
	}
	var maxArg any
	if in.MaxUses != nil {
		maxArg = *in.MaxUses
	}
	var out json.RawMessage
	if err = s.pool.QueryRow(r.Context(), "SELECT mirv_agent.registration_key_create($1,$2,$3::uuid,$4,$5::uuid,$6::uuid,$7,$8,$9,$10)",
		digest, in.Scope, org, label, dept, loc, expires, maxArg, keyDigest, in.RequestKey).Scan(&out); err != nil {
		kbError(w, err)
		return
	}
	var obj map[string]any
	if err = json.Unmarshal(out, &obj); err != nil {
		failure(w, 503, "unavailable")
		return
	}
	created, _ := obj["created"].(bool)
	delete(obj, "created")
	if created {
		obj["secret"] = secret
		orgStr, _ := obj["org_id"].(string)
		deptStr, _ := obj["binding_department_id"].(string)
		locStr, _ := obj["binding_location_id"].(string)
		obj["install_commands"] = installCommands(s.origin, secret, orgStr, deptStr, locStr)
	}
	jsonResponse(w, 200, obj)
}

func (s *identity) registrationKeyGet(w http.ResponseWriter, r *http.Request) {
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
	if err := s.pool.QueryRow(r.Context(), "SELECT mirv_agent.registration_key_get($1,$2::uuid)", digest, id).Scan(&out); err != nil {
		kbError(w, err)
		return
	}
	jsonResponse(w, 200, out)
}

func (s *identity) registrationKeyRevoke(w http.ResponseWriter, r *http.Request) {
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
	if err := s.pool.QueryRow(r.Context(), "SELECT mirv_agent.registration_key_revoke($1,$2::uuid,$3)", digest, id, in.RequestKey).Scan(&out); err != nil {
		kbError(w, err)
		return
	}
	jsonResponse(w, 200, out)
}

var _ = pgx.ErrNoRows
var _ = errors.Is

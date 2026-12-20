// SPDX-License-Identifier: AGPL-3.0-or-later
package main

import (
	"bytes"
	"compress/gzip"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
)

var agentArchPattern = regexp.MustCompile(`^[a-z0-9_.-]{1,64}$`)
var agentNoncePattern = regexp.MustCompile(`^[A-Za-z0-9_-]{16,}$`)
var agentErrorCodePattern = regexp.MustCompile(`^[a-z0-9_.-]{1,64}$`)
var secretMaterialPattern = regexp.MustCompile(`(mirva_[A-Za-z0-9_-]{8,}|mirvk_[A-Za-z0-9_-]{8,}|BEGIN [A-Z ]*PRIVATE KEY)`)

type agentPrincipal struct {
	digest         []byte
	credentialID   string
	agentID        string
	orgID          string
	configRevision int
	capabilities   json.RawMessage
	hostname       string
	os             string
	arch           string
	agentVersion   string
}
type agentContextKey struct{}

func (s *identity) registerAgent(mux *http.ServeMux) {
	mux.HandleFunc("POST /api/v1/mirv-agent/enroll", s.agentEnroll)
	mux.HandleFunc("GET /api/v1/mirv-agent/config", s.agentConfig)
	mux.HandleFunc("POST /api/v1/mirv-agent/commands/{command_id}/ack", s.agentCommandAck)
	mux.HandleFunc("POST /api/v1/mirv-agent/commands/{command_id}/status", s.agentCommandStatus)
	mux.HandleFunc("POST /api/v1/mirv-agent/commands/{command_id}/result", s.agentCommandResult)
	mux.HandleFunc("POST /api/v1/mirv-agent/snapshots", s.agentSnapshotUpload)
	mux.HandleFunc("GET /api/v1/mirv-agent/snapshots/{sample_id}", s.agentSnapshotReceipt)
	mux.HandleFunc("GET /api/v1/mirv-agent/updates/{command_id}/{artifact}", s.agentUpdateDownload)
	mux.HandleFunc("POST /api/v1/mirv-agent/diagnostics", s.agentDiagnostics)
	s.registerAgentArtifacts(mux)
	s.registerAgentAdmin(mux)
}

func randomAgentSecret(prefix string) (string, []byte, error) {
	var raw [32]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", nil, err
	}
	encoded := base64.RawURLEncoding.EncodeToString(raw[:])
	digest := sha256.Sum256(raw[:])
	return prefix + encoded, digest[:], nil
}

func agentTokenDigest(token, prefix string) ([]byte, bool) {
	if !strings.HasPrefix(token, prefix) {
		return nil, false
	}
	encoded := strings.TrimPrefix(token, prefix)
	raw, err := base64.RawURLEncoding.DecodeString(encoded)
	if err != nil || len(raw) != 32 || base64.RawURLEncoding.EncodeToString(raw) != encoded {
		return nil, false
	}
	digest := sha256.Sum256(raw)
	return digest[:], true
}

func agentRemoteIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = r.RemoteAddr
	}
	if host == "" {
		host = "unknown"
	}
	if len(host) > 128 {
		host = host[:128]
	}
	return host
}

func agentHasHeader(r *http.Request, name string) bool {
	_, ok := r.Header[http.CanonicalHeaderKey(name)]
	return ok
}

func agentOriginOK(w http.ResponseWriter, r *http.Request, origin string) bool {
	if o := r.Header.Get("Origin"); o != "" && o != origin {
		failure(w, 403, "origin_rejected")
		return false
	}
	return true
}

func (s *identity) rejectAgentNonBearer(w http.ResponseWriter, r *http.Request) bool {
	if agentHasHeader(r, "Cookie") || agentHasHeader(r, "X-MIRV-CSRF") || agentHasHeader(r, "Authorization") {
		failure(w, 403, "credential_rejected")
		return true
	}
	return false
}

func (s *identity) agentAuth(w http.ResponseWriter, r *http.Request) (agentPrincipal, bool) {
	var p agentPrincipal
	if !agentOriginOK(w, r, s.origin) {
		return p, false
	}
	if agentHasHeader(r, "Cookie") || agentHasHeader(r, "X-MIRV-CSRF") {
		failure(w, 403, "credential_rejected")
		return p, false
	}
	fields := strings.Fields(r.Header.Get("Authorization"))
	if len(fields) != 2 || !strings.EqualFold(fields[0], "Bearer") || !strings.HasPrefix(fields[1], "mirva_") {
		failure(w, 401, "invalid_credential")
		return p, false
	}
	digest, ok := agentTokenDigest(fields[1], "mirva_")
	if !ok {
		failure(w, 401, "invalid_credential")
		return p, false
	}
	var archived bool
	err := s.pool.QueryRow(r.Context(), `SELECT credential_id,agent_id,org_id,org_archived,config_revision,capabilities,hostname,os,arch,agent_version
 FROM mirv_agent.agent_auth($1)`, digest).Scan(&p.credentialID, &p.agentID, &p.orgID, &archived, &p.configRevision, &p.capabilities, &p.hostname, &p.os, &p.arch, &p.agentVersion)
	if errors.Is(err, pgx.ErrNoRows) {
		failure(w, 401, "invalid_credential")
		return p, false
	}
	if err != nil {
		kbError(w, err)
		return p, false
	}
	if archived {
		failure(w, 403, "organization_archived")
		return p, false
	}
	p.digest = digest
	return p, true
}

func agentDecodeJSON(w http.ResponseWriter, r *http.Request, dst any, limit int64) bool {
	err := decodeJSONLimit(w, r, dst, limit)
	if err == nil {
		return true
	}
	var mbe *http.MaxBytesError
	if errors.As(err, &mbe) {
		failure(w, 413, "payload_too_large")
		return false
	}
	failure(w, 400, "invalid_input")
	return false
}

func agentLeaseToken(v string) bool {
	return len(v) >= 1 && len(v) <= 256 && !strings.ContainsRune(v, 0)
}

func (s *identity) agentEnroll(w http.ResponseWriter, r *http.Request) {
	if !agentOriginOK(w, r, s.origin) {
		return
	}
	if s.rejectAgentNonBearer(w, r) {
		return
	}
	var in struct {
		SchemaVersion   int    `json:"schema_version"`
		RegistrationKey string `json:"registration_key"`
		Binding         struct {
			OrgID        *string `json:"org_id"`
			DepartmentID *string `json:"department_id"`
			LocationID   *string `json:"location_id"`
		} `json:"binding"`
		Hostname     string   `json:"hostname"`
		OS           string   `json:"os"`
		Arch         string   `json:"arch"`
		AgentVersion string   `json:"agent_version"`
		Capabilities []string `json:"capabilities"`
		Nonce        string   `json:"nonce"`
	}
	if !agentDecodeJSON(w, r, &in, agentEnrollMaxBytes) {
		return
	}
	hostname := strings.TrimSpace(in.Hostname)
	osName := strings.TrimSpace(in.OS)
	validBinding := true
	optUUID := func(v *string) *string {
		if v == nil {
			return nil
		}
		if !orgIDPattern.MatchString(*v) {
			validBinding = false
		}
		return v
	}
	org := optUUID(in.Binding.OrgID)
	dept := optUUID(in.Binding.DepartmentID)
	loc := optUUID(in.Binding.LocationID)
	if len([]rune(in.RegistrationKey)) > 256 {
		validBinding = false
	}
	keyDigest, keyOK := agentTokenDigest(in.RegistrationKey, "mirvk_")
	var limitKey any
	if keyOK {
		limitKey = keyDigest
	}
	allowed := false
	err := s.pool.QueryRow(r.Context(), "SELECT mirv_agent.enroll_limit($1,$2)", agentRemoteIP(r), limitKey).Scan(&allowed)
	if err != nil {
		kbError(w, err)
		return
	}
	if !allowed {
		failure(w, 429, "rate_limited")
		return
	}
	if !keyOK || !validBinding || in.SchemaVersion != 1 || hostname == "" || len([]rune(hostname)) > 255 || strings.ContainsAny(hostname, "\x00\r\n\t") ||
		osName == "" || len([]rune(osName)) > 128 || strings.ContainsAny(osName, "\x00\r\n\t") ||
		!agentArchPattern.MatchString(in.Arch) || in.AgentVersion == "" || len([]rune(in.AgentVersion)) > 64 || strings.ContainsRune(in.AgentVersion, 0) ||
		len([]rune(in.Nonce)) < 16 || len([]rune(in.Nonce)) > 256 || !agentNoncePattern.MatchString(in.Nonce) ||
		in.Capabilities == nil || len(in.Capabilities) > 32 {
		if !keyOK {
			failure(w, 401, "invalid_registration_key")
			return
		}
		failure(w, 400, "invalid_input")
		return
	}
	for _, c := range in.Capabilities {
		if len(c) < 1 || len([]rune(c)) > 64 || strings.ContainsRune(c, 0) {
			failure(w, 400, "invalid_input")
			return
		}
	}
	credential, credDigest, err := randomAgentSecret("mirva_")
	if err != nil {
		failure(w, 503, "unavailable")
		return
	}
	capJSON, _ := json.Marshal(in.Capabilities)
	var out json.RawMessage
	var orgArg, deptArg, locArg any
	if org != nil {
		orgArg = *org
	}
	if dept != nil {
		deptArg = *dept
	}
	if loc != nil {
		locArg = *loc
	}
	err = s.pool.QueryRow(r.Context(), "SELECT mirv_agent.enroll($1,$2::uuid,$3::uuid,$4::uuid,$5,$6,$7,$8,$9::jsonb,$10,$11)",
		keyDigest, orgArg, deptArg, locArg, hostname, osName, in.Arch, in.AgentVersion, capJSON, in.Nonce, credDigest).Scan(&out)
	if err != nil {
		kbError(w, err)
		return
	}
	var obj map[string]any
	if err := json.Unmarshal(out, &obj); err != nil {
		failure(w, 503, "unavailable")
		return
	}
	obj["credential"] = credential
	delete(obj, "enrollment_command_id")
	jsonResponse(w, http.StatusCreated, obj)
}

func (s *identity) agentConfig(w http.ResponseWriter, r *http.Request) {
	p, ok := s.agentAuth(w, r)
	if !ok {
		return
	}
	since := 0
	if raw := r.URL.Query().Get("since"); raw != "" {
		n, err := strconv.Atoi(raw)
		if err != nil || n < 0 || n > 2147483647 {
			failure(w, 400, "invalid_input")
			return
		}
		since = n
	}
	var out json.RawMessage
	if err := s.pool.QueryRow(r.Context(), "SELECT coalesce(mirv_agent.agent_config($1,$2),'null'::jsonb)", p.digest, since).Scan(&out); err != nil {
		kbError(w, err)
		return
	}
	if string(bytes.TrimSpace(out)) == "null" {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.WriteHeader(http.StatusNotModified)
		return
	}
	jsonResponse(w, 200, out)
}

func (s *identity) agentCommandAck(w http.ResponseWriter, r *http.Request) {
	p, ok := s.agentAuth(w, r)
	if !ok {
		return
	}
	id := r.PathValue("command_id")
	if !orgIDPattern.MatchString(id) {
		failure(w, 400, "invalid_input")
		return
	}
	var in struct {
		LeaseToken string  `json:"lease_token"`
		Accepted   *bool   `json:"accepted"`
		Reason     *string `json:"reason"`
	}
	if !agentDecodeJSON(w, r, &in, agentCommandStatusMaxBytes) {
		return
	}
	if in.Accepted == nil || !agentLeaseToken(in.LeaseToken) {
		failure(w, 400, "invalid_input")
		return
	}
	reason := ""
	if in.Reason != nil {
		reason = *in.Reason
	}
	if len([]rune(reason)) > 512 || strings.ContainsRune(reason, 0) {
		failure(w, 400, "invalid_input")
		return
	}
	var out json.RawMessage
	if err := s.pool.QueryRow(r.Context(), "SELECT mirv_agent.command_ack($1,$2::uuid,$3,$4,$5)", p.digest, id, in.LeaseToken, *in.Accepted, reason).Scan(&out); err != nil {
		kbError(w, err)
		return
	}
	jsonResponse(w, 200, out)
}

func (s *identity) agentCommandStatus(w http.ResponseWriter, r *http.Request) {
	p, ok := s.agentAuth(w, r)
	if !ok {
		return
	}
	id := r.PathValue("command_id")
	if !orgIDPattern.MatchString(id) {
		failure(w, 400, "invalid_input")
		return
	}
	var in struct {
		LeaseToken string          `json:"lease_token"`
		State      string          `json:"state"`
		Progress   json.RawMessage `json:"progress"`
	}
	if !agentDecodeJSON(w, r, &in, agentCommandStatusMaxBytes) {
		return
	}
	if !agentLeaseToken(in.LeaseToken) || in.State == "" ||
		(in.State != "accepted" && in.State != "running" && in.State != "succeeded" && in.State != "failed" && in.State != "canceled") {
		failure(w, 400, "invalid_input")
		return
	}
	var progress any
	if len(in.Progress) > 0 && string(bytes.TrimSpace(in.Progress)) != "null" {
		var obj map[string]any
		if err := json.Unmarshal(in.Progress, &obj); err != nil || obj == nil || len(in.Progress) > 4096 {
			failure(w, 400, "invalid_input")
			return
		}
		var buf bytes.Buffer
		if err := json.Compact(&buf, in.Progress); err != nil || buf.Len() > 4096 {
			failure(w, 400, "invalid_input")
			return
		}
		progress = buf.String()
	}
	var out json.RawMessage
	if err := s.pool.QueryRow(r.Context(), "SELECT mirv_agent.command_status($1,$2::uuid,$3,$4,$5::jsonb)", p.digest, id, in.LeaseToken, in.State, progress).Scan(&out); err != nil {
		kbError(w, err)
		return
	}
	jsonResponse(w, 200, out)
}

func (s *identity) agentCommandResult(w http.ResponseWriter, r *http.Request) {
	p, ok := s.agentAuth(w, r)
	if !ok {
		return
	}
	id := r.PathValue("command_id")
	if !orgIDPattern.MatchString(id) {
		failure(w, 400, "invalid_input")
		return
	}
	var in struct {
		LeaseToken   string          `json:"lease_token"`
		State        string          `json:"state"`
		Result       json.RawMessage `json:"result"`
		ErrorCode    *string         `json:"error_code"`
		ErrorMessage *string         `json:"error_message"`
	}
	if !agentDecodeJSON(w, r, &in, agentCommandResultMaxBytes+4096) {
		return
	}
	if !agentLeaseToken(in.LeaseToken) || (in.State != "succeeded" && in.State != "failed" && in.State != "canceled") {
		failure(w, 400, "invalid_input")
		return
	}
	var result any
	if len(in.Result) > 0 {
		trimmed := bytes.TrimSpace(in.Result)
		if string(trimmed) != "null" {
			var obj map[string]any
			if err := json.Unmarshal(trimmed, &obj); err != nil || obj == nil {
				failure(w, 400, "invalid_input")
				return
			}
			compact, err := json.Marshal(obj)
			if err != nil || len(compact) > agentCommandResultMaxBytes {
				failure(w, 413, "payload_too_large")
				return
			}
			result = string(compact)
		}
	}
	code, message := "", ""
	if in.ErrorCode != nil {
		code = *in.ErrorCode
	}
	if in.ErrorMessage != nil {
		message = *in.ErrorMessage
	}
	if (code != "" && !agentErrorCodePattern.MatchString(code)) || len(code) > 64 || len([]rune(message)) > 512 ||
		strings.ContainsRune(code, 0) || strings.ContainsRune(message, 0) {
		failure(w, 400, "invalid_input")
		return
	}
	var out json.RawMessage
	if err := s.pool.QueryRow(r.Context(), "SELECT mirv_agent.command_result($1,$2::uuid,$3,$4,$5::jsonb,$6,$7)", p.digest, id, in.LeaseToken, in.State, result, code, message).Scan(&out); err != nil {
		kbError(w, err)
		return
	}
	jsonResponse(w, 200, out)
}

func readAgentSnapshotBody(w http.ResponseWriter, r *http.Request) ([]byte, int, string) {
	media, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || media != "application/json" {
		return nil, 400, "invalid_input"
	}
	encoding := strings.ToLower(strings.TrimSpace(r.Header.Get("Content-Encoding")))
	if encoding != "" && encoding != "gzip" {
		return nil, 400, "invalid_input"
	}
	limit := int64(agentSnapshotMaxBytes)
	if encoding == "gzip" {
		limit = agentSnapshotMaxGzip
	}
	r.Body = http.MaxBytesReader(w, r.Body, limit)
	body, err := io.ReadAll(r.Body)
	if err != nil {
		var mbe *http.MaxBytesError
		if errors.As(err, &mbe) {
			return nil, 413, "payload_too_large"
		}
		return nil, 400, "invalid_input"
	}
	if encoding == "gzip" {
		zr, err := gzip.NewReader(bytes.NewReader(body))
		if err != nil {
			return nil, 400, "invalid_input"
		}
		zr.Multistream(false)
		unpacked, err := io.ReadAll(io.LimitReader(zr, agentSnapshotMaxBytes+1))
		closeErr := zr.Close()
		if err != nil || closeErr != nil {
			return nil, 400, "invalid_input"
		}
		if len(unpacked) > agentSnapshotMaxBytes {
			return nil, 413, "payload_too_large"
		}
		body = unpacked
	}
	return body, 0, ""
}

func (s *identity) agentSnapshotUpload(w http.ResponseWriter, r *http.Request) {
	p, ok := s.agentAuth(w, r)
	if !ok {
		return
	}
	body, status, code := readAgentSnapshotBody(w, r)
	if status != 0 {
		failure(w, status, code)
		return
	}
	snap, err := parseAgentSnapshot(body, "agent", p.agentID)
	if err != nil {
		snapshotHTTPError(w, err)
		return
	}
	var out json.RawMessage
	if err := s.pool.QueryRow(r.Context(), "SELECT mirv_agent.snapshot_store($1,$2::uuid,$3,$4,$5,$6,$7,$8,$9,$10::jsonb,$11::jsonb)",
		p.digest, snap.SampleID, snap.CollectedAt, snap.AgentVersion, snap.CollectorVer, snap.ContentSHA256, snap.PayloadGzip, snap.PayloadBytes, snap.Uncompressed, snap.Summary, snap.Observations).Scan(&out); err != nil {
		kbError(w, err)
		return
	}
	status = http.StatusCreated
	var res struct {
		Status string `json:"status"`
	}
	if json.Unmarshal(out, &res) == nil && res.Status == "duplicate" {
		status = http.StatusOK
	}
	jsonResponse(w, status, out)
}

func (s *identity) agentSnapshotReceipt(w http.ResponseWriter, r *http.Request) {
	p, ok := s.agentAuth(w, r)
	if !ok {
		return
	}
	sample := r.PathValue("sample_id")
	if !orgIDPattern.MatchString(sample) {
		failure(w, 400, "invalid_input")
		return
	}
	var out json.RawMessage
	if err := s.pool.QueryRow(r.Context(), "SELECT mirv_agent.snapshot_receipt($1,$2::uuid)", p.digest, sample).Scan(&out); err != nil {
		kbError(w, err)
		return
	}
	jsonResponse(w, 200, out)
}

func (s *identity) agentDiagnostics(w http.ResponseWriter, r *http.Request) {
	p, ok := s.agentAuth(w, r)
	if !ok {
		return
	}
	var in struct {
		AgentVersion    string `json:"agent_version"`
		ConfigHash      string `json:"config_hash"`
		ServerReachable *bool  `json:"server_reachable"`
		QueueSize       int    `json:"queue_size"`
		LastErrors      []struct {
			At              string `json:"at"`
			Code            string `json:"code"`
			MessageRedacted string `json:"message_redacted"`
		} `json:"last_errors"`
	}
	if !agentDecodeJSON(w, r, &in, agentDiagnosticsMaxBytes) {
		return
	}
	if in.ServerReachable == nil || in.AgentVersion == "" || len([]rune(in.AgentVersion)) > 64 || len([]rune(in.ConfigHash)) > 128 ||
		in.QueueSize < 0 || in.QueueSize > 1000000 || len(in.LastErrors) > 100 {
		failure(w, 400, "invalid_input")
		return
	}
	for _, e := range in.LastErrors {
		if !agentErrorCodePattern.MatchString(e.Code) || e.MessageRedacted == "" || len([]rune(e.MessageRedacted)) > 512 ||
			strings.ContainsRune(e.MessageRedacted, 0) || !strings.HasSuffix(e.At, "Z") {
			failure(w, 400, "invalid_input")
			return
		}
		if _, err := time.Parse(time.RFC3339Nano, e.At); err != nil {
			failure(w, 400, "invalid_input")
			return
		}
		if secretMaterialPattern.MatchString(e.MessageRedacted) {
			failure(w, 422, "invalid_diagnostics")
			return
		}
	}
	if secretMaterialPattern.MatchString(in.ConfigHash) || secretMaterialPattern.MatchString(in.AgentVersion) {
		failure(w, 422, "invalid_diagnostics")
		return
	}
	payload, _ := json.Marshal(map[string]any{
		"agent_version": in.AgentVersion, "config_hash": in.ConfigHash, "server_reachable": *in.ServerReachable,
		"queue_size": in.QueueSize, "last_errors": in.LastErrors,
	})
	if _, err := s.pool.Exec(r.Context(), "SELECT mirv_agent.diagnostics_report($1,$2::jsonb)", p.digest, string(payload)); err != nil {
		kbError(w, err)
		return
	}
	jsonResponse(w, http.StatusAccepted, map[string]string{"status": "accepted"})
}

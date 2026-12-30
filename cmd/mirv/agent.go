// SPDX-License-Identifier: AGPL-3.0-or-later
package main

import (
	"bytes"
	"compress/gzip"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net"
	"net/http"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
	"time"

	"filippo.io/edwards25519"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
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
	mux.HandleFunc("POST /api/v1/mirv-agent/enroll/challenge", s.agentKeylessChallenge)
	mux.HandleFunc("POST /api/v1/mirv-agent/enroll", s.agentEnroll)
	mux.HandleFunc("GET /api/v1/mirv-agent/config", s.agentConfig)
	mux.HandleFunc("POST /api/v1/mirv-agent/requests/{request_id}/result", s.agentRequestResult)
	mux.HandleFunc("POST /api/v1/mirv-agent/snapshots", s.agentSnapshotUpload)
	mux.HandleFunc("GET /api/v1/mirv-agent/snapshots/{sample_id}", s.agentSnapshotReceipt)
	mux.HandleFunc("GET /api/v1/mirv-agent/updates/{request_id}/{artifact}", s.agentUpdateDownload)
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

type trustedProxySet []netip.Prefix

func parseTrustedProxies(raw string) (trustedProxySet, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil, nil
	}
	parts := strings.Split(raw, ",")
	if len(parts) > 64 {
		return nil, errors.New("too many trusted proxies")
	}
	trusted := make(trustedProxySet, 0, len(parts))
	for _, part := range parts {
		token := strings.TrimSpace(part)
		if token == "" || len(token) > 64 {
			return nil, errors.New("invalid trusted proxy")
		}
		var prefix netip.Prefix
		if strings.Contains(token, "/") {
			p, err := netip.ParsePrefix(token)
			if err != nil || p.Addr().Zone() != "" {
				return nil, errors.New("invalid trusted proxy")
			}
			bits := p.Bits()
			addr := p.Addr()
			if addr.Is4In6() {
				if bits < 96 {
					return nil, errors.New("invalid trusted proxy")
				}
				addr = addr.Unmap()
				bits -= 96
			}
			prefix = netip.PrefixFrom(addr, bits)
		} else {
			addr, err := netip.ParseAddr(token)
			if err != nil || addr.Zone() != "" {
				return nil, errors.New("invalid trusted proxy")
			}
			if addr.Is4In6() {
				addr = addr.Unmap()
			}
			prefix = netip.PrefixFrom(addr, addr.BitLen())
		}
		if !prefix.IsValid() || prefix.Bits() == 0 || prefix.Addr().Zone() != "" ||
			prefix.Addr().IsUnspecified() || prefix.Addr().IsMulticast() {
			return nil, errors.New("invalid trusted proxy")
		}
		trusted = append(trusted, prefix.Masked())
	}
	return trusted, nil
}

func agentAddrTrusted(addr netip.Addr, trusted trustedProxySet) bool {
	for _, prefix := range trusted {
		if prefix.Contains(addr) {
			return true
		}
	}
	return false
}

func parseAgentPeer(remoteAddr string) (netip.Addr, bool) {
	host, _, err := net.SplitHostPort(remoteAddr)
	if err != nil {
		host = remoteAddr
	}
	host = strings.TrimSpace(host)
	if host == "" || len(host) > 128 {
		return netip.Addr{}, false
	}
	addr, err := netip.ParseAddr(host)
	if err != nil {
		return netip.Addr{}, false
	}
	return addr.WithZone("").Unmap(), true
}

func forwardedAgentClientIP(values []string, trusted trustedProxySet) (netip.Addr, bool) {
	seen := 0
	for index := len(values) - 1; index >= 0; index-- {
		value := values[index]
		end := len(value)
		for {
			comma := strings.LastIndexByte(value[:end], ',')
			token := strings.TrimSpace(value[comma+1 : end])
			end = comma
			if token == "" || len(token) > 64 {
				return netip.Addr{}, false
			}
			addr, err := netip.ParseAddr(token)
			if err != nil || addr.Zone() != "" || addr.IsUnspecified() || addr.IsMulticast() {
				return netip.Addr{}, false
			}
			addr = addr.Unmap()
			seen++
			if seen > 32 {
				return netip.Addr{}, false
			}
			if !agentAddrTrusted(addr, trusted) {
				return addr, true
			}
			if comma < 0 {
				break
			}
		}
	}
	return netip.Addr{}, false
}

// agentRemoteIP returns the registration/rate-limit client address. It uses
// the direct TCP peer by default. Only when that peer is explicitly listed in
// MIRV_TRUSTED_PROXIES is the rightmost untrusted address in X-Forwarded-For
// used; malformed or missing chains safely fall back to the peer. Other
// forwarding headers are always ignored.
func (s *identity) agentRemoteIP(r *http.Request) string {
	peer, ok := parseAgentPeer(r.RemoteAddr)
	if !ok {
		return "unknown"
	}
	if len(s.trustedProxies) == 0 || !agentAddrTrusted(peer, s.trustedProxies) {
		return peer.String()
	}
	if client, ok := forwardedAgentClientIP(r.Header.Values("X-Forwarded-For"), s.trustedProxies); ok {
		return client.String()
	}
	return peer.String()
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
		Identity *struct {
			Algorithm string `json:"algorithm"`
			PublicKey string `json:"public_key"`
			Signature string `json:"signature"`
		} `json:"identity"`
		Hostname     string   `json:"hostname"`
		OS           string   `json:"os"`
		Arch         string   `json:"arch"`
		AgentVersion string   `json:"agent_version"`
		Capabilities []string `json:"capabilities"`
		Nonce        string   `json:"nonce"`
		Challenge    string   `json:"challenge"`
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
	keyProvided := in.RegistrationKey != ""
	keyDigest, keyOK := agentTokenDigest(in.RegistrationKey, "mirvk_")
	if !keyProvided {
		if in.Identity == nil {
			failure(w, 401, "invalid_registration_key")
			return
		}
		s.agentKeylessEnroll(w, r, in.Identity.Algorithm, in.Identity.PublicKey, in.Identity.Signature,
			hostname, osName, in.Arch, in.AgentVersion, in.Capabilities, in.Nonce, in.Challenge,
			in.SchemaVersion, validBinding, org != nil || dept != nil || loc != nil)
		return
	}
	var limitKey any
	if keyOK {
		limitKey = keyDigest
	}
	allowed := false
	err := s.pool.QueryRow(r.Context(), "SELECT mirv_agent.enroll_limit($1,$2)", s.agentRemoteIP(r), limitKey).Scan(&allowed)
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
	jsonResponse(w, http.StatusCreated, obj)
}

func agentIdentitySignatureMessage(origin, challenge, nonce, hostname, osName, arch, version, publicKey string, capabilities []string) []byte {
	var out strings.Builder
	field := func(value string) {
		out.WriteString(strconv.Itoa(len(value)))
		out.WriteByte(':')
		out.WriteString(value)
		out.WriteByte('|')
	}
	out.WriteString("mirv-agent-enroll-v2|")
	for _, value := range []string{origin, challenge, nonce, hostname, osName, arch, version, publicKey} {
		field(value)
	}
	out.WriteString(strconv.Itoa(len(capabilities)))
	out.WriteByte('|')
	for _, capability := range capabilities {
		field(capability)
	}
	return []byte(out.String())
}

func (s *identity) agentKeylessChallenge(w http.ResponseWriter, r *http.Request) {
	if !agentOriginOK(w, r, s.origin) {
		return
	}
	if s.rejectAgentNonBearer(w, r) {
		return
	}
	var allowed bool
	if err := s.pool.QueryRow(r.Context(), "SELECT mirv_agent.enroll_challenge_limit($1)", s.agentRemoteIP(r)).Scan(&allowed); err != nil {
		kbError(w, err)
		return
	}
	if !allowed {
		w.Header().Set("Retry-After", "60")
		failure(w, 429, "rate_limited")
		return
	}
	var in struct {
		SchemaVersion int `json:"schema_version"`
		Identity      *struct {
			Algorithm string `json:"algorithm"`
			PublicKey string `json:"public_key"`
		} `json:"identity"`
	}
	if !agentDecodeJSON(w, r, &in, 8192) {
		return
	}
	if in.SchemaVersion != 1 || in.Identity == nil || in.Identity.Algorithm != "ed25519" {
		failure(w, 400, "invalid_input")
		return
	}
	publicKey, ok := decodeAgentIdentityToken(in.Identity.PublicKey, ed25519.PublicKeySize)
	if !ok || !validAgentIdentityPublicKey(publicKey) {
		failure(w, 400, "invalid_input")
		return
	}
	var raw [32]byte
	if _, err := rand.Read(raw[:]); err != nil {
		failure(w, 503, "unavailable")
		return
	}
	challenge := base64.RawURLEncoding.EncodeToString(raw[:])
	challengeDigest := sha256.Sum256([]byte(challenge))
	identityDigest := sha256.Sum256(publicKey)
	var expiresAt time.Time
	if err := s.pool.QueryRow(r.Context(), "SELECT mirv_agent.enroll_challenge_create($1,$2,$3,$4)",
		identityDigest[:], challengeDigest[:], s.origin, 120).Scan(&expiresAt); err != nil {
		kbError(w, err)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	jsonResponse(w, 200, map[string]any{
		"challenge":  challenge,
		"expires_at": expiresAt.UTC().Format(time.RFC3339Nano),
	})
}

func validAgentIdentityPublicKey(publicKey []byte) bool {
	if len(publicKey) != ed25519.PublicKeySize {
		return false
	}
	point, err := new(edwards25519.Point).SetBytes(publicKey)
	if err != nil || !bytes.Equal(point.Bytes(), publicKey) {
		return false
	}
	reduced := new(edwards25519.Point).MultByCofactor(point)
	return reduced.Equal(edwards25519.NewIdentityPoint()) == 0
}

func decodeAgentIdentityToken(value string, size int) ([]byte, bool) {
	raw, err := base64.RawURLEncoding.DecodeString(value)
	if err != nil || len(raw) != size || base64.RawURLEncoding.EncodeToString(raw) != value {
		return nil, false
	}
	return raw, true
}

func (s *identity) keylessFailure(w http.ResponseWriter, r *http.Request, status int, code string) {
	var allowed bool
	if err := s.pool.QueryRow(r.Context(), "SELECT mirv_agent.enroll_keyless_failure_limit($1)", s.agentRemoteIP(r)).Scan(&allowed); err != nil {
		kbError(w, err)
		return
	}
	if !allowed {
		w.Header().Set("Retry-After", "60")
		failure(w, 429, "rate_limited")
		return
	}
	failure(w, status, code)
}

func (s *identity) agentKeylessEnroll(w http.ResponseWriter, r *http.Request, algorithm, publicKeyText, signatureText,
	hostname, osName, arch, agentVersion string, capabilities []string, nonce, challenge string,
	schemaVersion int, validBinding bool, bindingProvided bool) {
	if !validBinding || schemaVersion != 1 || bindingProvided || algorithm != "ed25519" ||
		hostname == "" || len([]rune(hostname)) > 255 || strings.ContainsAny(hostname, "\x00\r\n\t") ||
		osName == "" || len([]rune(osName)) > 128 || strings.ContainsAny(osName, "\x00\r\n\t") ||
		!agentArchPattern.MatchString(arch) || agentVersion == "" || len([]rune(agentVersion)) > 64 || strings.ContainsRune(agentVersion, 0) ||
		len([]rune(nonce)) < 16 || len([]rune(nonce)) > 256 || !agentNoncePattern.MatchString(nonce) ||
		capabilities == nil || len(capabilities) > 32 {
		s.keylessFailure(w, r, 400, "invalid_input")
		return
	}
	if _, ok := decodeAgentIdentityToken(challenge, 32); !ok {
		s.keylessFailure(w, r, 400, "invalid_input")
		return
	}
	for _, c := range capabilities {
		if len(c) < 1 || len([]rune(c)) > 64 || strings.ContainsRune(c, 0) {
			s.keylessFailure(w, r, 400, "invalid_input")
			return
		}
	}
	publicKey, ok := decodeAgentIdentityToken(publicKeyText, ed25519.PublicKeySize)
	if !ok || !validAgentIdentityPublicKey(publicKey) {
		s.keylessFailure(w, r, 400, "invalid_input")
		return
	}
	signature, ok := decodeAgentIdentityToken(signatureText, ed25519.SignatureSize)
	if !ok {
		s.keylessFailure(w, r, 400, "invalid_input")
		return
	}
	digest := sha256.Sum256(publicKey)
	message := agentIdentitySignatureMessage(s.origin, challenge, nonce, hostname, osName, arch, agentVersion, publicKeyText, capabilities)
	if !ed25519.Verify(ed25519.PublicKey(publicKey), message, signature) {
		s.keylessFailure(w, r, 401, "invalid_enrollment_signature")
		return
	}
	credential, credDigest, err := randomAgentSecret("mirva_")
	if err != nil {
		failure(w, 503, "unavailable")
		return
	}
	capJSON, _ := json.Marshal(capabilities)
	challengeDigest := sha256.Sum256([]byte(challenge))
	var out json.RawMessage
	if err := s.pool.QueryRow(r.Context(), "SELECT mirv_agent.enroll_keyless($1,$2,$3,$4,$5,$6,$7::jsonb,$8,$9,$10)",
		digest[:], publicKey, hostname, osName, arch, agentVersion, capJSON, credDigest, challengeDigest[:], s.origin).Scan(&out); err != nil {
		var pe *pgconn.PgError
		if errors.As(err, &pe) {
			switch pe.Code {
			case "M0042":
				s.keylessFailure(w, r, 401, "invalid_enrollment_challenge")
				return
			case "M0038":
				w.Header().Set("Retry-After", "60")
				failure(w, 429, "rate_limited")
				return
			}
		}
		kbError(w, err)
		return
	}
	var obj map[string]any
	if err := json.Unmarshal(out, &obj); err != nil {
		failure(w, 503, "unavailable")
		return
	}
	status, _ := obj["status"].(string)
	switch status {
	case "pending":
		jsonResponse(w, http.StatusAccepted, map[string]any{"status": "pending", "retry_after": 30})
	case "rejected":
		failure(w, 403, "enrollment_rejected")
	case "approved":
		delete(obj, "status")
		obj["credential"] = credential
		jsonResponse(w, http.StatusCreated, obj)
	default:
		failure(w, 503, "unavailable")
	}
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

func (s *identity) agentRequestResult(w http.ResponseWriter, r *http.Request) {
	p, ok := s.agentAuth(w, r)
	if !ok {
		return
	}
	id := r.PathValue("request_id")
	if !orgIDPattern.MatchString(id) {
		failure(w, 400, "invalid_input")
		return
	}
	var in struct {
		State        string          `json:"state"`
		Result       json.RawMessage `json:"result"`
		ErrorCode    *string         `json:"error_code"`
		ErrorMessage *string         `json:"error_message"`
	}
	if !agentDecodeJSON(w, r, &in, agentRequestResultMaxBytes+4096) {
		return
	}
	if in.State != "succeeded" && in.State != "failed" && in.State != "canceled" {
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
			if err != nil || len(compact) > agentRequestResultMaxBytes {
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
	if err := s.pool.QueryRow(r.Context(), "SELECT mirv_agent.request_result($1,$2::uuid,$3,$4::jsonb,$5,$6)", p.digest, id, in.State, result, code, message).Scan(&out); err != nil {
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
	if err := s.pool.QueryRow(r.Context(), "SELECT mirv_agent.snapshot_store($1,$2::uuid,$3,$4,$5,$6,$7,$8,$9,$10,$11::jsonb,$12::jsonb)",
		p.digest, snap.SampleID, snap.CollectedAt, snap.AgentVersion, snap.CollectorVer, snap.ContentSHA256, snap.StateSHA256, snap.PayloadGzip, snap.PayloadBytes, snap.Uncompressed, snap.Summary, snap.Observations).Scan(&out); err != nil {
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

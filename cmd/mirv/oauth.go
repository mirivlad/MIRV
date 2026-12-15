// SPDX-License-Identifier: AGPL-3.0-or-later
package main

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"github.com/jackc/pgx/v5"
	"html/template"
	"io"
	"mime"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"unicode"
)

const oauthRead = "runbooks:read"
const oauthWrite = "runbooks:read runbooks:write"

var pkcePattern = regexp.MustCompile("^[A-Za-z0-9._~-]{43,128}$")

func oauthRandom() (string, []byte, error) {
	var raw [32]byte
	if _, e := rand.Read(raw[:]); e != nil {
		return "", nil, e
	}
	v := base64.RawURLEncoding.EncodeToString(raw[:])
	h, _ := tokenDigest(v)
	return v, h, nil
}
func oauthScope(v string, defaultRead bool) (string, bool) {
	if v == "" {
		if defaultRead {
			return oauthRead, true
		}
		return "", true
	}
	read, write := false, false
	for _, x := range strings.Fields(v) {
		switch x {
		case oauthRead:
			read = true
		case "runbooks:write":
			write = true
		default:
			return "", false
		}
	}
	if write {
		return oauthWrite, true
	}
	if read {
		return oauthRead, true
	}
	return "", false
}
func redirectValid(s string) bool {
	if len(s) > 2048 || strings.ContainsAny(s, "#\\*") || strings.IndexFunc(s, func(r rune) bool { return unicode.IsControl(r) || unicode.IsSpace(r) }) >= 0 {
		return false
	}
	u, e := url.Parse(s)
	if e != nil || u.User != nil || u.Hostname() == "" || u.Opaque != "" || u.Fragment != "" {
		return false
	}
	q, e := url.ParseQuery(u.RawQuery)
	if e != nil {
		return false
	}
	for _, x := range []string{"code", "state", "iss", "error", "error_description"} {
		if q.Has(x) {
			return false
		}
	}
	if u.Scheme == "https" {
		return true
	}
	ip := net.ParseIP(u.Hostname())
	return u.Scheme == "http" && ip != nil && ip.IsLoopback()
}
func oauthError(w http.ResponseWriter, status int, code string) {
	jsonResponse(w, status, map[string]string{"error": code})
}
func (s *identity) resource() string { return s.origin + "/mcp" }
func (s *identity) registerOAuth(mux *http.ServeMux) {
	resource := func(w http.ResponseWriter, r *http.Request) {
		jsonResponse(w, 200, map[string]any{"resource": s.resource(), "authorization_servers": []string{s.origin}, "scopes_supported": []string{oauthRead, "runbooks:write"}, "bearer_methods_supported": []string{"header"}})
	}
	mux.HandleFunc("GET /.well-known/oauth-protected-resource/mcp", resource)
	mux.HandleFunc("GET /.well-known/oauth-protected-resource", resource)
	mux.HandleFunc("GET /.well-known/oauth-authorization-server", func(w http.ResponseWriter, r *http.Request) {
		jsonResponse(w, 200, map[string]any{"issuer": s.origin, "authorization_endpoint": s.origin + "/oauth/authorize", "token_endpoint": s.origin + "/oauth/token", "registration_endpoint": s.origin + "/oauth/register", "revocation_endpoint": s.origin + "/oauth/revoke", "response_types_supported": []string{"code"}, "grant_types_supported": []string{"authorization_code", "refresh_token"}, "token_endpoint_auth_methods_supported": []string{"none"}, "revocation_endpoint_auth_methods_supported": []string{"none"}, "code_challenge_methods_supported": []string{"S256"}, "scopes_supported": []string{oauthRead, "runbooks:write"}, "authorization_response_iss_parameter_supported": true})
	})
	mux.HandleFunc("POST /oauth/register", s.oauthRegister)
	mux.HandleFunc("GET /oauth/authorize", s.oauthAuthorize)
	mux.HandleFunc("POST /oauth/authorize", s.oauthAuthorize)
	mux.HandleFunc("POST /oauth/token", s.oauthToken)
	mux.HandleFunc("POST /oauth/revoke", s.oauthRevoke)
}
func (s *identity) oauthRegister(w http.ResponseWriter, r *http.Request) {
	// RFC 7591 extension metadata is ignored, never fetched from remote URLs.
	var in struct {
		Name      string   `json:"client_name"`
		Redirects []string `json:"redirect_uris"`
		Auth      string   `json:"token_endpoint_auth_method"`
		Grants    []string `json:"grant_types"`
		Responses []string `json:"response_types"`
		Scope     string   `json:"scope"`
	}
	media, _, e := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if e != nil || media != "application/json" {
		oauthError(w, 400, "invalid_client_metadata")
		return
	}
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16384))
	if dec.Decode(&in) != nil || !errors.Is(dec.Decode(new(any)), io.EOF) || len(in.Redirects) < 1 || len(in.Redirects) > 5 || in.Auth != "none" {
		oauthError(w, 400, "invalid_client_metadata")
		return
	}
	if in.Name == "" {
		in.Name = "OAuth client"
	}
	in.Name = strings.TrimSpace(in.Name)
	if len([]rune(in.Name)) < 1 || len([]rune(in.Name)) > 100 || strings.IndexFunc(in.Name, unicode.IsControl) >= 0 {
		oauthError(w, 400, "invalid_client_metadata")
		return
	}
	for _, v := range in.Redirects {
		if !redirectValid(v) {
			oauthError(w, 400, "invalid_redirect_uri")
			return
		}
	}
	for _, v := range in.Grants {
		if v != "authorization_code" && v != "refresh_token" {
			oauthError(w, 400, "invalid_client_metadata")
			return
		}
	}
	for _, v := range in.Responses {
		if v != "code" {
			oauthError(w, 400, "invalid_client_metadata")
			return
		}
	}
	if len(in.Grants) > 0 && !slices.Contains(in.Grants, "authorization_code") {
		oauthError(w, 400, "invalid_client_metadata")
		return
	}
	if _, ok := oauthScope(in.Scope, true); !ok {
		oauthError(w, 400, "invalid_client_metadata")
		return
	}
	var id string
	if e = s.pool.QueryRow(r.Context(), "SELECT mirv_auth.oauth_register($1,$2)::text", in.Name, in.Redirects).Scan(&id); e != nil {
		oauthError(w, 429, "temporarily_unavailable")
		return
	}
	jsonResponse(w, 201, map[string]any{"client_id": id, "client_name": in.Name, "redirect_uris": in.Redirects, "token_endpoint_auth_method": "none", "grant_types": []string{"authorization_code", "refresh_token"}, "response_types": []string{"code"}})
}
func oauthForm(w http.ResponseWriter, r *http.Request) bool {
	media, _, e := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if e != nil || media != "application/x-www-form-urlencoded" {
		oauthError(w, 400, "invalid_request")
		return false
	}
	r.Body = http.MaxBytesReader(w, r.Body, 16384)
	if r.ParseForm() != nil || r.URL.RawQuery != "" {
		oauthError(w, 400, "invalid_request")
		return false
	}
	for _, v := range r.PostForm {
		if len(v) != 1 {
			oauthError(w, 400, "invalid_request")
			return false
		}
	}
	return true
}
func consentMAC(session []byte, query string) string {
	h := hmac.New(sha256.New, session)
	h.Write([]byte("MIRV OAuth consent v1\x00" + query))
	return base64.RawURLEncoding.EncodeToString(h.Sum(nil))
}

type oauthChoice struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}
type oauthPage struct {
	Client, Redirect, Resource, Scope, Query, CSRF, User, Continue string
	SignedIn                                                       bool
	Choices                                                        []oauthChoice
}

var consentPage = template.Must(template.New("consent").Parse(`<!doctype html><html lang="ru"><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><title>M.I.R.V. — OAuth</title><style>body{font:16px system-ui,sans-serif;background:#171b24;color:#eee;max-width:580px;margin:48px auto;padding:20px}main{border:1px solid #555;border-radius:12px;padding:24px}a{color:#9bc8ff}label,select{display:block;margin:12px 0}select,button{font:inherit;padding:10px;max-width:100%}button{margin:8px 8px 0 0}code,p{overflow-wrap:anywhere}small{color:#bbc2cf}</style><main><h1>M.I.R.V. — OAuth</h1><p>Клиент / Client: <strong>{{.Client}}</strong></p><p>Redirect URI: <code>{{.Redirect}}</code></p><p>Resource: <code>{{.Resource}}</code></p><p>Scope: <code>{{.Scope}}</code></p>{{if .SignedIn}}<p>Пользователь / User: <strong>{{.User}}</strong></p><form method="post" action="/oauth/authorize"><input type="hidden" name="request" value="{{.Query}}"><input type="hidden" name="csrf" value="{{.CSRF}}">{{if .Choices}}<label>Организация / Organization<select name="org" required><option value="">Выберите / Select</option>{{range .Choices}}<option value="{{.ID}}">{{.Name}}</option>{{end}}</select></label><p><small>Разрешение действует только в выбранной организации. / Access is limited to the selected organization.</small></p><button name="decision" value="allow">Разрешить / Allow</button>{{else}}<p>Нет доступных организаций / No eligible organizations.</p>{{end}}<button name="decision" value="deny" formnovalidate>Отказать / Deny</button></form>{{else}}<p>Войдите в M.I.R.V. в отдельной вкладке, затем продолжите. / Sign in to M.I.R.V. in a separate tab, then continue.</p><p><a href="/" target="_blank" rel="noopener noreferrer">Вход / Sign in</a></p><p><a href="{{.Continue}}">Продолжить / Continue</a></p>{{end}}</main></html>`))

func (s *identity) oauthRedirect(w http.ResponseWriter, r *http.Request, q url.Values, key, value string) {
	u, _ := url.Parse(q.Get("redirect_uri"))
	v := u.Query()
	v.Set(key, value)
	v.Set("iss", s.origin)
	if q.Has("state") {
		v.Set("state", q.Get("state"))
	}
	u.RawQuery = v.Encode()
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Referrer-Policy", "no-referrer")
	http.Redirect(w, r, u.String(), http.StatusSeeOther)
}
func (s *identity) oauthAuthorize(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Referrer-Policy", "no-referrer")
	if len(r.URL.RawQuery) > 8192 {
		oauthError(w, 400, "invalid_request")
		return
	}
	q, e := url.ParseQuery(r.URL.RawQuery)
	if r.Method == "POST" {
		if r.Header.Get("Origin") != s.origin {
			failure(w, 403, "csrf_rejected")
			return
		}
		if !oauthForm(w, r) {
			return
		}
		q, e = url.ParseQuery(r.PostForm.Get("request"))
	}
	if e != nil {
		oauthError(w, 400, "invalid_request")
		return
	}
	for _, v := range q {
		if len(v) != 1 {
			oauthError(w, 400, "invalid_request")
			return
		}
	}
	if !orgIDPattern.MatchString(q.Get("client_id")) || !redirectValid(q.Get("redirect_uri")) {
		oauthError(w, 400, "invalid_request")
		return
	}
	var name string
	if e = s.pool.QueryRow(r.Context(), "SELECT mirv_auth.oauth_client($1::uuid,$2)", q.Get("client_id"), q.Get("redirect_uri")).Scan(&name); e != nil {
		oauthError(w, 400, "invalid_client")
		return
	}
	scope, ok := oauthScope(q.Get("scope"), true)
	challenge := q.Get("code_challenge")
	if q.Get("response_type") != "code" || q.Get("resource") != s.resource() || q.Get("code_challenge_method") != "S256" || len(challenge) != 43 || !pkcePattern.MatchString(challenge) || len(q.Get("state")) > 2048 || !ok {
		s.oauthRedirect(w, r, q, "error", "invalid_request")
		return
	}
	raw, e := base64.RawURLEncoding.DecodeString(challenge)
	if e != nil || len(raw) != 32 || base64.RawURLEncoding.EncodeToString(raw) != challenge {
		s.oauthRedirect(w, r, q, "error", "invalid_request")
		return
	}
	query := q.Encode()
	page := oauthPage{Client: name, Redirect: q.Get("redirect_uri"), Resource: s.resource(), Scope: scope, Query: query, Continue: "/oauth/authorize?" + query}
	var digest []byte
	if c, e := r.Cookie(s.cookie); e == nil {
		if h, ok := tokenDigest(c.Value); ok {
			if e = s.pool.QueryRow(r.Context(), "SELECT display_name FROM mirv_auth.session_user($1)", h).Scan(&page.User); e == nil {
				digest = h
				page.SignedIn = true
				page.CSRF = consentMAC(h, query)
			}
		}
	}
	if r.Method == "POST" {
		if !page.SignedIn || !hmac.Equal([]byte(page.CSRF), []byte(r.PostForm.Get("csrf"))) {
			failure(w, 403, "csrf_rejected")
			return
		}
		if r.PostForm.Get("decision") == "deny" {
			s.oauthRedirect(w, r, q, "error", "access_denied")
			return
		}
		org := r.PostForm.Get("org")
		if r.PostForm.Get("decision") != "allow" || !orgIDPattern.MatchString(org) {
			s.oauthRedirect(w, r, q, "error", "invalid_request")
			return
		}
		code, hash, e := oauthRandom()
		if e != nil {
			s.oauthRedirect(w, r, q, "error", "server_error")
			return
		}
		_, e = s.pool.Exec(r.Context(), "SELECT mirv_auth.oauth_authorize($1,$2,$3::uuid,$4::uuid,$5,$6,$7,$8)", digest, hash, q.Get("client_id"), org, q.Get("redirect_uri"), s.resource(), challenge, scope == oauthWrite)
		if e != nil {
			s.oauthRedirect(w, r, q, "error", "access_denied")
			return
		}
		s.oauthRedirect(w, r, q, "code", code)
		return
	}
	if page.SignedIn {
		var raw []byte
		if e = s.pool.QueryRow(r.Context(), "SELECT mirv_auth.oauth_choices($1,$2)", digest, scope == oauthWrite).Scan(&raw); e != nil || json.Unmarshal(raw, &page.Choices) != nil {
			oauthError(w, 503, "temporarily_unavailable")
			return
		}
	}
	w.Header().Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'")
	w.Header().Set("X-Frame-Options", "DENY")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_ = consentPage.Execute(w, page)
}
func (s *identity) oauthToken(w http.ResponseWriter, r *http.Request) {
	if !oauthForm(w, r) {
		return
	}
	q := r.PostForm
	if q.Get("resource") != s.resource() || !orgIDPattern.MatchString(q.Get("client_id")) || q.Has("client_secret") || r.Header.Get("Authorization") != "" {
		oauthError(w, 400, "invalid_request")
		return
	}
	access, ah, e := oauthRandom()
	if e != nil {
		oauthError(w, 503, "temporarily_unavailable")
		return
	}
	refresh, rh, e := oauthRandom()
	if e != nil {
		oauthError(w, 503, "temporarily_unavailable")
		return
	}
	var scope *string
	switch q.Get("grant_type") {
	case "authorization_code":
		code, ok := tokenDigest(q.Get("code"))
		verifier := q.Get("code_verifier")
		if !ok || !pkcePattern.MatchString(verifier) || !redirectValid(q.Get("redirect_uri")) {
			oauthError(w, 400, "invalid_grant")
			return
		}
		digest := sha256.Sum256([]byte(verifier))
		e = s.pool.QueryRow(r.Context(), "SELECT mirv_auth.oauth_exchange($1,$2::uuid,$3,$4,$5,$6,$7)", code, q.Get("client_id"), q.Get("redirect_uri"), s.resource(), base64.RawURLEncoding.EncodeToString(digest[:]), ah, rh).Scan(&scope)
	case "refresh_token":
		old, ok := tokenDigest(strings.TrimPrefix(q.Get("refresh_token"), "mirv_refresh_"))
		requested, valid := oauthScope(q.Get("scope"), false)
		if !ok || !strings.HasPrefix(q.Get("refresh_token"), "mirv_refresh_") || !valid {
			oauthError(w, 400, "invalid_grant")
			return
		}
		e = s.pool.QueryRow(r.Context(), "SELECT mirv_auth.oauth_refresh($1,$2::uuid,$3,$4,$5,$6)", old, q.Get("client_id"), s.resource(), requested, ah, rh).Scan(&scope)
	default:
		oauthError(w, 400, "unsupported_grant_type")
		return
	}
	if e != nil {
		if errors.Is(e, pgx.ErrNoRows) {
			oauthError(w, 400, "invalid_grant")
		} else {
			oauthError(w, 503, "temporarily_unavailable")
		}
		return
	}
	if scope == nil {
		oauthError(w, 400, "invalid_grant")
		return
	}
	jsonResponse(w, 200, map[string]any{"access_token": "mirv_" + access, "token_type": "Bearer", "expires_in": 3600, "refresh_token": "mirv_refresh_" + refresh, "scope": *scope})
}
func (s *identity) oauthRevoke(w http.ResponseWriter, r *http.Request) {
	if !oauthForm(w, r) {
		return
	}
	q := r.PostForm
	if !orgIDPattern.MatchString(q.Get("client_id")) || q.Has("client_secret") || r.Header.Get("Authorization") != "" {
		oauthError(w, 400, "invalid_request")
		return
	}
	v := q.Get("token")
	var h []byte
	var ok bool
	if strings.HasPrefix(v, "mirv_refresh_") {
		h, ok = tokenDigest(strings.TrimPrefix(v, "mirv_refresh_"))
	} else if strings.HasPrefix(v, "mirv_") {
		h, ok = tokenDigest(strings.TrimPrefix(v, "mirv_"))
	}
	if ok {
		if _, e := s.pool.Exec(r.Context(), "SELECT mirv_auth.oauth_revoke($1,$2::uuid,$3)", h, q.Get("client_id"), s.resource()); e != nil {
			oauthError(w, 503, "temporarily_unavailable")
			return
		}
	}
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(200)
}

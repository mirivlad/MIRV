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
	"strconv"
	"strings"
	"unicode"
)

const oauthRead = "runbooks:read"
const oauthWrite = "runbooks:read runbooks:write"

var pkcePattern = regexp.MustCompile("^[A-Za-z0-9._~-]{43,128}$")
var redirectHostPattern = regexp.MustCompile("^[A-Za-z0-9.-]+$")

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

// callbackOrigin returns a single CSP source, never arbitrary header syntax.
func callbackOrigin(u *url.URL) string {
	if u == nil || u.Hostname() == "" || (u.Scheme != "https" && u.Scheme != "http") {
		return ""
	}
	host := u.Hostname()
	if !redirectHostPattern.MatchString(host) && net.ParseIP(host) == nil {
		return ""
	}
	if strings.Contains(host, ":") {
		host = "[" + host + "]"
	}
	if port := u.Port(); port != "" {
		n, err := strconv.Atoi(port)
		if err != nil || n <= 0 || n > 65535 {
			return ""
		}
		host += ":" + strconv.Itoa(n)
	}
	return u.Scheme + "://" + host
}

func redirectValid(s string) bool {
	if len(s) > 2048 || strings.ContainsAny(s, "#\\*") || strings.IndexFunc(s, func(r rune) bool { return unicode.IsControl(r) || unicode.IsSpace(r) }) >= 0 {
		return false
	}
	u, e := url.Parse(s)
	if e != nil || u.User != nil || u.Hostname() == "" || u.Opaque != "" || u.Fragment != "" || callbackOrigin(u) == "" {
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
func oauthForm(w http.ResponseWriter, r *http.Request, repeatable ...string) bool {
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
	for key, v := range r.PostForm {
		if len(v) != 1 && !(slices.Contains(repeatable, key) && len(v) > 0 && len(v) <= 1000) {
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
	Client, Redirect, Resource, Scope, Query, CSRF, User, Continue, Retry string
	SignedIn, Russian, Write, Bridge, Rejected                            bool
	Choices                                                               []oauthChoice
}

var consentPage = template.Must(template.New("consent").Parse(`<!doctype html><html lang="{{if .Russian}}ru{{else}}en{{end}}"><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">{{if .Bridge}}<meta http-equiv="refresh" content="0;url={{.Retry}}">{{end}}<title>M.I.R.V. — OAuth</title>
<style>:root{color-scheme:light dark;--bg:#f4f6f9;--panel:#fff;--text:#202938;--line:#dce1e8;--accent:#3557b6;--muted:#667085}@media(prefers-color-scheme:dark){:root{--bg:#171b24;--panel:#232936;--text:#edf1f8;--line:#4b5565;--accent:#5d83e5;--muted:#bdc6d6}}body{font:16px system-ui,sans-serif;background:var(--bg);color:var(--text);max-width:620px;margin:32px auto;padding:16px}main{background:var(--panel);border:1px solid var(--line);border-radius:8px;padding:24px}h1{font-size:24px;margin:0 0 16px}a{color:var(--accent)}label{display:block;margin:10px 0}select,button{font:inherit;padding:10px;max-width:100%;border:1px solid var(--line);border-radius:6px}select{display:block;width:100%;margin-top:5px}button{margin:8px 8px 0 0;cursor:pointer}button[value=allow]{background:var(--accent);color:white}code,dd,p{overflow-wrap:anywhere}dt,small{color:var(--muted)}dd{margin:4px 0 12px}fieldset{border:1px solid var(--line);border-radius:6px;margin:14px 0;padding:12px}.scope-hint{font-size:14px;color:var(--muted);margin:4px 0 14px}.outside-access{display:flex;align-items:flex-start;gap:8px}.outside-access input{flex:0 0 auto;margin:4px 0 0}form:has(select[name=scope_mode] option[value=all]:checked) .org-choices,form:has(select[name=scope_mode] option[value=none]:checked) .org-choices{display:none}</style>
<main><h1>{{if .Russian}}Подключение к M.I.R.V.{{else}}Connect to M.I.R.V.{{end}}</h1><dl><dt>{{if .Russian}}Приложение{{else}}Application{{end}}</dt><dd><strong>{{.Client}}</strong></dd><dt>{{if .Russian}}Адрес возврата{{else}}Redirect URI{{end}}</dt><dd><code>{{.Redirect}}</code></dd><dt>{{if .Russian}}Ресурс{{else}}Resource{{end}}</dt><dd><code>{{.Resource}}</code></dd><dt>{{if .Russian}}Разрешения{{else}}Permissions{{end}}</dt><dd>{{if .Russian}}{{if .Write}}Чтение и запись{{else}}Только чтение{{end}}{{else}}{{if .Write}}Read and write{{else}}Read only{{end}}{{end}} <small>({{.Scope}})</small></dd></dl>
{{if .Rejected}}<p role="alert">{{if .Russian}}Сеанс изменился или истёк, либо подтверждение устарело. Откройте запрос заново и проверьте разрешения.{{else}}The session changed or expired, or the consent is stale. Open the request again and review its permissions.{{end}}</p><p><a href="{{.Continue}}">{{if .Russian}}Вернуться к согласованию{{else}}Return to consent{{end}}</a></p>{{else if .Bridge}}<p>{{if .Russian}}Проверяем существующий сеанс M.I.R.V.{{else}}Checking your existing M.I.R.V. session.{{end}}</p><p><a href="{{.Retry}}">{{if .Russian}}Продолжить{{else}}Continue{{end}}</a></p>{{else if .SignedIn}}<p>{{if .Russian}}Учётная запись{{else}}Account{{end}}: <strong>{{.User}}</strong></p><form method="post" action="/oauth/authorize"><input type="hidden" name="request" value="{{.Query}}"><input type="hidden" name="csrf" value="{{.CSRF}}"><label>{{if .Russian}}Доступ к организациям{{else}}Organization access{{end}}<select name="scope_mode"><option value="include">{{if .Russian}}Только выбранные{{else}}Selected only{{end}}</option><option value="all">{{if .Russian}}Все доступные организации{{else}}All accessible organizations{{end}}</option><option value="exclude">{{if .Russian}}Все кроме выбранных{{else}}All except selected{{end}}</option><option value="none">{{if .Russian}}Ни одной организации{{else}}No organizations{{end}}</option></select></label><fieldset class="org-choices"><legend>{{if .Russian}}Организации для выбора или исключения{{else}}Organizations to include or exclude{{end}}</legend>{{range .Choices}}<label><input type="checkbox" name="org" value="{{.ID}}"> {{.Name}}</label>{{end}}</fieldset><label class="outside-access"><input type="checkbox" name="outside" value="1" aria-describedby="outside-hint"><span>{{if .Russian}}Разрешить доступ к коллекциям Runbooks без организации{{else}}Allow access to standalone Runbooks collections{{end}}</span></label><p class="scope-hint" id="outside-hint">{{if .Russian}}Независимо от области организаций. Без этой галочки Runbooks вне организаций недоступны даже при выборе всех доступных организаций.{{else}}Independent of organization scope. Without this option, standalone Runbooks are unavailable even when all accessible organizations are selected.{{end}}</p><p><small>{{if .Russian}}Права проверяются при каждом запросе. Доступ к секретам не предоставляется.{{else}}Current permissions are checked on each request. Vault values are not accessible.{{end}}</small></p><button name="decision" value="allow">{{if .Russian}}Разрешить{{else}}Allow{{end}}</button><button name="decision" value="deny" formnovalidate>{{if .Russian}}Отказать{{else}}Deny{{end}}</button></form>
{{else}}<p>{{if .Russian}}Войдите в M.I.R.V. для продолжения.{{else}}Sign in to M.I.R.V. to continue.{{end}}</p><p><a href="/?oauth_return={{.Continue}}">{{if .Russian}}Войти{{else}}Sign in{{end}}</a></p><p><a href="{{.Continue}}">{{if .Russian}}Продолжить{{else}}Continue{{end}}</a></p>{{end}}</main></html>`))

// IPv6 literals are not valid host-source expressions in Chromium CSP.
// For an IPv6 callback, finish a browser form with a new first-party
// document before navigating to the exact validated return URI.
var oauthReturnPage = template.Must(template.New("return").Parse(`<!doctype html><html lang="{{if .Russian}}ru{{else}}en{{end}}"><meta charset="utf-8"><meta http-equiv="refresh" content="0;url={{.URL}}"><title>M.I.R.V. — OAuth</title><p><a href="{{.URL}}" rel="noreferrer">{{if .Russian}}Вернуться в приложение{{else}}Return to application{{end}}</a></p></html>`))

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
	if r.Method == "POST" && r.Header.Get("Sec-Fetch-Mode") == "navigate" && strings.Contains(u.Hostname(), ":") {
		w.Header().Set("Content-Security-Policy", "default-src 'none'; form-action 'none'; base-uri 'none'; frame-ancestors 'none'")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_ = oauthReturnPage.Execute(w, struct {
			URL     string
			Russian bool
		}{u.String(), strings.HasPrefix(strings.ToLower(strings.TrimSpace(r.Header.Get("Accept-Language"))), "ru")})
		return
	}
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
		if !oauthForm(w, r, "org") {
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
	// The internal retry marker belongs only to browser navigation, not
	// to the canonical OAuth request or its session-bound CSRF MAC.
	resumed := r.Method == "GET" && q.Get("mirv_session_check") == "1"
	if q.Has("mirv_session_check") {
		if !resumed {
			oauthError(w, 400, "invalid_request")
			return
		}
		q.Del("mirv_session_check")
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
	page := oauthPage{Russian: strings.HasPrefix(strings.ToLower(strings.TrimSpace(r.Header.Get("Accept-Language"))), "ru"), Write: scope == oauthWrite, Client: name, Redirect: q.Get("redirect_uri"), Resource: s.resource(), Scope: scope, Query: query, Continue: "/oauth/authorize?" + query}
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
			page.Rejected = true
			renderOAuthConsent(w, page, http.StatusForbidden)
			return
		}
		if r.PostForm.Get("decision") == "deny" {
			s.oauthRedirect(w, r, q, "error", "access_denied")
			return
		}
		mode := r.PostForm.Get("scope_mode")
		ids := r.PostForm["org"]
		if ids == nil {
			ids = []string{}
		}
		outside := r.PostForm.Get("outside") == "1"
		if mode == "all" || mode == "none" {
			ids = []string{}
		}
		var legacy any
		if mode == "" && len(ids) == 1 && !outside {
			mode = "include"
			legacy = ids[0]
		}
		if r.PostForm.Get("decision") != "allow" || !validIntegrationScope(mode, ids) {
			s.oauthRedirect(w, r, q, "error", "invalid_request")
			return
		}
		code, hash, e := oauthRandom()
		if e != nil {
			s.oauthRedirect(w, r, q, "error", "server_error")
			return
		}
		_, e = s.pool.Exec(r.Context(), "SELECT mirv_auth.oauth_authorize($1,$2,$3::uuid,$4::uuid,$5,$6::uuid[],$7,$8,$9,$10,$11)", digest, hash, q.Get("client_id"), legacy, mode, ids, outside, q.Get("redirect_uri"), s.resource(), challenge, scope == oauthWrite)
		if e != nil {
			s.oauthRedirect(w, r, q, "error", "access_denied")
			return
		}
		s.oauthRedirect(w, r, q, "code", code)
		return
	}
	// Strict session cookies are deliberately withheld on the original
	// cross-site navigation. Do one first-party browser navigation before
	// asking the person to sign in. No POST, approval, or token issuance.
	if !page.SignedIn && !resumed {
		page.Bridge = true
		page.Retry = page.Continue + "&mirv_session_check=1"
	}
	if page.SignedIn {
		var raw []byte
		if e = s.pool.QueryRow(r.Context(), "SELECT mirv_auth.oauth_choices($1,$2)", digest, scope == oauthWrite).Scan(&raw); e != nil || json.Unmarshal(raw, &page.Choices) != nil {
			oauthError(w, 503, "temporarily_unavailable")
			return
		}
	}
	renderOAuthConsent(w, page, http.StatusOK)
}
func renderOAuthConsent(w http.ResponseWriter, page oauthPage, status int) {
	// no-referrer forces Origin: null on native browser POST forms.
	// Retain the exact-origin check and session MAC; disclose only the
	// origin, never the consent query, in the Referer header.
	w.Header().Set("Referrer-Policy", "strict-origin")
	// Chromium checks the destination of redirects after form submissions.
	// Only the registered, validated callback origin can be added; the
	// form itself still submits to MIRV and the response uses the exact URI.
	action := "'self'"
	if page.SignedIn && !page.Rejected && redirectValid(page.Redirect) {
		u, _ := url.Parse(page.Redirect)
		if !strings.Contains(u.Hostname(), ":") {
			action += " " + callbackOrigin(u)
		}
	}
	w.Header().Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; form-action "+action+"; base-uri 'none'; frame-ancestors 'none'")
	w.Header().Set("X-Frame-Options", "DENY")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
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

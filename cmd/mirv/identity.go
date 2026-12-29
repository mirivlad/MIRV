// SPDX-License-Identifier: AGPL-3.0-or-later
package main

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

var usernamePattern = regexp.MustCompile("^[a-z0-9][a-z0-9_.-]{0,127}$")
var keyPattern = regexp.MustCompile("^[A-Za-z0-9_.:-]{1,128}$")

type credentials struct {
	Username string `json:"username"`
	Password string `json:"password"`
}
type userInfo struct {
	ID            string `json:"id"`
	Username      string `json:"username"`
	DisplayName   string `json:"display_name"`
	InstanceAdmin bool   `json:"instance_admin"`
}
type organization struct {
	ID         string     `json:"id"`
	Name       string     `json:"name"`
	Role       string     `json:"role"`
	CreatedAt  time.Time  `json:"created_at"`
	ArchivedAt *time.Time `json:"archived_at"`
}
type identity struct {
	vault          *vaultStore
	vaultMu        sync.Mutex
	vaultConfig    vaultConfig
	pool           *pgxpool.Pool
	origin         string
	secure         bool
	cookie         string
	dummy          string
	slots          chan struct{}
	trustedProxies trustedProxySet
}

func newIdentity(pool *pgxpool.Pool, origin string) (*identity, error) {
	u, err := url.Parse(origin)
	if err != nil || u.Host == "" || u.User != nil || u.Path != "" || u.RawQuery != "" || u.Fragment != "" || u.ForceQuery {
		return nil, errors.New("MIRV_PUBLIC_ORIGIN must be an exact origin")
	}
	secure := u.Scheme == "https"
	if !secure {
		ip := net.ParseIP(u.Hostname())
		if u.Scheme != "http" || (u.Hostname() != "localhost" && (ip == nil || !ip.IsLoopback())) {
			return nil, errors.New("HTTPS required except loopback development")
		}
	}
	dummy, err := hashPassword("random dummy credential for timing")
	if err != nil {
		return nil, err
	}
	cookie := "__Host-mirv_session"
	if !secure {
		cookie = "mirv_dev_session"
	}
	return &identity{pool: pool, origin: origin, secure: secure, cookie: cookie, dummy: dummy, slots: make(chan struct{}, 2)}, nil
}

func decodeJSON(w http.ResponseWriter, r *http.Request, dst any) error {
	return decodeJSONLimit(w, r, dst, 8192)
}
func decodeJSONLimit(w http.ResponseWriter, r *http.Request, dst any, limit int64) error {
	media, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || media != "application/json" {
		return errors.New("JSON required")
	}
	r.Body = http.MaxBytesReader(w, r.Body, limit)
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if err = dec.Decode(dst); err != nil {
		return err
	}
	if err = dec.Decode(new(any)); !errors.Is(err, io.EOF) {
		return errors.New("trailing JSON")
	}
	return nil
}
func failure(w http.ResponseWriter, status int, code string) {
	jsonResponse(w, status, map[string]string{"error": code})
}
func (s *identity) mutation(w http.ResponseWriter, r *http.Request) bool {
	if r.Header.Get("Origin") != s.origin || r.Header.Get("X-MIRV-CSRF") != "1" {
		failure(w, 403, "csrf_rejected")
		return false
	}
	return true
}
func (s *identity) setCookie(w http.ResponseWriter, value string, age int) {
	http.SetCookie(w, &http.Cookie{Name: s.cookie, Value: value, Path: "/", HttpOnly: true, Secure: s.secure, SameSite: http.SameSiteStrictMode, MaxAge: age})
}
func tokenDigest(token string) ([]byte, bool) {
	raw, err := base64.RawURLEncoding.DecodeString(token)
	if err != nil || len(raw) != 32 || base64.RawURLEncoding.EncodeToString(raw) != token {
		return nil, false
	}
	h := sha256.Sum256(raw)
	return h[:], true
}
func (s *identity) session(w http.ResponseWriter, r *http.Request) (userInfo, []byte, bool) {
	var u userInfo
	c, err := r.Cookie(s.cookie)
	if err != nil {
		failure(w, 401, "unauthenticated")
		return u, nil, false
	}
	digest, ok := tokenDigest(c.Value)
	if !ok {
		failure(w, 401, "unauthenticated")
		return u, nil, false
	}
	err = s.pool.QueryRow(r.Context(), "SELECT id::text,username,display_name,instance_admin FROM mirv_auth.session_user($1)", digest).Scan(&u.ID, &u.Username, &u.DisplayName, &u.InstanceAdmin)
	if errors.Is(err, pgx.ErrNoRows) {
		failure(w, 401, "unauthenticated")
		return u, nil, false
	}
	if err != nil {
		failure(w, 503, "unavailable")
		return u, nil, false
	}
	return u, digest, true
}
func (s *identity) register(mux *http.ServeMux) {
	s.registerMCP(mux)
	s.registerOAuth(mux)
	s.registerVault(mux)
	s.registerInventory(mux)
	s.registerAgent(mux)
	mux.HandleFunc("GET /api/v1/directory", s.directoryRead)
	mux.HandleFunc("GET /api/v1/directory/unassigned", s.directoryUnassigned)
	mux.HandleFunc("POST /api/v1/directory/write", s.directoryWrite)
	mux.HandleFunc("POST /api/v1/directory/assign", s.directoryAssign)
	mux.HandleFunc("POST /api/v1/auth/login", s.login)
	mux.HandleFunc("POST /api/v1/auth/logout", s.logout)
	mux.HandleFunc("GET /api/v1/auth/me", s.me)
	// Password rotation handlers are not exposed in 0.2 until their dedicated acceptance tests pass.
	mux.HandleFunc("GET /api/v1/accounts", s.accounts)
	mux.HandleFunc("POST /api/v1/accounts", s.accountCreate)
	mux.HandleFunc("POST /api/v1/accounts/{id}/change", s.accountChange)
	mux.HandleFunc("GET /api/v1/organizations/{id}/members", s.members)
	mux.HandleFunc("POST /api/v1/organizations/{id}/members", s.memberChange)
	mux.HandleFunc("GET /api/v1/organizations", s.organizations)
	mux.HandleFunc("POST /api/v1/organizations", s.createOrganization)
	mux.HandleFunc("POST /api/v1/organizations/{id}/change", s.changeOrganization)
	mux.HandleFunc("POST /api/v1/organizations/{id}/purge", s.purgeOrganization)
	mux.HandleFunc("GET /api/v1/runbooks/{kind}", s.kbRead)
	mux.HandleFunc("POST /api/v1/runbooks/write", s.kbWrite)
	mux.HandleFunc("POST /api/v1/runbooks/manage", s.kbManage)
	mux.HandleFunc("POST /api/v1/runbooks/template", s.kbTemplate)
	mux.HandleFunc("GET /api/v1/runbooks/bundle", s.kbBundleExport)
	mux.HandleFunc("POST /api/v1/runbooks/bundle", s.kbBundleImport)
	mux.HandleFunc("GET /api/v1/runbooks/acl", s.kbACLRead)
	mux.HandleFunc("POST /api/v1/runbooks/acl", s.kbACLWrite)
	mux.HandleFunc("GET /api/v1/runbooks/purge-impact", s.kbImpact)
	mux.HandleFunc("GET /api/v1/runbooks/attachments", s.kbAttachments)
	mux.HandleFunc("POST /api/v1/runbooks/attachments", s.kbUpload)
	mux.HandleFunc("POST /api/v1/runbooks/attachments/delete", s.kbAttachmentDelete)
	mux.HandleFunc("GET /api/v1/runbooks/attachment/{id}", s.kbAttachment)
}
func (s *identity) login(w http.ResponseWriter, r *http.Request) {
	if !s.mutation(w, r) {
		return
	}
	var in credentials
	if decodeJSON(w, r, &in) != nil || !usernamePattern.MatchString(in.Username) || len(in.Password) > 1024 || in.Password == "" {
		failure(w, 400, "invalid_input")
		return
	}
	select {
	case s.slots <- struct{}{}:
		defer func() { <-s.slots }()
	default:
		w.Header().Set("Retry-After", "5")
		failure(w, 429, "try_later")
		return
	}
	var allowed bool
	if err := s.pool.QueryRow(r.Context(), "SELECT mirv_auth.consume_login_budget()").Scan(&allowed); err != nil {
		failure(w, 503, "unavailable")
		return
	}
	if !allowed {
		w.Header().Set("Retry-After", "60")
		failure(w, 429, "try_later")
		return
	}
	var id, encoded string
	err := s.pool.QueryRow(r.Context(), "SELECT user_id::text,password_hash FROM mirv_auth.lookup_login($1)", in.Username).Scan(&id, &encoded)
	if errors.Is(err, pgx.ErrNoRows) {
		encoded = s.dummy
	} else if err != nil {
		failure(w, 503, "unavailable")
		return
	}
	valid := verifyPassword(in.Password, encoded)
	if !valid || id == "" {
		failure(w, 401, "invalid_credentials")
		return
	}
	raw := make([]byte, 32)
	if _, err = rand.Read(raw); err != nil {
		failure(w, 503, "unavailable")
		return
	}
	digest := sha256.Sum256(raw)
	tx, err := s.pool.Begin(r.Context())
	if err != nil {
		failure(w, 503, "unavailable")
		return
	}
	defer tx.Rollback(context.Background())
	var created bool
	if err = tx.QueryRow(r.Context(), "SELECT mirv_auth.create_verified_session($1::uuid,$2,$3)", id, digest[:], encoded).Scan(&created); err != nil || !created {
		failure(w, 503, "unavailable")
		return
	}
	if c, e := r.Cookie(s.cookie); e == nil {
		if old, ok := tokenDigest(c.Value); ok {
			if _, e = tx.Exec(r.Context(), "SELECT mirv_auth.revoke_session($1)", old); e != nil {
				failure(w, 503, "unavailable")
				return
			}
		}
	}
	if err = tx.Commit(r.Context()); err != nil {
		failure(w, 503, "unavailable")
		return
	}
	s.setCookie(w, base64.RawURLEncoding.EncodeToString(raw), 43200)
	jsonResponse(w, 200, map[string]string{"status": "ok"})
}
func (s *identity) logout(w http.ResponseWriter, r *http.Request) {
	if !s.mutation(w, r) {
		return
	}
	_, digest, ok := s.session(w, r)
	if !ok {
		return
	}
	if _, err := s.pool.Exec(r.Context(), "SELECT mirv_auth.revoke_session($1)", digest); err != nil {
		failure(w, 503, "unavailable")
		return
	}
	s.setCookie(w, "", -1)
	jsonResponse(w, 200, map[string]string{"status": "ok"})
}
func (s *identity) me(w http.ResponseWriter, r *http.Request) {
	u, _, ok := s.session(w, r)
	if ok {
		jsonResponse(w, 200, u)
	}
}
func (s *identity) organizations(w http.ResponseWriter, r *http.Request) {
	u, _, ok := s.session(w, r)
	if !ok {
		return
	}
	ctx := r.Context()
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		failure(w, 503, "unavailable")
		return
	}
	defer tx.Rollback(context.Background())
	if _, err = tx.Exec(ctx, "SELECT set_config('mirv.actor_id',$1,true)", u.ID); err != nil {
		failure(w, 503, "unavailable")
		return
	}
	rows, err := tx.Query(ctx, "SELECT o.id::text,o.name,m.role,o.created_at,o.archived_at FROM mirv.organizations o JOIN mirv.memberships m ON m.org_id=o.id WHERE m.user_id=$1::uuid ORDER BY o.name,o.id", u.ID)
	if err != nil {
		failure(w, 503, "unavailable")
		return
	}
	defer rows.Close()
	items := []organization{}
	for rows.Next() {
		var o organization
		if err = rows.Scan(&o.ID, &o.Name, &o.Role, &o.CreatedAt, &o.ArchivedAt); err != nil {
			failure(w, 503, "unavailable")
			return
		}
		items = append(items, o)
	}
	if rows.Err() != nil || tx.Commit(ctx) != nil {
		failure(w, 503, "unavailable")
		return
	}
	jsonResponse(w, 200, items)
}
func (s *identity) createOrganization(w http.ResponseWriter, r *http.Request) {
	if !s.mutation(w, r) {
		return
	}
	u, digest, ok := s.session(w, r)
	if !ok {
		return
	}
	if !u.InstanceAdmin {
		failure(w, 403, "forbidden")
		return
	}
	var in struct {
		Name       string `json:"name"`
		RequestKey string `json:"request_key"`
	}
	if decodeJSON(w, r, &in) != nil {
		failure(w, 400, "invalid_input")
		return
	}
	in.Name = strings.TrimSpace(in.Name)
	if in.Name == "" || len([]rune(in.Name)) > 255 || !keyPattern.MatchString(in.RequestKey) {
		failure(w, 400, "invalid_input")
		return
	}
	var id string
	err := s.pool.QueryRow(r.Context(), "SELECT mirv_auth.create_organization($1,$2,$3)::text", digest, in.Name, in.RequestKey).Scan(&id)
	if err != nil {
		var pe *pgconn.PgError
		if errors.As(err, &pe) {
			switch pe.Code {
			case "M0001":
				failure(w, 409, "organization_name_unavailable")
				return
			case "23505":
				failure(w, 409, "request_key_conflict")
				return
			case "42501":
				failure(w, 403, "forbidden")
				return
			case "22023":
				failure(w, 400, "invalid_input")
				return
			}
		}
		failure(w, 503, "unavailable")
		return
	}
	tx, err := s.pool.Begin(r.Context())
	if err != nil {
		failure(w, 503, "unavailable")
		return
	}
	defer tx.Rollback(context.Background())
	if _, err = tx.Exec(r.Context(), "SELECT set_config('mirv.actor_id',$1,true)", u.ID); err != nil {
		failure(w, 503, "unavailable")
		return
	}
	var o organization
	err = tx.QueryRow(r.Context(), "SELECT o.id::text,o.name,m.role,o.created_at,o.archived_at FROM mirv.organizations o JOIN mirv.memberships m ON m.org_id=o.id WHERE o.id=$1::uuid AND m.user_id=$2::uuid", id, u.ID).Scan(&o.ID, &o.Name, &o.Role, &o.CreatedAt, &o.ArchivedAt)
	if err != nil || tx.Commit(r.Context()) != nil {
		failure(w, 503, "unavailable")
		return
	}
	jsonResponse(w, 200, o)
}

var orgIDPattern = regexp.MustCompile("^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")

func (s *identity) changeOrganization(w http.ResponseWriter, r *http.Request) {
	if !s.mutation(w, r) {
		return
	}
	_, digest, ok := s.session(w, r)
	if !ok {
		return
	}
	id := r.PathValue("id")
	var in struct {
		Action string `json:"action"`
		Name   string `json:"name"`
	}
	if !orgIDPattern.MatchString(id) || decodeJSON(w, r, &in) != nil {
		failure(w, 400, "invalid_input")
		return
	}
	in.Name = strings.TrimSpace(in.Name)
	switch in.Action {
	case "rename":
		if in.Name == "" || len([]rune(in.Name)) > 255 {
			failure(w, 400, "invalid_input")
			return
		}
	case "archive", "restore":
		if in.Name != "" {
			failure(w, 400, "invalid_input")
			return
		}
	default:
		failure(w, 400, "invalid_input")
		return
	}
	_, err := s.pool.Exec(r.Context(), "SELECT mirv_auth.change_organization($1,$2::uuid,$3,$4)", digest, id, in.Action, in.Name)
	if err != nil {
		var pe *pgconn.PgError
		if errors.As(err, &pe) {
			switch pe.Code {
			case "M0001":
				failure(w, 409, "organization_name_unavailable")
				return
			case "42501":
				failure(w, 403, "forbidden")
				return
			case "22023":
				failure(w, 400, "invalid_input")
				return
			}
		}
		failure(w, 503, "unavailable")
		return
	}
	jsonResponse(w, 200, map[string]string{"status": "ok"})
}

func (s *identity) purgeOrganization(w http.ResponseWriter, r *http.Request) {
	if !s.mutation(w, r) {
		return
	}
	_, digest, ok := s.session(w, r)
	if !ok {
		return
	}
	id := strings.ToLower(r.PathValue("id"))
	var in struct {
		Mode         string `json:"mode"`
		Confirmation string `json:"confirmation"`
		Snapshot     string `json:"snapshot"`
	}
	if !orgIDPattern.MatchString(id) || decodeJSON(w, r, &in) != nil || (in.Mode != "detach" && in.Mode != "delete") || in.Confirmation != id {
		failure(w, 400, "invalid_input")
		return
	}
	_, err := s.pool.Exec(r.Context(), "SELECT mirv_auth.purge_organization($1,$2::uuid,$3,$4,$5)", digest, id, in.Mode, in.Confirmation, in.Snapshot)
	if err != nil {
		var pe *pgconn.PgError
		if errors.As(err, &pe) {
			switch pe.Code {
			case "M0012":
				failure(w, 409, "impact_changed")
				return
			case "M0002":
				failure(w, 409, "organization_archive_required")
				return
			case "M0003", "23503":
				failure(w, 409, "organization_dependencies")
				return
			case "23505":
				failure(w, 409, "request_key_conflict")
				return
			case "42501":
				failure(w, 403, "forbidden")
				return
			case "22023":
				failure(w, 400, "invalid_input")
				return
			}
		}
		failure(w, 503, "unavailable")
		return
	}
	jsonResponse(w, 200, map[string]string{"status": "ok"})
}

// bootstrap accepts credentials exclusively via stdin, never CLI flags or HTTP.
func bootstrap() error {
	var in credentials
	dec := json.NewDecoder(io.LimitReader(os.Stdin, 8193))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&in); err != nil || !usernamePattern.MatchString(in.Username) {
		return errors.New("invalid bootstrap input")
	}
	if err := dec.Decode(new(any)); !errors.Is(err, io.EOF) {
		return errors.New("invalid bootstrap input")
	}
	encoded, err := hashPassword(in.Password)
	if err != nil {
		return err
	}
	cfg, err := ownerConfig()
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		return errors.New("bootstrap pool unavailable")
	}
	defer pool.Close()
	tx, err := pool.Begin(ctx)
	if err != nil {
		return errors.New("bootstrap transaction unavailable")
	}
	defer tx.Rollback(context.Background())
	if _, err = tx.Exec(ctx, "SELECT pg_advisory_xact_lock(736420109)"); err != nil {
		return errors.New("bootstrap lock failed")
	}
	var empty bool
	if err = tx.QueryRow(ctx, "SELECT NOT EXISTS(SELECT 1 FROM mirv.users)").Scan(&empty); err != nil || !empty {
		return errors.New("bootstrap requires empty user directory")
	}
	var id string
	if err = tx.QueryRow(ctx, "INSERT INTO mirv.users(username,display_name) VALUES($1,$1) RETURNING id::text", in.Username).Scan(&id); err != nil {
		return errors.New("bootstrap user creation failed")
	}
	if _, err = tx.Exec(ctx, "INSERT INTO mirv_auth.credentials(user_id,password_hash,instance_admin) VALUES($1::uuid,$2,true)", id, encoded); err != nil {
		return errors.New("bootstrap credential creation failed")
	}
	return tx.Commit(ctx)
}

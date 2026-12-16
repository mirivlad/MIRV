// SPDX-License-Identifier: AGPL-3.0-or-later
package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"testing"

	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

// Only tests/vault-db-smoke.sh should enable this, against its disposable DB.
func TestVaultStoreIntegration(t *testing.T) {
	if os.Getenv("MIRV_VAULT_INTEGRATION_TEST") != "1" {
		t.Skip("isolated DB integration test")
	}
	if os.Getenv("MIRV_DB_NAME") != "mirv_vault_test" {
		t.Fatal("refusing non-test database")
	}
	ctx := context.Background()
	cfg, err := ownerConfig()
	if err != nil {
		t.Fatal(err)
	}
	owner, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer owner.Close()
	exec := func(q string, args ...any) {
		t.Helper()
		if _, err := owner.Exec(ctx, q, args...); err != nil {
			t.Fatal(err)
		}
	}
	var empty bool
	if err := owner.QueryRow(ctx, "SELECT to_regclass('public.mirv_schema_migrations') IS NULL").Scan(&empty); err != nil || !empty {
		t.Fatal("test database must be fresh")
	}
	// Exercise migration 015 -> 016 without rewriting the historical files.
	func() {
		names, ver := migrationNames, schemaVersion
		defer func() { migrationNames, schemaVersion = names, ver }()
		migrationNames, schemaVersion = names[:15], 15
		if err := applyMigrations(ctx, owner, os.Getenv("MIRV_DB_PASSWORD")); err != nil {
			t.Fatal(err)
		}
	}()
	const alice = "10000000-0000-4000-8000-000000000001"
	const bob = "10000000-0000-4000-8000-000000000002"
	const carol = "10000000-0000-4000-8000-000000000003"
	const outsider = "10000000-0000-4000-8000-000000000004"
	const org = "20000000-0000-4000-8000-000000000001"
	const other = "20000000-0000-4000-8000-000000000002"
	const record = "30000000-0000-4000-8000-000000000001"
	const rootID = "40000000-0000-4000-8000-000000000001"
	exec("INSERT INTO mirv.users(id,username,display_name) VALUES($1,'alice','Alice'),($2,'bob','Bob'),($3,'carol','Carol'),($4,'other','Other')", alice, bob, carol, outsider)
	exec("INSERT INTO mirv_auth.credentials(user_id,password_hash,instance_admin) SELECT id,'unusable-test-fixture',username IN ('bob','other') FROM mirv.users")
	exec("INSERT INTO mirv.organizations(id,name) VALUES($1,'Existing org'),($2,'Empty org')", org, other)
	exec("INSERT INTO mirv.memberships(org_id,user_id,role) VALUES($1,$2,'owner'),($1,$3,'owner'),($1,$4,'viewer'),($5,$6,'owner')", org, alice, bob, carol, other, outsider)
	for i := 1; i <= 2; i++ {
		if err := applyMigrations(ctx, owner, os.Getenv("MIRV_DB_PASSWORD")); err != nil {
			t.Fatal(err)
		}
	}
	var count int
	if err := owner.QueryRow(ctx, "SELECT count(*) FROM mirv.organizations").Scan(&count); err != nil || count != 2 {
		t.Fatal("upgrade lost organizations")
	}
	rcfg, err := dbConfig()
	if err != nil {
		t.Fatal(err)
	}
	runtime, err := pgxpool.NewWithConfig(ctx, rcfg)
	if err != nil {
		t.Fatal(err)
	}
	defer runtime.Close()
	if err := ready(ctx, runtime); err != nil {
		t.Fatal(err)
	}
	session := func(user string) []byte {
		t.Helper()
		token, err := newVaultKey()
		if err != nil {
			t.Fatal(err)
		}
		exec("INSERT INTO mirv_auth.sessions(token_hash,user_id,expires_at) VALUES($1,$2,now()+interval '1 hour')", token[:], user)
		return token[:]
	}
	a, b, c, x := session(alice), session(bob), session(carol), session(outsider)
	key, err := newVaultKey()
	if err != nil {
		t.Fatal(err)
	}
	v := &vaultStore{runtime, &vaultRoot{rootID, key}}
	assertCode := func(err error, code string) {
		t.Helper()
		var pgErr *pgconn.PgError
		if !errors.As(err, &pgErr) || pgErr.Code != code {
			t.Fatalf("expected SQLSTATE %s, got %v", code, err)
		}
	}
	auditCount := func() int {
		t.Helper()
		var n int
		if err := owner.QueryRow(ctx, "SELECT count(*) FROM mirv.audit_events WHERE object_id=$1 AND action LIKE 'vault.reveal.%'", record).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	acl := func() int64 {
		t.Helper()
		var n int64
		if err := owner.QueryRow(ctx, "SELECT acl_version FROM mirv_vault.records WHERE org_id=$1 AND id=$2", org, record).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	grant := func(user string, perm int, version int64) error {
		_, err := runtime.Exec(ctx, "SELECT mirv_vault.set_grant($1,$2,$3,$4,$5,$6)", a, org, record, user, perm, version)
		return err
	}
	read := func(token []byte, scope string, want []byte) {
		t.Helper()
		out, err := v.reveal(ctx, token, scope, record, "view")
		if err != nil || !bytes.Equal(out, want) {
			t.Fatalf("reveal failed: %v", err)
		}
		clear(out)
	}
	denied := func(token []byte, scope string) {
		t.Helper()
		out, err := v.reveal(ctx, token, scope, record, "copy")
		if out != nil {
			t.Fatal("unauthorized plaintext")
		}
		assertCode(err, "42501")
	}
	meta := func(token []byte) error {
		var raw []byte
		return runtime.QueryRow(ctx, "SELECT mirv_vault.metadata($1,$2,$3)", token, org, record).Scan(&raw)
	}
	p1, p2 := []byte("synthetic revision one"), []byte("synthetic revision two")
	if _, err := v.write(ctx, c, org, record, 0, "Lab service", p1); err == nil {
		t.Fatal("viewer created a record")
	}
	rev, err := v.write(ctx, a, org, record, 0, "Lab service", p1)
	if err != nil || rev != 1 {
		t.Fatalf("create failed: %v", err)
	}
	catalog := func(token []byte, scope string, want int) {
		t.Helper()
		var n int
		err := runtime.QueryRow(ctx, "SELECT jsonb_array_length(mirv_vault.catalog($1,$2,$3))", token, scope, 0).Scan(&n)
		if want < 0 {
			assertCode(err, "42501")
			return
		}
		if err != nil || n != want {
			t.Fatalf("catalog count %d, want %d: %v", n, want, err)
		}
	}
	catalog(a, org, 1)
	catalog(b, org, 0)
	catalog(x, org, -1)
	if err := meta(a); err != nil {
		t.Fatal(err)
	}
	assertCode(meta(b), "42501")
	denied(b, org)
	denied(x, org)
	denied(a, other)
	denied(make([]byte, 32), org)
	if auditCount() != 0 {
		t.Fatal("denied reveal wrote success audit")
	}
	read(a, org, p1)
	if auditCount() != 1 {
		t.Fatal("success audit missing")
	}
	if err := grant(bob, 2, acl()); err != nil {
		t.Fatal(err)
	}
	catalog(b, org, 0)
	read(b, org, p1)
	assertCode(meta(b), "42501")
	_, err = v.write(ctx, b, org, record, 1, "Lab service", p2)
	assertCode(err, "42501")
	if err := grant(carol, 4, acl()); err != nil {
		t.Fatal(err)
	}
	denied(c, org)
	assertCode(meta(c), "42501")
	rev, err = v.write(ctx, c, org, record, 1, "Lab service", p2)
	if err != nil || rev != 2 {
		t.Fatalf("append failed: %v", err)
	}
	read(a, org, p2)
	_, err = v.write(ctx, c, org, record, 1, "Lab service", p1)
	assertCode(err, "M0011")
	assertCode(grant(bob, 1, acl()-1), "M0011")
	assertCode(grant(outsider, 2, acl()), "M0022")
	assertCode(grant(alice, 0, acl()), "M0020")
	_, err = owner.Exec(ctx, "DELETE FROM mirv.memberships WHERE org_id=$1 AND user_id=$2", org, alice)
	assertCode(err, "M0020")
	_, err = owner.Exec(ctx, "UPDATE mirv.users SET disabled=true WHERE id=$1", alice)
	assertCode(err, "M0020")

	if err := grant(bob, 8, acl()); err != nil {
		t.Fatal(err)
	}
	denied(b, org)
	_, err = runtime.Exec(ctx, "SELECT mirv_vault.set_grant($1,$2,$3,$4,2,$5)", b, org, record, bob, acl())
	if err != nil {
		t.Fatal("explicit grant manager cannot delegate", err)
	}
	read(b, org, p2)
	// Revocation of membership destroys the grant, not merely hides it.
	oldACL := acl()
	exec("DELETE FROM mirv.memberships WHERE org_id=$1 AND user_id=$2", org, bob)
	if acl() <= oldACL {
		t.Fatal("membership deletion did not advance ACL revision")
	}
	exec("INSERT INTO mirv.memberships(org_id,user_id,role) VALUES($1,$2,'owner')", org, bob)
	denied(b, org)
	// No direct SQL table access or helper execution by runtime.
	for _, q := range []string{"SELECT * FROM mirv_vault.keys", "SELECT * FROM mirv_vault.revisions", "SELECT * FROM mirv_vault.grants", "SELECT mirv_vault.actor(NULL,NULL,NULL,0)"} {
		_, err := runtime.Exec(ctx, q)
		assertCode(err, "42501")
	}
	if err := owner.QueryRow(ctx, "SELECT count(*) FROM mirv_vault.revisions").Scan(&count); err != nil || count != 2 {
		t.Fatal("immutable history not preserved")
	}
	if err := owner.QueryRow(ctx, "SELECT count(*) FROM mirv_vault.keys").Scan(&count); err != nil || count != 1 {
		t.Fatal("wrong key count")
	}
	var ciphertext []byte
	if err := owner.QueryRow(ctx, "SELECT envelope FROM mirv_vault.revisions WHERE org_id=$1 AND record_id=$2 AND revision=2", org, record).Scan(&ciphertext); err != nil || bytes.Contains(ciphertext, p2) {
		t.Fatal("invalid stored ciphertext")
	}
	before := auditCount()
	wrong, err := newVaultKey()
	if err != nil {
		t.Fatal(err)
	}
	invalid := &vaultStore{runtime, &vaultRoot{rootID, wrong}}
	if plain, err := invalid.reveal(ctx, a, org, record, "view"); plain != nil || !errors.Is(err, errVaultUnavailable) {
		t.Fatal("wrong root accepted")
	}
	if _, err := invalid.write(ctx, a, org, record, 2, "Lab service", p1); !errors.Is(err, errVaultUnavailable) {
		t.Fatal("write with wrong root accepted")
	}
	exec("UPDATE mirv_vault.revisions SET envelope=set_byte(envelope,20,get_byte(envelope,20)#1) WHERE org_id=$1 AND record_id=$2 AND revision=2", org, record)
	if plain, err := v.reveal(ctx, a, org, record, "view"); plain != nil || !errors.Is(err, errVaultUnavailable) {
		t.Fatal("tampered record accepted")
	}
	if auditCount() != before {
		t.Fatal("failed AEAD should roll back disclosure audit")
	}
	exec("UPDATE mirv_vault.revisions SET envelope=$3 WHERE org_id=$1 AND record_id=$2 AND revision=2", org, record, ciphertext)
	read(a, org, p2)
	exec("UPDATE mirv.organizations SET archived_at=now() WHERE id=$1", org)
	denied(a, org)
	_, err = runtime.Exec(ctx, "SELECT mirv_auth.purge_organization($1,$2,'delete',$3,NULL)", a, org, org)
	assertCode(err, "M0003")
	exec("UPDATE mirv.organizations SET archived_at=NULL WHERE id=$1", org)
	read(a, org, p2)
	exec("UPDATE mirv.organizations SET archived_at=now() WHERE id=$1", other)
	if _, err := runtime.Exec(ctx, "SELECT mirv_auth.purge_organization($1,$2,'delete',$3,NULL)", x, other, other); err != nil {
		t.Fatal("empty organization purge regression", err)
	}
	// Exercise the actual browser HTTP boundary using isolated synthetic sessions.
	h := &identity{pool: runtime, origin: "https://fixture.invalid", cookie: "test_session", vault: v}
	mux := http.NewServeMux()
	h.registerVault(mux)
	cookie := func(user string) string {
		raw, e := newVaultKey()
		if e != nil {
			t.Fatal(e)
		}
		token := base64.RawURLEncoding.EncodeToString(raw[:])
		digest, _ := tokenDigest(token)
		exec("INSERT INTO mirv_auth.sessions(token_hash,user_id,expires_at) VALUES($1,$2,now()+interval '1 hour')", digest, user)
		return token
	}
	ca, cb, cx := cookie(alice), cookie(bob), cookie(outsider)
	request := func(method, path, token string, body any, csrf bool, want int) []byte {
		t.Helper()
		raw, _ := json.Marshal(body)
		r := httptest.NewRequest(method, path, bytes.NewReader(raw))
		if token != "" {
			r.AddCookie(&http.Cookie{Name: h.cookie, Value: token})
		}
		r.Header.Set("Content-Type", "application/json")
		if csrf {
			r.Header.Set("Origin", h.origin)
			r.Header.Set("X-MIRV-CSRF", "1")
		}
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, r)
		if w.Code != want {
			t.Fatalf("HTTP %s %s: got %d want %d", method, path, w.Code, want)
		}
		if want != 405 && w.Header().Get("Cache-Control") != "no-store" {
			t.Fatal("missing no-store")
		}
		return w.Body.Bytes()
	}
	const httpID = "30000000-0000-4000-8000-000000000009"
	write := map[string]any{"org_id": org, "id": httpID, "label": "HTTP fixture", "revision": 0, "fields": []vaultField{{"fixture-key", "fixture-value"}}}
	reveal := map[string]any{"org_id": org, "id": httpID, "purpose": "view"}
	request("POST", "/api/v1/vault/write", ca, write, false, 403)
	request("POST", "/api/v1/vault/write", "", write, true, 401)
	request("POST", "/api/v1/vault/write", ca, write, true, 200)
	request("POST", "/api/v1/vault/write", ca, write, true, 409)
	for _, token := range []string{cb, cx} {
		request("POST", "/api/v1/vault/reveal", token, reveal, true, 403)
	}
	request("POST", "/api/v1/vault/reveal", ca, reveal, false, 403)
	request("GET", "/api/v1/vault/reveal", ca, nil, false, 405)
	raw := request("GET", "/api/v1/vault/catalog?org="+org, ca, nil, false, 200)
	if bytes.Contains(raw, []byte("fixture-value")) || bytes.Contains(raw, []byte("fixture-key")) {
		t.Fatal("catalog leaked encrypted fields")
	}
	raw = request("POST", "/api/v1/vault/reveal", ca, reveal, true, 200)
	var decoded vaultPayload
	if json.Unmarshal(raw, &decoded) != nil || len(decoded.Fields) != 1 || decoded.Fields[0].Value != "fixture-value" {
		t.Fatal("HTTP reveal round trip")
	}
	request("GET", "/api/v1/vault/catalog?org="+org, cx, nil, false, 403)
	aclPath := "/api/v1/vault/acl?org=" + org + "&id=" + httpID
	request("GET", aclPath, cb, nil, false, 403)
	request("GET", aclPath, cx, nil, false, 403)
	request("GET", aclPath, "", nil, false, 401)
	aclBody := request("GET", aclPath, ca, nil, false, 200)
	var aclDoc struct {
		Version int64  `json:"version"`
		Actor   string `json:"actor"`
		Members []struct {
			ID          string `json:"id"`
			Permissions int    `json:"permissions"`
		} `json:"members"`
	}
	if json.Unmarshal(aclBody, &aclDoc) != nil || aclDoc.Actor != alice || aclDoc.Version < 1 || len(aclDoc.Members) != 3 {
		t.Fatal("invalid ACL listing")
	}
	change := map[string]any{"org_id": org, "id": httpID, "user_id": bob, "permissions": 3, "version": aclDoc.Version}
	request("POST", "/api/v1/vault/acl", cb, change, true, 403)
	request("POST", "/api/v1/vault/acl", ca, change, false, 403)
	request("POST", "/api/v1/vault/acl", ca, change, true, 200)
	request("POST", "/api/v1/vault/acl", ca, change, true, 409)
	request("POST", "/api/v1/vault/reveal", cb, reveal, true, 200)
	request("GET", aclPath, cb, nil, false, 403)
	aclBody = request("GET", aclPath, ca, nil, false, 200)
	if json.Unmarshal(aclBody, &aclDoc) != nil {
		t.Fatal("ACL reload")
	}
	change["version"] = aclDoc.Version
	change["permissions"] = 0
	request("POST", "/api/v1/vault/acl", ca, change, true, 200)
	request("POST", "/api/v1/vault/reveal", cb, reveal, true, 403)
	aclBody = request("GET", aclPath, ca, nil, false, 200)
	if json.Unmarshal(aclBody, &aclDoc) != nil {
		t.Fatal("ACL reload")
	}
	change["version"] = aclDoc.Version
	change["user_id"] = alice
	request("POST", "/api/v1/vault/acl", ca, change, true, 409)
	change["user_id"] = outsider
	change["permissions"] = 3
	request("POST", "/api/v1/vault/acl", ca, change, true, 409)
	t.Log("PASS: Vault ACL HTTP isolation, grant/revoke, stale versions and final manager safeguard")
	const colID = "60000000-0000-4000-8000-000000000001"
	const docID = "60000000-0000-4000-8000-000000000002"
	ref := "[Open](/vault/ref/" + org + "/" + httpID + ")"
	exec("INSERT INTO mirv_kb.collections(id,org_id,name) VALUES($1,$2,'Link fixture')", colID, org)
	exec("INSERT INTO mirv_kb.documents(id,collection_id,title,body,revision) VALUES($1,$2,'Link fixture',$3,1)", docID, colID, ref)
	exec("INSERT INTO mirv_kb.revisions(document_id,revision,title,body,actor_id) VALUES($1,1,'Link fixture',$2,$3)", docID, ref, alice)
	linked := map[string]any{"org_id": org, "id": httpID, "purpose": "view", "document_id": docID}
	request("POST", "/api/v1/vault/reveal", ca, linked, true, 200)
	request("POST", "/api/v1/vault/reveal", cb, linked, true, 403)
	aclBody = request("GET", aclPath, ca, nil, false, 200)
	if json.Unmarshal(aclBody, &aclDoc) != nil {
		t.Fatal("ACL reload")
	}
	change["version"] = aclDoc.Version
	change["user_id"] = carol
	change["permissions"] = 2
	request("POST", "/api/v1/vault/acl", ca, change, true, 200)
	cc := cookie(carol)
	request("POST", "/api/v1/vault/reveal", cc, linked, true, 200)
	exec("UPDATE mirv_kb.documents SET restricted=true WHERE id=$1", docID)
	request("POST", "/api/v1/vault/reveal", cc, linked, true, 403)
	request("POST", "/api/v1/vault/reveal", cc, reveal, true, 200)
	exec("UPDATE mirv_kb.documents SET restricted=false,body='removed' WHERE id=$1", docID)
	request("POST", "/api/v1/vault/reveal", ca, linked, true, 403)
	exec("UPDATE mirv_kb.documents SET body=$2,archived_at=now() WHERE id=$1", docID, ref)
	request("POST", "/api/v1/vault/reveal", ca, linked, true, 403)
	t.Log("PASS: linked disclosure requires current same-org document, document ACL and Vault ACL")

	h.vault = nil
	request("GET", "/api/v1/vault/catalog?org="+org, ca, nil, false, 503)
	request("POST", "/api/v1/vault/reveal", ca, reveal, true, 503)
	h.vault = v
	t.Log("PASS: HTTP authentication, CSRF, no-store, revision conflict, catalog isolation and authorized reveal")
	exec("DELETE FROM mirv_auth.sessions WHERE token_hash=$1", a)
	denied(a, org)
	t.Log("PASS: upgrade, encrypted version persistence, independent grants, membership removal, denied/tampered disclosure, audit, archive and purge boundaries")
}

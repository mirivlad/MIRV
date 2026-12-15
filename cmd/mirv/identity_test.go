package main

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestPasswordHash(t *testing.T) {
	const password = "synthetic test password only"
	a, err := hashPassword(password)
	if err != nil {
		t.Fatal(err)
	}
	b, err := hashPassword(password)
	if err != nil {
		t.Fatal(err)
	}
	if a == b || !verifyPassword(password, a) || verifyPassword("wrong password", a) || verifyPassword(password, "invalid") {
		t.Fatal("password hashing invariant failed")
	}
	if _, err := hashPassword("short"); err == nil {
		t.Fatal("accepted short password")
	}
}

func TestOriginAndCookiePolicy(t *testing.T) {
	s, err := newIdentity(nil, "https://mirv.example")
	if err != nil {
		t.Fatal(err)
	}
	w := httptest.NewRecorder()
	s.setCookie(w, "synthetic-test-value", 3600)
	cookies := w.Result().Cookies()
	if len(cookies) != 1 || !cookies[0].Secure || !cookies[0].HttpOnly || cookies[0].SameSite != http.SameSiteStrictMode || cookies[0].Name != "__Host-mirv_session" || cookies[0].Path != "/" || cookies[0].Domain != "" {
		t.Fatal("unsafe cookie policy")
	}
	for _, origin := range []string{"http://mirv.example", "https://mirv.example/", "https://mirv.example?x=y", "file:///tmp/test"} {
		if _, err := newIdentity(nil, origin); err == nil {
			t.Errorf("accepted invalid origin %q", origin)
		}
	}
	r := httptest.NewRequest("POST", "https://mirv.example/api/v1/organizations", nil)
	r.Header.Set("Origin", "https://wrong.example")
	r.Header.Set("X-MIRV-CSRF", "1")
	if s.mutation(httptest.NewRecorder(), r) {
		t.Fatal("accepted cross-origin mutation")
	}
	r.Header.Set("Origin", s.origin)
	if !s.mutation(httptest.NewRecorder(), r) {
		t.Fatal("rejected same-origin mutation")
	}
}

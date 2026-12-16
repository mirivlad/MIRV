// SPDX-License-Identifier: AGPL-3.0-or-later
package main

import (
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
)

func TestOAuthRedirectValidation(t *testing.T) {
	for _, v := range []string{"https://chatgpt.com/connector_platform_oauth_redirect", "https://example.invalid/callback?a=1", "http://127.0.0.1:8123/callback", "http://[::1]:8123/callback"} {
		if !redirectValid(v) {
			t.Errorf("rejected valid redirect %q", v)
		}
	}
	for _, v := range []string{"", "http://example.invalid/callback", "https://user@example.invalid/callback", "https://example.invalid/#fragment", "https://example.invalid/callback?code=x", "javascript:alert(1)", "//example.invalid", "https://example.invalid/callback?iss=x", "https://*.example.invalid/callback", "https://example.invalid/a b"} {
		if redirectValid(v) {
			t.Errorf("accepted invalid redirect %q", v)
		}
	}
}
func TestOAuthScope(t *testing.T) {
	for _, v := range []string{"runbooks:read runbooks:write", "runbooks:write runbooks:read", "runbooks:write"} {
		got, ok := oauthScope(v, true)
		if !ok || got != oauthWrite {
			t.Errorf("bad scope: %q", got)
		}
	}
	if _, ok := oauthScope("admin", true); ok {
		t.Fatal("unsupported scope")
	}
	if got, ok := oauthScope("", true); !ok || got != oauthRead {
		t.Fatal("read must be the default")
	}
}
func TestConsentBinding(t *testing.T) {
	a := consentMAC([]byte("fixture-A"), "request-a")
	if a == consentMAC([]byte("fixture-B"), "request-a") || a == consentMAC([]byte("fixture-A"), "request-b") {
		t.Fatal("consent not bound to session and request")
	}
}

func TestOAuthFormRepeatedOrganizationOnly(t *testing.T) {
	for _, tc := range []struct {
		body          string
		consent, want bool
	}{
		{"org=a&org=b&csrf=one", true, true},
		{"org=a&org=b&csrf=one", false, false},
		{"org=a&csrf=one&csrf=two", true, false},
		{"state=one&state=two", true, false},
		{"client_id=one&client_id=two", false, false},
	} {
		r := httptest.NewRequest("POST", "/oauth/authorize", strings.NewReader(tc.body))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		w := httptest.NewRecorder()
		var repeatable []string
		if tc.consent {
			repeatable = []string{"org"}
		}
		if got := oauthForm(w, r, repeatable...); got != tc.want {
			t.Errorf("form validation: consent=%t accepted=%t want=%t", tc.consent, got, tc.want)
		}
	}
}

func TestOAuthConsentCSP(t *testing.T) {
	for _, tc := range []struct{ redirect, origin string }{
		{"https://chatgpt.com/connector_platform_oauth_redirect", "https://chatgpt.com"},
		{"https://example.invalid:8443/callback?a=1", "https://example.invalid:8443"},
		{"http://127.0.0.1:8123/callback", "http://127.0.0.1:8123"},
		{"http://[::1]:8123/callback", "http://[::1]:8123"},
		{"https://example.invalid;form-action/callback", ""},
		{"https://example.invalid:99999/callback", ""},
	} {
		u, _ := url.Parse(tc.redirect)
		if got := callbackOrigin(u); got != tc.origin {
			t.Errorf("callbackOrigin(%q) = %q; want %q", tc.redirect, got, tc.origin)
		}
		w := httptest.NewRecorder()
		renderOAuthConsent(w, oauthPage{SignedIn: true, Redirect: tc.redirect}, 200)
		want := "form-action 'self'"
		if tc.origin != "" && !strings.Contains(tc.origin, "[") {
			want += " " + tc.origin
		}
		if !strings.Contains(w.Header().Get("Content-Security-Policy"), want+";") {
			t.Errorf("unexpected consent CSP: %q", w.Header().Get("Content-Security-Policy"))
		}
	}
}

func TestOAuthIPv6BrowserReturn(t *testing.T) {
	s := &identity{origin: "https://mirv.example.invalid"}
	q := url.Values{"redirect_uri": {"http://[::1]:8123/callback"}, "state": {"state-value"}}
	r := httptest.NewRequest("POST", "/oauth/authorize", nil)
	r.Header.Set("Sec-Fetch-Mode", "navigate")
	w := httptest.NewRecorder()
	s.oauthRedirect(w, r, q, "code", "test-code")
	if w.Code != 200 || w.Header().Get("Referrer-Policy") != "no-referrer" || w.Header().Get("Cache-Control") != "no-store" ||
		!strings.Contains(w.Body.String(), "http://[::1]:8123/callback?code=test-code&amp;iss=https%3A%2F%2Fmirv.example.invalid&amp;state=state-value") {
		t.Fatalf("wrong IPv6 browser return: %d %s", w.Code, w.Body.String())
	}
	r.Header.Del("Sec-Fetch-Mode")
	w = httptest.NewRecorder()
	s.oauthRedirect(w, r, q, "code", "test-code")
	if w.Code != 303 || !strings.HasPrefix(w.Header().Get("Location"), "http://[::1]:8123/callback?") {
		t.Fatalf("wrong IPv6 API redirect: %d", w.Code)
	}
}

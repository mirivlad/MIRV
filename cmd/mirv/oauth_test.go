// SPDX-License-Identifier: AGPL-3.0-or-later
package main

import "testing"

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

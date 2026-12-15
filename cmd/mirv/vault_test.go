// SPDX-License-Identifier: AGPL-3.0-or-later
package main

import "testing"

func TestVaultOrigin(t *testing.T) {
	for _, tc := range []struct{ raw, want string }{
		{"", ""}, {"https://VAULT.example", "https://vault.example"}, {"https://vault.lan:8443", "https://vault.lan:8443"}, {"https://[::1]:8443", "https://[::1]:8443"},
	} {
		got, err := vaultOrigin(tc.raw)
		if err != nil || got != tc.want {
			t.Errorf("vault origin %q = %q, %v", tc.raw, got, err)
		}
	}
	for _, raw := range []string{
		"http://vault.lan", "https://vault.lan/", "https://vault.lan/item", "https://vault.lan?x=y", "https://vault.lan#x", "https://user@vault.lan", "https://vault.lan:", "https://vault.lan:0", "https://vault.lan:99999", "https://vault.lan.evil/path", "https://vault.lan%2f.example", "https://vault.lan\\evil", "//vault.lan", "javascript:alert(1)", "https://vault.lan.", "https://bad_host", " https://vault.lan",
	} {
		if _, err := vaultOrigin(raw); err == nil {
			t.Errorf("accepted invalid origin %q", raw)
		}
	}
}
func TestVaultConfiguration(t *testing.T) {
	t.Setenv("MIRV_VAULTWARDEN_ORIGIN", "")
	t.Setenv("MIRV_OPENBAO_ORIGIN", "")
	out, err := configuredVaultProviders()
	if err != nil || len(out) != 0 {
		t.Fatal("providers must be optional")
	}
	t.Setenv("MIRV_VAULTWARDEN_ORIGIN", "https://vault.example")
	out, err = configuredVaultProviders()
	if err != nil || len(out) != 1 || out[0].Kind != "vaultwarden" {
		t.Fatal("provider config not isolated")
	}
	t.Setenv("MIRV_OPENBAO_ORIGIN", "http://bao.example")
	if _, err = configuredVaultProviders(); err == nil {
		t.Fatal("accepted insecure configuration")
	}
}

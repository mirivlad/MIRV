// SPDX-License-Identifier: AGPL-3.0-or-later
package main

import (
	"errors"
	"net"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strconv"
	"strings"
)

type vaultProvider struct {
	Kind   string `json:"kind"`
	Origin string `json:"origin"`
}

var dnsLabel = regexp.MustCompile("^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$")

// Only deployment-configured HTTPS origins are accepted. No provider network
// requests, token exchange, secret URLs, or per-item metadata in this slice.
func vaultOrigin(raw string) (string, error) {
	if raw == "" {
		return "", nil
	}
	invalid := errors.New("invalid Vault provider HTTPS origin")
	if len(raw) > 512 || strings.ContainsAny(raw, "\\%?#@") {
		return "", invalid
	}
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || u.Path != "" || u.Opaque != "" || u.RawQuery != "" || u.Fragment != "" || u.ForceQuery {
		return "", invalid
	}
	host := strings.ToLower(u.Hostname())
	if host == "" {
		return "", invalid
	}
	if net.ParseIP(host) == nil {
		if len(host) > 253 {
			return "", invalid
		}
		for _, label := range strings.Split(host, ".") {
			if !dnsLabel.MatchString(label) {
				return "", invalid
			}
		}
	}
	port := u.Port()
	if port != "" {
		n, e := strconv.Atoi(port)
		if e != nil || n < 1 || n > 65535 {
			return "", invalid
		}
	}
	canonical := host
	if strings.Contains(host, ":") {
		canonical = "[" + host + "]"
	}
	if port != "" {
		canonical += ":" + port
	}
	if !strings.EqualFold(u.Host, canonical) {
		return "", invalid
	}
	return "https://" + canonical, nil
}
func configuredVaultProviders() ([]vaultProvider, error) {
	out := make([]vaultProvider, 0, 2)
	for _, p := range []struct{ kind, key string }{{"vaultwarden", "MIRV_VAULTWARDEN_ORIGIN"}, {"openbao", "MIRV_OPENBAO_ORIGIN"}} {
		origin, err := vaultOrigin(os.Getenv(p.key))
		if err != nil {
			return nil, errors.New("invalid " + p.key + ": expected an exact HTTPS origin")
		}
		if origin != "" {
			out = append(out, vaultProvider{p.kind, origin})
		}
	}
	return out, nil
}
func (s *identity) vaultProviders(w http.ResponseWriter, r *http.Request) {
	if _, _, ok := s.session(w, r); !ok {
		return
	}
	result := s.vault
	if result == nil {
		result = []vaultProvider{}
	}
	jsonResponse(w, http.StatusOK, result)
}

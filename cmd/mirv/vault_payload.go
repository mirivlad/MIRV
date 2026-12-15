// SPDX-License-Identifier: AGPL-3.0-or-later
package main

import (
	"encoding/json"
	"strings"
	"unicode/utf8"
)

// Field names and values belong inside the encrypted payload, not metadata.
type vaultField struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}
type vaultPayload struct {
	Fields []vaultField `json:"fields"`
}

func encodeVaultPayload(p vaultPayload) ([]byte, error) {
	if len(p.Fields) < 1 || len(p.Fields) > 64 {
		return nil, errVaultEnvelope
	}
	seen := make(map[string]bool, len(p.Fields))
	for _, f := range p.Fields {
		if !utf8.ValidString(f.Name) || !utf8.ValidString(f.Value) || strings.TrimSpace(f.Name) != f.Name || f.Name == "" || utf8.RuneCountInString(f.Name) > 128 || strings.ContainsRune(f.Name, 0) || seen[f.Name] {
			return nil, errVaultEnvelope
		}
		seen[f.Name] = true
	}
	raw, err := json.Marshal(p)
	if err != nil {
		return nil, errVaultEnvelope
	}
	if len(raw) > vaultMaxPayload {
		clear(raw)
		return nil, errVaultEnvelope
	}
	return raw, nil
}

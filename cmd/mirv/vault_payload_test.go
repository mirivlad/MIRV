// SPDX-License-Identifier: AGPL-3.0-or-later
package main

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestVaultPayload(t *testing.T) {
	p := vaultPayload{[]vaultField{{"login", "fixture"}, {"password", "synthetic"}, {"notes", "строка\nстрока"}, {"empty", ""}}}
	raw, err := encodeVaultPayload(p)
	if err != nil {
		t.Fatal(err)
	}
	var out vaultPayload
	if json.Unmarshal(raw, &out) != nil || len(out.Fields) != 4 || out.Fields[2] != p.Fields[2] {
		t.Fatal("round trip")
	}
	for _, bad := range []vaultPayload{
		{}, {[]vaultField{{"", "x"}}}, {[]vaultField{{" a", "x"}}},
		{[]vaultField{{"a", "x"}, {"a", "y"}}}, {[]vaultField{{"a", strings.Repeat("x", vaultMaxPayload)}}},
		{[]vaultField{{"a", string([]byte{255})}}}, {make([]vaultField, 65)},
	} {
		if _, err := encodeVaultPayload(bad); err == nil {
			t.Fatal("invalid payload accepted")
		}
	}
}

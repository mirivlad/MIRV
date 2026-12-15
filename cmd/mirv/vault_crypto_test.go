// SPDX-License-Identifier: AGPL-3.0-or-later
package main

import (
	"bytes"
	"errors"
	"testing"
)

func TestVaultEnvelope(t *testing.T) {
	const org = "20000000-0000-4000-8000-000000000001"
	const record = "30000000-0000-4000-8000-000000000001"
	root, err := newVaultKey()
	if err != nil {
		t.Fatal(err)
	}
	key, err := newVaultKey()
	if err != nil {
		t.Fatal(err)
	}
	wrong, err := newVaultKey()
	if err != nil {
		t.Fatal(err)
	}
	keyCtx := vaultKeyContext{org, "40000000-0000-4000-8000-000000000001", 1}
	wrapped, err := wrapVaultKey(&root, keyCtx, &key)
	if err != nil {
		t.Fatal(err)
	}
	got, err := unwrapVaultKey(&root, keyCtx, wrapped)
	if err != nil || got != key {
		t.Fatal("key envelope round trip")
	}
	if _, err = unwrapVaultKey(&wrong, keyCtx, wrapped); !errors.Is(err, errVaultEnvelope) {
		t.Fatal("wrong root accepted")
	}
	other := keyCtx
	other.Organization = "20000000-0000-4000-8000-000000000002"
	if _, err = unwrapVaultKey(&root, other, wrapped); !errors.Is(err, errVaultEnvelope) {
		t.Fatal("wrong org key envelope accepted")
	}
	ctx := vaultRecordContext{org, record, 1, 1}
	plain := []byte("synthetic fixture payload")
	enc, err := sealVaultRecord(&key, ctx, plain)
	if err != nil {
		t.Fatal(err)
	}
	enc2, err := sealVaultRecord(&key, ctx, plain)
	if err != nil || bytes.Equal(enc, enc2) {
		t.Fatal("nonce reuse or encryption failure")
	}
	out, err := openVaultRecord(&key, ctx, enc)
	if err != nil || !bytes.Equal(out, plain) {
		t.Fatal("record round trip")
	}
	for _, bad := range []vaultRecordContext{
		{"20000000-0000-4000-8000-000000000002", record, 1, 1},
		{org, "30000000-0000-4000-8000-000000000002", 1, 1},
		{org, record, 2, 1}, {org, record, 1, 2}, {org, record, 0, 1}, {org, record, 1, 0},
	} {
		if _, err = openVaultRecord(&key, bad, enc); !errors.Is(err, errVaultEnvelope) {
			t.Fatal("wrong context accepted")
		}
	}
	if _, err = openVaultRecord(&wrong, ctx, enc); !errors.Is(err, errVaultEnvelope) {
		t.Fatal("wrong data key accepted")
	}
	for _, i := range []int{0, 1, 24, len(enc) - 1} {
		bad := bytes.Clone(enc)
		bad[i] ^= 1
		if _, err = openVaultRecord(&key, ctx, bad); !errors.Is(err, errVaultEnvelope) {
			t.Fatal("tampered envelope accepted")
		}
	}
	for i := 0; i < len(enc); i++ {
		if _, err = openVaultRecord(&key, ctx, enc[:i]); !errors.Is(err, errVaultEnvelope) {
			t.Fatal("truncated envelope accepted")
		}
	}
	if _, err = sealVaultRecord(&key, ctx, make([]byte, vaultMaxPayload+1)); !errors.Is(err, errVaultEnvelope) {
		t.Fatal("oversize accepted")
	}
	if _, err = openVaultRecord(&key, ctx, wrapped); !errors.Is(err, errVaultEnvelope) {
		t.Fatal("key envelope accepted as record")
	}
}
func TestVaultRootRewrap(t *testing.T) {
	root, err := newVaultKey()
	if err != nil {
		t.Fatal(err)
	}
	next, err := newVaultKey()
	if err != nil {
		t.Fatal(err)
	}
	dek, err := newVaultKey()
	if err != nil {
		t.Fatal(err)
	}
	old := vaultKeyContext{"20000000-0000-4000-8000-000000000001", "40000000-0000-4000-8000-000000000001", 1}
	newCtx := old
	newCtx.RootKeyID = "40000000-0000-4000-8000-000000000002"
	wrapped, err := wrapVaultKey(&root, old, &dek)
	if err != nil {
		t.Fatal(err)
	}
	rewrapped, err := rewrapVaultKey(&root, &next, old, newCtx, wrapped)
	if err != nil {
		t.Fatal(err)
	}
	got, err := unwrapVaultKey(&next, newCtx, rewrapped)
	if err != nil || got != dek {
		t.Fatal("rewrap changed DEK")
	}
	if _, err = unwrapVaultKey(&root, old, rewrapped); !errors.Is(err, errVaultEnvelope) {
		t.Fatal("old root accepted")
	}
	bad := newCtx
	bad.Generation = 2
	if _, err = rewrapVaultKey(&root, &next, old, bad, wrapped); !errors.Is(err, errVaultEnvelope) {
		t.Fatal("rewrap changed key generation")
	}
}

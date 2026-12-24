package update

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/mirivlad/MIRV/agent/internal/protocol"
)

func testPrivateKey(seed byte) ed25519.PrivateKey {
	return ed25519.NewKeyFromSeed(bytes.Repeat([]byte{seed}, ed25519.SeedSize))
}

func signedManifest(t *testing.T, key ed25519.PrivateKey, manifest protocol.UpdateManifest) protocol.UpdateManifest {
	t.Helper()
	signature, err := SignManifest(key, manifest)
	if err != nil {
		t.Fatal(err)
	}
	manifest.Signature = signature
	return manifest
}

func baseSignedManifest() protocol.UpdateManifest {
	return protocol.UpdateManifest{
		Version: "0.6.0", Artifact: "linux-amd64", OS: "linux", Arch: "amd64",
		SHA256: strings.Repeat("a", 64), Size: 10, MinVersion: "0.5.0", KeyID: "key-2026-01",
	}
}

func keyringJSON(t *testing.T, entries []verificationKeyJSON) []byte {
	t.Helper()
	raw, err := json.Marshal(entries)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func TestCanonicalManifestIsVersionedAndUnambiguous(t *testing.T) {
	manifest := protocol.UpdateManifest{
		Version: "0.6.0", Artifact: "linux-amd64", OS: "linux", Arch: "amd64",
		SHA256: strings.Repeat("a", 64), Size: 10, MinVersion: "0.5.0", KeyID: "k1",
	}
	expected := "mirv-agent-update-manifest-v1\n" +
		"5:0.6.0\n11:linux-amd64\n5:linux\n5:amd64\n" +
		"64:" + strings.Repeat("a", 64) + "\n2:10\n5:0.5.0\n2:k1\n"
	if got := string(CanonicalManifest(manifest)); got != expected {
		t.Fatalf("canonical manifest = %q, want %q", got, expected)
	}
	// Signature changes must not alter the canonical signing input.
	withSignature := manifest
	withSignature.Signature = "different-signature"
	if !bytes.Equal(CanonicalManifest(manifest), CanonicalManifest(withSignature)) {
		t.Fatal("signature changed canonical signing input")
	}
	// Field boundaries are length-delimited: moving bytes between fields
	// must never produce the same canonical payload.
	mutate := []func(*protocol.UpdateManifest){
		func(m *protocol.UpdateManifest) { m.Version = "0.6.1" },
		func(m *protocol.UpdateManifest) { m.Artifact = "linux-arm64" },
		func(m *protocol.UpdateManifest) { m.OS = "windows" },
		func(m *protocol.UpdateManifest) { m.Arch = "arm64" },
		func(m *protocol.UpdateManifest) { m.SHA256 = strings.Repeat("b", 64) },
		func(m *protocol.UpdateManifest) { m.Size = 11 },
		func(m *protocol.UpdateManifest) { m.MinVersion = "0.5.1" },
		func(m *protocol.UpdateManifest) { m.KeyID = "k2" },
	}
	base := CanonicalManifest(manifest)
	for index, change := range mutate {
		changed := manifest
		change(&changed)
		if bytes.Equal(base, CanonicalManifest(changed)) {
			t.Fatalf("mutation %d did not change canonical manifest", index)
		}
	}
}

func TestEd25519VerifierAcceptsSignedManifestAndRejectsTampering(t *testing.T) {
	key := testPrivateKey(1)
	public := key.Public().(ed25519.PublicKey)
	ring := Keyring{Keys: []VerificationKey{{ID: "key-2026-01", PublicKey: public}}}
	verifier, err := NewEd25519Verifier(ring, Policy{MinimumVersion: "0.5.0", Now: func() time.Time { return time.Unix(1000, 0).UTC() }})
	if err != nil {
		t.Fatal(err)
	}
	manifest := signedManifest(t, key, baseSignedManifest())
	if err := verifier.Verify(manifest); err != nil {
		t.Fatalf("valid manifest rejected: %v", err)
	}
	tampered := []func(*protocol.UpdateManifest){
		func(m *protocol.UpdateManifest) { m.Version = "0.6.1" },
		func(m *protocol.UpdateManifest) { m.Artifact = "linux-arm64" },
		func(m *protocol.UpdateManifest) { m.OS = "windows" },
		func(m *protocol.UpdateManifest) { m.Arch = "arm64" },
		func(m *protocol.UpdateManifest) { m.SHA256 = strings.Repeat("b", 64) },
		func(m *protocol.UpdateManifest) { m.Size = 11 },
		func(m *protocol.UpdateManifest) { m.MinVersion = "0.5.1" },
		func(m *protocol.UpdateManifest) { m.KeyID = "other-key" },
		func(m *protocol.UpdateManifest) {
			m.Signature = base64.StdEncoding.EncodeToString(make([]byte, ed25519.SignatureSize))
		},
		func(m *protocol.UpdateManifest) { m.Signature = "not-base64" },
	}
	for index, change := range tampered {
		changed := manifest
		change(&changed)
		if err := verifier.Verify(changed); !errors.Is(err, ErrSignatureInvalid) {
			t.Fatalf("tampered manifest %d error = %v, want ErrSignatureInvalid", index, err)
		}
	}
	// A signature made by another key must fail even with the same key id.
	other := signedManifest(t, testPrivateKey(2), baseSignedManifest())
	if err := verifier.Verify(other); !errors.Is(err, ErrSignatureInvalid) {
		t.Fatalf("wrong-key signature error = %v", err)
	}
}

func TestEd25519VerifierEnforcesFloorAndKeyRotationWindow(t *testing.T) {
	now := time.Date(2026, 2, 1, 0, 0, 0, 0, time.UTC)
	oldKey := testPrivateKey(3)
	newKey := testPrivateKey(4)
	entries := []verificationKeyJSON{
		{ID: "old", PublicKey: base64.StdEncoding.EncodeToString(oldKey.Public().(ed25519.PublicKey)), NotBefore: "2026-01-01T00:00:00Z", NotAfter: "2026-03-01T00:00:00Z"},
		{ID: "new", PublicKey: base64.StdEncoding.EncodeToString(newKey.Public().(ed25519.PublicKey)), NotBefore: "2026-02-01T00:00:00Z"},
	}
	parsed, err := ParseKeyringJSON(keyringJSON(t, entries))
	if err != nil || len(parsed.Keys) != 2 {
		t.Fatalf("rotation keyring = %+v, %v", parsed, err)
	}
	verifier, err := NewEd25519Verifier(parsed, Policy{MinimumVersion: "0.5.0", Now: func() time.Time { return now }})
	if err != nil {
		t.Fatal(err)
	}
	oldManifest := baseSignedManifest()
	oldManifest.KeyID = "old"
	oldManifest = signedManifest(t, oldKey, oldManifest)
	newManifest := baseSignedManifest()
	newManifest.KeyID = "new"
	newManifest = signedManifest(t, newKey, newManifest)
	if err := verifier.Verify(oldManifest); err != nil {
		t.Fatalf("overlap old key rejected: %v", err)
	}
	if err := verifier.Verify(newManifest); err != nil {
		t.Fatalf("new key rejected at overlap boundary: %v", err)
	}
	// Before new key's not_before only the old key is valid.
	verifier.policy.Now = func() time.Time { return time.Date(2026, 1, 15, 0, 0, 0, 0, time.UTC) }
	if err := verifier.Verify(newManifest); !errors.Is(err, ErrSignatureInvalid) {
		t.Fatalf("not-yet-valid key error = %v", err)
	}
	if err := verifier.Verify(oldManifest); err != nil {
		t.Fatalf("old key rejected before rotation: %v", err)
	}
	// After old key's not_after only the new key is valid.
	verifier.policy.Now = func() time.Time { return time.Date(2026, 3, 2, 0, 0, 0, 0, time.UTC) }
	if err := verifier.Verify(oldManifest); !errors.Is(err, ErrSignatureInvalid) {
		t.Fatalf("expired key error = %v", err)
	}
	if err := verifier.Verify(newManifest); err != nil {
		t.Fatalf("rotated key rejected after overlap: %v", err)
	}
	// Revocation overrides the validity window.
	revokedJSON, err := json.Marshal([]map[string]any{{
		"key_id": "new", "public_key": base64.StdEncoding.EncodeToString(newKey.Public().(ed25519.PublicKey)), "revoked": true,
	}})
	if err != nil {
		t.Fatal(err)
	}
	revokedRing, err := ParseKeyringJSON(revokedJSON)
	if err != nil {
		t.Fatal(err)
	}
	revokedVerifier, err := NewEd25519Verifier(revokedRing, Policy{MinimumVersion: "0.5.0", Now: func() time.Time { return now }})
	if err != nil {
		t.Fatal(err)
	}
	if err := revokedVerifier.Verify(newManifest); !errors.Is(err, ErrSignatureInvalid) {
		t.Fatalf("revoked key error = %v", err)
	}
	// The security floor rejects an otherwise valid signed old release.
	oldVersion := baseSignedManifest()
	oldVersion.Version = "0.4.9"
	oldVersion.MinVersion = "0.4.0"
	oldVersion.KeyID = "old"
	oldVersion = signedManifest(t, oldKey, oldVersion)
	verifier.policy.Now = func() time.Time { return now }
	if err := verifier.Verify(oldVersion); !errors.Is(err, ErrVersionBelowFloor) {
		t.Fatalf("below-floor manifest error = %v", err)
	}
	floorVersion := oldVersion
	floorVersion.Version = "0.5.0"
	floorVersion = signedManifest(t, oldKey, floorVersion)
	if err := verifier.Verify(floorVersion); err != nil {
		t.Fatalf("floor version rejected: %v", err)
	}
}

func TestParseKeyringRejectsUnsafeInput(t *testing.T) {
	public := testPrivateKey(5).Public().(ed25519.PublicKey)
	encoded := base64.StdEncoding.EncodeToString(public)
	valid := []verificationKeyJSON{{ID: "k1", PublicKey: encoded}}
	cases := map[string][]byte{
		"empty":            nil,
		"oversized":        bytes.Repeat([]byte(" "), 64*1024+1),
		"unknown field":    []byte(`[{"key_id":"k1","public_key":"` + encoded + `","private_key":"secret"}]`),
		"trailing json":    append(keyringJSON(t, valid), []byte(`[]`)...),
		"duplicate":        keyringJSON(t, []verificationKeyJSON{valid[0], valid[0]}),
		"empty id":         keyringJSON(t, []verificationKeyJSON{{ID: "", PublicKey: encoded}}),
		"short public key": keyringJSON(t, []verificationKeyJSON{{ID: "k1", PublicKey: "AAAA"}}),
		"bad base64":       keyringJSON(t, []verificationKeyJSON{{ID: "k1", PublicKey: "!!!"}}),
		"bad timestamp":    keyringJSON(t, []verificationKeyJSON{{ID: "k1", PublicKey: encoded, NotBefore: "yesterday"}}),
		"inverted window":  keyringJSON(t, []verificationKeyJSON{{ID: "k1", PublicKey: encoded, NotBefore: "2026-02-01T00:00:00Z", NotAfter: "2026-01-01T00:00:00Z"}}),
		"invalid json":     []byte(`{`),
	}
	for name, raw := range cases {
		if _, err := ParseKeyringJSON(raw); !errors.Is(err, ErrInvalidKeyring) {
			t.Fatalf("%s: error = %v, want ErrInvalidKeyring", name, err)
		}
	}
	ring, err := ParseKeyringJSON(keyringJSON(t, valid))
	if err != nil || len(ring.Keys) != 1 || ring.Keys[0].ID != "k1" {
		t.Fatalf("valid keyring = %+v, %v", ring, err)
	}
	if _, err := NewEd25519Verifier(Keyring{}, Policy{}); !errors.Is(err, ErrInvalidKeyring) {
		t.Fatalf("empty keyring verifier error = %v", err)
	}
	if _, err := NewEd25519Verifier(ring, Policy{MinimumVersion: "bad"}); !errors.Is(err, ErrInvalidKeyring) {
		t.Fatalf("invalid floor verifier error = %v", err)
	}
}

func TestEmbeddedKeyringAndDefaultVerifierFailClosed(t *testing.T) {
	ring, policy, err := EmbeddedKeyring()
	if err != nil {
		t.Fatal(err)
	}
	if len(ring.Keys) == 0 || policy.MinimumVersion != "0.5.0" {
		t.Fatalf("embedded policy = %+v, keys=%d", policy, len(ring.Keys))
	}
	for _, key := range ring.Keys {
		if len(key.PublicKey) != ed25519.PublicKeySize || key.Revoked {
			t.Fatalf("embedded public key invalid: %+v", key)
		}
	}
	verifier := DefaultVerifier()
	if verifier == nil {
		t.Fatal("DefaultVerifier is nil")
	}
	unknown := signedManifest(t, testPrivateKey(9), baseSignedManifest())
	unknown.KeyID = "unknown-key"
	if err := verifier.Verify(unknown); !errors.Is(err, ErrSignatureInvalid) {
		t.Fatalf("unknown embedded key error = %v", err)
	}
	belowFloor := baseSignedManifest()
	belowFloor.Version = "0.4.0"
	belowFloor.MinVersion = "0.4.0"
	belowFloor = signedManifest(t, testPrivateKey(9), belowFloor)
	if err := verifier.Verify(belowFloor); !errors.Is(err, ErrVersionBelowFloor) {
		t.Fatalf("embedded floor error = %v", err)
	}
}

func TestEmbeddedKeyringBuildOverride(t *testing.T) {
	key := testPrivateKey(11)
	public := key.Public().(ed25519.PublicKey)
	entry := verificationKeyJSON{ID: "override-key", PublicKey: base64.StdEncoding.EncodeToString(public)}
	originalKeys, originalFloor := embeddedPublicKeysOverride, embeddedMinimumVersionOverride
	defer func() {
		embeddedPublicKeysOverride, embeddedMinimumVersionOverride = originalKeys, originalFloor
	}()
	embeddedPublicKeysOverride = string(keyringJSON(t, []verificationKeyJSON{entry}))
	embeddedMinimumVersionOverride = "0.6.0"
	verifier := buildDefaultVerifier()
	manifest := baseSignedManifest()
	manifest.KeyID = "override-key"
	manifest = signedManifest(t, key, manifest)
	if err := verifier.Verify(manifest); err != nil {
		t.Fatalf("override verifier rejected valid manifest: %v", err)
	}
	old := manifest
	old.Version = "0.5.0"
	old.MinVersion = "0.5.0"
	old = signedManifest(t, key, old)
	if err := verifier.Verify(old); !errors.Is(err, ErrVersionBelowFloor) {
		t.Fatalf("override floor error = %v", err)
	}
	embeddedPublicKeysOverride = `[{"key_id":"bad","public_key":"not-a-key"}]`
	if err := buildDefaultVerifier().Verify(manifest); !errors.Is(err, ErrVerificationUnavailable) {
		t.Fatalf("invalid embedded override did not fail closed: %v", err)
	}
}

func TestSignedManifestCoversAllReleasePlatforms(t *testing.T) {
	key := testPrivateKey(13)
	public := key.Public().(ed25519.PublicKey)
	verifier, err := NewEd25519Verifier(
		Keyring{Keys: []VerificationKey{{ID: "release-key", PublicKey: public}}},
		Policy{MinimumVersion: "0.5.0", Now: func() time.Time { return time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC) }},
	)
	if err != nil {
		t.Fatal(err)
	}
	cases := []struct{ osName, archName, artifact string }{
		{"linux", "amd64", "mirv-agent-linux-amd64"},
		{"linux", "arm64", "mirv-agent-linux-arm64"},
		{"windows", "amd64", "mirv-agent-windows-amd64.exe"},
		{"windows", "amd64", "mirv-agent-windows-legacy-amd64.exe"},
	}
	for _, test := range cases {
		manifest := baseSignedManifest()
		manifest.OS, manifest.Arch, manifest.Artifact, manifest.KeyID = test.osName, test.archName, test.artifact, "release-key"
		manifest = signedManifest(t, key, manifest)
		if err := verifier.Verify(manifest); err != nil {
			t.Fatalf("%s/%s %s rejected: %v", test.osName, test.archName, test.artifact, err)
		}
		wrong := manifest
		if wrong.Artifact == "mirv-agent-windows-legacy-amd64.exe" {
			wrong.Artifact = "mirv-agent-windows-amd64.exe"
		} else {
			wrong.Artifact = "mirv-agent-windows-legacy-amd64.exe"
		}
		if err := verifier.Verify(wrong); !errors.Is(err, ErrSignatureInvalid) {
			t.Fatalf("artifact swap accepted for %s: %v", test.artifact, err)
		}
	}
}

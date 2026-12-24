package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/mirivlad/MIRV/agent/internal/protocol"
	"github.com/mirivlad/MIRV/agent/internal/update"
)

func runSigner(arguments ...string) (int, string, string) {
	var stdout, stderr bytes.Buffer
	code := run(arguments, &stdout, &stderr)
	return code, stdout.String(), stderr.String()
}

func TestKeygenPublicKeyAndSignFlow(t *testing.T) {
	directory := t.TempDir()
	keyPath := filepath.Join(directory, "release.key")
	code, stdout, stderr := runSigner("keygen", "--key-id", "key-test", "--private-key", keyPath, "--not-before", "2026-01-01T00:00:00Z")
	if code != 0 || stderr != "" {
		t.Fatalf("keygen code=%d stderr=%q", code, stderr)
	}
	seedRaw, err := os.ReadFile(keyPath)
	if err != nil {
		t.Fatal(err)
	}
	seed := strings.TrimSpace(string(seedRaw))
	if strings.Contains(stdout, seed) {
		t.Fatal("keygen output leaked private key material")
	}
	if runtime.GOOS != "windows" {
		info, err := os.Stat(keyPath)
		if err != nil || info.Mode().Perm() != 0600 {
			t.Fatalf("private key permissions = %v, error=%v", info.Mode().Perm(), err)
		}
	}
	if code, _, _ := runSigner("keygen", "--key-id", "key-test", "--private-key", keyPath); code != 1 {
		t.Fatal("keygen overwrote an existing private key")
	}
	ring, err := update.ParseKeyringJSON([]byte(stdout))
	if err != nil || len(ring.Keys) != 1 || ring.Keys[0].ID != "key-test" {
		t.Fatalf("generated keyring invalid: %+v %v", ring, err)
	}

	publicCode, publicOutput, publicErr := runSigner("public-key", "--key-id", "key-test", "--private-key", keyPath, "--not-before", "2026-01-01T00:00:00Z")
	if publicCode != 0 || publicErr != "" || publicOutput != stdout {
		t.Fatalf("public-key mismatch: code=%d output=%q stderr=%q", publicCode, publicOutput, publicErr)
	}

	artifactPath := filepath.Join(directory, "mirv-agent-linux-amd64")
	payload := []byte("signed-agent-binary")
	if err := os.WriteFile(artifactPath, payload, 0755); err != nil {
		t.Fatal(err)
	}
	code, signed, stderr := runSigner(
		"sign", "--private-key", keyPath, "--key-id", "key-test",
		"--artifact-file", artifactPath, "--artifact", "mirv-agent-linux-amd64",
		"--version", "0.6.0", "--os", "linux", "--arch", "amd64", "--min-version", "0.5.0",
		"--published-at", "2026-06-01T00:00:00Z",
	)
	if code != 0 || stderr != "" {
		t.Fatalf("sign code=%d stderr=%q", code, stderr)
	}
	if strings.Contains(signed, seed) || strings.Contains(signed, "private") {
		t.Fatal("signed output leaked private key material")
	}
	var release struct {
		Version     string `json:"version"`
		Artifact    string `json:"artifact"`
		OS          string `json:"os"`
		Arch        string `json:"arch"`
		SHA256      string `json:"sha256"`
		Size        int64  `json:"size"`
		MinVersion  string `json:"min_version"`
		KeyID       string `json:"key_id"`
		Signature   string `json:"signature"`
		PublishedAt string `json:"published_at"`
	}
	if err := json.Unmarshal([]byte(signed), &release); err != nil {
		t.Fatalf("signed output is not JSON: %v", err)
	}
	digest := sha256.Sum256(payload)
	if release.Version != "0.6.0" || release.Artifact != "mirv-agent-linux-amd64" || release.OS != "linux" ||
		release.Arch != "amd64" || release.SHA256 != hex.EncodeToString(digest[:]) || release.Size != int64(len(payload)) ||
		release.MinVersion != "0.5.0" || release.KeyID != "key-test" || release.Signature == "" ||
		release.PublishedAt != "2026-06-01T00:00:00Z" {
		t.Fatalf("unexpected release metadata: %+v", release)
	}
	manifest := protocol.UpdateManifest{
		Version: release.Version, Artifact: release.Artifact, OS: release.OS, Arch: release.Arch,
		SHA256: release.SHA256, Size: release.Size, MinVersion: release.MinVersion,
		KeyID: release.KeyID, Signature: release.Signature,
	}
	if manifest.Validate() != nil {
		t.Fatal("signed manifest does not validate")
	}
	verifier, err := update.NewEd25519Verifier(ring, update.Policy{
		MinimumVersion: "0.5.0",
		Now:            func() time.Time { return time.Date(2026, 6, 2, 0, 0, 0, 0, time.UTC) },
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := verifier.Verify(manifest); err != nil {
		t.Fatalf("signed manifest rejected: %v", err)
	}
	tampered := manifest
	tampered.Artifact = "mirv-agent-linux-arm64"
	if err := verifier.Verify(tampered); err == nil {
		t.Fatal("tampered signed manifest accepted")
	}
}

func TestSignerRejectsUnsafeKeyInputsAndMetadata(t *testing.T) {
	directory := t.TempDir()
	keyPath := filepath.Join(directory, "release.key")
	if code, _, _ := runSigner("keygen", "--key-id", "key-test", "--private-key", keyPath); code != 0 {
		t.Fatal("keygen failed")
	}
	if runtime.GOOS != "windows" {
		if err := os.Chmod(keyPath, 0644); err != nil {
			t.Fatal(err)
		}
		if code, _, stderr := runSigner("public-key", "--key-id", "key-test", "--private-key", keyPath); code != 1 || !strings.Contains(stderr, "invalid signing key") {
			t.Fatalf("unsafe key permissions accepted: code=%d stderr=%q", code, stderr)
		}
		if err := os.Chmod(keyPath, 0600); err != nil {
			t.Fatal(err)
		}
	}
	badKey := filepath.Join(directory, "bad.key")
	if err := os.WriteFile(badKey, []byte(base64.StdEncoding.EncodeToString([]byte("short"))), 0600); err != nil {
		t.Fatal(err)
	}
	if code, _, _ := runSigner("public-key", "--key-id", "key-test", "--private-key", badKey); code != 1 {
		t.Fatal("short private key accepted")
	}
	artifactPath := filepath.Join(directory, "artifact")
	if err := os.WriteFile(artifactPath, []byte("payload"), 0600); err != nil {
		t.Fatal(err)
	}
	base := []string{
		"sign", "--private-key", keyPath, "--key-id", "key-test",
		"--artifact-file", artifactPath, "--artifact", "agent.bin",
		"--version", "0.6.0", "--os", "linux", "--arch", "amd64", "--min-version", "0.5.0",
	}
	if code, _, _ := runSigner(append(base, "--published-at", "not-a-time")...); code != 1 {
		t.Fatal("invalid published-at accepted")
	}
	if code, _, _ := runSigner("sign", "--private-key", keyPath, "--key-id", "key-test", "--artifact-file", artifactPath, "--artifact", "../escape", "--version", "0.6.0", "--os", "linux", "--arch", "amd64", "--min-version", "0.5.0"); code != 1 {
		t.Fatal("unsafe artifact name accepted")
	}
	if code, _, _ := runSigner("sign", "--private-key", keyPath, "--key-id", "key-test", "--artifact-file", filepath.Join(directory, "missing"), "--artifact", "agent.bin", "--version", "0.6.0", "--os", "linux", "--arch", "amd64", "--min-version", "0.5.0"); code != 1 {
		t.Fatal("missing artifact accepted")
	}
	if code, _, _ := runSigner("keygen", "--key-id", "bad key", "--private-key", filepath.Join(directory, "x.key")); code != 2 {
		t.Fatal("invalid key id accepted")
	}
}

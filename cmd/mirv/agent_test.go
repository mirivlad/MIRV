// SPDX-License-Identifier: AGPL-3.0-or-later
package main

import (
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"testing/fstest"
)

func agentFixture(t *testing.T, name string) map[string]any {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("..", "..", "tests", "fixtures", "mirv-agent", name))
	if err != nil {
		t.Fatal(err)
	}
	var data map[string]any
	if err := json.Unmarshal(raw, &data); err != nil {
		t.Fatal(err)
	}
	return data
}

func marshalFixture(t *testing.T, data map[string]any) []byte {
	t.Helper()
	raw, err := json.Marshal(data)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func expectFailure(t *testing.T, rec *httptest.ResponseRecorder, status int, code string) {
	t.Helper()
	if rec.Code != status {
		t.Fatalf("status=%d want=%d body=%s", rec.Code, status, rec.Body.String())
	}
	var body map[string]string
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil || body["error"] != code {
		t.Fatalf("error=%q want=%q body=%s", body["error"], code, rec.Body.String())
	}
}

func TestAgentSecretDigestAndInstallCommands(t *testing.T) {
	secret, digest, err := randomAgentSecret("mirva_")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(secret, "mirva_") {
		t.Fatalf("secret missing prefix: %q", secret)
	}
	raw, err := base64.RawURLEncoding.DecodeString(strings.TrimPrefix(secret, "mirva_"))
	if err != nil || len(raw) != 32 {
		t.Fatalf("secret payload invalid")
	}
	sum := sha256.Sum256(raw)
	if !bytes.Equal(sum[:], digest) {
		t.Fatal("digest does not match raw secret")
	}
	got, ok := agentTokenDigest(secret, "mirva_")
	if !ok || !bytes.Equal(got, digest) {
		t.Fatal("token digest mismatch")
	}
	for _, bad := range []string{"", "mirva_", "mirvk_" + strings.TrimPrefix(secret, "mirva_"), "mirva_!!!", strings.TrimPrefix(secret, "mirva_")} {
		if _, ok := agentTokenDigest(bad, "mirva_"); ok {
			t.Fatalf("accepted invalid token %q", bad)
		}
	}
	if escapeShellArg("a'b") != "'a'\\''b'" {
		t.Fatal("shell escaping failed")
	}
	cmds := installCommands("https://mirv.example", secret, "20000000-0000-4000-8000-000000000001", "dept", "loc")
	if !strings.Contains(cmds["warning"], "secret") {
		t.Fatal("missing secret warning")
	}
	for _, key := range []string{"shell", "deb", "rpm", "powershell", "msi", "exe"} {
		if !strings.Contains(cmds[key], secret) || !strings.Contains(cmds[key], "https://mirv.example") {
			t.Fatalf("install command %s incomplete", key)
		}
	}
	if !strings.Contains(cmds["shell"], "--department") || !strings.Contains(cmds["powershell"], "-Location") {
		t.Fatal("binding flags missing from install commands")
	}
}

func TestAgentSnapshotParseAndRedaction(t *testing.T) {
	linux := agentFixture(t, "snapshot-linux-agent.json")
	agentID := linux["agent_id"].(string)
	parsed, err := parseAgentSnapshot(marshalFixture(t, linux), "agent", agentID)
	if err != nil {
		t.Fatal(err)
	}
	if parsed.SampleID != linux["sample_id"] || parsed.AgentID != agentID || parsed.Source != "agent" {
		t.Fatalf("unexpected parsed metadata: %+v", parsed)
	}
	if len(parsed.ContentSHA256) != 32 || len(parsed.PayloadGzip) == 0 || parsed.Uncompressed != len(parsed.Canonical) {
		t.Fatal("invalid canonical/gzip payload")
	}
	zr, err := gzip.NewReader(bytes.NewReader(parsed.PayloadGzip))
	if err != nil {
		t.Fatal(err)
	}
	unzipped, err := io.ReadAll(zr)
	if err != nil || !bytes.Equal(unzipped, parsed.Canonical) {
		t.Fatal("gzip payload does not match canonical content")
	}
	if !json.Valid(parsed.Summary) || !json.Valid(parsed.Observations) || len(parsed.Strong) == 0 {
		t.Fatal("summary/observations/strong identifiers missing")
	}
	var summary map[string]any
	if err := json.Unmarshal(parsed.Summary, &summary); err != nil {
		t.Fatal(err)
	}
	if int(summary["uncompressed_bytes"].(float64)) != parsed.Uncompressed || summary["host"] == nil {
		t.Fatalf("unexpected summary: %s", parsed.Summary)
	}
	var observations []snapshotObservation
	if err := json.Unmarshal(parsed.Observations, &observations); err != nil || len(observations) == 0 {
		t.Fatalf("invalid observations: %s", parsed.Observations)
	}
	again, err := parseAgentSnapshot(marshalFixture(t, linux), "agent", agentID)
	if err != nil || !bytes.Equal(again.ContentSHA256, parsed.ContentSHA256) {
		t.Fatal("parsing is not deterministic")
	}

	// Sensitive keys are dropped before schema validation and storage.
	redacted := agentFixture(t, "snapshot-linux-agent.json")
	redacted["sections"].(map[string]any)["system"].(map[string]any)["password"] = "TOPSECRET-PASSWORD"
	redacted["sections"].(map[string]any)["os"].(map[string]any)["product_key"] = "TOPSECRET-KEY"
	redacted["sections"].(map[string]any)["software"].(map[string]any)["token"] = "TOPSECRET-TOKEN"
	raw := marshalFixture(t, redacted)
	if !strings.Contains(string(raw), "password") || !strings.Contains(string(raw), "TOPSECRET-PASSWORD") {
		t.Fatal("test setup did not include sensitive input")
	}
	cleaned, err := parseAgentSnapshot(raw, "agent", agentID)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(cleaned.Canonical), "TOPSECRET") || strings.Contains(string(cleaned.Canonical), "password") ||
		strings.Contains(string(cleaned.Canonical), "product_key") {
		t.Fatal("sensitive field was retained in canonical snapshot")
	}

	offline := agentFixture(t, "snapshot-offline-partial.json")
	if _, err := parseAgentSnapshot(marshalFixture(t, offline), "offline", ""); err != nil {
		t.Fatal("valid offline fixture rejected")
	}
	if _, err := parseAgentSnapshot(marshalFixture(t, offline), "agent", agentID); err == nil {
		t.Fatal("agent source mismatch accepted")
	}
	if _, err := parseAgentSnapshot(marshalFixture(t, linux), "agent", "00000000-0000-4000-8000-000000000000"); err == nil {
		t.Fatal("foreign agent_id snapshot accepted")
	}
}

func TestAgentSnapshotObservationLimit(t *testing.T) {
	linux := agentFixture(t, "snapshot-linux-agent.json")
	agentID := linux["agent_id"].(string)
	observations, strong, err := snapshotObservations(linux)
	if err != nil {
		t.Fatal(err)
	}
	if got, _, err := snapshotObservationsLimit(linux, len(observations)); err != nil || !bytes.Equal(got, observations) || len(strong) == 0 {
		t.Fatalf("observations rejected at exact limit: %v", err)
	}
	if _, _, err := snapshotObservationsLimit(linux, len(observations)-1); err == nil || !strings.Contains(err.Error(), "snapshot observations exceed") {
		t.Fatalf("observations accepted below encoded size: %v", err)
	}

	filler := strings.Repeat("x", 512)
	disks := make([]any, 900)
	for i := range disks {
		disks[i] = map[string]any{
			"model":         filler,
			"serial_number": filler,
			"asset_tag":     filler,
			"interface":     filler,
			"firmware":      filler,
		}
	}
	large := map[string]any{"sections": map[string]any{"disks": disks}}
	encoded, _, err := snapshotObservationsLimit(large, 16<<20)
	if err != nil || len(encoded) <= snapshotObservationsMaxBytes {
		t.Fatalf("test data does not exceed the observation limit: len=%d err=%v", len(encoded), err)
	}
	if encoded, _, err := snapshotObservations(large); err == nil || len(encoded) != 0 || !strings.Contains(err.Error(), "snapshot observations exceed") {
		t.Fatalf("oversized observations accepted: %v", err)
	}

	_, err = parseAgentSnapshotLimit(marshalFixture(t, linux), "agent", agentID, len(observations)-1)
	var typedErr *agentSnapshotError
	if !errors.As(err, &typedErr) || typedErr.status != 422 || typedErr.code != "invalid_snapshot" {
		t.Fatalf("unexpected caller error mapping: %v", err)
	}
}

func TestAgentSnapshotRejectsInvalidInput(t *testing.T) {
	linux := agentFixture(t, "snapshot-linux-agent.json")
	agentID := linux["agent_id"].(string)
	cases := map[string]func(map[string]any){
		"schema_version": func(d map[string]any) { d["schema_version"] = 2 },
		"sample_id":      func(d map[string]any) { d["sample_id"] = "7f3c2b1a-9d4e-1a6b-8c2d-1e5f7a9b0c3d" },
		"missing_agent":  func(d map[string]any) { delete(d, "agent_id") },
		"bad_collected":  func(d map[string]any) { d["collected_at"] = "not-a-time" },
	}
	for name, mutate := range cases {
		data := agentFixture(t, "snapshot-linux-agent.json")
		mutate(data)
		_, err := parseAgentSnapshot(marshalFixture(t, data), "agent", agentID)
		if err == nil {
			t.Fatalf("%s: invalid snapshot accepted", name)
		}
	}
	if _, err := parseAgentSnapshot([]byte(`{"x":1} trailing`), "agent", agentID); err == nil {
		t.Fatal("trailing JSON accepted")
	}
	deep := bytes.Repeat([]byte("["), 128)
	deep = append(deep, bytes.Repeat([]byte("]"), 128)...)
	if _, err := parseAgentSnapshot(deep, "agent", agentID); err == nil {
		t.Fatal("deeply nested input accepted")
	}
	if _, err := parseAgentSnapshot(make([]byte, agentSnapshotMaxBytes+1), "agent", agentID); err == nil {
		t.Fatal("oversized input accepted")
	}
	if _, err := parseAgentSnapshot(marshalFixture(t, linux), "agent", agentID); err != nil {
		t.Fatal(err)
	}
}

func TestAgentHTTPGuards(t *testing.T) {
	s := &identity{origin: "https://mirv.example"}
	for name, headers := range map[string]map[string]string{
		"cookie":        {"Cookie": "mirv_session=x"},
		"csrf":          {"X-MIRV-CSRF": "1"},
		"authorization": {"Authorization": "Bearer mirva_x"},
	} {
		req := httptest.NewRequest("GET", "/api/v1/mirv-agent/config", nil)
		for k, v := range headers {
			req.Header.Set(k, v)
		}
		rec := httptest.NewRecorder()
		if !s.rejectAgentNonBearer(rec, req) {
			t.Fatalf("%s: non-bearer request accepted", name)
		}
		expectFailure(t, rec, 403, "credential_rejected")
	}
	req := httptest.NewRequest("GET", "/api/v1/mirv-agent/config", nil)
	req.Header.Set("Origin", "https://evil.example")
	rec := httptest.NewRecorder()
	if _, ok := s.agentAuth(rec, req); ok {
		t.Fatal("foreign origin accepted")
	}
	expectFailure(t, rec, 403, "origin_rejected")
	for name, auth := range map[string]string{
		"missing":  "",
		"scheme":   "Basic abc",
		"prefix":   "Bearer mirvk_abcdefghijklmnopqrstuvwxyz",
		"short":    "Bearer mirva_abc",
		"nonagent": "Bearer " + strings.Repeat("a", 43),
	} {
		req := httptest.NewRequest("GET", "/api/v1/mirv-agent/config", nil)
		if auth != "" {
			req.Header.Set("Authorization", auth)
		}
		rec := httptest.NewRecorder()
		if _, ok := s.agentAuth(rec, req); ok {
			t.Fatalf("%s: invalid bearer accepted", name)
		}
		expectFailure(t, rec, 401, "invalid_credential")
	}
	req = httptest.NewRequest("POST", "/api/v1/agents", nil)
	req.Header.Set("Origin", "https://mirv.example")
	req.Header.Set("X-MIRV-CSRF", "1")
	rec = httptest.NewRecorder()
	if !s.mutation(rec, req) {
		t.Fatal("valid admin mutation rejected")
	}
	for _, missing := range []string{"Origin", "X-MIRV-CSRF"} {
		req := httptest.NewRequest("POST", "/api/v1/agents", nil)
		req.Header.Set("Origin", "https://mirv.example")
		req.Header.Set("X-MIRV-CSRF", "1")
		if missing == "Origin" {
			req.Header.Del("Origin")
		} else {
			req.Header.Del("X-MIRV-CSRF")
		}
		rec := httptest.NewRecorder()
		if s.mutation(rec, req) {
			t.Fatalf("missing %s accepted", missing)
		}
		expectFailure(t, rec, 403, "csrf_rejected")
	}
}

func TestAgentArtifactsAndScripts(t *testing.T) {
	cat, err := loadAgentArtifacts()
	if err != nil {
		t.Fatal(err)
	}
	if len(cat.ManifestSHA256) != 32 || cat.Releases == nil || string(cat.ReleasesJSON) != "[]" {
		t.Fatalf("unexpected embedded manifest state: %s", cat.ReleasesJSON)
	}
	sh, err := os.ReadFile(filepath.Join("agent_artifacts", "install.sh"))
	if err != nil {
		t.Fatal(err)
	}
	ps, err := os.ReadFile(filepath.Join("agent_artifacts", "install.ps1"))
	if err != nil {
		t.Fatal(err)
	}
	embeddedSecret := regexp.MustCompile(`mirvk_[A-Za-z0-9_-]{40,}`)
	if embeddedSecret.Match(sh) || embeddedSecret.Match(ps) {
		t.Fatal("artifact script contains an embedded registration key")
	}
	if !bytes.Contains(sh, []byte("--key")) || !bytes.Contains(ps, []byte("$Key")) {
		t.Fatal("install scripts do not accept a one-time key")
	}
	if !bytes.Contains(sh, []byte("openssl pkeyutl -verify")) || !bytes.Contains(ps, []byte("Verify-Ed25519")) ||
		!bytes.Contains(sh, []byte("mirv-agent-update-manifest-v1")) || !bytes.Contains(ps, []byte("mirv-agent-update-manifest-v1")) {
		t.Fatal("install scripts do not verify the trusted manifest signature")
	}
	if bytes.Contains(sh, []byte("[Unit]")) || bytes.Contains(sh, []byte("BEGIN INIT INFO")) ||
		bytes.Contains(ps, []byte("[Unit]")) {
		t.Fatal("install scripts duplicate service templates")
	}
	if !bytes.Contains(sh, []byte("mirv-agent install")) && !bytes.Contains(sh, []byte("mirv-agent install --bootstrap")) {
		// The binary format invokes the installed agent's fixed install command.
		if !bytes.Contains(sh, []byte(" install --bootstrap ")) && !bytes.Contains(sh, []byte("/opt/mirv-agent/mirv-agent install")) {
			t.Fatal("shell installer does not use the native install command")
		}
	}
	if _, err := readAgentArtifactFile(cat, "1.0.0", "missing.bin", strings.Repeat("0", 64), 1); err == nil {
		t.Fatal("unknown artifact accepted")
	}

	root := fstest.MapFS{
		"manifest.json": {Data: []byte(`{"schema_version":1,"releases":[]}`)},
	}
	resetAgentArtifactsForTest(root)
	defer resetAgentArtifactsForTest(mustAgentArtifactSub())
	cat, err = loadAgentArtifacts()
	if err != nil || len(cat.Releases) != 0 || len(cat.ManifestSHA256) != 32 {
		t.Fatalf("synthetic manifest rejected: %v", err)
	}
	// A release whose embedded bytes do not match its digest must fail closed.
	digest := sha256.Sum256([]byte("payload"))
	badRoot := fstest.MapFS{
		"1.0.0/agent.bin": {Data: []byte("different")},
		"manifest.json": {Data: []byte(`{"schema_version":1,"releases":[{"version":"1.0.0","artifact":"agent.bin","os":"linux","arch":"amd64","sha256":"` +
			hex.EncodeToString(digest[:]) + `","size":7,"min_version":"1.0.0","key_id":"k1","signature":"sig","published_at":"2026-01-01T00:00:00Z"}]}`)},
	}
	resetAgentArtifactsForTest(badRoot)
	if _, err := loadAgentArtifacts(); err == nil {
		t.Fatal("artifact checksum mismatch accepted")
	}
}

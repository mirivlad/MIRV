// SPDX-License-Identifier: AGPL-3.0-or-later
package main

import (
	"bytes"
	"compress/gzip"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"testing/fstest"

	"filippo.io/edwards25519"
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

func TestAgentSnapshotStateHashIgnoresVolatileFieldsAndOrder(t *testing.T) {
	base := agentFixture(t, "snapshot-linux-agent.json")
	agentID := base["agent_id"].(string)
	baseParsed, err := parseAgentSnapshot(marshalFixture(t, base), "agent", agentID)
	if err != nil {
		t.Fatal(err)
	}
	if len(baseParsed.StateSHA256) != 32 || bytes.Equal(baseParsed.StateSHA256, baseParsed.ContentSHA256) {
		t.Fatalf("state hash missing or identical to content hash")
	}
	baseHash := append([]byte(nil), baseParsed.StateSHA256...)

	// Same configuration with new delivery metadata, collection/boot time,
	// observed IP addresses and diagnostics. Significant OS/software install
	// dates are intentionally not changed here and are covered below.
	unchanged := agentFixture(t, "snapshot-linux-agent.json")
	unchanged["sample_id"] = "7f3c2b1a-9d4e-4a6b-8c2d-1e5f7a9b0c3d"
	unchanged["collected_at"] = "2026-12-20T11:22:33Z"
	unchanged["agent_version"] = "1.2.3"
	unchanged["collector_version"] = "9.9.9"
	sections := unchanged["sections"].(map[string]any)
	sections["system"].(map[string]any)["boot_time"] = "2026-12-20T10:00:00Z"
	nics := sections["nics"].([]any)
	nics[0].(map[string]any)["ips"] = []any{map[string]any{"address": "192.0.2.99", "observed_at": "2026-12-20T11:22:00Z"}}
	nics[0].(map[string]any)["name"] = "eth0"
	unchanged["warnings"] = []any{map[string]any{"code": "collector.limited", "message": "temporary warning", "occurred_at": "2026-12-20T11:22:00Z"}}
	unchanged["errors"] = []any{map[string]any{"code": "collector.failed", "message": "temporary error", "occurred_at": "2026-12-20T11:22:00Z"}}
	unchangedParsed, err := parseAgentSnapshot(marshalFixture(t, unchanged), "agent", agentID)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(unchangedParsed.StateSHA256, baseHash) {
		t.Fatalf("volatile fields changed state hash")
	}

	// Unordered collections are normalized by sorting array elements.
	reordered := agentFixture(t, "snapshot-linux-agent.json")
	packages := reordered["sections"].(map[string]any)["software"].(map[string]any)["packages"].([]any)
	packages[0], packages[1] = packages[1], packages[0]
	reorderedParsed, err := parseAgentSnapshot(marshalFixture(t, reordered), "agent", agentID)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(reorderedParsed.StateSHA256, baseHash) {
		t.Fatalf("reordered packages changed state hash")
	}
	// Reordering disks/nics/memory modules also has no effect.
	withComponents := func(reverse bool) map[string]any {
		data := agentFixture(t, "snapshot-linux-agent.json")
		sec := data["sections"].(map[string]any)
		disks := sec["disks"].([]any)
		second := map[string]any{"model": "Second disk", "serial_number": "SECOND-DISK", "size_bytes": 1024, "media_type": "ssd", "interface": "SATA"}
		sec["disks"] = []any{disks[0], second}
		if reverse {
			sec["disks"] = []any{second, disks[0]}
		}
		nic2 := map[string]any{"name": "eth1", "mac": "02:00:00:00:00:33", "type": "ethernet", "virtual": false}
		sec["nics"] = []any{sec["nics"].([]any)[0], nic2}
		if reverse {
			sec["nics"] = []any{nic2, sec["nics"].([]any)[0]}
		}
		return data
	}
	left, err := parseAgentSnapshot(marshalFixture(t, withComponents(false)), "agent", agentID)
	if err != nil {
		t.Fatal(err)
	}
	right, err := parseAgentSnapshot(marshalFixture(t, withComponents(true)), "agent", agentID)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(left.StateSHA256, right.StateSHA256) {
		t.Fatalf("reordered disks/nics changed state hash")
	}
	// Peripheral connection state is service-level volatility; the device
	// facts themselves remain in the state hash.
	withPeripheral := func(connected bool) map[string]any {
		data := agentFixture(t, "snapshot-linux-agent.json")
		sec := data["sections"].(map[string]any)
		sec["peripherals"] = []any{map[string]any{"kind": "usb", "name": "Keyboard", "serial_number": "KB-1", "connected": connected}}
		return data
	}
	peripheralOn, err := parseAgentSnapshot(marshalFixture(t, withPeripheral(true)), "agent", agentID)
	if err != nil {
		t.Fatal(err)
	}
	peripheralOff, err := parseAgentSnapshot(marshalFixture(t, withPeripheral(false)), "agent", agentID)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(peripheralOn.StateSHA256, peripheralOff.StateSHA256) {
		t.Fatalf("peripheral connected state changed state hash")
	}

	// Real hardware/software changes, including OS/package installation
	// dates, alter the state; A -> B -> A is distinct.
	for name, mutate := range map[string]func(map[string]any){
		"os_installed_at": func(d map[string]any) {
			d["sections"].(map[string]any)["os"].(map[string]any)["installed_at"] = "2027-01-01"
		},
		"package_installed_at": func(d map[string]any) {
			d["sections"].(map[string]any)["software"].(map[string]any)["packages"].([]any)[0].(map[string]any)["installed_at"] = "2027-02-02"
		},
		"nested_boot_time": func(d map[string]any) {
			d["sections"].(map[string]any)["os"].(map[string]any)["boot_time"] = "2026-12-21T00:00:00Z"
		},
		"nic_ip_mac": func(d map[string]any) {
			d["sections"].(map[string]any)["nics"].([]any)[0].(map[string]any)["permanent_mac"] = "02:00:00:00:00:99"
		},
		"serial": func(d map[string]any) {
			d["sections"].(map[string]any)["smbios"].(map[string]any)["serial_number"] = "CHANGED-SERIAL"
		},
		"package_version": func(d map[string]any) {
			d["sections"].(map[string]any)["software"].(map[string]any)["packages"].([]any)[0].(map[string]any)["version"] = "999"
		},
		"disk_size": func(d map[string]any) {
			d["sections"].(map[string]any)["disks"].([]any)[0].(map[string]any)["size_bytes"] = 123456789
		},
		"hostname": func(d map[string]any) {
			d["host"].(map[string]any)["hostname"] = "renamed-host"
		},
	} {
		changed := agentFixture(t, "snapshot-linux-agent.json")
		mutate(changed)
		changedParsed, err := parseAgentSnapshot(marshalFixture(t, changed), "agent", agentID)
		if err != nil {
			t.Fatal(err)
		}
		if bytes.Equal(changedParsed.StateSHA256, baseHash) {
			t.Fatalf("%s change ignored by state hash", name)
		}
	}
	bState := agentFixture(t, "snapshot-linux-agent.json")
	bState["sections"].(map[string]any)["smbios"].(map[string]any)["serial_number"] = "STATE-B"
	bParsed, err := parseAgentSnapshot(marshalFixture(t, bState), "agent", agentID)
	if err != nil {
		t.Fatal(err)
	}
	cState := agentFixture(t, "snapshot-linux-agent.json")
	cState["sample_id"] = "8f3c2b1a-9d4e-4a6b-8c2d-1e5f7a9b0c3d"
	cState["collected_at"] = "2026-12-21T00:00:00Z"
	cParsed, err := parseAgentSnapshot(marshalFixture(t, cState), "agent", agentID)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(bParsed.StateSHA256, baseHash) || !bytes.Equal(cParsed.StateSHA256, baseHash) {
		t.Fatalf("A-B-A state hashes not as expected")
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

func TestAgentIdentityPublicKeyRejectsWeakEncodings(t *testing.T) {
	privateKey := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{7}, ed25519.SeedSize))
	valid := privateKey.Public().(ed25519.PublicKey)
	if !validAgentIdentityPublicKey(valid) {
		t.Fatal("valid Ed25519 public key rejected")
	}
	if !validAgentIdentityPublicKey(edwards25519.NewGeneratorPoint().Bytes()) {
		t.Fatal("Ed25519 base point rejected")
	}
	weak := map[string][]byte{
		"all-zero":     make([]byte, ed25519.PublicKeySize),
		"identity":     edwards25519.NewIdentityPoint().Bytes(),
		"noncanonical": bytes.Repeat([]byte{0xff}, ed25519.PublicKeySize),
		"order-two":    mustHex(t, "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f"),
		"low-order-1":  mustHex(t, "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05"),
		"low-order-2":  mustHex(t, "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a"),
	}
	for name, key := range weak {
		if validAgentIdentityPublicKey(key) {
			t.Fatalf("weak/non-canonical public key accepted: %s", name)
		}
	}
}

func mustHex(t *testing.T, value string) []byte {
	t.Helper()
	raw, err := hex.DecodeString(value)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func TestTrustedProxyConfiguration(t *testing.T) {
	valid, err := parseTrustedProxies(" 192.0.2.10 , 10.0.0.0/8, 2001:db8:1::/48, ::ffff:198.51.100.0/120 ")
	if err != nil || len(valid) != 4 {
		t.Fatalf("valid trusted proxies rejected: %v %v", valid, err)
	}
	if !agentAddrTrusted(mustAddr(t, "192.0.2.10"), valid) ||
		!agentAddrTrusted(mustAddr(t, "10.255.1.2"), valid) ||
		!agentAddrTrusted(mustAddr(t, "2001:db8:1::99"), valid) ||
		!agentAddrTrusted(mustAddr(t, "198.51.100.7"), valid) ||
		agentAddrTrusted(mustAddr(t, "192.0.2.11"), valid) {
		t.Fatalf("unexpected trusted proxy membership: %v", valid)
	}
	if empty, err := parseTrustedProxies("  "); err != nil || len(empty) != 0 {
		t.Fatalf("empty trusted proxy config = %v, %v", empty, err)
	}
	for _, raw := range []string{
		"192.0.2.10,", ",192.0.2.10", "192.0.2.10,,10.0.0.1", "10.0.0.0/0", "::/0",
		"0.0.0.0", "::", "224.0.0.1", "ff02::1", "fe80::1%eth0", "localhost",
		"10.0.0.0/33", "2001:db8::/129", "10.0.0.1/abc", strings.Repeat("1", 65),
		strings.TrimSuffix(strings.Repeat("10.0.0.1,", 65), ","),
	} {
		if _, err := parseTrustedProxies(raw); err == nil {
			t.Fatalf("invalid trusted proxy config accepted: %q", raw)
		}
	}
}

func mustAddr(t *testing.T, value string) netip.Addr {
	t.Helper()
	addr, err := netip.ParseAddr(value)
	if err != nil {
		t.Fatal(err)
	}
	return addr
}

func TestAgentRemoteIPTrustSelection(t *testing.T) {
	trusted := mustTrustedProxies(t, "10.0.0.0/8, 192.0.2.10, 2001:db8:1::/48")
	manyTrusted := "10.0.0.1"
	for i := 0; i < 33; i++ {
		manyTrusted += ", 10.0.0.1"
	}
	cases := []struct {
		name    string
		remote  string
		headers map[string][]string
		want    string
	}{
		{"direct IPv4", "203.0.113.7:54321", nil, "203.0.113.7"},
		{"direct IPv6", "[2001:db8:2::7]:443", nil, "2001:db8:2::7"},
		{"invalid peer", "", nil, "unknown"},
		{"long invalid peer", strings.Repeat("a", 200) + ":1", nil, "unknown"},
		{"trusted IPv4 single", "10.1.2.3:44321", map[string][]string{"X-Forwarded-For": {"203.0.113.7"}}, "203.0.113.7"},
		{"trusted exact single", "192.0.2.10:1234", map[string][]string{"X-Forwarded-For": {"203.0.113.8"}}, "203.0.113.8"},
		{"trusted chain", "10.1.2.3:44321", map[string][]string{"X-Forwarded-For": {"203.0.113.7, 10.0.0.2"}}, "203.0.113.7"},
		{"spoofed left ignored", "10.1.2.3:44321", map[string][]string{"X-Forwarded-For": {"198.51.100.99, 203.0.113.7"}}, "203.0.113.7"},
		{"multiple lines", "10.1.2.3:44321", map[string][]string{"X-Forwarded-For": {"203.0.113.7, 10.0.0.2", "10.0.0.3"}}, "203.0.113.7"},
		{"IPv6 trusted peer", "[2001:db8:1::5]:1234", map[string][]string{"X-Forwarded-For": {"2001:db8:2::7"}}, "2001:db8:2::7"},
		{"IPv6 chain", "[2001:db8:1::5]:1234", map[string][]string{"X-Forwarded-For": {"2001:db8:2::7, 2001:db8:1::9"}}, "2001:db8:2::7"},
		{"mapped peer unmapped", "[::ffff:10.1.2.3]:1234", map[string][]string{"X-Forwarded-For": {"::ffff:203.0.113.7"}}, "203.0.113.7"},
		{"malformed fallback", "10.1.2.3:44321", map[string][]string{"X-Forwarded-For": {"garbage"}}, "10.1.2.3"},
		{"malformed right fallback", "10.1.2.3:44321", map[string][]string{"X-Forwarded-For": {"203.0.113.7, garbage"}}, "10.1.2.3"},
		{"malformed left ignored", "10.1.2.3:44321", map[string][]string{"X-Forwarded-For": {"garbage, 203.0.113.7"}}, "203.0.113.7"},
		{"empty token fallback", "10.1.2.3:44321", map[string][]string{"X-Forwarded-For": {"203.0.113.7,"}}, "10.1.2.3"},
		{"port in header fallback", "10.1.2.3:44321", map[string][]string{"X-Forwarded-For": {"203.0.113.7:80"}}, "10.1.2.3"},
		{"bracketed IPv6 fallback", "10.1.2.3:44321", map[string][]string{"X-Forwarded-For": {"[2001:db8:2::7]"}}, "10.1.2.3"},
		{"oversized token fallback", "10.1.2.3:44321", map[string][]string{"X-Forwarded-For": {strings.Repeat("1", 65)}}, "10.1.2.3"},
		{"all trusted fallback", "10.1.2.3:44321", map[string][]string{"X-Forwarded-For": {"10.0.0.2, 10.0.0.3"}}, "10.1.2.3"},
		{"too many tokens fallback", "10.1.2.3:44321", map[string][]string{"X-Forwarded-For": {manyTrusted}}, "10.1.2.3"},
		{"x-real-ip ignored", "10.1.2.3:44321", map[string][]string{"X-Real-IP": {"203.0.113.7"}, "Forwarded": {"for=203.0.113.8"}}, "10.1.2.3"},
		{"untrusted peer ignores headers", "198.51.100.5:44321", map[string][]string{"X-Forwarded-For": {"203.0.113.7"}, "X-Real-IP": {"203.0.113.8"}}, "198.51.100.5"},
		{"untrusted peer cannot spoof trusted", "198.51.100.5:44321", map[string][]string{"X-Forwarded-For": {"10.0.0.2"}}, "198.51.100.5"},
	}
	for _, c := range cases {
		req := httptest.NewRequest("POST", "https://mirv.example/api/v1/mirv-agent/enroll/challenge", nil)
		req.RemoteAddr = c.remote
		for name, values := range c.headers {
			for _, value := range values {
				req.Header.Add(name, value)
			}
		}
		s := &identity{trustedProxies: trusted}
		if got := s.agentRemoteIP(req); got != c.want {
			t.Fatalf("%s: agentRemoteIP(%q)=%q want %q", c.name, c.remote, got, c.want)
		}
	}
	// Default configuration never trusts forwarding headers.
	req := httptest.NewRequest("POST", "https://mirv.example/api/v1/mirv-agent/enroll/challenge", nil)
	req.RemoteAddr = "10.1.2.3:44321"
	req.Header.Set("X-Forwarded-For", "203.0.113.7")
	if got := (&identity{}).agentRemoteIP(req); got != "10.1.2.3" {
		t.Fatalf("default peer trust failed: %q", got)
	}
}

func mustTrustedProxies(t *testing.T, raw string) trustedProxySet {
	t.Helper()
	trusted, err := parseTrustedProxies(raw)
	if err != nil {
		t.Fatal(err)
	}
	return trusted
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
	if bytes.Contains(sh, []byte("openssl pkeyutl -verify")) || bytes.Contains(ps, []byte("Verify-Ed25519")) ||
		bytes.Contains(sh, []byte("MIRV_AGENT_TRUSTED_KEYS")) || bytes.Contains(ps, []byte("$trustedKeys")) ||
		bytes.Contains(sh, []byte("key_id")) || bytes.Contains(ps, []byte("key_id")) {
		t.Fatal("install scripts still require publisher signing keys")
	}
	if !bytes.Contains(sh, []byte("artifact SHA-256 verification failed")) ||
		!bytes.Contains(ps, []byte("artifact SHA-256 verification failed")) {
		t.Fatal("install scripts do not verify the downloaded artifact SHA-256")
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
			hex.EncodeToString(digest[:]) + `","size":7,"min_version":"1.0.0","published_at":"2026-01-01T00:00:00Z"}]}`)},
	}
	resetAgentArtifactsForTest(badRoot)
	if _, err := loadAgentArtifacts(); err == nil {
		t.Fatal("artifact checksum mismatch accepted")
	}
}

func TestAgentObservationArraysNeverNull(t *testing.T) {
	// A real host can contain components with facts but no strong/weak
	// identifiers (for example a disk exposing only its size). Observations
	// must still encode identifiers as [] because PostgreSQL rejects null.
	data := map[string]any{
		"source": "agent", "collected_at": "2026-12-29T03:00:00Z", "agent_id": "11111111-1111-4111-8111-111111111111",
		"host": map[string]any{"hostname": "host-no-ids"},
		"sections": map[string]any{
			"disks": []any{map[string]any{"size_bytes": float64(1024)}},
			"nics":  []any{map[string]any{"type": "ethernet"}},
		},
	}
	obs, strong, err := buildSnapshotObservations(data)
	if err != nil {
		t.Fatal(err)
	}
	if strong == nil {
		t.Fatal("strong identifier slice must be non-nil")
	}
	encoded, _, err := snapshotObservations(data)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(encoded), `"identifiers":null`) {
		t.Fatalf("null identifiers encoded: %s", encoded)
	}
	var parsed []snapshotObservation
	if err := json.Unmarshal(encoded, &parsed); err != nil {
		t.Fatal(err)
	}
	if len(parsed) < 2 {
		t.Fatalf("expected system and component observations, got %d", len(parsed))
	}
	for _, item := range parsed {
		if item.Identifiers == nil {
			t.Fatalf("nil identifiers for %+v", item)
		}
	}
	_ = obs
}

func TestAgentSnapshotVirtualNICPeripheralAndStateHash(t *testing.T) {
	data := agentFixture(t, "snapshot-linux-agent.json")
	agentID := data["agent_id"].(string)
	sec := data["sections"].(map[string]any)
	// Add virtual container interfaces and a keyboard/mouse/monitor. Virtual
	// NICs stay in raw snapshot data but must not become material observations
	// or system identifiers, and their MAC/IP volatility must not alter state.
	sec["nics"] = append(sec["nics"].([]any),
		map[string]any{"name": "veth13ab", "mac": "aa:bb:cc:dd:ee:01", "type": "ethernet", "virtual": true,
			"ips": []any{map[string]any{"address": "172.17.0.2", "observed_at": "2026-12-19T09:19:58Z"}}},
		map[string]any{"name": "docker0", "mac": "02:42:ac:11:00:01", "type": "ethernet", "virtual": true},
		map[string]any{"name": "br-0f31a2", "mac": "02:42:55:11:22:33", "type": "ethernet", "virtual": true},
	)
	sec["memory"] = map[string]any{"total_bytes": int64(32 << 30), "modules": []any{}}
	sec["peripherals"] = []any{
		map[string]any{"kind": "usb", "name": "USB Keyboard", "serial_number": "KB-SER-1", "device_class": "HID", "connected": true},
		map[string]any{"kind": "printer", "name": "HP LaserJet P1005", "device_class": "printer", "connected": true},
	}
	sec["monitors"] = []any{
		map[string]any{"manufacturer": "LG", "model": "24EA53", "serial_number": "MON-SER-1", "edid_hash": "sha256:edid-test-1"},
	}
	obs, _, err := buildSnapshotObservations(data)
	if err != nil {
		t.Fatal(err)
	}
	var system *snapshotObservation
	var nicCount, peripheralCount, monitorCount int
	for i := range obs {
		o := &obs[i]
		if o.Kind == "system" {
			system = o
			continue
		}
		if o.Facts["component"] == "nic" {
			nicCount++
			if o.Facts["name"] == "eth0" {
				for _, id := range o.Identifiers {
					if id.Kind == "mac" && id.Value == "aa:bb:cc:dd:ee:01" {
						t.Fatalf("virtual NIC identifier retained: %+v", o)
					}
				}
			}
		}
		if o.Facts["component"] == "peripheral" {
			peripheralCount++
		}
		if o.Facts["component"] == "monitor" {
			monitorCount++
		}
	}
	if system == nil || system.Facts["memory_total_bytes"] == nil || system.Facts["memory_modules"] == nil {
		t.Fatalf("system memory summary missing: %+v", system)
	}
	if nicCount != 1 || peripheralCount != 2 || monitorCount != 1 {
		t.Fatalf("unexpected component observations: nic=%d peripheral=%d monitor=%d", nicCount, peripheralCount, monitorCount)
	}
	for _, id := range system.Identifiers {
		if id.Value == "aa:bb:cc:dd:ee:01" || id.Value == "02:42:ac:11:00:01" || id.Value == "02:42:55:11:22:33" {
			t.Fatalf("virtual NIC MAC leaked into system identifiers: %+v", id)
		}
	}
	base, err := parseAgentSnapshot(marshalFixture(t, data), "agent", agentID)
	if err != nil {
		t.Fatal(err)
	}
	variant := agentFixture(t, "snapshot-linux-agent.json")
	vsec := variant["sections"].(map[string]any)
	vsec["memory"] = map[string]any{"total_bytes": int64(32 << 30), "modules": []any{}}
	vsec["peripherals"] = sec["peripherals"]
	vsec["monitors"] = sec["monitors"]
	vsec["cpu"].(map[string]any)["sockets"].([]any)[0].(map[string]any)["frequency_mhz"] = 1234.5
	vsec["nics"] = append(vsec["nics"].([]any),
		map[string]any{"name": "veth99", "mac": "aa:bb:cc:dd:ee:99", "type": "ethernet", "virtual": true,
			"ips": []any{map[string]any{"address": "172.17.0.99", "observed_at": "2026-12-20T09:19:58Z"}}},
		map[string]any{"name": "docker0", "mac": "02:42:ac:11:00:99", "type": "ethernet", "virtual": true},
	)
	variant["sample_id"] = "8f3c2b1a-9d4e-4a6b-8c2d-1e5f7a9b0c3d"
	variant["collected_at"] = "2026-12-20T09:19:58Z"
	changed, err := parseAgentSnapshot(marshalFixture(t, variant), "agent", agentID)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(base.StateSHA256, changed.StateSHA256) {
		t.Fatal("virtual NIC MAC/IP volatility changed material snapshot state")
	}
}

func TestAgentObservationMatchingIdentifiers(t *testing.T) {
	for _, placeholder := range []string{"", "To be filled by O.E.M.", "Default string", "None", "N/A",
		"00000000-0000-0000-0000-000000000000", "FFFFFFFF-FFFF-FFFF-FFFF-FFFFFFFFFFFF",
		"00:00:00:00:00:00", "System Serial Number", "0"} {
		if !placeholderIdentifier(placeholder) || cleanIdentifier(placeholder) != "" {
			t.Fatalf("placeholder accepted: %q", placeholder)
		}
	}
	for _, valid := range []string{"EX-SRV-0001", "4f9d2a7c-3b1e-4d8a-a6c5-2e7b9d0f1a3c", "02:00:00:00:00:11"} {
		if placeholderIdentifier(valid) || cleanIdentifier(valid) != valid {
			t.Fatalf("valid identifier rejected: %q", valid)
		}
	}
	data := agentFixture(t, "snapshot-windows-agent.json")
	obs, strong, err := buildSnapshotObservations(data)
	if err != nil || len(strong) == 0 {
		t.Fatalf("build observations failed: %v", err)
	}
	hasStrong := func(kind string) bool {
		for _, o := range obs {
			for _, id := range o.Identifiers {
				if id.Kind == kind && id.Strength == "strong" {
					return true
				}
			}
		}
		return false
	}
	hasWeak := func(kind string) bool {
		for _, o := range obs {
			for _, id := range o.Identifiers {
				if id.Kind == kind && id.Strength == "weak" {
					return true
				}
			}
		}
		return false
	}
	if !hasStrong("serial") || !hasStrong("uuid") || !hasStrong("edid_hash") {
		t.Fatalf("strong identifiers missing: %+v", obs)
	}
	if !hasWeak("mac") || !hasWeak("hostname") {
		t.Fatalf("weak identifiers missing: %+v", obs)
	}
	// NIC and monitor components participate in observation history.
	var sawNIC, sawMonitor bool
	for _, o := range obs {
		if o.Kind != "component" {
			continue
		}
		if o.Facts["component"] == "nic" {
			sawNIC = true
		}
		if o.Facts["component"] == "monitor" {
			sawMonitor = true
		}
	}
	if !sawNIC || !sawMonitor {
		t.Fatalf("missing component observations: nic=%v monitor=%v", sawNIC, sawMonitor)
	}
	// Placeholder SMBIOS values are removed from observations.
	placeholderData := agentFixture(t, "snapshot-windows-agent.json")
	smbios := placeholderData["sections"].(map[string]any)["smbios"].(map[string]any)
	smbios["serial_number"] = "To be filled by O.E.M."
	smbios["uuid"] = "00000000-0000-0000-0000-000000000000"
	obs, _, err = buildSnapshotObservations(placeholderData)
	if err != nil {
		t.Fatal(err)
	}
	for _, id := range obs[0].Identifiers {
		if id.Kind == "serial" || id.Kind == "uuid" {
			t.Fatalf("placeholder identifier retained: %+v", id)
		}
	}
}

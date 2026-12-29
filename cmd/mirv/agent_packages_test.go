package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"hash/crc32"
	"strconv"
	"strings"
	"testing"
	"testing/fstest"
)

func TestVersionCompareAndPackageVariants(t *testing.T) {
	if versionCompare("0.5.2", "0.5.1") <= 0 || versionCompare("0.5.0", "0.5.0-rc.1") <= 0 || versionCompare("0.5.0-rc.2", "0.5.0-rc.1") <= 0 {
		t.Fatal("semantic version comparison failed")
	}
	exe, _ := findAgentPackageVariant("windows-exe")
	msi, _ := findAgentPackageVariant("windows-msi-modern")
	legacy, _ := findAgentPackageVariant("windows-msi-legacy")
	if !releaseMatchesVariant(agentArtifactRelease{OS: "windows", Arch: "amd64", Artifact: "mirv-agent-setup-1.0.0-x64.exe"}, exe) ||
		!releaseMatchesVariant(agentArtifactRelease{OS: "windows", Arch: "amd64", Artifact: "mirv-agent-1.0.0-x64.msi"}, msi) ||
		!releaseMatchesVariant(agentArtifactRelease{OS: "windows", Arch: "amd64", Artifact: "mirv-agent-1.0.0-legacy-x64.msi"}, legacy) {
		t.Fatal("release variant matching failed")
	}
	if releaseMatchesVariant(agentArtifactRelease{OS: "windows", Arch: "amd64", Artifact: "mirv-agent-1.0.0-legacy-x64.msi"}, msi) {
		t.Fatal("legacy MSI matched modern variant")
	}
}

func TestPackageBootstrapEncodingPadsAndBounds(t *testing.T) {
	padded, err := encodePackageBootstrap(agentPackageBootstrap{ServerURL: "https://mirv.example", Key: "mirvk_test", OS: "linux", Arch: "amd64"})
	if err != nil || len(padded) != agentPackageBootstrapSize {
		t.Fatalf("padded bootstrap = %d, %v", len(padded), err)
	}
	if !bytes.HasPrefix(padded, []byte(`{"server_url":"https://mirv.example"`)) || padded[len(padded)-1] != ' ' {
		t.Fatalf("unexpected padded bootstrap: %q", padded[:80])
	}
	var parsed agentPackageBootstrap
	if err := json.Unmarshal(padded, &parsed); err != nil || parsed.Key != "mirvk_test" || parsed.Arch != "amd64" {
		t.Fatalf("padded bootstrap is not strict JSON: %+v, %v", parsed, err)
	}
	if _, err := encodePackageBootstrap(agentPackageBootstrap{ServerURL: strings.Repeat("s", agentPackageBootstrapSize), OS: "linux"}); err == nil {
		t.Fatal("oversized bootstrap accepted")
	}
}

func testNSISPackage(placeholder []byte) []byte {
	data := make([]byte, 512+512+len(placeholder))
	for index := 512; index < len(data)-4; index++ {
		data[index] = byte(index % 251)
	}
	header := 512
	binary.LittleEndian.PutUint32(data[header:], 2) // FH_FLAGS_SILENT; CRC enabled.
	copy(data[header+4:], []byte{0xef, 0xbe, 0xad, 0xde, 'N', 'u', 'l', 'l', 's', 'o', 'f', 't', 'I', 'n', 's', 't'})
	binary.LittleEndian.PutUint32(data[header+20:], 0x3a88)
	binary.LittleEndian.PutUint32(data[header+24:], uint32(len(data)-header))
	copy(data[header+64:], placeholder)
	binary.LittleEndian.PutUint32(data[len(data)-4:], crc32.ChecksumIEEE(data[512:len(data)-4]))
	return data
}

func TestConfiguredEXEAndMSIPatch(t *testing.T) {
	exeContent := testNSISPackage([]byte(agentPackageMarker + strings.Repeat(" ", agentPackageBootstrapSize-len(agentPackageMarker))))
	msiContent := []byte(agentMSIMarker + strings.Repeat("A", agentMSIBootstrapSize-len(agentMSIMarker)))
	hash := func(data []byte) (string, int64) {
		sum := sha256.Sum256(data)
		return hex.EncodeToString(sum[:]), int64(len(data))
	}
	exeSHA, exeSize := hash(exeContent)
	msiSHA, msiSize := hash(msiContent)
	manifest := `{"schema_version":1,"releases":[` +
		`{"version":"1.0.0","artifact":"mirv-agent-setup-1.0.0-x64.exe","os":"windows","arch":"amd64","sha256":"` + exeSHA + `","size":` + strconv.FormatInt(exeSize, 10) + `,"min_version":"0.5.0","published_at":"2026-01-01T00:00:00Z"},` +
		`{"version":"1.0.0","artifact":"mirv-agent-1.0.0-x64.msi","os":"windows","arch":"amd64","sha256":"` + msiSHA + `","size":` + strconv.FormatInt(msiSize, 10) + `,"min_version":"0.5.0","published_at":"2026-01-01T00:00:00Z"}]}`
	root := fstest.MapFS{
		"manifest.json":                        {Data: []byte(manifest)},
		"1.0.0/mirv-agent-setup-1.0.0-x64.exe": {Data: exeContent},
		"1.0.0/mirv-agent-1.0.0-x64.msi":       {Data: msiContent},
	}
	resetAgentArtifactsForTest(root)
	defer resetAgentArtifactsForTest(mustAgentArtifactSub())
	exeVariant, _ := findAgentPackageVariant("windows-exe")
	msiVariant, _ := findAgentPackageVariant("windows-msi-modern")
	patched, release, err := buildConfiguredAgentPackage(exeVariant, "https://mirv.example", "pending", "", "", "", "")
	if err != nil || release.Version != "1.0.0" {
		t.Fatalf("patch exe: %v %+v", err, release)
	}
	if bytes.Contains(patched, []byte(agentPackageMarker)) || !bytes.Contains(patched, []byte(`{"server_url":"https://mirv.example","os":"windows","arch":"amd64"}`)) {
		t.Fatal("EXE bootstrap was not patched")
	}
	if want := crc32.ChecksumIEEE(patched[512 : len(patched)-4]); binary.LittleEndian.Uint32(patched[len(patched)-4:]) != want {
		t.Fatal("EXE NSIS CRC was not updated after patching")
	}
	patched, _, err = buildConfiguredAgentPackage(msiVariant, "https://mirv.example", "auto", "mirvk_test", "20000000-0000-4000-8000-000000000001", "", "")
	if err != nil {
		t.Fatal(err)
	}
	expectedEncoded := base64.StdEncoding.EncodeToString(func() []byte {
		padded, _ := encodePackageBootstrap(agentPackageBootstrap{ServerURL: "https://mirv.example", Key: "mirvk_test", OS: "windows", Arch: "amd64", OrgID: "20000000-0000-4000-8000-000000000001"})
		return padded
	}())
	if bytes.Contains(patched, []byte(agentMSIMarker)) || !bytes.Contains(patched, []byte(expectedEncoded)) {
		t.Fatal("MSI bootstrap was not patched")
	}
	if _, err := patchASCIIPackage(exeContent, agentPackageMarker, agentPackageBootstrapSize, ' ', make([]byte, agentPackageBootstrapSize-1)); err == nil {
		t.Fatal("short replacement accepted")
	}
}

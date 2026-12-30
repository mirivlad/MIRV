package collector

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestCleanTextPlaceholderAndRedaction(t *testing.T) {
	placeholders := []string{
		"", " ", "To Be Filled By O.E.M.", "Default string", "None", "N/A",
		"System Serial Number", "Chassis Manufacture", "No DIMM", "00000000-0000-0000-0000-000000000000",
		"FFFFFFFF-FFFF-FFFF-FFFF-FFFFFFFFFFFF",
	}
	for _, raw := range placeholders {
		if value := cleanShort(raw); value != nil {
			t.Fatalf("placeholder %q was not filtered: %q", raw, *value)
		}
	}
	for _, raw := range []string{
		"password=secret",
		"license_key: ABC-123",
		"Product Key = 12345",
		"api_key: xyz",
	} {
		if value := cleanShort(raw); value != nil {
			t.Fatalf("sensitive value %q was not filtered: %q", raw, *value)
		}
	}
	if value := cleanShort("  Example\tProduct\nName  "); value == nil || *value != "Example Product Name" {
		t.Fatalf("cleaned text = %v", value)
	}
	if value := normalizeMAC("00:00:00:00:00:00"); value != nil {
		t.Fatalf("zero MAC accepted: %q", *value)
	}
	if value := normalizeMAC("ff:ff:ff:ff:ff:ff"); value != nil {
		t.Fatalf("broadcast MAC accepted: %q", *value)
	}
	if value := normalizeMAC("02:00:00:00:00:AA"); value == nil || *value != "02:00:00:00:00:aa" {
		t.Fatalf("normalized MAC = %v", value)
	}
}

func TestParseRPMQueryAndCollectorCommand(t *testing.T) {
	raw := "openssh-server\t9.2p1-2\tx86_64\tRed Hat\t1767225600\n" +
		"\tignored\n" +
		"bad-date\t1.0\tnoarch\tVendor\tnot-a-date\n"
	packages := parseRPMQuery(raw)
	if len(packages) != 2 {
		t.Fatalf("packages = %+v", packages)
	}
	if packages[0].Name == nil || *packages[0].Name != "openssh-server" ||
		packages[0].Source == nil || *packages[0].Source != "rpm" ||
		packages[0].InstalledAt == nil || *packages[0].InstalledAt != "2026-01-01" {
		t.Fatalf("unexpected rpm package: %+v", packages[0])
	}
	if packages[1].InstalledAt != nil {
		t.Fatalf("invalid rpm date accepted: %+v", packages[1])
	}

	source := newFixtureSource()
	source.markPath("/usr/lib/sysimage/rpm")
	source.addCommand("rpm", raw, nil)
	collector := Collector{
		Version: "0.6.0", CollectorVersion: "1.0.0",
		Now:      func() time.Time { return time.Date(2026, 12, 19, 9, 19, 58, 0, time.UTC) },
		Hostname: func() (string, error) { return "rpm-host", nil },
		SampleID: func() (string, error) { return "cccccccc-cccc-4ccc-8ccc-cccccccccccc", nil },
		GOOS:     "linux", GOARCH: "amd64",
		source: source,
	}
	snapshot, err := collector.Collect(context.Background(), "offline", "")
	if err != nil {
		t.Fatal(err)
	}
	if snapshot.Sections.Software == nil || len(snapshot.Sections.Software.Packages) != 2 ||
		snapshot.Sections.Software.Packages[0].Source == nil ||
		*snapshot.Sections.Software.Packages[0].Source != "rpm" {
		t.Fatalf("rpm collector section = %+v", snapshot.Sections.Software)
	}

	source.addCommand("rpm", "", errors.New("rpm command unavailable"))
	snapshot, err = collector.Collect(context.Background(), "offline", "")
	if err != nil {
		t.Fatal(err)
	}
	if snapshot.Sections.Software != nil {
		t.Fatalf("failed rpm command left software section: %+v", snapshot.Sections.Software)
	}
	foundWarning := false
	for _, warning := range snapshot.Warnings {
		if warning.Collector != nil && *warning.Collector == "software" {
			foundWarning = true
		}
	}
	if !foundWarning {
		t.Fatalf("missing rpm failure warning: %+v", snapshot.Warnings)
	}
}

func TestFileSourceReadBoundAndPathClean(t *testing.T) {
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "large"), []byte("1234567890"), 0o600); err != nil {
		t.Fatal(err)
	}
	source := &fileSource{Root: root, MaxReadBytes: 4}
	if _, err := source.readFile("/large"); err != errReadTooLarge {
		t.Fatalf("oversize read error = %v", err)
	}
	if _, err := source.readFile("/../../large"); err != errReadTooLarge {
		t.Fatalf("escaped logical path was not clamped to root: %v", err)
	}
	if _, err := source.readFile("/large\x00"); err == nil {
		t.Fatal("NUL path accepted")
	}
	if source.exists("/../../large") != true {
		t.Fatal("clamped existing path not found")
	}
	if strings.Contains(filepath.Base(source.Root), "..") {
		t.Fatal("unexpected root")
	}
}

func TestParseProcCPUInfoArm64Facts(t *testing.T) {
	source := newFixtureSource()
	source.addText("/proc/cpuinfo", "processor\t: 0\nBogoMIPS\t: 100.00\nFeatures\t: fp asimd\nCPU implementer\t: 0x41\nCPU architecture: 8\nCPU part\t: 0xd0c\n\nprocessor\t: 1\nCPU implementer\t: 0x41\nCPU part\t: 0xd0c\n")
	sockets, _ := parseProcCPUInfo(source)
	if len(sockets) != 1 {
		t.Fatalf("sockets = %+v", sockets)
	}
	if sockets[0].Model != nil {
		t.Fatalf("processor index was used as CPU model: %q", *sockets[0].Model)
	}
	if sockets[0].Vendor == nil || *sockets[0].Vendor != "ARM" {
		t.Fatalf("ARM implementer vendor = %v", sockets[0].Vendor)
	}
	if sockets[0].Threads == nil || *sockets[0].Threads != 2 {
		t.Fatalf("threads = %v", sockets[0].Threads)
	}
}

func TestWindowsFirmwareModeMultiString(t *testing.T) {
	source := newFixtureSource()
	source.addRegistryValue(windowsControlKey, "PEFirmwareType", registryValue{Kind: "multi", Strings: []string{"Legacy"}})
	if mode := windowsFirmwareMode(source); mode != "legacy" {
		t.Fatalf("multi-string firmware mode = %q", mode)
	}
	source.addRegistryValue(windowsControlKey, "PEFirmwareType", registryValue{Kind: "multi", Strings: []string{"2"}})
	if mode := windowsFirmwareMode(source); mode != "uefi" {
		t.Fatalf("multi-string firmware mode = %q", mode)
	}
}

package collector

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/mirivlad/MIRV/agent/internal/protocol"
)

func TestCollectorGoldenFixtures(t *testing.T) {
	linuxAMD64, _ := linuxFixtureCollector("amd64")
	linuxARM64, _ := linuxFixtureCollector("arm64")
	windowsModern, _ := windowsFixtureCollector("amd64")
	windowsLegacy, _ := windowsLegacyFixtureCollector("amd64")
	cases := []struct {
		name      string
		collector Collector
		golden    string
	}{
		{name: "linux-amd64", collector: linuxAMD64, golden: "linux-amd64.json"},
		{name: "linux-arm64", collector: linuxARM64, golden: "linux-arm64.json"},
		{name: "windows-amd64", collector: windowsModern, golden: "windows-amd64.json"},
		{name: "windows-legacy-amd64", collector: windowsLegacy, golden: "windows-legacy-amd64.json"},
	}
	for _, testCase := range cases {
		t.Run(testCase.name, func(t *testing.T) {
			snapshot, err := testCase.collector.Collect(context.Background(), "offline", "")
			if err != nil {
				t.Fatal(err)
			}
			if err := snapshot.Validate(); err != nil {
				t.Fatal(err)
			}
			compact, err := protocol.MarshalSnapshot(snapshot)
			if err != nil {
				t.Fatal(err)
			}
			pretty := &bytes.Buffer{}
			if err := json.Indent(pretty, compact, "", "  "); err != nil {
				t.Fatal(err)
			}
			pretty.WriteByte('\n')
			assertCleanSnapshotJSON(t, pretty.Bytes())

			goldenPath := filepath.Join("testdata", "golden", testCase.golden)
			if os.Getenv("UPDATE_GOLDEN") == "1" {
				if err := os.MkdirAll(filepath.Dir(goldenPath), 0o755); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(goldenPath, pretty.Bytes(), 0o644); err != nil {
					t.Fatal(err)
				}
			}
			expected, err := os.ReadFile(goldenPath)
			if err != nil {
				t.Fatalf("read golden fixture (run UPDATE_GOLDEN=1 go test ./internal/collector): %v", err)
			}
			if !bytes.Equal(pretty.Bytes(), expected) {
				t.Fatalf("collector output differs from golden fixture %s", goldenPath)
			}
			var reloaded protocol.Snapshot
			if err := json.Unmarshal(compact, &reloaded); err != nil {
				t.Fatal(err)
			}
			if err := reloaded.Validate(); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func assertCleanSnapshotJSON(t *testing.T, raw []byte) {
	t.Helper()
	lower := strings.ToLower(string(raw))
	for _, forbidden := range []string{
		"password", "passwd", "secret", "token", "credential", "license_key",
		"product_key", "command_line", "cmdline", "private_key",
		"to be filled by", "not specified", "no dimm",
	} {
		if strings.Contains(lower, forbidden) {
			t.Fatalf("snapshot contains forbidden or placeholder text %q", forbidden)
		}
	}
}

func TestCollectorPlaceholderFilteringAndBounds(t *testing.T) {
	linuxCollector, _ := linuxFixtureCollector("arm64")
	linuxCollector.MaxSoftware = 1
	snapshot, err := linuxCollector.Collect(context.Background(), "agent", testAgentID)
	if err != nil {
		t.Fatal(err)
	}
	if snapshot.Sections.System == nil || snapshot.Sections.System.Arch == nil || *snapshot.Sections.System.Arch != "arm64" {
		t.Fatalf("arm64 architecture not collected: %+v", snapshot.Sections.System)
	}
	if snapshot.Sections.Baseboard == nil || snapshot.Sections.Baseboard.AssetTag != nil {
		t.Fatalf("placeholder baseboard asset tag was not filtered: %+v", snapshot.Sections.Baseboard)
	}
	if snapshot.Sections.CPU == nil || len(snapshot.Sections.CPU.Sockets) != 1 ||
		snapshot.Sections.CPU.Sockets[0].SerialNumber == nil ||
		snapshot.Sections.CPU.Sockets[0].AssetTag != nil {
		t.Fatalf("unexpected CPU facts: %+v", snapshot.Sections.CPU)
	}
	if snapshot.Sections.Software == nil || len(snapshot.Sections.Software.Packages) != 1 ||
		snapshot.Sections.Software.Total == nil || *snapshot.Sections.Software.Total != 2 ||
		snapshot.Sections.Software.Truncated == nil || !*snapshot.Sections.Software.Truncated {
		t.Fatalf("software bounds not applied: %+v", snapshot.Sections.Software)
	}
	if snapshot.Sections.Virtualization == nil || snapshot.Sections.Virtualization.VirtualizationType == nil ||
		*snapshot.Sections.Virtualization.VirtualizationType != "physical" {
		t.Fatalf("unexpected virtualization: %+v", snapshot.Sections.Virtualization)
	}
}

func TestLinuxCollectorContainerDetection(t *testing.T) {
	linuxCollector, source := linuxFixtureCollector("amd64")
	source.markPath("/.dockerenv")
	containerID := strings.Repeat("ab", 32)
	source.addText("/proc/1/cgroup", "0::/system.slice/docker-"+containerID+".scope\n")
	snapshot, err := linuxCollector.Collect(context.Background(), "offline", "")
	if err != nil {
		t.Fatal(err)
	}
	section := snapshot.Sections.Virtualization
	if section == nil || section.VirtualizationType == nil || *section.VirtualizationType != "container" ||
		section.Hypervisor == nil || *section.Hypervisor != "docker" ||
		section.InstanceID == nil || *section.InstanceID != containerID {
		t.Fatalf("container detection failed: %+v", section)
	}
}

func TestWindowsCollectorPartialFailureKeepsSnapshotValid(t *testing.T) {
	windowsCollector, source := windowsFixtureCollector("amd64")
	source.addCommand("MIRV_WMI_gpus", "", errors.New("query unavailable"))
	snapshot, err := windowsCollector.Collect(context.Background(), "offline", "")
	if err != nil {
		t.Fatal(err)
	}
	if err := snapshot.Validate(); err != nil {
		t.Fatal(err)
	}
	if snapshot.Sections.GPUs != nil {
		t.Fatalf("failed collector section should be absent: %+v", snapshot.Sections.GPUs)
	}
	if snapshot.Sections.System == nil || snapshot.Sections.CPU == nil {
		t.Fatal("partial failure dropped healthy sections")
	}
	foundWarning := false
	for _, warning := range snapshot.Warnings {
		if warning.Collector != nil && *warning.Collector == "gpus" && warning.Code == "collector.unavailable" {
			foundWarning = true
		}
	}
	if !foundWarning {
		t.Fatalf("missing partial failure warning: %+v", snapshot.Warnings)
	}
}

func TestCollectorRejectsAgentIDWithOfflineSource(t *testing.T) {
	linuxCollector, _ := linuxFixtureCollector("amd64")
	if _, err := linuxCollector.Collect(context.Background(), "offline", testAgentID); err == nil {
		t.Fatal("offline snapshot accepted agent id")
	}
}

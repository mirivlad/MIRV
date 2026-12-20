package collector

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	"github.com/mirivlad/MIRV/agent/internal/protocol"
)

const testAgentID = "11111111-1111-4111-8111-111111111111"

func testCollector() Collector {
	return Collector{
		Version: "0.5.0", CollectorVersion: "1.0.0",
		Now:      func() time.Time { return time.Unix(100, 0).UTC() },
		Hostname: func() (string, error) { return "host-1", nil },
		SampleID: func() (string, error) { return "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa", nil },
		GOOS:     "linux", GOARCH: "arm64",
		source: newFixtureSource(),
	}
}

func TestCollectMinimalSnapshotAgentAndOffline(t *testing.T) {
	collector := testCollector()
	raw, err := collector.CollectRaw(context.Background(), "agent", testAgentID)
	if err != nil {
		t.Fatal(err)
	}
	var snapshot protocol.Snapshot
	if err := json.Unmarshal(raw, &snapshot); err != nil {
		t.Fatal(err)
	}
	if err := snapshot.Validate(); err != nil {
		t.Fatal(err)
	}
	if snapshot.AgentID == nil || *snapshot.AgentID != testAgentID || snapshot.Host.Hostname != "host-1" {
		t.Fatalf("unexpected snapshot: %+v", snapshot)
	}
	if snapshot.Sections.System == nil || snapshot.Sections.System.Arch == nil || *snapshot.Sections.System.Arch != "arm64" {
		t.Fatalf("system arch missing: %+v", snapshot.Sections)
	}
	if snapshot.Sections.OS == nil || snapshot.Sections.OS.Name == nil || *snapshot.Sections.OS.Name != "linux" {
		t.Fatalf("os section missing: %+v", snapshot.Sections)
	}
	offline, err := collector.Collect(context.Background(), "offline", "")
	if err != nil {
		t.Fatal(err)
	}
	if offline.Validate() != nil || offline.AgentID != nil || offline.Source != "offline" {
		t.Fatalf("unexpected offline snapshot: %+v", offline)
	}
	if _, err := collector.Collect(context.Background(), "agent", ""); err == nil {
		t.Fatal("agent snapshot without agent id accepted")
	}
	if _, err := collector.Collect(context.Background(), "offline", testAgentID); err == nil {
		t.Fatal("offline snapshot with agent id accepted")
	}
}

func TestCollectRejectsCancelledContextAndMissingVersion(t *testing.T) {
	collector := testCollector()
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := collector.Collect(ctx, "offline", ""); err == nil {
		t.Fatal("cancelled context accepted")
	}
	collector.Version = ""
	if _, err := collector.Collect(context.Background(), "offline", ""); err == nil {
		t.Fatal("missing version accepted")
	}
}

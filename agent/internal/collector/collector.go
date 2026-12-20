// Package collector produces the minimal stage-3 snapshot v1 envelope. Full
// hardware/software collectors belong to the next agent stage; this package
// intentionally collects only local host identity and contains no monitoring,
// metrics, website-probe or process-management features.
package collector

import (
	"context"
	"errors"
	"os"
	"runtime"
	"strings"
	"time"

	"github.com/mirivlad/MIRV/agent/internal/protocol"
)

// Collector builds bounded snapshot envelopes. Dependencies are explicit for
// deterministic offline tests.
type Collector struct {
	Version          string
	CollectorVersion string
	Now              func() time.Time
	Hostname         func() (string, error)
	SampleID         func() (string, error)
	GOOS             string
	GOARCH           string
}

// New returns a collector using the running host and build version.
func New(version, collectorVersion string) Collector {
	return Collector{
		Version:          version,
		CollectorVersion: collectorVersion,
		Now:              time.Now,
		Hostname:         os.Hostname,
		SampleID:         protocol.NewSampleID,
		GOOS:             runtime.GOOS,
		GOARCH:           runtime.GOARCH,
	}
}

// Collect returns a schema-valid minimal snapshot for source "agent" (with a
// valid agentID) or "offline" (agentID must be empty).
func (collector Collector) Collect(ctx context.Context, source, agentID string) (protocol.Snapshot, error) {
	if err := ctx.Err(); err != nil {
		return protocol.Snapshot{}, err
	}
	if source == "offline" && agentID != "" {
		return protocol.Snapshot{}, protocol.ErrInvalidSnapshot
	}
	if collector.Version == "" || collector.CollectorVersion == "" {
		return protocol.Snapshot{}, errors.New("collector version is required")
	}
	hostnameFunction := collector.Hostname
	if hostnameFunction == nil {
		hostnameFunction = os.Hostname
	}
	hostname, err := hostnameFunction()
	if err != nil {
		return protocol.Snapshot{}, err
	}
	hostname = strings.TrimSpace(hostname)
	if hostname == "" {
		return protocol.Snapshot{}, errors.New("hostname is empty")
	}
	now := time.Now
	if collector.Now != nil {
		now = collector.Now
	}
	sampleFunction := collector.SampleID
	if sampleFunction == nil {
		sampleFunction = protocol.NewSampleID
	}
	sampleID, err := sampleFunction()
	if err != nil {
		return protocol.Snapshot{}, err
	}
	osName := collector.GOOS
	if osName == "" {
		osName = runtime.GOOS
	}
	arch := collector.GOARCH
	if arch == "" {
		arch = runtime.GOARCH
	}
	snapshot, err := protocol.NewMinimalSnapshot(
		source, agentID, hostname, collector.Version, collector.CollectorVersion,
		osName, now().UTC(), sampleID,
	)
	if err != nil {
		return protocol.Snapshot{}, err
	}
	if snapshot.Sections.System != nil {
		snapshot.Sections.System.Arch = stringPointer(arch)
	}
	if snapshot.Sections.OS != nil {
		snapshot.Sections.OS.Arch = stringPointer(arch)
	}
	if err := snapshot.Validate(); err != nil {
		return protocol.Snapshot{}, err
	}
	return snapshot, nil
}

// CollectRaw returns compact canonical snapshot JSON.
func (collector Collector) CollectRaw(ctx context.Context, source, agentID string) ([]byte, error) {
	snapshot, err := collector.Collect(ctx, source, agentID)
	if err != nil {
		return nil, err
	}
	return protocol.MarshalSnapshot(snapshot)
}

func stringPointer(value string) *string { return &value }

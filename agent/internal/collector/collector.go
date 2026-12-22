// Package collector builds bounded, redacted MIRV snapshot v1 envelopes for
// Linux and Windows hosts. It reads only allowlisted local inventory metadata
// and never collects documents, history, passwords, license keys, process
// command lines or arbitrary files.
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

const (
	defaultCollectTimeout = 30 * time.Second
	defaultCommandTimeout = 8 * time.Second
	defaultMaxSoftware    = 5000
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
	Timeout          time.Duration
	CommandTimeout   time.Duration
	MaxSoftware      int

	source     platformSource
	worker     *workerRuntime
	workerPath string
	workerEnv  []string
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
		Timeout:          defaultCollectTimeout,
		CommandTimeout:   defaultCommandTimeout,
		MaxSoftware:      defaultMaxSoftware,
		worker:           &workerRuntime{},
	}
}

// Collect collects all schema v1 sections and returns a validated snapshot.
// Production collection is isolated in a short-lived collect-worker child
// process so the parent can enforce a real deadline and clean up blocked
// syscalls without relying on goroutine cancellation.
func (collector Collector) Collect(ctx context.Context, source, agentID string) (protocol.Snapshot, error) {
	if err := ctx.Err(); err != nil {
		return protocol.Snapshot{}, err
	}
	if source == "offline" && agentID != "" {
		return protocol.Snapshot{}, protocol.ErrInvalidSnapshot
	}
	if source != "offline" && source != "agent" {
		return protocol.Snapshot{}, protocol.ErrInvalidSnapshot
	}
	if source == "agent" && !protocol.IsUUID(agentID) {
		return protocol.Snapshot{}, protocol.ErrInvalidSnapshot
	}
	if collector.Version == "" || collector.CollectorVersion == "" {
		return protocol.Snapshot{}, errors.New("collector version is required")
	}
	if collector.source == nil {
		return collector.collectViaWorker(ctx, source, agentID)
	}
	timeout := collector.Timeout
	if timeout <= 0 {
		timeout = defaultCollectTimeout
	}
	collectCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	return collector.collectDirect(collectCtx, collector.source, source, agentID)
}

func (collector Collector) collectDirect(ctx context.Context, collectorSource platformSource, source, agentID string) (protocol.Snapshot, error) {
	if fatal := collectionFatal(ctx); fatal != nil {
		return protocol.Snapshot{}, fatal
	}
	if err := ctx.Err(); err != nil {
		return protocol.Snapshot{}, err
	}
	if source == "offline" && agentID != "" {
		return protocol.Snapshot{}, protocol.ErrInvalidSnapshot
	}
	if source != "offline" && source != "agent" {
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
	nowUTC := now().UTC()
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
	snapshot := protocol.Snapshot{
		SchemaVersion:    protocol.SchemaVersion,
		SampleID:         strings.ToLower(sampleID),
		Source:           source,
		CollectedAt:      nowUTC.Format(time.RFC3339),
		AgentVersion:     collector.Version,
		CollectorVersion: collector.CollectorVersion,
		Host:             protocol.Host{Hostname: hostname},
		Warnings:         []protocol.Diagnostic{},
		Errors:           []protocol.Diagnostic{},
	}
	if source == "agent" {
		if !protocol.IsUUID(agentID) {
			return protocol.Snapshot{}, protocol.ErrInvalidSnapshot
		}
		copyID := agentID
		snapshot.AgentID = &copyID
	}
	if collectorSource == nil {
		collectorSource = newNativeSource()
	}
	contextualSource := &contextSource{ctx: ctx, source: collectorSource}
	diags := newDiagnostics(nowUTC)
	switch osName {
	case "windows":
		collector.collectWindows(ctx, contextualSource, nowUTC, hostname, arch, &snapshot, diags)
	case "linux":
		collector.collectLinux(ctx, contextualSource, nowUTC, hostname, arch, &snapshot, diags)
	default:
		collector.collectMinimalFallback(osName, arch, &snapshot, diags)
	}
	if fatal := collectionFatal(ctx); fatal != nil {
		return protocol.Snapshot{}, fatal
	}
	if err := ctx.Err(); err != nil {
		return protocol.Snapshot{}, err
	}
	snapshot.Warnings = diags.warnings
	snapshot.Errors = diags.errors
	if err := snapshot.Validate(); err != nil {
		return protocol.Snapshot{}, err
	}
	return snapshot, nil
}

func (collector Collector) collectMinimalFallback(osName, arch string, snapshot *protocol.Snapshot, diags *diagnostics) {
	snapshot.Sections.System = &protocol.SystemSection{
		Hostname:     stringPtr(snapshot.Host.Hostname),
		Arch:         cleanShort(arch),
		FirmwareMode: stringPtr("unknown"),
	}
	snapshot.Sections.OS = &protocol.OSSection{
		Name: cleanShort(osName),
		Arch: cleanShort(arch),
	}
	diags.warning("host", "collector.unsupported", "host platform collectors are unavailable; only runtime identity was collected")
}

// CollectRaw returns compact canonical snapshot JSON.
func (collector Collector) CollectRaw(ctx context.Context, source, agentID string) ([]byte, error) {
	snapshot, err := collector.Collect(ctx, source, agentID)
	if err != nil {
		return nil, err
	}
	return protocol.MarshalSnapshot(snapshot)
}

func (collector Collector) commandTimeout() time.Duration {
	if collector.CommandTimeout > 0 {
		return collector.CommandTimeout
	}
	return defaultCommandTimeout
}

func (collector Collector) maxSoftware() int {
	if collector.MaxSoftware > 0 {
		return collector.MaxSoftware
	}
	if collector.MaxSoftware < 0 {
		return defaultMaxSoftware
	}
	return defaultMaxSoftware
}

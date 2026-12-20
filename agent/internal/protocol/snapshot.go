package protocol

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"
	"unicode/utf8"
)

const (
	MaxSnapshotBytes = 4 << 20
	MaxCollectorName = 64
)

var forbiddenSnapshotKey = regexp.MustCompile(`(?i)(password|passwd|secret|token|credential|license|product_?key|command_?line|cmdline|private_?key)`)
var sensitiveSnapshotValue = regexp.MustCompile(`(?i)(token|credential|authorization|password|passwd|secret|license|private_?key)(?:\s*(?:=|:)\s*|\s+)[^\s,;]+`)

// Snapshot is the version 1 inventory envelope. Stage 4 extends Sections with
// the full collector set; stage 3 emits a valid minimal scaffold envelope.
type Snapshot struct {
	SchemaVersion    int          `json:"schema_version"`
	SampleID         string       `json:"sample_id"`
	Source           string       `json:"source"`
	AgentID          *string      `json:"agent_id"`
	CollectedAt      string       `json:"collected_at"`
	AgentVersion     string       `json:"agent_version"`
	CollectorVersion string       `json:"collector_version"`
	Host             Host         `json:"host"`
	Sections         Sections     `json:"sections"`
	Warnings         []Diagnostic `json:"warnings"`
	Errors           []Diagnostic `json:"errors"`
}

// Host is the top-level host identity section.
type Host struct {
	Hostname string  `json:"hostname"`
	Domain   *string `json:"domain,omitempty"`
	FQDN     *string `json:"fqdn,omitempty"`
	Timezone *string `json:"timezone,omitempty"`
}

// Sections contains snapshot collector sections. Unknown sections are omitted.
type Sections struct {
	System *SystemSection `json:"system,omitempty"`
	OS     *OSSection     `json:"os,omitempty"`
}

// SystemSection is the minimal system facts scaffold.
type SystemSection struct {
	Hostname     *string `json:"hostname,omitempty"`
	Arch         *string `json:"arch,omitempty"`
	FirmwareMode *string `json:"firmware_mode,omitempty"`
	BootTime     *string `json:"boot_time,omitempty"`
}

// OSSection is the minimal operating system facts scaffold.
type OSSection struct {
	Name    *string `json:"name,omitempty"`
	Version *string `json:"version,omitempty"`
	Arch    *string `json:"arch,omitempty"`
}

// Diagnostic is a bounded snapshot warning/error entry.
type Diagnostic struct {
	Code       string  `json:"code"`
	Message    string  `json:"message"`
	Collector  *string `json:"collector,omitempty"`
	OccurredAt *string `json:"occurred_at,omitempty"`
}

// NewMinimalSnapshot builds a schema-valid scaffold snapshot from runtime
// identity only. Full host collectors belong to stage 4.
func NewMinimalSnapshot(source, agentID, hostname, agentVersion, collectorVersion, osName string, now time.Time, sampleID string) (Snapshot, error) {
	if sampleID == "" {
		var err error
		sampleID, err = NewSampleID()
		if err != nil {
			return Snapshot{}, err
		}
	}
	systemHost := hostname
	if hostname == "" {
		return Snapshot{}, ErrInvalidSnapshot
	}
	snapshot := Snapshot{
		SchemaVersion:    SchemaVersion,
		SampleID:         strings.ToLower(sampleID),
		Source:           source,
		CollectedAt:      now.UTC().Format(time.RFC3339),
		AgentVersion:     agentVersion,
		CollectorVersion: collectorVersion,
		Host:             Host{Hostname: hostname},
		Sections: Sections{
			System: &SystemSection{
				Hostname:     &systemHost,
				FirmwareMode: stringPointer("unknown"),
			},
			OS: &OSSection{
				Name: stringPointer(osName),
			},
		},
		Warnings: []Diagnostic{},
		Errors:   []Diagnostic{},
	}
	if source == "agent" {
		if !IsUUID(agentID) {
			return Snapshot{}, ErrInvalidSnapshot
		}
		copyID := agentID
		snapshot.AgentID = &copyID
	} else if source != "offline" {
		return Snapshot{}, ErrInvalidSnapshot
	}
	if err := snapshot.Validate(); err != nil {
		return Snapshot{}, err
	}
	return snapshot, nil
}

func stringPointer(value string) *string { return &value }

// Validate enforces the envelope contract used by the server schema.
func (snapshot Snapshot) Validate() error {
	if snapshot.SchemaVersion != SchemaVersion {
		return ErrInvalidSnapshot
	}
	if !IsUUID(snapshot.SampleID) {
		return ErrInvalidSampleID
	}
	if snapshot.Source != "agent" && snapshot.Source != "offline" {
		return ErrInvalidSnapshot
	}
	if snapshot.Source == "agent" {
		if snapshot.AgentID == nil || !IsUUID(*snapshot.AgentID) {
			return ErrInvalidSnapshot
		}
	} else if snapshot.AgentID != nil {
		return ErrInvalidSnapshot
	}
	if _, err := time.Parse(time.RFC3339Nano, snapshot.CollectedAt); err != nil || !strings.HasSuffix(snapshot.CollectedAt, "Z") {
		return ErrInvalidSnapshot
	}
	if !validText(snapshot.AgentVersion, 64) || !validText(snapshot.CollectorVersion, 64) {
		return ErrInvalidSnapshot
	}
	if !validText(snapshot.Host.Hostname, 255) {
		return ErrInvalidSnapshot
	}
	if err := validateSectionStrings(snapshot); err != nil {
		return err
	}
	if snapshot.Warnings == nil || snapshot.Errors == nil || len(snapshot.Warnings) > 100 || len(snapshot.Errors) > 100 {
		return ErrInvalidSnapshot
	}
	for _, item := range append(append([]Diagnostic{}, snapshot.Warnings...), snapshot.Errors...) {
		if !diagnosticCodeRe.MatchString(item.Code) || item.Message == "" || len(item.Message) > 1024 ||
			!utf8.ValidString(item.Message) {
			return ErrInvalidSnapshot
		}
		if item.Collector != nil && len(*item.Collector) > MaxCollectorName {
			return ErrInvalidSnapshot
		}
		if item.OccurredAt != nil {
			if !strings.HasSuffix(*item.OccurredAt, "Z") {
				return ErrInvalidSnapshot
			}
			if _, err := time.Parse(time.RFC3339Nano, *item.OccurredAt); err != nil {
				return ErrInvalidSnapshot
			}
		}
	}
	encoded, err := json.Marshal(snapshot)
	if err != nil || len(encoded) > MaxSnapshotBytes {
		return ErrInvalidSnapshot
	}
	return nil
}

func validateSectionStrings(snapshot Snapshot) error {
	check := func(value *string, maximum int) bool {
		if value == nil {
			return true
		}
		return utf8.ValidString(*value) && len(*value) <= maximum && !strings.ContainsRune(*value, 0)
	}
	if snapshot.Sections.System != nil {
		system := snapshot.Sections.System
		if !check(system.Hostname, 255) || !check(system.Arch, 255) || !check(system.FirmwareMode, 32) || !check(system.BootTime, 64) {
			return ErrInvalidSnapshot
		}
		if system.FirmwareMode != nil {
			switch *system.FirmwareMode {
			case "uefi", "legacy", "unknown":
			default:
				return ErrInvalidSnapshot
			}
		}
	}
	if snapshot.Sections.OS != nil {
		osSection := snapshot.Sections.OS
		if !check(osSection.Name, 255) || !check(osSection.Version, 255) || !check(osSection.Arch, 255) {
			return ErrInvalidSnapshot
		}
	}
	return nil
}

// Metadata is the stable queue identity subset.
type Metadata struct {
	SampleID    string
	Source      string
	AgentID     *string
	CollectedAt string
}

// ParseSnapshotMetadata validates only the queue identity fields.
func ParseSnapshotMetadata(raw []byte) (Metadata, error) {
	if len(raw) == 0 || len(raw) > MaxSnapshotBytes {
		return Metadata{}, ErrInvalidSnapshot
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(raw, &fields); err != nil || fields == nil {
		return Metadata{}, ErrInvalidSnapshot
	}
	var metadata Metadata
	if err := json.Unmarshal(fields["sample_id"], &metadata.SampleID); err != nil || !IsUUID(metadata.SampleID) {
		return Metadata{}, ErrInvalidSampleID
	}
	if err := json.Unmarshal(fields["source"], &metadata.Source); err != nil ||
		(metadata.Source != "agent" && metadata.Source != "offline") {
		return Metadata{}, ErrInvalidSnapshot
	}
	if err := json.Unmarshal(fields["collected_at"], &metadata.CollectedAt); err != nil ||
		!strings.HasSuffix(metadata.CollectedAt, "Z") {
		return Metadata{}, ErrInvalidSnapshot
	}
	if _, err := time.Parse(time.RFC3339Nano, metadata.CollectedAt); err != nil {
		return Metadata{}, ErrInvalidSnapshot
	}
	if value, ok := fields["agent_id"]; ok && string(bytes.TrimSpace(value)) != "null" {
		var agentID string
		if err := json.Unmarshal(value, &agentID); err != nil || !IsUUID(agentID) {
			return Metadata{}, ErrInvalidSnapshot
		}
		metadata.AgentID = &agentID
	}
	if metadata.Source == "agent" && metadata.AgentID == nil {
		return Metadata{}, ErrInvalidSnapshot
	}
	return metadata, nil
}

// MarshalSnapshot encodes a snapshot as compact canonical JSON.
func MarshalSnapshot(snapshot Snapshot) ([]byte, error) {
	if err := snapshot.Validate(); err != nil {
		return nil, err
	}
	var buffer bytes.Buffer
	encoder := json.NewEncoder(&buffer)
	encoder.SetEscapeHTML(false)
	if err := encoder.Encode(snapshot); err != nil {
		return nil, fmt.Errorf("encode snapshot: %w", err)
	}
	return bytes.TrimSuffix(buffer.Bytes(), []byte("\n")), nil
}

// RedactSnapshot removes credential-shaped keys and values before a snapshot
// is retained in local quarantine diagnostics.
func RedactSnapshot(raw []byte) ([]byte, error) {
	var value any
	if err := json.Unmarshal(raw, &value); err != nil {
		return nil, errors.New("decode snapshot for redaction")
	}
	redacted := redactValue(value)
	encoded, err := json.Marshal(redacted)
	if err != nil {
		return nil, err
	}
	return encoded, nil
}

func redactValue(value any) any {
	switch typed := value.(type) {
	case map[string]any:
		out := make(map[string]any, len(typed))
		for key, item := range typed {
			if forbiddenSnapshotKey.MatchString(key) {
				out[key] = "[redacted]"
				continue
			}
			out[key] = redactValue(item)
		}
		return out
	case []any:
		for index := range typed {
			typed[index] = redactValue(typed[index])
		}
		return typed
	case string:
		return redactCredentialStrings(typed)
	default:
		return value
	}
}

func redactCredentialStrings(value string) string {
	return sensitiveSnapshotValue.ReplaceAllString(redactTokenValues(value), "$1=[redacted]")
}

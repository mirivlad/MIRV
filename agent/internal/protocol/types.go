// Package protocol defines the MIRV Agent HTTP wire contracts and the
// versioned snapshot envelope. It contains no MirvMon monitoring, metrics or
// website-probe types.
package protocol

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"
	"unicode/utf8"
)

const (
	SchemaVersion  = 1
	SnapshotV1     = "snapshot_v1"
	OfflineCollect = "offline_collect"
	SelfUpdateV1   = "self_update_v1"
)

var (
	ErrInvalidSampleID     = errors.New("invalid sample id")
	ErrInvalidSnapshot     = errors.New("invalid snapshot")
	ErrInvalidSchedule     = errors.New("invalid schedule")
	ErrInvalidCommand      = errors.New("invalid command")
	ErrInvalidUpdate       = errors.New("invalid update manifest")
	ErrInvalidEnroll       = errors.New("invalid enrollment data")
	ErrInvalidRemoteConfig = errors.New("invalid remote configuration")
)

var (
	uuidPattern       = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`)
	capabilityPattern = regexp.MustCompile(`^[a-z][a-z0-9_]{0,63}$`)
	artifactPattern   = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,63}$`)
	checksumPattern   = regexp.MustCompile(`^[a-f0-9]{64}$`)
	timeOfDayPattern  = regexp.MustCompile(`^([01][0-9]|2[0-3]):[0-5][0-9]$`)
	noncePattern      = regexp.MustCompile(`^[A-Za-z0-9_-]{16,256}$`)
	registrationKeyRe = regexp.MustCompile(`^mirvk_[A-Za-z0-9_-]{43}$`)
	agentCredentialRe = regexp.MustCompile(`^mirva_[A-Za-z0-9_-]{43}$`)
	diagnosticCodeRe  = regexp.MustCompile(`^[a-z0-9_.-]{1,64}$`)
	errorCodeRe       = regexp.MustCompile(`^[a-z0-9_.-]{1,64}$`)
)

// IsUUID reports whether value is a lowercase UUID version 4 string.
func IsUUID(value string) bool { return uuidPattern.MatchString(value) }

// NewSampleID returns a cryptographically random lowercase UUID version 4.
func NewSampleID() (string, error) {
	var raw [16]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", fmt.Errorf("read random UUID bytes: %w", err)
	}
	raw[6] = (raw[6] & 0x0f) | 0x40
	raw[8] = (raw[8] & 0x3f) | 0x80
	encoded := hex.EncodeToString(raw[:])
	return encoded[0:8] + "-" + encoded[8:12] + "-" + encoded[12:16] + "-" + encoded[16:20] + "-" + encoded[20:32], nil
}

// ValidRegistrationKey reports whether value has the server mirvk_ secret form.
func ValidRegistrationKey(value string) bool {
	if !registrationKeyRe.MatchString(value) {
		return false
	}
	return validRawURLBase32Bytes(strings.TrimPrefix(value, "mirvk_"), 32)
}

// ValidAgentCredential reports whether value has the server mirva_ secret form.
func ValidAgentCredential(value string) bool {
	if !agentCredentialRe.MatchString(value) {
		return false
	}
	return validRawURLBase32Bytes(strings.TrimPrefix(value, "mirva_"), 32)
}

func validRawURLBase32Bytes(encoded string, size int) bool {
	// RawURLEncoding of 32 bytes is always 43 characters and decodes back
	// canonically. Avoid accepting non-canonical trailing bits.
	if len(encoded) != 43 {
		return false
	}
	decoded, err := decodeRawURL(encoded)
	if err != nil || len(decoded) != size {
		return false
	}
	return encodeRawURL(decoded) == encoded
}

func decodeRawURL(value string) ([]byte, error) {
	const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
	out := make([]byte, 0, len(value)*3/4)
	var buffer uint32
	var bits int
	for _, character := range value {
		index := strings.IndexRune(alphabet, character)
		if index < 0 {
			return nil, errors.New("invalid base64url character")
		}
		buffer = (buffer << 6) | uint32(index)
		bits += 6
		if bits >= 8 {
			bits -= 8
			out = append(out, byte(buffer>>bits))
			buffer &= (1 << bits) - 1
		}
	}
	if bits > 0 && buffer != 0 {
		return nil, errors.New("non-canonical base64url")
	}
	return out, nil
}

func encodeRawURL(raw []byte) string {
	const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
	var builder strings.Builder
	var buffer uint32
	var bits int
	for _, value := range raw {
		buffer = (buffer << 8) | uint32(value)
		bits += 8
		for bits >= 6 {
			bits -= 6
			builder.WriteByte(alphabet[(buffer>>bits)&0x3f])
			buffer &= (1 << bits) - 1
		}
	}
	if bits > 0 {
		builder.WriteByte(alphabet[(buffer<<(6-bits))&0x3f])
	}
	return builder.String()
}

// Schedule is the cached effective schedule returned by the server.
type Schedule struct {
	ID              string  `json:"id,omitempty"`
	ScopeType       string  `json:"scope_type"`
	ScopeID         *string `json:"scope_id"`
	Kind            string  `json:"kind"`
	IntervalSeconds *int    `json:"interval_seconds"`
	TimeOfDay       *string `json:"time_of_day"`
	Cron            *string `json:"cron"`
	Timezone        string  `json:"timezone"`
	JitterSeconds   int     `json:"jitter_seconds"`
	Enabled         bool    `json:"enabled"`
}

// Validate enforces the fixed schedule shape.
func (schedule Schedule) Validate() error {
	switch schedule.ScopeType {
	case "global", "org", "group", "agent":
	default:
		return ErrInvalidSchedule
	}
	if schedule.ScopeType == "global" && schedule.ScopeID != nil {
		return ErrInvalidSchedule
	}
	if schedule.ScopeID != nil && !IsUUID(*schedule.ScopeID) {
		return ErrInvalidSchedule
	}
	switch schedule.Kind {
	case "interval":
		if schedule.IntervalSeconds == nil || *schedule.IntervalSeconds < 1 || *schedule.IntervalSeconds > 31536000 {
			return ErrInvalidSchedule
		}
	case "time":
		if schedule.TimeOfDay == nil || !timeOfDayPattern.MatchString(*schedule.TimeOfDay) {
			return ErrInvalidSchedule
		}
	case "cron":
		if schedule.Cron == nil {
			return ErrInvalidSchedule
		}
		fields := strings.Fields(*schedule.Cron)
		if len(fields) != 5 || len(*schedule.Cron) > 128 {
			return ErrInvalidSchedule
		}
	default:
		return ErrInvalidSchedule
	}
	if schedule.Timezone == "" || len(schedule.Timezone) > 64 || strings.ContainsAny(schedule.Timezone, "\x00\r\n\t") {
		return ErrInvalidSchedule
	}
	if schedule.JitterSeconds < 0 || schedule.JitterSeconds > 3600 {
		return ErrInvalidSchedule
	}
	return nil
}

// Command is one fixed server command delivered through config polling.
type Command struct {
	CommandID      string          `json:"command_id"`
	Kind           string          `json:"kind"`
	Reason         string          `json:"reason"`
	LeaseToken     string          `json:"lease_token"`
	LeaseExpiresAt *string         `json:"lease_expires_at"`
	ExpiresAt      *string         `json:"expires_at"`
	Payload        json.RawMessage `json:"payload"`
}

// Validate enforces the fixed command set and bounded lease fields.
func (command Command) Validate() error {
	if !IsUUID(command.CommandID) {
		return ErrInvalidCommand
	}
	switch command.Kind {
	case "inventory":
		if command.Reason != "enroll" && command.Reason != "schedule" && command.Reason != "manual" && command.Reason != "bulk" {
			return ErrInvalidCommand
		}
	case "config", "diagnostics", "update":
		if command.Reason != "enroll" && command.Reason != "schedule" && command.Reason != "manual" && command.Reason != "bulk" {
			return ErrInvalidCommand
		}
	default:
		return ErrInvalidCommand
	}
	if len(command.LeaseToken) < 1 || len(command.LeaseToken) > 256 || strings.ContainsRune(command.LeaseToken, 0) {
		return ErrInvalidCommand
	}
	for _, value := range []*string{command.LeaseExpiresAt, command.ExpiresAt} {
		if value != nil {
			if _, err := time.Parse(time.RFC3339Nano, *value); err != nil {
				return ErrInvalidCommand
			}
		}
	}
	payload := bytes.TrimSpace(command.Payload)
	if len(payload) == 0 || string(payload) == "null" || payload[0] != '{' {
		return ErrInvalidCommand
	}
	if len(payload) > 65536 {
		return ErrInvalidCommand
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(payload, &fields); err != nil || fields == nil {
		return ErrInvalidCommand
	}
	switch command.Kind {
	case "inventory", "config":
		if len(fields) != 0 {
			return ErrInvalidCommand
		}
	case "diagnostics":
		for key := range fields {
			if key != "checks" {
				return ErrInvalidCommand
			}
		}
		if raw, ok := fields["checks"]; ok {
			var checks []string
			if err := json.Unmarshal(raw, &checks); err != nil || len(checks) < 1 || len(checks) > 5 {
				return ErrInvalidCommand
			}
			seen := make(map[string]struct{}, len(checks))
			for _, check := range checks {
				switch check {
				case "version", "config_hash", "server_reachable", "queue_size", "last_errors":
				default:
					return ErrInvalidCommand
				}
				if _, exists := seen[check]; exists {
					return ErrInvalidCommand
				}
				seen[check] = struct{}{}
			}
		}
	case "update":
		allowed := map[string]struct{}{
			"version": {}, "artifact": {}, "os": {}, "arch": {}, "sha256": {},
			"size": {}, "min_version": {}, "key_id": {}, "signature": {},
		}
		for key := range fields {
			if _, ok := allowed[key]; !ok {
				return ErrInvalidCommand
			}
		}
		var manifest UpdateManifest
		if err := json.Unmarshal(payload, &manifest); err != nil || manifest.Validate() != nil {
			return ErrInvalidCommand
		}
	}
	return nil
}

// Limits is the server-directed agent limit block from config responses.
type Limits struct {
	PollSeconds   int `json:"poll_seconds"`
	SnapshotBytes int `json:"snapshot_bytes"`
	QueueBytes    int `json:"queue_bytes"`
	ResultBytes   int `json:"result_bytes"`
}

// Validate enforces bounded server limits.
func (limits Limits) Validate() error {
	if limits.PollSeconds < 1 || limits.PollSeconds > 3600 ||
		limits.SnapshotBytes < 1024 || limits.SnapshotBytes > 16<<20 ||
		limits.QueueBytes < 1024 || limits.QueueBytes > 1<<30 ||
		limits.ResultBytes < 256 || limits.ResultBytes > 1<<20 {
		return ErrInvalidRemoteConfig
	}
	return nil
}

// EnrollLimits is the enrollment response limit block.
type EnrollLimits struct {
	PollSeconds        int `json:"poll_seconds"`
	SnapshotBytes      int `json:"snapshot_bytes"`
	CommandResultBytes int `json:"command_result_bytes"`
}

// Validate enforces bounded enrollment limits.
func (limits EnrollLimits) Validate() error {
	if limits.PollSeconds < 1 || limits.PollSeconds > 3600 ||
		limits.SnapshotBytes < 1024 || limits.SnapshotBytes > 16<<20 ||
		limits.CommandResultBytes < 256 || limits.CommandResultBytes > 1<<20 {
		return ErrInvalidEnroll
	}
	return nil
}

// UpdateManifest is the only executable instruction accepted from the server.
type UpdateManifest struct {
	Version    string `json:"version"`
	Artifact   string `json:"artifact"`
	OS         string `json:"os"`
	Arch       string `json:"arch"`
	SHA256     string `json:"sha256"`
	Size       int64  `json:"size"`
	MinVersion string `json:"min_version"`
	KeyID      string `json:"key_id"`
	Signature  string `json:"signature"`
}

// Validate mirrors the server-side fixed update payload validation.
func (manifest UpdateManifest) Validate() error {
	if !validText(manifest.Version, 64) || !validText(manifest.Artifact, 255) ||
		!validText(manifest.OS, 64) || !validText(manifest.Arch, 64) ||
		!validText(manifest.MinVersion, 64) || !validText(manifest.KeyID, 128) ||
		!validText(manifest.Signature, 1024) ||
		!checksumPattern.MatchString(manifest.SHA256) ||
		manifest.Size < 1 || manifest.Size > 128*1024*1024 {
		return ErrInvalidUpdate
	}
	if !artifactPattern.MatchString(manifest.Artifact) {
		return ErrInvalidUpdate
	}
	return nil
}

func validText(value string, maximum int) bool {
	return value != "" && len(value) <= maximum && utf8.ValidString(value) && !strings.ContainsRune(value, 0)
}

// RemoteConfig is the strict GET /api/v1/mirv-agent/config response.
type RemoteConfig struct {
	ConfigRevision int             `json:"config_revision"`
	ServerTime     string          `json:"server_time"`
	Schedule       *Schedule       `json:"schedule"`
	Commands       []Command       `json:"commands"`
	Update         *UpdateManifest `json:"update"`
	Limits         Limits          `json:"limits"`
}

// Validate checks the entire config response before it is applied locally.
func (remote RemoteConfig) Validate() error {
	if remote.ConfigRevision < 1 || remote.ConfigRevision > 2147483647 {
		return ErrInvalidRemoteConfig
	}
	if _, err := time.Parse(time.RFC3339Nano, remote.ServerTime); err != nil {
		return ErrInvalidRemoteConfig
	}
	if remote.Schedule != nil {
		if err := remote.Schedule.Validate(); err != nil {
			return ErrInvalidRemoteConfig
		}
	}
	if len(remote.Commands) > 20 {
		return ErrInvalidRemoteConfig
	}
	for _, command := range remote.Commands {
		if err := command.Validate(); err != nil {
			return ErrInvalidRemoteConfig
		}
	}
	if remote.Update != nil {
		if err := remote.Update.Validate(); err != nil {
			return ErrInvalidRemoteConfig
		}
	}
	return remote.Limits.Validate()
}

// EnrollBinding is the optional organization/directory binding.
type EnrollBinding struct {
	OrgID        *string `json:"org_id"`
	DepartmentID *string `json:"department_id"`
	LocationID   *string `json:"location_id"`
}

// EnrollRequest is the strict POST /api/v1/mirv-agent/enroll request.
type EnrollRequest struct {
	SchemaVersion   int           `json:"schema_version"`
	RegistrationKey string        `json:"registration_key"`
	Binding         EnrollBinding `json:"binding"`
	Hostname        string        `json:"hostname"`
	OS              string        `json:"os"`
	Arch            string        `json:"arch"`
	AgentVersion    string        `json:"agent_version"`
	Capabilities    []string      `json:"capabilities"`
	Nonce           string        `json:"nonce"`
}

// Validate checks enrollment request fields before sending.
func (request EnrollRequest) Validate() error {
	if request.SchemaVersion != SchemaVersion || !ValidRegistrationKey(request.RegistrationKey) {
		return ErrInvalidEnroll
	}
	if !validText(request.Hostname, 255) || strings.ContainsAny(request.Hostname, "\x00\r\n\t") ||
		!validText(request.OS, 128) || strings.ContainsAny(request.OS, "\x00\r\n\t") ||
		!validText(request.Arch, 64) || !validText(request.AgentVersion, 64) ||
		!noncePattern.MatchString(request.Nonce) || len(request.Capabilities) == 0 || len(request.Capabilities) > 32 {
		return ErrInvalidEnroll
	}
	for _, value := range []*string{request.Binding.OrgID, request.Binding.DepartmentID, request.Binding.LocationID} {
		if value != nil && !IsUUID(*value) {
			return ErrInvalidEnroll
		}
	}
	for _, capability := range request.Capabilities {
		if !capabilityPattern.MatchString(capability) {
			return ErrInvalidEnroll
		}
	}
	return nil
}

// EnrollResponse is the strict POST /api/v1/mirv-agent/enroll 201 response.
type EnrollResponse struct {
	AgentID        string       `json:"agent_id"`
	OrgID          string       `json:"org_id"`
	Credential     string       `json:"credential"`
	CredentialID   string       `json:"credential_id"`
	ConfigRevision int          `json:"config_revision"`
	ServerTime     string       `json:"server_time"`
	Schedule       *Schedule    `json:"schedule"`
	Limits         EnrollLimits `json:"limits"`
	Capabilities   []string     `json:"capabilities"`
}

// Validate checks the enrollment response before writing credentials.
func (response EnrollResponse) Validate() error {
	if !IsUUID(response.AgentID) || !IsUUID(response.OrgID) || !IsUUID(response.CredentialID) ||
		!ValidAgentCredential(response.Credential) ||
		response.ConfigRevision < 1 || response.ConfigRevision > 2147483647 {
		return ErrInvalidEnroll
	}
	if _, err := time.Parse(time.RFC3339Nano, response.ServerTime); err != nil {
		return ErrInvalidEnroll
	}
	if response.Schedule != nil {
		if err := response.Schedule.Validate(); err != nil {
			return ErrInvalidEnroll
		}
	}
	if err := response.Limits.Validate(); err != nil {
		return ErrInvalidEnroll
	}
	if response.Capabilities == nil || len(response.Capabilities) > 32 {
		return ErrInvalidEnroll
	}
	for _, capability := range response.Capabilities {
		if !capabilityPattern.MatchString(capability) {
			return ErrInvalidEnroll
		}
	}
	return nil
}

// DiagnosticError is the bounded safe error entry accepted by diagnostics.
type DiagnosticError struct {
	At              string `json:"at"`
	Code            string `json:"code"`
	MessageRedacted string `json:"message_redacted"`
}

// DiagnosticReport is the fixed safe diagnostics payload.
type DiagnosticReport struct {
	AgentVersion    string            `json:"agent_version"`
	ConfigHash      string            `json:"config_hash"`
	ServerReachable bool              `json:"server_reachable"`
	QueueSize       int               `json:"queue_size"`
	LastErrors      []DiagnosticError `json:"last_errors"`
}

// Validate enforces the fixed diagnostics fields and limits.
func (report DiagnosticReport) Validate() error {
	if !validText(report.AgentVersion, 64) || len(report.ConfigHash) > 128 || report.QueueSize < 0 || report.QueueSize > 1000000 || len(report.LastErrors) > 100 {
		return errors.New("invalid diagnostics report")
	}
	for _, item := range report.LastErrors {
		if !diagnosticCodeRe.MatchString(item.Code) || item.MessageRedacted == "" || len([]rune(item.MessageRedacted)) > 512 {
			return errors.New("invalid diagnostics report")
		}
		if !strings.HasSuffix(item.At, "Z") {
			return errors.New("invalid diagnostics report")
		}
		if _, err := time.Parse(time.RFC3339Nano, item.At); err != nil {
			return errors.New("invalid diagnostics report")
		}
	}
	return nil
}

// RedactSecretMaterial replaces credential-shaped values in diagnostic text.
func RedactSecretMaterial(value string) string {
	// This intentionally duplicates only a tiny sanitizer to avoid importing
	// diagnostic from protocol (which would create an import cycle).
	return redactTokenValues(value)
}

func redactTokenValues(value string) string {
	const replacement = "[redacted]"
	for _, prefix := range []string{"mirva_", "mirvk_"} {
		offset := 0
		for offset < len(value) {
			index := strings.Index(value[offset:], prefix)
			if index < 0 {
				break
			}
			start := offset + index
			secretStart := start + len(prefix)
			if strings.HasPrefix(value[secretStart:], replacement) {
				offset = secretStart + len(replacement)
				continue
			}
			end := secretStart
			for end < len(value) {
				character := value[end]
				if !(character >= 'A' && character <= 'Z' || character >= 'a' && character <= 'z' ||
					character >= '0' && character <= '9' || character == '-' || character == '_') {
					break
				}
				end++
			}
			value = value[:start] + prefix + replacement + value[end:]
			offset = secretStart + len(replacement)
		}
	}
	return value
}

// SPDX-License-Identifier: AGPL-3.0-or-later
package main

import (
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/google/jsonschema-go/jsonschema"
)

//go:embed schemas/mirv-agent-snapshot-v1.schema.json
var snapshotSchemaJSON []byte

const (
	agentSnapshotMaxBytes      = 4 << 20
	agentSnapshotMaxGzip       = 8 << 20
	agentSnapshotMaxDepth      = 64
	agentRequestResultMaxBytes = 65536
	agentDiagnosticsMaxBytes   = 16384
	agentEnrollMaxBytes        = 16384
)

var snapshotSchemaOnce sync.Once
var snapshotSchemaResolved *jsonschema.Resolved
var snapshotSchemaErr error

var forbiddenSnapshotKey = regexp.MustCompile(`(?i)(password|passwd|secret|token|credential|license|product_?key|command_?line|cmdline|private_?key)`)

type agentSnapshotError struct {
	status int
	code   string
}

func (e *agentSnapshotError) Error() string { return e.code }

func snapshotErr(status int, code string) error {
	return &agentSnapshotError{status: status, code: code}
}

func snapshotSchema() (*jsonschema.Resolved, error) {
	snapshotSchemaOnce.Do(func() {
		var schema jsonschema.Schema
		if err := schema.UnmarshalJSON(snapshotSchemaJSON); err != nil {
			snapshotSchemaErr = err
			return
		}
		snapshotSchemaResolved, snapshotSchemaErr = schema.Resolve(nil)
	})
	return snapshotSchemaResolved, snapshotSchemaErr
}

type parsedAgentSnapshot struct {
	SampleID      string
	Source        string
	AgentID       string
	CollectedAt   time.Time
	AgentVersion  string
	CollectorVer  string
	Canonical     []byte
	ContentSHA256 []byte
	StateSHA256   []byte
	PayloadGzip   []byte
	PayloadBytes  int
	Uncompressed  int
	Summary       json.RawMessage
	Observations  json.RawMessage
	Strong        []snapshotIdentifier
	Data          map[string]any
}

func normalizeJSONNumbers(v any) (any, error) {
	switch x := v.(type) {
	case json.Number:
		s := x.String()
		if !strings.ContainsAny(s, ".eE") {
			if i, err := strconv.ParseInt(s, 10, 64); err == nil {
				return i, nil
			}
		}
		f, err := strconv.ParseFloat(s, 64)
		if err != nil || math.IsInf(f, 0) || math.IsNaN(f) {
			return nil, errors.New("invalid number")
		}
		return f, nil
	case []any:
		for i := range x {
			n, err := normalizeJSONNumbers(x[i])
			if err != nil {
				return nil, err
			}
			x[i] = n
		}
		return x, nil
	case map[string]any:
		for k, val := range x {
			n, err := normalizeJSONNumbers(val)
			if err != nil {
				return nil, err
			}
			x[k] = n
		}
		return x, nil
	default:
		return v, nil
	}
}

func sanitizeSnapshotValue(v any, depth int) (any, bool, error) {
	if depth > agentSnapshotMaxDepth {
		return nil, false, errors.New("snapshot nesting too deep")
	}
	switch x := v.(type) {
	case map[string]any:
		out := make(map[string]any, len(x))
		for k, val := range x {
			if forbiddenSnapshotKey.MatchString(k) {
				continue
			}
			n, keep, err := sanitizeSnapshotValue(val, depth+1)
			if err != nil {
				return nil, false, err
			}
			if keep {
				out[k] = n
			}
		}
		return out, true, nil
	case []any:
		for i := range x {
			n, keep, err := sanitizeSnapshotValue(x[i], depth+1)
			if err != nil {
				return nil, false, err
			}
			if keep {
				x[i] = n
			} else {
				x[i] = nil
			}
		}
		return x, true, nil
	default:
		return v, true, nil
	}
}

func parseAgentSnapshot(body []byte, expectedSource, expectedAgentID string) (*parsedAgentSnapshot, error) {
	return parseAgentSnapshotLimit(body, expectedSource, expectedAgentID, snapshotObservationsMaxBytes)
}

func parseAgentSnapshotLimit(body []byte, expectedSource, expectedAgentID string, observationLimit int) (*parsedAgentSnapshot, error) {
	if len(body) == 0 {
		return nil, snapshotErr(400, "invalid_input")
	}
	if len(body) > agentSnapshotMaxBytes {
		return nil, snapshotErr(413, "payload_too_large")
	}
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.UseNumber()
	var raw any
	if err := dec.Decode(&raw); err != nil {
		return nil, snapshotErr(422, "invalid_snapshot")
	}
	if err := dec.Decode(new(any)); !errors.Is(err, io.EOF) {
		return nil, snapshotErr(422, "invalid_snapshot")
	}
	raw, err := normalizeJSONNumbers(raw)
	if err != nil {
		return nil, snapshotErr(422, "invalid_snapshot")
	}
	cleaned, _, err := sanitizeSnapshotValue(raw, 0)
	if err != nil {
		return nil, snapshotErr(422, "invalid_snapshot")
	}
	data, ok := cleaned.(map[string]any)
	if !ok {
		return nil, snapshotErr(422, "invalid_snapshot")
	}
	rs, err := snapshotSchema()
	if err != nil {
		return nil, err
	}
	if err = rs.Validate(data); err != nil {
		return nil, snapshotErr(422, "invalid_snapshot")
	}
	source, _ := data["source"].(string)
	if source != expectedSource {
		return nil, snapshotErr(422, "invalid_snapshot")
	}
	agentID := ""
	if v, ok := data["agent_id"].(string); ok {
		agentID = v
	}
	if expectedSource == "agent" && (expectedAgentID == "" || agentID != expectedAgentID) {
		return nil, snapshotErr(422, "invalid_snapshot")
	}
	if expectedSource == "offline" && agentID != "" {
		return nil, snapshotErr(422, "invalid_snapshot")
	}
	sampleID, _ := data["sample_id"].(string)
	collectedRaw, _ := data["collected_at"].(string)
	collected, err := time.Parse(time.RFC3339Nano, collectedRaw)
	if err != nil {
		return nil, snapshotErr(422, "invalid_snapshot")
	}
	if err := validateSnapshotTimes(data, "", 0); err != nil {
		return nil, snapshotErr(422, "invalid_snapshot")
	}
	agentVersion, _ := data["agent_version"].(string)
	collectorVer, _ := data["collector_version"].(string)
	var canonical bytes.Buffer
	enc := json.NewEncoder(&canonical)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(data); err != nil {
		return nil, snapshotErr(422, "invalid_snapshot")
	}
	canonicalBytes := bytes.TrimSuffix(canonical.Bytes(), []byte("\n"))
	if len(canonicalBytes) > agentSnapshotMaxBytes {
		return nil, snapshotErr(413, "payload_too_large")
	}
	payload, err := gzipSnapshot(canonicalBytes)
	if err != nil || len(payload) > agentSnapshotMaxGzip {
		return nil, snapshotErr(413, "payload_too_large")
	}
	digest := sha256.Sum256(canonicalBytes)
	stateDigest, err := snapshotStateHash(data)
	if err != nil {
		return nil, snapshotErr(422, "invalid_snapshot")
	}
	summary, err := snapshotSummary(data, len(canonicalBytes))
	if err != nil {
		return nil, snapshotErr(422, "invalid_snapshot")
	}
	observations, strong, err := snapshotObservationsLimit(data, observationLimit)
	if err != nil {
		return nil, snapshotErr(422, "invalid_snapshot")
	}
	return &parsedAgentSnapshot{
		SampleID: sampleID, Source: source, AgentID: agentID, CollectedAt: collected,
		AgentVersion: agentVersion, CollectorVer: collectorVer,
		Canonical: canonicalBytes, ContentSHA256: digest[:], StateSHA256: stateDigest,
		PayloadGzip:  payload,
		PayloadBytes: len(payload), Uncompressed: len(canonicalBytes),
		Summary: summary, Observations: observations, Strong: strong, Data: data,
	}, nil
}

// snapshotStateHash canonicalizes only the inventory configuration state:
// delivery metadata, diagnostics, uptime and known service-level observations
// (observed IP addresses and peripheral connection state) are ignored by their
// schema path; unordered collections are sorted and null/absent values are
// normalized. Significant fields such as OS/software install dates and all
// hardware/software configuration changes still alter the digest.
func snapshotStateHash(data map[string]any) ([]byte, error) {
	normalized := normalizeSnapshotStateValue(data, nil)
	encoded, err := json.Marshal(normalized)
	if err != nil {
		return nil, err
	}
	digest := sha256.Sum256(encoded)
	return digest[:], nil
}

// snapshotStateIgnored scopes exclusions to their schema location. In
// particular installed_at dates for the OS and software packages remain part
// of the state, as do all unknown/additional properties.
func snapshotStateIgnored(path []string, key string) bool {
	if len(path) == 0 {
		switch key {
		case "schema_version", "sample_id", "source", "agent_id", "collected_at",
			"agent_version", "collector_version", "warnings", "errors":
			return true
		}
		return false
	}
	if len(path) == 2 && path[0] == "sections" && path[1] == "system" && key == "boot_time" {
		return true
	}
	if len(path) == 3 && path[0] == "sections" && path[1] == "nics" && path[2] == "[]" && key == "ips" {
		return true
	}
	if len(path) == 3 && path[0] == "sections" && path[1] == "peripherals" && path[2] == "[]" && key == "connected" {
		return true
	}
	if len(path) == 4 && path[0] == "sections" && path[1] == "cpu" && path[2] == "sockets" && path[3] == "[]" && key == "frequency_mhz" {
		return true
	}
	return false
}

type snapshotStateArrayItem struct {
	key   string
	value any
}

func extendSnapshotStatePath(path []string, key string) []string {
	out := make([]string, len(path)+1)
	copy(out, path)
	out[len(path)] = key
	return out
}

func normalizeSnapshotStateValue(v any, path []string) any {
	switch x := v.(type) {
	case map[string]any:
		out := make(map[string]any, len(x))
		for k, val := range x {
			if val == nil || snapshotStateIgnored(path, k) {
				continue
			}
			if len(path) == 1 && path[0] == "sections" && k == "nics" {
				if items, ok := val.([]any); ok {
					kept := make([]any, 0, len(items))
					for _, item := range items {
						if nic, ok := item.(map[string]any); ok && snapshotVirtualNIC(nic) {
							continue
						}
						kept = append(kept, item)
					}
					val = kept
				}
			}
			out[k] = normalizeSnapshotStateValue(val, extendSnapshotStatePath(path, k))
		}
		return out
	case []any:
		itemPath := extendSnapshotStatePath(path, "[]")
		items := make([]snapshotStateArrayItem, 0, len(x))
		for _, val := range x {
			if val == nil {
				continue
			}
			normalized := normalizeSnapshotStateValue(val, itemPath)
			encoded, _ := json.Marshal(normalized)
			items = append(items, snapshotStateArrayItem{key: string(encoded), value: normalized})
		}
		sort.SliceStable(items, func(i, j int) bool { return items[i].key < items[j].key })
		out := make([]any, len(items))
		for i := range items {
			out[i] = items[i].value
		}
		return out
	default:
		return v
	}
}

func validateSnapshotTimes(v any, key string, depth int) error {
	if depth > agentSnapshotMaxDepth {
		return errors.New("too deep")
	}
	switch x := v.(type) {
	case map[string]any:
		for k, val := range x {
			if err := validateSnapshotTimes(val, k, depth+1); err != nil {
				return err
			}
		}
	case []any:
		for _, val := range x {
			if err := validateSnapshotTimes(val, key, depth+1); err != nil {
				return err
			}
		}
	case string:
		switch key {
		case "collected_at", "occurred_at", "observed_at", "boot_time":
			if _, err := time.Parse(time.RFC3339Nano, x); err != nil || !strings.HasSuffix(x, "Z") {
				return errors.New("invalid timestamp")
			}
		}
	}
	return nil
}

func gzipSnapshot(data []byte) ([]byte, error) {
	var out bytes.Buffer
	zw, err := gzip.NewWriterLevel(&out, gzip.BestCompression)
	if err != nil {
		return nil, err
	}
	if _, err = zw.Write(data); err != nil {
		return nil, err
	}
	if err = zw.Close(); err != nil {
		return nil, err
	}
	return out.Bytes(), nil
}

func snapshotSummary(data map[string]any, uncompressed int) (json.RawMessage, error) {
	warnings := data["warnings"]
	if warnings == nil {
		warnings = []any{}
	}
	errs := data["errors"]
	if errs == nil {
		errs = []any{}
	}
	sectionCounts := map[string]any{}
	if sections, ok := data["sections"].(map[string]any); ok {
		for _, k := range []string{"system", "smbios", "bios", "baseboard", "chassis", "cpu", "memory", "disks", "gpus", "nics", "monitors", "os", "software", "peripherals", "virtualization"} {
			val, present := sections[k]
			if !present || val == nil {
				sectionCounts[k] = nil
				continue
			}
			if arr, ok := val.([]any); ok {
				sectionCounts[k] = len(arr)
			} else if obj, ok := val.(map[string]any); ok {
				count := map[string]any{"present": true}
				if pkgs, ok := obj["packages"].([]any); ok {
					count["packages"] = len(pkgs)
				}
				if modules, ok := obj["modules"].([]any); ok {
					count["modules"] = len(modules)
				}
				if sockets, ok := obj["sockets"].([]any); ok {
					count["sockets"] = len(sockets)
				}
				sectionCounts[k] = count
			} else {
				sectionCounts[k] = true
			}
		}
	}
	out := map[string]any{
		"schema_version": data["schema_version"], "sample_id": data["sample_id"],
		"source": data["source"], "agent_id": data["agent_id"],
		"collected_at": data["collected_at"], "agent_version": data["agent_version"],
		"collector_version": data["collector_version"], "host": data["host"],
		"warnings": warnings, "errors": errs, "sections": sectionCounts,
		"uncompressed_bytes": uncompressed,
		"warnings_count":     arrayLen(warnings), "errors_count": arrayLen(errs),
	}
	encoded, err := json.Marshal(out)
	if err != nil || len(encoded) > 65536 {
		return nil, errors.New("summary too large")
	}
	return encoded, nil
}

func arrayLen(v any) int {
	if a, ok := v.([]any); ok {
		return len(a)
	}
	return 0
}

func snapshotHTTPError(w http.ResponseWriter, err error) {
	var se *agentSnapshotError
	if errors.As(err, &se) {
		failure(w, se.status, se.code)
		return
	}
	failure(w, 503, "unavailable")
}

func snapshotPreviewJSON(s *parsedAgentSnapshot, result json.RawMessage) (json.RawMessage, error) {
	var obj map[string]any
	if err := json.Unmarshal(result, &obj); err != nil {
		return nil, err
	}
	obj["warnings"] = s.Data["warnings"]
	obj["errors"] = s.Data["errors"]
	obj["warnings_count"] = len(anySlice(s.Data["warnings"]))
	obj["errors_count"] = len(anySlice(s.Data["errors"]))
	obj["observations"] = len(anySlice(s.Observations))
	return json.Marshal(obj)
}

func anySlice(v any) []any {
	if a, ok := v.([]any); ok {
		return a
	}
	return nil
}

func decodeSnapshotImportBody(w http.ResponseWriter, r *http.Request, withKey bool) (struct {
	OrgID       string          `json:"org_id"`
	RequestKey  string          `json:"request_key"`
	Snapshot    json.RawMessage `json:"snapshot"`
	ContentHash string          `json:"content_sha256"`
}, error) {
	var in struct {
		OrgID       string          `json:"org_id"`
		RequestKey  string          `json:"request_key"`
		Snapshot    json.RawMessage `json:"snapshot"`
		ContentHash string          `json:"content_sha256"`
	}
	if err := decodeJSONLimit(w, r, &in, agentSnapshotMaxBytes+16384); err != nil {
		var mbe *http.MaxBytesError
		if errors.As(err, &mbe) {
			return in, snapshotErr(413, "payload_too_large")
		}
		return in, snapshotErr(400, "invalid_input")
	}
	if !orgIDPattern.MatchString(in.OrgID) || len(in.Snapshot) == 0 || len(in.Snapshot) > agentSnapshotMaxBytes {
		if len(in.Snapshot) > agentSnapshotMaxBytes {
			return in, snapshotErr(413, "payload_too_large")
		}
		return in, snapshotErr(400, "invalid_input")
	}
	if withKey && !keyPattern.MatchString(in.RequestKey) {
		return in, snapshotErr(400, "invalid_input")
	}
	return in, nil
}

func snapshotConflictOrInvalid(err error) bool {
	var se *agentSnapshotError
	return errors.As(err, &se)
}

func snapshotDecodeBytes(raw json.RawMessage) ([]byte, error) {
	if len(raw) == 0 {
		return nil, fmt.Errorf("empty snapshot")
	}
	return raw, nil
}

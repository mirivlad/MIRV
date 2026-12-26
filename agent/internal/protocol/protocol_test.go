package protocol

import (
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"
	"time"
)

const (
	testAgentID   = "11111111-1111-4111-8111-111111111111"
	testOrgID     = "22222222-2222-4222-8222-222222222222"
	testCredID    = "33333333-3333-4333-8333-333333333333"
	testRequestID = "44444444-4444-4444-8444-444444444444"
)

var (
	testCredential      = "mirva_" + base64.RawURLEncoding.EncodeToString(make([]byte, 32))
	testRegistrationKey = "mirvk_" + base64.RawURLEncoding.EncodeToString(make([]byte, 32))
)

func TestNewSampleIDIsUUIDv4(t *testing.T) {
	first, err := NewSampleID()
	if err != nil {
		t.Fatal(err)
	}
	second, err := NewSampleID()
	if err != nil {
		t.Fatal(err)
	}
	if !IsUUID(first) || !IsUUID(second) || first == second {
		t.Fatalf("unexpected sample ids %q %q", first, second)
	}
}

func TestCredentialAndRegistrationKeyValidation(t *testing.T) {
	if !ValidAgentCredential(testCredential) {
		t.Fatal("valid agent credential rejected")
	}
	if !ValidRegistrationKey(testRegistrationKey) {
		t.Fatal("valid registration key rejected")
	}
	nonCanonical := "mirva_" + strings.Repeat("A", 42) + "B"
	for _, value := range []string{
		"mirva_short", "mirvk_" + strings.Repeat("A", 42), nonCanonical,
		"mirva_" + strings.Repeat("A", 42) + "=", "mirva_" + strings.Repeat("!", 43),
	} {
		if ValidAgentCredential(value) || ValidRegistrationKey(value) {
			t.Fatalf("accepted invalid secret %q", value)
		}
	}
	if ValidAgentCredential(testRegistrationKey) || ValidRegistrationKey(testCredential) {
		t.Fatal("credential/key prefixes were not kept distinct")
	}
}

func TestScheduleValidation(t *testing.T) {
	interval := 60
	scope := testOrgID
	valid := Schedule{ScopeType: "org", ScopeID: &scope, Kind: "interval", IntervalSeconds: &interval, Timezone: "UTC", Enabled: true}
	if err := valid.Validate(); err != nil {
		t.Fatalf("valid schedule rejected: %v", err)
	}
	badInterval := valid
	zero := 0
	badInterval.IntervalSeconds = &zero
	if badInterval.Validate() == nil {
		t.Fatal("zero interval accepted")
	}
	global := valid
	global.ScopeType = "global"
	if global.Validate() == nil {
		t.Fatal("global schedule with scope_id accepted")
	}
	cron := Schedule{ScopeType: "global", Kind: "cron", Timezone: "UTC", Enabled: true}
	expression := "* * * * *"
	cron.Cron = &expression
	if err := cron.Validate(); err != nil {
		t.Fatalf("valid cron rejected: %v", err)
	}
	badCron := "* * *"
	cron.Cron = &badCron
	if cron.Validate() == nil {
		t.Fatal("invalid cron accepted")
	}
	for _, expression := range []string{"60 * * * *", "* 24 * * *", "* * * * 8", "5-2 * * * *", "*/0 * * * *"} {
		cron.Cron = &expression
		if cron.Validate() == nil {
			t.Fatalf("out-of-range cron accepted: %q", expression)
		}
	}
	validCron := "*/15 0-23/2 1,15 1-12 5-7"
	cron.Cron = &validCron
	if err := cron.Validate(); err != nil {
		t.Fatalf("valid ranged cron rejected: %v", err)
	}
	badZone := cron
	badZone.Timezone = "Mars/Olympus"
	if badZone.Validate() == nil {
		t.Fatal("invalid timezone accepted")
	}
}

func TestRequestValidation(t *testing.T) {
	base := Request{RequestID: testRequestID, Kind: "inventory", Reason: "enroll", Payload: json.RawMessage(`{}`)}
	if err := base.Validate(); err != nil {
		t.Fatalf("valid request rejected: %v", err)
	}
	extra := base
	extra.Payload = json.RawMessage(`{"unknown":true}`)
	if extra.Validate() == nil {
		t.Fatal("inventory payload with fields accepted")
	}
	unknownKind := base
	unknownKind.Kind = "shell"
	if unknownKind.Validate() == nil {
		t.Fatal("unknown request kind accepted")
	}
	invalidID := base
	invalidID.RequestID = "not-a-uuid"
	if invalidID.Validate() == nil {
		t.Fatal("invalid request id accepted")
	}
	diagnostics := base
	diagnostics.Kind = "diagnostics"
	diagnostics.Payload = json.RawMessage(`{"checks":["version","queue_size"]}`)
	if err := diagnostics.Validate(); err != nil {
		t.Fatalf("valid diagnostics request rejected: %v", err)
	}
	duplicateChecks := diagnostics
	duplicateChecks.Payload = json.RawMessage(`{"checks":["version","version"]}`)
	if duplicateChecks.Validate() == nil {
		t.Fatal("duplicate diagnostic checks accepted")
	}
	update := base
	update.Kind = "update"
	update.Payload = json.RawMessage(`{"version":"1.2.3","artifact":"linux-amd64","os":"linux","arch":"amd64","sha256":"` + strings.Repeat("a", 64) + `","size":10,"min_version":"1.0.0"}`)
	if err := update.Validate(); err != nil {
		t.Fatalf("valid update request rejected: %v", err)
	}
	update.Payload = json.RawMessage(`{"version":"1.2.3"}`)
	if update.Validate() == nil {
		t.Fatal("incomplete update manifest accepted")
	}
	legacySigned := update
	legacySigned.Payload = json.RawMessage(`{"version":"1.2.3","artifact":"linux-amd64","os":"linux","arch":"amd64","sha256":"` + strings.Repeat("a", 64) + `","size":10,"min_version":"1.0.0","key_id":"k1","signature":"sig"}`)
	if legacySigned.Validate() == nil {
		t.Fatal("legacy publisher-signed update payload accepted")
	}
	for _, artifact := range []string{"mirv-agent-linux-amd64", "mirv-agent-windows-amd64.exe", "mirv-agent-windows-legacy-amd64.exe"} {
		valid := update
		valid.Payload = json.RawMessage(`{"version":"1.2.3","artifact":"` + artifact + `","os":"windows","arch":"amd64","sha256":"` + strings.Repeat("a", 64) + `","size":10,"min_version":"1.0.0"}`)
		if err := valid.Validate(); err != nil {
			t.Fatalf("valid artifact name %q rejected: %v", artifact, err)
		}
	}
	for _, artifact := range []string{"../agent.exe", "-agent.exe", "dir/agent.exe"} {
		invalid := update
		invalid.Payload = json.RawMessage(`{"version":"1.2.3","artifact":"` + artifact + `","os":"linux","arch":"amd64","sha256":"` + strings.Repeat("a", 64) + `","size":10,"min_version":"1.0.0"}`)
		if invalid.Validate() == nil {
			t.Fatalf("unsafe artifact name %q accepted", artifact)
		}
	}
}

func TestRemoteConfigAndEnrollmentValidation(t *testing.T) {
	remote := RemoteConfig{
		ConfigRevision: 1,
		ServerTime:     "2026-12-20T00:00:00Z",
		Requests:       []Request{},
		Limits:         Limits{PollSeconds: 60, SnapshotBytes: 4 << 20, ResultBytes: 65536},
	}
	if err := remote.Validate(); err != nil {
		t.Fatalf("valid remote config rejected: %v", err)
	}
	remote.ConfigRevision = 0
	if remote.Validate() == nil {
		t.Fatal("zero config revision accepted")
	}
	tooMany := RemoteConfig{
		ConfigRevision: 1, ServerTime: "2026-12-20T00:00:00Z",
		Limits: Limits{PollSeconds: 60, SnapshotBytes: 4 << 20, ResultBytes: 65536},
	}
	for index := 0; index < 21; index++ {
		tooMany.Requests = append(tooMany.Requests, Request{
			RequestID: testRequestID, Kind: "config", Reason: "manual", Payload: json.RawMessage(`{}`),
		})
	}
	if tooMany.Validate() == nil {
		t.Fatal("more than 20 requests accepted")
	}
	request := EnrollRequest{
		SchemaVersion: SchemaVersion, RegistrationKey: testRegistrationKey,
		Hostname: "host", OS: "linux", Arch: "amd64", AgentVersion: "dev",
		Capabilities: []string{SnapshotV1}, Nonce: strings.Repeat("n", 16),
	}
	if err := request.Validate(); err != nil {
		t.Fatalf("valid enroll request rejected: %v", err)
	}
	request.Nonce = "short"
	if request.Validate() == nil {
		t.Fatal("short nonce accepted")
	}
	response := EnrollResponse{
		AgentID: testAgentID, OrgID: testOrgID, Credential: testCredential, CredentialID: testCredID,
		ConfigRevision: 1, ServerTime: "2026-12-20T00:00:00Z",
		Limits:       EnrollLimits{PollSeconds: 60, SnapshotBytes: 4 << 20, ResultBytes: 65536},
		Capabilities: []string{SnapshotV1},
	}
	if err := response.Validate(); err != nil {
		t.Fatalf("valid enroll response rejected: %v", err)
	}
	response.Credential = "bad"
	if response.Validate() == nil {
		t.Fatal("invalid enroll credential accepted")
	}
}

func TestDiagnosticValidationAndRedaction(t *testing.T) {
	report := DiagnosticReport{
		AgentVersion: "dev", ConfigHash: strings.Repeat("a", 64), ServerReachable: true, QueueSize: 0,
		LastErrors: []DiagnosticError{{At: "2026-12-20T00:00:00Z", Code: "network_error", MessageRedacted: "network_error"}},
	}
	if err := report.Validate(); err != nil {
		t.Fatalf("valid diagnostics rejected: %v", err)
	}
	report.LastErrors[0].At = "2026-12-20 00:00:00"
	if report.Validate() == nil {
		t.Fatal("non-RFC3339 timestamp accepted")
	}
	redacted := RedactSecretMaterial("failed credential " + testCredential + " and " + testCredential + " and " + testRegistrationKey + " and " + testRegistrationKey)
	if strings.Contains(redacted, strings.TrimPrefix(testCredential, "mirva_")) ||
		strings.Contains(redacted, strings.TrimPrefix(testRegistrationKey, "mirvk_")) {
		t.Fatalf("secret material leaked: %q", redacted)
	}
	if RedactSecretMaterial(redacted) != redacted {
		t.Fatalf("redaction is not idempotent: %q", RedactSecretMaterial(redacted))
	}
}

func TestMinimalSnapshotValidationAndRedaction(t *testing.T) {
	snapshot, err := NewMinimalSnapshot("agent", testAgentID, "host-1", "0.5.0", "1.0.0", "linux", time.Unix(0, 0).UTC(), "")
	if err != nil {
		t.Fatal(err)
	}
	if err := snapshot.Validate(); err != nil {
		t.Fatal(err)
	}
	raw, err := MarshalSnapshot(snapshot)
	if err != nil {
		t.Fatal(err)
	}
	metadata, err := ParseSnapshotMetadata(raw)
	if err != nil || metadata.SampleID != snapshot.SampleID || metadata.Source != "agent" {
		t.Fatalf("metadata = %+v, err = %v", metadata, err)
	}
	offline, err := NewMinimalSnapshot("offline", "", "host-1", "0.5.0", "1.0.0", "linux", time.Unix(0, 0).UTC(), "")
	if err != nil || offline.Validate() != nil || offline.AgentID != nil {
		t.Fatalf("offline snapshot invalid: %+v, %v", offline, err)
	}
	if _, err := NewMinimalSnapshot("agent", "", "host-1", "0.5.0", "1.0.0", "linux", time.Unix(0, 0).UTC(), ""); err == nil {
		t.Fatal("agent snapshot without agent_id accepted")
	}
	redacted, err := RedactSnapshot([]byte(`{"password":"secret","nested":{"token":"abc","note":"` + testCredential + `"}}`))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(redacted), "secret") || strings.Contains(string(redacted), "mirva_AAAA") {
		t.Fatalf("redaction leaked data: %s", redacted)
	}
}

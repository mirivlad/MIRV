package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/mirivlad/MIRV/agent/internal/atomicfile"
	"github.com/mirivlad/MIRV/agent/internal/buildinfo"
	"github.com/mirivlad/MIRV/agent/internal/collector"
	"github.com/mirivlad/MIRV/agent/internal/config"
	"github.com/mirivlad/MIRV/agent/internal/enroll"
	"github.com/mirivlad/MIRV/agent/internal/protocol"
	"github.com/mirivlad/MIRV/agent/internal/update"
)

func TestMain(m *testing.M) {
	if len(os.Args) > 1 && os.Args[1] == "collect-worker" {
		os.Exit(collector.RunWorker(os.Args[2:], os.Stdin, os.Stdout, os.Stderr))
	}
	os.Exit(m.Run())
}

const (
	testAgentID    = "11111111-1111-4111-8111-111111111111"
	testOrgID      = "22222222-2222-4222-8222-222222222222"
	testRequestID  = "44444444-4444-4444-8444-444444444444"
	testCredential = "mirva_AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
)

func validTestConfig(t *testing.T, serverURL string) string {
	t.Helper()
	directory := t.TempDir()
	path := filepath.Join(directory, "config.json")
	configuration := config.Config{
		ServerURL: serverURL, AgentID: testAgentID, OrgID: testOrgID,
		Credential: testCredential, QueuePath: filepath.Join(directory, "queue.json"),
		ConfigRevision: 1, VerifyTLS: true, Enabled: true,
		LogLevel: config.DefaultLogLevel,
	}
	if err := config.WriteAtomic(path, configuration); err != nil {
		t.Fatal(err)
	}
	return path
}

func runCLI(arguments ...string) (int, string, string) {
	var stdout, stderr bytes.Buffer
	code := execute(arguments, &stdout, &stderr)
	return code, stdout.String(), stderr.String()
}

func TestVersionAndUsageExitCodes(t *testing.T) {
	code, stdout, _ := runCLI("version")
	if code != exitSuccess || !strings.Contains(stdout, runtime.GOOS+"/"+runtime.GOARCH) {
		t.Fatalf("version code=%d stdout=%q", code, stdout)
	}
	if code, _, _ := runCLI(); code != exitInvalid {
		t.Fatalf("no-args code = %d, want %d", code, exitInvalid)
	}
	if code, _, _ := runCLI("unknown"); code != exitInvalid {
		t.Fatalf("unknown command code = %d", code)
	}
	if code, _, _ := runCLI("version", "extra"); code != exitInvalid {
		t.Fatalf("version extra args code = %d", code)
	}
	if code, _, _ := runCLI("collect", "--bogus"); code != exitInvalid {
		t.Fatalf("collect bad flag code = %d", code)
	}
	if code, _, _ := runCLI("check"); code != exitInvalid {
		t.Fatalf("check missing config code = %d", code)
	}
	if code, _, _ := runCLI("enroll"); code != exitInvalid {
		t.Fatalf("enroll missing args code = %d", code)
	}
	if code, _, _ := runCLI("apply-update"); code != exitInvalid {
		t.Fatalf("apply-update missing args code = %d", code)
	}
}

func TestCollectOutputsValidOfflineSnapshot(t *testing.T) {
	code, stdout, stderr := runCLI("collect")
	if code != exitSuccess {
		t.Fatalf("collect code=%d stderr=%q", code, stderr)
	}
	var snapshot protocol.Snapshot
	if err := json.Unmarshal([]byte(stdout), &snapshot); err != nil {
		t.Fatal(err)
	}
	if err := snapshot.Validate(); err != nil {
		t.Fatal(err)
	}
	if snapshot.Source != "offline" || snapshot.AgentID != nil {
		t.Fatalf("unexpected offline snapshot: %+v", snapshot)
	}

	output := filepath.Join(t.TempDir(), "snapshot.json")
	code, _, stderr = runCLI("collect", "--output", output)
	if code != exitSuccess {
		t.Fatalf("collect --output code=%d stderr=%q", code, stderr)
	}
	if runtime.GOOS != "windows" {
		info, err := os.Stat(output)
		if err != nil || info.Mode().Perm() != 0600 {
			t.Fatalf("snapshot output permissions: %v, %v", info, err)
		}
	}
}

func TestConfiguredStartupReconcilesAwaitingRestartState(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = w.Write([]byte(`{"error":"invalid_credential"}`))
	}))
	defer server.Close()
	configPath := validTestConfig(t, server.URL)
	statePath := filepath.Join(filepath.Dir(configPath), "update-state.json")
	digest, err := update.ExecutableSHA256()
	if err != nil {
		t.Fatal(err)
	}
	writeState := func(version, artifact string) {
		t.Helper()
		record := update.Record{
			RequestID: testRequestID, Version: version, Artifact: artifact, SHA256: digest,
			State:     update.StateAwaitingRestart,
			UpdatedAt: time.Unix(0, 0).UTC().Format(time.RFC3339),
		}
		raw, err := json.Marshal(record)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(statePath, raw, 0600); err != nil {
			t.Fatal(err)
		}
	}
	// Starting with an artifact/version identity that differs from the
	// running process must diagnose awaiting_restart instead of reporting it
	// as succeeded.
	writeState("9.9.9", buildinfo.Artifact)
	if code, _, stderr := runCLI("once", "--config", configPath); code != exitPending {
		t.Fatalf("once mismatch code=%d stderr=%q", code, stderr)
	}
	stored, err := update.NewStore(filepath.Join(filepath.Dir(configPath), "queue.json")).Read()
	if err != nil || stored.State != update.StateFailed || stored.DetailCode != "restart_mismatch" {
		t.Fatalf("startup mismatch state = %+v, err = %v", stored, err)
	}
	// A matching running version and artifact confirms success at startup.
	writeState(buildinfo.Version, buildinfo.Artifact)
	if code, _, stderr := runCLI("once", "--config", configPath); code != exitPending {
		t.Fatalf("once confirmed code=%d stderr=%q", code, stderr)
	}
	stored, err = update.NewStore(filepath.Join(filepath.Dir(configPath), "queue.json")).Read()
	if err != nil || stored.State != update.StateSucceeded {
		t.Fatalf("startup confirmed state = %+v, err = %v", stored, err)
	}
}

func TestCheckServerReportsAuthenticationAsPending(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = w.Write([]byte(`{"error":"invalid_credential"}`))
	}))
	defer server.Close()
	configPath := validTestConfig(t, server.URL)
	code, _, stderr := runCLI("check", "--config", configPath, "--server")
	if code != exitPending {
		t.Fatalf("check --server code=%d stderr=%q", code, stderr)
	}
	if !strings.Contains(stderr, "authentication_error") {
		t.Fatalf("stderr missing classification: %q", stderr)
	}
	if strings.Contains(stderr, strings.TrimPrefix(testCredential, "mirva_")) {
		t.Fatal("stderr leaked credential")
	}
	if code, _, _ := runCLI("check", "--config", configPath); code != exitSuccess {
		t.Fatalf("offline check code = %d", code)
	}
	if code, _, _ := runCLI("once", "--config", configPath, "--server"); code != exitInvalid {
		t.Fatalf("once --server code = %d, want invalid", code)
	}
}

func TestApplyUpdateArgumentsAndInvalidHandoff(t *testing.T) {
	configPath := validTestConfig(t, "https://mirv.example.test")
	manifest := protocol.UpdateManifest{
		Version: "0.6.0", Artifact: "linux-amd64", OS: runtime.GOOS, Arch: runtime.GOARCH,
		SHA256: strings.Repeat("a", 64), Size: 10, MinVersion: "0.5.0",
	}
	directory := t.TempDir()
	requestPath := filepath.Join(directory, "update-request.json")
	if err := update.WriteHandoff(requestPath, update.Handoff{RequestID: testRequestID, Manifest: manifest}); err != nil {
		t.Fatal(err)
	}
	if code, _, _ := runCLI("apply-update", "--config", configPath, "--request", requestPath); code != exitInvalid {
		t.Fatalf("missing installed code = %d, want invalid", code)
	}
	if code, _, _ := runCLI("apply-update", "--config", configPath, "--request", requestPath, "--installed", "/opt/mirv-agent/mirv-agent", "--parent", "-1"); code != exitInvalid {
		t.Fatalf("negative parent code = %d", code)
	}
	if code, _, _ := runCLI("apply-update", "--config", filepath.Join(directory, "missing.json"), "--request", requestPath, "--installed", "/opt/mirv-agent/mirv-agent"); code != exitInvalid {
		t.Fatalf("invalid config code = %d", code)
	}
	originalRecover := recoverUpdateHandoff
	defer func() { recoverUpdateHandoff = originalRecover }()
	recovered := false
	recoverUpdateHandoff = func(string, int) error { recovered = true; return nil }
	if err := os.WriteFile(requestPath, []byte(`{"unknown":true}`), 0600); err != nil {
		t.Fatal(err)
	}
	code, _, stderr := runCLI("apply-update", "--config", configPath, "--request", requestPath, "--installed", "/opt/mirv-agent/mirv-agent")
	if code != exitInvalid || !strings.Contains(stderr, "invalid update request") {
		t.Fatalf("invalid handoff code=%d stderr=%q", code, stderr)
	}
	if !recovered {
		t.Fatal("invalid handoff did not attempt service recovery")
	}
	if _, err := os.Stat(requestPath); !os.IsNotExist(err) {
		t.Fatalf("invalid handoff was not removed: %v", err)
	}
}

func TestApplyUpdateInvokesHelperAndPropagatesFailures(t *testing.T) {
	configPath := validTestConfig(t, "https://mirv.example.test")
	manifest := protocol.UpdateManifest{
		Version: "0.6.0", Artifact: "linux-amd64", OS: runtime.GOOS, Arch: runtime.GOARCH,
		SHA256: strings.Repeat("a", 64), Size: 10, MinVersion: "0.5.0",
	}
	directory := t.TempDir()
	requestPath := filepath.Join(directory, "update-request.json")
	installedPath := "/opt/mirv-agent/mirv-agent"
	originalApply, originalRecover := applyUpdateHandoff, recoverUpdateHandoff
	defer func() { applyUpdateHandoff = originalApply; recoverUpdateHandoff = originalRecover }()

	var applyCalls, recoverCalls int
	var gotRequest, gotInstalled string
	var gotParent int
	applyUpdateHandoff = func(request, installed string, parent int) (update.Handoff, error) {
		applyCalls++
		gotRequest, gotInstalled, gotParent = request, installed, parent
		return update.Handoff{RequestID: testRequestID, Manifest: manifest}, nil
	}
	recoverUpdateHandoff = func(string, int) error { recoverCalls++; return nil }
	if err := update.WriteHandoff(requestPath, update.Handoff{RequestID: testRequestID, Manifest: manifest}); err != nil {
		t.Fatal(err)
	}
	code, _, stderr := runCLI("apply-update", "--config", configPath, "--request", requestPath, "--installed", installedPath, "--parent", "42")
	if code != exitSuccess {
		t.Fatalf("apply success code=%d stderr=%q", code, stderr)
	}
	if applyCalls != 1 || recoverCalls != 0 || gotRequest != requestPath || gotInstalled != installedPath || gotParent != 42 {
		t.Fatalf("helper call apply=%d recover=%d request=%q installed=%q parent=%d", applyCalls, recoverCalls, gotRequest, gotInstalled, gotParent)
	}
	if _, err := os.Stat(requestPath); !os.IsNotExist(err) {
		t.Fatalf("handoff request was not removed: %v", err)
	}
	if _, err := os.Stat(update.HandoffPath(requestPath)); !os.IsNotExist(err) {
		t.Fatalf("handoff marker was not removed: %v", err)
	}

	applyUpdateHandoff = func(string, string, int) (update.Handoff, error) {
		return update.Handoff{}, update.ErrRolledBack
	}
	if err := update.WriteHandoff(requestPath, update.Handoff{RequestID: testRequestID, Manifest: manifest}); err != nil {
		t.Fatal(err)
	}
	recoverCalls = 0
	code, _, stderr = runCLI("apply-update", "--config", configPath, "--request", requestPath, "--installed", installedPath)
	if code != exitRuntime || !strings.Contains(stderr, "rolled back") || recoverCalls != 1 {
		t.Fatalf("rollback code=%d recover=%d stderr=%q", code, recoverCalls, stderr)
	}
	if strings.Contains(stderr, strings.TrimPrefix(testCredential, "mirva_")) {
		t.Fatal("apply-update stderr leaked credential")
	}

	applyUpdateHandoff = func(string, string, int) (update.Handoff, error) {
		return update.Handoff{}, errors.New("apply failed " + strings.TrimPrefix(testCredential, "mirva_"))
	}
	if err := update.WriteHandoff(requestPath, update.Handoff{RequestID: testRequestID, Manifest: manifest}); err != nil {
		t.Fatal(err)
	}
	recoverUpdateHandoff = func(string, int) error { recoverCalls++; return errors.New("service restart failed") }
	code, _, stderr = runCLI("apply-update", "--config", configPath, "--request", requestPath, "--installed", installedPath)
	if code != exitRuntime || !strings.Contains(stderr, "recovery failed") || strings.Contains(stderr, "mirva_") {
		t.Fatalf("recovery failure code=%d stderr=%q", code, stderr)
	}
}

func TestCollectOutputCommittedWarningIsSafeAndNonZero(t *testing.T) {
	output := filepath.Join(t.TempDir(), "snapshot.json")
	original := writeSnapshotOutput
	defer func() { writeSnapshotOutput = original }()
	writeSnapshotOutput = func(path string, data []byte, mode os.FileMode) error {
		if err := os.WriteFile(path, data, mode); err != nil {
			return err
		}
		return &atomicfile.CommittedError{Err: errors.New("directory sync failed " + testCredential)}
	}
	code, _, stderr := runCLI("collect", "--output", output)
	if code != exitRuntime {
		t.Fatalf("collect committed warning code = %d, want %d", code, exitRuntime)
	}
	if !strings.Contains(stderr, "committed with warning") || !strings.Contains(stderr, "durability not confirmed") {
		t.Fatalf("collect stderr hides committed warning: %q", stderr)
	}
	if strings.Contains(stderr, strings.TrimPrefix(testCredential, "mirva_")) {
		t.Fatalf("collect stderr leaked credential: %q", stderr)
	}
	if _, err := os.Stat(output); err != nil {
		t.Fatalf("committed snapshot output not visible: %v", err)
	}
}

func TestEnrollCommittedWarningIsSafeAndNonZero(t *testing.T) {
	original := activateEnrollment
	defer func() { activateEnrollment = original }()
	activateEnrollment = func(context.Context, enroll.Request) error {
		return &atomicfile.CommittedError{Err: errors.New("directory sync failed " + testCredential)}
	}
	code, _, stderr := runCLI("enroll", "--config", "/tmp/enroll.json", "--output-config", "/tmp/config.json")
	if code != exitRuntime {
		t.Fatalf("enroll committed warning code = %d, want %d", code, exitRuntime)
	}
	if !strings.Contains(stderr, "committed with warning") || !strings.Contains(stderr, "durability not confirmed") {
		t.Fatalf("enroll stderr hides committed warning: %q", stderr)
	}
	if strings.Contains(stderr, strings.TrimPrefix(testCredential, "mirva_")) {
		t.Fatalf("enroll stderr leaked credential: %q", stderr)
	}
	activateEnrollment = func(context.Context, enroll.Request) error { return errors.New("rename failed") }
	code, _, stderr = runCLI("enroll", "--config", "/tmp/enroll.json", "--output-config", "/tmp/config.json")
	if code != exitRuntime || !strings.Contains(stderr, "agent enrollment failed") {
		t.Fatalf("pre-commit enroll code=%d stderr=%q", code, stderr)
	}
}

func TestEnrollmentRetryDelayAndDeferredCLI(t *testing.T) {
	if got := enrollmentRetryDelay(&enroll.RetryAfterError{RetryAfter: 42 * time.Second}); got != 42*time.Second {
		t.Fatalf("retry delay = %v", got)
	}
	if got := enrollmentRetryDelay(enroll.ErrPendingApproval); got != 10*time.Second {
		t.Fatalf("pending delay = %v", got)
	}
	if got := enrollmentRetryDelay(errors.New("other")); got != 10*time.Second {
		t.Fatalf("fallback delay = %v", got)
	}
	original := activateEnrollment
	defer func() { activateEnrollment = original }()
	activateEnrollment = func(context.Context, enroll.Request) error {
		return &enroll.RetryAfterError{RetryAfter: time.Second}
	}
	code, _, stderr := runCLI("enroll", "--config", "/tmp/enroll.json", "--output-config", "/tmp/config.json")
	if code != exitPending || !strings.Contains(stderr, "pending administrator approval") || strings.Contains(stderr, "failed") {
		t.Fatalf("deferred enroll code=%d stderr=%q", code, stderr)
	}
}

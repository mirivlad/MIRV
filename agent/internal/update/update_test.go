package update

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/mirivlad/MIRV/agent/internal/atomicfile"
	"github.com/mirivlad/MIRV/agent/internal/protocol"
)

const testRequestID = "11111111-1111-4111-8111-111111111111"

func testManifest(payload []byte) protocol.UpdateManifest {
	digest := sha256.Sum256(payload)
	return protocol.UpdateManifest{
		Version: "0.6.0", Artifact: "linux-amd64", OS: "linux", Arch: "amd64",
		SHA256: hex.EncodeToString(digest[:]), Size: int64(len(payload)),
		MinVersion: "0.5.0", KeyID: "test-key", Signature: "test-signature",
	}
}

type fakeArtifactClient struct {
	payload []byte
	err     error
}

func (client fakeArtifactClient) DownloadUpdate(_ context.Context, _ string, _ string, size int64, destination io.Writer) error {
	if client.err != nil {
		return client.err
	}
	if int64(len(client.payload)) > size {
		return errors.New("too large")
	}
	_, err := destination.Write(client.payload)
	return err
}

func TestVersionComparison(t *testing.T) {
	if !IsUpgrade("0.5.0", "0.6.0") || IsUpgrade("0.6.0", "0.6.0") || IsUpgrade("0.7.0", "0.6.0") {
		t.Fatal("basic upgrade comparison failed")
	}
	if !IsUpgrade("v0.5.0", "0.5.1") || !IsUpgrade("1.0.0-rc.1", "1.0.0") || IsUpgrade("1.0.0", "1.0.0-rc.1") {
		t.Fatal("pre-release comparison failed")
	}
	if !IsUpgrade("1.0.0-rc.9", "1.0.0-rc.10") || IsUpgrade("1.0.0-rc.10", "1.0.0-rc.9") ||
		IsUpgrade("1.0.0-rc.1", "1.0.0-rc.1") || IsUpgrade("1.0.0-rc.10", "1.0.0-rc.9") {
		t.Fatal("numeric pre-release identifier ordering failed")
	}
	if !IsUpgrade("1.0.0-alpha", "1.0.0-alpha.1") || IsUpgrade("1.0.0-alpha.1", "1.0.0-alpha") {
		t.Fatal("pre-release identifier set ordering failed")
	}
	if !IsUpgrade("1.0.0-1", "1.0.0-alpha") || IsUpgrade("1.0.0-alpha", "1.0.0-1") {
		t.Fatal("numeric pre-release identifier must sort below alphanumeric")
	}
	if !IsUpgrade("1.0.0-2", "1.0.0-10") || IsUpgrade("1.0.0-10", "1.0.0-2") {
		t.Fatal("numeric pre-release identifier ordering failed")
	}
	if IsUpgrade("bad", "1.0.0") || IsUpgrade("1.0.0", "bad") {
		t.Fatal("invalid version accepted")
	}
	if !SatisfiesMinimum("1.2.3", "1.0.0") || !SatisfiesMinimum("1.0.0", "1.0.0") || SatisfiesMinimum("0.9.0", "1.0.0") {
		t.Fatal("minimum version comparison failed")
	}
}

func TestStateStoreMachineAndReconcile(t *testing.T) {
	store := NewStore(filepath.Join(t.TempDir(), "queue.json"))
	manifest := testManifest([]byte("binary"))
	now := time.Unix(0, 0).UTC()
	record, created, err := store.Accept(testRequestID, manifest, now)
	if err != nil || !created || record.State != StateAccepted {
		t.Fatalf("Accept = %+v, %v, %v", record, created, err)
	}
	repeated, created, err := store.Accept(testRequestID, manifest, now)
	if err != nil || created || repeated.State != StateAccepted {
		t.Fatalf("idempotent Accept = %+v, %v, %v", repeated, created, err)
	}
	if _, _, err := store.Accept("22222222-2222-4222-8222-222222222222", manifest, now); !errors.Is(err, ErrUpdateInProgress) {
		t.Fatalf("concurrent update error = %v", err)
	}
	for _, state := range []string{StateDownloading, StateInstalling, StateAwaitingRestart, StateSucceeded} {
		if err := store.Advance(testRequestID, state, "", now); err != nil {
			t.Fatalf("Advance(%s): %v", state, err)
		}
	}
	if err := store.Advance(testRequestID, StateDownloading, "", now); !errors.Is(err, ErrInvalidTransition) {
		t.Fatalf("invalid transition error = %v", err)
	}
	loaded, err := store.Read()
	if err != nil || loaded.State != StateSucceeded {
		t.Fatalf("Read = %+v, %v", loaded, err)
	}

	stale := NewStore(filepath.Join(t.TempDir(), "queue.json"))
	if _, _, err := stale.Accept(testRequestID, manifest, now); err != nil {
		t.Fatal(err)
	}
	for _, state := range []string{StateDownloading, StateInstalling} {
		if err := stale.Advance(testRequestID, state, "", now); err != nil {
			t.Fatal(err)
		}
	}
	if err := stale.SetAwaitingRestart(testRequestID, now); err != nil {
		t.Fatal(err)
	}
	if err := stale.ReconcileInstalled("0.6.0", "linux-amd64", now, manifest.SHA256); err != nil {
		t.Fatal(err)
	}
	reconciled, err := stale.Read()
	if err != nil || reconciled.State != StateSucceeded {
		t.Fatalf("ReconcileInstalled = %+v, %v", reconciled, err)
	}
	if err := stale.Advance(testRequestID, StateFailed, "download_failed", now); !errors.Is(err, ErrInvalidTransition) {
		t.Fatalf("failed from terminal error = %v", err)
	}
}

func TestDownloaderVerifiesDigestAndCleansUp(t *testing.T) {
	directory := t.TempDir()
	destination := filepath.Join(directory, "update-staged")
	manifest := testManifest([]byte("binary"))
	downloader := Downloader{Client: fakeArtifactClient{payload: []byte("binary")}}
	if err := downloader.Stage(context.Background(), testRequestID, manifest, destination); err != nil {
		t.Fatal(err)
	}
	contents, err := os.ReadFile(destination)
	if err != nil || string(contents) != "binary" {
		t.Fatalf("staged contents = %q, %v", contents, err)
	}
	bad := Downloader{Client: fakeArtifactClient{payload: []byte("tamper")}}
	if err := bad.Stage(context.Background(), testRequestID, manifest, filepath.Join(directory, "bad")); !errors.Is(err, ErrChecksumMismatch) {
		t.Fatalf("tampered download error = %v", err)
	}
	matches, _ := filepath.Glob(filepath.Join(directory, ".mirv-agent-update-*"))
	if len(matches) != 0 {
		t.Fatalf("temporary staged files remain: %v", matches)
	}
	if _, err := os.Stat(filepath.Join(directory, "bad")); !os.IsNotExist(err) {
		t.Fatal("tampered artifact was published")
	}
}

type partialArtifactClient struct {
	payload []byte
	err     error
}

func (client partialArtifactClient) DownloadUpdate(_ context.Context, _ string, _ string, size int64, destination io.Writer) error {
	if _, writeErr := destination.Write(client.payload); writeErr != nil {
		return writeErr
	}
	if client.err != nil {
		return client.err
	}
	return nil
}

func TestDownloaderRejectsInterruptedOversizedAndShortDownloadsWithoutTouchingExistingStagedFile(t *testing.T) {
	payload := []byte("new-artifact")
	manifest := testManifest(payload)
	directory := t.TempDir()
	destination := filepath.Join(directory, "update-staged")
	if err := os.WriteFile(destination, []byte("previous-staged"), 0700); err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		name   string
		client partialArtifactClient
	}{
		{"interrupted", partialArtifactClient{payload: payload[:4], err: errors.New("connection reset")}},
		{"oversized", partialArtifactClient{payload: append(append([]byte{}, payload...), 'x')}},
		{"short without error", partialArtifactClient{payload: payload[:4]}},
		{"empty without error", partialArtifactClient{payload: nil}},
	}
	for _, test := range cases {
		t.Run(test.name, func(t *testing.T) {
			downloader := Downloader{Client: test.client}
			if err := downloader.Stage(context.Background(), testRequestID, manifest, destination); err == nil {
				t.Fatal("invalid download accepted")
			}
			contents, err := os.ReadFile(destination)
			if err != nil || string(contents) != "previous-staged" {
				t.Fatalf("existing staged artifact damaged: %q, %v", contents, err)
			}
			matches, _ := filepath.Glob(filepath.Join(directory, ".mirv-agent-update-*"))
			if len(matches) != 0 {
				t.Fatalf("temporary staged files remain: %v", matches)
			}
		})
	}
}

func TestManagerFailsClosedWithoutVerifierAndRunsWithInjectedVerifier(t *testing.T) {
	payload := []byte("binary")
	manifest := testManifest(payload)
	request := protocol.Request{
		RequestID: testRequestID, Kind: "update", Reason: "manual",
		Payload: mustJSON(t, manifest),
	}
	directory := t.TempDir()
	store := NewStore(filepath.Join(directory, "queue.json"))
	now := func() time.Time { return time.Unix(0, 0).UTC() }
	manager := Manager{
		Store: store, Downloader: Downloader{Client: fakeArtifactClient{payload: payload}},
		InstalledVersion: "0.5.0", Artifact: "linux-amd64", OS: "linux", Arch: "amd64", Now: now,
	}
	result, err := manager.Process(context.Background(), request)
	if err != nil || result.Outcome != "failed" || result.DetailCode != "signature_verification_unavailable" {
		t.Fatalf("unverified update result = %+v, err = %v", result, err)
	}
	if _, err := store.Read(); !os.IsNotExist(err) {
		t.Fatal("update state created for rejected unverified update")
	}

	applied := false
	manager.Verifier = VerifierFunc(func(protocol.UpdateManifest) error { return nil })
	manager.Apply = func(_ context.Context, _ string, _ protocol.UpdateManifest, staged string) error {
		applied = true
		if _, err := os.Stat(staged); err != nil {
			return err
		}
		return nil
	}
	result, err = manager.Process(context.Background(), request)
	if err != nil || !result.IsPending() || result.Outcome != OutcomeAwaitingRestart || result.DetailCode != "restart_pending" || !applied {
		t.Fatalf("applied update result = %+v, err = %v, applied = %v", result, err, applied)
	}
	state, err := store.Read()
	if err != nil || state.State != StateAwaitingRestart || state.SHA256 != manifest.SHA256 {
		t.Fatalf("post-apply state = %+v, err = %v, want awaiting_restart", state, err)
	}
	replayed, err := manager.Process(context.Background(), request)
	if err != nil || !replayed.IsPending() || replayed.Outcome != OutcomeAwaitingRestart {
		t.Fatalf("replayed pending update result = %+v, err = %v", replayed, err)
	}
	// A restart with the expected version/artifact/actual binary SHA-256
	// confirms success during startup reconciliation, then the repeated
	// request reports succeeded without re-applying.
	manager.InstalledVersion = "0.6.0"
	manager.RunningSHA256 = manifest.SHA256
	if err := manager.Reconcile(time.Unix(0, 0).UTC()); err != nil {
		t.Fatal(err)
	}
	confirmed, err := store.Read()
	if err != nil || confirmed.State != StateSucceeded {
		t.Fatalf("reconciled state = %+v, err = %v", confirmed, err)
	}
	replayed, err = manager.Process(context.Background(), request)
	if err != nil || replayed.Outcome != "succeeded" || replayed.Version != "0.6.0" {
		t.Fatalf("confirmed update result = %+v, err = %v", replayed, err)
	}
}

func TestManagerRestartMismatchIsDiagnosedAndRetryable(t *testing.T) {
	payload := []byte("binary")
	manifest := testManifest(payload)
	request := protocol.Request{
		RequestID: testRequestID, Kind: "update", Reason: "manual",
		Payload: mustJSON(t, manifest),
	}
	store := NewStore(filepath.Join(t.TempDir(), "queue.json"))
	now := func() time.Time { return time.Unix(0, 0).UTC() }
	manager := Manager{
		Store: store, Downloader: Downloader{Client: fakeArtifactClient{payload: payload}},
		Verifier:         VerifierFunc(func(protocol.UpdateManifest) error { return nil }),
		Apply:            func(context.Context, string, protocol.UpdateManifest, string) error { return nil },
		InstalledVersion: "0.5.0", Artifact: "linux-amd64", OS: "linux", Arch: "amd64", Now: now,
	}
	result, err := manager.Process(context.Background(), request)
	if err != nil || !result.IsPending() || result.Outcome != OutcomeAwaitingRestart {
		t.Fatalf("initial update result = %+v, err = %v", result, err)
	}
	// Crash/restart still running the old version: startup reconciliation
	// records a diagnostic failure rather than trusting awaiting_restart.
	if err := manager.Reconcile(time.Unix(0, 0).UTC()); err != nil {
		t.Fatal(err)
	}
	state, err := store.Read()
	if err != nil || state.State != StateFailed || state.DetailCode != "restart_mismatch" {
		t.Fatalf("mismatch state = %+v, err = %v", state, err)
	}
	replayed, err := manager.Process(context.Background(), request)
	if err != nil || replayed.Outcome != "failed" || replayed.DetailCode != "restart_mismatch" || replayed.Version != "0.5.0" {
		t.Fatalf("replayed mismatch result = %+v, err = %v", replayed, err)
	}
	// A fresh authorized request can retry after the diagnosed failure.
	retryRequest := request
	retryRequest.RequestID = "33333333-3333-4333-8333-333333333333"
	result, err = manager.Process(context.Background(), retryRequest)
	if err != nil || !result.IsPending() || result.Outcome != OutcomeAwaitingRestart {
		t.Fatalf("retry result = %+v, err = %v", result, err)
	}
	// Different artifact with the target version is also diagnosed.
	manager.Artifact = "windows-amd64"
	if err := manager.Reconcile(time.Unix(0, 0).UTC()); err != nil {
		t.Fatal(err)
	}
	state, err = store.Read()
	if err != nil || state.State != StateFailed || state.DetailCode != "artifact_mismatch" {
		t.Fatalf("artifact mismatch state = %+v, err = %v", state, err)
	}
}

func TestManagerRejectsPlatformArtifactVersionAndSignatureFailures(t *testing.T) {
	payload := []byte("binary")
	manifest := testManifest(payload)
	request := protocol.Request{RequestID: testRequestID, Kind: "update", Reason: "manual", Payload: mustJSON(t, manifest)}
	base := Manager{
		Store: NewStore(filepath.Join(t.TempDir(), "queue.json")), InstalledVersion: "0.5.0",
		Artifact: "linux-amd64", OS: "linux", Arch: "amd64",
		Verifier: VerifierFunc(func(protocol.UpdateManifest) error { return nil }),
	}
	cases := []struct {
		name   string
		mutate func(*Manager, *protocol.Request)
		detail string
	}{
		{"platform", func(m *Manager, _ *protocol.Request) { m.OS = "windows" }, "platform_mismatch"},
		{"artifact", func(m *Manager, _ *protocol.Request) { m.Artifact = "windows-amd64" }, "artifact_mismatch"},
		{"downgrade", func(m *Manager, _ *protocol.Request) { m.InstalledVersion = "0.7.0" }, "downgrade_refused"},
		{"min version", func(m *Manager, _ *protocol.Request) { m.InstalledVersion = "0.4.0" }, "min_version_not_met"},
		{"signature", func(m *Manager, _ *protocol.Request) {
			m.Verifier = VerifierFunc(func(protocol.UpdateManifest) error { return ErrSignatureInvalid })
		}, "signature_invalid"},
		{"invalid request", func(_ *Manager, c *protocol.Request) { c.Kind = "inventory" }, ""},
	}
	for _, test := range cases {
		t.Run(test.name, func(t *testing.T) {
			manager := base
			requestCopy := request
			test.mutate(&manager, &requestCopy)
			result, err := manager.Process(context.Background(), requestCopy)
			if test.detail == "" {
				if err == nil {
					t.Fatal("invalid request accepted")
				}
				return
			}
			if err != nil || result.Outcome != "failed" || result.DetailCode != test.detail {
				t.Fatalf("result = %+v, err = %v, want detail %q", result, err, test.detail)
			}
			if result.Version != manager.InstalledVersion {
				t.Fatalf("failure version = %q, want actual installed %q", result.Version, manager.InstalledVersion)
			}
		})
	}
	already := base
	already.InstalledVersion = "0.6.0"
	already.RunningSHA256 = manifest.SHA256
	result, err := already.Process(context.Background(), request)
	if err != nil || result.Outcome != "succeeded" || result.DetailCode != "already_installed" || result.Version != "0.6.0" {
		t.Fatalf("already installed result = %+v, err = %v", result, err)
	}
	if _, err := already.Store.Read(); !os.IsNotExist(err) {
		t.Fatalf("already installed update created local state: %v", err)
	}
	wrongBinary := already
	wrongBinary.RunningSHA256 = strings.Repeat("b", 64)
	result, err = wrongBinary.Process(context.Background(), request)
	if err != nil || result.Outcome != "failed" || result.DetailCode != "binary_mismatch" {
		t.Fatalf("already installed binary mismatch = %+v, err = %v", result, err)
	}
}

func TestManagerRollbackReportsActualVersion(t *testing.T) {
	payload := []byte("binary")
	manifest := testManifest(payload)
	request := protocol.Request{
		RequestID: testRequestID, Kind: "update", Reason: "manual",
		Payload: mustJSON(t, manifest),
	}
	manager := Manager{
		Store:      NewStore(filepath.Join(t.TempDir(), "queue.json")),
		Downloader: Downloader{Client: fakeArtifactClient{payload: payload}},
		Verifier:   VerifierFunc(func(protocol.UpdateManifest) error { return nil }),
		Apply: func(context.Context, string, protocol.UpdateManifest, string) error {
			return ErrRolledBack
		},
		InstalledVersion: "0.5.0", Artifact: "linux-amd64", OS: "linux", Arch: "amd64",
		Now: func() time.Time { return time.Unix(0, 0).UTC() },
	}
	result, err := manager.Process(context.Background(), request)
	if err != nil || result.Outcome != "rolled_back" || result.DetailCode != "rollback_completed" || result.Version != "0.5.0" {
		t.Fatalf("rollback result = %+v, err = %v", result, err)
	}
	replayed, err := manager.Process(context.Background(), request)
	if err != nil || replayed != result {
		t.Fatalf("replayed rollback result = %+v, err = %v", replayed, err)
	}
}

func TestReadHandoffStrict(t *testing.T) {
	manifest := testManifest([]byte("binary"))
	path := filepath.Join(t.TempDir(), "request.json")
	raw := mustJSON(t, Handoff{RequestID: testRequestID, Manifest: manifest})
	if err := os.WriteFile(path, raw, 0600); err != nil {
		t.Fatal(err)
	}
	handoff, err := ReadHandoff(path)
	if err != nil || handoff.RequestID != testRequestID {
		t.Fatalf("ReadHandoff = %+v, %v", handoff, err)
	}
	if err := os.WriteFile(path, []byte(`{"request_id":"`+testRequestID+`","manifest":{},"extra":1}`), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadHandoff(path); !errors.Is(err, ErrInvalidRequest) {
		t.Fatalf("unknown field error = %v", err)
	}
	if err := os.WriteFile(path, []byte(strings.Repeat("x", 20*1024)), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadHandoff(path); !errors.Is(err, ErrInvalidRequest) {
		t.Fatalf("oversized handoff error = %v", err)
	}
}

func mustJSON(t *testing.T, value any) json.RawMessage {
	t.Helper()
	raw, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func TestUpdateStorePropagatesCommittedWarningsWithVisibleState(t *testing.T) {
	store := NewStore(filepath.Join(t.TempDir(), "queue.json"))
	manifest := testManifest([]byte("binary"))
	now := time.Unix(0, 0).UTC()
	store.writeFile = func(target string, data []byte, mode os.FileMode) error {
		if err := os.WriteFile(target, data, mode); err != nil {
			return err
		}
		return &atomicfile.CommittedError{Err: errors.New("directory sync failed")}
	}
	record, accepted, err := store.Accept(testRequestID, manifest, now)
	if err == nil || !atomicfile.Committed(err) {
		t.Fatalf("Accept error = %v, want committed warning", err)
	}
	_ = record
	_ = accepted
	persisted, readErr := store.Read()
	if readErr != nil || persisted.RequestID != testRequestID || persisted.State != StateAccepted {
		t.Fatalf("committed update state not visible: %+v, %v", persisted, readErr)
	}
	err = store.Advance(testRequestID, StateFailed, "download_failed", now)
	if err == nil || !atomicfile.Committed(err) {
		t.Fatalf("Advance error = %v, want committed warning", err)
	}
	persisted, readErr = store.Read()
	if readErr != nil || persisted.State != StateFailed || persisted.DetailCode != "download_failed" {
		t.Fatalf("committed advanced state not visible: %+v, %v", persisted, readErr)
	}
}

func TestUpdateManagerDoesNotHideStateCommitWarnings(t *testing.T) {
	manifest := testManifest([]byte("binary"))
	request := protocol.Request{
		RequestID: testRequestID, Kind: "update", Reason: "manual",
		Payload: mustJSON(t, manifest),
	}
	store := NewStore(filepath.Join(t.TempDir(), "queue.json"))
	var writeCount int
	store.writeFile = func(target string, data []byte, mode os.FileMode) error {
		if err := os.WriteFile(target, data, mode); err != nil {
			return err
		}
		writeCount++
		// Fail directory sync only for the terminal success write.
		if writeCount >= 4 {
			return &atomicfile.CommittedError{Err: errors.New("directory sync failed")}
		}
		return nil
	}
	manager := Manager{
		Store: store, Verifier: VerifierFunc(func(protocol.UpdateManifest) error { return nil }),
		Downloader:       Downloader{Client: fakeArtifactClient{payload: []byte("binary")}},
		Apply:            func(context.Context, string, protocol.UpdateManifest, string) error { return nil },
		InstalledVersion: "0.5.0", Artifact: "linux-amd64", OS: "linux", Arch: "amd64",
		Now: func() time.Time { return time.Unix(0, 0).UTC() },
	}
	result, err := manager.Process(context.Background(), request)
	if err == nil || !atomicfile.Committed(err) {
		t.Fatalf("Process result=%+v err=%v, want committed warning surfaced", result, err)
	}
	if result.Outcome == "succeeded" {
		t.Fatalf("Process reported success despite sync failure: %+v", result)
	}
	// Failure-path state advance must also surface a committed warning rather
	// than being discarded.
	failStore := NewStore(filepath.Join(t.TempDir(), "queue.json"))
	failWrites := 0
	failStore.writeFile = func(target string, data []byte, mode os.FileMode) error {
		if err := os.WriteFile(target, data, mode); err != nil {
			return err
		}
		failWrites++
		if failWrites >= 2 {
			return &atomicfile.CommittedError{Err: errors.New("directory sync failed")}
		}
		return nil
	}
	failManager := Manager{
		Store: failStore, Verifier: VerifierFunc(func(protocol.UpdateManifest) error { return nil }),
		InstalledVersion: "0.5.0", Artifact: "linux-amd64", OS: "linux", Arch: "amd64",
		Now: func() time.Time { return time.Unix(0, 0).UTC() },
	}
	result, err = failManager.Process(context.Background(), request)
	if err == nil || !atomicfile.Committed(err) {
		t.Fatalf("failure-path Process result=%+v err=%v, want committed warning", result, err)
	}
}

func TestReadHandoffRejectsNonRegularEmptyAndSymlinkPaths(t *testing.T) {
	directory := t.TempDir()
	manifest := testManifest([]byte("binary"))
	validPath := filepath.Join(directory, "request.json")
	raw := mustJSON(t, Handoff{RequestID: testRequestID, Manifest: manifest})
	if err := os.WriteFile(validPath, raw, 0600); err != nil {
		t.Fatal(err)
	}
	emptyPath := filepath.Join(directory, "empty.json")
	if err := os.WriteFile(emptyPath, nil, 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadHandoff(emptyPath); !errors.Is(err, ErrInvalidRequest) {
		t.Fatalf("empty handoff error = %v", err)
	}
	if _, err := ReadHandoff(directory); !errors.Is(err, ErrInvalidRequest) {
		t.Fatalf("directory handoff error = %v", err)
	}
	if runtime.GOOS != "windows" {
		linkPath := filepath.Join(directory, "request-link.json")
		if err := os.Symlink(validPath, linkPath); err != nil {
			t.Fatal(err)
		}
		if _, err := ReadHandoff(linkPath); !errors.Is(err, ErrInvalidRequest) {
			t.Fatalf("symlink handoff error = %v", err)
		}
	}
}

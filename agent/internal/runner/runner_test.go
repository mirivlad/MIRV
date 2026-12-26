package runner

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/mirivlad/MIRV/agent/internal/atomicfile"
	"github.com/mirivlad/MIRV/agent/internal/config"
	"github.com/mirivlad/MIRV/agent/internal/health"
	"github.com/mirivlad/MIRV/agent/internal/lastcollection"
	"github.com/mirivlad/MIRV/agent/internal/protocol"
	agentSchedule "github.com/mirivlad/MIRV/agent/internal/schedule"
	"github.com/mirivlad/MIRV/agent/internal/snapshot"
	"github.com/mirivlad/MIRV/agent/internal/transport"
	"github.com/mirivlad/MIRV/agent/internal/update"
)

const (
	testAgentID    = "11111111-1111-4111-8111-111111111111"
	testOrgID      = "22222222-2222-4222-8222-222222222222"
	testRequestID  = "44444444-4444-4444-8444-444444444444"
	testRequestID2 = "55555555-5555-4555-8555-555555555555"
	testSampleID   = "66666666-6666-4666-8666-666666666666"
	testCredential = "mirva_AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
)

type fakeAPI struct {
	pullFn         func(context.Context, int) (protocol.RemoteConfig, bool, error)
	uploadFn       func(context.Context, []byte) (transport.SnapshotReceipt, transport.Outcome, error)
	resultFn       func(context.Context, string, string, json.RawMessage, string, string) error
	diagnosticsFn  func(context.Context, protocol.DiagnosticReport) error
	pullSince      []int
	uploads        [][]byte
	resultIDs      []string
	resultStates   []string
	resultCodes    []string
	resultMessages []string
	resultBodies   [][]byte
	diagnostics    []protocol.DiagnosticReport
}

func (api *fakeAPI) PullConfig(ctx context.Context, since int) (protocol.RemoteConfig, bool, error) {
	api.pullSince = append(api.pullSince, since)
	if api.pullFn != nil {
		return api.pullFn(ctx, since)
	}
	return protocol.RemoteConfig{}, false, nil
}

func (api *fakeAPI) UploadSnapshot(ctx context.Context, snapshot []byte) (transport.SnapshotReceipt, transport.Outcome, error) {
	api.uploads = append(api.uploads, append([]byte(nil), snapshot...))
	if api.uploadFn != nil {
		return api.uploadFn(ctx, snapshot)
	}
	return transport.SnapshotReceipt{SampleID: testSampleID, Status: "accepted"}, transport.Accepted, nil
}

func (api *fakeAPI) RequestResult(ctx context.Context, requestID, state string, result json.RawMessage, errorCode, errorMessage string) error {
	api.resultIDs = append(api.resultIDs, requestID)
	api.resultStates = append(api.resultStates, state)
	api.resultCodes = append(api.resultCodes, errorCode)
	api.resultMessages = append(api.resultMessages, errorMessage)
	api.resultBodies = append(api.resultBodies, append([]byte(nil), result...))
	if api.resultFn != nil {
		return api.resultFn(ctx, requestID, state, result, errorCode, errorMessage)
	}
	return nil
}

func (api *fakeAPI) SendDiagnostics(ctx context.Context, report protocol.DiagnosticReport) error {
	api.diagnostics = append(api.diagnostics, report)
	if api.diagnosticsFn != nil {
		return api.diagnosticsFn(ctx, report)
	}
	return nil
}

type fakeCollector struct {
	raw []byte
	err error
}

type failingOnceCollector struct {
	message string
	failed  bool
}

func (collector *failingOnceCollector) CollectRaw(ctx context.Context, source, agentID string) ([]byte, error) {
	if !collector.failed {
		collector.failed = true
		return nil, errors.New(collector.message)
	}
	return fakeCollector{}.CollectRaw(ctx, source, agentID)
}

func (collector fakeCollector) CollectRaw(_ context.Context, source, agentID string) ([]byte, error) {
	if collector.err != nil {
		return nil, collector.err
	}
	if collector.raw != nil {
		return collector.raw, nil
	}
	snapshot, err := protocol.NewMinimalSnapshot(source, agentID, "host-1", "0.5.0", "1.0.0", "linux", time.Unix(0, 0).UTC(), testSampleID)
	if err != nil {
		return nil, err
	}
	return protocol.MarshalSnapshot(snapshot)
}

type testEnvironment struct {
	runner *Runner
	api    *fakeAPI
	store  *snapshot.Store
	config config.Config
	now    time.Time
}

func newEnvironment(t *testing.T, mutate func(*config.Config), collector HostCollector, updater Updater) *testEnvironment {
	t.Helper()
	directory := t.TempDir()
	configuration := config.Config{
		ServerURL: "https://mirv.example.test", AgentID: testAgentID, OrgID: testOrgID,
		Credential: testCredential, QueuePath: filepath.Join(directory, "queue.json"),
		ConfigRevision: 1, VerifyTLS: true, Enabled: true,
		LogLevel: config.DefaultLogLevel,
	}
	if mutate != nil {
		mutate(&configuration)
	}
	persistentStore, err := snapshot.Open(configuration.QueuePath)
	if err != nil {
		t.Fatal(err)
	}
	environment := &testEnvironment{api: &fakeAPI{}, store: persistentStore, config: configuration, now: time.Unix(1000, 0).UTC()}
	if collector == nil {
		collector = fakeCollector{}
	}
	agentRunner, err := New(Dependencies{
		Snapshot: persistentStore, API: environment.api, Collector: collector,
		Config: configuration, ConfigPath: filepath.Join(directory, "config.json"),
		Version: "0.5.0", Commit: "abc", Artifact: "linux-amd64",
		Now: func() time.Time { return environment.now }, Updater: updater,
	})
	if err != nil {
		t.Fatal(err)
	}
	environment.runner = agentRunner
	return environment
}

func remoteConfig(revision int, requests ...protocol.Request) protocol.RemoteConfig {
	if requests == nil {
		requests = []protocol.Request{}
	}
	return protocol.RemoteConfig{
		ConfigRevision: revision, ServerTime: "2026-12-20T00:00:00Z",
		Requests: requests,
		Limits:   protocol.Limits{PollSeconds: 60, SnapshotBytes: 4 << 20, ResultBytes: 65536},
	}
}

func TestCyclePersistsRemoteConfigCollectsAndDelivers(t *testing.T) {
	environment := newEnvironment(t, nil, nil, nil)
	environment.api.pullFn = func(_ context.Context, _ int) (protocol.RemoteConfig, bool, error) {
		return remoteConfig(2), true, nil
	}
	if err := environment.runner.Cycle(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(environment.api.uploads) != 1 {
		t.Fatalf("uploads=%d", len(environment.api.uploads))
	}
	if environment.store.Current() == nil {
		t.Fatal("current snapshot missing from store")
	}
	configuration, err := config.Load(filepath.Join(filepath.Dir(environment.config.QueuePath), "config.json"))
	if err != nil {
		t.Fatal(err)
	}
	if configuration.ConfigRevision != 2 {
		t.Fatalf("persisted revision = %d, want 2", configuration.ConfigRevision)
	}
	if _, err := os.Stat(filepath.Join(filepath.Dir(environment.config.QueuePath), "last-collection.json")); err != nil {
		t.Fatalf("last collection not persisted: %v", err)
	}
	if runtime.GOOS != "windows" {
		info, err := os.Stat(filepath.Join(filepath.Dir(environment.config.QueuePath), "config.json"))
		if err != nil || info.Mode().Perm() != 0600 {
			t.Fatalf("persisted config permissions: %v, %v", info, err)
		}
	}
	status, err := health.New(environment.config.QueuePath).Read()
	if err != nil || status.State != "accepted" || status.QueueCount != 1 {
		t.Fatalf("health = %+v, %v", status, err)
	}
	metadata, err := protocol.ParseSnapshotMetadata(environment.api.uploads[0])
	if err != nil || metadata.Source != "agent" || metadata.AgentID == nil || *metadata.AgentID != testAgentID {
		t.Fatalf("uploaded snapshot metadata = %+v, %v", metadata, err)
	}
}

func TestAuthenticationFailuresPauseDeliveryFor401And403(t *testing.T) {
	for _, authErr := range []error{transport.ErrAuthentication, transport.ErrForbidden} {
		t.Run(authErr.Error(), func(t *testing.T) {
			environment := newEnvironment(t, nil, nil, nil)
			environment.api.uploadFn = func(context.Context, []byte) (transport.SnapshotReceipt, transport.Outcome, error) {
				return transport.SnapshotReceipt{}, transport.Authentication, authErr
			}
			if err := environment.runner.Cycle(context.Background()); !errors.Is(err, ErrAuthentication) {
				t.Fatalf("cycle error = %v, want ErrAuthentication", err)
			}
			if environment.store.Current() == nil {
				t.Fatal("snapshot removed from store after authentication failure")
			}
			status, err := health.New(environment.config.QueuePath).Read()
			if err != nil || status.State != "authentication_error" || status.QueueCount != 1 {
				t.Fatalf("health = %+v, %v", status, err)
			}
			uploads := len(environment.api.uploads)
			if err := environment.runner.Cycle(context.Background()); !errors.Is(err, ErrAuthentication) {
				t.Fatalf("paused cycle error = %v, want ErrAuthentication", err)
			}
			if len(environment.api.uploads) != uploads {
				t.Fatal("paused agent contacted server again before poll interval")
			}
		})
	}
}

func TestPullConfigForbiddenPausesAgent(t *testing.T) {
	environment := newEnvironment(t, nil, nil, nil)
	environment.api.pullFn = func(context.Context, int) (protocol.RemoteConfig, bool, error) {
		return protocol.RemoteConfig{}, false, transport.ErrForbidden
	}
	if err := environment.runner.Cycle(context.Background()); !errors.Is(err, ErrAuthentication) {
		t.Fatalf("cycle error = %v, want ErrAuthentication", err)
	}
	status, err := health.New(environment.config.QueuePath).Read()
	if err != nil || status.State != "authentication_error" {
		t.Fatalf("health = %+v, %v", status, err)
	}
}

func TestRedeliveryKeepsSingleSnapshotWithoutDuplicates(t *testing.T) {
	environment := newEnvironment(t, nil, nil, nil)
	environment.api.pullFn = func(context.Context, int) (protocol.RemoteConfig, bool, error) {
		return remoteConfig(1), false, nil
	}
	environment.api.uploadFn = func(context.Context, []byte) (transport.SnapshotReceipt, transport.Outcome, error) {
		return transport.SnapshotReceipt{}, transport.Retry, errors.New("network down")
	}
	if err := environment.runner.Cycle(context.Background()); !errors.Is(err, ErrDeliveryPending) {
		t.Fatalf("retry cycle error = %v, want ErrDeliveryPending", err)
	}
	if environment.store.Current() == nil {
		t.Fatal("current snapshot missing after delivery retry")
	}
	if _, err := os.Stat(filepath.Join(filepath.Dir(environment.config.QueuePath), "quarantine.json")); err == nil {
		t.Fatal("quarantine.json must not exist")
	}
	// While the server is unreachable the same actual snapshot is
	// redelivered on every cycle: no new snapshot and no duplicates.
	if err := environment.runner.Cycle(context.Background()); !errors.Is(err, ErrDeliveryPending) {
		t.Fatalf("redelivery retry cycle error = %v, want ErrDeliveryPending", err)
	}
	if len(environment.api.uploads) != 2 {
		t.Fatalf("redelivery attempts=%d, want repeated redelivery of the same snapshot", len(environment.api.uploads))
	}
	if string(environment.api.uploads[1]) != string(environment.api.uploads[0]) {
		t.Fatal("redelivery uploaded a different snapshot instead of the current actual one")
	}
	if environment.store.Current() == nil {
		t.Fatal("current snapshot missing after repeated redelivery retry")
	}
	environment.api.uploadFn = func(context.Context, []byte) (transport.SnapshotReceipt, transport.Outcome, error) {
		return transport.SnapshotReceipt{SampleID: testSampleID, Status: "accepted"}, transport.Accepted, nil
	}
	if err := environment.runner.Cycle(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(environment.api.uploads) != 3 {
		t.Fatalf("uploads=%d, want redelivery of the same actual snapshot", len(environment.api.uploads))
	}
	if environment.store.Current() == nil {
		t.Fatal("current snapshot missing after redelivery")
	}
	uploads := len(environment.api.uploads)
	if err := environment.runner.Cycle(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(environment.api.uploads) != uploads {
		t.Fatal("delivered snapshot was uploaded again without a new snapshot")
	}
}

func TestPermanentRejectionDropsSnapshotWithoutQuarantine(t *testing.T) {
	environment := newEnvironment(t, nil, nil, nil)
	environment.api.pullFn = func(context.Context, int) (protocol.RemoteConfig, bool, error) {
		return remoteConfig(1), false, nil
	}
	environment.api.uploadFn = func(context.Context, []byte) (transport.SnapshotReceipt, transport.Outcome, error) {
		return transport.SnapshotReceipt{}, transport.Permanent, errors.New("rejected")
	}
	if err := environment.runner.Cycle(context.Background()); err != nil {
		t.Fatal(err)
	}
	if environment.store.Current() != nil {
		t.Fatal("rejected snapshot still stored")
	}
	if _, err := os.Stat(filepath.Join(filepath.Dir(environment.config.QueuePath), "quarantine.json")); err == nil {
		t.Fatal("quarantine.json must not exist")
	}
	status, err := health.New(environment.config.QueuePath).Read()
	if err != nil || status.State != "rejected" || status.LastErrorCode != "snapshot_rejected" {
		t.Fatalf("health = %+v, %v", status, err)
	}
}

func TestRequestProcessingSequentialResults(t *testing.T) {
	environment := newEnvironment(t, nil, nil, nil)
	inventory := protocol.Request{RequestID: testRequestID, Kind: "inventory", Reason: "enroll", Payload: json.RawMessage(`{}`)}
	configRequest := protocol.Request{RequestID: testRequestID2, Kind: "config", Reason: "manual", Payload: json.RawMessage(`{}`)}
	environment.api.pullFn = func(_ context.Context, _ int) (protocol.RemoteConfig, bool, error) {
		return remoteConfig(3, inventory, configRequest), true, nil
	}
	if err := environment.runner.Cycle(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(environment.api.resultIDs) != 2 || environment.api.resultIDs[0] != testRequestID || environment.api.resultIDs[1] != testRequestID2 {
		t.Fatalf("result ids = %+v", environment.api.resultIDs)
	}
	if len(environment.api.resultStates) != 2 || environment.api.resultStates[0] != "succeeded" || environment.api.resultStates[1] != "succeeded" {
		t.Fatalf("result states = %+v", environment.api.resultStates)
	}
	var inventoryResult map[string]string
	if err := json.Unmarshal(environment.api.resultBodies[0], &inventoryResult); err != nil {
		t.Fatal(err)
	}
	if inventoryResult["sample_id"] != testSampleID || inventoryResult["snapshot_status"] != "accepted" {
		t.Fatalf("inventory result = %+v", inventoryResult)
	}
	var configResult map[string]int
	if err := json.Unmarshal(environment.api.resultBodies[1], &configResult); err != nil || configResult["config_revision"] != 3 {
		t.Fatalf("config result = %+v, %v", configResult, err)
	}
	if len(environment.api.uploads) != 1 {
		t.Fatalf("uploads=%d, want one snapshot for the inventory request", len(environment.api.uploads))
	}
}

func TestRepeatedInventoryRequestWithSameUUIDCollectsFreshState(t *testing.T) {
	environment := newEnvironment(t, nil, nil, nil)
	secondSampleID := "77777777-7777-4777-8777-777777777777"
	snapshots := [][]byte{
		snapshotRawForTest(t, testSampleID),
		snapshotRawForTest(t, secondSampleID),
	}
	collector := &sliceCollector{raws: snapshots}
	environment.runner.collector = collector
	inventory := protocol.Request{RequestID: testRequestID, Kind: "inventory", Reason: "manual", Payload: json.RawMessage(`{}`)}
	environment.api.pullFn = func(context.Context, int) (protocol.RemoteConfig, bool, error) {
		return remoteConfig(2, inventory), true, nil
	}
	environment.api.uploadFn = func(_ context.Context, raw []byte) (transport.SnapshotReceipt, transport.Outcome, error) {
		metadata, err := protocol.ParseSnapshotMetadata(raw)
		if err != nil {
			return transport.SnapshotReceipt{}, transport.Permanent, err
		}
		return transport.SnapshotReceipt{SampleID: metadata.SampleID, Status: "accepted"}, transport.Accepted, nil
	}
	resultAttempts := 0
	environment.api.resultFn = func(context.Context, string, string, json.RawMessage, string, string) error {
		resultAttempts++
		if resultAttempts == 1 {
			return errors.New("temporary result delivery failure")
		}
		return nil
	}
	if err := environment.runner.Cycle(context.Background()); err == nil {
		t.Fatal("first cycle succeeded despite result delivery failure")
	}
	if collector.calls != 1 || len(environment.api.uploads) != 1 {
		t.Fatalf("first delivery calls=%d uploads=%d", collector.calls, len(environment.api.uploads))
	}
	// The server redelivers the still-running inventory request with the same
	// UUID. It means a new collection of current state, not a cached result.
	environment.now = environment.now.Add(61 * time.Second)
	if err := environment.runner.Cycle(context.Background()); err != nil {
		t.Fatal(err)
	}
	if collector.calls != 2 || len(environment.api.uploads) != 2 {
		t.Fatalf("repeated same-UUID request calls=%d uploads=%d, want fresh collection", collector.calls, len(environment.api.uploads))
	}
	first, err := protocol.ParseSnapshotMetadata(environment.api.uploads[0])
	if err != nil {
		t.Fatal(err)
	}
	second, err := protocol.ParseSnapshotMetadata(environment.api.uploads[1])
	if err != nil {
		t.Fatal(err)
	}
	if first.SampleID != testSampleID || second.SampleID != secondSampleID || first.SampleID == second.SampleID {
		t.Fatalf("sample ids = %q, %q; want fresh collection with new id", first.SampleID, second.SampleID)
	}
	if len(environment.api.resultIDs) != 2 || environment.api.resultIDs[1] != testRequestID ||
		environment.api.resultStates[1] != "succeeded" {
		t.Fatalf("repeated request results ids=%+v states=%+v", environment.api.resultIDs, environment.api.resultStates)
	}
	var result map[string]string
	if err := json.Unmarshal(environment.api.resultBodies[1], &result); err != nil {
		t.Fatal(err)
	}
	if result["sample_id"] != secondSampleID || result["snapshot_status"] != "accepted" {
		t.Fatalf("repeated request result = %+v, want latest sample", result)
	}
	if string(environment.store.Current()) != string(snapshots[1]) {
		t.Fatal("store current is not the fresh snapshot")
	}
	if environment.runner.hasPendingDelivery() {
		t.Fatal("fresh snapshot still pending after acceptance")
	}
}

func TestRequestResultUnavailableAndConflictAreIgnored(t *testing.T) {
	for _, resultErr := range []error{transport.ErrRequestUnavailable, transport.ErrRequestConflict} {
		t.Run(resultErr.Error(), func(t *testing.T) {
			environment := newEnvironment(t, nil, nil, nil)
			diagnostics := protocol.Request{RequestID: testRequestID, Kind: "diagnostics", Reason: "manual", Payload: json.RawMessage(`{"checks":["version"]}`)}
			environment.api.pullFn = func(_ context.Context, _ int) (protocol.RemoteConfig, bool, error) {
				return remoteConfig(2, diagnostics), true, nil
			}
			environment.api.resultFn = func(context.Context, string, string, json.RawMessage, string, string) error {
				return resultErr
			}
			if err := environment.runner.Cycle(context.Background()); err != nil {
				t.Fatalf("cycle error = %v, want ignored result conflict/unavailable", err)
			}
			if len(environment.api.diagnostics) != 1 {
				t.Fatal("request was not executed before result retirement")
			}
		})
	}
}

func TestInvalidRequestReportsFailedResult(t *testing.T) {
	environment := newEnvironment(t, nil, nil, nil)
	environment.api.resultFn = func(_ context.Context, requestID, state string, result json.RawMessage, errorCode, _ string) error {
		if requestID != testRequestID || state != "failed" || errorCode != "invalid_request" || len(result) != 0 {
			t.Fatalf("invalid request result id=%q state=%q code=%q result=%s", requestID, state, errorCode, result)
		}
		return nil
	}
	invalid := protocol.Request{RequestID: testRequestID, Kind: "inventory", Reason: "manual", Payload: json.RawMessage(`{"unknown":true}`)}
	if err := environment.runner.processRequest(context.Background(), invalid); err != nil {
		t.Fatal(err)
	}
	if len(environment.api.resultStates) != 1 || len(environment.api.uploads) != 0 {
		t.Fatalf("invalid request states=%+v uploads=%d", environment.api.resultStates, len(environment.api.uploads))
	}
}

func TestDiagnosticsRequestAndRedactedCollectionError(t *testing.T) {
	environment := newEnvironment(t, nil, nil, nil)
	diagnostics := protocol.Request{RequestID: testRequestID, Kind: "diagnostics", Reason: "manual", Payload: json.RawMessage(`{"checks":["version","queue_size"]}`)}
	environment.api.pullFn = func(_ context.Context, _ int) (protocol.RemoteConfig, bool, error) {
		return remoteConfig(2, diagnostics), true, nil
	}
	if err := environment.runner.Cycle(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(environment.api.diagnostics) != 1 || !environment.api.diagnostics[0].ServerReachable || environment.api.diagnostics[0].QueueSize != 0 {
		t.Fatalf("diagnostics reports = %+v", environment.api.diagnostics)
	}
	if len(environment.api.resultStates) != 1 || environment.api.resultStates[0] != "succeeded" {
		t.Fatalf("diagnostics result = %+v", environment.api.resultStates)
	}

	secretCollector := &failingOnceCollector{message: "collect failed credential " + testCredential}
	environment2 := newEnvironment(t, nil, secretCollector, nil)
	inventory := protocol.Request{RequestID: testRequestID, Kind: "inventory", Reason: "manual", Payload: json.RawMessage(`{}`)}
	environment2.api.pullFn = func(_ context.Context, _ int) (protocol.RemoteConfig, bool, error) {
		return remoteConfig(2, inventory), true, nil
	}
	environment2.api.resultFn = func(_ context.Context, _ string, state string, _ json.RawMessage, code, message string) error {
		if strings.Contains(message, strings.TrimPrefix(testCredential, "mirva_")) {
			t.Fatalf("request error leaked credential: %q", message)
		}
		if state != "failed" || code != "collection_failed" {
			t.Fatalf("unexpected failed result state=%q code=%q", state, code)
		}
		return nil
	}
	if err := environment2.runner.Cycle(context.Background()); err != nil {
		t.Fatal(err)
	}
}

func TestUpdateRequestScaffoldOutcomes(t *testing.T) {
	manifest := protocol.UpdateManifest{
		Version: "0.6.0", Artifact: "linux-amd64", OS: "linux", Arch: "amd64",
		SHA256: strings.Repeat("a", 64), Size: 10, MinVersion: "0.5.0", KeyID: "k1", Signature: "sig",
	}
	raw, err := json.Marshal(manifest)
	if err != nil {
		t.Fatal(err)
	}
	request := protocol.Request{RequestID: testRequestID, Kind: "update", Reason: "manual", Payload: raw}
	updater := updateManagerStub{result: update.Result{Version: "0.6.0", Outcome: "failed", DetailCode: "signature_verification_unavailable"}}
	environment := newEnvironment(t, nil, nil, updater)
	environment.api.pullFn = func(_ context.Context, _ int) (protocol.RemoteConfig, bool, error) {
		return remoteConfig(2, request), true, nil
	}
	if err := environment.runner.Cycle(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(environment.api.resultStates) != 1 || environment.api.resultStates[0] != "succeeded" {
		t.Fatalf("update request state = %+v", environment.api.resultStates)
	}
	if !strings.Contains(string(environment.api.resultBodies[0]), "signature_verification_unavailable") {
		t.Fatalf("update result = %s", environment.api.resultBodies[0])
	}

	environment2 := newEnvironment(t, nil, nil, nil)
	environment2.api.pullFn = func(_ context.Context, _ int) (protocol.RemoteConfig, bool, error) {
		return remoteConfig(2, request), true, nil
	}
	environment2.api.resultFn = func(_ context.Context, _ string, state string, _ json.RawMessage, code, _ string) error {
		if state != "failed" || code != "update_unavailable" {
			t.Fatalf("nil updater state=%q code=%q", state, code)
		}
		return nil
	}
	if err := environment2.runner.Cycle(context.Background()); err != nil {
		t.Fatal(err)
	}
}

type updateManagerStub struct {
	result update.Result
	err    error
}

func (stub updateManagerStub) Process(context.Context, protocol.Request) (update.Result, error) {
	return stub.result, stub.err
}

func TestDisabledAgentDoesNotCollectOrDeliver(t *testing.T) {
	environment := newEnvironment(t, func(configuration *config.Config) { configuration.Enabled = false }, nil, nil)
	environment.api.pullFn = func(context.Context, int) (protocol.RemoteConfig, bool, error) {
		return protocol.RemoteConfig{}, false, nil
	}
	if err := environment.runner.Cycle(context.Background()); !errors.Is(err, ErrDisabled) {
		t.Fatalf("disabled cycle error = %v, want ErrDisabled", err)
	}
	if len(environment.api.uploads) != 0 {
		t.Fatal("disabled agent uploaded a snapshot")
	}
	status, err := health.New(environment.config.QueuePath).Read()
	if err != nil || status.State != "disabled" {
		t.Fatalf("health = %+v, %v", status, err)
	}
}

func TestIntervalScheduleFallbackCollectsWhileServerUnavailable(t *testing.T) {
	interval := 300
	environment := newEnvironment(t, func(configuration *config.Config) {
		configuration.Schedule = &protocol.Schedule{
			ID: testRequestID, ScopeType: "agent", Kind: "interval",
			IntervalSeconds: &interval, Timezone: "UTC", Enabled: true,
		}
	}, nil, nil)
	environment.api.pullFn = func(context.Context, int) (protocol.RemoteConfig, bool, error) {
		return protocol.RemoteConfig{}, false, errors.New("network down")
	}
	if err := environment.runner.Cycle(context.Background()); err == nil {
		t.Fatal("expected refresh error while server is unavailable")
	}
	if len(environment.api.uploads) != 1 || environment.store.Current() == nil {
		t.Fatalf("fallback collection uploads=%d current=%v", len(environment.api.uploads), environment.store.Current() != nil)
	}
	environment.now = environment.now.Add(299 * time.Second)
	if err := environment.runner.Cycle(context.Background()); err == nil {
		t.Fatal("expected refresh error")
	}
	if len(environment.api.uploads) != 1 {
		t.Fatal("fallback collected before cached interval elapsed")
	}
	environment.now = environment.now.Add(time.Second)
	if err := environment.runner.Cycle(context.Background()); err != nil {
		t.Fatalf("cycle at interval due without config poll: %v", err)
	}
	if len(environment.api.uploads) != 2 {
		t.Fatalf("fallback did not collect at cached interval: uploads=%d", len(environment.api.uploads))
	}
}

func TestDisabledScheduleOverrideSuppressesFallbackCollection(t *testing.T) {
	interval := 60
	scopeID := testOrgID
	environment := newEnvironment(t, func(configuration *config.Config) {
		configuration.Schedule = &protocol.Schedule{
			ID: testRequestID, ScopeType: "org", ScopeID: &scopeID, Kind: "interval",
			IntervalSeconds: &interval, Timezone: "UTC", Enabled: false,
		}
	}, nil, nil)
	if err := environment.runner.Cycle(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(environment.api.uploads) != 0 || environment.store.Current() != nil {
		t.Fatalf("disabled schedule collected: uploads=%d current=%v", len(environment.api.uploads), environment.store.Current() != nil)
	}
}

func TestCachedRemoteCronScheduleFallbackAndJitter(t *testing.T) {
	environment := newEnvironment(t, nil, nil, nil)
	cron := "0 0 * * *"
	jitter := 120
	scopeID := testOrgID
	remote := remoteConfig(2)
	remote.Schedule = &protocol.Schedule{
		ID: testRequestID, ScopeType: "org", ScopeID: &scopeID, Kind: "cron",
		Cron: &cron, Timezone: "Europe/Moscow", JitterSeconds: jitter, Enabled: true,
	}
	var failPull bool
	environment.api.pullFn = func(context.Context, int) (protocol.RemoteConfig, bool, error) {
		if failPull {
			return protocol.RemoteConfig{}, false, errors.New("server down")
		}
		return remote, true, nil
	}
	if err := environment.runner.Cycle(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(environment.api.uploads) != 1 {
		t.Fatalf("initial collection uploads=%d", len(environment.api.uploads))
	}
	persisted, err := config.Load(filepath.Join(filepath.Dir(environment.config.QueuePath), "config.json"))
	if err != nil || persisted.Schedule == nil || persisted.Schedule.Kind != "cron" || *persisted.Schedule.Cron != cron {
		t.Fatalf("cached schedule not persisted: %+v, %v", persisted.Schedule, err)
	}
	// 1970-01-02 00:00 MSK = 1970-01-01 21:00 UTC.
	candidate := time.Date(1970, 1, 1, 21, 0, 0, 0, time.UTC)
	spec := agentSchedule.Spec{
		ID: testRequestID, ScopeType: "org", ScopeID: testOrgID, AgentID: testAgentID,
		Kind: "cron", Cron: cron, Timezone: "Europe/Moscow", JitterSeconds: jitter, Enabled: true,
	}
	jitterDelay := spec.Jitter(candidate)
	failPull = true
	environment.now = candidate.Add(jitterDelay - time.Second)
	if environment.runner.collectionDue() {
		t.Fatal("cron fallback due before deterministic jitter elapsed")
	}
	environment.now = candidate.Add(jitterDelay)
	if !environment.runner.collectionDue() {
		t.Fatal("cron fallback not due after deterministic jitter elapsed")
	}
	// The config poll fails while the server is down, but the
	// scheduled cron collection still runs.
	if err := environment.runner.Cycle(context.Background()); err == nil {
		t.Fatal("expected config poll error while the server is down")
	}
	if len(environment.api.uploads) != 2 {
		t.Fatalf("cron fallback did not collect: uploads=%d", len(environment.api.uploads))
	}
}

func TestTimeScheduleUsesTimezone(t *testing.T) {
	timeOfDay := "03:00"
	environment := newEnvironment(t, func(configuration *config.Config) {
		configuration.Schedule = &protocol.Schedule{
			ID: testRequestID, ScopeType: "global", Kind: "time",
			TimeOfDay: &timeOfDay, Timezone: "Europe/Moscow", JitterSeconds: 0, Enabled: true,
		}
	}, nil, nil)
	environment.api.pullFn = func(context.Context, int) (protocol.RemoteConfig, bool, error) {
		return protocol.RemoteConfig{}, false, errors.New("network down")
	}
	// 2026-12-19 04:00 Europe/Moscow (01:00 UTC): the next run is Dec 20
	// 03:00 Europe/Moscow = 2026-12-20 00:00 UTC.
	environment.now = time.Date(2026, 12, 19, 1, 0, 0, 0, time.UTC)
	if err := environment.runner.Cycle(context.Background()); err == nil {
		t.Fatal("expected refresh error")
	}
	environment.now = time.Date(2026, 12, 19, 23, 59, 59, 0, time.UTC)
	if environment.runner.collectionDue() {
		t.Fatal("time schedule due at 02:59:59 Europe/Moscow")
	}
	environment.now = time.Date(2026, 12, 20, 0, 0, 0, 0, time.UTC)
	if !environment.runner.collectionDue() {
		t.Fatal("time schedule not due at 03:00 Europe/Moscow")
	}
}

func TestOnceRequiresDelivery(t *testing.T) {
	environment := newEnvironment(t, nil, nil, nil)
	environment.api.pullFn = func(context.Context, int) (protocol.RemoteConfig, bool, error) {
		return remoteConfig(1), false, nil
	}
	environment.api.uploadFn = func(context.Context, []byte) (transport.SnapshotReceipt, transport.Outcome, error) {
		return transport.SnapshotReceipt{}, transport.Retry, errors.New("offline")
	}
	if err := environment.runner.Once(context.Background(), true); !errors.Is(err, ErrDeliveryPending) {
		t.Fatalf("Once error = %v, want ErrDeliveryPending", err)
	}
	if environment.store.Current() == nil {
		t.Fatal("Once did not retain undelivered snapshot")
	}
}

func TestLastCollectionPersistsAcrossRestarts(t *testing.T) {
	environment := newEnvironment(t, nil, nil, nil)
	environment.api.pullFn = func(context.Context, int) (protocol.RemoteConfig, bool, error) {
		return remoteConfig(1), false, nil
	}
	if err := environment.runner.Cycle(context.Background()); err != nil {
		t.Fatal(err)
	}
	lastPath := filepath.Join(filepath.Dir(environment.config.QueuePath), "last-collection.json")
	if _, err := os.Stat(lastPath); err != nil {
		t.Fatalf("last collection not persisted: %v", err)
	}
	restarted, err := New(Dependencies{
		Snapshot: environment.store, API: environment.api, Collector: fakeCollector{},
		Config: environment.config, ConfigPath: filepath.Join(filepath.Dir(environment.config.QueuePath), "config.json"),
		Version: "0.5.0", Commit: "abc", Artifact: "linux-amd64",
	})
	if err != nil {
		t.Fatal(err)
	}
	if restarted.lastCollection.IsZero() {
		t.Fatal("last collection not restored after restart")
	}
}

type sequenceCollector struct {
	first  []byte
	second []byte
	calls  int
}

func (c *sequenceCollector) CollectRaw(_ context.Context, _ string, _ string) ([]byte, error) {
	if c.calls == 0 {
		c.calls++
		return c.first, nil
	}
	c.calls++
	return c.second, nil
}

func TestDefaultDailyCollectionInterval(t *testing.T) {
	environment := newEnvironment(t, nil, nil, nil)
	environment.api.pullFn = func(context.Context, int) (protocol.RemoteConfig, bool, error) {
		return remoteConfig(1), false, nil
	}
	if err := environment.runner.Cycle(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(environment.api.uploads) != 1 {
		t.Fatalf("initial uploads=%d", len(environment.api.uploads))
	}
	environment.now = environment.now.Add(23 * time.Hour)
	if err := environment.runner.Cycle(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(environment.api.uploads) != 1 {
		t.Fatalf("collected before 24 hours: uploads=%d", len(environment.api.uploads))
	}
	environment.now = environment.now.Add(time.Hour)
	if err := environment.runner.Cycle(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(environment.api.uploads) != 2 {
		t.Fatalf("did not collect at 24 hours: uploads=%d", len(environment.api.uploads))
	}
}

func TestNewSnapshotReplacesCurrent(t *testing.T) {
	firstCollector := fakeCollector{}
	first, err := firstCollector.CollectRaw(context.Background(), "agent", testAgentID)
	if err != nil {
		t.Fatal(err)
	}
	secondSnapshot, err := protocol.NewMinimalSnapshot("agent", testAgentID, "host-2", "0.5.0", "1.0.0", "linux", time.Unix(0, 0).UTC(), "99999999-9999-4999-8999-999999999999")
	if err != nil {
		t.Fatal(err)
	}
	second, err := protocol.MarshalSnapshot(secondSnapshot)
	if err != nil {
		t.Fatal(err)
	}
	environment := newEnvironment(t, nil, &sequenceCollector{first: first, second: second}, nil)
	environment.api.pullFn = func(context.Context, int) (protocol.RemoteConfig, bool, error) {
		return remoteConfig(1), false, nil
	}
	if err := environment.runner.Cycle(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(environment.api.uploads) != 1 {
		t.Fatalf("initial uploads=%d", len(environment.api.uploads))
	}
	if string(environment.store.Current()) != string(first) {
		t.Fatal("current snapshot is not the first one")
	}
	environment.now = environment.now.Add(24 * time.Hour)
	if err := environment.runner.Cycle(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(environment.api.uploads) != 2 {
		t.Fatalf("uploads=%d, want the new snapshot uploaded", len(environment.api.uploads))
	}
	if string(environment.store.Current()) != string(second) {
		t.Fatal("current snapshot was not replaced by the new one")
	}
}

func snapshotRawForTest(t *testing.T, sampleID string) []byte {
	t.Helper()
	snapshot, err := protocol.NewMinimalSnapshot("agent", testAgentID, "host-1", "0.5.0", "1.0.0", "linux", time.Unix(0, 0).UTC(), sampleID)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := protocol.MarshalSnapshot(snapshot)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func largeSnapshotRawForTest(t *testing.T) []byte {
	t.Helper()
	snapshot, err := protocol.NewMinimalSnapshot("agent", testAgentID, "host-1", "0.5.0", "1.0.0", "linux", time.Unix(0, 0).UTC(), testSampleID)
	if err != nil {
		t.Fatal(err)
	}
	for index := 0; index < 3; index++ {
		snapshot.Warnings = append(snapshot.Warnings, protocol.Diagnostic{
			Code: "collector.warning", Message: strings.Repeat("w", 900),
		})
	}
	raw, err := protocol.MarshalSnapshot(snapshot)
	if err != nil {
		t.Fatal(err)
	}
	if len(raw) <= 1024 {
		t.Fatalf("large snapshot only %d bytes", len(raw))
	}
	return raw
}

type sliceCollector struct {
	raws  [][]byte
	calls int
}

func (collector *sliceCollector) CollectRaw(context.Context, string, string) ([]byte, error) {
	index := collector.calls
	collector.calls++
	if index >= len(collector.raws) {
		index = len(collector.raws) - 1
	}
	return append([]byte(nil), collector.raws[index]...), nil
}

type faultStore struct {
	*snapshot.Store
	replaceErr error
	deleteErr  error
}

func (store *faultStore) Replace(raw []byte) error {
	if store.replaceErr != nil {
		return store.replaceErr
	}
	return store.Store.Replace(raw)
}

func (store *faultStore) Delete() error {
	if store.deleteErr != nil {
		return store.deleteErr
	}
	return store.Store.Delete()
}

func TestPendingDeliveryDoesNotBlockDueCollection(t *testing.T) {
	environment := newEnvironment(t, nil, nil, nil)
	day0 := environment.now
	snapshots := [][]byte{
		snapshotRawForTest(t, testSampleID),
		snapshotRawForTest(t, "77777777-7777-4777-8777-777777777777"),
	}
	collector := &sliceCollector{raws: snapshots}
	environment.runner.collector = collector
	environment.api.pullFn = func(context.Context, int) (protocol.RemoteConfig, bool, error) {
		return remoteConfig(1), false, nil
	}
	uploadAttempts := 0
	environment.api.uploadFn = func(context.Context, []byte) (transport.SnapshotReceipt, transport.Outcome, error) {
		uploadAttempts++
		if uploadAttempts <= 2 {
			return transport.SnapshotReceipt{}, transport.Retry, errors.New("offline")
		}
		return transport.SnapshotReceipt{SampleID: testSampleID, Status: "accepted"}, transport.Accepted, nil
	}
	if err := environment.runner.Cycle(context.Background()); !errors.Is(err, ErrDeliveryPending) {
		t.Fatalf("initial cycle error = %v, want ErrDeliveryPending", err)
	}
	if collector.calls != 1 || string(environment.store.Current()) != string(snapshots[0]) {
		t.Fatalf("initial calls=%d snapshot=%v", collector.calls, environment.store.Current() != nil)
	}
	// Not yet due: pending delivery is redelivered once, no new collection.
	environment.now = day0.Add(time.Hour)
	if err := environment.runner.Cycle(context.Background()); !errors.Is(err, ErrDeliveryPending) {
		t.Fatalf("pending cycle error = %v, want ErrDeliveryPending", err)
	}
	if collector.calls != 1 || len(environment.api.uploads) != 2 ||
		string(environment.api.uploads[1]) != string(snapshots[0]) {
		t.Fatalf("pending redelivery calls=%d uploads=%d", collector.calls, len(environment.api.uploads))
	}
	// Due again while the old snapshot is still pending: the new snapshot
	// replaces it and is the snapshot delivered.
	environment.now = day0.Add(24 * time.Hour)
	if err := environment.runner.Cycle(context.Background()); err != nil {
		t.Fatal(err)
	}
	if collector.calls != 2 {
		t.Fatalf("collector calls = %d, want 2", collector.calls)
	}
	if len(environment.api.uploads) != 3 || string(environment.api.uploads[2]) != string(snapshots[1]) {
		t.Fatalf("latest snapshot was not delivered: uploads=%d", len(environment.api.uploads))
	}
	if string(environment.store.Current()) != string(snapshots[1]) {
		t.Fatal("store current is not the latest snapshot")
	}
	if environment.runner.hasPendingDelivery() {
		t.Fatal("delivery still pending after acceptance")
	}
	persisted, err := lastcollection.Load(lastcollection.Path(environment.config.QueuePath))
	if err != nil || !persisted.Equal(environment.now) {
		t.Fatalf("persisted lastCollection = %v, %v; want %v", persisted, err, environment.now)
	}
	if _, err := os.Stat(filepath.Join(filepath.Dir(environment.config.QueuePath), "quarantine.json")); err == nil {
		t.Fatal("quarantine.json must not exist")
	}
}

func TestMultiDayOfflineRecoverySendsOnlyLatestSnapshot(t *testing.T) {
	environment := newEnvironment(t, nil, nil, nil)
	day0 := environment.now
	snapshots := [][]byte{
		snapshotRawForTest(t, testSampleID),
		snapshotRawForTest(t, "77777777-7777-4777-8777-777777777777"),
		snapshotRawForTest(t, "88888888-8888-4888-8888-888888888888"),
		snapshotRawForTest(t, "99999999-9999-4999-8999-999999999999"),
	}
	collector := &sliceCollector{raws: snapshots}
	environment.runner.collector = collector
	environment.api.pullFn = func(context.Context, int) (protocol.RemoteConfig, bool, error) {
		return remoteConfig(1), false, nil
	}
	offline := true
	environment.api.uploadFn = func(context.Context, []byte) (transport.SnapshotReceipt, transport.Outcome, error) {
		if offline {
			return transport.SnapshotReceipt{}, transport.Retry, errors.New("network down")
		}
		return transport.SnapshotReceipt{SampleID: testSampleID, Status: "accepted"}, transport.Accepted, nil
	}
	if err := environment.runner.Cycle(context.Background()); !errors.Is(err, ErrDeliveryPending) {
		t.Fatalf("day0 error = %v", err)
	}
	for day := 1; day <= 2; day++ {
		environment.now = day0.Add(time.Duration(day) * 24 * time.Hour)
		if err := environment.runner.Cycle(context.Background()); !errors.Is(err, ErrDeliveryPending) {
			t.Fatalf("day%d error = %v", day, err)
		}
		if collector.calls != day+1 {
			t.Fatalf("day%d collector calls = %d", day, collector.calls)
		}
	}
	environment.now = day0.Add(3 * 24 * time.Hour)
	offline = false
	if err := environment.runner.Cycle(context.Background()); err != nil {
		t.Fatal(err)
	}
	if collector.calls != 4 {
		t.Fatalf("collector calls = %d, want one per day (no catch-up backlog)", collector.calls)
	}
	if len(environment.api.uploads) != 4 {
		t.Fatalf("uploads = %d, want one attempt per day", len(environment.api.uploads))
	}
	if string(environment.api.uploads[3]) != string(snapshots[3]) ||
		string(environment.store.Current()) != string(snapshots[3]) {
		t.Fatal("recovery did not deliver the latest actual snapshot")
	}
	if environment.runner.hasPendingDelivery() {
		t.Fatal("delivery still pending after recovery")
	}
}

func TestMultiDayOfflineRestartPreservesLastCollectionAndRecoversLatest(t *testing.T) {
	environment := newEnvironment(t, nil, nil, nil)
	day0 := environment.now
	snapshots := [][]byte{
		snapshotRawForTest(t, testSampleID),
		snapshotRawForTest(t, "77777777-7777-4777-8777-777777777777"),
	}
	environment.runner.collector = &sliceCollector{raws: snapshots[:1]}
	environment.api.pullFn = func(context.Context, int) (protocol.RemoteConfig, bool, error) {
		return remoteConfig(1), false, nil
	}
	environment.api.uploadFn = func(context.Context, []byte) (transport.SnapshotReceipt, transport.Outcome, error) {
		return transport.SnapshotReceipt{}, transport.Retry, errors.New("offline")
	}
	if err := environment.runner.Cycle(context.Background()); !errors.Is(err, ErrDeliveryPending) {
		t.Fatalf("day0 error = %v", err)
	}
	// Process stopped for three days, then restart from the persisted store
	// and persisted lastCollection.
	restartedStore, err := snapshot.Open(environment.config.QueuePath)
	if err != nil {
		t.Fatal(err)
	}
	api := &fakeAPI{}
	api.pullFn = func(context.Context, int) (protocol.RemoteConfig, bool, error) {
		return remoteConfig(1), false, nil
	}
	collector := &sliceCollector{raws: snapshots[1:]}
	restartedAt := day0.Add(72 * time.Hour)
	restarted, err := New(Dependencies{
		Snapshot: restartedStore, API: api, Collector: collector,
		Config: environment.config, ConfigPath: filepath.Join(filepath.Dir(environment.config.QueuePath), "config.json"),
		Version: "0.5.0", Commit: "abc", Artifact: "linux-amd64",
		Now: func() time.Time { return restartedAt },
	})
	if err != nil {
		t.Fatal(err)
	}
	if !restarted.lastCollection.Equal(day0) {
		t.Fatalf("restarted lastCollection = %v, want %v", restarted.lastCollection, day0)
	}
	if !restarted.hasPendingDelivery() {
		t.Fatal("restart did not infer pending delivery from the stored snapshot")
	}
	if err := restarted.Cycle(context.Background()); err != nil {
		t.Fatal(err)
	}
	if collector.calls != 1 {
		t.Fatalf("post-restart collector calls = %d, want 1", collector.calls)
	}
	if len(api.uploads) != 1 || string(api.uploads[0]) != string(snapshots[1]) {
		t.Fatalf("post-restart uploads=%d, want only the latest snapshot", len(api.uploads))
	}
	if restarted.hasPendingDelivery() || string(restartedStore.Current()) != string(snapshots[1]) {
		t.Fatal("post-restart state is inconsistent")
	}
}

func TestCollectionFailurePreservesPreviousSnapshotAndRecovers(t *testing.T) {
	environment := newEnvironment(t, nil, nil, nil)
	environment.api.pullFn = func(context.Context, int) (protocol.RemoteConfig, bool, error) {
		return remoteConfig(1), false, nil
	}
	environment.api.uploadFn = func(context.Context, []byte) (transport.SnapshotReceipt, transport.Outcome, error) {
		return transport.SnapshotReceipt{}, transport.Retry, errors.New("offline")
	}
	if err := environment.runner.Cycle(context.Background()); !errors.Is(err, ErrDeliveryPending) {
		t.Fatalf("initial cycle error = %v, want ErrDeliveryPending", err)
	}
	previous := append([]byte(nil), environment.store.Current()...)
	if len(previous) == 0 {
		t.Fatal("initial snapshot missing from store")
	}
	environment.runner.collector = &failingOnceCollector{message: "collect failed"}
	environment.now = environment.now.Add(24 * time.Hour)
	if err := environment.runner.Cycle(context.Background()); err == nil {
		t.Fatal("cycle succeeded despite collection failure")
	}
	if string(environment.store.Current()) != string(previous) {
		t.Fatal("collection failure changed the previous snapshot")
	}
	if len(environment.api.uploads) != 1 || !environment.runner.deliveryPending {
		t.Fatalf("uploads=%d pending=%v after collection failure", len(environment.api.uploads), environment.runner.deliveryPending)
	}
	status, err := health.New(environment.config.QueuePath).Read()
	if err != nil || status.State != "collection_error" || status.LastErrorCode != "collection_failed" {
		t.Fatalf("health after collection failure = %+v, %v", status, err)
	}
	second := snapshotRawForTest(t, "77777777-7777-4777-8777-777777777777")
	environment.runner.collector = fakeCollector{raw: second}
	environment.api.uploadFn = func(context.Context, []byte) (transport.SnapshotReceipt, transport.Outcome, error) {
		return transport.SnapshotReceipt{SampleID: testSampleID, Status: "accepted"}, transport.Accepted, nil
	}
	environment.now = environment.now.Add(24 * time.Hour)
	if err := environment.runner.Cycle(context.Background()); err != nil {
		t.Fatalf("recovery cycle error = %v", err)
	}
	if string(environment.store.Current()) != string(second) {
		t.Fatal("recovery cycle did not replace the previous snapshot")
	}
	if len(environment.api.uploads) != 2 || environment.runner.deliveryPending {
		t.Fatalf("recovery uploads=%d pending=%v", len(environment.api.uploads), environment.runner.deliveryPending)
	}
}

func TestFailedReplacePreservesPendingSnapshotAndLastCollection(t *testing.T) {
	environment := newEnvironment(t, nil, nil, nil)
	day0 := environment.now
	snapshots := [][]byte{
		snapshotRawForTest(t, testSampleID),
		snapshotRawForTest(t, "77777777-7777-4777-8777-777777777777"),
		snapshotRawForTest(t, "88888888-8888-4888-8888-888888888888"),
	}
	collector := &sliceCollector{raws: snapshots}
	environment.runner.collector = collector
	environment.api.pullFn = func(context.Context, int) (protocol.RemoteConfig, bool, error) {
		return remoteConfig(1), false, nil
	}
	accepted := false
	environment.api.uploadFn = func(context.Context, []byte) (transport.SnapshotReceipt, transport.Outcome, error) {
		if accepted {
			return transport.SnapshotReceipt{SampleID: testSampleID, Status: "accepted"}, transport.Accepted, nil
		}
		return transport.SnapshotReceipt{}, transport.Retry, errors.New("offline")
	}
	if err := environment.runner.Cycle(context.Background()); !errors.Is(err, ErrDeliveryPending) {
		t.Fatalf("initial cycle error = %v", err)
	}
	faulty := &faultStore{Store: environment.store, replaceErr: errors.New("disk full")}
	environment.runner.store = faulty
	environment.now = day0.Add(24 * time.Hour)
	if err := environment.runner.Cycle(context.Background()); err == nil {
		t.Fatal("cycle succeeded despite Replace failure")
	}
	if faulty.replaceErr == nil || collector.calls != 2 {
		t.Fatalf("collector calls=%d", collector.calls)
	}
	if string(environment.store.Current()) != string(snapshots[0]) {
		t.Fatal("failed Replace changed the current snapshot")
	}
	if !environment.runner.deliveryPending {
		t.Fatal("pending delivery state lost after failed Replace")
	}
	if !environment.runner.lastCollection.Equal(day0) {
		t.Fatalf("lastCollection advanced after failed Replace: %v", environment.runner.lastCollection)
	}
	persisted, err := lastcollection.Load(lastcollection.Path(environment.config.QueuePath))
	if err != nil || !persisted.Equal(day0) {
		t.Fatalf("persisted lastCollection = %v, %v", persisted, err)
	}
	faulty.replaceErr = nil
	accepted = true
	if err := environment.runner.Cycle(context.Background()); err != nil {
		t.Fatal(err)
	}
	if collector.calls != 3 || string(environment.store.Current()) != string(snapshots[2]) {
		t.Fatalf("recovery calls=%d current=%v", collector.calls, environment.store.Current() != nil)
	}
	if environment.runner.hasPendingDelivery() {
		t.Fatal("delivery pending after recovery")
	}
}

func TestFailedDeleteKeepsPendingAndCurrentUntilRemovalSucceeds(t *testing.T) {
	environment := newEnvironment(t, nil, nil, nil)
	day0 := environment.now
	snapshot := snapshotRawForTest(t, testSampleID)
	environment.runner.collector = &sliceCollector{raws: [][]byte{snapshot}}
	environment.api.pullFn = func(context.Context, int) (protocol.RemoteConfig, bool, error) {
		return remoteConfig(1), false, nil
	}
	environment.api.uploadFn = func(context.Context, []byte) (transport.SnapshotReceipt, transport.Outcome, error) {
		return transport.SnapshotReceipt{}, transport.Retry, errors.New("offline")
	}
	if err := environment.runner.Cycle(context.Background()); !errors.Is(err, ErrDeliveryPending) {
		t.Fatalf("initial cycle error = %v", err)
	}
	faulty := &faultStore{Store: environment.store, deleteErr: errors.New("permission denied")}
	environment.runner.store = faulty
	environment.api.uploadFn = func(context.Context, []byte) (transport.SnapshotReceipt, transport.Outcome, error) {
		return transport.SnapshotReceipt{}, transport.Permanent, errors.New("rejected")
	}
	environment.now = day0.Add(time.Minute)
	if err := environment.runner.Cycle(context.Background()); err == nil {
		t.Fatal("cycle succeeded despite Delete failure")
	}
	if !environment.runner.deliveryPending || string(environment.store.Current()) != string(snapshot) {
		t.Fatal("failed Delete lost current snapshot or pending state")
	}
	faulty.deleteErr = nil
	if err := environment.runner.Cycle(context.Background()); err != nil {
		t.Fatal(err)
	}
	if environment.runner.hasPendingDelivery() || environment.store.Current() != nil {
		t.Fatal("permanent rejection did not clear pending snapshot after removal")
	}
	uploads := len(environment.api.uploads)
	if err := environment.runner.Cycle(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(environment.api.uploads) != uploads {
		t.Fatal("cleared rejected snapshot was uploaded again")
	}
}

func TestFailedLastCollectionSaveKeepsStateConsistent(t *testing.T) {
	environment := newEnvironment(t, nil, nil, nil)
	snapshots := [][]byte{
		snapshotRawForTest(t, testSampleID),
		snapshotRawForTest(t, "77777777-7777-4777-8777-777777777777"),
	}
	collector := &sliceCollector{raws: snapshots}
	environment.runner.collector = collector
	environment.api.pullFn = func(context.Context, int) (protocol.RemoteConfig, bool, error) {
		return remoteConfig(1), false, nil
	}
	lastPath := lastcollection.Path(environment.config.QueuePath)
	if err := os.Mkdir(lastPath, 0700); err != nil {
		t.Fatal(err)
	}
	if err := environment.runner.Cycle(context.Background()); err == nil {
		t.Fatal("cycle succeeded despite lastCollection save failure")
	}
	if collector.calls != 1 || len(environment.api.uploads) != 0 {
		t.Fatalf("calls=%d uploads=%d after save failure", collector.calls, len(environment.api.uploads))
	}
	if !environment.runner.lastCollection.IsZero() {
		t.Fatalf("in-memory lastCollection advanced on save failure: %v", environment.runner.lastCollection)
	}
	if string(environment.store.Current()) != string(snapshots[0]) {
		t.Fatal("snapshot was not stored after Replace")
	}
	if !environment.runner.deliveryPending {
		t.Fatal("pending state false while undelivered snapshot is stored")
	}
	if err := os.Remove(lastPath); err != nil {
		t.Fatal(err)
	}
	environment.now = environment.now.Add(time.Minute)
	if err := environment.runner.Cycle(context.Background()); err != nil {
		t.Fatal(err)
	}
	if collector.calls != 2 || string(environment.store.Current()) != string(snapshots[1]) {
		t.Fatalf("recovered calls=%d", collector.calls)
	}
	if len(environment.api.uploads) != 1 || string(environment.api.uploads[0]) != string(snapshots[1]) {
		t.Fatal("recovered cycle did not deliver the latest snapshot")
	}
	persisted, err := lastcollection.Load(lastPath)
	if err != nil || !persisted.Equal(environment.now) {
		t.Fatalf("persisted lastCollection = %v, %v; want %v", persisted, err, environment.now)
	}
	if environment.runner.hasPendingDelivery() {
		t.Fatal("delivery still pending after recovery")
	}
}

func TestNegotiatedSnapshotLimitEnforced(t *testing.T) {
	large := largeSnapshotRawForTest(t)
	small := snapshotRawForTest(t, testSampleID)
	environment := newEnvironment(t, nil, nil, nil)
	collector := &sliceCollector{raws: [][]byte{large, small}}
	environment.runner.collector = collector
	limited := remoteConfig(1)
	limited.Limits = protocol.Limits{PollSeconds: 60, SnapshotBytes: len(large) - 1, ResultBytes: 65536}
	environment.api.pullFn = func(context.Context, int) (protocol.RemoteConfig, bool, error) {
		return limited, true, nil
	}
	if err := environment.runner.Cycle(context.Background()); err == nil {
		t.Fatal("oversized negotiated snapshot collection succeeded")
	}
	if collector.calls != 1 || environment.store.Current() != nil || len(environment.api.uploads) != 0 {
		t.Fatalf("oversized snapshot was not rejected: calls=%d uploads=%d", collector.calls, len(environment.api.uploads))
	}
	if !environment.runner.lastCollection.IsZero() {
		t.Fatal("lastCollection advanced for rejected oversized snapshot")
	}
	if err := environment.runner.Cycle(context.Background()); err != nil {
		t.Fatal(err)
	}
	if collector.calls != 2 || len(environment.api.uploads) != 1 || string(environment.store.Current()) != string(small) {
		t.Fatalf("valid snapshot after limit rejection: calls=%d uploads=%d", collector.calls, len(environment.api.uploads))
	}

	// The same limit also governs snapshots collected by an inventory command.
	commandEnvironment := newEnvironment(t, nil, nil, nil)
	commandCollector := &sliceCollector{raws: [][]byte{large}}
	commandEnvironment.runner.collector = commandCollector
	inventory := protocol.Request{RequestID: testRequestID, Kind: "inventory", Reason: "schedule", Payload: json.RawMessage(`{}`)}
	commandLimited := remoteConfig(2, inventory)
	commandLimited.Limits = protocol.Limits{PollSeconds: 60, SnapshotBytes: len(large) - 1, ResultBytes: 65536}
	commandEnvironment.api.pullFn = func(context.Context, int) (protocol.RemoteConfig, bool, error) {
		return commandLimited, true, nil
	}
	if err := commandEnvironment.runner.Cycle(context.Background()); err != nil {
		t.Fatal(err)
	}
	if commandCollector.calls != 1 || commandEnvironment.store.Current() != nil || len(commandEnvironment.api.uploads) != 0 {
		t.Fatal("inventory command bypassed negotiated snapshot limit")
	}
	if len(commandEnvironment.api.resultStates) != 1 || commandEnvironment.api.resultStates[0] != "failed" {
		t.Fatalf("inventory result states = %+v", commandEnvironment.api.resultStates)
	}
}

func TestNegotiatedSnapshotLimitBoundary(t *testing.T) {
	large := largeSnapshotRawForTest(t)
	environment := newEnvironment(t, nil, nil, nil)
	environment.runner.collector = &sliceCollector{raws: [][]byte{large}}
	remote := remoteConfig(1)
	remote.Limits = protocol.Limits{PollSeconds: 60, SnapshotBytes: len(large), ResultBytes: 65536}
	environment.api.pullFn = func(context.Context, int) (protocol.RemoteConfig, bool, error) {
		return remote, true, nil
	}
	if err := environment.runner.Cycle(context.Background()); err != nil {
		t.Fatal(err)
	}
	if string(environment.store.Current()) != string(large) || len(environment.api.uploads) != 1 {
		t.Fatal("snapshot exactly at negotiated limit was not accepted")
	}
	if environment.runner.lastCollection.IsZero() {
		t.Fatal("lastCollection not advanced for snapshot at negotiated limit")
	}
}

func TestNegotiatedResultLimitEnforcedAndBounded(t *testing.T) {
	environment := newEnvironment(t, nil, nil, nil)
	environment.runner.lastCollection = environment.now.UTC()
	environment.api.pullFn = func(context.Context, int) (protocol.RemoteConfig, bool, error) {
		return remoteConfig(1), true, nil
	}
	// Pre-load cached limits at the lower negotiated value via a config
	// response carrying one diagnostics command.
	diagnostics := protocol.Request{RequestID: testRequestID, Kind: "diagnostics", Reason: "manual", Payload: json.RawMessage(`{"checks":["last_errors"]}`)}
	limited := remoteConfig(2, diagnostics)
	limited.Limits = protocol.Limits{PollSeconds: 60, SnapshotBytes: 4 << 20, ResultBytes: 256}
	environment.api.pullFn = func(context.Context, int) (protocol.RemoteConfig, bool, error) {
		return limited, true, nil
	}
	for index := 0; index < 4; index++ {
		environment.runner.lastErrors = append(environment.runner.lastErrors, protocol.DiagnosticError{
			At: "2026-12-20T00:00:00Z", Code: "net", MessageRedacted: strings.Repeat("m", 180),
		})
	}
	var gotState, gotCode string
	var gotResult json.RawMessage
	environment.api.resultFn = func(_ context.Context, _ string, state string, result json.RawMessage, errorCode, _ string) error {
		gotState, gotCode, gotResult = state, errorCode, result
		if len(result) > 256 {
			t.Fatalf("result size %d exceeds negotiated result_bytes", len(result))
		}
		return nil
	}
	if err := environment.runner.Cycle(context.Background()); err != nil {
		t.Fatal(err)
	}
	if gotState != "failed" || gotCode != "result_too_large" || len(gotResult) != 0 {
		t.Fatalf("oversized command result state=%q code=%q result=%s", gotState, gotCode, gotResult)
	}
	if len(environment.api.diagnostics) != 1 {
		t.Fatal("diagnostics report was not sent before result validation")
	}

	// A small result under the same negotiated limit succeeds.
	environment.runner.lastErrors = []protocol.DiagnosticError{}
	environment.now = environment.now.Add(61 * time.Second)
	second := protocol.Request{RequestID: testRequestID2, Kind: "diagnostics", Reason: "manual", Payload: json.RawMessage(`{"checks":["last_errors"]}`)}
	smallLimited := remoteConfig(3, second)
	smallLimited.Limits = limited.Limits
	environment.api.pullFn = func(context.Context, int) (protocol.RemoteConfig, bool, error) {
		return smallLimited, true, nil
	}
	if err := environment.runner.Cycle(context.Background()); err != nil {
		t.Fatal(err)
	}
	if gotState != "succeeded" || gotCode != "" || len(gotResult) == 0 || len(gotResult) > 256 {
		t.Fatalf("bounded command result state=%q code=%q len=%d", gotState, gotCode, len(gotResult))
	}
}

func TestNegotiatedResultLimitBoundary(t *testing.T) {
	command := protocol.Request{RequestID: testRequestID, Kind: "diagnostics", Reason: "manual", Payload: json.RawMessage(`{"checks":["last_errors"]}`)}
	setup := func(limit int) *testEnvironment {
		environment := newEnvironment(t, nil, nil, nil)
		environment.runner.lastCollection = environment.now.UTC()
		for index := 0; index < 4; index++ {
			environment.runner.lastErrors = append(environment.runner.lastErrors, protocol.DiagnosticError{
				At: "2026-12-20T00:00:00Z", Code: "net", MessageRedacted: strings.Repeat("m", 180),
			})
		}
		remote := remoteConfig(2, command)
		remote.Limits = protocol.Limits{PollSeconds: 60, SnapshotBytes: 4 << 20, ResultBytes: limit}
		environment.api.pullFn = func(context.Context, int) (protocol.RemoteConfig, bool, error) {
			return remote, true, nil
		}
		return environment
	}
	probe := setup(65536)
	if err := probe.runner.Cycle(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(probe.api.resultStates) != 1 || probe.api.resultStates[0] != "succeeded" {
		t.Fatalf("probe result states = %+v", probe.api.resultStates)
	}
	expected := append([]byte(nil), probe.api.resultBodies[0]...)
	if len(expected) <= 256 {
		t.Fatalf("probe result only %d bytes", len(expected))
	}
	for _, tc := range []struct {
		name   string
		limit  int
		state  string
		result []byte
	}{
		{name: "over", limit: len(expected) - 1, state: "failed", result: nil},
		{name: "at", limit: len(expected), state: "succeeded", result: expected},
	} {
		t.Run(tc.name, func(t *testing.T) {
			environment := setup(tc.limit)
			if err := environment.runner.Cycle(context.Background()); err != nil {
				t.Fatal(err)
			}
			if len(environment.api.resultStates) != 1 || environment.api.resultStates[0] != tc.state {
				t.Fatalf("result states = %+v, want %s", environment.api.resultStates, tc.state)
			}
			got := environment.api.resultBodies[0]
			if string(got) != string(tc.result) {
				t.Fatalf("result body len=%d, want len=%d", len(got), len(tc.result))
			}
			if len(environment.api.resultIDs) != 1 || environment.api.resultIDs[0] != testRequestID {
				t.Fatalf("result ids = %+v", environment.api.resultIDs)
			}
			if tc.name == "over" && (len(environment.api.resultCodes) != 1 || environment.api.resultCodes[0] != "result_too_large") {
				t.Fatalf("result error codes = %+v, want result_too_large", environment.api.resultCodes)
			}
		})
	}
}

func TestOneScheduledCommandDoesNotTriggerDuplicateCollection(t *testing.T) {
	raw := snapshotRawForTest(t, testSampleID)
	environment := newEnvironment(t, nil, nil, nil)
	collector := &sliceCollector{raws: [][]byte{raw}}
	environment.runner.collector = collector
	inventory := protocol.Request{RequestID: testRequestID, Kind: "inventory", Reason: "schedule", Payload: json.RawMessage(`{}`)}
	withRequest := true
	environment.api.pullFn = func(context.Context, int) (protocol.RemoteConfig, bool, error) {
		if withRequest {
			return remoteConfig(2, inventory), true, nil
		}
		return remoteConfig(2), true, nil
	}
	environment.api.uploadFn = func(context.Context, []byte) (transport.SnapshotReceipt, transport.Outcome, error) {
		return transport.SnapshotReceipt{}, transport.Retry, errors.New("offline")
	}
	if err := environment.runner.Cycle(context.Background()); err != nil {
		t.Fatal(err)
	}
	if collector.calls != 1 || len(environment.api.uploads) != 1 {
		t.Fatalf("one scheduled request caused calls=%d uploads=%d in one cycle", collector.calls, len(environment.api.uploads))
	}
	if len(environment.api.resultCodes) != 1 || environment.api.resultCodes[0] != "delivery_pending" {
		t.Fatalf("inventory delivery failure codes = %+v", environment.api.resultCodes)
	}
	// The request is now terminal server-side (failed/delivery_pending), while
	// the snapshot remains current and pending. The next cycle redelivers the
	// same snapshot without re-collecting.
	withRequest = false
	environment.api.uploadFn = func(context.Context, []byte) (transport.SnapshotReceipt, transport.Outcome, error) {
		return transport.SnapshotReceipt{SampleID: testSampleID, Status: "accepted"}, transport.Accepted, nil
	}
	environment.now = environment.now.Add(time.Hour)
	if err := environment.runner.Cycle(context.Background()); err != nil {
		t.Fatal(err)
	}
	if collector.calls != 1 || len(environment.api.uploads) != 2 || string(environment.api.uploads[1]) != string(raw) {
		t.Fatalf("redelivery re-collected: calls=%d uploads=%d", collector.calls, len(environment.api.uploads))
	}

	// Forced once also executes one scheduled inventory command without a
	// second fallback collection.
	forced := newEnvironment(t, nil, nil, nil)
	forcedCollector := &sliceCollector{raws: [][]byte{raw}}
	forced.runner.collector = forcedCollector
	forced.api.pullFn = func(context.Context, int) (protocol.RemoteConfig, bool, error) {
		return remoteConfig(2, inventory), true, nil
	}
	if err := forced.runner.Once(context.Background(), true); err != nil {
		t.Fatal(err)
	}
	if forcedCollector.calls != 1 || len(forced.api.uploads) != 1 {
		t.Fatalf("forced once duplicated collection: calls=%d uploads=%d", forcedCollector.calls, len(forced.api.uploads))
	}
}

func TestDuplicateSnapshotReceiptIsAcceptedWithoutRecollection(t *testing.T) {
	raw := snapshotRawForTest(t, testSampleID)
	environment := newEnvironment(t, nil, nil, nil)
	collector := &sliceCollector{raws: [][]byte{raw}}
	environment.runner.collector = collector
	inventory := protocol.Request{RequestID: testRequestID, Kind: "inventory", Reason: "schedule", Payload: json.RawMessage(`{}`)}
	environment.api.pullFn = func(context.Context, int) (protocol.RemoteConfig, bool, error) {
		return remoteConfig(2, inventory), true, nil
	}
	environment.api.uploadFn = func(context.Context, []byte) (transport.SnapshotReceipt, transport.Outcome, error) {
		return transport.SnapshotReceipt{SampleID: testSampleID, Status: "duplicate"}, transport.Accepted, nil
	}
	if err := environment.runner.Cycle(context.Background()); err != nil {
		t.Fatal(err)
	}
	if collector.calls != 1 || len(environment.api.uploads) != 1 {
		t.Fatalf("duplicate receipt caused calls=%d uploads=%d", collector.calls, len(environment.api.uploads))
	}
	if len(environment.api.resultStates) != 1 || environment.api.resultStates[0] != "succeeded" {
		t.Fatalf("duplicate receipt result states = %+v", environment.api.resultStates)
	}
	if !strings.Contains(string(environment.api.resultBodies[0]), `"snapshot_status":"duplicate"`) {
		t.Fatalf("duplicate receipt result = %s", environment.api.resultBodies[0])
	}
	if environment.runner.hasPendingDelivery() {
		t.Fatal("duplicate accepted snapshot still marked pending")
	}
}

func TestFailedLastCollectionSaveDuringInventoryKeepsStateConsistent(t *testing.T) {
	environment := newEnvironment(t, nil, nil, nil)
	snapshots := [][]byte{
		snapshotRawForTest(t, testSampleID),
		snapshotRawForTest(t, "77777777-7777-4777-8777-777777777777"),
	}
	collector := &sliceCollector{raws: snapshots}
	environment.runner.collector = collector
	inventory := protocol.Request{RequestID: testRequestID, Kind: "inventory", Reason: "schedule", Payload: json.RawMessage(`{}`)}
	revision := 2
	withCommand := true
	environment.api.pullFn = func(context.Context, int) (protocol.RemoteConfig, bool, error) {
		if withCommand {
			return remoteConfig(revision, inventory), true, nil
		}
		return remoteConfig(revision), true, nil
	}
	lastPath := lastcollection.Path(environment.config.QueuePath)
	if err := os.Mkdir(lastPath, 0700); err != nil {
		t.Fatal(err)
	}
	if err := environment.runner.Cycle(context.Background()); err != nil {
		t.Fatal(err)
	}
	if collector.calls != 1 || len(environment.api.uploads) != 0 {
		t.Fatalf("calls=%d uploads=%d after save failure", collector.calls, len(environment.api.uploads))
	}
	if !environment.runner.lastCollection.IsZero() || !environment.runner.hasPendingDelivery() {
		t.Fatalf("state after save failure: lastCollection=%v pending=%v", environment.runner.lastCollection, environment.runner.hasPendingDelivery())
	}
	if string(environment.store.Current()) != string(snapshots[0]) {
		t.Fatal("snapshot was not stored after Replace")
	}
	if len(environment.api.resultStates) != 1 || environment.api.resultStates[0] != "failed" {
		t.Fatalf("inventory result states = %+v", environment.api.resultStates)
	}
	if err := os.Remove(lastPath); err != nil {
		t.Fatal(err)
	}
	withCommand = false
	revision = 3
	environment.now = environment.now.Add(61 * time.Second)
	if err := environment.runner.Cycle(context.Background()); err != nil {
		t.Fatal(err)
	}
	if collector.calls != 2 || string(environment.store.Current()) != string(snapshots[1]) {
		t.Fatalf("recovered calls=%d", collector.calls)
	}
	if len(environment.api.uploads) != 1 || string(environment.api.uploads[0]) != string(snapshots[1]) {
		t.Fatal("recovered cycle did not deliver the latest snapshot")
	}
	if environment.runner.hasPendingDelivery() || !environment.runner.lastCollection.Equal(environment.now) {
		t.Fatal("recovered state is inconsistent")
	}
}

type committedWarningStore struct {
	*snapshot.Store
	commitReplace bool
	commitDelete  bool
	commitMark    bool
}

func (store *committedWarningStore) Replace(raw []byte) error {
	if err := store.Store.Replace(raw); err != nil {
		return err
	}
	if store.commitReplace {
		return &atomicfile.CommittedError{Err: errors.New("directory sync failed")}
	}
	return nil
}

func (store *committedWarningStore) Delete() error {
	if err := store.Store.Delete(); err != nil {
		return err
	}
	if store.commitDelete {
		return &atomicfile.CommittedError{Err: errors.New("directory sync failed")}
	}
	return nil
}

func (store *committedWarningStore) MarkDelivered(sampleID string) error {
	if err := store.Store.MarkDelivered(sampleID); err != nil {
		return err
	}
	if store.commitMark {
		return &atomicfile.CommittedError{Err: errors.New("directory sync failed")}
	}
	return nil
}

func restartEnvironment(t *testing.T, environment *testEnvironment, now time.Time, collector HostCollector, api *fakeAPI) (*Runner, *snapshot.Store) {
	t.Helper()
	restartedStore, err := snapshot.Open(environment.config.QueuePath)
	if err != nil {
		t.Fatal(err)
	}
	if collector == nil {
		collector = fakeCollector{}
	}
	if api.pullFn == nil {
		api.pullFn = func(context.Context, int) (protocol.RemoteConfig, bool, error) {
			return remoteConfig(1), false, nil
		}
	}
	restarted, err := New(Dependencies{
		Snapshot: restartedStore, API: api, Collector: collector,
		Config: environment.config, ConfigPath: filepath.Join(filepath.Dir(environment.config.QueuePath), "config.json"),
		Version: "0.5.0", Commit: "abc", Artifact: "linux-amd64",
		Now: func() time.Time { return now },
	})
	if err != nil {
		t.Fatal(err)
	}
	return restarted, restartedStore
}

func TestOnceFailsOnPermanentRejection(t *testing.T) {
	environment := newEnvironment(t, nil, nil, nil)
	environment.api.pullFn = func(context.Context, int) (protocol.RemoteConfig, bool, error) {
		return remoteConfig(1), false, nil
	}
	environment.api.uploadFn = func(context.Context, []byte) (transport.SnapshotReceipt, transport.Outcome, error) {
		return transport.SnapshotReceipt{}, transport.Permanent, errors.New("rejected")
	}
	if err := environment.runner.Once(context.Background(), true); !errors.Is(err, ErrDeliveryUnconfirmed) {
		t.Fatalf("Once error = %v, want ErrDeliveryUnconfirmed", err)
	}
	if environment.store.Current() != nil || environment.runner.hasPendingDelivery() {
		t.Fatal("permanently rejected snapshot left pending state")
	}
}

func TestOnceFailsWhenInventoryCommandCannotConfirmDelivery(t *testing.T) {
	inventory := protocol.Request{RequestID: testRequestID, Kind: "inventory", Reason: "schedule", Payload: json.RawMessage(`{}`)}
	cases := []struct {
		name      string
		collector func(t *testing.T) HostCollector
		limited   bool
		reject    bool
		uploadErr error
	}{
		{
			name: "collection failure",
			collector: func(t *testing.T) HostCollector {
				return &failingOnceCollector{message: "collect failed"}
			},
		},
		{
			name: "local snapshot limit",
			collector: func(t *testing.T) HostCollector {
				return &sliceCollector{raws: [][]byte{largeSnapshotRawForTest(t)}}
			},
			limited: true,
		},
		{
			name: "permanent rejection",
			collector: func(t *testing.T) HostCollector {
				return fakeCollector{}
			},
			reject:    true,
			uploadErr: errors.New("rejected"),
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			environment := newEnvironment(t, nil, nil, nil)
			environment.runner.collector = tc.collector(t)
			remote := remoteConfig(2, inventory)
			if tc.limited {
				raw := environment.runner.collector.(*sliceCollector).raws[0]
				remote.Limits = protocol.Limits{PollSeconds: 60, SnapshotBytes: len(raw) - 1, ResultBytes: 65536}
			}
			environment.api.pullFn = func(context.Context, int) (protocol.RemoteConfig, bool, error) {
				return remote, true, nil
			}
			if tc.reject {
				environment.api.uploadFn = func(context.Context, []byte) (transport.SnapshotReceipt, transport.Outcome, error) {
					return transport.SnapshotReceipt{}, transport.Permanent, tc.uploadErr
				}
			}
			if err := environment.runner.Once(context.Background(), true); !errors.Is(err, ErrDeliveryUnconfirmed) {
				t.Fatalf("Once error = %v, want ErrDeliveryUnconfirmed", err)
			}
			if len(environment.api.resultStates) != 1 || environment.api.resultStates[0] != "failed" {
				t.Fatalf("inventory result states = %+v", environment.api.resultStates)
			}
			if environment.runner.hasPendingDelivery() {
				t.Fatal("failed inventory left pending delivery")
			}
		})
	}
}

func TestConfirmedDeliverySurvivesRestartWithoutReupload(t *testing.T) {
	environment := newEnvironment(t, nil, nil, nil)
	environment.api.pullFn = func(context.Context, int) (protocol.RemoteConfig, bool, error) {
		return remoteConfig(1), false, nil
	}
	if err := environment.runner.Cycle(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(environment.api.uploads) != 1 || !environment.store.Delivered() {
		t.Fatalf("initial delivery uploads=%d delivered=%v", len(environment.api.uploads), environment.store.Delivered())
	}
	api := &fakeAPI{}
	restarted, restartedStore := restartEnvironment(t, environment, environment.now.Add(time.Hour), nil, api)
	if restarted.hasPendingDelivery() || !restartedStore.Delivered() {
		t.Fatal("restart treated a confirmed snapshot as pending")
	}
	if err := restarted.Cycle(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(api.uploads) != 0 {
		t.Fatalf("restart re-uploaded a confirmed snapshot: %d uploads", len(api.uploads))
	}
}

func TestUnconfirmedSnapshotRedeliveredAfterRestartWithSameSampleID(t *testing.T) {
	environment := newEnvironment(t, nil, nil, nil)
	environment.api.pullFn = func(context.Context, int) (protocol.RemoteConfig, bool, error) {
		return remoteConfig(1), false, nil
	}
	environment.api.uploadFn = func(context.Context, []byte) (transport.SnapshotReceipt, transport.Outcome, error) {
		return transport.SnapshotReceipt{}, transport.Retry, errors.New("offline")
	}
	if err := environment.runner.Cycle(context.Background()); !errors.Is(err, ErrDeliveryPending) {
		t.Fatalf("initial cycle error = %v", err)
	}
	firstUpload := append([]byte(nil), environment.api.uploads[0]...)
	api := &fakeAPI{}
	api.pullFn = func(context.Context, int) (protocol.RemoteConfig, bool, error) {
		return remoteConfig(1), false, nil
	}
	restarted, restartedStore := restartEnvironment(t, environment, environment.now.Add(time.Minute), nil, api)
	if !restarted.hasPendingDelivery() {
		t.Fatal("restart lost pending delivery for an undelivered snapshot")
	}
	if err := restarted.Cycle(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(api.uploads) != 1 || string(api.uploads[0]) != string(firstUpload) {
		t.Fatalf("post-restart delivery did not repeat the same snapshot")
	}
	if !restartedStore.Delivered() || restarted.hasPendingDelivery() {
		t.Fatal("post-restart delivery state inconsistent")
	}
	// A second restart must not upload the now-confirmed snapshot again.
	apiAgain := &fakeAPI{}
	restartedAgain, _ := restartEnvironment(t, environment, environment.now.Add(2*time.Minute), nil, apiAgain)
	if err := restartedAgain.Cycle(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(apiAgain.uploads) != 0 {
		t.Fatal("confirmed snapshot was re-uploaded after second restart")
	}
}

func TestCrashBeforeDeliveryStateWriteRedeliversSameSnapshot(t *testing.T) {
	environment := newEnvironment(t, nil, nil, nil)
	environment.api.pullFn = func(context.Context, int) (protocol.RemoteConfig, bool, error) {
		return remoteConfig(1), false, nil
	}
	if err := environment.runner.Cycle(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(environment.api.uploads) != 1 {
		t.Fatalf("initial uploads = %d", len(environment.api.uploads))
	}
	// Simulate a crash after the server accepted the snapshot but before the
	// delivery record reached disk.
	if err := os.Remove(snapshot.DeliveryPath(environment.config.QueuePath)); err != nil {
		t.Fatal(err)
	}
	api := &fakeAPI{}
	restarted, _ := restartEnvironment(t, environment, environment.now.Add(time.Minute), nil, api)
	if !restarted.hasPendingDelivery() {
		t.Fatal("missing delivery state did not keep snapshot pending")
	}
	if err := restarted.Cycle(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(api.uploads) != 1 || string(api.uploads[0]) != string(environment.api.uploads[0]) {
		t.Fatal("crash recovery did not redeliver the same snapshot")
	}
}

func TestRestartAfterSnapshotReplacementDeliversNewSnapshot(t *testing.T) {
	environment := newEnvironment(t, nil, nil, nil)
	snapshots := [][]byte{
		snapshotRawForTest(t, testSampleID),
		snapshotRawForTest(t, "77777777-7777-4777-8777-777777777777"),
	}
	environment.runner.collector = &sliceCollector{raws: snapshots[:1]}
	environment.api.pullFn = func(context.Context, int) (protocol.RemoteConfig, bool, error) {
		return remoteConfig(1), false, nil
	}
	if err := environment.runner.Cycle(context.Background()); err != nil {
		t.Fatal(err)
	}
	api := &fakeAPI{}
	collector := &sliceCollector{raws: snapshots[1:]}
	restarted, restartedStore := restartEnvironment(t, environment, environment.now.Add(24*time.Hour), collector, api)
	if err := restarted.Cycle(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(api.uploads) != 1 || string(api.uploads[0]) != string(snapshots[1]) {
		t.Fatalf("replacement snapshot after restart was not delivered once")
	}
	if string(restartedStore.Current()) != string(snapshots[1]) || !restartedStore.Delivered() {
		t.Fatal("replacement snapshot state inconsistent")
	}
	apiAgain := &fakeAPI{}
	restartedAgain, _ := restartEnvironment(t, environment, environment.now.Add(25*time.Hour), nil, apiAgain)
	if err := restartedAgain.Cycle(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(apiAgain.uploads) != 0 {
		t.Fatal("replacement snapshot was re-uploaded after restart")
	}
}

func TestCommittedStoreWarningsStillDeliverSnapshot(t *testing.T) {
	environment := newEnvironment(t, nil, nil, nil)
	environment.api.pullFn = func(context.Context, int) (protocol.RemoteConfig, bool, error) {
		return remoteConfig(1), false, nil
	}
	warningStore := &committedWarningStore{Store: environment.store, commitReplace: true, commitMark: true}
	environment.runner.store = warningStore
	if err := environment.runner.Once(context.Background(), true); err != nil {
		t.Fatalf("Once failed despite committed snapshot: %v", err)
	}
	if len(environment.api.uploads) != 1 || environment.runner.hasPendingDelivery() || !warningStore.Delivered() {
		t.Fatal("committed snapshot warning broke delivery state")
	}
	if string(environment.store.Current()) == "" {
		t.Fatal("committed snapshot missing")
	}

	rejectEnvironment := newEnvironment(t, nil, nil, nil)
	rejectEnvironment.api.pullFn = func(context.Context, int) (protocol.RemoteConfig, bool, error) {
		return remoteConfig(1), false, nil
	}
	rejectEnvironment.api.uploadFn = func(context.Context, []byte) (transport.SnapshotReceipt, transport.Outcome, error) {
		return transport.SnapshotReceipt{}, transport.Permanent, errors.New("rejected")
	}
	rejectStore := &committedWarningStore{Store: rejectEnvironment.store, commitDelete: true}
	rejectEnvironment.runner.store = rejectStore
	if err := rejectEnvironment.runner.Cycle(context.Background()); err != nil {
		t.Fatal(err)
	}
	if rejectStore.Current() != nil || rejectEnvironment.runner.hasPendingDelivery() {
		t.Fatal("committed delete warning left rejected snapshot pending")
	}
}

func TestCommittedLastCollectionWarningStillDelivers(t *testing.T) {
	environment := newEnvironment(t, nil, nil, nil)
	environment.api.pullFn = func(context.Context, int) (protocol.RemoteConfig, bool, error) {
		return remoteConfig(1), false, nil
	}
	environment.runner.saveLastCollection = func(path string, last time.Time) error {
		if err := lastcollection.Save(path, last); err != nil {
			return err
		}
		return &atomicfile.CommittedError{Err: errors.New("directory sync failed")}
	}
	if err := environment.runner.Once(context.Background(), true); err != nil {
		t.Fatalf("Once failed despite committed lastCollection: %v", err)
	}
	if !environment.runner.lastCollection.Equal(environment.now) {
		t.Fatalf("lastCollection = %v, want committed time %v", environment.runner.lastCollection, environment.now)
	}
	persisted, err := lastcollection.Load(lastcollection.Path(environment.config.QueuePath))
	if err != nil || !persisted.Equal(environment.now) {
		t.Fatalf("persisted lastCollection = %v, %v", persisted, err)
	}
	if len(environment.api.uploads) != 1 || environment.runner.hasPendingDelivery() {
		t.Fatal("committed lastCollection warning broke delivery")
	}
}

func TestRefreshConfigPreCommitFailureKeepsPreviousConfigInMemory(t *testing.T) {
	environment := newEnvironment(t, nil, nil, nil)
	environment.api.pullFn = func(context.Context, int) (protocol.RemoteConfig, bool, error) {
		return remoteConfig(2), true, nil
	}
	environment.runner.writeConfigFile = func(string, config.Config) error {
		return errors.New("rename failed")
	}
	err := environment.runner.refreshConfig(context.Background())
	if err == nil || atomicfile.Committed(err) {
		t.Fatalf("refreshConfig error = %v, want non-committed error", err)
	}
	if environment.runner.config.ConfigRevision != 1 {
		t.Fatalf("in-memory config revision = %d, want previous 1 after pre-commit failure", environment.runner.config.ConfigRevision)
	}
	configPath := filepath.Join(filepath.Dir(environment.config.QueuePath), "config.json")
	if _, statErr := os.Stat(configPath); !os.IsNotExist(statErr) {
		t.Fatalf("pre-commit failure created config: %v", statErr)
	}
}

func TestRefreshConfigCommittedWarningUpdatesMemoryAndSurfaces(t *testing.T) {
	environment := newEnvironment(t, nil, nil, nil)
	environment.api.pullFn = func(context.Context, int) (protocol.RemoteConfig, bool, error) {
		return remoteConfig(2), true, nil
	}
	configPath := filepath.Join(filepath.Dir(environment.config.QueuePath), "config.json")
	environment.runner.writeConfigFile = func(path string, configuration config.Config) error {
		if err := config.WriteAtomic(path, configuration); err != nil {
			return err
		}
		return &atomicfile.CommittedError{Err: errors.New("directory sync failed")}
	}
	err := environment.runner.Cycle(context.Background())
	if err == nil || !atomicfile.Committed(err) {
		t.Fatalf("Cycle error = %v, want committed config warning surfaced", err)
	}
	if !strings.Contains(err.Error(), "durability not confirmed") {
		t.Fatalf("config warning hides durability state: %q", err.Error())
	}
	if environment.runner.config.ConfigRevision != 2 {
		t.Fatalf("in-memory revision = %d, want committed 2", environment.runner.config.ConfigRevision)
	}
	loaded, loadErr := config.Load(configPath)
	if loadErr != nil || loaded.ConfigRevision != 2 {
		t.Fatalf("committed config not visible: %+v, %v", loaded, loadErr)
	}
	found := false
	for _, entry := range environment.runner.lastErrors {
		if entry.Code == "config_committed_warning" {
			found = true
		}
	}
	if !found {
		t.Fatalf("committed config warning not recorded in diagnostics: %+v", environment.runner.lastErrors)
	}
}

func TestWriteHealthCommittedWarningIsRecordedInsteadOfHidden(t *testing.T) {
	environment := newEnvironment(t, nil, nil, nil)
	environment.runner.writeHealthStatus = func(health.Status) error {
		return &atomicfile.CommittedError{Err: errors.New("directory sync failed")}
	}
	environment.runner.writeHealth("accepted", "")
	if len(environment.runner.lastErrors) != 1 || environment.runner.lastErrors[0].Code != "health_committed_warning" {
		t.Fatalf("health committed warning diagnostics = %+v", environment.runner.lastErrors)
	}
	environment.runner.writeHealthStatus = func(health.Status) error {
		return errors.New("rename failed")
	}
	environment.runner.writeHealth("accepted", "")
	if len(environment.runner.lastErrors) != 2 || environment.runner.lastErrors[1].Code != "health_write_failed" {
		t.Fatalf("health pre-commit failure diagnostics = %+v", environment.runner.lastErrors)
	}
}

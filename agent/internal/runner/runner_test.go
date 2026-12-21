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

	"github.com/mirivlad/MIRV/agent/internal/config"
	"github.com/mirivlad/MIRV/agent/internal/health"
	"github.com/mirivlad/MIRV/agent/internal/protocol"
	agentSchedule "github.com/mirivlad/MIRV/agent/internal/schedule"
	"github.com/mirivlad/MIRV/agent/internal/snapshot"
	"github.com/mirivlad/MIRV/agent/internal/transport"
	"github.com/mirivlad/MIRV/agent/internal/update"
)

const (
	testAgentID    = "11111111-1111-4111-8111-111111111111"
	testOrgID      = "22222222-2222-4222-8222-222222222222"
	testCommandID  = "44444444-4444-4444-8444-444444444444"
	testCommandID2 = "55555555-5555-4555-8555-555555555555"
	testSampleID   = "66666666-6666-4666-8666-666666666666"
	testCredential = "mirva_AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
)

type fakeAPI struct {
	pullFn        func(context.Context, int) (protocol.RemoteConfig, bool, error)
	uploadFn      func(context.Context, []byte) (transport.SnapshotReceipt, transport.Outcome, error)
	ackFn         func(context.Context, string, string, bool, string) error
	statusFn      func(context.Context, string, string, string, json.RawMessage) error
	resultFn      func(context.Context, string, string, string, json.RawMessage, string, string) error
	diagnosticsFn func(context.Context, protocol.DiagnosticReport) error
	pullSince     []int
	uploads       [][]byte
	acks          []bool
	resultStates  []string
	resultBodies  [][]byte
	diagnostics   []protocol.DiagnosticReport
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

func (api *fakeAPI) AckCommand(ctx context.Context, commandID, leaseToken string, accepted bool, reason string) error {
	api.acks = append(api.acks, accepted)
	if api.ackFn != nil {
		return api.ackFn(ctx, commandID, leaseToken, accepted, reason)
	}
	return nil
}

func (api *fakeAPI) CommandStatus(ctx context.Context, commandID, leaseToken, state string, progress json.RawMessage) error {
	if api.statusFn != nil {
		return api.statusFn(ctx, commandID, leaseToken, state, progress)
	}
	return nil
}

func (api *fakeAPI) CommandResult(ctx context.Context, commandID, leaseToken, state string, result json.RawMessage, errorCode, errorMessage string) error {
	api.resultStates = append(api.resultStates, state)
	api.resultBodies = append(api.resultBodies, append([]byte(nil), result...))
	if api.resultFn != nil {
		return api.resultFn(ctx, commandID, leaseToken, state, result, errorCode, errorMessage)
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

func remoteConfig(revision int, commands ...protocol.Command) protocol.RemoteConfig {
	if commands == nil {
		commands = []protocol.Command{}
	}
	return protocol.RemoteConfig{
		ConfigRevision: revision, ServerTime: "2026-12-20T00:00:00Z",
		Commands: commands,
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

func TestCommandProcessingDuplicateReplayAndCancel(t *testing.T) {
	environment := newEnvironment(t, nil, nil, nil)
	inventory := protocol.Command{CommandID: testCommandID, Kind: "inventory", Reason: "enroll", LeaseToken: "lease-1", Payload: json.RawMessage(`{}`)}
	configCommand := protocol.Command{CommandID: testCommandID2, Kind: "config", Reason: "manual", LeaseToken: "lease-2", Payload: json.RawMessage(`{}`)}
	environment.api.pullFn = func(_ context.Context, _ int) (protocol.RemoteConfig, bool, error) {
		return remoteConfig(3, inventory, configCommand), true, nil
	}
	if err := environment.runner.Cycle(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(environment.api.acks) != 2 || !environment.api.acks[0] || !environment.api.acks[1] {
		t.Fatalf("acks = %+v", environment.api.acks)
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
		t.Fatalf("uploads=%d, want one snapshot for the inventory command", len(environment.api.uploads))
	}

	uploads := len(environment.api.uploads)
	environment.now = environment.now.Add(2 * time.Minute)
	duplicateInventory := inventory
	duplicateInventory.LeaseToken = "lease-3"
	environment.api.pullFn = func(_ context.Context, _ int) (protocol.RemoteConfig, bool, error) {
		return remoteConfig(3, duplicateInventory), true, nil
	}
	if err := environment.runner.Cycle(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(environment.api.uploads) != uploads {
		t.Fatal("duplicate inventory command was re-executed")
	}
	if len(environment.api.acks) != 3 || !environment.api.acks[2] {
		t.Fatalf("duplicate ack = %+v", environment.api.acks)
	}

	environment.now = environment.now.Add(2 * time.Minute)
	canceled := protocol.Command{CommandID: "77777777-7777-4777-8777-777777777777", Kind: "diagnostics", Reason: "manual", LeaseToken: "lease-4", Payload: json.RawMessage(`{}`)}
	environment.api.pullFn = func(_ context.Context, _ int) (protocol.RemoteConfig, bool, error) {
		return remoteConfig(3, canceled), true, nil
	}
	environment.api.ackFn = func(context.Context, string, string, bool, string) error {
		return transport.ErrCommandUnavailable
	}
	if err := environment.runner.Cycle(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(environment.api.diagnostics) != 0 {
		t.Fatal("canceled command was executed")
	}
}

func TestDiagnosticsCommandAndRedactedCollectionError(t *testing.T) {
	environment := newEnvironment(t, nil, nil, nil)
	diagnostics := protocol.Command{CommandID: testCommandID, Kind: "diagnostics", Reason: "manual", LeaseToken: "lease", Payload: json.RawMessage(`{"checks":["version","queue_size"]}`)}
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
	inventory := protocol.Command{CommandID: testCommandID, Kind: "inventory", Reason: "manual", LeaseToken: "lease", Payload: json.RawMessage(`{}`)}
	environment2.api.pullFn = func(_ context.Context, _ int) (protocol.RemoteConfig, bool, error) {
		return remoteConfig(2, inventory), true, nil
	}
	environment2.api.resultFn = func(_ context.Context, _ string, _ string, state string, _ json.RawMessage, code, message string) error {
		if strings.Contains(message, strings.TrimPrefix(testCredential, "mirva_")) {
			t.Fatalf("command error leaked credential: %q", message)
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

func TestUpdateCommandScaffoldOutcomes(t *testing.T) {
	manifest := protocol.UpdateManifest{
		Version: "0.6.0", Artifact: "linux-amd64", OS: "linux", Arch: "amd64",
		SHA256: strings.Repeat("a", 64), Size: 10, MinVersion: "0.5.0", KeyID: "k1", Signature: "sig",
	}
	raw, err := json.Marshal(manifest)
	if err != nil {
		t.Fatal(err)
	}
	command := protocol.Command{CommandID: testCommandID, Kind: "update", Reason: "manual", LeaseToken: "lease", Payload: raw}
	updater := updateManagerStub{result: update.Result{Version: "0.6.0", Outcome: "failed", DetailCode: "signature_verification_unavailable"}}
	environment := newEnvironment(t, nil, nil, updater)
	environment.api.pullFn = func(_ context.Context, _ int) (protocol.RemoteConfig, bool, error) {
		return remoteConfig(2, command), true, nil
	}
	if err := environment.runner.Cycle(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(environment.api.resultStates) != 1 || environment.api.resultStates[0] != "succeeded" {
		t.Fatalf("update command state = %+v", environment.api.resultStates)
	}
	if !strings.Contains(string(environment.api.resultBodies[0]), "signature_verification_unavailable") {
		t.Fatalf("update result = %s", environment.api.resultBodies[0])
	}

	environment2 := newEnvironment(t, nil, nil, nil)
	environment2.api.pullFn = func(_ context.Context, _ int) (protocol.RemoteConfig, bool, error) {
		return remoteConfig(2, command), true, nil
	}
	environment2.api.resultFn = func(_ context.Context, _ string, _ string, state string, _ json.RawMessage, code, _ string) error {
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

func (stub updateManagerStub) Process(context.Context, protocol.Command) (update.Result, error) {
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
			ID: testCommandID, ScopeType: "agent", Kind: "interval",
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
			ID: testCommandID, ScopeType: "org", ScopeID: &scopeID, Kind: "interval",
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
		ID: testCommandID, ScopeType: "org", ScopeID: &scopeID, Kind: "cron",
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
		ID: testCommandID, ScopeType: "org", ScopeID: testOrgID, AgentID: testAgentID,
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
			ID: testCommandID, ScopeType: "global", Kind: "time",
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

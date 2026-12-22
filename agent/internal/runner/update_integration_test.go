package runner

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/mirivlad/MIRV/agent/internal/config"
	"github.com/mirivlad/MIRV/agent/internal/protocol"
	"github.com/mirivlad/MIRV/agent/internal/snapshot"
	"github.com/mirivlad/MIRV/agent/internal/transport"
	"github.com/mirivlad/MIRV/agent/internal/update"
)

// integrationUpdateServer implements the authenticated agent command contract
// used by transport.Client, including lease expiry/renewal, terminal result
// replay/conflict and a dropped response after accepting a result.
type integrationUpdateServer struct {
	t              *testing.T
	mu             sync.Mutex
	command        protocol.Command
	artifact       []byte
	artifactName   string
	revision       int
	state          string
	leaseToken     string
	leaseExpired   bool
	result         json.RawMessage
	resultState    string
	resultAttempts int
	resultStored   int
	resultReplays  int
	statusRenewals int
	dropNextResult bool
}

func (server *integrationUpdateServer) snapshot() (state string, resultStored, resultReplays, statusRenewals, resultAttempts int) {
	server.mu.Lock()
	defer server.mu.Unlock()
	return server.state, server.resultStored, server.resultReplays, server.statusRenewals, server.resultAttempts
}

func (server *integrationUpdateServer) writeJSON(w http.ResponseWriter, status int, body any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	if err := json.NewEncoder(w).Encode(body); err != nil {
		server.t.Errorf("encode test server response: %v", err)
	}
}

func (server *integrationUpdateServer) failure(w http.ResponseWriter, status int, code string) {
	server.writeJSON(w, status, map[string]string{"error": code})
}

func (server *integrationUpdateServer) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Header.Get("Authorization") != "Bearer "+testCredential {
		server.failure(w, http.StatusUnauthorized, "invalid_credential")
		return
	}
	server.mu.Lock()
	commandID := server.command.CommandID
	artifactName := server.artifactName
	revision := server.revision
	server.mu.Unlock()
	switch r.URL.Path {
	case "/api/v1/mirv-agent/config":
		if r.Method != http.MethodGet {
			server.failure(w, http.StatusMethodNotAllowed, "method")
			return
		}
		since, _ := strconv.Atoi(r.URL.Query().Get("since"))
		if since >= revision {
			w.WriteHeader(http.StatusNotModified)
			return
		}
		server.mu.Lock()
		command := server.command
		server.mu.Unlock()
		server.writeJSON(w, http.StatusOK, protocol.RemoteConfig{
			ConfigRevision: revision, ServerTime: "2026-12-20T00:00:00Z",
			Commands: []protocol.Command{command},
			Limits:   protocol.Limits{PollSeconds: 60, SnapshotBytes: 4 << 20, ResultBytes: 65536},
		})
	case "/api/v1/mirv-agent/commands/" + commandID + "/ack":
		var in struct {
			LeaseToken string `json:"lease_token"`
			Accepted   *bool  `json:"accepted"`
			Reason     string `json:"reason"`
		}
		if r.Method != http.MethodPost || json.NewDecoder(r.Body).Decode(&in) != nil || in.Accepted == nil {
			server.failure(w, http.StatusBadRequest, "invalid_input")
			return
		}
		server.mu.Lock()
		defer server.mu.Unlock()
		if in.LeaseToken != server.leaseToken {
			server.failure(w, http.StatusGone, "command_unavailable")
			return
		}
		if *in.Accepted {
			switch server.state {
			case "accepted":
				server.writeJSON(w, http.StatusOK, map[string]any{"command_id": commandID, "state": "accepted", "replayed": true})
			case "delivered":
				server.state = "accepted"
				server.writeJSON(w, http.StatusOK, map[string]any{"command_id": commandID, "state": "accepted", "replayed": false})
			default:
				server.failure(w, http.StatusConflict, "lifecycle_conflict")
			}
			return
		}
		switch server.state {
		case "delivered", "accepted", "running":
			server.state = "canceled"
			server.writeJSON(w, http.StatusOK, map[string]any{"command_id": commandID, "state": "canceled", "replayed": false})
		default:
			server.failure(w, http.StatusConflict, "lifecycle_conflict")
		}
	case "/api/v1/mirv-agent/commands/" + commandID + "/status":
		var in struct {
			LeaseToken string          `json:"lease_token"`
			State      string          `json:"state"`
			Progress   json.RawMessage `json:"progress"`
		}
		if r.Method != http.MethodPost || json.NewDecoder(r.Body).Decode(&in) != nil {
			server.failure(w, http.StatusBadRequest, "invalid_input")
			return
		}
		server.mu.Lock()
		defer server.mu.Unlock()
		if in.LeaseToken != server.leaseToken {
			server.failure(w, http.StatusGone, "command_unavailable")
			return
		}
		switch server.state {
		case "succeeded", "failed":
			if in.State != server.state {
				server.failure(w, http.StatusConflict, "lifecycle_conflict")
				return
			}
			server.writeJSON(w, http.StatusOK, map[string]any{"command_id": commandID, "state": server.state, "replayed": true})
			return
		case "delivered", "queued":
			server.failure(w, http.StatusConflict, "lifecycle_conflict")
			return
		}
		allowed := (server.state == "accepted" && (in.State == "accepted" || in.State == "running" || in.State == "succeeded" || in.State == "failed" || in.State == "canceled")) ||
			(server.state == "running" && (in.State == "running" || in.State == "succeeded" || in.State == "failed" || in.State == "canceled"))
		if !allowed {
			server.failure(w, http.StatusConflict, "lifecycle_conflict")
			return
		}
		if server.leaseExpired && (server.state == "accepted" || server.state == "running") {
			// The additive command_status renewal path refreshes an expired
			// active lease using the original token.
			server.leaseExpired = false
			server.statusRenewals++
		} else if server.leaseExpired {
			server.failure(w, http.StatusGone, "command_unavailable")
			return
		}
		server.state = in.State
		server.writeJSON(w, http.StatusOK, map[string]any{"command_id": commandID, "state": in.State, "replayed": false})
	case "/api/v1/mirv-agent/commands/" + commandID + "/result":
		if r.Method != http.MethodPost {
			server.failure(w, http.StatusBadRequest, "invalid_input")
			return
		}
		raw, err := io.ReadAll(r.Body)
		if err != nil {
			server.failure(w, http.StatusBadRequest, "invalid_input")
			return
		}
		var in struct {
			LeaseToken string          `json:"lease_token"`
			State      string          `json:"state"`
			Result     json.RawMessage `json:"result"`
		}
		if err := json.Unmarshal(raw, &in); err != nil {
			server.failure(w, http.StatusBadRequest, "invalid_input")
			return
		}
		server.mu.Lock()
		defer server.mu.Unlock()
		server.resultAttempts++
		if in.LeaseToken != server.leaseToken {
			server.failure(w, http.StatusGone, "command_unavailable")
			return
		}
		if server.state == "succeeded" || server.state == "failed" {
			if in.State != server.resultState || !sameJSON(in.Result, server.result) {
				server.failure(w, http.StatusConflict, "result_conflict")
				return
			}
			server.resultReplays++
			server.writeJSON(w, http.StatusOK, map[string]any{"command_id": commandID, "state": server.state, "replayed": true})
			return
		}
		if server.leaseExpired {
			server.failure(w, http.StatusGone, "command_unavailable")
			return
		}
		if server.state != "accepted" && server.state != "running" {
			server.failure(w, http.StatusConflict, "lifecycle_conflict")
			return
		}
		if in.State != "succeeded" || !validIntegrationUpdateResult(in.Result) {
			server.failure(w, http.StatusBadRequest, "invalid_input")
			return
		}
		server.resultStored++
		server.state = in.State
		server.resultState = in.State
		server.result = append(json.RawMessage(nil), in.Result...)
		if server.dropNextResult {
			server.dropNextResult = false
			hijacker, ok := w.(http.Hijacker)
			if !ok {
				server.t.Error("response writer does not support hijacking")
				return
			}
			connection, _, err := hijacker.Hijack()
			if err == nil {
				_ = connection.Close()
				return
			}
			server.t.Errorf("hijack dropped result response: %v", err)
		}
		server.writeJSON(w, http.StatusOK, map[string]any{"command_id": commandID, "state": in.State, "replayed": false})
	case "/api/v1/mirv-agent/snapshots":
		raw, err := io.ReadAll(r.Body)
		if err != nil {
			server.failure(w, http.StatusBadRequest, "invalid_input")
			return
		}
		metadata, err := protocol.ParseSnapshotMetadata(raw)
		if err != nil {
			server.failure(w, http.StatusUnprocessableEntity, "invalid_snapshot")
			return
		}
		server.writeJSON(w, http.StatusCreated, map[string]string{"sample_id": metadata.SampleID, "status": "accepted"})
	case "/api/v1/mirv-agent/updates/" + commandID + "/" + string(artifactName):
		server.mu.Lock()
		artifact := append([]byte(nil), server.artifact...)
		server.mu.Unlock()
		w.Header().Set("Content-Type", "application/octet-stream")
		w.Header().Set("Content-Length", strconv.Itoa(len(artifact)))
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(artifact)
	default:
		server.failure(w, http.StatusNotFound, "not_found")
	}
}

func sameJSON(left, right json.RawMessage) bool {
	var leftValue, rightValue any
	if json.Unmarshal(left, &leftValue) != nil || json.Unmarshal(right, &rightValue) != nil {
		return false
	}
	leftBytes, _ := json.Marshal(leftValue)
	rightBytes, _ := json.Marshal(rightValue)
	return string(leftBytes) == string(rightBytes)
}

func validIntegrationUpdateResult(raw json.RawMessage) bool {
	var result struct {
		Version    string `json:"version"`
		Outcome    string `json:"outcome"`
		DetailCode string `json:"detail_code"`
	}
	if json.Unmarshal(raw, &result) != nil || result.Version == "" || len(result.Version) > 64 {
		return false
	}
	switch result.Outcome {
	case "succeeded", "rolled_back", "failed":
	default:
		return false
	}
	if result.DetailCode != "" && len(result.DetailCode) > 64 {
		return false
	}
	return true
}

type selfUpdateFixture struct {
	t          *testing.T
	configPath string
	queuePath  string
	artifact   []byte
	manifest   protocol.UpdateManifest
	command    protocol.Command
	server     *integrationUpdateServer
	httpServer *httptest.Server
	client     *transport.Client
	now        time.Time
}

func newSelfUpdateFixture(t *testing.T) *selfUpdateFixture {
	t.Helper()
	artifact := []byte("verified-update-artifact-0.6.0")
	digest := sha256.Sum256(artifact)
	manifest := protocol.UpdateManifest{
		Version: "0.6.0", Artifact: "linux-amd64", OS: "linux", Arch: "amd64",
		SHA256: hex.EncodeToString(digest[:]), Size: int64(len(artifact)),
		MinVersion: "0.5.0", KeyID: "integration-key", Signature: "integration-signature",
	}
	payload, err := json.Marshal(manifest)
	if err != nil {
		t.Fatal(err)
	}
	command := protocol.Command{
		CommandID: testCommandID, Kind: "update", Reason: "manual",
		LeaseToken: "integration-lease-token", Payload: payload,
	}
	server := &integrationUpdateServer{
		t: t, command: command, artifact: artifact, revision: 2,
		state: "delivered", leaseToken: command.LeaseToken,
		artifactName: "linux-amd64",
	}
	httpServer := httptest.NewServer(server)
	t.Cleanup(httpServer.Close)
	directory := t.TempDir()
	configuration := config.Config{
		ServerURL: httpServer.URL, AgentID: testAgentID, OrgID: testOrgID,
		Credential: testCredential, QueuePath: filepath.Join(directory, "queue.json"),
		ConfigRevision: 1, VerifyTLS: false, Enabled: true,
		LogLevel: config.DefaultLogLevel,
	}
	configPath := filepath.Join(directory, "config.json")
	if err := config.WriteAtomic(configPath, configuration); err != nil {
		t.Fatal(err)
	}
	client := transport.New(configuration, "0.5.0")
	return &selfUpdateFixture{
		t: t, configPath: configPath, queuePath: configuration.QueuePath,
		artifact: artifact, manifest: manifest, command: command,
		server: server, httpServer: httpServer, client: client,
		now: time.Unix(1000, 0).UTC(),
	}
}

func (fixture *selfUpdateFixture) manager(version string, apply func(context.Context, string, protocol.UpdateManifest, string) error) update.Manager {
	now := func() time.Time { return fixture.now }
	digest := strings.Repeat("0", 64)
	if version == fixture.manifest.Version {
		digest = fixture.manifest.SHA256
	}
	return update.Manager{
		Store:            update.NewStore(fixture.queuePath),
		Downloader:       update.Downloader{Client: fixture.client},
		Verifier:         update.VerifierFunc(func(protocol.UpdateManifest) error { return nil }),
		InstalledVersion: version, Artifact: "linux-amd64", OS: "linux", Arch: "amd64",
		RunningSHA256: digest, Apply: apply, Now: now,
	}
}

func (fixture *selfUpdateFixture) runner(manager update.Manager) (*Runner, error) {
	configuration, err := config.Load(fixture.configPath)
	if err != nil {
		return nil, err
	}
	persistentStore, err := snapshot.Open(configuration.QueuePath)
	if err != nil {
		return nil, err
	}
	return New(Dependencies{
		Snapshot: persistentStore, API: fixture.client, Collector: fakeCollector{},
		Config: configuration, ConfigPath: fixture.configPath,
		Version: "0.5.0", Commit: "abc", Artifact: "linux-amd64",
		Now: func() time.Time { return fixture.now }, Updater: manager,
	})
}

func TestSelfUpdateRestartPendingLostResponseIntegration(t *testing.T) {
	fixture := newSelfUpdateFixture(t)
	applied := 0
	apply := func(_ context.Context, _ string, _ protocol.UpdateManifest, staged string) error {
		applied++
		contents, err := os.ReadFile(staged)
		if err != nil || string(contents) != string(fixture.artifact) {
			t.Fatalf("staged artifact = %q, %v", contents, err)
		}
		return nil
	}
	runner, err := fixture.runner(fixture.manager("0.5.0", apply))
	if err != nil {
		t.Fatal(err)
	}
	if err := runner.Cycle(context.Background()); err != nil {
		t.Fatal(err)
	}
	if applied != 1 {
		t.Fatalf("apply count = %d, want 1", applied)
	}
	state, resultStored, _, _, attempts := fixture.server.snapshot()
	if state != "running" || resultStored != 0 || attempts != 0 {
		t.Fatalf("before restart server state=%q stored=%d attempts=%d", state, resultStored, attempts)
	}
	if _, exists := runner.journal.Get(fixture.command.CommandID); exists {
		t.Fatal("terminal update result was journaled before the restart")
	}
	store := update.NewStore(fixture.queuePath)
	record, err := store.Read()
	if err != nil || record.State != update.StateAwaitingRestart || !record.ResultPending || record.LeaseToken != fixture.command.LeaseToken || record.SHA256 != fixture.manifest.SHA256 {
		t.Fatalf("pre-restart update state = %+v, %v", record, err)
	}

	// Host restarts with the exact expected version and running binary hash.
	fixture.now = fixture.now.Add(10 * time.Minute)
	restarted, err := fixture.runner(fixture.manager("0.6.0", func(context.Context, string, protocol.UpdateManifest, string) error {
		t.Error("update was re-applied after restart")
		return nil
	}))
	if err != nil {
		t.Fatal(err)
	}
	record, err = store.Read()
	if err != nil || record.State != update.StateSucceeded || !record.ResultPending || record.LeaseToken != fixture.command.LeaseToken {
		t.Fatalf("post-restart reconciled state = %+v, %v", record, err)
	}
	fixture.server.mu.Lock()
	fixture.server.dropNextResult = true
	fixture.server.mu.Unlock()
	if err := restarted.Cycle(context.Background()); err == nil {
		t.Fatal("cycle succeeded despite dropped result response")
	}
	jRecord, exists := restarted.journal.Get(fixture.command.CommandID)
	if !exists || jRecord.State != "succeeded" || !strings.Contains(string(jRecord.Result), `"outcome":"succeeded"`) {
		t.Fatalf("post-restart journal = %+v exists=%v", jRecord, exists)
	}
	record, err = store.Read()
	if err != nil || !record.ResultPending {
		t.Fatalf("pending cleared before confirmed response: %+v, %v", record, err)
	}
	state, resultStored, _, _, attempts = fixture.server.snapshot()
	if state != "succeeded" || resultStored != 1 || attempts != 1 {
		t.Fatalf("after dropped response server state=%q stored=%d attempts=%d", state, resultStored, attempts)
	}

	// Retry replays the exact terminal result; the dropped response is
	// acknowledged as a replay and the pending outbox clears once.
	if err := restarted.Cycle(context.Background()); err != nil {
		t.Fatal(err)
	}
	state, resultStored, resultReplays, _, attempts := fixture.server.snapshot()
	if state != "succeeded" || resultStored != 1 || resultReplays != 1 || attempts != 2 {
		t.Fatalf("after replay server state=%q stored=%d replays=%d attempts=%d", state, resultStored, resultReplays, attempts)
	}
	record, err = store.Read()
	if err != nil || record.ResultPending || record.LeaseToken != "" || record.State != update.StateSucceeded {
		t.Fatalf("delivered update state = %+v, %v", record, err)
	}
	again, exists := restarted.journal.Get(fixture.command.CommandID)
	if !exists || !sameJSON(again.Result, jRecord.Result) {
		t.Fatalf("journal result changed across retry: %+v -> %+v", jRecord, again)
	}
}

func TestSelfUpdateExpiredLeaseRenewalIntegration(t *testing.T) {
	fixture := newSelfUpdateFixture(t)
	applied := 0
	apply := func(context.Context, string, protocol.UpdateManifest, string) error {
		applied++
		return nil
	}
	runner, err := fixture.runner(fixture.manager("0.5.0", apply))
	if err != nil {
		t.Fatal(err)
	}
	if err := runner.Cycle(context.Background()); err != nil {
		t.Fatal(err)
	}
	// The host was down longer than the five-minute command lease.
	fixture.now = fixture.now.Add(20 * time.Minute)
	fixture.server.mu.Lock()
	fixture.server.leaseExpired = true
	fixture.server.mu.Unlock()
	restarted, err := fixture.runner(fixture.manager("0.6.0", apply))
	if err != nil {
		t.Fatal(err)
	}
	if err := restarted.Cycle(context.Background()); err != nil {
		t.Fatal(err)
	}
	state, resultStored, _, statusRenewals, attempts := fixture.server.snapshot()
	if state != "succeeded" || resultStored != 1 || statusRenewals != 1 || attempts != 2 {
		t.Fatalf("renewal server state=%q stored=%d renewals=%d attempts=%d", state, resultStored, statusRenewals, attempts)
	}
	if applied != 1 {
		t.Fatalf("apply count = %d, want 1", applied)
	}
	record, err := update.NewStore(fixture.queuePath).Read()
	if err != nil || record.State != update.StateSucceeded || record.ResultPending || record.LeaseToken != "" {
		t.Fatalf("delivered update state = %+v, %v", record, err)
	}
}

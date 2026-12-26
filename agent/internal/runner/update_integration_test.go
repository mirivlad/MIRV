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

// integrationUpdateServer implements the authenticated agent request contract
// used by transport.Client: config polling redelivers active requests, results
// are posted directly with no ack/status/lease, and identical terminal results
// replay idempotently.
type integrationUpdateServer struct {
	t               *testing.T
	mu              sync.Mutex
	request         protocol.Request
	artifact        []byte
	artifactName    string
	revision        int
	state           string
	result          json.RawMessage
	resultState     string
	resultAttempts  int
	resultStored    int
	resultReplays   int
	dropNextResult  bool
	deliverTerminal bool
}

func (server *integrationUpdateServer) snapshot() (state string, resultStored, resultReplays, resultAttempts int) {
	server.mu.Lock()
	defer server.mu.Unlock()
	return server.state, server.resultStored, server.resultReplays, server.resultAttempts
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
	request := server.request
	requestID := request.RequestID
	artifactName := server.artifactName
	revision := server.revision
	state := server.state
	deliverTerminal := server.deliverTerminal
	server.mu.Unlock()
	switch r.URL.Path {
	case "/api/v1/mirv-agent/config":
		if r.Method != http.MethodGet {
			server.failure(w, http.StatusMethodNotAllowed, "method")
			return
		}
		var requests []protocol.Request
		if state == "running" || (state != "running" && deliverTerminal) {
			requests = []protocol.Request{request}
		}
		server.writeJSON(w, http.StatusOK, protocol.RemoteConfig{
			ConfigRevision: revision, ServerTime: "2026-12-20T00:00:00Z",
			Requests: requests,
			Limits:   protocol.Limits{PollSeconds: 60, SnapshotBytes: 4 << 20, ResultBytes: 65536},
		})
	case "/api/v1/mirv-agent/requests/" + requestID + "/result":
		if r.Method != http.MethodPost {
			server.failure(w, http.StatusBadRequest, "invalid_input")
			return
		}
		var in struct {
			State        string          `json:"state"`
			Result       json.RawMessage `json:"result"`
			ErrorCode    string          `json:"error_code"`
			ErrorMessage string          `json:"error_message"`
		}
		if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
			server.failure(w, http.StatusBadRequest, "invalid_input")
			return
		}
		server.mu.Lock()
		defer server.mu.Unlock()
		server.resultAttempts++
		if server.state == "succeeded" || server.state == "failed" {
			if in.State == server.resultState && sameJSON(in.Result, server.result) {
				server.resultReplays++
				server.writeJSON(w, http.StatusOK, map[string]any{"request_id": requestID, "state": server.state, "replayed": true})
				return
			}
			server.failure(w, http.StatusConflict, "result_conflict")
			return
		}
		if server.state != "running" {
			server.failure(w, http.StatusConflict, "request_not_active")
			return
		}
		if in.State != "succeeded" || !validIntegrationUpdateResult(in.Result) {
			server.failure(w, http.StatusBadRequest, "invalid_input")
			return
		}
		if server.dropNextResult {
			// Simulate a lost response before the result is stored: the server
			// keeps the request running and redelivers it on the next poll.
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
		server.resultStored++
		server.state = in.State
		server.resultState = in.State
		server.result = append(json.RawMessage(nil), in.Result...)
		server.writeJSON(w, http.StatusOK, map[string]any{"request_id": requestID, "state": in.State, "replayed": false})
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
	case "/api/v1/mirv-agent/updates/" + requestID + "/" + artifactName:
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
	request    protocol.Request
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
	request := protocol.Request{
		RequestID: testRequestID, Kind: "update", Reason: "manual", Payload: payload,
	}
	server := &integrationUpdateServer{
		t: t, request: request, artifact: artifact, revision: 2,
		state: "running", artifactName: "linux-amd64",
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
		artifact: artifact, manifest: manifest, request: request,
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
	apply := func(_ context.Context, requestID string, _ protocol.UpdateManifest, staged string) error {
		applied++
		if requestID != testRequestID {
			t.Fatalf("applied request id = %q", requestID)
		}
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
	state, resultStored, _, attempts := fixture.server.snapshot()
	if state != "running" || resultStored != 0 || attempts != 0 {
		t.Fatalf("before restart server state=%q stored=%d attempts=%d", state, resultStored, attempts)
	}
	store := update.NewStore(fixture.queuePath)
	record, err := store.Read()
	if err != nil || record.State != update.StateAwaitingRestart || record.RequestID != testRequestID || record.SHA256 != fixture.manifest.SHA256 {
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
	if err != nil || record.State != update.StateSucceeded || record.RequestID != testRequestID {
		t.Fatalf("post-restart reconciled state = %+v, %v", record, err)
	}
	// The next regular API poll reports the reconciled success, but the
	// response is lost before the server stores it; the server keeps the
	// request running and redelivers it on the next poll.
	fixture.server.mu.Lock()
	fixture.server.dropNextResult = true
	fixture.server.mu.Unlock()
	if err := restarted.Cycle(context.Background()); err == nil {
		t.Fatal("cycle succeeded despite dropped result response")
	}
	state, resultStored, _, attempts = fixture.server.snapshot()
	if state != "running" || resultStored != 0 || attempts != 1 {
		t.Fatalf("after dropped response server state=%q stored=%d attempts=%d", state, resultStored, attempts)
	}
	record, err = store.Read()
	if err != nil || record.State != update.StateSucceeded || record.RequestID != testRequestID {
		t.Fatalf("state changed on lost result response = %+v, %v", record, err)
	}

	// The next config poll retries the same terminal result from the durable
	// update record without re-applying the artifact.
	fixture.now = fixture.now.Add(2 * time.Minute)
	if err := restarted.Cycle(context.Background()); err != nil {
		t.Fatal(err)
	}
	state, resultStored, resultReplays, attempts := fixture.server.snapshot()
	if state != "succeeded" || resultStored != 1 || resultReplays != 0 || attempts != 2 {
		t.Fatalf("after retry server state=%q stored=%d replays=%d attempts=%d", state, resultStored, resultReplays, attempts)
	}
	if applied != 1 {
		t.Fatalf("apply count = %d after restart retry, want 1", applied)
	}

	// A duplicated terminal delivery is idempotent and still never re-applies.
	fixture.server.mu.Lock()
	fixture.server.deliverTerminal = true
	fixture.server.mu.Unlock()
	fixture.now = fixture.now.Add(2 * time.Minute)
	if err := restarted.Cycle(context.Background()); err != nil {
		t.Fatal(err)
	}
	state, resultStored, resultReplays, attempts = fixture.server.snapshot()
	if state != "succeeded" || resultStored != 1 || resultReplays != 1 || attempts != 3 {
		t.Fatalf("after replay server state=%q stored=%d replays=%d attempts=%d", state, resultStored, resultReplays, attempts)
	}
	if applied != 1 {
		t.Fatalf("apply count = %d after duplicate result, want 1", applied)
	}
	var reported struct {
		Version string `json:"version"`
		Outcome string `json:"outcome"`
	}
	if err := json.Unmarshal(fixture.server.result, &reported); err != nil || reported.Version != "0.6.0" || reported.Outcome != "succeeded" {
		t.Fatalf("reported update result = %+v, %v", reported, err)
	}
	record, err = store.Read()
	if err != nil || record.State != update.StateSucceeded || record.RequestID != testRequestID {
		t.Fatalf("final update state = %+v, %v", record, err)
	}
}

func TestSelfUpdateRestartAfterLongDowntimeIntegration(t *testing.T) {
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
	// The host is down for three weeks. No lease or expiry exists in the
	// server-addressed request contract, so the same request is redelivered.
	fixture.now = fixture.now.Add(21 * 24 * time.Hour)
	restarted, err := fixture.runner(fixture.manager("0.6.0", func(context.Context, string, protocol.UpdateManifest, string) error {
		t.Error("update was re-applied after long downtime")
		return nil
	}))
	if err != nil {
		t.Fatal(err)
	}
	if err := restarted.Cycle(context.Background()); err != nil {
		t.Fatal(err)
	}
	state, resultStored, resultReplays, attempts := fixture.server.snapshot()
	if state != "succeeded" || resultStored != 1 || resultReplays != 0 || attempts != 1 {
		t.Fatalf("after downtime server state=%q stored=%d replays=%d attempts=%d", state, resultStored, resultReplays, attempts)
	}
	if applied != 1 {
		t.Fatalf("apply count = %d, want 1", applied)
	}
	record, err := update.NewStore(fixture.queuePath).Read()
	if err != nil || record.State != update.StateSucceeded || record.RequestID != testRequestID {
		t.Fatalf("delivered update state = %+v, %v", record, err)
	}
}

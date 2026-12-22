package enroll

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/mirivlad/MIRV/agent/internal/atomicfile"
	"github.com/mirivlad/MIRV/agent/internal/config"
	"github.com/mirivlad/MIRV/agent/internal/protocol"
)

const (
	testAgentID = "11111111-1111-4111-8111-111111111111"
	testOrgID   = "22222222-2222-4222-8222-222222222222"
	testCredID  = "33333333-3333-4333-8333-333333333333"
)

var (
	testRegistrationKey = "mirvk_" + base64.RawURLEncoding.EncodeToString(make([]byte, 32))
	testCredential      = "mirva_" + base64.RawURLEncoding.EncodeToString(make([]byte, 32))
)

func validEnrollmentResponse() map[string]any {
	return map[string]any{
		"agent_id":        testAgentID,
		"org_id":          testOrgID,
		"credential":      testCredential,
		"credential_id":   testCredID,
		"config_revision": 1,
		"server_time":     "2026-12-20T00:00:00Z",
		"schedule":        nil,
		"limits": map[string]any{
			"poll_seconds": 60, "snapshot_bytes": 4194304, "command_result_bytes": 65536,
		},
		"capabilities": []string{protocol.SnapshotV1},
	}
}

func writeBootstrap(t *testing.T, directory, serverURL string, mode os.FileMode) string {
	t.Helper()
	bootstrap := map[string]any{
		"server_url": serverURL,
		"key":        testRegistrationKey,
		"os":         runtime.GOOS,
		"arch":       runtime.GOARCH,
	}
	raw, err := json.Marshal(bootstrap)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(directory, "enroll.json")
	if err := os.WriteFile(path, raw, mode); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestActivateEnrollsWritesPrivateConfigAndConsumesBootstrap(t *testing.T) {
	var requestBody map[string]any
	var authorization, cookie, contentType string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/v1/mirv-agent/enroll" || r.Method != http.MethodPost {
			t.Errorf("unexpected request %s %s", r.Method, r.URL.Path)
		}
		authorization = r.Header.Get("Authorization")
		cookie = r.Header.Get("Cookie")
		contentType = r.Header.Get("Content-Type")
		raw, _ := io.ReadAll(r.Body)
		if err := json.Unmarshal(raw, &requestBody); err != nil {
			t.Errorf("invalid request JSON: %v", err)
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusCreated)
		_ = json.NewEncoder(w).Encode(validEnrollmentResponse())
	}))
	defer server.Close()

	directory := t.TempDir()
	bootstrapPath := writeBootstrap(t, directory, server.URL, 0600)
	configPath := filepath.Join(directory, "config.json")
	queuePath := filepath.Join(directory, "state", "queue.json")
	if err := os.MkdirAll(filepath.Dir(queuePath), 0700); err != nil {
		t.Fatal(err)
	}
	if err := Activate(context.Background(), Request{
		BootstrapPath: bootstrapPath, OutputConfig: configPath, QueuePath: queuePath, Version: "0.5.0",
	}); err != nil {
		t.Fatal(err)
	}
	if authorization != "" || cookie != "" {
		t.Fatalf("enroll sent unexpected credentials headers: auth=%q cookie=%q", authorization, cookie)
	}
	if contentType != "application/json" {
		t.Fatalf("Content-Type = %q", contentType)
	}
	if requestBody["registration_key"] != testRegistrationKey || requestBody["schema_version"].(float64) != 1 ||
		requestBody["os"] != runtime.GOOS || requestBody["arch"] != runtime.GOARCH {
		t.Fatalf("unexpected enrollment request: %+v", requestBody)
	}
	capabilities, _ := requestBody["capabilities"].([]any)
	if len(capabilities) != 3 {
		t.Fatalf("capabilities = %+v", requestBody["capabilities"])
	}
	loaded, err := config.Load(configPath)
	if err != nil {
		t.Fatal(err)
	}
	if loaded.AgentID != testAgentID || loaded.OrgID != testOrgID || loaded.Credential != testCredential ||
		loaded.QueuePath != queuePath || !loaded.VerifyTLS || !loaded.Enabled {
		t.Fatalf("unexpected configuration: %+v", loaded)
	}
	if runtime.GOOS != "windows" {
		info, err := os.Stat(configPath)
		if err != nil {
			t.Fatal(err)
		}
		if info.Mode().Perm() != 0600 {
			t.Fatalf("config mode = %o, want 600", info.Mode().Perm())
		}
	}
	if _, err := os.Stat(bootstrapPath); !os.IsNotExist(err) {
		t.Fatalf("bootstrap file still exists: %v", err)
	}
}

func TestActivateRejectsInvalidBootstrapPermissionsAndContent(t *testing.T) {
	if runtime.GOOS != "windows" {
		directory := t.TempDir()
		path := writeBootstrap(t, directory, "http://127.0.0.1:1", 0644)
		if err := Activate(context.Background(), Request{BootstrapPath: path, OutputConfig: filepath.Join(directory, "config.json")}); err == nil {
			t.Fatal("bootstrap with permissive mode accepted")
		}
	}
	if _, err := ParseBootstrap([]byte(`{"server_url":"http://127.0.0.1:1","key":"bad","os":"` + runtime.GOOS + `","arch":"` + runtime.GOARCH + `"}`)); err == nil {
		t.Fatal("invalid registration key accepted")
	}
	if _, err := ParseBootstrap([]byte(`{"server_url":"http://127.0.0.1:1","key":"` + testRegistrationKey + `","os":"plan9","arch":"mips"}`)); err == nil {
		t.Fatal("mismatched platform accepted")
	}
	if _, err := ParseBootstrap([]byte(`{"server_url":"http://127.0.0.1:1","key":"` + testRegistrationKey + `","os":"` + runtime.GOOS + `","arch":"` + runtime.GOARCH + `","unknown":true}`)); err == nil {
		t.Fatal("unknown bootstrap field accepted")
	}
	if _, err := ParseBootstrap([]byte(`{"server_url":"https://user:pass@mirv.example.test","key":"` + testRegistrationKey + `","os":"` + runtime.GOOS + `","arch":"` + runtime.GOARCH + `"}`)); err == nil {
		t.Fatal("bootstrap URL with credentials accepted")
	}
}

func TestActivateRejectsInvalidResponsesWithoutWritingConfig(t *testing.T) {
	cases := map[string]struct {
		status int
		body   string
	}{
		"unauthorized":       {http.StatusUnauthorized, `{"error":"invalid_registration_key"}`},
		"unknown field":      {http.StatusCreated, `{"agent_id":"` + testAgentID + `","org_id":"` + testOrgID + `","credential":"` + testCredential + `","credential_id":"` + testCredID + `","config_revision":1,"server_time":"2026-12-20T00:00:00Z","schedule":null,"limits":{"poll_seconds":60,"snapshot_bytes":4194304,"command_result_bytes":65536},"capabilities":[],"extra":1}`},
		"trailing data":      {http.StatusCreated, `{"agent_id":"` + testAgentID + `"} {}`},
		"invalid credential": {http.StatusCreated, `{"agent_id":"` + testAgentID + `","org_id":"` + testOrgID + `","credential":"bad","credential_id":"` + testCredID + `","config_revision":1,"server_time":"2026-12-20T00:00:00Z","schedule":null,"limits":{"poll_seconds":60,"snapshot_bytes":4194304,"command_result_bytes":65536},"capabilities":[]}`},
	}
	for name, test := range cases {
		t.Run(name, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(test.status)
				_, _ = io.WriteString(w, test.body)
			}))
			defer server.Close()
			directory := t.TempDir()
			bootstrapPath := writeBootstrap(t, directory, server.URL, 0600)
			configPath := filepath.Join(directory, "config.json")
			queuePath := filepath.Join(directory, "queue.json")
			err := Activate(context.Background(), Request{
				BootstrapPath: bootstrapPath, OutputConfig: configPath, QueuePath: queuePath, Version: "0.5.0",
			})
			if err == nil {
				t.Fatal("invalid enrollment response accepted")
			}
			if _, statErr := os.Stat(configPath); !os.IsNotExist(statErr) {
				t.Fatal("config written after rejected enrollment")
			}
			if _, statErr := os.Stat(bootstrapPath); statErr != nil {
				t.Fatal("bootstrap removed after rejected enrollment")
			}
		})
	}
}

func TestActivateRejectsOversizedResponse(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusCreated)
		_, _ = io.WriteString(w, strings.Repeat("x", maxResponseBytes+1))
	}))
	defer server.Close()
	directory := t.TempDir()
	bootstrapPath := writeBootstrap(t, directory, server.URL, 0600)
	err := Activate(context.Background(), Request{
		BootstrapPath: bootstrapPath, OutputConfig: filepath.Join(directory, "config.json"),
		QueuePath: filepath.Join(directory, "queue.json"), Version: "0.5.0",
	})
	if err == nil {
		t.Fatal("oversized enrollment response accepted")
	}
}

func enrollmentTestServer(t *testing.T) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusCreated)
		_ = json.NewEncoder(w).Encode(validEnrollmentResponse())
	}))
}

func TestActivateCommittedConfigWarningIsReportedSafely(t *testing.T) {
	server := enrollmentTestServer(t)
	defer server.Close()
	directory := t.TempDir()
	bootstrapPath := writeBootstrap(t, directory, server.URL, 0600)
	configPath := filepath.Join(directory, "config.json")
	queuePath := filepath.Join(directory, "queue.json")
	original := activateWriteFile
	defer func() { activateWriteFile = original }()
	activateWriteFile = func(path string, configuration config.Config) error {
		if err := config.WriteAtomic(path, configuration); err != nil {
			return err
		}
		return &atomicfile.CommittedError{Err: errors.New("directory sync failed")}
	}
	err := Activate(context.Background(), Request{
		BootstrapPath: bootstrapPath, OutputConfig: configPath, QueuePath: queuePath, Version: "0.5.0",
	})
	if err == nil || !atomicfile.Committed(err) {
		t.Fatalf("Activate error = %v, want committed warning", err)
	}
	if !strings.Contains(err.Error(), "durability not confirmed") {
		t.Fatalf("Activate diagnostic hides durability warning: %q", err.Error())
	}
	if strings.Contains(err.Error(), testCredential) || strings.Contains(err.Error(), strings.TrimPrefix(testCredential, "mirva_")) {
		t.Fatalf("Activate error leaked credential: %q", err.Error())
	}
	loaded, loadErr := config.Load(configPath)
	if loadErr != nil || loaded.AgentID != testAgentID {
		t.Fatalf("committed config not visible: %+v, %v", loaded, loadErr)
	}
	// The bootstrap is retained because durability was not confirmed.
	if _, statErr := os.Stat(bootstrapPath); statErr != nil {
		t.Fatalf("bootstrap removed despite unconfirmed durability: %v", statErr)
	}

	// Pre-commit write failure must not remove the bootstrap or claim commit.
	activateWriteFile = func(string, config.Config) error { return errors.New("rename failed") }
	configPath2 := filepath.Join(directory, "config2.json")
	err = Activate(context.Background(), Request{
		BootstrapPath: bootstrapPath, OutputConfig: configPath2, QueuePath: queuePath, Version: "0.5.0",
	})
	if err == nil || atomicfile.Committed(err) {
		t.Fatalf("pre-commit Activate error = %v, want non-committed error", err)
	}
	if _, statErr := os.Stat(configPath2); !os.IsNotExist(statErr) {
		t.Fatal("pre-commit failure created config")
	}
	if _, statErr := os.Stat(bootstrapPath); statErr != nil {
		t.Fatalf("bootstrap removed on pre-commit failure: %v", statErr)
	}
}

func TestWriteConfigAtomicPropagatesPostCommitSyncFailure(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.json")
	configuration := config.Config{
		ServerURL: "https://mirv.example.test", AgentID: testAgentID, OrgID: testOrgID,
		Credential: testCredential, QueuePath: filepath.Join(t.TempDir(), "queue.json"),
		ConfigRevision: 1, VerifyTLS: true, Enabled: true, LogLevel: config.DefaultLogLevel,
	}
	original := atomicWriteFile
	defer func() { atomicWriteFile = original }()
	atomicWriteFile = func(target string, data []byte, mode os.FileMode) error {
		if err := os.WriteFile(target, data, mode); err != nil {
			return err
		}
		return &atomicfile.CommittedError{Err: errors.New("directory sync failed")}
	}
	err := WriteConfigAtomic(path, configuration)
	if err == nil || !atomicfile.Committed(err) {
		t.Fatalf("WriteConfigAtomic error = %v, want committed warning", err)
	}
	if loaded, loadErr := config.Load(path); loadErr != nil || loaded.AgentID != testAgentID {
		t.Fatalf("committed config not visible: %+v, %v", loaded, loadErr)
	}
}

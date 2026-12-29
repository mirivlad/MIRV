package enroll

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	"github.com/mirivlad/MIRV/agent/internal/config"
	"github.com/mirivlad/MIRV/agent/internal/protocol"
)

func writeKeylessBootstrap(t *testing.T, directory, serverURL string) string {
	t.Helper()
	raw, err := json.Marshal(map[string]string{
		"server_url": serverURL,
		"os":         runtime.GOOS,
		"arch":       runtime.GOARCH,
	})
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(directory, "keyless-bootstrap.json")
	if err := os.WriteFile(path, raw, 0600); err != nil {
		t.Fatal(err)
	}
	return path
}

type keylessTestServer struct {
	challenges map[string]string
	issued     []string
	sequence   byte
}

func (s *keylessTestServer) challenge(t *testing.T, w http.ResponseWriter, r *http.Request) {
	t.Helper()
	if r.URL.Path != "/api/v1/mirv-agent/enroll/challenge" || r.Method != http.MethodPost {
		t.Errorf("unexpected request %s %s", r.Method, r.URL.Path)
	}
	var body struct {
		SchemaVersion int `json:"schema_version"`
		Identity      struct {
			Algorithm string `json:"algorithm"`
			PublicKey string `json:"public_key"`
		} `json:"identity"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil || body.SchemaVersion != 1 ||
		body.Identity.Algorithm != "ed25519" || body.Identity.PublicKey == "" {
		t.Errorf("invalid challenge request: %+v, %v", body, err)
	}
	if s.challenges == nil {
		s.challenges = map[string]string{}
	}
	var raw [32]byte
	raw[0] = s.sequence
	raw[31] = 1
	s.sequence++
	token := base64.RawURLEncoding.EncodeToString(raw[:])
	s.challenges[body.Identity.PublicKey] = token
	s.issued = append(s.issued, token)
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]string{
		"challenge":  token,
		"expires_at": time.Now().Add(2 * time.Minute).UTC().Format(time.RFC3339Nano),
	})
}

func (s *keylessTestServer) verifyRequest(t *testing.T, r *http.Request) (map[string]any, string, string) {
	t.Helper()
	var body map[string]any
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		t.Errorf("decode keyless request: %v", err)
	}
	if _, ok := body["registration_key"]; ok {
		t.Errorf("keyless request contains registration_key")
	}
	identity, _ := body["identity"].(map[string]any)
	algorithm, _ := identity["algorithm"].(string)
	publicText, _ := identity["public_key"].(string)
	signatureText, _ := identity["signature"].(string)
	publicKey, err := base64.RawURLEncoding.DecodeString(publicText)
	if err != nil || len(publicKey) != ed25519.PublicKeySize {
		t.Fatalf("invalid public key in request: %v", err)
	}
	signature, err := base64.RawURLEncoding.DecodeString(signatureText)
	if err != nil || len(signature) != ed25519.SignatureSize {
		t.Fatalf("invalid signature encoding: %v", err)
	}
	capabilitiesRaw, _ := body["capabilities"].([]any)
	capabilities := make([]string, 0, len(capabilitiesRaw))
	for _, item := range capabilitiesRaw {
		value, _ := item.(string)
		capabilities = append(capabilities, value)
	}
	challenge, _ := body["challenge"].(string)
	nonce, _ := body["nonce"].(string)
	hostname, _ := body["hostname"].(string)
	osName, _ := body["os"].(string)
	arch, _ := body["arch"].(string)
	version, _ := body["agent_version"].(string)
	if algorithm != "ed25519" || challenge == "" || challenge != s.challenges[publicText] ||
		!ed25519.Verify(publicKey, protocol.EnrollSignatureMessage("http://"+r.Host, challenge, nonce, hostname, osName, arch, version, publicText, capabilities), signature) {
		t.Errorf("keyless request signature/challenge invalid")
	}
	if body["binding"].(map[string]any)["org_id"] != nil {
		t.Errorf("keyless request unexpectedly bound an organization")
	}
	return body, publicText, challenge
}

func TestKeylessEnrollmentPendingApprovalAndResume(t *testing.T) {
	approved := false
	var seenPublic []string
	state := &keylessTestServer{}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/v1/mirv-agent/enroll/challenge" {
			state.challenge(t, w, r)
			return
		}
		if r.URL.Path != "/api/v1/mirv-agent/enroll" || r.Method != http.MethodPost {
			t.Errorf("unexpected request %s %s", r.Method, r.URL.Path)
		}
		_, publicText, _ := state.verifyRequest(t, r)
		seenPublic = append(seenPublic, publicText)
		w.Header().Set("Content-Type", "application/json")
		if !approved {
			w.WriteHeader(http.StatusAccepted)
			_, _ = w.Write([]byte(`{"status":"pending","retry_after":30}`))
			return
		}
		w.WriteHeader(http.StatusCreated)
		_ = json.NewEncoder(w).Encode(validEnrollmentResponse())
	}))
	defer server.Close()
	directory := t.TempDir()
	bootstrapPath := writeKeylessBootstrap(t, directory, server.URL)
	configPath := filepath.Join(directory, "config.json")
	queuePath := filepath.Join(directory, "state", "queue.json")
	if err := os.MkdirAll(filepath.Dir(queuePath), 0700); err != nil {
		t.Fatal(err)
	}
	err := Activate(context.Background(), Request{
		BootstrapPath: bootstrapPath, OutputConfig: configPath, QueuePath: queuePath, Version: "0.5.2",
	})
	if !errors.Is(err, ErrPendingApproval) {
		t.Fatalf("Activate error = %v, want pending", err)
	}
	if _, statErr := os.Stat(configPath); !os.IsNotExist(statErr) {
		t.Fatal("config written while enrollment is pending")
	}
	if _, statErr := os.Stat(bootstrapPath); !os.IsNotExist(statErr) {
		t.Fatal("keyless bootstrap not consumed")
	}
	if !PendingAvailable(configPath) {
		t.Fatal("pending state missing")
	}
	identityPath := IdentityPath(configPath)
	info, statErr := os.Stat(identityPath)
	if statErr != nil || (runtime.GOOS != "windows" && info.Mode().Perm() != 0600) {
		t.Fatalf("identity permissions invalid: %v %v", info, statErr)
	}
	// Resume retains the exact persistent identity and writes private config on approval.
	approved = true
	if err := Resume(context.Background(), ResumeRequest{ConfigPath: configPath, Version: "0.5.2"}); err != nil {
		t.Fatal(err)
	}
	if len(seenPublic) != 2 || seenPublic[0] != seenPublic[1] {
		t.Fatalf("identity changed between pending and approved polls: %v", seenPublic)
	}
	if len(state.issued) != 2 || state.issued[0] == state.issued[1] {
		t.Fatalf("each keyless attempt must use a fresh challenge: %v", state.issued)
	}
	if PendingAvailable(configPath) {
		t.Fatal("pending state not removed after approval")
	}
	loaded, err := config.Load(configPath)
	if err != nil || loaded.AgentID != testAgentID || loaded.OrgID != testOrgID || loaded.Credential != testCredential {
		t.Fatalf("unexpected approved config: %+v, %v", loaded, err)
	}
	if loaded.QueuePath != queuePath {
		t.Fatalf("queue path = %q, want %q", loaded.QueuePath, queuePath)
	}
}

func TestKeylessEnrollmentRejectedIsTerminalAndSavesNothing(t *testing.T) {
	state := &keylessTestServer{}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/v1/mirv-agent/enroll/challenge" {
			state.challenge(t, w, r)
			return
		}
		state.verifyRequest(t, r)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusForbidden)
		_, _ = w.Write([]byte(`{"error":"enrollment_rejected"}`))
	}))
	defer server.Close()
	directory := t.TempDir()
	bootstrapPath := writeKeylessBootstrap(t, directory, server.URL)
	configPath := filepath.Join(directory, "config.json")
	err := Activate(context.Background(), Request{
		BootstrapPath: bootstrapPath, OutputConfig: configPath, QueuePath: filepath.Join(directory, "queue.json"), Version: "0.5.2",
	})
	if !errors.Is(err, ErrEnrollmentRejected) {
		t.Fatalf("Activate error = %v, want rejected", err)
	}
	if _, statErr := os.Stat(configPath); !os.IsNotExist(statErr) {
		t.Fatal("config written for rejected enrollment")
	}
	if PendingAvailable(configPath) {
		t.Fatal("rejected enrollment left pending state")
	}
}

func TestKeylessBootstrapValidation(t *testing.T) {
	platform := `"os":"` + runtime.GOOS + `","arch":"` + runtime.GOARCH + `"`
	if _, err := ParseBootstrap([]byte(`{"server_url":"http://127.0.0.1:1",` + platform + `}`)); err != nil {
		t.Fatalf("valid keyless bootstrap rejected: %v", err)
	}
	if _, err := ParseBootstrap([]byte(`{"server_url":"http://127.0.0.1:1",` + platform + `,"org_id":"20000000-0000-4000-8000-000000000001"}`)); err == nil {
		t.Fatal("keyless bootstrap with organization binding accepted")
	}
}

func TestKeylessRetryAfterLostResponseUsesNewChallenge(t *testing.T) {
	state := &keylessTestServer{}
	var seenPublic []string
	var seenChallenges []string
	attempts := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/v1/mirv-agent/enroll/challenge" {
			state.challenge(t, w, r)
			return
		}
		_, publicText, challenge := state.verifyRequest(t, r)
		seenPublic = append(seenPublic, publicText)
		seenChallenges = append(seenChallenges, challenge)
		attempts++
		if attempts == 1 {
			hijacker, ok := w.(http.Hijacker)
			if !ok {
				t.Errorf("test server does not support hijacking")
				return
			}
			conn, _, err := hijacker.Hijack()
			if err != nil {
				t.Errorf("hijack: %v", err)
				return
			}
			_ = conn.Close()
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusCreated)
		_ = json.NewEncoder(w).Encode(validEnrollmentResponse())
	}))
	defer server.Close()
	directory := t.TempDir()
	bootstrapPath := writeKeylessBootstrap(t, directory, server.URL)
	configPath := filepath.Join(directory, "config.json")
	queuePath := filepath.Join(directory, "state", "queue.json")
	if err := os.MkdirAll(filepath.Dir(queuePath), 0700); err != nil {
		t.Fatal(err)
	}
	if err := Activate(context.Background(), Request{
		BootstrapPath: bootstrapPath, OutputConfig: configPath, QueuePath: queuePath, Version: "0.5.2",
	}); err == nil {
		t.Fatal("lost enrollment response unexpectedly succeeded")
	}
	if _, err := os.Stat(configPath); !os.IsNotExist(err) {
		t.Fatal("config created after lost response")
	}
	if err := Activate(context.Background(), Request{
		BootstrapPath: bootstrapPath, OutputConfig: configPath, QueuePath: queuePath, Version: "0.5.2",
	}); err != nil {
		t.Fatalf("retry after lost response failed: %v", err)
	}
	if len(seenPublic) != 2 || seenPublic[0] != seenPublic[1] {
		t.Fatalf("retry changed identity: %v", seenPublic)
	}
	if len(seenChallenges) != 2 || seenChallenges[0] == seenChallenges[1] {
		t.Fatalf("retry reused challenge: %v", seenChallenges)
	}
	loaded, err := config.Load(configPath)
	if err != nil || loaded.AgentID != testAgentID {
		t.Fatalf("config after retry = %+v, %v", loaded, err)
	}
}

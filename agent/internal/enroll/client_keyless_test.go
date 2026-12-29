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

func verifyKeylessRequest(t *testing.T, r *http.Request) (map[string]any, string) {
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
	nonce, _ := body["nonce"].(string)
	hostname, _ := body["hostname"].(string)
	osName, _ := body["os"].(string)
	arch, _ := body["arch"].(string)
	version, _ := body["agent_version"].(string)
	if algorithm != "ed25519" || !ed25519.Verify(publicKey, protocol.EnrollSignatureMessage("http://"+r.Host, nonce, hostname, osName, arch, version, publicText), signature) {
		t.Errorf("keyless request signature invalid")
	}
	if body["binding"].(map[string]any)["org_id"] != nil {
		t.Errorf("keyless request unexpectedly bound an organization")
	}
	return body, publicText
}

func TestKeylessEnrollmentPendingApprovalAndResume(t *testing.T) {
	approved := false
	var seenPublic []string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/v1/mirv-agent/enroll" || r.Method != http.MethodPost {
			t.Errorf("unexpected request %s %s", r.Method, r.URL.Path)
		}
		_, publicText := verifyKeylessRequest(t, r)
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
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		verifyKeylessRequest(t, r)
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

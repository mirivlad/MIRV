package transport

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/mirivlad/MIRV/agent/internal/config"
	"github.com/mirivlad/MIRV/agent/internal/protocol"
)

const (
	testAgentID    = "11111111-1111-4111-8111-111111111111"
	testOrgID      = "22222222-2222-4222-8222-222222222222"
	testRequestID  = "44444444-4444-4444-8444-444444444444"
	testSampleID   = "55555555-5555-4555-8555-555555555555"
	testCredential = "mirva_AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
)

func testConfig(serverURL string) config.Config {
	return config.Config{
		ServerURL: serverURL, AgentID: testAgentID, OrgID: testOrgID,
		Credential: testCredential, QueuePath: filepath.Join("/tmp", "queue.json"),
		ConfigRevision: 1, VerifyTLS: true, Enabled: true,
		LogLevel: config.DefaultLogLevel,
	}
}

func validRemoteConfigJSON() string {
	return `{"config_revision":1,"server_time":"2026-12-20T00:00:00Z","schedule":null,"requests":[],` +
		`"limits":{"poll_seconds":60,"snapshot_bytes":4194304,"result_bytes":65536}}`
}

func TestTLSVerificationIsEnforced(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, validRemoteConfigJSON())
	}))
	defer server.Close()

	untrusted := New(testConfig(server.URL), "0.5.0")
	_, _, err := untrusted.PullConfig(context.Background(), 0)
	if err == nil {
		t.Fatal("default client trusted an untrusted test certificate")
	}
	var unknownAuthority interface{ Error() string }
	if !strings.Contains(strings.ToLower(err.Error()), "certificate") && !strings.Contains(strings.ToLower(err.Error()), "x509") {
		t.Logf("TLS error: %v", err)
	}
	_ = unknownAuthority

	trustedTransport := server.Client().Transport.(*http.Transport).Clone()
	trustedTransport.TLSClientConfig = &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: server.Client().Transport.(*http.Transport).TLSClientConfig.RootCAs}
	trusted := New(testConfig(server.URL), "0.5.0", WithRoundTripper(trustedTransport))
	if _, changed, err := trusted.PullConfig(context.Background(), 0); err != nil || !changed {
		t.Fatalf("trusted TLS request failed: changed=%v err=%v", changed, err)
	}
}

func TestNewRejectsInsecureRemoteConfiguration(t *testing.T) {
	configuration := testConfig("https://mirv.example.test")
	configuration.VerifyTLS = false
	client := New(configuration, "0.5.0")
	if _, _, err := client.PullConfig(context.Background(), 0); !errors.Is(err, ErrInvalidTLSConfiguration) {
		t.Fatalf("error = %v, want ErrInvalidTLSConfiguration", err)
	}
}

func TestPullConfigRequestShapeAndStrictResponse(t *testing.T) {
	var receivedPath, receivedQuery, receivedAuth, receivedAgent string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		receivedPath = r.URL.Path
		receivedQuery = r.URL.RawQuery
		receivedAuth = r.Header.Get("Authorization")
		receivedAgent = r.Header.Get("User-Agent")
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, validRemoteConfigJSON())
	}))
	defer server.Close()
	client := New(testConfig(server.URL), "0.5.0")
	remote, changed, err := client.PullConfig(context.Background(), 4)
	if err != nil || !changed || remote.ConfigRevision != 1 {
		t.Fatalf("PullConfig = %+v, %v, %v", remote, changed, err)
	}
	if receivedPath != "/api/v1/mirv-agent/config" || receivedQuery != "since=4" {
		t.Fatalf("path/query = %q %q", receivedPath, receivedQuery)
	}
	if receivedAuth != "Bearer "+testCredential {
		t.Fatalf("Authorization header = %q", receivedAuth)
	}
	if receivedAgent != "mirv-agent/0.5.0" {
		t.Fatalf("User-Agent = %q", receivedAgent)
	}
}

func TestPullConfigNotModifiedAndInvalidResponses(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/v1/mirv-agent/config":
			switch r.URL.Query().Get("since") {
			case "1":
				w.WriteHeader(http.StatusNotModified)
			case "2":
				_, _ = io.WriteString(w, `{"config_revision":1,"unknown":true}`)
			case "3":
				_, _ = io.WriteString(w, strings.Repeat("x", maxResponseBytes+10))
			case "4":
				w.WriteHeader(http.StatusInternalServerError)
			}
		}
	}))
	defer server.Close()
	client := New(testConfig(server.URL), "0.5.0")
	if _, changed, err := client.PullConfig(context.Background(), 1); err != nil || changed {
		t.Fatalf("304 response: changed=%v err=%v", changed, err)
	}
	if _, _, err := client.PullConfig(context.Background(), 2); !errors.Is(err, ErrInvalidRemoteConfig) {
		t.Fatalf("unknown field error = %v", err)
	}
	if _, _, err := client.PullConfig(context.Background(), 3); !errors.Is(err, ErrResponseTooLarge) {
		t.Fatalf("oversized response error = %v", err)
	}
	if _, _, err := client.PullConfig(context.Background(), 4); !errors.Is(err, ErrUnexpectedResponse) {
		t.Fatalf("500 response error = %v", err)
	}
}

func TestPullConfigAuthenticationAndForbiddenClassification(t *testing.T) {
	status := http.StatusUnauthorized
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(status)
		_, _ = io.WriteString(w, `{"error":"denied"}`)
	}))
	defer server.Close()
	client := New(testConfig(server.URL), "0.5.0")
	_, _, err := client.PullConfig(context.Background(), 0)
	if !errors.Is(err, ErrAuthentication) {
		t.Fatalf("401 error = %v, want ErrAuthentication", err)
	}
	status = http.StatusForbidden
	_, _, err = client.PullConfig(context.Background(), 0)
	if !errors.Is(err, ErrForbidden) {
		t.Fatalf("403 error = %v, want ErrForbidden", err)
	}
}

func TestRedirectsStaySameOriginAndBounded(t *testing.T) {
	var targetAuthorization string
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		targetAuthorization = r.Header.Get("Authorization")
		_, _ = io.WriteString(w, validRemoteConfigJSON())
	}))
	defer target.Close()

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/v1/mirv-agent/config":
			http.Redirect(w, r, "/moved", http.StatusFound)
		case "/moved":
			_, _ = io.WriteString(w, validRemoteConfigJSON())
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()
	client := New(testConfig(server.URL), "0.5.0")
	if _, changed, err := client.PullConfig(context.Background(), 0); err != nil || !changed {
		t.Fatalf("same-origin redirect failed: changed=%v err=%v", changed, err)
	}

	crossOrigin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, target.URL, http.StatusFound)
	}))
	defer crossOrigin.Close()
	client = New(testConfig(crossOrigin.URL), "0.5.0")
	if _, _, err := client.PullConfig(context.Background(), 0); !errors.Is(err, ErrCrossOriginRedirect) {
		t.Fatalf("cross-origin redirect error = %v, want ErrCrossOriginRedirect", err)
	}
	if targetAuthorization != "" {
		t.Fatal("credential was forwarded to another origin")
	}

	var redirects atomic.Int32
	loop := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		redirects.Add(1)
		http.Redirect(w, r, "/api/v1/mirv-agent/config?again="+r.URL.Query().Get("again")+"x", http.StatusFound)
	}))
	defer loop.Close()
	client = New(testConfig(loop.URL), "0.5.0")
	if _, _, err := client.PullConfig(context.Background(), 0); !errors.Is(err, ErrTooManyRedirects) {
		t.Fatalf("redirect loop error = %v, want ErrTooManyRedirects", err)
	}
	if redirects.Load() > maxRedirects+2 {
		t.Fatalf("too many redirect requests: %d", redirects.Load())
	}
}

func TestRequestTimeoutIsBounded(t *testing.T) {
	release := make(chan struct{})
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		<-release
	}))
	defer func() {
		close(release)
		server.Close()
	}()
	client := New(testConfig(server.URL), "0.5.0", WithTimeout(50*time.Millisecond))
	_, _, err := client.PullConfig(context.Background(), 0)
	if err == nil {
		t.Fatal("request did not time out")
	}
	var netErr interface{ Timeout() bool }
	if errors.As(err, &netErr) && !netErr.Timeout() {
		t.Logf("timeout error: %v", err)
	}
}

func TestRetryDelayExponentialAndCapped(t *testing.T) {
	cases := map[int]time.Duration{
		-1: time.Second, 0: time.Second, 1: 2 * time.Second, 2: 4 * time.Second,
		8: 256 * time.Second, 9: 5 * time.Minute, 100: 5 * time.Minute,
	}
	for attempt, want := range cases {
		if got := RetryDelay(attempt); got != want {
			t.Errorf("RetryDelay(%d) = %s, want %s", attempt, got, want)
		}
	}
}

func TestUploadSnapshotStatusClassification(t *testing.T) {
	status := http.StatusCreated
	body := `{"sample_id":"` + testSampleID + `","status":"accepted","snapshot_id":"` + testAgentID + `"}`
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/v1/mirv-agent/snapshots" || r.Method != http.MethodPost {
			t.Errorf("unexpected request %s %s", r.Method, r.URL.Path)
		}
		if r.Header.Get("Content-Type") != "application/json" {
			t.Errorf("Content-Type = %q", r.Header.Get("Content-Type"))
		}
		w.WriteHeader(status)
		_, _ = io.WriteString(w, body)
	}))
	defer server.Close()
	client := New(testConfig(server.URL), "0.5.0")

	snapshot := []byte(`{"sample_id":"` + testSampleID + `","source":"agent","agent_id":"` + testAgentID + `","collected_at":"2026-12-20T00:00:00Z"}`)
	receipt, outcome, err := client.UploadSnapshot(context.Background(), snapshot)
	if err != nil || outcome != Accepted || receipt.Status != "accepted" {
		t.Fatalf("201 accepted: receipt=%+v outcome=%v err=%v", receipt, outcome, err)
	}
	status, body = http.StatusOK, `{"sample_id":"`+testSampleID+`","status":"duplicate","bytes":1}`
	receipt, outcome, err = client.UploadSnapshot(context.Background(), snapshot)
	if err != nil || outcome != Accepted || receipt.Status != "duplicate" {
		t.Fatalf("200 duplicate: receipt=%+v outcome=%v err=%v", receipt, outcome, err)
	}
	status, body = http.StatusCreated, `{"sample_id":"`+testSampleID+`","status":"duplicate"}`
	if _, outcome, _ := client.UploadSnapshot(context.Background(), snapshot); outcome != Retry {
		t.Fatalf("201 duplicate outcome = %v, want Retry", outcome)
	}
	status, body = http.StatusUnauthorized, `{"error":"invalid_credential"}`
	if _, outcome, err := client.UploadSnapshot(context.Background(), snapshot); outcome != Authentication || !errors.Is(err, ErrAuthentication) {
		t.Fatalf("401: outcome=%v err=%v", outcome, err)
	}
	status, body = http.StatusForbidden, `{"error":"organization_archived"}`
	if _, outcome, err := client.UploadSnapshot(context.Background(), snapshot); outcome != Authentication || !errors.Is(err, ErrForbidden) {
		t.Fatalf("403: outcome=%v err=%v", outcome, err)
	}
	for _, code := range []int{http.StatusBadRequest, http.StatusConflict, http.StatusRequestEntityTooLarge, http.StatusUnprocessableEntity} {
		status, body = code, `{"error":"rejected"}`
		if _, outcome, _ := client.UploadSnapshot(context.Background(), snapshot); outcome != Permanent {
			t.Fatalf("HTTP %d outcome = %v, want Permanent", code, outcome)
		}
	}
	for _, code := range []int{http.StatusTooManyRequests, http.StatusRequestTimeout, http.StatusInternalServerError, http.StatusServiceUnavailable} {
		status, body = code, `{"error":"retry"}`
		if _, outcome, _ := client.UploadSnapshot(context.Background(), snapshot); outcome != Retry {
			t.Fatalf("HTTP %d outcome = %v, want Retry", code, outcome)
		}
	}
	if _, outcome, err := client.UploadSnapshot(context.Background(), nil); outcome != Permanent || !errors.Is(err, protocol.ErrInvalidSnapshot) {
		t.Fatalf("empty snapshot: outcome=%v err=%v", outcome, err)
	}
}

func TestUploadSnapshotVerifiesResponseSampleID(t *testing.T) {
	const foreignSampleID = "66666666-6666-4666-8666-666666666666"
	snapshot := []byte(`{"sample_id":"` + testSampleID + `","source":"agent","agent_id":"` + testAgentID + `","collected_at":"2026-12-20T00:00:00Z"}`)
	status := http.StatusCreated
	body := ""
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(status)
		_, _ = io.WriteString(w, body)
	}))
	defer server.Close()
	client := New(testConfig(server.URL), "0.5.0")
	cases := []struct {
		name    string
		status  int
		receipt string
		ok      bool
	}{
		{"accepted matching", http.StatusCreated, `{"sample_id":"` + testSampleID + `","status":"accepted"}`, true},
		{"duplicate matching", http.StatusOK, `{"sample_id":"` + testSampleID + `","status":"duplicate"}`, true},
		{"accepted foreign uuid", http.StatusCreated, `{"sample_id":"` + foreignSampleID + `","status":"accepted"}`, false},
		{"duplicate foreign uuid", http.StatusOK, `{"sample_id":"` + foreignSampleID + `","status":"duplicate"}`, false},
	}
	for _, testCase := range cases {
		t.Run(testCase.name, func(t *testing.T) {
			status, body = testCase.status, testCase.receipt
			_, outcome, err := client.UploadSnapshot(context.Background(), snapshot)
			if testCase.ok {
				if err != nil || outcome != Accepted {
					t.Fatalf("outcome=%v err=%v, want Accepted", outcome, err)
				}
				return
			}
			if outcome != Retry || err == nil || !errors.Is(err, ErrInvalidServerResponse) {
				t.Fatalf("outcome=%v err=%v, want Retry invalid response", outcome, err)
			}
		})
	}
}

func TestRequestResultAndDiagnosticsRequests(t *testing.T) {
	status := http.StatusOK
	var lastPath, lastBody string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		lastPath = r.URL.Path
		raw, _ := io.ReadAll(r.Body)
		lastBody = string(raw)
		if r.Header.Get("Authorization") != "Bearer "+testCredential {
			t.Errorf("missing bearer auth on %s", r.URL.Path)
		}
		w.WriteHeader(status)
		_, _ = io.WriteString(w, `{"ok":true}`)
	}))
	defer server.Close()
	client := New(testConfig(server.URL), "0.5.0")
	ctx := context.Background()
	if err := client.RequestResult(ctx, testRequestID, "succeeded", json.RawMessage(`{"config_revision":1}`), "", ""); err != nil {
		t.Fatal(err)
	}
	if lastPath != "/api/v1/mirv-agent/requests/"+testRequestID+"/result" || !strings.Contains(lastBody, `"state":"succeeded"`) ||
		!strings.Contains(lastBody, `"config_revision":1`) || strings.Contains(lastBody, "lease") {
		t.Fatalf("result request path=%q body=%q", lastPath, lastBody)
	}
	if err := client.RequestResult(ctx, testRequestID, "failed", nil, "collection_failed", "collection failed"); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(lastBody, `"state":"failed"`) || !strings.Contains(lastBody, `"error_code":"collection_failed"`) ||
		!strings.Contains(lastBody, `"error_message":"collection failed"`) || strings.Contains(lastBody, `"result"`) {
		t.Fatalf("failed result body = %q", lastBody)
	}
	report := protocol.DiagnosticReport{AgentVersion: "0.5.0", ConfigHash: strings.Repeat("a", 64), ServerReachable: true, QueueSize: 0, LastErrors: []protocol.DiagnosticError{}}
	status = http.StatusAccepted
	if err := client.SendDiagnostics(ctx, report); err != nil {
		t.Fatal(err)
	}
	status = http.StatusUnprocessableEntity
	if err := client.SendDiagnostics(ctx, report); !errors.Is(err, ErrUnexpectedResponse) {
		t.Fatalf("422 diagnostics error = %v", err)
	}

	status = http.StatusUnauthorized
	if err := client.RequestResult(ctx, testRequestID, "succeeded", nil, "", ""); !errors.Is(err, ErrAuthentication) {
		t.Fatalf("401 result error = %v", err)
	}
	status = http.StatusConflict
	if err := client.RequestResult(ctx, testRequestID, "succeeded", nil, "", ""); !errors.Is(err, ErrRequestConflict) {
		t.Fatalf("409 result error = %v", err)
	}
	for _, code := range []int{http.StatusNotFound, http.StatusGone, http.StatusBadRequest} {
		status = code
		if err := client.RequestResult(ctx, testRequestID, "succeeded", nil, "", ""); !errors.Is(err, ErrRequestUnavailable) {
			t.Fatalf("%d result error = %v, want ErrRequestUnavailable", code, err)
		}
	}
	if err := client.RequestResult(ctx, "not-a-uuid", "succeeded", nil, "", ""); !errors.Is(err, protocol.ErrInvalidRequest) {
		t.Fatalf("invalid request id error = %v", err)
	}
}

func TestDownloadUpdateBoundedAndAuthenticated(t *testing.T) {
	payload := []byte("artifact-bytes")
	status := http.StatusOK
	contentLength := len(payload)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/v1/mirv-agent/updates/"+testRequestID+"/linux-amd64" {
			t.Errorf("unexpected path %q", r.URL.Path)
		}
		if r.Header.Get("Authorization") != "Bearer "+testCredential {
			t.Errorf("missing bearer auth")
		}
		w.Header().Set("Content-Length", itoa(contentLength))
		w.WriteHeader(status)
		if status == http.StatusOK {
			_, _ = w.Write(payload)
		}
	}))
	defer server.Close()
	client := New(testConfig(server.URL), "0.5.0")
	var buffer bytes.Buffer
	if err := client.DownloadUpdate(context.Background(), testRequestID, "linux-amd64", int64(len(payload)), &buffer); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(buffer.Bytes(), payload) {
		t.Fatalf("download = %q", buffer.Bytes())
	}
	contentLength = len(payload) + 1
	buffer.Reset()
	if err := client.DownloadUpdate(context.Background(), testRequestID, "linux-amd64", int64(len(payload)), &buffer); !errors.Is(err, ErrUpdateDownload) {
		t.Fatalf("content-length mismatch error = %v", err)
	}
	status = http.StatusUnauthorized
	if err := client.DownloadUpdate(context.Background(), testRequestID, "linux-amd64", int64(len(payload)), &buffer); !errors.Is(err, ErrAuthentication) {
		t.Fatalf("401 download error = %v", err)
	}
	status = http.StatusNotFound
	if err := client.DownloadUpdate(context.Background(), testRequestID, "linux-amd64", int64(len(payload)), &buffer); !errors.Is(err, ErrUpdateDownload) {
		t.Fatalf("404 download error = %v", err)
	}
	if err := client.DownloadUpdate(context.Background(), "bad", "linux-amd64", 1, &buffer); !errors.Is(err, ErrUpdateDownload) {
		t.Fatalf("invalid request error = %v", err)
	}
}

func itoa(value int) string {
	if value == 0 {
		return "0"
	}
	var digits [20]byte
	index := len(digits)
	for value > 0 {
		index--
		digits[index] = byte('0' + value%10)
		value /= 10
	}
	return string(digits[index:])
}

func TestDownloadUpdateRejectsTruncatedShortAndOversizedBodies(t *testing.T) {
	payload := []byte("artifact-bytes")
	mode := "truncated"
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch mode {
		case "truncated":
			w.Header().Set("Content-Length", itoa(len(payload)))
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(payload[:3])
		case "short":
			w.WriteHeader(http.StatusOK)
			w.(http.Flusher).Flush()
			_, _ = w.Write(payload[:3])
		case "oversized":
			w.WriteHeader(http.StatusOK)
			w.(http.Flusher).Flush()
			_, _ = w.Write(payload)
			_, _ = w.Write([]byte("extra"))
		}
	}))
	defer server.Close()
	client := New(testConfig(server.URL), "0.5.0")
	for _, testMode := range []string{"truncated", "short", "oversized"} {
		mode = testMode
		var buffer bytes.Buffer
		if err := client.DownloadUpdate(context.Background(), testRequestID, "linux-amd64", int64(len(payload)), &buffer); err == nil {
			t.Fatalf("%s body accepted", testMode)
		}
	}
}

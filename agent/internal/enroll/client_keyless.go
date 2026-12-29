package enroll

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/mirivlad/MIRV/agent/internal/atomicfile"
	"github.com/mirivlad/MIRV/agent/internal/config"
	"github.com/mirivlad/MIRV/agent/internal/paths"
	"github.com/mirivlad/MIRV/agent/internal/protocol"
)

type pendingResponse struct {
	Status     string `json:"status"`
	RetryAfter *int   `json:"retry_after,omitempty"`
}

const (
	defaultRetryAfter = 30 * time.Second
	minRetryAfter     = time.Second
	maxRetryAfter     = 5 * time.Minute
)

// RetryAfterError marks a temporary enrollment failure (HTTP 429) that keeps
// the protected pending state and is retried by the normal pending loop.
type RetryAfterError struct {
	RetryAfter time.Duration
}

func (e *RetryAfterError) Error() string { return "enrollment rate limited" }
func (e *RetryAfterError) Unwrap() error { return ErrPendingApproval }

func parseRetryAfter(value string) time.Duration {
	value = strings.TrimSpace(value)
	if value == "" || len(value) > 10 {
		return defaultRetryAfter
	}
	for _, char := range value {
		if char < '0' || char > '9' {
			return defaultRetryAfter
		}
	}
	seconds, err := strconv.ParseUint(value, 10, 64)
	if err != nil {
		return defaultRetryAfter
	}
	if seconds > uint64(maxRetryAfter/time.Second) {
		return maxRetryAfter
	}
	delay := time.Duration(seconds) * time.Second
	if delay < minRetryAfter {
		delay = minRetryAfter
	}
	return delay
}

// ResumeRequest continues a keyless enrollment that is waiting for approval.
type ResumeRequest struct {
	ConfigPath string
	QueuePath  string
	Version    string
	HTTPClient *http.Client
}

func signedKeylessRequest(private ed25519.PrivateKey, publicText, baseURL, challenge, hostname, osName, arch, version string) (protocol.EnrollRequest, error) {
	nonce, err := newNonce()
	if err != nil {
		return protocol.EnrollRequest{}, errors.New("enrollment request failed")
	}
	capabilities := []string{protocol.SnapshotV1, protocol.OfflineCollect, protocol.SelfUpdateV1}
	signature := ed25519.Sign(private, protocol.EnrollSignatureMessage(baseURL, challenge, nonce, hostname, osName, arch, version, publicText, capabilities))
	request := protocol.EnrollRequest{
		SchemaVersion: protocol.SchemaVersion,
		Identity: &protocol.EnrollIdentity{
			Algorithm: "ed25519",
			PublicKey: publicText,
			Signature: base64.RawURLEncoding.EncodeToString(signature),
		},
		Hostname:     hostname,
		OS:           osName,
		Arch:         arch,
		AgentVersion: version,
		Capabilities: capabilities,
		Nonce:        nonce,
		Challenge:    challenge,
	}
	if err := request.Validate(); err != nil {
		return protocol.EnrollRequest{}, errors.New("invalid enrollment request")
	}
	return request, nil
}

func fetchKeylessChallenge(ctx context.Context, provided *http.Client, baseURL, publicText, version string) (string, error) {
	payload := struct {
		SchemaVersion int `json:"schema_version"`
		Identity      struct {
			Algorithm string `json:"algorithm"`
			PublicKey string `json:"public_key"`
		} `json:"identity"`
	}{SchemaVersion: protocol.SchemaVersion}
	payload.Identity.Algorithm = "ed25519"
	payload.Identity.PublicKey = publicText
	body, err := json.Marshal(payload)
	if err != nil {
		return "", errors.New("enrollment challenge failed")
	}
	httpClient, err := enrollmentClient(provided)
	if err != nil {
		return "", errors.New("enrollment challenge failed")
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, baseURL+"/api/v1/mirv-agent/enroll/challenge", bytes.NewReader(body))
	if err != nil {
		return "", errors.New("enrollment challenge failed")
	}
	request.Header.Set("Accept", "application/json")
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("User-Agent", "mirv-agent/"+safeVersion(version))
	response, err := httpClient.Do(request)
	if err != nil {
		return "", errors.New("enrollment challenge failed")
	}
	defer response.Body.Close()
	responseBody, readErr := readLimited(response.Body, maxResponseBytes)
	if response.StatusCode == http.StatusTooManyRequests {
		return "", &RetryAfterError{RetryAfter: parseRetryAfter(response.Header.Get("Retry-After"))}
	}
	if readErr != nil || response.StatusCode != http.StatusOK {
		return "", errors.New("enrollment challenge rejected")
	}
	var result struct {
		Challenge string `json:"challenge"`
		ExpiresAt string `json:"expires_at"`
	}
	if decodeStrict(responseBody, &result) != nil || !protocol.ValidEnrollmentChallenge(result.Challenge) {
		return "", errors.New("enrollment challenge rejected")
	}
	if _, err := time.Parse(time.RFC3339Nano, result.ExpiresAt); err != nil {
		return "", errors.New("enrollment challenge rejected")
	}
	return result.Challenge, nil
}

func postEnrollment(ctx context.Context, provided *http.Client, baseURL string, request protocol.EnrollRequest) (int, []byte, time.Duration, error) {
	body, err := json.Marshal(request)
	if err != nil {
		return 0, nil, 0, errors.New("enrollment request failed")
	}
	httpClient, err := enrollmentClient(provided)
	if err != nil {
		return 0, nil, 0, errors.New("enrollment request failed")
	}
	httpRequest, err := http.NewRequestWithContext(ctx, http.MethodPost, baseURL+"/api/v1/mirv-agent/enroll", bytes.NewReader(body))
	if err != nil {
		return 0, nil, 0, errors.New("enrollment request failed")
	}
	httpRequest.Header.Set("Accept", "application/json")
	httpRequest.Header.Set("Content-Type", "application/json")
	httpRequest.Header.Set("User-Agent", "mirv-agent/"+safeVersion(request.AgentVersion))
	response, err := httpClient.Do(httpRequest)
	if err != nil {
		return 0, nil, 0, errors.New("enrollment request failed")
	}
	defer response.Body.Close()
	responseBody, err := readLimited(response.Body, maxResponseBytes)
	if err != nil {
		return 0, nil, 0, errors.New("enrollment response rejected")
	}
	var retryAfter time.Duration
	if response.StatusCode == http.StatusTooManyRequests {
		retryAfter = parseRetryAfter(response.Header.Get("Retry-After"))
	}
	return response.StatusCode, responseBody, retryAfter, nil
}

func enrollmentRejected(body []byte) bool {
	var value struct {
		Error string `json:"error"`
	}
	return json.Unmarshal(body, &value) == nil && value.Error == "enrollment_rejected"
}

func writeEnrollmentConfig(outputConfig, queuePath, baseURL string, bootstrap Bootstrap, response protocol.EnrollResponse) error {
	configuration := config.Config{
		ServerURL:      baseURL,
		AgentID:        response.AgentID,
		OrgID:          response.OrgID,
		DepartmentID:   optionalString(bootstrap.DepartmentID),
		LocationID:     optionalString(bootstrap.LocationID),
		Credential:     response.Credential,
		QueuePath:      queuePath,
		Schedule:       response.Schedule,
		ConfigRevision: response.ConfigRevision,
		VerifyTLS:      true,
		Enabled:        true,
		LogLevel:       config.DefaultLogLevel,
	}
	if err := activateWriteFile(outputConfig, configuration); err != nil {
		if !atomicfile.Committed(err) {
			return errors.New("enrollment configuration write failed")
		}
		return fmt.Errorf("enrollment configuration committed with warning (durability not confirmed): %w", err)
	}
	return nil
}

func writePendingState(outputConfig string, state PendingState) error {
	encoded, err := json.Marshal(state)
	if err != nil {
		return errors.New("enrollment pending state failed")
	}
	if err := os.MkdirAll(filepath.Dir(outputConfig), 0700); err != nil {
		return errors.New("enrollment pending state failed")
	}
	if err := atomicWriteFile(PendingPath(outputConfig), encoded, 0600); err != nil {
		if !atomicfile.Succeeded(err) {
			return errors.New("enrollment pending state write failed")
		}
		return fmt.Errorf("enrollment pending state committed with warning (durability not confirmed): %w", err)
	}
	return nil
}

func readPendingState(configPath string) (PendingState, error) {
	path := PendingPath(configPath)
	info, err := os.Stat(path)
	if err != nil || info.IsDir() {
		return PendingState{}, errors.New("pending enrollment unavailable")
	}
	if runtime.GOOS != "windows" && info.Mode().Perm()&0077 != 0 {
		return PendingState{}, errors.New("pending enrollment permissions must be 0600")
	}
	contents, err := os.ReadFile(path)
	if err != nil || len(contents) > maxBootstrapBytes {
		return PendingState{}, errors.New("pending enrollment unavailable")
	}
	var state PendingState
	if decodeStrict(contents, &state) != nil || state.SchemaVersion != 1 {
		return PendingState{}, errors.New("pending enrollment unavailable")
	}
	if state.RetryAt != "" {
		retryAt, err := time.Parse(time.RFC3339Nano, state.RetryAt)
		if err != nil {
			return PendingState{}, errors.New("pending enrollment unavailable")
		}
		state.RetryAt = retryAt.UTC().Format(time.RFC3339Nano)
	}
	normalized, err := config.NormalizeServerURL(state.ServerURL)
	if err != nil {
		return PendingState{}, errors.New("pending enrollment unavailable")
	}
	state.ServerURL = normalized
	if state.QueuePath == "" {
		state.QueuePath = paths.DefaultQueuePath()
	}
	return state, nil
}

func savePendingEnrollment(outputConfig, queuePath, baseURL, bootstrapPath string, retryAfter time.Duration) error {
	state := PendingState{SchemaVersion: 1, ServerURL: baseURL, QueuePath: queuePath}
	if retryAfter > 0 {
		state.RetryAt = time.Now().Add(retryAfter).UTC().Format(time.RFC3339Nano)
	}
	if err := writePendingState(outputConfig, state); err != nil {
		return err
	}
	if bootstrapPath != "" {
		if err := os.Remove(bootstrapPath); err != nil && !os.IsNotExist(err) {
			return errors.New("enrollment bootstrap removal failed")
		}
	}
	return nil
}

func savePendingRetryAt(configPath string, pending PendingState, retryAfter time.Duration) error {
	pending.RetryAt = time.Now().Add(retryAfter).UTC().Format(time.RFC3339Nano)
	return writePendingState(configPath, pending)
}

func pendingRetryWait(pending PendingState) (time.Duration, bool) {
	if pending.RetryAt == "" {
		return 0, false
	}
	retryAt, err := time.Parse(time.RFC3339Nano, pending.RetryAt)
	if err != nil {
		return 0, false
	}
	remaining := time.Until(retryAt)
	if remaining > maxRetryAfter {
		remaining = maxRetryAfter
	}
	if remaining > 0 {
		return remaining, true
	}
	return 0, false
}

func activateKeyless(ctx context.Context, request Request, baseURL string, bootstrap Bootstrap, outputConfig, hostname, version string) error {
	queuePath := request.QueuePath
	if queuePath == "" {
		queuePath = paths.DefaultQueuePath()
	}
	privateKey, publicText, err := LoadOrCreateIdentity(IdentityPath(outputConfig))
	if err != nil {
		return errors.New("enrollment identity failed")
	}
	challenge, err := fetchKeylessChallenge(ctx, request.HTTPClient, baseURL, publicText, version)
	if err != nil {
		var retryErr *RetryAfterError
		if errors.As(err, &retryErr) {
			if saveErr := savePendingEnrollment(outputConfig, queuePath, baseURL, request.BootstrapPath, retryErr.RetryAfter); saveErr != nil {
				return saveErr
			}
			return retryErr
		}
		return err
	}
	enrollmentRequest, err := signedKeylessRequest(privateKey, publicText, baseURL, challenge, hostname, bootstrap.OS, bootstrap.Arch, version)
	if err != nil {
		return err
	}
	status, body, retryAfter, err := postEnrollment(ctx, request.HTTPClient, baseURL, enrollmentRequest)
	if err != nil {
		return err
	}
	switch status {
	case http.StatusCreated:
		var response protocol.EnrollResponse
		if decodeStrict(body, &response) != nil || response.Validate() != nil {
			return errors.New("enrollment configuration rejected")
		}
		if err := writeEnrollmentConfig(outputConfig, queuePath, baseURL, bootstrap, response); err != nil {
			return err
		}
		if err := os.Remove(request.BootstrapPath); err != nil {
			return errors.New("enrollment bootstrap removal failed")
		}
		_ = os.Remove(PendingPath(outputConfig))
		return nil
	case http.StatusAccepted:
		var pending pendingResponse
		if decodeStrict(body, &pending) != nil || pending.Status != "pending" ||
			(pending.RetryAfter != nil && (*pending.RetryAfter < 1 || *pending.RetryAfter > 3600)) {
			return errors.New("enrollment configuration rejected")
		}
		if err := savePendingEnrollment(outputConfig, queuePath, baseURL, request.BootstrapPath, 0); err != nil {
			return err
		}
		return ErrPendingApproval
	case http.StatusTooManyRequests:
		if err := savePendingEnrollment(outputConfig, queuePath, baseURL, request.BootstrapPath, retryAfter); err != nil {
			return err
		}
		return &RetryAfterError{RetryAfter: retryAfter}
	case http.StatusForbidden:
		if enrollmentRejected(body) {
			return ErrEnrollmentRejected
		}
		return fmt.Errorf("enrollment rejected: HTTP %d", status)
	default:
		return fmt.Errorf("enrollment rejected: HTTP %d", status)
	}
}

// Resume retries a pending keyless enrollment with the same persistent
// identity. On approval it writes the native config and removes pending state.
func Resume(ctx context.Context, request ResumeRequest) error {
	if request.ConfigPath == "" {
		return errors.New("invalid enrollment arguments")
	}
	pending, err := readPendingState(request.ConfigPath)
	if err != nil {
		return err
	}
	privateKey, publicText, err := LoadIdentity(IdentityPath(request.ConfigPath))
	if err != nil {
		return err
	}
	hostname, err := os.Hostname()
	if err != nil || !validHostname(hostname) {
		return errors.New("invalid host identity")
	}
	version := request.Version
	if version == "" {
		version = "dev"
	}
	if delay, wait := pendingRetryWait(pending); wait {
		return &RetryAfterError{RetryAfter: delay}
	}
	challenge, err := fetchKeylessChallenge(ctx, request.HTTPClient, pending.ServerURL, publicText, version)
	if err != nil {
		var retryErr *RetryAfterError
		if errors.As(err, &retryErr) {
			if saveErr := savePendingRetryAt(request.ConfigPath, pending, retryErr.RetryAfter); saveErr != nil {
				return saveErr
			}
			return retryErr
		}
		return err
	}
	enrollmentRequest, err := signedKeylessRequest(privateKey, publicText, pending.ServerURL, challenge, hostname, runtime.GOOS, runtime.GOARCH, version)
	if err != nil {
		return err
	}
	status, body, retryAfter, err := postEnrollment(ctx, request.HTTPClient, pending.ServerURL, enrollmentRequest)
	if err != nil {
		return err
	}
	switch status {
	case http.StatusCreated:
		var response protocol.EnrollResponse
		if decodeStrict(body, &response) != nil || response.Validate() != nil {
			return errors.New("enrollment configuration rejected")
		}
		queuePath := request.QueuePath
		if queuePath == "" {
			queuePath = pending.QueuePath
		}
		if err := writeEnrollmentConfig(request.ConfigPath, queuePath, pending.ServerURL, Bootstrap{}, response); err != nil {
			return err
		}
		if err := os.Remove(PendingPath(request.ConfigPath)); err != nil && !os.IsNotExist(err) {
			return errors.New("pending enrollment removal failed")
		}
		return nil
	case http.StatusAccepted:
		var pendingResponse pendingResponse
		if decodeStrict(body, &pendingResponse) != nil || pendingResponse.Status != "pending" ||
			(pendingResponse.RetryAfter != nil && (*pendingResponse.RetryAfter < 1 || *pendingResponse.RetryAfter > 3600)) {
			return errors.New("enrollment configuration rejected")
		}
		return ErrPendingApproval
	case http.StatusTooManyRequests:
		if err := savePendingRetryAt(request.ConfigPath, pending, retryAfter); err != nil {
			return err
		}
		return &RetryAfterError{RetryAfter: retryAfter}
	case http.StatusForbidden:
		if enrollmentRejected(body) {
			return ErrEnrollmentRejected
		}
		return fmt.Errorf("enrollment rejected: HTTP %d", status)
	default:
		return fmt.Errorf("enrollment rejected: HTTP %d", status)
	}
}

var _ = io.EOF
var _ = time.Second

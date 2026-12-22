// Package transport implements the agent's bounded, proxy-aware HTTPS client
// for the /api/v1/mirv-agent/* API. Credentials are sent only in the
// Authorization header to the configured exact origin.
package transport

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/mirivlad/MIRV/agent/internal/config"
	"github.com/mirivlad/MIRV/agent/internal/protocol"
	"github.com/mirivlad/MIRV/agent/internal/tlsroots"
)

const (
	maxResponseBytes = 256 * 1024
	maxSmallResponse = 64 * 1024
	maxDownloadBytes = 128 * 1024 * 1024
	defaultTimeout   = 15 * time.Second
	downloadTimeout  = 60 * time.Second
	maxRedirects     = 3
	backoffBase      = time.Second
	backoffMaximum   = 5 * time.Minute
	userAgentProduct = "mirv-agent"
	apiPrefix        = "/api/v1/mirv-agent"
)

var (
	ErrCrossOriginRedirect     = errors.New("cross-origin redirect refused")
	ErrTooManyRedirects        = errors.New("too many redirects")
	ErrRedirectRefused         = errors.New("redirect refused")
	ErrInvalidTLSConfiguration = errors.New("insecure TLS is only allowed for loopback HTTP")
	ErrAuthentication          = errors.New("agent authentication failed")
	ErrForbidden               = errors.New("agent request forbidden")
	ErrUnexpectedResponse      = errors.New("unexpected server response")
	ErrInvalidServerResponse   = errors.New("invalid server response")
	ErrInvalidRemoteConfig     = errors.New("invalid remote configuration")
	ErrResponseTooLarge        = errors.New("response body exceeds limit")
	ErrCommandUnavailable      = errors.New("command unavailable")
	ErrCommandConflict         = errors.New("command result conflict")
	ErrUpdateDownload          = errors.New("update download rejected")
)

// Outcome determines whether the runner accepts, retries, or rejects the
// snapshot upload.
type Outcome uint8

const (
	Accepted Outcome = iota
	Permanent
	Retry
	Authentication
)

// SnapshotReceipt is the server's response to a snapshot upload.
type SnapshotReceipt struct {
	SampleID string `json:"sample_id"`
	Status   string `json:"status"`
}

// Client sends authenticated agent requests and fetches remote configuration.
type Client struct {
	configuration config.Config
	version       string
	http          *http.Client
	initErr       error
}

// Option customises a Client for tests without changing production defaults.
type Option func(*clientOptions)

type clientOptions struct {
	roundTripper http.RoundTripper
	timeout      time.Duration
}

// WithRoundTripper injects the single HTTP boundary used by Client.
func WithRoundTripper(roundTripper http.RoundTripper) Option {
	return func(options *clientOptions) {
		options.roundTripper = roundTripper
	}
}

// WithTimeout overrides the bounded per-request timeout for tests.
func WithTimeout(timeout time.Duration) Option {
	return func(options *clientOptions) {
		if timeout > 0 {
			options.timeout = timeout
		}
	}
}

// New creates a client. Invalid configuration is retained as an operation
// error so callers keep a small, testable constructor.
func New(configuration config.Config, version string, options ...Option) *Client {
	settings := clientOptions{timeout: defaultTimeout}
	for _, option := range options {
		option(&settings)
	}
	client := &Client{configuration: configuration, version: version}
	if !configuration.VerifyTLS && !config.IsLoopbackHTTP(configuration.ServerURL) {
		client.initErr = ErrInvalidTLSConfiguration
		return client
	}
	if err := configuration.Validate(); err != nil {
		client.initErr = err
		return client
	}
	base, err := url.Parse(configuration.ServerURL)
	if err != nil || base.Scheme == "" || base.Host == "" {
		client.initErr = ErrInvalidRemoteConfig
		return client
	}
	transport := settings.roundTripper
	if transport == nil {
		defaultTransport, err := tlsroots.Transport()
		if err != nil {
			client.initErr = err
			return client
		}
		transport = defaultTransport
	}
	client.http = &http.Client{
		Transport: transport,
		Timeout:   settings.timeout,
		CheckRedirect: func(request *http.Request, previous []*http.Request) error {
			if len(previous) > maxRedirects {
				return ErrTooManyRedirects
			}
			if len(previous) == 0 || !sameOrigin(previous[len(previous)-1].URL, request.URL) {
				return ErrCrossOriginRedirect
			}
			return nil
		},
	}
	return client
}

// PullConfig fetches remote configuration and pending commands. The boolean is
// false for the server's 304 not-modified response.
func (client *Client) PullConfig(ctx context.Context, since int) (protocol.RemoteConfig, bool, error) {
	if client.initErr != nil {
		return protocol.RemoteConfig{}, false, client.initErr
	}
	endpoint := client.endpoint("/config")
	if since > 0 {
		endpoint.RawQuery = "since=" + fmt.Sprintf("%d", since)
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint.String(), nil)
	if err != nil {
		return protocol.RemoteConfig{}, false, fmt.Errorf("create config request: %w", err)
	}
	client.setCommonHeaders(request)
	request.Header.Set("Authorization", "Bearer "+client.configuration.Credential)
	response, err := client.http.Do(request)
	if err != nil {
		return protocol.RemoteConfig{}, false, err
	}
	defer response.Body.Close()
	body, err := readBody(response.Body, maxResponseBytes)
	if err != nil {
		return protocol.RemoteConfig{}, false, err
	}
	if err := classifyAuth(response.StatusCode, body); err != nil {
		return protocol.RemoteConfig{}, false, err
	}
	if response.StatusCode == http.StatusNotModified {
		return protocol.RemoteConfig{}, false, nil
	}
	if response.StatusCode != http.StatusOK {
		return protocol.RemoteConfig{}, false, fmt.Errorf("%w: HTTP %d", ErrUnexpectedResponse, response.StatusCode)
	}
	var remote protocol.RemoteConfig
	if err := decodeStrict(body, &remote); err != nil {
		return protocol.RemoteConfig{}, false, fmt.Errorf("%w: %v", ErrInvalidRemoteConfig, err)
	}
	if err := remote.Validate(); err != nil {
		return protocol.RemoteConfig{}, false, fmt.Errorf("%w: %v", ErrInvalidRemoteConfig, err)
	}
	return remote, true, nil
}

// UploadSnapshot posts one canonical v1 snapshot envelope.
func (client *Client) UploadSnapshot(ctx context.Context, snapshot []byte) (SnapshotReceipt, Outcome, error) {
	if client.initErr != nil {
		return SnapshotReceipt{}, Retry, client.initErr
	}
	if len(snapshot) == 0 || len(snapshot) > protocol.MaxSnapshotBytes {
		return SnapshotReceipt{}, Permanent, protocol.ErrInvalidSnapshot
	}
	metadata, err := protocol.ParseSnapshotMetadata(snapshot)
	if err != nil {
		return SnapshotReceipt{}, Permanent, fmt.Errorf("%w: %v", protocol.ErrInvalidSnapshot, err)
	}
	request, err := client.newJSONRequest(ctx, http.MethodPost, client.endpoint("/snapshots"), snapshot)
	if err != nil {
		return SnapshotReceipt{}, Retry, err
	}
	response, err := client.http.Do(request)
	if err != nil {
		return SnapshotReceipt{}, Retry, err
	}
	defer response.Body.Close()
	body, err := readBody(response.Body, maxSmallResponse)
	if err != nil {
		return SnapshotReceipt{}, Retry, err
	}
	switch response.StatusCode {
	case http.StatusCreated, http.StatusOK:
		var receipt SnapshotReceipt
		if err := decodeObject(body, &receipt); err != nil || receipt.SampleID == "" || !protocol.IsUUID(receipt.SampleID) ||
			(receipt.Status != "accepted" && receipt.Status != "duplicate") {
			return SnapshotReceipt{}, Retry, ErrInvalidServerResponse
		}
		if (response.StatusCode == http.StatusCreated) != (receipt.Status == "accepted") {
			return SnapshotReceipt{}, Retry, ErrInvalidServerResponse
		}
		if !strings.EqualFold(receipt.SampleID, metadata.SampleID) {
			return SnapshotReceipt{}, Retry, fmt.Errorf("%w: sample_id mismatch", ErrInvalidServerResponse)
		}
		return receipt, Accepted, nil
	case http.StatusUnauthorized, http.StatusForbidden:
		return SnapshotReceipt{}, Authentication, classifyAuth(response.StatusCode, body)
	case http.StatusBadRequest, http.StatusConflict, http.StatusRequestEntityTooLarge, http.StatusUnprocessableEntity:
		return SnapshotReceipt{}, Permanent, fmt.Errorf("%w: HTTP %d", ErrUnexpectedResponse, response.StatusCode)
	case http.StatusTooManyRequests, http.StatusRequestTimeout, http.StatusServiceUnavailable:
		return SnapshotReceipt{}, Retry, fmt.Errorf("%w: HTTP %d", ErrUnexpectedResponse, response.StatusCode)
	default:
		return SnapshotReceipt{}, Retry, fmt.Errorf("%w: HTTP %d", ErrUnexpectedResponse, response.StatusCode)
	}
}

// AckCommand acknowledges a delivered command lease.
func (client *Client) AckCommand(ctx context.Context, commandID, leaseToken string, accepted bool, reason string) error {
	payload := map[string]any{"lease_token": leaseToken, "accepted": accepted}
	if reason != "" {
		payload["reason"] = reason
	}
	return client.postCommand(ctx, commandID, "ack", payload, false)
}

// CommandStatus advances a command lease to accepted, running or terminal.
func (client *Client) CommandStatus(ctx context.Context, commandID, leaseToken, state string, progress json.RawMessage) error {
	payload := map[string]any{"lease_token": leaseToken, "state": state}
	if len(progress) > 0 {
		payload["progress"] = progress
	}
	return client.postCommand(ctx, commandID, "status", payload, false)
}

// CommandResult reports a terminal command outcome.
func (client *Client) CommandResult(ctx context.Context, commandID, leaseToken, state string, result json.RawMessage, errorCode, errorMessage string) error {
	payload := map[string]any{"lease_token": leaseToken, "state": state}
	if len(result) > 0 {
		payload["result"] = result
	}
	if errorCode != "" {
		payload["error_code"] = errorCode
	}
	if errorMessage != "" {
		payload["error_message"] = errorMessage
	}
	return client.postCommand(ctx, commandID, "result", payload, true)
}

func (client *Client) postCommand(ctx context.Context, commandID, action string, payload any, conflictIsSpecial bool) error {
	if client.initErr != nil {
		return client.initErr
	}
	if !protocol.IsUUID(commandID) {
		return protocol.ErrInvalidCommand
	}
	body, err := json.Marshal(payload)
	if err != nil {
		return fmt.Errorf("encode command request: %w", err)
	}
	endpoint := client.endpoint("/commands/" + commandID + "/" + action)
	request, err := client.newJSONRequest(ctx, http.MethodPost, endpoint, body)
	if err != nil {
		return err
	}
	response, err := client.http.Do(request)
	if err != nil {
		return err
	}
	defer response.Body.Close()
	responseBody, err := readBody(response.Body, maxSmallResponse)
	if err != nil {
		return err
	}
	if err := classifyAuth(response.StatusCode, responseBody); err != nil {
		return err
	}
	switch response.StatusCode {
	case http.StatusOK:
		return nil
	case http.StatusGone, http.StatusNotFound, http.StatusBadRequest:
		return ErrCommandUnavailable
	case http.StatusConflict:
		if conflictIsSpecial {
			return ErrCommandConflict
		}
		return ErrCommandUnavailable
	default:
		return fmt.Errorf("%w: HTTP %d", ErrUnexpectedResponse, response.StatusCode)
	}
}

// SendDiagnostics submits a bounded, already-redacted diagnostics report.
func (client *Client) SendDiagnostics(ctx context.Context, report protocol.DiagnosticReport) error {
	if client.initErr != nil {
		return client.initErr
	}
	if err := report.Validate(); err != nil {
		return err
	}
	body, err := json.Marshal(report)
	if err != nil {
		return fmt.Errorf("encode diagnostics: %w", err)
	}
	request, err := client.newJSONRequest(ctx, http.MethodPost, client.endpoint("/diagnostics"), body)
	if err != nil {
		return err
	}
	response, err := client.http.Do(request)
	if err != nil {
		return err
	}
	defer response.Body.Close()
	responseBody, err := readBody(response.Body, maxSmallResponse)
	if err != nil {
		return err
	}
	if err := classifyAuth(response.StatusCode, responseBody); err != nil {
		return err
	}
	if response.StatusCode != http.StatusAccepted {
		return fmt.Errorf("%w: HTTP %d", ErrUnexpectedResponse, response.StatusCode)
	}
	return nil
}

// DownloadUpdate streams one authorized update artifact into destination,
// enforcing the manifest size before hashing and installation.
func (client *Client) DownloadUpdate(ctx context.Context, commandID, artifact string, size int64, destination io.Writer) error {
	if client.initErr != nil {
		return client.initErr
	}
	if !protocol.IsUUID(commandID) || artifact == "" || size < 1 || size > maxDownloadBytes || destination == nil {
		return ErrUpdateDownload
	}
	endpoint := client.endpoint("/updates/" + commandID + "/" + url.PathEscape(artifact))
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint.String(), nil)
	if err != nil {
		return fmt.Errorf("create update download request: %w", err)
	}
	client.setCommonHeaders(request)
	request.Header.Set("Accept", "application/octet-stream")
	request.Header.Set("Authorization", "Bearer "+client.configuration.Credential)
	downloadClient := *client.http
	if downloadClient.Timeout == 0 || downloadClient.Timeout > downloadTimeout {
		downloadClient.Timeout = downloadTimeout
	}
	response, err := downloadClient.Do(request)
	if err != nil {
		return err
	}
	defer response.Body.Close()
	if response.StatusCode == http.StatusUnauthorized || response.StatusCode == http.StatusForbidden {
		body, _ := readBody(response.Body, maxSmallResponse)
		return classifyAuth(response.StatusCode, body)
	}
	if response.StatusCode != http.StatusOK {
		return fmt.Errorf("%w: HTTP %d", ErrUpdateDownload, response.StatusCode)
	}
	if response.ContentLength >= 0 && response.ContentLength != size {
		return ErrUpdateDownload
	}
	written, err := io.Copy(destination, io.LimitReader(response.Body, size+1))
	if err != nil {
		return fmt.Errorf("download update: %w", err)
	}
	if written != size {
		return ErrUpdateDownload
	}
	return nil
}

func (client *Client) newJSONRequest(ctx context.Context, method string, endpoint *url.URL, body []byte) (*http.Request, error) {
	request, err := http.NewRequestWithContext(ctx, method, endpoint.String(), bytes.NewReader(body))
	if err != nil {
		return nil, fmt.Errorf("create request: %w", err)
	}
	client.setCommonHeaders(request)
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Authorization", "Bearer "+client.configuration.Credential)
	return request, nil
}

func (client *Client) setCommonHeaders(request *http.Request) {
	request.Header.Set("Accept", "application/json")
	request.Header.Set("User-Agent", userAgentProduct+"/"+safeUserAgentVersion(client.version))
}

func safeUserAgentVersion(value string) string {
	if value == "" || len(value) > 64 {
		return "dev"
	}
	for _, character := range value {
		if !(character >= 'A' && character <= 'Z' || character >= 'a' && character <= 'z' ||
			character >= '0' && character <= '9' || character == '.' || character == '-' || character == '_' || character == '+') {
			return "dev"
		}
	}
	return value
}

func (client *Client) endpoint(suffix string) *url.URL {
	base, _ := url.Parse(client.configuration.ServerURL)
	base.Path = apiPrefix + suffix
	base.RawPath = ""
	base.RawQuery = ""
	base.Fragment = ""
	return base
}

// RetryDelay is deterministic exponential backoff, capped at five minutes.
func RetryDelay(attempt int) time.Duration {
	if attempt < 0 {
		attempt = 0
	}
	delay := backoffBase
	for index := 0; index < attempt; index++ {
		if delay >= backoffMaximum/2 {
			return backoffMaximum
		}
		delay *= 2
	}
	if delay > backoffMaximum {
		return backoffMaximum
	}
	return delay
}

func readBody(body io.Reader, maximum int64) ([]byte, error) {
	contents, err := io.ReadAll(io.LimitReader(body, maximum+1))
	if err != nil {
		return nil, fmt.Errorf("read response body: %w", err)
	}
	if int64(len(contents)) > maximum {
		return nil, ErrResponseTooLarge
	}
	return contents, nil
}

func decodeStrict(body []byte, destination any) error {
	decoder := json.NewDecoder(bytes.NewReader(body))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(destination); err != nil {
		return err
	}
	var trailing any
	if err := decoder.Decode(&trailing); !errors.Is(err, io.EOF) {
		return errors.New("trailing JSON data")
	}
	return nil
}

func decodeObject(body []byte, destination any) error {
	decoder := json.NewDecoder(bytes.NewReader(body))
	if err := decoder.Decode(destination); err != nil {
		return err
	}
	var trailing any
	if err := decoder.Decode(&trailing); !errors.Is(err, io.EOF) {
		return errors.New("trailing JSON data")
	}
	return nil
}

func classifyAuth(status int, body []byte) error {
	switch status {
	case http.StatusUnauthorized:
		return fmt.Errorf("%w: HTTP %d", ErrAuthentication, status)
	case http.StatusForbidden:
		return fmt.Errorf("%w: HTTP %d", ErrForbidden, status)
	default:
		_ = body
		return nil
	}
}

func sameOrigin(first, second *url.URL) bool {
	if !strings.EqualFold(first.Scheme, second.Scheme) || !strings.EqualFold(first.Hostname(), second.Hostname()) {
		return false
	}
	return port(first) == port(second)
}

func port(value *url.URL) string {
	if explicit := value.Port(); explicit != "" {
		return explicit
	}
	if strings.EqualFold(value.Scheme, "https") {
		return "443"
	}
	return "80"
}

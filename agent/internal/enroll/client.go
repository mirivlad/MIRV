// Package enroll exchanges a one-time installer enrollment file for a
// validated native agent configuration. Neither the registration key nor the
// resulting credential is ever placed in a URL.
package enroll

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"time"

	"github.com/mirivlad/MIRV/agent/internal/atomicfile"
	"github.com/mirivlad/MIRV/agent/internal/config"
	"github.com/mirivlad/MIRV/agent/internal/paths"
	"github.com/mirivlad/MIRV/agent/internal/protocol"
	"github.com/mirivlad/MIRV/agent/internal/tlsroots"
	"github.com/mirivlad/MIRV/agent/internal/update"
)

const (
	maxBootstrapBytes = 16 * 1024
	maxResponseBytes  = 64 * 1024
	requestTimeout    = 15 * time.Second
)

var (
	sha256Pattern     = regexp.MustCompile(`^[0-9a-f]{64}$`)
	versionPattern    = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)
	artifactPattern   = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,254}$`)
	archPattern       = regexp.MustCompile(`^[a-z0-9_.-]{1,64}$`)
	activateWriteFile = config.WriteAtomic
	atomicWriteFile   = atomicfile.Write
)

// Request identifies the protected enrollment bootstrap and configuration
// destination. Empty OutputConfig defaults to config.json beside the bootstrap.
type Request struct {
	BootstrapPath string
	OutputConfig  string
	QueuePath     string
	Version       string
	HTTPClient    *http.Client
	Now           func() time.Time
	Verifier      update.Verifier
}

// Bootstrap is the strict installer enrollment file. When signed release
// fields are present, the Ed25519 manifest signature is verified against the
// embedded public keys before enrollment proceeds.
type Bootstrap struct {
	ServerURL    string  `json:"server_url"`
	Key          string  `json:"key"`
	OS           string  `json:"os"`
	Arch         string  `json:"arch"`
	OrgID        *string `json:"org_id,omitempty"`
	DepartmentID *string `json:"department_id,omitempty"`
	LocationID   *string `json:"location_id,omitempty"`
	Version      string  `json:"version,omitempty"`
	Artifact     string  `json:"artifact,omitempty"`
	MinVersion   string  `json:"min_version,omitempty"`
	KeyID        string  `json:"key_id,omitempty"`
	Signature    string  `json:"signature,omitempty"`
	SHA256       string  `json:"sha256,omitempty"`
	Size         int64   `json:"size,omitempty"`
}

// Activate consumes one enrollment bootstrap, posts the strict enrollment
// request, validates the response, atomically writes config.json and removes
// the bootstrap file only after the configuration is durable.
func Activate(ctx context.Context, request Request) error {
	if request.BootstrapPath == "" {
		return errors.New("invalid enrollment arguments")
	}
	outputConfig := request.OutputConfig
	if outputConfig == "" {
		outputConfig = filepath.Join(filepath.Dir(request.BootstrapPath), "config.json")
	}
	if samePath(request.BootstrapPath, outputConfig) {
		return errors.New("invalid enrollment arguments")
	}
	contents, err := readBootstrapFile(request.BootstrapPath)
	if err != nil {
		return errors.New("invalid enrollment bootstrap")
	}
	var bootstrap Bootstrap
	if err := decodeStrict(contents, &bootstrap); err != nil {
		return errors.New("invalid enrollment bootstrap")
	}
	baseURL, err := config.NormalizeServerURL(bootstrap.ServerURL)
	if err != nil || !protocol.ValidRegistrationKey(bootstrap.Key) ||
		!bootstrapPlatformValid(bootstrap) || !bootstrapArtifactFieldsValid(bootstrap) ||
		verifyBootstrapRelease(bootstrap, request.Verifier) != nil {
		return errors.New("invalid enrollment bootstrap")
	}
	hostname, err := os.Hostname()
	if err != nil || !validHostname(hostname) {
		return errors.New("invalid host identity")
	}
	nonce, err := newNonce()
	if err != nil {
		return errors.New("enrollment request failed")
	}
	version := request.Version
	if version == "" {
		version = "dev"
	}
	enrollmentRequest := protocol.EnrollRequest{
		SchemaVersion:   protocol.SchemaVersion,
		RegistrationKey: bootstrap.Key,
		Binding: protocol.EnrollBinding{
			OrgID:        bootstrap.OrgID,
			DepartmentID: bootstrap.DepartmentID,
			LocationID:   bootstrap.LocationID,
		},
		Hostname:     hostname,
		OS:           bootstrap.OS,
		Arch:         bootstrap.Arch,
		AgentVersion: version,
		Capabilities: []string{protocol.SnapshotV1, protocol.OfflineCollect, protocol.SelfUpdateV1},
		Nonce:        nonce,
	}
	if err := enrollmentRequest.Validate(); err != nil {
		return errors.New("invalid enrollment bootstrap")
	}
	body, err := json.Marshal(enrollmentRequest)
	if err != nil {
		return errors.New("enrollment request failed")
	}
	httpClient, err := enrollmentClient(request.HTTPClient)
	if err != nil {
		return errors.New("enrollment request failed")
	}
	httpRequest, err := http.NewRequestWithContext(ctx, http.MethodPost, baseURL+"/api/v1/mirv-agent/enroll", bytes.NewReader(body))
	if err != nil {
		return errors.New("enrollment request failed")
	}
	httpRequest.Header.Set("Accept", "application/json")
	httpRequest.Header.Set("Content-Type", "application/json")
	httpRequest.Header.Set("User-Agent", "mirv-agent/"+safeVersion(version))
	response, err := httpClient.Do(httpRequest)
	if err != nil {
		return errors.New("enrollment request failed")
	}
	defer response.Body.Close()
	responseBody, err := readLimited(response.Body, maxResponseBytes)
	if err != nil {
		return errors.New("enrollment response rejected")
	}
	if response.StatusCode != http.StatusCreated {
		return fmt.Errorf("enrollment rejected: HTTP %d", response.StatusCode)
	}
	var enrollmentResponse protocol.EnrollResponse
	if err := decodeStrict(responseBody, &enrollmentResponse); err != nil || enrollmentResponse.Validate() != nil {
		return errors.New("enrollment configuration rejected")
	}
	queuePath := request.QueuePath
	if queuePath == "" {
		queuePath = paths.DefaultQueuePath()
	}
	configuration := config.Config{
		ServerURL:      baseURL,
		AgentID:        enrollmentResponse.AgentID,
		OrgID:          enrollmentResponse.OrgID,
		DepartmentID:   optionalString(bootstrap.DepartmentID),
		LocationID:     optionalString(bootstrap.LocationID),
		Credential:     enrollmentResponse.Credential,
		QueuePath:      queuePath,
		Schedule:       enrollmentResponse.Schedule,
		ConfigRevision: enrollmentResponse.ConfigRevision,
		VerifyTLS:      true,
		Enabled:        true,
		LogLevel:       config.DefaultLogLevel,
	}
	if err := activateWriteFile(outputConfig, configuration); err != nil {
		if !atomicfile.Committed(err) {
			return errors.New("enrollment configuration write failed")
		}
		// The new configuration is visible after the rename commit point, but
		// durability was not confirmed. Keep the bootstrap protected file for
		// operator recovery and surface a safe committed warning.
		return fmt.Errorf("enrollment configuration committed with warning (durability not confirmed): %w", err)
	}
	if err := os.Remove(request.BootstrapPath); err != nil {
		return errors.New("enrollment bootstrap removal failed")
	}
	return nil
}

// ParseBootstrap reads and validates an enrollment bootstrap without network
// access. It is used by preflight checks and unit tests.
func ParseBootstrap(contents []byte) (Bootstrap, error) {
	var bootstrap Bootstrap
	if len(contents) > maxBootstrapBytes || decodeStrict(contents, &bootstrap) != nil {
		return Bootstrap{}, errors.New("invalid enrollment bootstrap")
	}
	if _, err := config.NormalizeServerURL(bootstrap.ServerURL); err != nil ||
		!protocol.ValidRegistrationKey(bootstrap.Key) || !bootstrapPlatformValid(bootstrap) ||
		!bootstrapArtifactFieldsValid(bootstrap) || verifyBootstrapRelease(bootstrap, nil) != nil {
		return Bootstrap{}, errors.New("invalid enrollment bootstrap")
	}
	return bootstrap, nil
}

func verifyBootstrapRelease(bootstrap Bootstrap, verifier update.Verifier) error {
	if bootstrap.Version == "" && bootstrap.Artifact == "" && bootstrap.MinVersion == "" &&
		bootstrap.KeyID == "" && bootstrap.Signature == "" && bootstrap.SHA256 == "" && bootstrap.Size == 0 {
		return nil
	}
	if verifier == nil {
		verifier = update.DefaultVerifier()
	}
	manifest := protocol.UpdateManifest{
		Version: bootstrap.Version, Artifact: bootstrap.Artifact,
		OS: bootstrap.OS, Arch: bootstrap.Arch,
		SHA256: bootstrap.SHA256, Size: bootstrap.Size,
		MinVersion: bootstrap.MinVersion, KeyID: bootstrap.KeyID,
		Signature: bootstrap.Signature,
	}
	return verifier.Verify(manifest)
}

func bootstrapPlatformValid(bootstrap Bootstrap) bool {
	if bootstrap.OS != runtime.GOOS || bootstrap.Arch != runtime.GOARCH {
		return false
	}
	if len(bootstrap.OS) == 0 || len(bootstrap.OS) > 128 || !archPattern.MatchString(bootstrap.Arch) {
		return false
	}
	return true
}

func bootstrapArtifactFieldsValid(bootstrap Bootstrap) bool {
	anyArtifact := bootstrap.Version != "" || bootstrap.Artifact != "" || bootstrap.MinVersion != "" ||
		bootstrap.KeyID != "" || bootstrap.Signature != "" || bootstrap.SHA256 != "" || bootstrap.Size != 0
	if !anyArtifact {
		return true
	}
	if !versionPattern.MatchString(bootstrap.Version) || !artifactPattern.MatchString(bootstrap.Artifact) ||
		!versionPattern.MatchString(bootstrap.MinVersion) ||
		bootstrap.KeyID == "" || len(bootstrap.KeyID) > 128 || bootstrap.Signature == "" || len(bootstrap.Signature) > 1024 ||
		!sha256Pattern.MatchString(bootstrap.SHA256) || bootstrap.Size < 1 || bootstrap.Size > 128*1024*1024 {
		return false
	}
	for _, value := range []string{bootstrap.KeyID, bootstrap.Signature} {
		if strings.ContainsRune(value, 0) {
			return false
		}
	}
	return true
}

func validHostname(value string) bool {
	if strings.TrimSpace(value) == "" || len([]rune(value)) > 255 {
		return false
	}
	return !strings.ContainsAny(value, "\x00\r\n\t")
}

func newNonce() (string, error) {
	var raw [16]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(raw[:]), nil
}

func enrollmentClient(provided *http.Client) (*http.Client, error) {
	if provided == nil {
		transport, err := tlsroots.Transport()
		if err != nil {
			return nil, err
		}
		provided = &http.Client{Transport: transport}
	}
	client := *provided
	if client.Timeout == 0 || client.Timeout > requestTimeout {
		client.Timeout = requestTimeout
	}
	client.CheckRedirect = func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}
	return &client, nil
}

func readBootstrapFile(path string) ([]byte, error) {
	info, err := os.Stat(path)
	if err != nil || info.IsDir() {
		return nil, errors.New("invalid bootstrap file")
	}
	if runtime.GOOS != "windows" && info.Mode().Perm()&0077 != 0 {
		return nil, errors.New("bootstrap permissions must be 0600")
	}
	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	return readLimited(file, maxBootstrapBytes)
}

func readLimited(reader io.Reader, maximum int64) ([]byte, error) {
	contents, err := io.ReadAll(io.LimitReader(reader, maximum+1))
	if err != nil {
		return nil, err
	}
	if int64(len(contents)) > maximum {
		return nil, errors.New("input exceeds limit")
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

func safeVersion(value string) string {
	if !versionPattern.MatchString(value) {
		return "dev"
	}
	return value
}

func optionalString(value *string) string {
	if value == nil {
		return ""
	}
	return *value
}

func samePath(first, second string) bool {
	firstAbs, errFirst := filepath.Abs(filepath.Clean(first))
	secondAbs, errSecond := filepath.Abs(filepath.Clean(second))
	return errFirst == nil && errSecond == nil && firstAbs == secondAbs
}

// WriteConfigAtomic is a small exported helper for installers that stage a
// validated config without enrolling again.
func WriteConfigAtomic(path string, configuration config.Config) error {
	if configuration.Validate() != nil {
		return errors.New("invalid configuration")
	}
	encoded, err := json.Marshal(configuration)
	if err != nil {
		return errors.New("encode configuration failed")
	}
	if err := atomicWriteFile(path, encoded, 0600); err != nil {
		return fmt.Errorf("write configuration: %w", err)
	}
	return nil
}

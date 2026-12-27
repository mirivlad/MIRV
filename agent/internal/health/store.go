// Package health persists the agent's installer-visible, secret-safe status.
// health.json contains only state/version/queue counts/last error code; it
// never contains credentials, secret-bearing URLs or tokens.
package health

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"time"

	"github.com/mirivlad/MIRV/agent/internal/atomicfile"
)

var sensitiveErrorValue = regexp.MustCompile(`(?i)(token|credential|authorization|password|secret)(?:\s*(?:=|:)\s*|\s+)[^\s]+`)
var credentialToken = regexp.MustCompile(`mirv[ak]_[A-Za-z0-9_-]+`)

// Status is the durable status contract consumed by installers and operators.
type Status struct {
	AgentVersion  string    `json:"agent_version"`
	State         string    `json:"state"`
	QueueCount    int       `json:"queue_count"`
	LastErrorCode string    `json:"last_error_code,omitempty"`
	UpdatedAt     time.Time `json:"updated_at,omitempty"`
}

// Store writes health.json beside the durable queue.
type Store struct {
	path      string
	writeFile func(string, []byte, os.FileMode) error
}

// New creates a health store next to queuePath.
func New(queuePath string) Store {
	return Store{path: filepath.Join(filepath.Dir(queuePath), "health.json")}
}

// StoreForPath opens the fixed status path for the privileged updater.
func StoreForPath(path string) Store {
	return Store{path: path}
}

// Path returns the fixed health file path.
func (store Store) Path() string {
	return store.path
}

// Write atomically persists a sanitized status with owner-only permissions.
func (store Store) Write(status Status) error {
	status.LastErrorCode = sanitizeError(status.LastErrorCode)
	contents, err := json.Marshal(status)
	if err != nil {
		return fmt.Errorf("encode health status: %w", err)
	}
	writeFile := store.writeFile
	if writeFile == nil {
		writeFile = atomicfile.Write
	}
	if err := writeFile(store.path, contents, 0600); err != nil {
		return fmt.Errorf("write health status: %w", err)
	}
	return nil
}

// Read decodes the current health status.
func (store Store) Read() (Status, error) {
	contents, err := os.ReadFile(store.path)
	if err != nil {
		return Status{}, err
	}
	var status Status
	if err := json.Unmarshal(contents, &status); err != nil {
		return Status{}, fmt.Errorf("decode health status: %w", err)
	}
	return status, nil
}

// Clear removes stale pre-start health state. A missing file is already clear.
func (store Store) Clear() error {
	err := os.Remove(store.path)
	if err == nil || os.IsNotExist(err) {
		return nil
	}
	return fmt.Errorf("clear health status: %w", err)
}

func sanitizeError(value string) string {
	value = credentialToken.ReplaceAllString(value, "[redacted]")
	return sensitiveErrorValue.ReplaceAllString(value, "$1=[redacted]")
}

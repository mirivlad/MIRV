// Package update provides the bounded local state machine and staging
// scaffold for signed agent self-updates. Cryptographic trust and privileged
// replacement/rollback belong to the later update stage; this scaffold never
// installs an unverified artifact.
package update

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/mirivlad/MIRV/agent/internal/atomicfile"
	"github.com/mirivlad/MIRV/agent/internal/protocol"
)

const (
	StatePending         = "pending"
	StateAccepted        = "accepted"
	StateDownloading     = "downloading"
	StateInstalling      = "installing"
	StateAwaitingRestart = "awaiting_restart"
	StateSucceeded       = "succeeded"
	StateFailed          = "failed"
	StateRolledBack      = "rolled_back"
)

var (
	ErrInvalidCommand    = errors.New("invalid update command")
	ErrUpdateInProgress  = errors.New("another update is in progress")
	ErrInvalidTransition = errors.New("invalid update transition")
	detailCodePattern    = regexp.MustCompile(`^[a-z0-9_.-]{1,64}$`)
	sha256Pattern        = regexp.MustCompile(`^[a-f0-9]{64}$`)
)

// Record is the durable update state stored beside the queue. It never
// contains credentials or server URLs.
type Record struct {
	CommandID     string `json:"command_id"`
	Version       string `json:"version"`
	Artifact      string `json:"artifact"`
	SHA256        string `json:"sha256,omitempty"`
	State         string `json:"state"`
	DetailCode    string `json:"detail_code,omitempty"`
	LeaseToken    string `json:"lease_token,omitempty"`
	ResultPending bool   `json:"result_pending,omitempty"`
	UpdatedAt     string `json:"updated_at"`
}

// Store owns update-state.json beside the durable queue.
type Store struct {
	path      string
	writeFile func(string, []byte, os.FileMode) error
}

// NewStore returns the fixed update state path beside queuePath.
func NewStore(queuePath string) Store {
	return Store{path: filepath.Join(filepath.Dir(queuePath), "update-state.json")}
}

// Path returns the fixed update state path.
func (store Store) Path() string { return store.path }

// Read loads and validates the persisted state.
func (store Store) Read() (Record, error) {
	contents, err := os.ReadFile(store.path)
	if err != nil {
		return Record{}, err
	}
	var record Record
	if err := json.Unmarshal(contents, &record); err != nil {
		return Record{}, fmt.Errorf("decode update state: %w", err)
	}
	if err := record.Validate(); err != nil {
		return Record{}, err
	}
	return record, nil
}

// Accept records a new authorized update if no other update is in progress.
func (store Store) Accept(commandID string, manifest protocol.UpdateManifest, now time.Time) (Record, bool, error) {
	if !protocol.IsUUID(commandID) || manifest.Validate() != nil {
		return Record{}, false, ErrInvalidCommand
	}
	current, err := store.Read()
	if err == nil {
		if current.CommandID == commandID {
			if current.Version != manifest.Version || current.Artifact != manifest.Artifact ||
				(current.SHA256 != "" && current.SHA256 != manifest.SHA256) {
				return Record{}, false, ErrInvalidCommand
			}
			return current, false, nil
		}
		if !isTerminal(current.State) {
			return Record{}, false, ErrUpdateInProgress
		}
	} else if !os.IsNotExist(err) {
		return Record{}, false, err
	}
	record := Record{
		CommandID: commandID,
		Version:   manifest.Version,
		Artifact:  manifest.Artifact,
		SHA256:    manifest.SHA256,
		State:     StateAccepted,
		UpdatedAt: now.UTC().Format(time.RFC3339),
	}
	if err := store.write(record); err != nil {
		return Record{}, false, err
	}
	return record, true, nil
}

// Advance moves a command through the fixed state machine. Failed and
// rolled_back are terminal from any non-terminal state.
func (store Store) Advance(commandID, next, detailCode string, now time.Time) error {
	record, err := store.Read()
	if err != nil {
		return err
	}
	if record.CommandID != commandID {
		return ErrInvalidCommand
	}
	if next == StateFailed || next == StateRolledBack {
		if !detailCodePattern.MatchString(detailCode) {
			return ErrInvalidCommand
		}
		if isTerminal(record.State) {
			return ErrInvalidTransition
		}
	} else {
		expected := map[string]string{
			StateAccepted:        StateDownloading,
			StateDownloading:     StateInstalling,
			StateInstalling:      StateAwaitingRestart,
			StateAwaitingRestart: StateSucceeded,
		}[record.State]
		if expected != next {
			return ErrInvalidTransition
		}
		detailCode = ""
	}
	record.State = next
	record.DetailCode = detailCode
	record.UpdatedAt = now.UTC().Format(time.RFC3339)
	return store.write(record)
}

// ReconcileInstalled reconciles persisted update progress with the actually
// running version and artifact at process startup. Only the observed running
// identity may confirm an awaiting_restart update as succeeded; an observed
// mismatch is recorded as a diagnostic failure instead of trusting the state
// file alone.
func (store Store) ReconcileInstalled(version, artifact string, now time.Time, runningSHA256 ...string) error {
	record, err := store.Read()
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	if isTerminal(record.State) || record.State != StateAwaitingRestart {
		return nil
	}
	digest := ""
	if len(runningSHA256) > 0 {
		digest = runningSHA256[0]
	}
	sameArtifact := record.Artifact == artifact
	sameVersion := record.Version == version
	sameBinary := sha256Pattern.MatchString(digest) && record.SHA256 != "" && record.SHA256 == digest
	if sameArtifact && sameVersion && sameBinary {
		record.State = StateSucceeded
		record.DetailCode = ""
		record.UpdatedAt = now.UTC().Format(time.RFC3339)
		return store.write(record)
	}
	record.State = StateFailed
	switch {
	case !sameArtifact:
		record.DetailCode = "artifact_mismatch"
	case !sameVersion:
		record.DetailCode = "restart_mismatch"
	default:
		record.DetailCode = "binary_mismatch"
	}
	record.UpdatedAt = now.UTC().Format(time.RFC3339)
	return store.write(record)
}

// SetAwaitingRestart records the verified-and-applied update together with the
// still-active command lease needed to deliver its single terminal result after
// the host restarts. No terminal result is persisted before that restart.
func (store Store) SetAwaitingRestart(commandID, leaseToken string, now time.Time) error {
	record, err := store.Read()
	if err != nil {
		return err
	}
	if record.CommandID != commandID {
		return ErrInvalidCommand
	}
	if record.State != StateInstalling {
		return ErrInvalidTransition
	}
	if !validLeaseToken(leaseToken) {
		return ErrInvalidCommand
	}
	record.State = StateAwaitingRestart
	record.DetailCode = ""
	record.LeaseToken = leaseToken
	record.ResultPending = true
	record.UpdatedAt = now.UTC().Format(time.RFC3339)
	return store.write(record)
}

// MarkResultDelivered clears the post-restart result outbox only after the
// server accepted the terminal result (or confirmed it already has it).
func (store Store) MarkResultDelivered(commandID string, now time.Time) error {
	record, err := store.Read()
	if err != nil {
		return err
	}
	if record.CommandID != commandID {
		return ErrInvalidCommand
	}
	if !record.ResultPending {
		return nil
	}
	if record.State == StateAwaitingRestart || !isTerminal(record.State) {
		return ErrInvalidTransition
	}
	record.ResultPending = false
	record.LeaseToken = ""
	record.UpdatedAt = now.UTC().Format(time.RFC3339)
	return store.write(record)
}

// Validate checks the persisted record shape.
func (record Record) Validate() error {
	if !protocol.IsUUID(record.CommandID) || record.Version == "" || len(record.Version) > 64 ||
		record.Artifact == "" || len(record.Artifact) > 255 {
		return ErrInvalidCommand
	}
	switch record.State {
	case StatePending, StateAccepted, StateDownloading, StateInstalling, StateAwaitingRestart,
		StateSucceeded, StateFailed, StateRolledBack:
	default:
		return ErrInvalidCommand
	}
	if record.DetailCode != "" && !detailCodePattern.MatchString(record.DetailCode) {
		return ErrInvalidCommand
	}
	if record.SHA256 != "" && !sha256Pattern.MatchString(record.SHA256) {
		return ErrInvalidCommand
	}
	if record.LeaseToken != "" && !validLeaseToken(record.LeaseToken) {
		return ErrInvalidCommand
	}
	if record.ResultPending {
		if record.LeaseToken == "" {
			return ErrInvalidCommand
		}
		switch record.State {
		case StateAwaitingRestart, StateSucceeded, StateFailed, StateRolledBack:
		default:
			return ErrInvalidCommand
		}
	}
	if _, err := time.Parse(time.RFC3339, record.UpdatedAt); err != nil {
		return ErrInvalidCommand
	}
	return nil
}

func validLeaseToken(value string) bool {
	return len(value) >= 1 && len(value) <= 256 && !strings.ContainsRune(value, 0)
}

func (store Store) write(record Record) error {
	if err := record.Validate(); err != nil {
		return err
	}
	contents, err := json.Marshal(record)
	if err != nil {
		return fmt.Errorf("encode update state: %w", err)
	}
	writeFile := store.writeFile
	if writeFile == nil {
		writeFile = atomicfile.Write
	}
	if err := writeFile(store.path, contents, 0600); err != nil {
		return fmt.Errorf("write update state: %w", err)
	}
	return nil
}

func isTerminal(state string) bool {
	return state == StateSucceeded || state == StateFailed || state == StateRolledBack
}

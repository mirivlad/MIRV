package update

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"time"

	"github.com/mirivlad/MIRV/agent/internal/atomicfile"
	"github.com/mirivlad/MIRV/agent/internal/protocol"
)

var (
	ErrVerificationUnavailable = errors.New("update signature verification unavailable")
	ErrSignatureInvalid        = errors.New("update signature invalid")
	ErrApplyUnavailable        = errors.New("update apply unavailable")
	ErrRolledBack              = errors.New("update rolled back")
)

// Verifier authenticates the signed update manifest before download. The
// later signed-update stage supplies embedded Ed25519 public keys; the stage-3
// scaffold deliberately fails closed when no verifier is configured.
type Verifier interface {
	Verify(protocol.UpdateManifest) error
}

// VerifierFunc adapts a function for tests and later stages.
type VerifierFunc func(protocol.UpdateManifest) error

// Verify implements Verifier.
func (function VerifierFunc) Verify(manifest protocol.UpdateManifest) error {
	return function(manifest)
}

// OutcomeAwaitingRestart marks a pending update that must not be persisted or
// sent as a terminal command result before the host actually restarts.
const OutcomeAwaitingRestart = "awaiting_restart"

// Result is the fixed command result payload for an update command. Pending
// results are local progress only and are never sent on the wire.
type Result struct {
	Version    string `json:"version"`
	Outcome    string `json:"outcome"`
	DetailCode string `json:"detail_code,omitempty"`
}

// IsPending reports whether the update is still awaiting an actual restart
// and therefore has no terminal command result yet.
func (result Result) IsPending() bool {
	return result.Outcome == OutcomeAwaitingRestart
}

// PendingResult is one reconciled terminal result whose delivery must be
// retried idempotently with the original command lease.
type PendingResult struct {
	CommandID  string
	LeaseToken string
	Result     Result
}

// Handoff is the strict request file shape accepted by apply-update.
type Handoff struct {
	CommandID string                  `json:"command_id"`
	Manifest  protocol.UpdateManifest `json:"manifest"`
}

// Validate checks the handoff request shape.
func (handoff Handoff) Validate() error {
	if !protocol.IsUUID(handoff.CommandID) || handoff.Manifest.Validate() != nil {
		return ErrInvalidCommand
	}
	return nil
}

// Manager coordinates manifest validation, verification, bounded staging and
// the persisted update state machine. Privileged replacement/rollback is
// injected by the later update stage through Apply.
type Manager struct {
	Store            Store
	Downloader       Downloader
	Verifier         Verifier
	InstalledVersion string
	Artifact         string
	OS               string
	Arch             string
	RunningSHA256    string
	ExecutableSHA256 func() (string, error)
	Apply            func(context.Context, string, protocol.UpdateManifest, string) error
	Now              func() time.Time
}

// Process handles one validated update command and returns its fixed result.
func (manager Manager) Process(ctx context.Context, command protocol.Command) (Result, error) {
	if command.Kind != "update" || command.Validate() != nil {
		return Result{}, protocol.ErrInvalidCommand
	}
	var manifest protocol.UpdateManifest
	if err := json.Unmarshal(command.Payload, &manifest); err != nil || manifest.Validate() != nil {
		return Result{}, protocol.ErrInvalidCommand
	}
	fail := func(detail string) (Result, error) {
		return Result{Version: manifest.Version, Outcome: "failed", DetailCode: detail}, nil
	}
	now := time.Now
	if manager.Now != nil {
		now = manager.Now
	}
	// A repeated delivery of the same command after apply/restart is answered
	// from the durable record without re-verifying the artifact or re-applying.
	if record, readErr := manager.Store.Read(); readErr == nil && record.CommandID == command.CommandID {
		if record.Version != manifest.Version || record.Artifact != manifest.Artifact ||
			(record.SHA256 != "" && record.SHA256 != manifest.SHA256) {
			return fail("update_mismatch")
		}
		switch record.State {
		case StateAwaitingRestart:
			return pendingResult(record.Version), nil
		case StateSucceeded, StateFailed, StateRolledBack:
			return resultForRecord(record), nil
		}
	} else if readErr != nil && !os.IsNotExist(readErr) {
		return Result{}, readErr
	}
	osName := manager.OS
	if osName == "" {
		osName = runtime.GOOS
	}
	arch := manager.Arch
	if arch == "" {
		arch = runtime.GOARCH
	}
	if manifest.OS != osName || manifest.Arch != arch {
		return fail("platform_mismatch")
	}
	if manager.Artifact != "" && manager.Artifact != "development" && manifest.Artifact != manager.Artifact {
		return fail("artifact_mismatch")
	}
	if manager.Verifier == nil {
		return fail("signature_verification_unavailable")
	}
	if err := manager.Verifier.Verify(manifest); err != nil {
		if errors.Is(err, ErrVerificationUnavailable) {
			return fail("signature_verification_unavailable")
		}
		return fail("signature_invalid")
	}
	if manager.InstalledVersion != "" {
		if manifest.Version == manager.InstalledVersion {
			digest, err := manager.runningSHA256()
			if err != nil || digest != manifest.SHA256 {
				return fail("binary_mismatch")
			}
			return Result{Version: manifest.Version, Outcome: "succeeded", DetailCode: "already_installed"}, nil
		}
		if !IsUpgrade(manager.InstalledVersion, manifest.Version) {
			return fail("downgrade_refused")
		}
		if !SatisfiesMinimum(manager.InstalledVersion, manifest.MinVersion) {
			return fail("min_version_not_met")
		}
	}
	record, accepted, err := manager.Store.Accept(command.CommandID, manifest, now().UTC())
	if err != nil {
		if errors.Is(err, ErrUpdateInProgress) {
			return fail("update_in_progress")
		}
		return Result{}, err
	}
	if !accepted && isTerminal(record.State) {
		return resultForRecord(record), nil
	}
	if record.State == StateAccepted {
		if err := manager.Store.Advance(command.CommandID, StateDownloading, "", now().UTC()); err != nil {
			return Result{}, err
		}
		record.State = StateDownloading
	}
	if record.State == StateDownloading {
		if manager.Downloader.Client == nil {
			if err := manager.Store.Advance(command.CommandID, StateFailed, "download_unavailable", now().UTC()); err != nil {
				return Result{}, fmt.Errorf("update state: %w", err)
			}
			return fail("download_unavailable")
		}
		directory := filepath.Dir(manager.Store.Path())
		suffix := ""
		if runtime.GOOS == "windows" {
			suffix = ".exe"
		}
		stagedPath := filepath.Join(directory, "update-staged"+suffix)
		if err := manager.Downloader.Stage(ctx, command.CommandID, manifest, stagedPath); err != nil {
			detail := "download_failed"
			if errors.Is(err, ErrChecksumMismatch) {
				detail = "checksum_mismatch"
			}
			if advanceErr := manager.Store.Advance(command.CommandID, StateFailed, detail, now().UTC()); advanceErr != nil {
				return Result{}, fmt.Errorf("update state: %w", advanceErr)
			}
			return fail(detail)
		}
		if err := manager.Store.Advance(command.CommandID, StateInstalling, "", now().UTC()); err != nil {
			return Result{}, err
		}
		record.State = StateInstalling
	}
	if record.State == StateAwaitingRestart {
		// The applied artifact only becomes the running identity after the
		// host restarts. Never report success or terminal failure from the
		// local state file alone; remain pending until startup reconciliation
		// verifies the actually running binary.
		return pendingResult(record.Version), nil
	}
	if record.State == StateInstalling {
		if manager.Apply == nil {
			if err := manager.Store.Advance(command.CommandID, StateFailed, "apply_unavailable", now().UTC()); err != nil {
				return Result{}, fmt.Errorf("update state: %w", err)
			}
			return fail("apply_unavailable")
		}
		suffix := ""
		if runtime.GOOS == "windows" {
			suffix = ".exe"
		}
		stagedPath := filepath.Join(filepath.Dir(manager.Store.Path()), "update-staged"+suffix)
		if err := manager.Apply(ctx, command.CommandID, manifest, stagedPath); err != nil {
			if errors.Is(err, ErrRolledBack) {
				if advanceErr := manager.Store.Advance(command.CommandID, StateRolledBack, "rollback_completed", now().UTC()); advanceErr != nil {
					return Result{}, fmt.Errorf("update state: %w", advanceErr)
				}
				return Result{Version: manifest.Version, Outcome: "rolled_back", DetailCode: "rollback_completed"}, nil
			}
			if advanceErr := manager.Store.Advance(command.CommandID, StateFailed, "apply_failed", now().UTC()); advanceErr != nil {
				return Result{}, fmt.Errorf("update state: %w", advanceErr)
			}
			return fail("apply_failed")
		}
		if err := manager.Store.SetAwaitingRestart(command.CommandID, command.LeaseToken, now().UTC()); err != nil {
			if atomicfile.Committed(err) {
				return pendingResult(manifest.Version), err
			}
			return Result{}, err
		}
		return pendingResult(manifest.Version), nil
	}
	return fail("update_failed")
}

func pendingResult(version string) Result {
	return Result{Version: version, Outcome: OutcomeAwaitingRestart, DetailCode: "restart_pending"}
}

// Reconcile verifies persisted update state against the actually running
// process identity at startup, confirming awaiting_restart only after an
// actual restart with the expected version, artifact and binary SHA-256.
func (manager Manager) Reconcile(now time.Time) error {
	digest, err := manager.runningSHA256()
	if err != nil {
		// Fail closed: an unavailable running binary hash cannot confirm success.
		return manager.Store.ReconcileInstalled(manager.InstalledVersion, manager.Artifact, now, "")
	}
	return manager.Store.ReconcileInstalled(manager.InstalledVersion, manager.Artifact, now, digest)
}

// runningSHA256 returns the SHA-256 of the actually running executable.
func (manager Manager) runningSHA256() (string, error) {
	if manager.RunningSHA256 != "" {
		if !sha256Pattern.MatchString(manager.RunningSHA256) {
			return "", errors.New("invalid running binary digest")
		}
		return manager.RunningSHA256, nil
	}
	if manager.ExecutableSHA256 != nil {
		digest, err := manager.ExecutableSHA256()
		if err != nil {
			return "", err
		}
		if !sha256Pattern.MatchString(digest) {
			return "", errors.New("invalid running binary digest")
		}
		return digest, nil
	}
	return ExecutableSHA256()
}

// ExecutableSHA256 hashes the running executable file for restart confirmation.
func ExecutableSHA256() (string, error) {
	executable, err := os.Executable()
	if err != nil {
		return "", fmt.Errorf("locate running executable: %w", err)
	}
	file, err := os.Open(executable)
	if err != nil {
		return "", fmt.Errorf("open running executable: %w", err)
	}
	defer file.Close()
	hash := sha256.New()
	if _, err := io.Copy(hash, file); err != nil {
		return "", fmt.Errorf("hash running executable: %w", err)
	}
	return hex.EncodeToString(hash.Sum(nil)), nil
}

// PendingResult returns the single post-restart terminal result that still
// needs idempotent delivery with its original command lease.
func (manager Manager) PendingResult() (PendingResult, bool, error) {
	record, err := manager.Store.Read()
	if os.IsNotExist(err) {
		return PendingResult{}, false, nil
	}
	if err != nil {
		return PendingResult{}, false, err
	}
	if !record.ResultPending || record.State == StateAwaitingRestart {
		return PendingResult{}, false, nil
	}
	if !validLeaseToken(record.LeaseToken) {
		return PendingResult{}, false, ErrInvalidCommand
	}
	return PendingResult{
		CommandID:  record.CommandID,
		LeaseToken: record.LeaseToken,
		Result:     resultForRecord(record),
	}, true, nil
}

// MarkResultDelivered clears the pending terminal result after the server
// accepted it (or an idempotent replay confirmed it already has it).
func (manager Manager) MarkResultDelivered(commandID string, now time.Time) error {
	return manager.Store.MarkResultDelivered(commandID, now)
}

func resultForRecord(record Record) Result {
	switch record.State {
	case StateRolledBack:
		return Result{Version: record.Version, Outcome: "rolled_back", DetailCode: record.DetailCode}
	case StateSucceeded:
		return Result{Version: record.Version, Outcome: "succeeded", DetailCode: record.DetailCode}
	case StateAwaitingRestart:
		return pendingResult(record.Version)
	default:
		detail := record.DetailCode
		if detail == "" {
			detail = "update_failed"
		}
		return Result{Version: record.Version, Outcome: "failed", DetailCode: detail}
	}
}

// ReadHandoff strictly reads a fixed apply-update request file.
func ReadHandoff(path string) (Handoff, error) {
	info, err := os.Stat(path)
	if err != nil || info.IsDir() || info.Size() > 16*1024 {
		return Handoff{}, ErrInvalidCommand
	}
	contents, err := os.ReadFile(path)
	if err != nil {
		return Handoff{}, ErrInvalidCommand
	}
	var handoff Handoff
	decoder := json.NewDecoder(bytes.NewReader(contents))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&handoff); err != nil {
		return Handoff{}, ErrInvalidCommand
	}
	var trailing any
	if err := decoder.Decode(&trailing); !errors.Is(err, io.EOF) {
		return Handoff{}, ErrInvalidCommand
	}
	if err := handoff.Validate(); err != nil {
		return Handoff{}, err
	}
	return handoff, nil
}

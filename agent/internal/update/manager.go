package update

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"time"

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

// Result is the fixed command result payload for an update command.
type Result struct {
	Version    string `json:"version"`
	Outcome    string `json:"outcome"`
	DetailCode string `json:"detail_code,omitempty"`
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
	if manager.InstalledVersion != "" {
		if manifest.Version == manager.InstalledVersion {
			return Result{Version: manifest.Version, Outcome: "succeeded", DetailCode: "already_installed"}, nil
		}
		if !IsUpgrade(manager.InstalledVersion, manifest.Version) {
			return fail("downgrade_refused")
		}
		if !SatisfiesMinimum(manager.InstalledVersion, manifest.MinVersion) {
			return fail("min_version_not_met")
		}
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
		// host restarts. Never report success from the local state file
		// alone; remain pending until startup reconciliation verifies it.
		return Result{Version: record.Version, Outcome: "failed", DetailCode: "restart_pending"}, nil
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
		if err := manager.Store.Advance(command.CommandID, StateAwaitingRestart, "", now().UTC()); err != nil {
			return Result{}, err
		}
		return Result{Version: manifest.Version, Outcome: "failed", DetailCode: "restart_pending"}, nil
	}
	return Result{Version: manifest.Version, Outcome: "failed", DetailCode: "update_failed"}, nil
}

// Reconcile verifies persisted update state against the running process
// identity at startup, confirming awaiting_restart only after an actual
// restart with the expected version/artifact.
func (manager Manager) Reconcile(now time.Time) error {
	return manager.Store.ReconcileInstalled(manager.InstalledVersion, manager.Artifact, now)
}

func resultForRecord(record Record) Result {
	switch record.State {
	case StateRolledBack:
		return Result{Version: record.Version, Outcome: "rolled_back", DetailCode: record.DetailCode}
	case StateSucceeded:
		return Result{Version: record.Version, Outcome: "succeeded", DetailCode: record.DetailCode}
	case StateAwaitingRestart:
		return Result{Version: record.Version, Outcome: "failed", DetailCode: "restart_pending"}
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

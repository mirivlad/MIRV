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
	ErrApplyUnavailable = errors.New("update apply unavailable")
	ErrRolledBack       = errors.New("update rolled back")
	ErrRollbackFailed   = errors.New("update rollback failed")
	ErrRestartRequired  = errors.New("agent restart required")
)

// Verifier authenticates the signed update manifest before download. The
// production default uses embedded Ed25519 public keys; an absent verifier
// fails closed.
type Verifier interface {
	Verify(protocol.UpdateManifest) error
}

// VerifierFunc adapts a function for tests and custom verifiers.
type VerifierFunc func(protocol.UpdateManifest) error

// Verify implements Verifier.
func (function VerifierFunc) Verify(manifest protocol.UpdateManifest) error {
	return function(manifest)
}

// OutcomeAwaitingRestart marks a pending update that must not be persisted or
// sent as a terminal request result before the host actually restarts.
const OutcomeAwaitingRestart = "awaiting_restart"

// Result is the fixed request result payload for an update request. Pending
// results are local progress only and are never sent on the wire.
type Result struct {
	Version    string `json:"version"`
	Outcome    string `json:"outcome"`
	DetailCode string `json:"detail_code,omitempty"`
}

// IsPending reports whether the update is still awaiting an actual restart
// and therefore has no terminal request result yet.
func (result Result) IsPending() bool {
	return result.Outcome == OutcomeAwaitingRestart
}

// Handoff is the strict request file shape accepted by apply-update.
type Handoff struct {
	RequestID string                  `json:"request_id"`
	Manifest  protocol.UpdateManifest `json:"manifest"`
}

// Validate checks the handoff request shape.
func (handoff Handoff) Validate() error {
	if !protocol.IsUUID(handoff.RequestID) || handoff.Manifest.Validate() != nil {
		return ErrInvalidRequest
	}
	return nil
}

// Manager coordinates manifest validation, verification, bounded staging and
// the persisted update state machine. Privileged replacement/rollback is
// injected through Apply.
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

// Process handles one validated update request and returns its fixed result.
func (manager Manager) Process(ctx context.Context, request protocol.Request) (Result, error) {
	if request.Kind != "update" || request.Validate() != nil {
		return Result{}, protocol.ErrInvalidRequest
	}
	var manifest protocol.UpdateManifest
	if err := json.Unmarshal(request.Payload, &manifest); err != nil || manifest.Validate() != nil {
		return Result{}, protocol.ErrInvalidRequest
	}
	fail := func(detail string) (Result, error) {
		return Result{Version: manager.actualVersion(manifest.Version), Outcome: "failed", DetailCode: detail}, nil
	}
	now := time.Now
	if manager.Now != nil {
		now = manager.Now
	}
	// A repeated delivery of the same request after apply/restart is answered
	// from the durable record without re-verifying the artifact or re-applying.
	if record, readErr := manager.Store.Read(); readErr == nil && record.RequestID == request.RequestID {
		if record.Version != manifest.Version || record.Artifact != manifest.Artifact ||
			(record.SHA256 != "" && record.SHA256 != manifest.SHA256) {
			return fail("update_mismatch")
		}
		switch record.State {
		case StateAwaitingRestart:
			return pendingResult(record.Version), nil
		case StateSucceeded, StateFailed, StateRolledBack:
			return resultForRecord(record, manager.actualVersion(record.Version)), nil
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
		if errors.Is(err, ErrVersionBelowFloor) {
			return fail("version_below_floor")
		}
		return fail("signature_invalid")
	}
	if manager.InstalledVersion != "" {
		if manifest.Version == manager.InstalledVersion {
			digest, err := manager.runningSHA256()
			if err != nil || digest != manifest.SHA256 {
				return fail("binary_mismatch")
			}
			return Result{Version: manager.InstalledVersion, Outcome: "succeeded", DetailCode: "already_installed"}, nil
		}
		if !IsUpgrade(manager.InstalledVersion, manifest.Version) {
			return fail("downgrade_refused")
		}
		if !SatisfiesMinimum(manager.InstalledVersion, manifest.MinVersion) {
			return fail("min_version_not_met")
		}
	}
	record, accepted, err := manager.Store.Accept(request.RequestID, manifest, now().UTC())
	if err != nil {
		if errors.Is(err, ErrUpdateInProgress) {
			return fail("update_in_progress")
		}
		return Result{}, err
	}
	if !accepted && isTerminal(record.State) {
		return resultForRecord(record, manager.actualVersion(record.Version)), nil
	}
	if record.State == StateAccepted {
		if err := manager.Store.Advance(request.RequestID, StateDownloading, "", now().UTC()); err != nil {
			return Result{}, err
		}
		record.State = StateDownloading
	}
	if record.State == StateDownloading {
		if manager.Downloader.Client == nil {
			if err := manager.Store.Advance(request.RequestID, StateFailed, "download_unavailable", now().UTC()); err != nil {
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
		if err := manager.Downloader.Stage(ctx, request.RequestID, manifest, stagedPath); err != nil {
			detail := "download_failed"
			if errors.Is(err, ErrChecksumMismatch) {
				detail = "checksum_mismatch"
			}
			if advanceErr := manager.Store.Advance(request.RequestID, StateFailed, detail, now().UTC()); advanceErr != nil {
				return Result{}, fmt.Errorf("update state: %w", advanceErr)
			}
			return fail(detail)
		}
		if err := manager.Store.Advance(request.RequestID, StateInstalling, "", now().UTC()); err != nil {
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
			if err := manager.Store.Advance(request.RequestID, StateFailed, "apply_unavailable", now().UTC()); err != nil {
				return Result{}, fmt.Errorf("update state: %w", err)
			}
			return fail("apply_unavailable")
		}
		suffix := ""
		if runtime.GOOS == "windows" {
			suffix = ".exe"
		}
		stagedPath := filepath.Join(filepath.Dir(manager.Store.Path()), "update-staged"+suffix)
		if err := manager.Apply(ctx, request.RequestID, manifest, stagedPath); err != nil {
			if errors.Is(err, ErrRestartRequired) {
				// The platform helper was started and the service must exit so
				// the locked executable can be replaced. Persist awaiting_restart
				// before exiting; startup reconciliation confirms the result.
				if setErr := manager.Store.SetAwaitingRestart(request.RequestID, now().UTC()); setErr != nil {
					if !errors.Is(setErr, ErrInvalidTransition) && !atomicfile.Committed(setErr) {
						return Result{}, setErr
					}
					record, readErr := manager.Store.Read()
					if readErr != nil || record.RequestID != request.RequestID {
						return Result{}, setErr
					}
					if atomicfile.Committed(setErr) && !isTerminal(record.State) {
						return pendingResult(manifest.Version), errors.Join(ErrRestartRequired, setErr)
					}
				}
				return pendingResult(manifest.Version), ErrRestartRequired
			}
			if errors.Is(err, ErrRolledBack) {
				if advanceErr := manager.Store.Advance(request.RequestID, StateRolledBack, "rollback_completed", now().UTC()); advanceErr != nil {
					return Result{}, fmt.Errorf("update state: %w", advanceErr)
				}
				return Result{Version: manager.actualVersion(manifest.Version), Outcome: "rolled_back", DetailCode: "rollback_completed"}, nil
			}
			if errors.Is(err, ErrRollbackFailed) {
				if advanceErr := manager.Store.Advance(request.RequestID, StateFailed, "rollback_failed", now().UTC()); advanceErr != nil {
					return Result{}, fmt.Errorf("update state: %w", advanceErr)
				}
				return fail("rollback_failed")
			}
			if advanceErr := manager.Store.Advance(request.RequestID, StateFailed, "apply_failed", now().UTC()); advanceErr != nil {
				return Result{}, fmt.Errorf("update state: %w", advanceErr)
			}
			return fail("apply_failed")
		}
		if err := manager.Store.SetAwaitingRestart(request.RequestID, now().UTC()); err != nil {
			if errors.Is(err, ErrInvalidTransition) {
				// An asynchronous privileged helper may already have advanced
				// the same request to awaiting_restart or a terminal state.
				if record, readErr := manager.Store.Read(); readErr == nil && record.RequestID == request.RequestID {
					switch record.State {
					case StateAwaitingRestart, StateInstalling:
						return pendingResult(manifest.Version), nil
					case StateSucceeded, StateFailed, StateRolledBack:
						return resultForRecord(record, manager.actualVersion(record.Version)), nil
					}
				}
			}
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
	if runtime.GOOS == "linux" {
		executable = "/proc/self/exe"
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

func (manager Manager) actualVersion(fallback string) string {
	if manager.InstalledVersion != "" {
		return manager.InstalledVersion
	}
	return fallback
}

func resultForRecord(record Record, actualVersion string) Result {
	switch record.State {
	case StateRolledBack:
		return Result{Version: actualVersion, Outcome: "rolled_back", DetailCode: record.DetailCode}
	case StateSucceeded:
		return Result{Version: actualVersion, Outcome: "succeeded", DetailCode: record.DetailCode}
	case StateAwaitingRestart:
		return pendingResult(record.Version)
	default:
		detail := record.DetailCode
		if detail == "" {
			detail = "update_failed"
		}
		return Result{Version: actualVersion, Outcome: "failed", DetailCode: detail}
	}
}

// ReadHandoff strictly reads a fixed apply-update request file.
func ReadHandoff(path string) (Handoff, error) {
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() || info.Size() < 1 || info.Size() > 16*1024 {
		return Handoff{}, ErrInvalidRequest
	}
	file, err := os.Open(path)
	if err != nil {
		return Handoff{}, ErrInvalidRequest
	}
	defer file.Close()
	opened, err := file.Stat()
	if err != nil || !opened.Mode().IsRegular() || !os.SameFile(info, opened) || opened.Size() > 16*1024 {
		return Handoff{}, ErrInvalidRequest
	}
	contents, err := io.ReadAll(io.LimitReader(file, 16*1024+1))
	if err != nil || len(contents) > 16*1024 {
		return Handoff{}, ErrInvalidRequest
	}
	var handoff Handoff
	decoder := json.NewDecoder(bytes.NewReader(contents))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&handoff); err != nil {
		return Handoff{}, ErrInvalidRequest
	}
	var trailing any
	if err := decoder.Decode(&trailing); !errors.Is(err, io.EOF) {
		return Handoff{}, ErrInvalidRequest
	}
	if err := handoff.Validate(); err != nil {
		return Handoff{}, err
	}
	return handoff, nil
}

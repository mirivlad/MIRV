package update

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/mirivlad/MIRV/agent/internal/health"
	"github.com/mirivlad/MIRV/agent/internal/protocol"
)

var (
	ErrIdentityMismatch = errors.New("update identity mismatch")

	// Test hooks for privileged platform operations.
	applyPlatformHook       = platformApply
	runCandidateVersionHook = func(path string) ([]byte, error) {
		return exec.Command(path, "version").Output()
	}
	runInstalledVersionHook = func(path string) ([]byte, error) {
		return exec.Command(path, "version").Output()
	}
)

// ApplyHandoff revalidates the fixed handoff request and staged artifact in
// the privileged helper, replaces the installed executable atomically with a
// `.previous` backup, restarts the service and confirms the target health.
// On failure the previous executable is restored and the persisted update
// state is marked failed or rolled_back.
func ApplyHandoff(requestPath, installedPath string, parentPID int, verifier Verifier) (Handoff, error) {
	handoff, err := ReadHandoff(requestPath)
	if err != nil {
		return Handoff{}, err
	}
	store := storeForRequest(requestPath)
	queuePath := queueForRequest(requestPath)
	fail := func(code string, cause error) (Handoff, error) {
		if stateErr := markHelperTerminal(store, queuePath, handoff.RequestID, StateFailed, code); stateErr != nil {
			cause = errors.Join(cause, stateErr)
		}
		return handoff, cause
	}
	manifest := handoff.Manifest
	record, stateErr := store.Read()
	if stateErr != nil || record.RequestID != handoff.RequestID || record.Version != manifest.Version ||
		record.Artifact != manifest.Artifact || record.SHA256 != manifest.SHA256 {
		return fail("update_state_mismatch", ErrIdentityMismatch)
	}
	if record.State != StateInstalling && record.State != StateAwaitingRestart {
		return fail("update_state_invalid", ErrInvalidTransition)
	}
	if manifest.OS != runtime.GOOS || manifest.Arch != runtime.GOARCH {
		return fail("platform_mismatch", ErrIdentityMismatch)
	}
	if verifier == nil {
		return fail("signature_verification_unavailable", ErrVerificationUnavailable)
	}
	if err := verifier.Verify(manifest); err != nil {
		code := "signature_invalid"
		if errors.Is(err, ErrVerificationUnavailable) {
			code = "signature_verification_unavailable"
		} else if errors.Is(err, ErrVersionBelowFloor) {
			code = "version_below_floor"
		}
		return fail(code, err)
	}
	installedOutput, err := runInstalledVersionHook(installedPath)
	if err != nil {
		return fail("installed_version_unavailable", err)
	}
	installedVersion, err := parseInstalledIdentity(installedOutput, manifest.Artifact, manifest.OS, manifest.Arch)
	if err != nil {
		return fail("installed_identity_invalid", err)
	}
	if !IsUpgrade(installedVersion, manifest.Version) {
		return fail("downgrade_refused", ErrIdentityMismatch)
	}
	if !SatisfiesMinimum(installedVersion, manifest.MinVersion) {
		return fail("min_version_not_met", ErrIdentityMismatch)
	}
	suffix := ""
	if runtime.GOOS == "windows" {
		suffix = ".exe"
	}
	stagedPath := filepath.Join(filepath.Dir(requestPath), "update-staged"+suffix)
	candidatePath, err := protectCandidate(stagedPath, installedPath)
	if err != nil {
		return fail("staged_file_invalid", err)
	}
	defer os.Remove(candidatePath)
	if err := verifyFile(candidatePath, manifest); err != nil {
		return fail(applyErrorCode(err), err)
	}
	output, err := runCandidateVersionHook(candidatePath)
	if err != nil || validateIdentity(output, manifest.Version, manifest.Artifact, manifest.OS, manifest.Arch) != nil {
		if err == nil {
			err = ErrIdentityMismatch
		}
		return fail("identity_mismatch", err)
	}
	healthPath := health.New(queuePath).Path()
	beforeRestart := func() error {
		return markHelperAwaitingRestart(store, queuePath, handoff.RequestID)
	}
	if err := applyPlatformHook(candidatePath, installedPath, parentPID, manifest.Version, healthPath, beforeRestart); err != nil {
		if errors.Is(err, ErrRolledBack) {
			if stateErr := markHelperTerminal(store, queuePath, handoff.RequestID, StateRolledBack, "rollback_completed"); stateErr != nil {
				err = errors.Join(err, stateErr)
			}
			return handoff, err
		}
		return fail("apply_failed", err)
	}
	return handoff, nil
}

func storeForRequest(requestPath string) Store {
	return NewStore(queueForRequest(requestPath))
}

func queueForRequest(requestPath string) string {
	return filepath.Join(filepath.Dir(requestPath), "queue.json")
}

func markHelperTerminal(store Store, queuePath, requestID, state, code string) error {
	record, err := store.Read()
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	if record.RequestID != requestID || isTerminal(record.State) {
		return nil
	}
	if err := store.Advance(requestID, state, code, time.Now()); err != nil {
		return err
	}
	return platformPreserveStateOwner(queuePath, store.Path())
}

func markHelperAwaitingRestart(store Store, queuePath, requestID string) error {
	record, err := store.Read()
	if err != nil {
		return err
	}
	if record.RequestID != requestID {
		return ErrInvalidRequest
	}
	switch record.State {
	case StateAwaitingRestart, StateSucceeded:
		return nil
	case StateInstalling:
		if err := store.SetAwaitingRestart(requestID, time.Now()); err != nil {
			return err
		}
		return platformPreserveStateOwner(queuePath, store.Path())
	default:
		return ErrInvalidTransition
	}
}

func protectCandidate(stagedPath, installedPath string) (string, error) {
	info, err := os.Lstat(stagedPath)
	if err != nil {
		return "", err
	}
	if err := platformValidateStaged(info); err != nil {
		return "", errors.New("staged update is not a private regular file")
	}
	input, err := os.Open(stagedPath)
	if err != nil {
		return "", err
	}
	defer input.Close()
	opened, err := input.Stat()
	if err != nil || !os.SameFile(info, opened) {
		return "", errors.New("staged update changed during validation")
	}
	candidatePath := installedPath + ".candidate"
	if err := os.Remove(candidatePath); err != nil && !os.IsNotExist(err) {
		return "", err
	}
	output, err := os.OpenFile(candidatePath, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0700)
	if err != nil {
		return "", err
	}
	failed := true
	defer func() {
		_ = output.Close()
		if failed {
			_ = os.Remove(candidatePath)
		}
	}()
	if _, err := io.Copy(output, io.LimitReader(input, 128*1024*1024+1)); err != nil {
		return "", err
	}
	if err := output.Sync(); err != nil {
		return "", err
	}
	if err := output.Close(); err != nil {
		return "", err
	}
	failed = false
	return candidatePath, nil
}

func applyErrorCode(err error) string {
	if errors.Is(err, ErrChecksumMismatch) {
		return "checksum_mismatch"
	}
	return "staged_file_invalid"
}

func verifyFile(path string, manifest protocol.UpdateManifest) error {
	file, err := os.Open(path)
	if err != nil {
		return err
	}
	defer file.Close()
	hash := sha256.New()
	written, err := io.Copy(hash, io.LimitReader(file, manifest.Size+1))
	if err != nil {
		return err
	}
	if written != manifest.Size || hex.EncodeToString(hash.Sum(nil)) != manifest.SHA256 {
		return ErrChecksumMismatch
	}
	return nil
}

func validateIdentity(output []byte, version, artifact, osName, archName string) error {
	fields := strings.Fields(string(output))
	platform := osName + "/" + archName
	if len(fields) != 5 || fields[0] != version || fields[3] != platform || fields[4] != artifact {
		return ErrIdentityMismatch
	}
	return nil
}

func parseInstalledIdentity(output []byte, artifact, osName, archName string) (string, error) {
	fields := strings.Fields(string(output))
	platform := osName + "/" + archName
	if len(fields) != 5 || fields[3] != platform || fields[4] != artifact {
		return "", ErrIdentityMismatch
	}
	if _, _, ok := parseVersion(fields[0]); !ok {
		return "", ErrIdentityMismatch
	}
	return fields[0], nil
}

func waitForTargetHealth(path, targetVersion string, timeout time.Duration) error {
	deadline := time.NewTimer(timeout)
	defer deadline.Stop()
	ticker := time.NewTicker(10 * time.Millisecond)
	defer ticker.Stop()
	for {
		status, err := (health.StoreForPath(path)).Read()
		if err == nil && status.AgentVersion == targetVersion && status.State != "collection_error" && status.State != "authentication_error" {
			return nil
		}
		select {
		case <-deadline.C:
			return errors.New("target agent health timeout")
		case <-ticker.C:
		}
	}
}

func replaceExecutable(staged, installed string, beforeReplace, beforeRestart, restart, confirm, beforeRestore func() error) error {
	backup := installed + ".previous"
	if err := os.Remove(backup); err != nil && !os.IsNotExist(err) {
		return err
	}
	if beforeReplace != nil {
		if err := beforeReplace(); err != nil {
			return fmt.Errorf("stop installed agent: %w", err)
		}
	}
	if err := os.Rename(installed, backup); err != nil {
		if restartErr := restart(); restartErr != nil {
			return errors.Join(err, fmt.Errorf("restart installed agent: %w", restartErr))
		}
		return err
	}
	restore := func(cause error) error {
		restoreErr := error(nil)
		if beforeRestore != nil {
			if err := beforeRestore(); err != nil {
				restoreErr = errors.Join(restoreErr, fmt.Errorf("stop target agent: %w", err))
			}
		}
		_ = os.Remove(installed)
		if err := os.Rename(backup, installed); err != nil {
			return errors.Join(cause, restoreErr, fmt.Errorf("restore previous agent: %w", err))
		}
		// The previous executable is restored; any failure here is still a
		// completed rollback of the installed files.
		if err := restart(); err != nil {
			restoreErr = errors.Join(restoreErr, fmt.Errorf("restart previous agent: %w", err))
		}
		return errors.Join(fmt.Errorf("%w: %v", ErrRolledBack, cause), restoreErr)
	}
	if err := os.Rename(staged, installed); err != nil {
		return restore(err)
	}
	if err := os.Chmod(installed, 0755); err != nil {
		return restore(err)
	}
	if beforeRestart != nil {
		if err := beforeRestart(); err != nil {
			return restore(err)
		}
	}
	if err := restart(); err != nil {
		return restore(err)
	}
	if confirm != nil {
		if err := confirm(); err != nil {
			return restore(err)
		}
	}
	return nil
}

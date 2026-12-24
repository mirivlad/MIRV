package update

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/mirivlad/MIRV/agent/internal/protocol"
)

type applyFixture struct {
	t            *testing.T
	directory    string
	queuePath    string
	requestPath  string
	installed    string
	staged       string
	store        Store
	key          ed25519.PrivateKey
	verifier     *Ed25519Verifier
	manifest     protocol.UpdateManifest
	oldBinary    []byte
	newBinary    []byte
	installedVer string
	candidateVer string
	installedErr error
	candidateErr error
	now          time.Time
}

func sha256Hex(data []byte) string {
	digest := sha256.Sum256(data)
	return hex.EncodeToString(digest[:])
}

func versionLine(version, artifact string) string {
	return fmt.Sprintf("%s abc123 2026-01-01T00:00:00Z %s/%s %s\n", version, runtime.GOOS, runtime.GOARCH, artifact)
}

func newApplyFixture(t *testing.T) *applyFixture {
	t.Helper()
	directory := t.TempDir()
	artifact := runtime.GOOS + "-" + runtime.GOARCH
	key := testPrivateKey(7)
	public := key.Public().(ed25519.PublicKey)
	verifier, err := NewEd25519Verifier(
		Keyring{Keys: []VerificationKey{{ID: "key-test", PublicKey: public}}},
		Policy{MinimumVersion: "0.5.0", Now: func() time.Time { return time.Unix(1000, 0).UTC() }},
	)
	if err != nil {
		t.Fatal(err)
	}
	oldBinary := []byte("old-installed-binary")
	newBinary := []byte("new-candidate-binary")
	manifest := protocol.UpdateManifest{
		Version: "0.6.0", Artifact: artifact, OS: runtime.GOOS, Arch: runtime.GOARCH,
		SHA256: sha256Hex(newBinary), Size: int64(len(newBinary)),
		MinVersion: "0.5.0", KeyID: "key-test",
	}
	manifest = signedManifest(t, key, manifest)
	queuePath := filepath.Join(directory, "queue.json")
	if err := os.WriteFile(queuePath, []byte("{}"), 0600); err != nil {
		t.Fatal(err)
	}
	requestPath := filepath.Join(directory, "update-request.json")
	installed := filepath.Join(directory, "installed-agent")
	if runtime.GOOS == "windows" {
		installed += ".exe"
	}
	if err := os.WriteFile(installed, oldBinary, 0755); err != nil {
		t.Fatal(err)
	}
	staged := filepath.Join(directory, "update-staged")
	if runtime.GOOS == "windows" {
		staged += ".exe"
	}
	if err := os.WriteFile(staged, newBinary, 0700); err != nil {
		t.Fatal(err)
	}
	fixture := &applyFixture{
		t: t, directory: directory, queuePath: queuePath, requestPath: requestPath,
		installed: installed, staged: staged, store: NewStore(queuePath),
		key: key, verifier: verifier, manifest: manifest,
		oldBinary: oldBinary, newBinary: newBinary,
		installedVer: "0.5.0", candidateVer: "0.6.0", now: time.Unix(1000, 0).UTC(),
	}
	if err := os.WriteFile(fixture.installed, oldBinary, 0755); err != nil {
		t.Fatal(err)
	}
	fixture.prepareState(StateInstalling)
	return fixture
}

func (fixture *applyFixture) prepareState(state string) {
	fixture.t.Helper()
	store := NewStore(fixture.queuePath)
	if _, _, err := store.Accept(testRequestID, fixture.manifest, fixture.now); err != nil {
		fixture.t.Fatal(err)
	}
	if state == StateAccepted {
		return
	}
	if err := store.Advance(testRequestID, StateDownloading, "", fixture.now); err != nil {
		fixture.t.Fatal(err)
	}
	if state == StateDownloading {
		return
	}
	if err := store.Advance(testRequestID, StateInstalling, "", fixture.now); err != nil {
		fixture.t.Fatal(err)
	}
	if state == StateInstalling {
		return
	}
	if state == StateAwaitingRestart {
		if err := store.SetAwaitingRestart(testRequestID, fixture.now); err != nil {
			fixture.t.Fatal(err)
		}
		return
	}
	fixture.t.Fatalf("unsupported fixture state %q", state)
}

func (fixture *applyFixture) installHooks() {
	fixture.t.Helper()
	originalInstalled := runInstalledVersionHook
	originalCandidate := runCandidateVersionHook
	originalPlatform := applyPlatformHook
	fixture.t.Cleanup(func() {
		runInstalledVersionHook = originalInstalled
		runCandidateVersionHook = originalCandidate
		applyPlatformHook = originalPlatform
	})
	runInstalledVersionHook = func(path string) ([]byte, error) {
		if path != fixture.installed {
			return nil, fmt.Errorf("unexpected installed path %s", path)
		}
		if fixture.installedErr != nil {
			return nil, fixture.installedErr
		}
		return []byte(versionLine(fixture.installedVer, fixture.manifest.Artifact)), nil
	}
	runCandidateVersionHook = func(path string) ([]byte, error) {
		if fixture.candidateErr != nil {
			return nil, fixture.candidateErr
		}
		return []byte(versionLine(fixture.candidateVer, fixture.manifest.Artifact)), nil
	}
}

func (fixture *applyFixture) writeHandoff(manifest protocol.UpdateManifest) {
	fixture.t.Helper()
	if err := WriteHandoff(fixture.requestPath, Handoff{RequestID: testRequestID, Manifest: manifest}); err != nil {
		fixture.t.Fatal(err)
	}
}

func (fixture *applyFixture) state() Record {
	fixture.t.Helper()
	record, err := fixture.store.Read()
	if err != nil {
		fixture.t.Fatal(err)
	}
	return record
}

func (fixture *applyFixture) file(path string) string {
	fixture.t.Helper()
	contents, err := os.ReadFile(path)
	if err != nil {
		fixture.t.Fatal(err)
	}
	return string(contents)
}

func (fixture *applyFixture) expectFailureState(wantState, wantDetail string, installedOld bool) {
	fixture.t.Helper()
	record := fixture.state()
	if record.State != wantState || record.DetailCode != wantDetail {
		fixture.t.Fatalf("state = %+v, want state=%q detail=%q", record, wantState, wantDetail)
	}
	if installedOld && fixture.file(fixture.installed) != string(fixture.oldBinary) {
		fixture.t.Fatal("installed binary was modified on rejected update")
	}
}

func TestApplyHandoffInstallsCandidateAndKeepsPreviousBackup(t *testing.T) {
	fixture := newApplyFixture(t)
	fixture.installHooks()
	fixture.writeHandoff(fixture.manifest)
	var beforeRestartState Record
	applyPlatformHook = func(staged, installed string, _ int, _ string, _ string, beforeRestart func() error) error {
		if err := beforeRestart(); err != nil {
			return err
		}
		beforeRestartState = fixture.state()
		return replaceExecutable(staged, installed, nil, nil, func() error { return nil }, func() error { return nil }, nil)
	}
	if _, err := ApplyHandoff(fixture.requestPath, fixture.installed, 0, fixture.verifier); err != nil {
		t.Fatal(err)
	}
	if beforeRestartState.State != StateAwaitingRestart {
		t.Fatalf("before restart state = %+v, want awaiting_restart", beforeRestartState)
	}
	record := fixture.state()
	if record.State != StateAwaitingRestart || record.DetailCode != "" {
		t.Fatalf("post-apply state = %+v, want awaiting_restart", record)
	}
	if fixture.file(fixture.installed) != string(fixture.newBinary) {
		t.Fatal("new candidate not installed")
	}
	if fixture.file(fixture.installed+".previous") != string(fixture.oldBinary) {
		t.Fatal("previous binary backup missing or wrong")
	}
}

func TestApplyHandoffRejectsBadSignatureWithoutTouchingInstall(t *testing.T) {
	fixture := newApplyFixture(t)
	fixture.installHooks()
	bad := fixture.manifest
	bad.Signature = strings.Repeat("A", 88)
	fixture.writeHandoff(bad)
	applyPlatformHook = func(string, string, int, string, string, func() error) error {
		t.Fatal("platform apply called for bad signature")
		return nil
	}
	if _, err := ApplyHandoff(fixture.requestPath, fixture.installed, 0, fixture.verifier); !errors.Is(err, ErrSignatureInvalid) {
		t.Fatalf("bad signature error = %v", err)
	}
	fixture.expectFailureState(StateFailed, "signature_invalid", true)
	if _, err := os.Stat(fixture.installed + ".previous"); !os.IsNotExist(err) {
		t.Fatal("backup created for rejected update")
	}
}

func TestApplyHandoffRejectsChecksumSizeAndStagedFileFailuresWithoutTouchingInstall(t *testing.T) {
	t.Run("checksum mismatch", func(t *testing.T) {
		fixture := newApplyFixture(t)
		fixture.installHooks()
		fixture.writeHandoff(fixture.manifest)
		if err := os.WriteFile(fixture.staged, []byte("tampered-candidate"), 0700); err != nil {
			t.Fatal(err)
		}
		applyPlatformHook = func(string, string, int, string, string, func() error) error {
			t.Fatal("platform apply called for checksum mismatch")
			return nil
		}
		if _, err := ApplyHandoff(fixture.requestPath, fixture.installed, 0, fixture.verifier); !errors.Is(err, ErrChecksumMismatch) {
			t.Fatalf("checksum error = %v", err)
		}
		fixture.expectFailureState(StateFailed, "checksum_mismatch", true)
	})
	t.Run("unsafe staged permissions", func(t *testing.T) {
		fixture := newApplyFixture(t)
		fixture.installHooks()
		fixture.writeHandoff(fixture.manifest)
		if err := os.Chmod(fixture.staged, 0666); err != nil {
			t.Fatal(err)
		}
		if runtime.GOOS == "windows" {
			return
		}
		if _, err := ApplyHandoff(fixture.requestPath, fixture.installed, 0, fixture.verifier); err == nil {
			t.Fatal("unsafe staged permissions accepted")
		}
		fixture.expectFailureState(StateFailed, "staged_file_invalid", true)
	})
	t.Run("oversized staged file", func(t *testing.T) {
		fixture := newApplyFixture(t)
		fixture.installHooks()
		fixture.writeHandoff(fixture.manifest)
		oversized := append(append([]byte{}, fixture.newBinary...), 'x')
		if err := os.WriteFile(fixture.staged, oversized, 0700); err != nil {
			t.Fatal(err)
		}
		if _, err := ApplyHandoff(fixture.requestPath, fixture.installed, 0, fixture.verifier); !errors.Is(err, ErrChecksumMismatch) {
			t.Fatalf("oversized staged error = %v", err)
		}
		fixture.expectFailureState(StateFailed, "checksum_mismatch", true)
	})
}

func TestApplyHandoffRejectsVersionErrorsAndIdentityMismatch(t *testing.T) {
	t.Run("downgrade", func(t *testing.T) {
		fixture := newApplyFixture(t)
		fixture.installHooks()
		fixture.installedVer = "0.7.0"
		fixture.writeHandoff(fixture.manifest)
		if _, err := ApplyHandoff(fixture.requestPath, fixture.installed, 0, fixture.verifier); !errors.Is(err, ErrIdentityMismatch) {
			t.Fatalf("downgrade error = %v", err)
		}
		fixture.expectFailureState(StateFailed, "downgrade_refused", true)
	})
	t.Run("min version not met", func(t *testing.T) {
		fixture := newApplyFixture(t)
		fixture.installHooks()
		fixture.installedVer = "0.4.9"
		fixture.writeHandoff(fixture.manifest)
		if _, err := ApplyHandoff(fixture.requestPath, fixture.installed, 0, fixture.verifier); !errors.Is(err, ErrIdentityMismatch) {
			t.Fatalf("min version error = %v", err)
		}
		fixture.expectFailureState(StateFailed, "min_version_not_met", true)
	})
	t.Run("below security floor", func(t *testing.T) {
		fixture := newApplyFixture(t)
		fixture.installHooks()
		manifest := fixture.manifest
		manifest.Version = "0.4.5"
		manifest.MinVersion = "0.4.0"
		manifest = signedManifest(t, fixture.key, manifest)
		fixture.manifest = manifest
		// Recreate state for the modified manifest on a fresh fixture state.
		_ = os.Remove(fixture.store.Path())
		fixture.prepareState(StateInstalling)
		fixture.writeHandoff(manifest)
		if _, err := ApplyHandoff(fixture.requestPath, fixture.installed, 0, fixture.verifier); !errors.Is(err, ErrVersionBelowFloor) {
			t.Fatalf("floor error = %v", err)
		}
		fixture.expectFailureState(StateFailed, "version_below_floor", true)
	})
	t.Run("candidate identity mismatch", func(t *testing.T) {
		fixture := newApplyFixture(t)
		fixture.installHooks()
		fixture.candidateVer = "0.5.9"
		fixture.writeHandoff(fixture.manifest)
		if _, err := ApplyHandoff(fixture.requestPath, fixture.installed, 0, fixture.verifier); !errors.Is(err, ErrIdentityMismatch) {
			t.Fatalf("identity mismatch error = %v", err)
		}
		fixture.expectFailureState(StateFailed, "identity_mismatch", true)
	})
	t.Run("installed version unavailable", func(t *testing.T) {
		fixture := newApplyFixture(t)
		fixture.installHooks()
		fixture.installedErr = errors.New("exec failed")
		fixture.writeHandoff(fixture.manifest)
		if _, err := ApplyHandoff(fixture.requestPath, fixture.installed, 0, fixture.verifier); err == nil {
			t.Fatal("unavailable installed version accepted")
		}
		fixture.expectFailureState(StateFailed, "installed_version_unavailable", true)
	})
}

func TestApplyHandoffRejectsInvalidStateAndVerifier(t *testing.T) {
	t.Run("missing verifier", func(t *testing.T) {
		fixture := newApplyFixture(t)
		fixture.installHooks()
		fixture.writeHandoff(fixture.manifest)
		if _, err := ApplyHandoff(fixture.requestPath, fixture.installed, 0, nil); !errors.Is(err, ErrVerificationUnavailable) {
			t.Fatalf("missing verifier error = %v", err)
		}
		fixture.expectFailureState(StateFailed, "signature_verification_unavailable", true)
	})
	t.Run("state mismatch", func(t *testing.T) {
		fixture := newApplyFixture(t)
		fixture.installHooks()
		manifest := fixture.manifest
		manifest.Version = "0.6.1"
		manifest = signedManifest(t, fixture.key, manifest)
		fixture.writeHandoff(manifest)
		if _, err := ApplyHandoff(fixture.requestPath, fixture.installed, 0, fixture.verifier); !errors.Is(err, ErrIdentityMismatch) {
			t.Fatalf("state mismatch error = %v", err)
		}
		fixture.expectFailureState(StateFailed, "update_state_mismatch", true)
	})
	t.Run("state not installing", func(t *testing.T) {
		fixture := newApplyFixture(t)
		fixture.installHooks()
		if err := os.Remove(fixture.store.Path()); err != nil {
			t.Fatal(err)
		}
		store := NewStore(fixture.queuePath)
		if _, _, err := store.Accept(testRequestID, fixture.manifest, fixture.now); err != nil {
			t.Fatal(err)
		}
		fixture.writeHandoff(fixture.manifest)
		if _, err := ApplyHandoff(fixture.requestPath, fixture.installed, 0, fixture.verifier); !errors.Is(err, ErrInvalidTransition) {
			t.Fatalf("invalid state error = %v", err)
		}
		fixture.expectFailureState(StateFailed, "update_state_invalid", true)
	})
	t.Run("platform mismatch", func(t *testing.T) {
		fixture := newApplyFixture(t)
		fixture.installHooks()
		// The signed manifest with another OS cannot be represented with the
		// current host identity; verify rejection before any file change.
		manifest := fixture.manifest
		if manifest.OS == "windows" {
			manifest.OS = "linux"
		} else {
			manifest.OS = "windows"
		}
		manifest = signedManifest(t, fixture.key, manifest)
		fixture.manifest = manifest
		if err := os.Remove(fixture.store.Path()); err != nil {
			t.Fatal(err)
		}
		fixture.prepareState(StateInstalling)
		fixture.writeHandoff(manifest)
		if _, err := ApplyHandoff(fixture.requestPath, fixture.installed, 0, fixture.verifier); !errors.Is(err, ErrIdentityMismatch) {
			t.Fatalf("platform mismatch error = %v", err)
		}
		fixture.expectFailureState(StateFailed, "platform_mismatch", true)
	})
}

func TestApplyHandoffRollsBackOnRestartOrConfirmationFailure(t *testing.T) {
	cases := []struct {
		name   string
		hook   func(fixture *applyFixture) func(string, string, int, string, string, func() error) error
		detail string
	}{
		{
			name: "restart failure",
			hook: func(fixture *applyFixture) func(string, string, int, string, string, func() error) error {
				return func(staged, installed string, _ int, _ string, _ string, beforeRestart func() error) error {
					restartAttempts := 0
					return replaceExecutable(staged, installed, nil, beforeRestart, func() error {
						restartAttempts++
						if restartAttempts == 1 {
							return errors.New("new version failed to start")
						}
						return nil
					}, func() error { return nil }, nil)
				}
			},
		},
		{
			name: "health/version confirmation failure",
			hook: func(fixture *applyFixture) func(string, string, int, string, string, func() error) error {
				return func(staged, installed string, _ int, _ string, _ string, beforeRestart func() error) error {
					return replaceExecutable(staged, installed, nil, beforeRestart, func() error { return nil }, func() error {
						return errors.New("target health timeout")
					}, nil)
				}
			},
		},
		{
			name: "install failure after replacement",
			hook: func(fixture *applyFixture) func(string, string, int, string, string, func() error) error {
				return func(staged, installed string, _ int, _ string, _ string, beforeRestart func() error) error {
					return replaceExecutable(staged, installed, nil, beforeRestart, func() error { return nil }, func() error {
						return errors.New("chmod failed")
					}, nil)
				}
			},
		},
	}
	for _, test := range cases {
		t.Run(test.name, func(t *testing.T) {
			fixture := newApplyFixture(t)
			fixture.installHooks()
			fixture.writeHandoff(fixture.manifest)
			applyPlatformHook = test.hook(fixture)
			_, err := ApplyHandoff(fixture.requestPath, fixture.installed, 0, fixture.verifier)
			if !errors.Is(err, ErrRolledBack) {
				t.Fatalf("rollback error = %v, want ErrRolledBack", err)
			}
			record := fixture.state()
			if record.State != StateRolledBack || record.DetailCode != "rollback_completed" {
				t.Fatalf("rollback state = %+v", record)
			}
			if fixture.file(fixture.installed) != string(fixture.oldBinary) {
				t.Fatal("previous binary was not restored after rollback")
			}
		})
	}
}

func TestApplyHandoffMarksGenericApplyFailureAsFailed(t *testing.T) {
	fixture := newApplyFixture(t)
	fixture.installHooks()
	fixture.writeHandoff(fixture.manifest)
	applyPlatformHook = func(string, string, int, string, string, func() error) error {
		return errors.New("service stop failed")
	}
	if _, err := ApplyHandoff(fixture.requestPath, fixture.installed, 0, fixture.verifier); err == nil || errors.Is(err, ErrRolledBack) {
		t.Fatalf("apply failure error = %v", err)
	}
	fixture.expectFailureState(StateFailed, "apply_failed", true)
}

func TestReplaceExecutableKeepsBackupAndRestoresOnFailure(t *testing.T) {
	directory := t.TempDir()
	installed := filepath.Join(directory, "agent")
	staged := filepath.Join(directory, "staged")
	if err := os.WriteFile(installed, []byte("old"), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(staged, []byte("new"), 0700); err != nil {
		t.Fatal(err)
	}
	stopped := false
	if err := replaceExecutable(staged, installed, func() error {
		stopped = true
		return nil
	}, func() error { return nil }, func() error { return nil }, func() error { return nil }, nil); err != nil {
		t.Fatal(err)
	}
	if !stopped || fixtureFile(t, installed) != "new" || fixtureFile(t, installed+".previous") != "old" {
		t.Fatalf("replace result stopped=%v installed=%q previous=%q", stopped, fixtureFile(t, installed), fixtureFile(t, installed+".previous"))
	}
	// A failure before replacement must leave the installed binary untouched.
	directory2 := t.TempDir()
	installed2 := filepath.Join(directory2, "agent")
	staged2 := filepath.Join(directory2, "staged")
	if err := os.WriteFile(installed2, []byte("old"), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(staged2, []byte("new"), 0700); err != nil {
		t.Fatal(err)
	}
	if err := replaceExecutable(staged2, installed2, func() error { return errors.New("stop failed") }, nil, func() error { return nil }, nil, nil); err == nil {
		t.Fatal("stop failure ignored")
	}
	if fixtureFile(t, installed2) != "old" {
		t.Fatal("installed binary changed after stop failure")
	}
	// A restart failure restores the previous binary and returns ErrRolledBack.
	directory3 := t.TempDir()
	installed3 := filepath.Join(directory3, "agent")
	staged3 := filepath.Join(directory3, "staged")
	if err := os.WriteFile(installed3, []byte("old"), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(staged3, []byte("new"), 0700); err != nil {
		t.Fatal(err)
	}
	attempt := 0
	err := replaceExecutable(staged3, installed3, nil, nil, func() error {
		attempt++
		if attempt == 1 {
			return errors.New("new start failed")
		}
		return nil
	}, nil, nil)
	if !errors.Is(err, ErrRolledBack) {
		t.Fatalf("restart failure error = %v", err)
	}
	if fixtureFile(t, installed3) != "old" {
		t.Fatal("previous binary not restored")
	}
}

func fixtureFile(t *testing.T, path string) string {
	t.Helper()
	contents, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(contents)
}

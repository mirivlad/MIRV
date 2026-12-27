package health

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/mirivlad/MIRV/agent/internal/atomicfile"
)

func TestHealthStoreSanitizesAndClears(t *testing.T) {
	directory := t.TempDir()
	store := New(filepath.Join(directory, "queue.json"))
	status := Status{
		AgentVersion: "0.5.0", State: "retrying", QueueCount: 2,
		LastErrorCode: "credential=mirva_AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA token=abc",
		UpdatedAt:     time.Unix(0, 0).UTC(),
	}
	if err := store.Write(status); err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != "windows" {
		info, err := os.Stat(store.Path())
		if err != nil {
			t.Fatal(err)
		}
		if info.Mode().Perm() != 0600 {
			t.Fatalf("health mode = %o, want 600", info.Mode().Perm())
		}
	}
	contents, err := os.ReadFile(store.Path())
	if err != nil {
		t.Fatal(err)
	}
	for _, secret := range []string{"mirva_AAAA", "abc"} {
		if strings.Contains(string(contents), secret) {
			t.Fatalf("health file leaked %q: %s", secret, contents)
		}
	}
	loaded, err := store.Read()
	if err != nil {
		t.Fatal(err)
	}
	if loaded.State != "retrying" || loaded.QueueCount != 2 || !strings.Contains(loaded.LastErrorCode, "redacted") {
		t.Fatalf("unexpected health status: %+v", loaded)
	}
	if err := store.Clear(); err != nil {
		t.Fatal(err)
	}
	if err := store.Clear(); err != nil {
		t.Fatalf("clearing missing health file failed: %v", err)
	}
	if _, err := store.Read(); !os.IsNotExist(err) {
		t.Fatalf("health file still exists after Clear: %v", err)
	}
}

func TestHealthWritePropagatesPostCommitSyncFailure(t *testing.T) {
	store := New(filepath.Join(t.TempDir(), "queue.json"))
	store.writeFile = func(target string, data []byte, mode os.FileMode) error {
		if err := os.WriteFile(target, data, mode); err != nil {
			return err
		}
		return &atomicfile.CommittedError{Err: errors.New("directory sync failed")}
	}
	status := Status{AgentVersion: "0.5.0", State: "accepted", QueueCount: 1, UpdatedAt: time.Unix(0, 0).UTC()}
	err := store.Write(status)
	if err == nil || !atomicfile.Committed(err) {
		t.Fatalf("Write error = %v, want committed warning", err)
	}
	if !strings.Contains(err.Error(), "post-commit error") {
		t.Fatalf("health diagnostic hides sync failure: %q", err.Error())
	}
	loaded, readErr := store.Read()
	if readErr != nil || loaded.State != "accepted" {
		t.Fatalf("committed health not visible: %+v, %v", loaded, readErr)
	}
	// Pre-commit failure is returned as a normal error and leaves old content.
	store.writeFile = func(string, []byte, os.FileMode) error { return errors.New("rename failed") }
	if err := store.Write(Status{State: "failed"}); err == nil || atomicfile.Committed(err) {
		t.Fatalf("pre-commit error = %v, want non-committed error", err)
	}
}

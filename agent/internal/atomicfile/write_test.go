package atomicfile

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

func TestWriteAtomicallyReplacesExistingFileWithRequestedMode(t *testing.T) {
	directory := t.TempDir()
	path := filepath.Join(directory, "queue.json")
	if err := os.WriteFile(path, []byte("old"), 0644); err != nil {
		t.Fatal(err)
	}

	if err := Write(path, []byte("new"), 0600); err != nil {
		t.Fatal(err)
	}

	contents, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(contents) != "new" {
		t.Fatalf("contents = %q, want new", contents)
	}
	if runtime.GOOS != "windows" {
		info, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		if got := info.Mode().Perm(); got != 0600 {
			t.Fatalf("mode = %o, want 600", got)
		}
	}
	matches, err := filepath.Glob(filepath.Join(directory, ".queue.json.*"))
	if err != nil {
		t.Fatal(err)
	}
	if len(matches) != 0 {
		t.Fatalf("temporary files remain: %v", matches)
	}
}

func TestWriteRejectsMissingParentDirectory(t *testing.T) {
	path := filepath.Join(t.TempDir(), "missing", "config.json")
	if err := Write(path, []byte("{}"), 0600); err == nil {
		t.Fatal("Write succeeded with a missing parent directory")
	}
}

func TestWritePreCommitFailureLeavesDestinationUntouched(t *testing.T) {
	directory := t.TempDir()
	path := filepath.Join(directory, "queue.json")
	if err := os.WriteFile(path, []byte("old"), 0600); err != nil {
		t.Fatal(err)
	}
	operations := defaultOperations
	operations.replace = func(string, string) error {
		return errors.New("rename failed")
	}
	err := write(path, []byte("new"), 0600, operations)
	if err == nil {
		t.Fatal("write succeeded despite pre-commit failure")
	}
	if Committed(err) || Succeeded(err) {
		t.Fatalf("pre-commit failure reported as committed: %v", err)
	}
	contents, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(contents) != "old" {
		t.Fatalf("destination changed before commit: %q", contents)
	}
	assertNoTemporaryFiles(t, directory, "queue.json")
}

func TestWriteSecureFailureLeavesDestinationUntouched(t *testing.T) {
	directory := t.TempDir()
	path := filepath.Join(directory, "queue.json")
	if err := os.WriteFile(path, []byte("old"), 0600); err != nil {
		t.Fatal(err)
	}
	operations := defaultOperations
	operations.secureFile = func(string, os.FileMode) error {
		return errors.New("acl failed")
	}
	err := write(path, []byte("new"), 0600, operations)
	if err == nil || Committed(err) {
		t.Fatalf("secure failure = %v, want pre-commit error", err)
	}
	contents, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(contents) != "old" {
		t.Fatalf("destination changed before commit: %q", contents)
	}
	assertNoTemporaryFiles(t, directory, "queue.json")
}

func TestWritePostCommitFailureKeepsNewContentAndReportsCommitted(t *testing.T) {
	directory := t.TempDir()
	path := filepath.Join(directory, "queue.json")
	if err := os.WriteFile(path, []byte("old"), 0600); err != nil {
		t.Fatal(err)
	}
	operations := defaultOperations
	operations.syncDirectory = func(string) error {
		return errors.New("directory sync failed")
	}
	err := write(path, []byte("new"), 0600, operations)
	if err == nil {
		t.Fatal("write hid post-commit failure")
	}
	if !Committed(err) || !Succeeded(err) {
		t.Fatalf("post-commit failure = %v, want committed warning", err)
	}
	contents, readErr := os.ReadFile(path)
	if readErr != nil {
		t.Fatal(readErr)
	}
	if string(contents) != "new" {
		t.Fatalf("destination = %q, want committed new content", contents)
	}
	assertNoTemporaryFiles(t, directory, "queue.json")
}

func assertNoTemporaryFiles(t *testing.T, directory, name string) {
	t.Helper()
	matches, err := filepath.Glob(filepath.Join(directory, "."+name+".*"))
	if err != nil {
		t.Fatal(err)
	}
	if len(matches) != 0 {
		t.Fatalf("temporary files remain: %v", matches)
	}
}

func TestReplacePublishesPreparedTemporaryFile(t *testing.T) {
	directory := t.TempDir()
	temporaryPath := filepath.Join(directory, ".dest.tmp")
	destination := filepath.Join(directory, "dest")
	if err := os.WriteFile(temporaryPath, []byte("new"), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(destination, []byte("old"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := Replace(temporaryPath, destination); err != nil {
		t.Fatal(err)
	}
	contents, err := os.ReadFile(destination)
	if err != nil || string(contents) != "new" {
		t.Fatalf("destination contents=%q error=%v", contents, err)
	}
	if _, err := os.Stat(temporaryPath); !os.IsNotExist(err) {
		t.Fatalf("temporary file still exists: %v", err)
	}
}

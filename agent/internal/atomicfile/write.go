// Package atomicfile provides durable same-directory file replacement for
// configuration, queue, and health-state files.
package atomicfile

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
)

// CommittedError reports a failure that happened after the destination was
// atomically replaced. The new content is visible at the destination, but a
// post-commit durability step failed. Callers must treat the new content as
// committed and must not roll back in-memory state that mirrors the file.
type CommittedError struct {
	Err error
}

func (err *CommittedError) Error() string {
	return fmt.Sprintf("committed with post-commit error: %v", err.Err)
}

func (err *CommittedError) Unwrap() error {
	return err.Err
}

// Committed reports whether err was returned after the destination had
// already been replaced. The commit point is the successful atomic rename:
// errors before it leave the previous destination untouched, while errors
// after it mean the new content is visible and only durability or metadata
// confirmation failed.
func Committed(err error) bool {
	var committed *CommittedError
	return errors.As(err, &committed)
}

// Succeeded reports whether err is nil or only a post-commit warning. Callers
// that do not maintain separate in-memory state can use it to accept a write
// whose content is already visible.
func Succeeded(err error) bool {
	return err == nil || Committed(err)
}

type operations struct {
	createTemp    func(string, string) (*os.File, error)
	replace       func(string, string) error
	syncDirectory func(string) error
	secureFile    func(string, os.FileMode) error
}

var defaultOperations = operations{
	createTemp:    os.CreateTemp,
	replace:       replace,
	syncDirectory: syncDirectory,
	secureFile:    secureFile,
}

// Write replaces path only after its new content has been written, synced, and
// protected in a private temporary file in the same directory. The commit
// point is the atomic rename: a pre-commit error leaves the old file in place,
// while a post-commit directory sync failure is returned as *CommittedError
// because the new content is already visible.
func Write(path string, data []byte, mode os.FileMode) error {
	return write(path, data, mode, defaultOperations)
}

// Replace publishes a prepared same-directory temporary file to destination
// using the platform durable atomic commit point. A post-commit directory sync
// failure is returned as *CommittedError because the new file is already
// visible at destination.
func Replace(temporaryPath, destination string) error {
	directory := filepath.Dir(destination)
	if err := defaultOperations.replace(temporaryPath, destination); err != nil {
		return err
	}
	if err := defaultOperations.syncDirectory(directory); err != nil {
		return &CommittedError{Err: err}
	}
	return nil
}

func write(path string, data []byte, mode os.FileMode, ops operations) (err error) {
	directory := filepath.Dir(path)
	temporary, err := ops.createTemp(directory, "."+filepath.Base(path)+".")
	if err != nil {
		return fmt.Errorf("create temporary file: %w", err)
	}
	temporaryPath := temporary.Name()
	committed := false
	defer func() {
		if !committed {
			_ = os.Remove(temporaryPath)
		}
	}()

	// Apply the final mode/ACL to the temporary file before the rename. The
	// destination never exists with weaker permissions, including on Windows
	// where the ACL is part of the replaced file object.
	if err := ops.secureFile(temporaryPath, mode); err != nil {
		_ = temporary.Close()
		return fmt.Errorf("secure temporary file: %w", err)
	}
	if _, err := temporary.Write(data); err != nil {
		_ = temporary.Close()
		return fmt.Errorf("write temporary file: %w", err)
	}
	if err := temporary.Sync(); err != nil {
		_ = temporary.Close()
		return fmt.Errorf("sync temporary file: %w", err)
	}
	if err := temporary.Close(); err != nil {
		return fmt.Errorf("close temporary file: %w", err)
	}
	if err := ops.replace(temporaryPath, path); err != nil {
		return err
	}
	committed = true
	if err := ops.syncDirectory(directory); err != nil {
		return &CommittedError{Err: err}
	}
	return nil
}

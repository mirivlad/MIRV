package update

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"github.com/mirivlad/MIRV/agent/internal/atomicfile"
)

const maxExecutableBytes = 128 * 1024 * 1024

// RecoverInstalledBinary restores the previous executable atomically when an
// interrupted replacement left the installed path missing. A normal completed
// update never creates that state because replacement is an atomic rename over
// the still-present installed file.
func RecoverInstalledBinary(installedPath string) error {
	if installedPath == "" {
		return ErrInvalidRequest
	}
	info, err := os.Lstat(installedPath)
	if err == nil {
		if !info.Mode().IsRegular() {
			return errors.New("installed executable is not a regular file")
		}
		return nil
	}
	if !os.IsNotExist(err) {
		return err
	}
	backupPath := installedPath + ".previous"
	backupInfo, err := os.Lstat(backupPath)
	if err != nil {
		return fmt.Errorf("installed executable missing and previous backup unavailable: %w", err)
	}
	if !backupInfo.Mode().IsRegular() || backupInfo.Size() < 1 || backupInfo.Size() > maxExecutableBytes {
		return errors.New("previous executable backup is invalid")
	}
	if err := copyFileAtomic(backupPath, installedPath, 0755); err != nil {
		return fmt.Errorf("restore previous executable: %w", err)
	}
	return nil
}

// copyFileAtomic copies a bounded regular executable to a temporary sibling,
// syncs it, sets its final mode and atomically replaces destination. The
// destination always exists throughout the operation when it existed before.
func copyFileAtomic(source, destination string, mode os.FileMode) error {
	input, err := os.Open(source)
	if err != nil {
		return err
	}
	defer input.Close()
	info, err := input.Stat()
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() || info.Size() < 1 || info.Size() > maxExecutableBytes {
		return errors.New("source executable is invalid")
	}
	directory := filepath.Dir(destination)
	temporary, err := os.CreateTemp(directory, "."+filepath.Base(destination)+".tmp-")
	if err != nil {
		return err
	}
	temporaryPath := temporary.Name()
	committed := false
	defer func() {
		if !committed {
			_ = os.Remove(temporaryPath)
		}
	}()
	written, err := io.Copy(temporary, io.LimitReader(input, maxExecutableBytes+1))
	if err != nil {
		_ = temporary.Close()
		return err
	}
	if written != info.Size() || written < 1 || written > maxExecutableBytes {
		_ = temporary.Close()
		return errors.New("source executable changed during copy")
	}
	if err := temporary.Chmod(mode); err != nil {
		_ = temporary.Close()
		return err
	}
	if err := temporary.Sync(); err != nil {
		_ = temporary.Close()
		return err
	}
	if err := temporary.Close(); err != nil {
		return err
	}
	if err := atomicfile.Replace(temporaryPath, destination); err != nil && !atomicfile.Committed(err) {
		return err
	}
	committed = true
	return nil
}

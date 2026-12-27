//go:build !windows

package atomicfile

import (
	"fmt"
	"os"
	"path/filepath"
)

// replace is the atomic commit point. It only renames the prepared temporary
// file; the parent directory is synced separately after the commit.
func replace(temporaryPath, destination string) error {
	if err := os.Rename(temporaryPath, destination); err != nil {
		return fmt.Errorf("replace destination: %w", err)
	}
	return nil
}

// syncDirectory makes the rename durable. A failure here happens after the
// commit point and is reported as a post-commit warning.
func syncDirectory(directory string) error {
	handle, err := os.Open(filepath.Clean(directory))
	if err != nil {
		return fmt.Errorf("open parent directory: %w", err)
	}
	defer handle.Close()
	if err := handle.Sync(); err != nil {
		return fmt.Errorf("sync parent directory: %w", err)
	}
	return nil
}

func secureFile(path string, mode os.FileMode) error {
	if err := os.Chmod(path, mode); err != nil {
		return fmt.Errorf("set file mode: %w", err)
	}
	return nil
}

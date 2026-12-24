package update

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"

	"github.com/mirivlad/MIRV/agent/internal/protocol"
)

// ErrChecksumMismatch reports a downloaded artifact that does not match the
// signed manifest size or SHA-256 digest.
var ErrChecksumMismatch = errors.New("update checksum mismatch")

// ArtifactClient is the authenticated transport boundary used by Downloader.
type ArtifactClient interface {
	DownloadUpdate(ctx context.Context, requestID, artifact string, size int64, destination io.Writer) error
}

// Downloader stages one bounded artifact into the state directory and verifies
// its size and SHA-256 before exposing it to the privileged installer.
type Downloader struct {
	Client ArtifactClient
}

type boundedWriter struct {
	writer  io.Writer
	limit   int64
	written int64
}

func (writer *boundedWriter) Write(data []byte) (int, error) {
	if writer.written+int64(len(data)) > writer.limit {
		return 0, ErrChecksumMismatch
	}
	n, err := writer.writer.Write(data)
	writer.written += int64(n)
	return n, err
}

// Stage downloads requestID's artifact to destination atomically.
func (downloader Downloader) Stage(ctx context.Context, requestID string, manifest protocol.UpdateManifest, destination string) (err error) {
	if downloader.Client == nil || !protocol.IsUUID(requestID) || manifest.Validate() != nil {
		return ErrInvalidRequest
	}
	directory := filepath.Dir(destination)
	temporary, err := os.CreateTemp(directory, ".mirv-agent-update-*")
	if err != nil {
		return fmt.Errorf("create staged update: %w", err)
	}
	temporaryPath := temporary.Name()
	defer func() {
		_ = temporary.Close()
		if err != nil {
			_ = os.Remove(temporaryPath)
		}
	}()
	hash := sha256.New()
	writer := &boundedWriter{writer: io.MultiWriter(temporary, hash), limit: manifest.Size}
	if err := downloader.Client.DownloadUpdate(ctx, requestID, manifest.Artifact, manifest.Size, writer); err != nil {
		return fmt.Errorf("download update: %w", err)
	}
	if writer.written != manifest.Size {
		return ErrChecksumMismatch
	}
	if hex.EncodeToString(hash.Sum(nil)) != manifest.SHA256 {
		return ErrChecksumMismatch
	}
	mode := os.FileMode(0700)
	if runtime.GOOS == "windows" {
		mode = 0600
	}
	if err := temporary.Chmod(mode); err != nil {
		return fmt.Errorf("protect staged update: %w", err)
	}
	if err := temporary.Sync(); err != nil {
		return fmt.Errorf("sync staged update: %w", err)
	}
	if err := temporary.Close(); err != nil {
		return fmt.Errorf("close staged update: %w", err)
	}
	if err := os.Rename(temporaryPath, destination); err != nil {
		return fmt.Errorf("publish staged update: %w", err)
	}
	return nil
}

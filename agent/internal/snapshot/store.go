// Package snapshot provides the local store for the single actual agent
// snapshot. Only one snapshot is retained; a new snapshot atomically
// replaces the current one. There is no queue, no quantity limit and no
// quarantine.
package snapshot

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"sync"

	"github.com/mirivlad/MIRV/agent/internal/atomicfile"
	"github.com/mirivlad/MIRV/agent/internal/protocol"
)

// Store is the local single-snapshot store. The file holds exactly one
// snapshot envelope.
type Store struct {
	mu      sync.Mutex
	path    string
	current []byte
}

// Open loads the current snapshot from path. A missing file yields an empty
// store. Invalid persisted content is rejected so a corrupt store is never
// silently replaced.
func Open(path string) (*Store, error) {
	store := &Store{path: path}
	contents, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return store, nil
	}
	if err != nil {
		return nil, fmt.Errorf("read snapshot store: %w", err)
	}
	trimmed := bytes.TrimSpace(contents)
	if len(trimmed) == 0 || trimmed[0] != '{' {
		return nil, fmt.Errorf("invalid snapshot store: expected a single snapshot object")
	}
	if err := validateSnapshot(trimmed); err != nil {
		return nil, err
	}
	store.current = append([]byte(nil), trimmed...)
	return store, nil
}

// Current returns a copy of the stored snapshot, or nil when no snapshot is
// stored.
func (store *Store) Current() []byte {
	store.mu.Lock()
	defer store.mu.Unlock()
	if store.current == nil {
		return nil
	}
	return append([]byte(nil), store.current...)
}

// Replace validates a new snapshot and atomically replaces the current one.
// The write uses atomic rename, so a crash never leaves a partial snapshot.
func (store *Store) Replace(raw []byte) error {
	if err := validateSnapshot(raw); err != nil {
		return err
	}
	store.mu.Lock()
	defer store.mu.Unlock()
	store.current = append([]byte(nil), raw...)
	return store.persistLocked()
}

// Delete drops the current snapshot from the store.
func (store *Store) Delete() error {
	store.mu.Lock()
	defer store.mu.Unlock()
	store.current = nil
	return store.removeLocked()
}

func (store *Store) persistLocked() error {
	contents := bytes.TrimSpace(store.current)
	if len(contents) == 0 {
		return store.removeLocked()
	}
	return atomicfile.Write(store.path, contents, 0600)
}

func (store *Store) removeLocked() error {
	if err := os.Remove(store.path); err != nil && !os.IsNotExist(err) {
		return fmt.Errorf("remove snapshot store: %w", err)
	}
	return nil
}

func validateSnapshot(raw []byte) error {
	if len(raw) > protocol.MaxSnapshotBytes {
		return fmt.Errorf("snapshot exceeds size limit")
	}
	metadata, err := protocol.ParseSnapshotMetadata(raw)
	if err != nil {
		return err
	}
	if metadata.Source != "agent" {
		return fmt.Errorf("invalid snapshot store: source must be agent")
	}
	return nil
}

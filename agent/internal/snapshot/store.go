// Package snapshot provides the local store for the single actual agent
// snapshot. Only one snapshot is retained; a new snapshot atomically
// replaces the current one. There is no queue, no quantity limit and no
// quarantine.
package snapshot

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"sync"

	"github.com/mirivlad/MIRV/agent/internal/atomicfile"
	"github.com/mirivlad/MIRV/agent/internal/protocol"
)

// Store is the local single-snapshot store. The file holds exactly one
// snapshot envelope. Disk I/O is always completed before in-memory state
// changes, so a failed write or removal never leaves memory and disk
// disagreeing.
type Store struct {
	mu      sync.Mutex
	path    string
	current []byte
	write   func(string, []byte, os.FileMode) error
	remove  func(string) error
}

// Open loads the current snapshot from path. A missing file yields an empty
// store. A legacy FIFO JSON array (the previous queue.json format) is
// migrated atomically to the single latest valid snapshot. Invalid persisted
// content is rejected so a corrupt store is never silently replaced.
func Open(path string) (*Store, error) {
	store := &Store{path: path, write: atomicfile.Write, remove: os.Remove}
	contents, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return store, nil
	}
	if err != nil {
		return nil, fmt.Errorf("read snapshot store: %w", err)
	}
	trimmed := bytes.TrimSpace(contents)
	if len(trimmed) == 0 {
		return nil, fmt.Errorf("invalid snapshot store: expected a single snapshot object")
	}
	switch trimmed[0] {
	case '{':
		if err := validateSnapshot(trimmed); err != nil {
			return nil, err
		}
		store.current = append([]byte(nil), trimmed...)
		return store, nil
	case '[':
		return migrateLegacyQueue(store, trimmed)
	default:
		return nil, fmt.Errorf("invalid snapshot store: expected a single snapshot object")
	}
}

// migrateLegacyQueue converts the previous FIFO JSON array into the single
// current snapshot object. The newest entry (the last array element) is the
// most recent actual snapshot; older entries are dropped rather than queued.
func migrateLegacyQueue(store *Store, contents []byte) (*Store, error) {
	var items []json.RawMessage
	if err := json.Unmarshal(contents, &items); err != nil || items == nil {
		return nil, fmt.Errorf("invalid snapshot store: expected a single snapshot object")
	}
	for _, item := range items {
		if err := validateSnapshot(item); err != nil {
			return nil, fmt.Errorf("invalid legacy snapshot queue: %w", err)
		}
	}
	if len(items) == 0 {
		remove := store.remove
		if remove == nil {
			remove = os.Remove
		}
		if err := remove(store.path); err != nil && !os.IsNotExist(err) {
			return nil, fmt.Errorf("remove empty legacy snapshot queue: %w", err)
		}
		return store, nil
	}
	latest := bytes.TrimSpace(items[len(items)-1])
	write := store.write
	if write == nil {
		write = atomicfile.Write
	}
	if err := write(store.path, latest, 0600); err != nil {
		return nil, fmt.Errorf("migrate snapshot store: %w", err)
	}
	store.current = append([]byte(nil), latest...)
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
// The in-memory snapshot changes only after the single-object file has been
// durably replaced; a failed write preserves the previous snapshot on disk
// and in memory.
func (store *Store) Replace(raw []byte) error {
	trimmed := bytes.TrimSpace(raw)
	if err := validateSnapshot(trimmed); err != nil {
		return err
	}
	store.mu.Lock()
	defer store.mu.Unlock()
	write := store.write
	if write == nil {
		write = atomicfile.Write
	}
	if err := write(store.path, append([]byte(nil), trimmed...), 0600); err != nil {
		return fmt.Errorf("persist snapshot store: %w", err)
	}
	store.current = append([]byte(nil), trimmed...)
	return nil
}

// Delete drops the current snapshot from the store. The in-memory snapshot
// is cleared only after the on-disk snapshot has been removed; a failed
// removal preserves both copies.
func (store *Store) Delete() error {
	store.mu.Lock()
	defer store.mu.Unlock()
	if store.current == nil {
		return nil
	}
	remove := store.remove
	if remove == nil {
		remove = os.Remove
	}
	if err := remove(store.path); err != nil && !os.IsNotExist(err) {
		return fmt.Errorf("remove snapshot store: %w", err)
	}
	store.current = nil
	return nil
}

func validateSnapshot(raw []byte) error {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || len(trimmed) > protocol.MaxSnapshotBytes {
		return fmt.Errorf("snapshot exceeds size limit")
	}
	metadata, err := protocol.ParseSnapshotMetadata(trimmed)
	if err != nil {
		return err
	}
	if metadata.Source != "agent" {
		return fmt.Errorf("invalid snapshot store: source must be agent")
	}
	return nil
}

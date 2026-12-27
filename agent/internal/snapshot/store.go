// Package snapshot provides the local store for the single actual agent
// snapshot. Only one snapshot is retained; a new snapshot atomically
// replaces the current one. There is no queue, no quantity limit and no
// quarantine.
package snapshot

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"

	"github.com/mirivlad/MIRV/agent/internal/atomicfile"
	"github.com/mirivlad/MIRV/agent/internal/protocol"
)

// deliveryRecord persists the confirmed delivery of the exact snapshot that
// is currently stored. The digest makes a stale record harmless after a
// snapshot replacement or a crash between the snapshot and state writes.
type deliveryRecord struct {
	SampleID  string `json:"sample_id"`
	Digest    string `json:"sha256"`
	Delivered bool   `json:"delivered"`
}

// Store is the local single-snapshot store. The file holds exactly one
// snapshot envelope. Disk I/O is always completed before in-memory state
// changes, so a failed write or removal never leaves memory and disk
// disagreeing. The commit point of atomicfile.Write is the rename; a
// post-commit warning is still applied to memory and reported to the caller.
type Store struct {
	mu          sync.Mutex
	path        string
	statePath   string
	current     []byte
	sampleID    string
	delivered   bool
	write       func(string, []byte, os.FileMode) error
	remove      func(string) error
	writeState  func(string, []byte, os.FileMode) error
	removeState func(string) error
}

// Open loads the current snapshot from path. A missing file yields an empty
// store. A legacy FIFO JSON array (the previous queue.json format) is
// migrated atomically to the single latest valid snapshot. Invalid persisted
// content is rejected so a corrupt store is never silently replaced.
func Open(path string) (*Store, error) {
	store := &Store{
		path:        path,
		statePath:   DeliveryPath(path),
		write:       atomicfile.Write,
		remove:      os.Remove,
		writeState:  atomicfile.Write,
		removeState: os.Remove,
	}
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
		if err := store.loadDelivery(); err != nil {
			return nil, err
		}
		return store, nil
	case '[':
		return migrateLegacyQueue(store, trimmed)
	default:
		return nil, fmt.Errorf("invalid snapshot store: expected a single snapshot object")
	}
}

// DeliveryPath returns the delivery-state file beside the snapshot file.
func DeliveryPath(path string) string {
	return filepath.Join(filepath.Dir(path), "snapshot-delivery.json")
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
		if err := remove(store.path); err != nil && !os.IsNotExist(err) && !atomicfile.Committed(err) {
			return nil, fmt.Errorf("remove empty legacy snapshot queue: %w", err)
		}
		store.current = nil
		store.clearDelivery()
		return store, nil
	}
	latest := bytes.TrimSpace(items[len(items)-1])
	write := store.write
	if write == nil {
		write = atomicfile.Write
	}
	writeErr := write(store.path, latest, 0600)
	if writeErr != nil && !atomicfile.Committed(writeErr) {
		return nil, fmt.Errorf("migrate snapshot store: %w", writeErr)
	}
	store.current = append([]byte(nil), latest...)
	if err := store.loadDelivery(); err != nil {
		return nil, err
	}
	if writeErr != nil {
		return nil, fmt.Errorf("migrate snapshot store: %w", writeErr)
	}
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

// Delivered reports whether the current snapshot has been confirmed accepted
// by the server and that fact is persisted.
func (store *Store) Delivered() bool {
	store.mu.Lock()
	defer store.mu.Unlock()
	return store.delivered
}

// Replace validates a new snapshot and atomically replaces the current one.
// The write uses atomic rename, so a crash never leaves a partial snapshot.
// The in-memory snapshot changes only after the single-object file has been
// durably replaced; a failed write preserves the previous snapshot on disk
// and in memory. A post-commit warning still updates memory because the new
// content is already visible, and is returned as a committed error.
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
	writeErr := write(store.path, append([]byte(nil), trimmed...), 0600)
	if writeErr != nil && !atomicfile.Committed(writeErr) {
		return fmt.Errorf("persist snapshot store: %w", writeErr)
	}
	store.current = append([]byte(nil), trimmed...)
	if err := store.loadDeliveryLocked(); err != nil {
		return err
	}
	if writeErr != nil {
		return fmt.Errorf("persist snapshot store: %w", writeErr)
	}
	return nil
}

// MarkDelivered persists the confirmed acceptance of the current snapshot.
// The record is keyed by sample_id and content digest so a replacement or a
// crash cannot mark a different snapshot as delivered.
func (store *Store) MarkDelivered(sampleID string) error {
	store.mu.Lock()
	defer store.mu.Unlock()
	if store.current == nil {
		return errors.New("no current snapshot")
	}
	metadata, err := protocol.ParseSnapshotMetadata(store.current)
	if err != nil {
		return fmt.Errorf("decode current snapshot: %w", err)
	}
	if sampleID == "" {
		sampleID = metadata.SampleID
	}
	if sampleID != metadata.SampleID {
		return fmt.Errorf("delivered sample id %q does not match current snapshot %q", sampleID, metadata.SampleID)
	}
	contents, err := json.Marshal(deliveryRecord{
		SampleID:  metadata.SampleID,
		Digest:    snapshotDigest(store.current),
		Delivered: true,
	})
	if err != nil {
		return fmt.Errorf("encode snapshot delivery: %w", err)
	}
	writeState := store.writeState
	if writeState == nil {
		writeState = atomicfile.Write
	}
	writeErr := writeState(store.deliveryPath(), contents, 0600)
	if writeErr != nil && !atomicfile.Committed(writeErr) {
		return fmt.Errorf("persist snapshot delivery: %w", writeErr)
	}
	store.delivered = true
	if writeErr != nil {
		return fmt.Errorf("persist snapshot delivery: %w", writeErr)
	}
	return nil
}

// Delete drops the current snapshot from the store. The in-memory snapshot
// is cleared only after the on-disk snapshot has been removed; a failed
// removal preserves both copies. The delivery record is removed first so a
// crash during deletion leaves an undelivered snapshot rather than a falsely
// delivered one.
func (store *Store) Delete() error {
	store.mu.Lock()
	defer store.mu.Unlock()
	if store.current == nil {
		store.clearDelivery()
		return nil
	}
	removeState := store.removeState
	if removeState == nil {
		removeState = os.Remove
	}
	if err := removeState(store.deliveryPath()); err != nil && !os.IsNotExist(err) && !atomicfile.Committed(err) {
		return fmt.Errorf("remove snapshot delivery: %w", err)
	}
	store.delivered = false
	remove := store.remove
	if remove == nil {
		remove = os.Remove
	}
	removeErr := remove(store.path)
	if removeErr != nil && !os.IsNotExist(removeErr) {
		if atomicfile.Committed(removeErr) {
			store.current = nil
			store.sampleID = ""
		}
		return fmt.Errorf("remove snapshot store: %w", removeErr)
	}
	store.current = nil
	store.sampleID = ""
	return nil
}

// Committed reports whether err was returned after the snapshot file was
// already replaced or removed. Callers must treat the content as committed.
func Committed(err error) bool {
	return atomicfile.Committed(err)
}

func (store *Store) loadDelivery() error {
	store.mu.Lock()
	defer store.mu.Unlock()
	return store.loadDeliveryLocked()
}

func (store *Store) loadDeliveryLocked() error {
	store.delivered = false
	store.sampleID = ""
	if store.current == nil {
		return nil
	}
	metadata, err := protocol.ParseSnapshotMetadata(store.current)
	if err != nil {
		return fmt.Errorf("decode current snapshot: %w", err)
	}
	store.sampleID = metadata.SampleID
	contents, err := os.ReadFile(store.deliveryPath())
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		// Delivery state is auxiliary: an unreadable record is treated as
		// undelivered so the snapshot is safely redelivered.
		return nil
	}
	var record deliveryRecord
	if err := json.Unmarshal(contents, &record); err != nil {
		return nil
	}
	if !record.Delivered || record.SampleID != metadata.SampleID || record.Digest != snapshotDigest(store.current) {
		return nil
	}
	store.delivered = true
	return nil
}

func (store *Store) clearDelivery() {
	removeState := store.removeState
	if removeState == nil {
		removeState = os.Remove
	}
	_ = removeState(store.deliveryPath())
	store.delivered = false
}

func (store *Store) deliveryPath() string {
	if store.statePath != "" {
		return store.statePath
	}
	return DeliveryPath(store.path)
}

func snapshotDigest(raw []byte) string {
	digest := sha256.Sum256(raw)
	return fmt.Sprintf("%x", digest[:])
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

// Package queue provides bounded durable FIFO storage for agent snapshots that
// could not be delivered yet. Snapshots are keyed by persistent sample_id so a
// retry never creates duplicate work.
package queue

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"sync"

	"github.com/mirivlad/MIRV/agent/internal/atomicfile"
	"github.com/mirivlad/MIRV/agent/internal/protocol"
)

const (
	maxQuarantineEntries = 100
	maxQueueItemBytes    = protocol.MaxSnapshotBytes
)

// FileQueue is a bounded oldest-first queue persisted as a JSON array of raw
// snapshot envelopes.
type FileQueue struct {
	mu    sync.Mutex
	path  string
	limit int
	items []json.RawMessage
}

type quarantineEntry struct {
	Reason   string          `json:"reason"`
	SampleID string          `json:"sample_id"`
	Snapshot json.RawMessage `json:"snapshot"`
}

// Open restores a queue. Invalid persisted content is preserved as .corrupt
// and a fresh empty queue is returned so delivery can resume safely.
func Open(path string, limit int) (*FileQueue, error) {
	if limit < 1 || limit > 10000 {
		return nil, errors.New("queue limit must be between 1 and 10000")
	}
	queue := &FileQueue{path: path, limit: limit}
	contents, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return queue, nil
	}
	if err != nil {
		return nil, fmt.Errorf("read queue: %w", err)
	}
	trimmed := bytes.TrimSpace(contents)
	if len(trimmed) == 0 || trimmed[0] != '[' || json.Unmarshal(trimmed, &queue.items) != nil || !validItems(queue.items) {
		if err := renameCorrupt(path); err != nil {
			return nil, err
		}
		queue.items = nil
		return queue, nil
	}
	if runtime.GOOS != "windows" {
		if err := os.Chmod(path, 0600); err != nil {
			return nil, fmt.Errorf("set queue mode: %w", err)
		}
	}
	if len(queue.items) > queue.limit {
		queue.items = append([]json.RawMessage(nil), queue.items[len(queue.items)-queue.limit:]...)
		if err := queue.persistLocked(); err != nil {
			return nil, err
		}
	}
	return queue, nil
}

// Enqueue validates snapshot metadata before durably adding an envelope. A
// snapshot with the same sample_id already queued is an idempotent no-op.
func (queue *FileQueue) Enqueue(snapshot []byte) error {
	metadata, err := protocol.ParseSnapshotMetadata(snapshot)
	if err != nil {
		return fmt.Errorf("invalid queue snapshot: %w", err)
	}
	if metadata.Source != "agent" {
		return errors.New("invalid queue snapshot: source must be agent")
	}
	if len(snapshot) > maxQueueItemBytes {
		return errors.New("queue snapshot exceeds size limit")
	}
	queue.mu.Lock()
	defer queue.mu.Unlock()
	for _, item := range queue.items {
		existing, err := protocol.ParseSnapshotMetadata(item)
		if err == nil && existing.SampleID == metadata.SampleID {
			return nil
		}
	}
	queue.items = append(queue.items, append(json.RawMessage(nil), snapshot...))
	if len(queue.items) > queue.limit {
		queue.items = append([]json.RawMessage(nil), queue.items[len(queue.items)-queue.limit:]...)
	}
	return queue.persistLocked()
}

// Peek returns a copy of the oldest snapshot, or nil when the queue is empty.
func (queue *FileQueue) Peek() []byte {
	queue.mu.Lock()
	defer queue.mu.Unlock()
	if len(queue.items) == 0 {
		return nil
	}
	return append([]byte(nil), queue.items[0]...)
}

// Accept durably removes only the oldest snapshot.
func (queue *FileQueue) Accept() error {
	queue.mu.Lock()
	defer queue.mu.Unlock()
	if len(queue.items) == 0 {
		return nil
	}
	queue.items = queue.items[1:]
	return queue.persistLocked()
}

// Reject redacts and records the oldest permanent failure before removing it
// from the delivery queue.
func (queue *FileQueue) Reject(reason string) error {
	if reason == "" {
		return errors.New("rejection reason is required")
	}
	queue.mu.Lock()
	defer queue.mu.Unlock()
	if len(queue.items) == 0 {
		return nil
	}
	metadata, _ := protocol.ParseSnapshotMetadata(queue.items[0])
	redacted, err := protocol.RedactSnapshot(queue.items[0])
	if err != nil {
		return fmt.Errorf("redact rejected snapshot: %w", err)
	}
	if err := appendQuarantine(filepath.Join(filepath.Dir(queue.path), "quarantine.json"), quarantineEntry{
		Reason:   reason,
		SampleID: metadata.SampleID,
		Snapshot: redacted,
	}); err != nil {
		return err
	}
	queue.items = queue.items[1:]
	return queue.persistLocked()
}

// Len returns the in-memory item count.
func (queue *FileQueue) Len() int {
	queue.mu.Lock()
	defer queue.mu.Unlock()
	return len(queue.items)
}

// Contains reports whether sampleID is currently queued.
func (queue *FileQueue) Contains(sampleID string) bool {
	queue.mu.Lock()
	defer queue.mu.Unlock()
	for _, item := range queue.items {
		metadata, err := protocol.ParseSnapshotMetadata(item)
		if err == nil && metadata.SampleID == sampleID {
			return true
		}
	}
	return false
}

func (queue *FileQueue) persistLocked() error {
	items := queue.items
	if items == nil {
		items = []json.RawMessage{}
	}
	contents, err := json.Marshal(items)
	if err != nil {
		return fmt.Errorf("encode queue: %w", err)
	}
	if err := atomicfile.Write(queue.path, contents, 0600); err != nil {
		return fmt.Errorf("persist queue: %w", err)
	}
	return nil
}

func validItems(items []json.RawMessage) bool {
	if items == nil {
		return false
	}
	for _, item := range items {
		if len(item) > maxQueueItemBytes {
			return false
		}
		metadata, err := protocol.ParseSnapshotMetadata(item)
		if err != nil || metadata.Source != "agent" {
			return false
		}
	}
	return true
}

func renameCorrupt(path string) error {
	corruptPath := path + ".corrupt"
	_ = os.Remove(corruptPath)
	if err := os.Rename(path, corruptPath); err != nil {
		return fmt.Errorf("preserve corrupt queue: %w", err)
	}
	if runtime.GOOS != "windows" {
		if err := os.Chmod(corruptPath, 0600); err != nil {
			return fmt.Errorf("set corrupt queue mode: %w", err)
		}
	}
	return nil
}

func appendQuarantine(path string, entry quarantineEntry) error {
	entries, err := loadQuarantine(path)
	if err != nil {
		return err
	}
	entries = append(entries, entry)
	if len(entries) > maxQuarantineEntries {
		entries = entries[len(entries)-maxQuarantineEntries:]
	}
	contents, err := json.Marshal(entries)
	if err != nil {
		return fmt.Errorf("encode quarantine: %w", err)
	}
	if err := atomicfile.Write(path, contents, 0600); err != nil {
		return fmt.Errorf("persist quarantine: %w", err)
	}
	return nil
}

func loadQuarantine(path string) ([]quarantineEntry, error) {
	contents, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("read quarantine: %w", err)
	}
	var entries []quarantineEntry
	if err := json.Unmarshal(contents, &entries); err != nil {
		return nil, fmt.Errorf("decode quarantine: %w", err)
	}
	return entries, nil
}

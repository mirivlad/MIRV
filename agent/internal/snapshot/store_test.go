package snapshot

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/mirivlad/MIRV/agent/internal/protocol"
)

const (
	testStoreAgentID  = "11111111-1111-4111-8111-111111111111"
	testStoreSampleID = "66666666-6666-4666-8666-666666666666"
)

func newStoreSnapshot(t *testing.T, sampleID string) []byte {
	t.Helper()
	snapshot, err := protocol.NewMinimalSnapshot("agent", testStoreAgentID, "host-1", "0.5.0", "1.0.0", "linux", time.Unix(0, 0).UTC(), sampleID)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := protocol.MarshalSnapshot(snapshot)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func TestOpenMissingStore(t *testing.T) {
	store, err := Open(filepath.Join(t.TempDir(), "queue.json"))
	if err != nil {
		t.Fatal(err)
	}
	if current := store.Current(); current != nil {
		t.Fatalf("current = %v, want nil", current)
	}
}

func TestReplaceStoresSingleSnapshot(t *testing.T) {
	path := filepath.Join(t.TempDir(), "queue.json")
	store, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Replace(newStoreSnapshot(t, testStoreSampleID)); err != nil {
		t.Fatal(err)
	}
	current := store.Current()
	if current == nil {
		t.Fatal("current snapshot missing")
	}
	// The file holds exactly one snapshot object, not an array.
	contents, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if contents[0] != '{' {
		t.Fatalf("store file is not a single snapshot object: %s", contents[:40])
	}
	reopened, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	if got := reopened.Current(); string(got) != string(current) {
		t.Fatal("reopened snapshot differs from stored snapshot")
	}
}

func TestReplaceRejectsInvalidInput(t *testing.T) {
	path := filepath.Join(t.TempDir(), "queue.json")
	store, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Replace([]byte("not json")); err == nil {
		t.Fatal("invalid snapshot accepted")
	}
	if err := store.Replace(newStoreSnapshot(t, testStoreSampleID)); err != nil {
		t.Fatal(err)
	}
	offline := newStoreSnapshot(t, testStoreSampleID)
	var value map[string]json.RawMessage
	if err := json.Unmarshal(offline, &value); err != nil {
		t.Fatal(err)
	}
	value["source"] = json.RawMessage(`"offline"`)
	offlineBytes, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Replace(offlineBytes); err == nil {
		t.Fatal("offline snapshot accepted in agent store")
	}
	if current := store.Current(); current == nil {
		t.Fatal("current snapshot lost after rejected replace")
	}
}

func TestReplaceRejectsOversizedSnapshot(t *testing.T) {
	path := filepath.Join(t.TempDir(), "queue.json")
	store, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Replace(make([]byte, protocol.MaxSnapshotBytes+1)); err == nil {
		t.Fatal("oversized snapshot accepted")
	}
}

func TestDeleteRemovesCurrentSnapshot(t *testing.T) {
	path := filepath.Join(t.TempDir(), "queue.json")
	store, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Replace(newStoreSnapshot(t, testStoreSampleID)); err != nil {
		t.Fatal(err)
	}
	if err := store.Delete(); err != nil {
		t.Fatal(err)
	}
	if current := store.Current(); current != nil {
		t.Fatal("current snapshot still present after delete")
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("snapshot store file still exists: %v", err)
	}
	reopened, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	if reopened.Current() != nil {
		t.Fatal("reopened store has a snapshot after delete")
	}
}

func TestReplaceReplacesCurrentSnapshot(t *testing.T) {
	path := filepath.Join(t.TempDir(), "queue.json")
	store, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Replace(newStoreSnapshot(t, testStoreSampleID)); err != nil {
		t.Fatal(err)
	}
	// A new snapshot (different sample_id) atomically replaces the current
	// one: the store keeps exactly one snapshot.
	if err := store.Replace(newStoreSnapshot(t, "99999999-9999-4999-8999-999999999999")); err != nil {
		t.Fatal(err)
	}
	current := store.Current()
	if current == nil {
		t.Fatal("current snapshot missing")
	}
	contents, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(current) > 0 && string(contents) != string(current) {
		t.Fatal("stored snapshot differs from current")
	}
}

func TestReplaceFailurePreservesCurrentOnDiskAndMemory(t *testing.T) {
	path := filepath.Join(t.TempDir(), "queue.json")
	store, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	first := newStoreSnapshot(t, testStoreSampleID)
	if err := store.Replace(first); err != nil {
		t.Fatal(err)
	}
	second := newStoreSnapshot(t, "99999999-9999-4999-8999-999999999999")
	store.write = func(string, []byte, os.FileMode) error {
		return errors.New("disk full")
	}
	if err := store.Replace(second); err == nil {
		t.Fatal("Replace succeeded despite write failure")
	}
	if current := store.Current(); string(current) != string(first) {
		t.Fatalf("memory changed after failed Replace: %s", current)
	}
	contents, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(contents) != string(first) {
		t.Fatal("disk changed after failed Replace")
	}
	// A later successful replacement still works after the injected failure.
	store.write = nil
	if err := store.Replace(second); err != nil {
		t.Fatal(err)
	}
	if current := store.Current(); string(current) != string(second) {
		t.Fatal("successful Replace after failure did not update current")
	}
}

func TestDeleteFailurePreservesCurrentOnDiskAndMemory(t *testing.T) {
	path := filepath.Join(t.TempDir(), "queue.json")
	store, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	snapshot := newStoreSnapshot(t, testStoreSampleID)
	if err := store.Replace(snapshot); err != nil {
		t.Fatal(err)
	}
	store.remove = func(string) error {
		return errors.New("permission denied")
	}
	if err := store.Delete(); err == nil {
		t.Fatal("Delete succeeded despite remove failure")
	}
	if current := store.Current(); string(current) != string(snapshot) {
		t.Fatal("memory changed after failed Delete")
	}
	if _, err := os.Stat(path); err != nil {
		t.Fatalf("snapshot file removed after failed Delete: %v", err)
	}
	store.remove = nil
	if err := store.Delete(); err != nil {
		t.Fatal(err)
	}
	if store.Current() != nil {
		t.Fatal("current snapshot still present after successful Delete")
	}
}

func TestOpenMigratesLegacyFIFOArrayToLatestSnapshot(t *testing.T) {
	path := filepath.Join(t.TempDir(), "queue.json")
	oldest := newStoreSnapshot(t, testStoreSampleID)
	middle := newStoreSnapshot(t, "88888888-8888-4888-8888-888888888888")
	latest := newStoreSnapshot(t, "99999999-9999-4999-8999-999999999999")
	legacy, err := json.Marshal([]json.RawMessage{oldest, middle, latest})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, legacy, 0600); err != nil {
		t.Fatal(err)
	}
	store, err := Open(path)
	if err != nil {
		t.Fatalf("legacy FIFO queue rejected: %v", err)
	}
	if current := store.Current(); string(current) != string(latest) {
		t.Fatal("legacy migration did not select the newest snapshot")
	}
	contents, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(contents) == 0 || contents[0] != '{' || string(contents) != string(latest) {
		t.Fatalf("migrated store is not a single snapshot object: %s", contents)
	}
	reopened, err := Open(path)
	if err != nil {
		t.Fatalf("reopen migrated store: %v", err)
	}
	if current := reopened.Current(); string(current) != string(latest) {
		t.Fatal("reopened migrated snapshot differs")
	}
}

func TestOpenEmptyLegacyQueueBecomesEmptyStore(t *testing.T) {
	path := filepath.Join(t.TempDir(), "queue.json")
	if err := os.WriteFile(path, []byte("[]"), 0600); err != nil {
		t.Fatal(err)
	}
	store, err := Open(path)
	if err != nil {
		t.Fatalf("empty legacy queue rejected: %v", err)
	}
	if store.Current() != nil {
		t.Fatal("empty legacy queue produced a snapshot")
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("empty legacy queue file still exists: %v", err)
	}
}

func TestOpenRejectsInvalidLegacyQueueWithoutReplacingIt(t *testing.T) {
	cases := map[string][]byte{
		"invalid element": []byte(`[{"schema_version":1}]`),
		"offline source": func() []byte {
			raw := newStoreSnapshot(t, testStoreSampleID)
			var value map[string]json.RawMessage
			if err := json.Unmarshal(raw, &value); err != nil {
				t.Fatal(err)
			}
			value["source"] = json.RawMessage(`"offline"`)
			encoded, err := json.Marshal([]any{value})
			if err != nil {
				t.Fatal(err)
			}
			return encoded
		}(),
		"not json": []byte(`[not json`),
	}
	for name, contents := range cases {
		t.Run(name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "queue.json")
			if err := os.WriteFile(path, contents, 0600); err != nil {
				t.Fatal(err)
			}
			if _, err := Open(path); err == nil {
				t.Fatal("invalid legacy queue accepted")
			}
			preserved, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			if string(preserved) != string(contents) {
				t.Fatal("invalid legacy queue was modified")
			}
		})
	}
}

func TestLegacyMigrationWriteFailurePreservesOriginalQueue(t *testing.T) {
	path := filepath.Join(t.TempDir(), "queue.json")
	first := newStoreSnapshot(t, testStoreSampleID)
	second := newStoreSnapshot(t, "99999999-9999-4999-8999-999999999999")
	legacy, err := json.Marshal([]json.RawMessage{first, second})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, legacy, 0600); err != nil {
		t.Fatal(err)
	}
	// Inject the write failure through the package hook used by Open's
	// legacy migration path. Open creates the store before migrating, so
	// simulate the failure by making the parent directory read-only is not
	// portable under root; instead test the migration helper directly.
	store := &Store{path: path, write: func(string, []byte, os.FileMode) error {
		return errors.New("disk full")
	}, remove: os.Remove}
	if _, err := migrateLegacyQueue(store, bytes.TrimSpace(legacy)); err == nil {
		t.Fatal("legacy migration succeeded despite write failure")
	}
	preserved, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(preserved) != string(legacy) {
		t.Fatal("legacy queue changed after failed migration")
	}
	if store.Current() != nil {
		t.Fatal("failed legacy migration populated current snapshot")
	}
}

func TestOpenRejectsCorruptOrOversizedSingleObject(t *testing.T) {
	oversized := make([]byte, protocol.MaxSnapshotBytes+1)
	oversized[0] = '{'
	for name, contents := range map[string][]byte{
		"empty":     {},
		"not json":  []byte("not json"),
		"oversized": oversized,
	} {
		t.Run(name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "queue.json")
			if err := os.WriteFile(path, contents, 0600); err != nil {
				t.Fatal(err)
			}
			if _, err := Open(path); err == nil {
				t.Fatal("invalid store object accepted")
			}
			preserved, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			if string(preserved) != string(contents) {
				t.Fatal("invalid store object was modified")
			}
		})
	}
}

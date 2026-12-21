package snapshot

import (
	"encoding/json"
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

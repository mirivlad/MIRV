package queue

import (
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/mirivlad/MIRV/agent/internal/protocol"
)

const testAgentID = "11111111-1111-4111-8111-111111111111"

func testSnapshot(t *testing.T, sampleID, note string) []byte {
	t.Helper()
	snapshot, err := protocol.NewMinimalSnapshot("agent", testAgentID, "host-1", "0.5.0", "1.0.0", "linux", time.Unix(0, 0).UTC(), sampleID)
	if err != nil {
		t.Fatal(err)
	}
	if note != "" {
		snapshot.Warnings = append(snapshot.Warnings, protocol.Diagnostic{Code: "note", Message: note})
	}
	raw, err := protocol.MarshalSnapshot(snapshot)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func TestQueueFIFOIdempotencyAndRestart(t *testing.T) {
	path := filepath.Join(t.TempDir(), "queue.json")
	first := testSnapshot(t, "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa", "")
	second := testSnapshot(t, "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb", "")
	queue, err := Open(path, 10)
	if err != nil {
		t.Fatal(err)
	}
	if err := queue.Enqueue(first); err != nil {
		t.Fatal(err)
	}
	if err := queue.Enqueue(first); err != nil {
		t.Fatal(err)
	}
	if queue.Len() != 1 {
		t.Fatalf("idempotent enqueue len = %d, want 1", queue.Len())
	}
	if err := queue.Enqueue(second); err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != "windows" {
		info, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		if info.Mode().Perm() != 0600 {
			t.Fatalf("queue mode = %o, want 600", info.Mode().Perm())
		}
	}
	reopened, err := Open(path, 10)
	if err != nil {
		t.Fatal(err)
	}
	if reopened.Len() != 2 || !reopened.Contains("aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa") {
		t.Fatal("queue did not survive restart")
	}
	head := reopened.Peek()
	if !strings.Contains(string(head), "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa") {
		t.Fatal("FIFO head mismatch")
	}
	if err := reopened.Accept(); err != nil {
		t.Fatal(err)
	}
	if reopened.Len() != 1 || !reopened.Contains("bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb") {
		t.Fatal("Accept removed wrong item")
	}
	if err := reopened.Accept(); err != nil {
		t.Fatal(err)
	}
	if reopened.Peek() != nil || reopened.Len() != 0 {
		t.Fatal("queue not empty after accepting all")
	}
}

func TestQueueBoundedLimitAndRejectQuarantinesRedacted(t *testing.T) {
	directory := t.TempDir()
	path := filepath.Join(directory, "queue.json")
	queue, err := Open(path, 2)
	if err != nil {
		t.Fatal(err)
	}
	first := testSnapshot(t, "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa", "password=supersecret")
	second := testSnapshot(t, "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb", "")
	third := testSnapshot(t, "cccccccc-cccc-4ccc-8ccc-cccccccccccc", "")
	for _, item := range [][]byte{first, second, third} {
		if err := queue.Enqueue(item); err != nil {
			t.Fatal(err)
		}
	}
	if queue.Len() != 2 || queue.Contains("aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa") {
		t.Fatal("bounded queue did not evict oldest item")
	}
	if err := queue.Reject("http_permanent"); err != nil {
		t.Fatal(err)
	}
	quarantine, err := os.ReadFile(filepath.Join(directory, "quarantine.json"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(quarantine), "supersecret") {
		t.Fatalf("quarantine leaked secret: %s", quarantine)
	}
	var entries []quarantineEntry
	if err := json.Unmarshal(quarantine, &entries); err != nil || len(entries) != 1 || entries[0].Reason != "http_permanent" {
		t.Fatalf("unexpected quarantine: %+v, %v", entries, err)
	}
	if queue.Len() != 1 {
		t.Fatalf("queue len after reject = %d, want 1", queue.Len())
	}
}

func TestQueuePreservesCorruptFileAndRejectsInvalidInput(t *testing.T) {
	directory := t.TempDir()
	path := filepath.Join(directory, "queue.json")
	if err := os.WriteFile(path, []byte("not json"), 0644); err != nil {
		t.Fatal(err)
	}
	queue, err := Open(path, 5)
	if err != nil {
		t.Fatal(err)
	}
	if queue.Len() != 0 {
		t.Fatal("corrupt queue was not reset")
	}
	if _, err := os.Stat(path + ".corrupt"); err != nil {
		t.Fatal("corrupt queue was not preserved")
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatal("corrupt queue file still present at original path")
	}
	offline, err := protocol.NewMinimalSnapshot("offline", "", "host-1", "0.5.0", "1.0.0", "linux", time.Unix(0, 0).UTC(), "")
	if err != nil {
		t.Fatal(err)
	}
	raw, err := protocol.MarshalSnapshot(offline)
	if err != nil {
		t.Fatal(err)
	}
	if err := queue.Enqueue(raw); err == nil {
		t.Fatal("offline snapshot accepted into agent delivery queue")
	}
	if err := queue.Enqueue([]byte(`{"sample_id":"bad"}`)); err == nil {
		t.Fatal("invalid snapshot accepted")
	}
	if err := queue.Reject(""); err == nil {
		t.Fatal("empty reject reason accepted")
	}
}

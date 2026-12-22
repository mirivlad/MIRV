package journal

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/mirivlad/MIRV/agent/internal/atomicfile"
)

const commandID = "11111111-1111-4111-8111-111111111111"

func TestJournalPersistenceAndDuplicateLookup(t *testing.T) {
	path := filepath.Join(t.TempDir(), "command-journal.json")
	journal, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	record := Record{
		CommandID: commandID, Kind: "config", State: "succeeded",
		Result: json.RawMessage(`{"config_revision":3}`), UpdatedAt: "2026-12-20T00:00:00Z",
	}
	if err := journal.Put(record); err != nil {
		t.Fatal(err)
	}
	reopened, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	got, ok := reopened.Get(commandID)
	if !ok || got.State != "succeeded" || string(got.Result) != `{"config_revision":3}` {
		t.Fatalf("record = %+v, ok = %v", got, ok)
	}
	if reopened.Len() != 1 {
		t.Fatalf("len = %d, want 1", reopened.Len())
	}
}

func TestJournalRejectsInvalidRecordsAndPreservesCorrupt(t *testing.T) {
	path := filepath.Join(t.TempDir(), "command-journal.json")
	journal, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := journal.Put(Record{CommandID: "bad", State: "succeeded"}); err == nil {
		t.Fatal("invalid command id accepted")
	}
	if err := journal.Put(Record{CommandID: commandID, State: "running"}); err == nil {
		t.Fatal("non-terminal state accepted")
	}
	if err := journal.Put(Record{CommandID: commandID, State: "failed", ErrorMessage: string(make([]byte, 513))}); err == nil {
		t.Fatal("oversized error message accepted")
	}
	if err := os.WriteFile(path, []byte("{corrupt"), 0644); err != nil {
		t.Fatal(err)
	}
	reopened, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	if reopened.Len() != 0 {
		t.Fatal("corrupt journal was not reset")
	}
	if _, err := os.Stat(path + ".corrupt"); err != nil {
		t.Fatal("corrupt journal was not preserved")
	}
}

func TestJournalPathBesideQueue(t *testing.T) {
	if got := Path("/var/lib/mirv-agent/queue.json"); got != "/var/lib/mirv-agent/command-journal.json" {
		t.Fatalf("journal path = %q", got)
	}
}

func TestJournalPutPreCommitFailurePreservesStateAndEviction(t *testing.T) {
	path := filepath.Join(t.TempDir(), "command-journal.json")
	journal, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	journal.limit = 2
	// Use a fake writer that behaves like the real commit point: on normal
	// writes it persists contents; pre-commit failures write nothing.
	failPreCommit := false
	journal.writeFile = func(target string, data []byte, mode os.FileMode) error {
		if failPreCommit {
			return errors.New("rename failed before commit")
		}
		if err := os.WriteFile(target, data, mode); err != nil {
			return err
		}
		return nil
	}
	records := []Record{
		{CommandID: "11111111-1111-4111-8111-111111111111", Kind: "config", State: "succeeded", UpdatedAt: "2026-12-20T00:00:00Z"},
		{CommandID: "22222222-2222-4222-8222-222222222222", Kind: "config", State: "succeeded", UpdatedAt: "2026-12-20T00:00:01Z"},
	}
	for _, record := range records {
		if err := journal.Put(record); err != nil {
			t.Fatal(err)
		}
	}
	if journal.Len() != 2 {
		t.Fatalf("len = %d, want 2", journal.Len())
	}
	third := Record{CommandID: "33333333-3333-4333-8333-333333333333", Kind: "config", State: "failed", ErrorCode: "x", UpdatedAt: "2026-12-20T00:00:02Z"}
	failPreCommit = true
	err = journal.Put(third)
	if err == nil || atomicfile.Committed(err) {
		t.Fatalf("pre-commit Put error = %v, want non-committed error", err)
	}
	// Neither the new record nor eviction may become visible in memory.
	if _, ok := journal.Get(third.CommandID); ok {
		t.Fatal("pre-commit failure inserted new record")
	}
	if _, ok := journal.Get(records[0].CommandID); !ok {
		t.Fatal("pre-commit failure evicted oldest record")
	}
	if journal.Len() != 2 || len(journal.order) != 2 || journal.order[0] != records[0].CommandID || journal.order[1] != records[1].CommandID {
		t.Fatalf("pre-commit failure mutated order/records: order=%v len=%d", journal.order, journal.Len())
	}
	reopened, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	if reopened.Len() != 2 {
		t.Fatalf("reopened len = %d, want 2", reopened.Len())
	}
	if _, ok := reopened.Get(records[0].CommandID); !ok {
		t.Fatal("pre-commit failure changed persisted journal")
	}
	if _, ok := reopened.Get(third.CommandID); ok {
		t.Fatal("pre-commit failed record appeared after reopen")
	}
}

func TestJournalPutPostCommitFailureKeepsCommittedState(t *testing.T) {
	path := filepath.Join(t.TempDir(), "command-journal.json")
	journal, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	journal.limit = 2
	committedFailure := false
	journal.writeFile = func(target string, data []byte, mode os.FileMode) error {
		// Simulate rename succeeded (new contents visible), then directory sync
		// failed: write the new content and return a CommittedError.
		if err := os.WriteFile(target, data, mode); err != nil {
			return err
		}
		if committedFailure {
			return &atomicfile.CommittedError{Err: errors.New("directory sync failed")}
		}
		return nil
	}
	records := []Record{
		{CommandID: "11111111-1111-4111-8111-111111111111", Kind: "config", State: "succeeded", UpdatedAt: "2026-12-20T00:00:00Z"},
		{CommandID: "22222222-2222-4222-8222-222222222222", Kind: "config", State: "succeeded", UpdatedAt: "2026-12-20T00:00:01Z"},
	}
	for _, record := range records {
		if err := journal.Put(record); err != nil {
			t.Fatal(err)
		}
	}
	third := Record{CommandID: "33333333-3333-4333-8333-333333333333", Kind: "config", State: "failed", ErrorCode: "x", UpdatedAt: "2026-12-20T00:00:02Z"}
	committedFailure = true
	err = journal.Put(third)
	if err == nil || !atomicfile.Committed(err) {
		t.Fatalf("post-commit Put error = %v, want committed warning", err)
	}
	if !strings.Contains(err.Error(), "persist command journal") {
		t.Fatalf("committed diagnostic = %q", err.Error())
	}
	// Commit point reached: new record is present and oldest was evicted.
	if _, ok := journal.Get(third.CommandID); !ok {
		t.Fatal("post-commit record missing in memory")
	}
	if _, ok := journal.Get(records[0].CommandID); ok {
		t.Fatal("post-commit eviction not applied in memory")
	}
	if journal.Len() != 2 || len(journal.order) != 2 || journal.order[0] != records[1].CommandID || journal.order[1] != third.CommandID {
		t.Fatalf("post-commit order = %v len=%d", journal.order, journal.Len())
	}
	reopened, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := reopened.Get(third.CommandID); !ok || reopened.Len() != 2 {
		t.Fatalf("reopened after committed warning len=%d, record=%+v", reopened.Len(), reopened)
	}
	if _, ok := reopened.Get(records[0].CommandID); ok {
		t.Fatal("reopened journal unexpectedly kept evicted record")
	}
}

package journal

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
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

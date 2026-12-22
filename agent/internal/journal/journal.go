// Package journal keeps a bounded durable local record of completed command
// results so duplicate command deliveries are acknowledged without execution.
package journal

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

const defaultLimit = 500

// Record is one terminal command outcome retained for duplicate detection.
type Record struct {
	CommandID    string          `json:"command_id"`
	Kind         string          `json:"kind"`
	State        string          `json:"state"`
	Result       json.RawMessage `json:"result"`
	ErrorCode    string          `json:"error_code,omitempty"`
	ErrorMessage string          `json:"error_message,omitempty"`
	UpdatedAt    string          `json:"updated_at"`
}

// Journal is a process-safe bounded command journal persisted as a JSON array.
type Journal struct {
	mu        sync.Mutex
	path      string
	limit     int
	records   map[string]Record
	order     []string
	writeFile func(string, []byte, os.FileMode) error
}

// Open restores a journal. Corrupt persisted content is preserved as .corrupt
// and a fresh empty journal is returned.
func Open(path string) (*Journal, error) {
	journal := &Journal{
		path: path, limit: defaultLimit, records: make(map[string]Record),
		writeFile: atomicfile.Write,
	}
	contents, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return journal, nil
	}
	if err != nil {
		return nil, fmt.Errorf("read command journal: %w", err)
	}
	trimmed := bytes.TrimSpace(contents)
	var records []Record
	if len(trimmed) == 0 || trimmed[0] != '[' || json.Unmarshal(trimmed, &records) != nil || !validRecords(records) {
		if err := renameCorrupt(path); err != nil {
			return nil, err
		}
		return journal, nil
	}
	if runtime.GOOS != "windows" {
		if err := os.Chmod(path, 0600); err != nil {
			return nil, fmt.Errorf("set command journal mode: %w", err)
		}
	}
	if len(records) > journal.limit {
		records = records[len(records)-journal.limit:]
	}
	for _, record := range records {
		if _, exists := journal.records[record.CommandID]; !exists {
			journal.order = append(journal.order, record.CommandID)
		}
		journal.records[record.CommandID] = record
	}
	return journal, nil
}

// Get returns a recorded terminal outcome by command ID.
func (journal *Journal) Get(commandID string) (Record, bool) {
	journal.mu.Lock()
	defer journal.mu.Unlock()
	record, ok := journal.records[commandID]
	return record, ok
}

// Put durably records one terminal command outcome.
func (journal *Journal) Put(record Record) error {
	if !protocol.IsUUID(record.CommandID) {
		return errors.New("invalid command id")
	}
	switch record.State {
	case "succeeded", "failed", "canceled":
	default:
		return errors.New("invalid journal state")
	}
	if len(record.ErrorCode) > 64 || len([]rune(record.ErrorMessage)) > 512 {
		return errors.New("invalid journal error")
	}
	if len(record.Result) > 65536 {
		return errors.New("journal result exceeds limit")
	}
	journal.mu.Lock()
	defer journal.mu.Unlock()
	// Build the candidate state first so a pre-commit persistence failure
	// cannot mutate records or order, including eviction.
	nextOrder := append([]string(nil), journal.order...)
	if _, exists := journal.records[record.CommandID]; !exists {
		nextOrder = append(nextOrder, record.CommandID)
	}
	nextRecords := make(map[string]Record, len(journal.records)+1)
	for commandID, existing := range journal.records {
		nextRecords[commandID] = existing
	}
	nextRecords[record.CommandID] = record
	for len(nextOrder) > journal.limit {
		oldest := nextOrder[0]
		nextOrder = nextOrder[1:]
		delete(nextRecords, oldest)
	}
	persistErr := journal.persistCandidate(nextOrder, nextRecords)
	if persistErr != nil && !atomicfile.Committed(persistErr) {
		return persistErr
	}
	journal.records = nextRecords
	journal.order = nextOrder
	return persistErr
}

// Len returns the number of retained records.
func (journal *Journal) Len() int {
	journal.mu.Lock()
	defer journal.mu.Unlock()
	return len(journal.records)
}

func (journal *Journal) persistCandidate(order []string, records map[string]Record) error {
	ordered := make([]Record, 0, len(order))
	for _, commandID := range order {
		if record, ok := records[commandID]; ok {
			ordered = append(ordered, record)
		}
	}
	contents, err := json.Marshal(ordered)
	if err != nil {
		return fmt.Errorf("encode command journal: %w", err)
	}
	writeFile := journal.writeFile
	if writeFile == nil {
		writeFile = atomicfile.Write
	}
	if err := writeFile(journal.path, contents, 0600); err != nil {
		// Preserve *atomicfile.CommittedError for callers while keeping the
		// diagnostic bounded and secret-free.
		return fmt.Errorf("persist command journal: %w", err)
	}
	return nil
}

func validRecords(records []Record) bool {
	if records == nil {
		return false
	}
	for _, record := range records {
		if !protocol.IsUUID(record.CommandID) || len(record.Result) > 65536 {
			return false
		}
		switch record.State {
		case "succeeded", "failed", "canceled":
		default:
			return false
		}
	}
	return true
}

func renameCorrupt(path string) error {
	corruptPath := path + ".corrupt"
	_ = os.Remove(corruptPath)
	if err := os.Rename(path, corruptPath); err != nil {
		return fmt.Errorf("preserve corrupt command journal: %w", err)
	}
	if runtime.GOOS != "windows" {
		if err := os.Chmod(corruptPath, 0600); err != nil {
			return fmt.Errorf("set corrupt command journal mode: %w", err)
		}
	}
	return nil
}

// Path returns the fixed journal path beside queuePath.
func Path(queuePath string) string {
	return filepath.Join(filepath.Dir(queuePath), "command-journal.json")
}

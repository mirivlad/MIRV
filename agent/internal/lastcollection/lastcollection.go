// Package lastcollection persists the agent last collection time so the
// schedule keeps working across restarts.
package lastcollection

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/mirivlad/MIRV/agent/internal/atomicfile"
)

// Record is the persisted last collection state.
type Record struct {
	LastCollection time.Time `json:"last_collection"`
}

// Path returns the fixed last-collection file path beside queuePath.
func Path(queuePath string) string {
	return filepath.Join(filepath.Dir(queuePath), "last-collection.json")
}

// Load reads the persisted last collection time. A missing file yields the
// zero time.
func Load(path string) (time.Time, error) {
	contents, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return time.Time{}, nil
	}
	if err != nil {
		return time.Time{}, fmt.Errorf("read last collection: %w", err)
	}
	var record Record
	if err := json.Unmarshal(contents, &record); err != nil {
		return time.Time{}, fmt.Errorf("decode last collection: %w", err)
	}
	return record.LastCollection, nil
}

// Save atomically persists the last collection time.
func Save(path string, last time.Time) error {
	contents, err := json.Marshal(Record{LastCollection: last})
	if err != nil {
		return fmt.Errorf("encode last collection: %w", err)
	}
	if err := atomicfile.Write(path, contents, 0600); err != nil {
		return fmt.Errorf("persist last collection: %w", err)
	}
	return nil
}

// Committed reports whether err was returned after the last-collection file
// was already replaced. The saved time is visible and the caller must update
// its in-memory copy.
func Committed(err error) bool {
	return atomicfile.Committed(err)
}

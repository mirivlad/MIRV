package update

import (
	"encoding/json"
	"os"
	"path/filepath"

	"github.com/mirivlad/MIRV/agent/internal/atomicfile"
)

// WriteHandoff atomically publishes the fixed request file before the handoff
// marker so a platform watcher never observes an incomplete request.
func WriteHandoff(requestPath string, handoff Handoff) error {
	if err := handoff.Validate(); err != nil {
		return err
	}
	contents, err := json.Marshal(handoff)
	if err != nil {
		return err
	}
	if err := atomicfile.Write(requestPath, contents, 0600); err != nil {
		return err
	}
	if err := atomicfile.Write(HandoffPath(requestPath), []byte(handoff.RequestID), 0600); err != nil {
		_ = os.Remove(requestPath)
		return err
	}
	return nil
}

// HandoffPath returns the fixed local marker associated with a request file.
func HandoffPath(requestPath string) string {
	return filepath.Join(filepath.Dir(requestPath), "update-handoff")
}

// RemoveHandoff removes the fixed request and handoff marker.
func RemoveHandoff(requestPath string) {
	_ = os.Remove(requestPath)
	_ = os.Remove(HandoffPath(requestPath))
}

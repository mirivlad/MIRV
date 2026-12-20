package health

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

func TestHealthStoreSanitizesAndClears(t *testing.T) {
	directory := t.TempDir()
	store := New(filepath.Join(directory, "queue.json"))
	status := Status{
		AgentVersion: "0.5.0", State: "retrying", QueueCount: 2,
		LastErrorCode: "credential=mirva_AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA token=abc",
		UpdatedAt:     time.Unix(0, 0).UTC(),
	}
	if err := store.Write(status); err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != "windows" {
		info, err := os.Stat(store.Path())
		if err != nil {
			t.Fatal(err)
		}
		if info.Mode().Perm() != 0600 {
			t.Fatalf("health mode = %o, want 600", info.Mode().Perm())
		}
	}
	contents, err := os.ReadFile(store.Path())
	if err != nil {
		t.Fatal(err)
	}
	for _, secret := range []string{"mirva_AAAA", "abc"} {
		if strings.Contains(string(contents), secret) {
			t.Fatalf("health file leaked %q: %s", secret, contents)
		}
	}
	loaded, err := store.Read()
	if err != nil {
		t.Fatal(err)
	}
	if loaded.State != "retrying" || loaded.QueueCount != 2 || !strings.Contains(loaded.LastErrorCode, "redacted") {
		t.Fatalf("unexpected health status: %+v", loaded)
	}
	if err := store.Clear(); err != nil {
		t.Fatal(err)
	}
	if err := store.Clear(); err != nil {
		t.Fatalf("clearing missing health file failed: %v", err)
	}
	if _, err := store.Read(); !os.IsNotExist(err) {
		t.Fatalf("health file still exists after Clear: %v", err)
	}
}

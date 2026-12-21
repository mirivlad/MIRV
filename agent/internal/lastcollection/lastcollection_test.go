package lastcollection

import (
	"path/filepath"
	"testing"
	"time"
)

func TestSaveAndLoad(t *testing.T) {
	path := filepath.Join(t.TempDir(), "last-collection.json")
	last := time.Date(2026, 12, 21, 12, 0, 0, 0, time.UTC)
	if err := Save(path, last); err != nil {
		t.Fatal(err)
	}
	loaded, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if !loaded.Equal(last) {
		t.Fatalf("loaded = %v, want %v", loaded, last)
	}
}

func TestLoadMissingReturnsZero(t *testing.T) {
	loaded, err := Load(filepath.Join(t.TempDir(), "missing.json"))
	if err != nil {
		t.Fatal(err)
	}
	if !loaded.IsZero() {
		t.Fatalf("loaded = %v, want zero", loaded)
	}
}

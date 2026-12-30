package main

import (
	"bytes"
	"compress/gzip"
	"encoding/json"
	"testing"
)

func TestDecodeStoredSnapshotAndExtractMemoryFacts(t *testing.T) {
	snapshot := map[string]any{
		"schema_version": 1,
		"sections": map[string]any{
			"memory": map[string]any{
				"total_bytes": 32742666240,
				"modules": []any{
					map[string]any{"locator": "DIMM_A1"},
					map[string]any{"locator": "DIMM_B1"},
				},
			},
		},
	}
	raw, err := json.Marshal(snapshot)
	if err != nil {
		t.Fatal(err)
	}
	var compressed bytes.Buffer
	zw := gzip.NewWriter(&compressed)
	if _, err := zw.Write(raw); err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	for name, payload := range map[string][]byte{
		"gzip": compressed.Bytes(),
		"json": raw,
	} {
		t.Run(name, func(t *testing.T) {
			decoded, ok := decodeStoredSnapshot(payload)
			if !ok {
				t.Fatal("valid stored snapshot rejected")
			}
			facts := extractStoredMemoryFacts(decoded)
			if len(facts) != 2 || facts["memory_total_bytes"] != int64(32742666240) || facts["memory_modules"] != 2 {
				t.Fatalf("unexpected memory facts: %#v", facts)
			}
		})
	}
	if decoded, ok := decodeStoredSnapshot([]byte(`{"sections":{}}`)); !ok || len(extractStoredMemoryFacts(decoded)) != 0 {
		t.Fatal("snapshot without memory section produced facts")
	}
	for _, malformed := range [][]byte{nil, []byte("not-json"), {0x1f, 0x8b, 0x00}} {
		if _, ok := decodeStoredSnapshot(malformed); ok {
			t.Fatalf("malformed snapshot accepted: %q", malformed)
		}
	}
}

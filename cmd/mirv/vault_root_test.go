// SPDX-License-Identifier: AGPL-3.0-or-later
package main

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestLoadVaultRoot(t *testing.T) {
	const id = "40000000-0000-4000-8000-000000000001"
	if root, err := loadVaultRoot("", ""); root != nil || err != nil {
		t.Fatal("unconfigured Vault should be disabled")
	}
	dir := t.TempDir()
	path := filepath.Join(dir, "key")
	raw := bytes.Repeat([]byte{123}, 32)
	if err := os.WriteFile(path, raw, 0400); err != nil {
		t.Fatal(err)
	}
	root, err := loadVaultRoot(id, path)
	if err != nil || root == nil || root.id != id || !bytes.Equal(root.key[:], raw) {
		t.Fatal("valid root rejected")
	}
	bad := func(id, path string) {
		t.Helper()
		if root, err := loadVaultRoot(id, path); root != nil || !errors.Is(err, errVaultUnavailable) {
			t.Fatal("invalid root accepted")
		}
	}
	bad("", path)
	bad(id, "")
	bad("bad", path)
	bad(id, "relative")
	bad(id, dir)
	bad(id, filepath.Join(dir, "missing"))
	alias := filepath.Join(dir, "alias")
	if err := os.Symlink(path, alias); err != nil {
		t.Fatal(err)
	}
	bad(id, alias)
	if err := os.Chmod(path, 0444); err != nil {
		t.Fatal(err)
	}
	bad(id, path)
	if err := os.Chmod(path, 0600); err != nil {
		t.Fatal(err)
	}
	for _, value := range [][]byte{nil, raw[:31], append(append([]byte{}, raw...), 10), make([]byte, 32)} {
		if err := os.WriteFile(path, value, 0600); err != nil {
			t.Fatal(err)
		}
		bad(id, path)
	}
}

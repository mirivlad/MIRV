// SPDX-License-Identifier: AGPL-3.0-or-later
package main

import (
	"errors"
	"io"
	"os"
	"path/filepath"
)

var errVaultUnavailable = errors.New("vault unavailable")

type vaultRoot struct {
	id  string
	key vaultKey
}

// Both settings absent means disabled. Never generate a replacement for a
// missing configured key. The secret is exactly 32 raw bytes in a separately
// provisioned private regular file, not an environment value or DB column.
func loadVaultRoot(id, path string) (*vaultRoot, error) {
	if id == "" && path == "" {
		return nil, nil
	}
	if _, err := vaultUUID(id); err != nil || !filepath.IsAbs(path) {
		return nil, errVaultUnavailable
	}
	// The configured directory must be controlled by the operator. Reject
	// symlinks, special files, and group/other or executable permissions.
	before, err := os.Lstat(path)
	if err != nil || !privateVaultFile(before) {
		return nil, errVaultUnavailable
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, errVaultUnavailable
	}
	defer f.Close()
	after, err := f.Stat()
	if err != nil || !os.SameFile(before, after) || !privateVaultFile(after) {
		return nil, errVaultUnavailable
	}
	var raw [33]byte
	defer clear(raw[:])
	if n, err := io.ReadFull(f, raw[:]); n != 32 || !errors.Is(err, io.ErrUnexpectedEOF) {
		return nil, errVaultUnavailable
	}
	var nonzero byte
	for _, b := range raw[:32] {
		nonzero |= b
	}
	if nonzero == 0 {
		return nil, errVaultUnavailable
	}
	out := &vaultRoot{id: id}
	copy(out.key[:], raw[:32])
	return out, nil
}

func privateVaultFile(info os.FileInfo) bool {
	return info.Mode().IsRegular() && info.Mode().Perm()&0177 == 0 &&
		info.Mode().Perm()&0400 != 0 && info.Size() == 32
}

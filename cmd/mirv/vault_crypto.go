// SPDX-License-Identifier: AGPL-3.0-or-later
package main

import (
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"strings"

	"golang.org/x/crypto/chacha20poly1305"
)

// The codec is deliberately independent of storage and HTTP. It does not
// authorize operations or load a root key. No API is enabled by this change.
const vaultFormat byte = 1
const vaultMaxPayload = 64 * 1024

var errVaultEnvelope = errors.New("invalid vault envelope or context")

type vaultKey [chacha20poly1305.KeySize]byte

type vaultKeyContext struct {
	Organization string
	RootKeyID    string
	Generation   uint32
}

type vaultRecordContext struct {
	Organization string
	RecordID     string
	Generation   uint32
	Revision     uint64
}

func newVaultKey() (vaultKey, error) {
	var key vaultKey
	if _, err := rand.Read(key[:]); err != nil {
		return vaultKey{}, err
	}
	return key, nil
}

func vaultUUID(value string) ([]byte, error) {
	if len(value) != 36 || value != strings.ToLower(value) || !orgIDPattern.MatchString(value) {
		return nil, errVaultEnvelope
	}
	out, err := hex.DecodeString(strings.ReplaceAll(value, "-", ""))
	if err != nil || len(out) != 16 {
		return nil, errVaultEnvelope
	}
	var nonzero byte
	for _, b := range out {
		nonzero |= b
	}
	if nonzero == 0 {
		return nil, errVaultEnvelope
	}
	return out, nil
}

func vaultAAD(domain, org, object string, generation uint32, revision uint64) ([]byte, error) {
	if generation == 0 || revision == 0 {
		return nil, errVaultEnvelope
	}
	o, err := vaultUUID(org)
	if err != nil {
		return nil, err
	}
	id, err := vaultUUID(object)
	if err != nil {
		return nil, err
	}
	// Domain labels, format version, fixed-width UUIDs and big-endian integers
	// make the contexts unambiguous. Key envelopes and record envelopes differ.
	aad := append([]byte(domain), 0, vaultFormat)
	aad = append(aad, o...)
	aad = append(aad, id...)
	aad = binary.BigEndian.AppendUint32(aad, generation)
	aad = binary.BigEndian.AppendUint64(aad, revision)
	return aad, nil
}

func vaultSeal(key *vaultKey, aad, plaintext []byte) ([]byte, error) {
	if key == nil || len(plaintext) > vaultMaxPayload {
		return nil, errVaultEnvelope
	}
	aead, err := chacha20poly1305.NewX(key[:])
	if err != nil {
		return nil, errVaultEnvelope
	}
	nonce := make([]byte, aead.NonceSize())
	if _, err = rand.Read(nonce); err != nil {
		return nil, err
	}
	out := make([]byte, 1, 1+len(nonce)+len(plaintext)+aead.Overhead())
	out[0] = vaultFormat
	out = append(out, nonce...)
	return aead.Seal(out, nonce, plaintext, aad), nil
}

func vaultOpen(key *vaultKey, aad, envelope []byte) ([]byte, error) {
	if key == nil {
		return nil, errVaultEnvelope
	}
	aead, err := chacha20poly1305.NewX(key[:])
	if err != nil {
		return nil, errVaultEnvelope
	}
	prefix := 1 + aead.NonceSize()
	if len(envelope) < prefix+aead.Overhead() || len(envelope) > prefix+aead.Overhead()+vaultMaxPayload || envelope[0] != vaultFormat {
		return nil, errVaultEnvelope
	}
	out, err := aead.Open(nil, envelope[1:prefix], envelope[prefix:], aad)
	if err != nil {
		return nil, errVaultEnvelope
	}
	return out, nil
}

func wrapVaultKey(root *vaultKey, ctx vaultKeyContext, key *vaultKey) ([]byte, error) {
	if key == nil {
		return nil, errVaultEnvelope
	}
	aad, err := vaultAAD("mirv-vault-key", ctx.Organization, ctx.RootKeyID, ctx.Generation, 1)
	if err != nil {
		return nil, err
	}
	return vaultSeal(root, aad, key[:])
}

func unwrapVaultKey(root *vaultKey, ctx vaultKeyContext, envelope []byte) (vaultKey, error) {
	aad, err := vaultAAD("mirv-vault-key", ctx.Organization, ctx.RootKeyID, ctx.Generation, 1)
	if err != nil {
		return vaultKey{}, err
	}
	raw, err := vaultOpen(root, aad, envelope)
	if err != nil {
		return vaultKey{}, err
	}
	defer clear(raw)
	if len(raw) != chacha20poly1305.KeySize {
		return vaultKey{}, errVaultEnvelope
	}
	var out vaultKey
	copy(out[:], raw)
	return out, nil
}

func sealVaultRecord(key *vaultKey, ctx vaultRecordContext, plaintext []byte) ([]byte, error) {
	aad, err := vaultAAD("mirv-vault-record", ctx.Organization, ctx.RecordID, ctx.Generation, ctx.Revision)
	if err != nil {
		return nil, err
	}
	return vaultSeal(key, aad, plaintext)
}

func openVaultRecord(key *vaultKey, ctx vaultRecordContext, envelope []byte) ([]byte, error) {
	aad, err := vaultAAD("mirv-vault-record", ctx.Organization, ctx.RecordID, ctx.Generation, ctx.Revision)
	if err != nil {
		return nil, err
	}
	return vaultOpen(key, aad, envelope)
}

// Rewrap changes only the root-key envelope, not the organization DEK or
// encrypted record revisions. Persistence and atomic rotation are separate.
func rewrapVaultKey(oldRoot, newRoot *vaultKey, oldCtx, newCtx vaultKeyContext, envelope []byte) ([]byte, error) {
	if oldCtx.Organization != newCtx.Organization || oldCtx.Generation != newCtx.Generation || oldCtx.RootKeyID == newCtx.RootKeyID {
		return nil, errVaultEnvelope
	}
	key, err := unwrapVaultKey(oldRoot, oldCtx, envelope)
	if err != nil {
		return nil, err
	}
	defer clear(key[:])
	return wrapVaultKey(newRoot, newCtx, &key)
}

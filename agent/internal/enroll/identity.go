package enroll

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"runtime"

	"github.com/mirivlad/MIRV/agent/internal/atomicfile"
)

type storedIdentity struct {
	SchemaVersion int    `json:"schema_version"`
	PrivateKey    string `json:"private_key"`
}

// IdentityPath returns the protected persistent cryptographic identity path
// beside the agent configuration. It survives upgrades and package reinstalls.
func IdentityPath(configPath string) string {
	return filepath.Join(filepath.Dir(configPath), "identity.json")
}

// PendingPath returns the protected keyless enrollment state path beside the
// agent configuration. It contains the server URL and no secrets.
func PendingPath(configPath string) string {
	return filepath.Join(filepath.Dir(configPath), "pending-enrollment.json")
}

// PendingAvailable reports whether a keyless enrollment is waiting for
// administrator approval for the given configuration path.
func PendingAvailable(configPath string) bool {
	info, err := os.Stat(PendingPath(configPath))
	return err == nil && !info.IsDir()
}

func decodeIdentityFile(contents []byte) (ed25519.PrivateKey, error) {
	var stored storedIdentity
	decoder := json.NewDecoder(bytes.NewReader(contents))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&stored); err != nil {
		return nil, errors.New("invalid agent identity")
	}
	var trailing any
	if err := decoder.Decode(&trailing); !errors.Is(err, io.EOF) {
		return nil, errors.New("invalid agent identity")
	}
	if stored.SchemaVersion != 1 {
		return nil, errors.New("invalid agent identity")
	}
	seed, err := base64.RawURLEncoding.DecodeString(stored.PrivateKey)
	if err != nil || len(seed) != ed25519.SeedSize || base64.RawURLEncoding.EncodeToString(seed) != stored.PrivateKey {
		return nil, errors.New("invalid agent identity")
	}
	return ed25519.NewKeyFromSeed(seed), nil
}

// LoadIdentity reads the persistent Ed25519 identity without creating one.
func LoadIdentity(path string) (ed25519.PrivateKey, string, error) {
	info, err := os.Stat(path)
	if err != nil || info.IsDir() {
		return nil, "", errors.New("agent identity unavailable")
	}
	if runtime.GOOS != "windows" && info.Mode().Perm()&0077 != 0 {
		return nil, "", errors.New("agent identity permissions must be 0600")
	}
	contents, err := os.ReadFile(path)
	if err != nil {
		return nil, "", errors.New("agent identity unavailable")
	}
	privateKey, err := decodeIdentityFile(contents)
	if err != nil {
		return nil, "", err
	}
	publicKey := privateKey.Public().(ed25519.PublicKey)
	return privateKey, base64.RawURLEncoding.EncodeToString(publicKey), nil
}

// LoadOrCreateIdentity returns a persistent Ed25519 identity, generating and
// storing a protected private key only when none exists yet.
func LoadOrCreateIdentity(path string) (ed25519.PrivateKey, string, error) {
	if privateKey, publicKey, err := LoadIdentity(path); err == nil {
		return privateKey, publicKey, nil
	}
	if _, err := os.Stat(path); err == nil {
		return nil, "", errors.New("agent identity invalid")
	}
	public, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, "", errors.New("generate agent identity failed")
	}
	encoded, err := json.Marshal(storedIdentity{
		SchemaVersion: 1,
		PrivateKey:    base64.RawURLEncoding.EncodeToString(privateKey.Seed()),
	})
	if err != nil {
		return nil, "", errors.New("encode agent identity failed")
	}
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return nil, "", errors.New("create agent identity directory failed")
	}
	if err := atomicfile.Write(path, encoded, 0600); err != nil {
		if !atomicfile.Succeeded(err) {
			return nil, "", errors.New("write agent identity failed")
		}
	}
	return privateKey, base64.RawURLEncoding.EncodeToString(public), nil
}

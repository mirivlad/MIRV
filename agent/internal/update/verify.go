package update

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
	"strconv"
	"time"

	"github.com/mirivlad/MIRV/agent/internal/protocol"
)

var (
	ErrVerificationUnavailable = errors.New("update signature verification unavailable")
	ErrSignatureInvalid        = errors.New("update signature invalid")
	ErrVersionBelowFloor       = errors.New("update version below security floor")
	ErrInvalidKeyring          = errors.New("invalid update keyring")
	keyIDPattern               = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$`)
)

const canonicalManifestPrefix = "mirv-agent-update-manifest-v1\n"

// CanonicalManifest returns the versioned, unambiguous Ed25519 signing input
// for a manifest. Only fields present in the update request payload are
// signed; published_at is server metadata and is never part of the payload.
func CanonicalManifest(manifest protocol.UpdateManifest) []byte {
	fields := []string{
		manifest.Version,
		manifest.Artifact,
		manifest.OS,
		manifest.Arch,
		manifest.SHA256,
		strconv.FormatInt(manifest.Size, 10),
		manifest.MinVersion,
		manifest.KeyID,
	}
	var canonical bytes.Buffer
	canonical.WriteString(canonicalManifestPrefix)
	for _, field := range fields {
		canonical.WriteString(strconv.Itoa(len(field)))
		canonical.WriteByte(':')
		canonical.WriteString(field)
		canonical.WriteByte('\n')
	}
	return canonical.Bytes()
}

// SignManifest signs the canonical manifest payload with an Ed25519 key.
// Callers must not embed or persist the private key in an agent, server image
// or log.
func SignManifest(privateKey ed25519.PrivateKey, manifest protocol.UpdateManifest) (string, error) {
	if len(privateKey) != ed25519.PrivateKeySize {
		return "", ErrSignatureInvalid
	}
	signature := ed25519.Sign(privateKey, CanonicalManifest(manifest))
	return base64.StdEncoding.EncodeToString(signature), nil
}

// VerificationKey is one embedded rotating public verification key.
type VerificationKey struct {
	ID        string
	PublicKey ed25519.PublicKey
	NotBefore time.Time
	NotAfter  time.Time
	Revoked   bool
}

type verificationKeyJSON struct {
	ID        string `json:"key_id"`
	PublicKey string `json:"public_key"`
	NotBefore string `json:"not_before,omitempty"`
	NotAfter  string `json:"not_after,omitempty"`
	Revoked   bool   `json:"revoked,omitempty"`
}

// Keyring is a set of embedded public keys; multiple active keys provide an
// overlap window during rotation.
type Keyring struct {
	Keys []VerificationKey
}

// ParseKeyringJSON strictly parses the versioned public key list. It never
// accepts private key material or unknown fields.
func ParseKeyringJSON(raw []byte) (Keyring, error) {
	if len(raw) == 0 || len(raw) > 64*1024 {
		return Keyring{}, ErrInvalidKeyring
	}
	var items []verificationKeyJSON
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&items); err != nil {
		return Keyring{}, ErrInvalidKeyring
	}
	var trailing any
	if err := decoder.Decode(&trailing); !errors.Is(err, io.EOF) {
		return Keyring{}, ErrInvalidKeyring
	}
	ring := Keyring{Keys: make([]VerificationKey, 0, len(items))}
	seen := make(map[string]bool, len(items))
	for _, item := range items {
		if !keyIDPattern.MatchString(item.ID) || seen[item.ID] {
			return Keyring{}, ErrInvalidKeyring
		}
		seen[item.ID] = true
		decoded, err := base64.StdEncoding.DecodeString(item.PublicKey)
		if err != nil || len(decoded) != ed25519.PublicKeySize {
			return Keyring{}, ErrInvalidKeyring
		}
		key := VerificationKey{ID: item.ID, PublicKey: ed25519.PublicKey(decoded), Revoked: item.Revoked}
		if item.NotBefore != "" {
			key.NotBefore, err = time.Parse(time.RFC3339, item.NotBefore)
			if err != nil {
				return Keyring{}, ErrInvalidKeyring
			}
		}
		if item.NotAfter != "" {
			key.NotAfter, err = time.Parse(time.RFC3339, item.NotAfter)
			if err != nil || (!key.NotBefore.IsZero() && key.NotAfter.Before(key.NotBefore)) {
				return Keyring{}, ErrInvalidKeyring
			}
		}
		ring.Keys = append(ring.Keys, key)
	}
	return ring, nil
}

// Policy carries non-key verification policy such as the minimum allowed
// version floor that prevents installing a signed but vulnerable old build.
type Policy struct {
	MinimumVersion string
	Now            func() time.Time
}

// Ed25519Verifier verifies canonical manifest signatures against a keyring.
type Ed25519Verifier struct {
	ring   Keyring
	policy Policy
}

// NewEd25519Verifier validates and constructs a verifier.
func NewEd25519Verifier(ring Keyring, policy Policy) (*Ed25519Verifier, error) {
	if len(ring.Keys) == 0 {
		return nil, ErrInvalidKeyring
	}
	seen := make(map[string]bool, len(ring.Keys))
	for _, key := range ring.Keys {
		if !keyIDPattern.MatchString(key.ID) || seen[key.ID] || len(key.PublicKey) != ed25519.PublicKeySize {
			return nil, ErrInvalidKeyring
		}
		seen[key.ID] = true
		if !key.NotBefore.IsZero() && !key.NotAfter.IsZero() && key.NotAfter.Before(key.NotBefore) {
			return nil, ErrInvalidKeyring
		}
	}
	if policy.MinimumVersion != "" {
		if _, _, ok := parseVersion(policy.MinimumVersion); !ok {
			return nil, ErrInvalidKeyring
		}
	}
	if policy.Now == nil {
		policy.Now = time.Now
	}
	return &Ed25519Verifier{ring: ring, policy: policy}, nil
}

// Verify checks the manifest shape, key identity/validity, security floor and
// Ed25519 signature.
func (verifier *Ed25519Verifier) Verify(manifest protocol.UpdateManifest) error {
	if verifier == nil || len(verifier.ring.Keys) == 0 {
		return ErrVerificationUnavailable
	}
	if manifest.Validate() != nil {
		return ErrSignatureInvalid
	}
	if verifier.policy.MinimumVersion != "" && !SatisfiesMinimum(manifest.Version, verifier.policy.MinimumVersion) {
		return ErrVersionBelowFloor
	}
	var key *VerificationKey
	for index := range verifier.ring.Keys {
		if verifier.ring.Keys[index].ID == manifest.KeyID {
			key = &verifier.ring.Keys[index]
			break
		}
	}
	if key == nil || key.Revoked {
		return ErrSignatureInvalid
	}
	now := verifier.policy.Now().UTC()
	if !key.NotBefore.IsZero() && now.Before(key.NotBefore) {
		return ErrSignatureInvalid
	}
	if !key.NotAfter.IsZero() && now.After(key.NotAfter) {
		return ErrSignatureInvalid
	}
	signature, err := base64.StdEncoding.DecodeString(manifest.Signature)
	if err != nil || len(signature) != ed25519.SignatureSize {
		return ErrSignatureInvalid
	}
	if !ed25519.Verify(key.PublicKey, CanonicalManifest(manifest), signature) {
		return ErrSignatureInvalid
	}
	return nil
}

// EmbeddedKeyring returns the compiled-in public verification keys and
// policy. Tests and diagnostics can inspect it; the server never exposes it
// through the API.
func EmbeddedKeyring() (Keyring, Policy, error) {
	ring, err := ParseKeyringJSON([]byte(embeddedPublicKeysJSON()))
	if err != nil || len(ring.Keys) == 0 {
		return Keyring{}, Policy{}, fmt.Errorf("%w: embedded keyring", ErrInvalidKeyring)
	}
	policy := Policy{MinimumVersion: embeddedMinimumVersion()}
	if _, _, ok := parseVersion(policy.MinimumVersion); !ok {
		return Keyring{}, Policy{}, fmt.Errorf("%w: embedded minimum version", ErrInvalidKeyring)
	}
	return ring, policy, nil
}

package update

import "github.com/mirivlad/MIRV/agent/internal/protocol"

// Embedded update verification policy. Only public verification keys live
// here; private signing keys are held offline or in CI secret custody and are
// never built into the agent, the server image, the database or logs.
//
// Rotation: add the new public key with not_before before its first signed
// release while keeping the previous key active (overlap), update the
// minimum version when an older release becomes vulnerable, and mark a
// compromised key revoked. After the overlap ends set not_after on the old key.
//
// Release builds may inject the production public keyring and security floor
// with -X github.com/mirivlad/MIRV/agent/internal/update.embeddedPublicKeysOverride
// and -X ...embeddedMinimumVersionOverride without storing private keys in the
// repository. Invalid overrides fail closed. The committed key below is a
// public placeholder that matches no private key until the owner provisions
// the release signing key.
const defaultEmbeddedPublicKeysJSON = `[
  {
    "key_id": "mirv-agent-2026-01",
    "public_key": "qoDi6R+CA8+RUxiRGx3XFOcNhPFxTq/SCOhKGyrqE7k=",
    "not_before": "2026-01-01T00:00:00Z"
  }
]`

const defaultEmbeddedMinimumVersion = "0.5.0"

var (
	embeddedPublicKeysOverride     string
	embeddedMinimumVersionOverride string
)

func embeddedPublicKeysJSON() string {
	if embeddedPublicKeysOverride != "" {
		return embeddedPublicKeysOverride
	}
	return defaultEmbeddedPublicKeysJSON
}

func embeddedMinimumVersion() string {
	if embeddedMinimumVersionOverride != "" {
		return embeddedMinimumVersionOverride
	}
	return defaultEmbeddedMinimumVersion
}

var defaultVerifier Verifier = buildDefaultVerifier()

func buildDefaultVerifier() Verifier {
	ring, policy, err := EmbeddedKeyring()
	if err != nil {
		return VerifierFunc(func(protocol.UpdateManifest) error {
			return ErrVerificationUnavailable
		})
	}
	verifier, err := NewEd25519Verifier(ring, policy)
	if err != nil {
		return VerifierFunc(func(protocol.UpdateManifest) error {
			return ErrVerificationUnavailable
		})
	}
	return verifier
}

// DefaultVerifier returns the built-in Ed25519 verifier with embedded public
// keys, rotation windows and the security version floor.
func DefaultVerifier() Verifier {
	return defaultVerifier
}

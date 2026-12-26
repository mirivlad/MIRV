// Command mirv-agentsign creates offline/CI-held Ed25519 signing keys and
// signs MIRV Agent release manifest entries. Private keys are read only from
// a protected local file and are never printed, logged or embedded.
package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"time"

	"github.com/mirivlad/MIRV/agent/internal/protocol"
	"github.com/mirivlad/MIRV/agent/internal/update"
)

const (
	maxArtifactSize = 128 * 1024 * 1024
	maxKeyFileSize  = 1024
	maxManifestSize = 1024 * 1024
)

var keyIDPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$`)
var releaseVersionPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)
var releaseArtifactPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,254}$`)

type keyringEntry struct {
	KeyID     string `json:"key_id"`
	PublicKey string `json:"public_key"`
	NotBefore string `json:"not_before,omitempty"`
	NotAfter  string `json:"not_after,omitempty"`
}

type releaseEntry struct {
	Version     string `json:"version"`
	Artifact    string `json:"artifact"`
	OS          string `json:"os"`
	Arch        string `json:"arch"`
	SHA256      string `json:"sha256"`
	Size        int64  `json:"size"`
	MinVersion  string `json:"min_version"`
	KeyID       string `json:"key_id"`
	Signature   string `json:"signature"`
	PublishedAt string `json:"published_at"`
}

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(arguments []string, stdout, stderr io.Writer) int {
	if len(arguments) == 0 {
		fmt.Fprintln(stderr, "usage: mirv-agentsign <keygen|public-key|sign|verify> [flags]")
		return 2
	}
	switch arguments[0] {
	case "keygen":
		return runKeygen(arguments[1:], stdout, stderr)
	case "public-key":
		return runPublicKey(arguments[1:], stdout, stderr)
	case "sign":
		return runSign(arguments[1:], stdout, stderr)
	case "verify":
		return runVerify(arguments[1:], stdout, stderr)
	default:
		fmt.Fprintln(stderr, "unknown command")
		return 2
	}
}

var errInvalidKey = errors.New("invalid signing key")

func runKeygen(arguments []string, stdout, stderr io.Writer) int {
	flags := flag.NewFlagSet("keygen", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	keyID := flags.String("key-id", "", "unique public key id")
	privateKeyPath := flags.String("private-key", "", "new private key file (must not exist)")
	notBefore := flags.String("not-before", "", "optional RFC3339 key validity start")
	notAfter := flags.String("not-after", "", "optional RFC3339 key validity end")
	if err := flags.Parse(arguments); err != nil || *keyID == "" || *privateKeyPath == "" || flags.NArg() != 0 {
		return usageError(stderr, "usage: mirv-agentsign keygen --key-id ID --private-key PATH [--not-before RFC3339] [--not-after RFC3339]")
	}
	if !keyIDPattern.MatchString(*keyID) {
		return usageError(stderr, "invalid key id")
	}
	publicKey, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		fmt.Fprintln(stderr, "key generation failed")
		return 1
	}
	entry := keyringEntry{
		KeyID:     *keyID,
		PublicKey: base64.StdEncoding.EncodeToString(publicKey),
		NotBefore: *notBefore,
		NotAfter:  *notAfter,
	}
	raw, err := encodeKeyring(entry)
	if err != nil {
		fmt.Fprintln(stderr, "invalid keyring metadata")
		return 1
	}
	seed := privateKey.Seed()
	encodedKey := base64.StdEncoding.EncodeToString(seed)
	if err := writePrivateKey(*privateKeyPath, encodedKey); err != nil {
		fmt.Fprintln(stderr, "private key write failed")
		return 1
	}
	if _, err := stdout.Write(raw); err != nil {
		fmt.Fprintln(stderr, "keyring output failed")
		return 1
	}
	return 0
}

func runPublicKey(arguments []string, stdout, stderr io.Writer) int {
	flags := flag.NewFlagSet("public-key", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	keyID := flags.String("key-id", "", "unique public key id")
	privateKeyPath := flags.String("private-key", "", "private key file")
	notBefore := flags.String("not-before", "", "optional RFC3339 key validity start")
	notAfter := flags.String("not-after", "", "optional RFC3339 key validity end")
	if err := flags.Parse(arguments); err != nil || *keyID == "" || *privateKeyPath == "" || flags.NArg() != 0 {
		return usageError(stderr, "usage: mirv-agentsign public-key --key-id ID --private-key PATH [--not-before RFC3339] [--not-after RFC3339]")
	}
	if !keyIDPattern.MatchString(*keyID) {
		return usageError(stderr, "invalid key id")
	}
	privateKey, err := readPrivateKey(*privateKeyPath)
	if err != nil {
		fmt.Fprintln(stderr, "invalid signing key")
		return 1
	}
	publicKey := privateKey.Public().(ed25519.PublicKey)
	entry := keyringEntry{
		KeyID:     *keyID,
		PublicKey: base64.StdEncoding.EncodeToString(publicKey),
		NotBefore: *notBefore,
		NotAfter:  *notAfter,
	}
	if err := writeKeyring(stdout, entry); err != nil {
		fmt.Fprintln(stderr, "keyring output failed")
		return 1
	}
	return 0
}

func runSign(arguments []string, stdout, stderr io.Writer) int {
	flags := flag.NewFlagSet("sign", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	privateKeyPath := flags.String("private-key", "", "private key file")
	keyID := flags.String("key-id", "", "public key id")
	artifactFile := flags.String("artifact-file", "", "artifact bytes to sign")
	artifact := flags.String("artifact", "", "artifact filename")
	version := flags.String("version", "", "artifact semver")
	osName := flags.String("os", "", "target OS")
	arch := flags.String("arch", "", "target architecture")
	minVersion := flags.String("min-version", "", "minimum source agent version")
	publishedAt := flags.String("published-at", "", "optional RFC3339Nano publication timestamp")
	if err := flags.Parse(arguments); err != nil || *privateKeyPath == "" || *keyID == "" || *artifactFile == "" ||
		*artifact == "" || *version == "" || *osName == "" || *arch == "" || *minVersion == "" || flags.NArg() != 0 {
		return usageError(stderr, "usage: mirv-agentsign sign --private-key PATH --key-id ID --artifact-file PATH --artifact NAME --version V --os OS --arch ARCH --min-version V [--published-at RFC3339Nano]")
	}
	privateKey, err := readPrivateKey(*privateKeyPath)
	if err != nil {
		fmt.Fprintln(stderr, "invalid signing key")
		return 1
	}
	info, err := os.Stat(*artifactFile)
	if err != nil || !info.Mode().IsRegular() || info.Size() < 1 || info.Size() > maxArtifactSize {
		fmt.Fprintln(stderr, "artifact file unavailable")
		return 1
	}
	file, err := os.Open(*artifactFile)
	if err != nil {
		fmt.Fprintln(stderr, "artifact file unavailable")
		return 1
	}
	defer file.Close()
	hash := sha256.New()
	written, err := io.Copy(hash, io.LimitReader(file, maxArtifactSize+1))
	if err != nil || written != info.Size() {
		fmt.Fprintln(stderr, "artifact read failed")
		return 1
	}
	manifest := protocol.UpdateManifest{
		Version: *version, Artifact: *artifact, OS: *osName, Arch: *arch,
		SHA256: hex.EncodeToString(hash.Sum(nil)), Size: written,
		MinVersion: *minVersion, KeyID: *keyID,
	}
	signature, err := update.SignManifest(privateKey, manifest)
	if err != nil {
		fmt.Fprintln(stderr, "signing failed")
		return 1
	}
	manifest.Signature = signature
	if err := manifest.Validate(); err != nil {
		fmt.Fprintln(stderr, "invalid release metadata")
		return 1
	}
	published := *publishedAt
	if published == "" {
		published = time.Now().UTC().Format(time.RFC3339Nano)
	} else if _, err := time.Parse(time.RFC3339Nano, published); err != nil {
		fmt.Fprintln(stderr, "invalid published-at timestamp")
		return 1
	}
	release := releaseEntry{
		Version: manifest.Version, Artifact: manifest.Artifact, OS: manifest.OS, Arch: manifest.Arch,
		SHA256: manifest.SHA256, Size: manifest.Size, MinVersion: manifest.MinVersion,
		KeyID: manifest.KeyID, Signature: manifest.Signature, PublishedAt: published,
	}
	raw, err := json.Marshal(release)
	if err != nil {
		fmt.Fprintln(stderr, "manifest output failed")
		return 1
	}
	if _, err := stdout.Write(append(raw, '\n')); err != nil {
		fmt.Fprintln(stderr, "manifest output failed")
		return 1
	}
	return 0
}

type releaseManifestFile struct {
	SchemaVersion int            `json:"schema_version"`
	Releases      []releaseEntry `json:"releases"`
}

func runVerify(arguments []string, stdout, stderr io.Writer) int {
	flags := flag.NewFlagSet("verify", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	keyringPath := flags.String("keyring", "", "public keyring JSON file")
	manifestPath := flags.String("manifest", "", "signed release manifest JSON file")
	artifactsDir := flags.String("artifacts", "", "optional directory containing version/artifact files")
	expectedVersion := flags.String("expected-version", "", "optional required release version")
	if err := flags.Parse(arguments); err != nil || *keyringPath == "" || *manifestPath == "" || flags.NArg() != 0 {
		return usageError(stderr, "usage: mirv-agentsign verify --keyring PATH --manifest PATH [--artifacts DIR] [--expected-version V]")
	}
	keyringRaw, err := os.ReadFile(*keyringPath)
	if err != nil || len(keyringRaw) > 64*1024 {
		fmt.Fprintln(stderr, "invalid keyring")
		return 1
	}
	ring, err := update.ParseKeyringJSON(keyringRaw)
	if err != nil || len(ring.Keys) == 0 {
		fmt.Fprintln(stderr, "invalid keyring")
		return 1
	}
	verifier, err := update.NewEd25519Verifier(ring, update.Policy{})
	if err != nil {
		fmt.Fprintln(stderr, "invalid keyring")
		return 1
	}
	info, err := os.Stat(*manifestPath)
	if err != nil || !info.Mode().IsRegular() || info.Size() < 1 || info.Size() > maxManifestSize {
		fmt.Fprintln(stderr, "invalid manifest")
		return 1
	}
	manifestRaw, err := os.ReadFile(*manifestPath)
	if err != nil || int64(len(manifestRaw)) != info.Size() {
		fmt.Fprintln(stderr, "invalid manifest")
		return 1
	}
	parsed, err := parseReleaseManifest(manifestRaw)
	if err != nil {
		fmt.Fprintln(stderr, "invalid manifest")
		return 1
	}
	for _, release := range parsed.Releases {
		if *expectedVersion != "" && release.Version != *expectedVersion {
			fmt.Fprintln(stderr, "expected version mismatch")
			return 1
		}
		manifest := protocol.UpdateManifest{
			Version: release.Version, Artifact: release.Artifact, OS: release.OS, Arch: release.Arch,
			SHA256: release.SHA256, Size: release.Size, MinVersion: release.MinVersion,
			KeyID: release.KeyID, Signature: release.Signature,
		}
		if manifest.Validate() != nil || verifier.Verify(manifest) != nil {
			fmt.Fprintln(stderr, "manifest signature invalid")
			return 1
		}
		if *artifactsDir != "" {
			if !verifyReleaseArtifact(*artifactsDir, release) {
				fmt.Fprintln(stderr, "release artifact verification failed")
				return 1
			}
		}
	}
	fmt.Fprintf(stdout, "verified %d release entries\n", len(parsed.Releases))
	return 0
}

func parseReleaseManifest(raw []byte) (releaseManifestFile, error) {
	var parsed releaseManifestFile
	decoder := json.NewDecoder(strings.NewReader(string(raw)))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&parsed); err != nil {
		return releaseManifestFile{}, err
	}
	var trailing any
	if err := decoder.Decode(&trailing); !errors.Is(err, io.EOF) {
		return releaseManifestFile{}, errors.New("trailing manifest data")
	}
	if parsed.SchemaVersion != 1 || len(parsed.Releases) == 0 || len(parsed.Releases) > 256 {
		return releaseManifestFile{}, errors.New("invalid manifest metadata")
	}
	seen := make(map[string]bool, len(parsed.Releases))
	for _, release := range parsed.Releases {
		if !releaseVersionPattern.MatchString(release.Version) || !releaseArtifactPattern.MatchString(release.Artifact) {
			return releaseManifestFile{}, errors.New("invalid release path metadata")
		}
		if release.PublishedAt == "" || len(release.PublishedAt) > 64 {
			return releaseManifestFile{}, errors.New("invalid published timestamp")
		}
		if _, err := time.Parse(time.RFC3339Nano, release.PublishedAt); err != nil {
			return releaseManifestFile{}, err
		}
		key := release.Version + "/" + release.Artifact
		if seen[key] {
			return releaseManifestFile{}, errors.New("duplicate release entry")
		}
		seen[key] = true
	}
	return parsed, nil
}

func verifyReleaseArtifact(root string, release releaseEntry) bool {
	path := filepath.Join(root, release.Version, release.Artifact)
	info, err := os.Stat(path)
	if err != nil || !info.Mode().IsRegular() || info.Size() != release.Size {
		return false
	}
	file, err := os.Open(path)
	if err != nil {
		return false
	}
	defer file.Close()
	hash := sha256.New()
	written, err := io.Copy(hash, io.LimitReader(file, maxArtifactSize+1))
	if err != nil || written != info.Size() || written > maxArtifactSize {
		return false
	}
	return hex.EncodeToString(hash.Sum(nil)) == release.SHA256
}

func usageError(stderr io.Writer, message string) int {
	fmt.Fprintln(stderr, message)
	return 2
}

func writePrivateKey(path, encoded string) error {
	handle, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	if _, err := handle.WriteString(encoded + "\n"); err != nil {
		_ = handle.Close()
		_ = os.Remove(path)
		return err
	}
	if err := handle.Sync(); err != nil {
		_ = handle.Close()
		_ = os.Remove(path)
		return err
	}
	if err := handle.Close(); err != nil {
		_ = os.Remove(path)
		return err
	}
	if runtime.GOOS != "windows" {
		return os.Chmod(path, 0600)
	}
	return nil
}

func readPrivateKey(path string) (ed25519.PrivateKey, error) {
	info, err := os.Stat(path)
	if err != nil || !info.Mode().IsRegular() || info.Size() < 1 || info.Size() > maxKeyFileSize {
		return nil, errInvalidKey
	}
	if runtime.GOOS != "windows" && info.Mode().Perm()&0077 != 0 {
		return nil, errInvalidKey
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, errInvalidKey
	}
	decoded, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(raw)))
	if err != nil || len(decoded) != ed25519.SeedSize {
		return nil, errInvalidKey
	}
	return ed25519.NewKeyFromSeed(decoded), nil
}

func writeKeyring(stdout io.Writer, entry keyringEntry) error {
	raw, err := encodeKeyring(entry)
	if err != nil {
		return err
	}
	_, err = stdout.Write(raw)
	return err
}

func encodeKeyring(entry keyringEntry) ([]byte, error) {
	raw, err := json.Marshal([]keyringEntry{entry})
	if err != nil {
		return nil, err
	}
	raw = append(raw, '\n')
	if _, err := update.ParseKeyringJSON(raw); err != nil {
		return nil, err
	}
	return raw, nil
}

// SPDX-License-Identifier: AGPL-3.0-or-later
package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
)

//go:embed agent_artifacts
var agentArtifactEmbed embed.FS

var (
	agentEmbeddedArtifactFS fs.FS = mustAgentArtifactSub()
	agentArtifactVersionRx        = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)
	agentArtifactNameRx           = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,254}$`)
	agentArtifactPlatformRx       = regexp.MustCompile(`^[a-z0-9_.-]{1,64}$`)
	agentArtifactSHA256Rx         = regexp.MustCompile(`^[0-9a-f]{64}$`)
)

func mustAgentArtifactSub() fs.FS {
	sub, err := fs.Sub(agentArtifactEmbed, "agent_artifacts")
	if err != nil {
		panic(err)
	}
	return sub
}

type agentArtifactRelease struct {
	Version     string `json:"version"`
	Artifact    string `json:"artifact"`
	OS          string `json:"os"`
	Arch        string `json:"arch"`
	SHA256      string `json:"sha256"`
	Size        int64  `json:"size"`
	MinVersion  string `json:"min_version"`
	PublishedAt string `json:"published_at"`
}

type agentManifest struct {
	SchemaVersion int                    `json:"schema_version"`
	Releases      []agentArtifactRelease `json:"releases"`
}

type agentArtifactCatalog struct {
	Manifest       []byte
	ManifestSHA256 []byte
	Releases       []agentArtifactRelease
	ReleasesJSON   []byte
	ByKey          map[string]agentArtifactRelease
}

var (
	agentArtifactsOnce sync.Once
	agentArtifacts     agentArtifactCatalog
	agentArtifactsErr  error
)

func loadAgentArtifacts() (*agentArtifactCatalog, error) {
	agentArtifactsOnce.Do(func() {
		manifest, err := fs.ReadFile(agentEmbeddedArtifactFS, "manifest.json")
		if err != nil {
			agentArtifactsErr = fmt.Errorf("read embedded agent manifest: %w", err)
			return
		}
		var parsed agentManifest
		dec := json.NewDecoder(bytes.NewReader(manifest))
		dec.DisallowUnknownFields()
		if err = dec.Decode(&parsed); err != nil {
			agentArtifactsErr = fmt.Errorf("parse embedded agent manifest: %w", err)
			return
		}
		if err = dec.Decode(new(any)); !errors.Is(err, io.EOF) {
			agentArtifactsErr = errors.New("trailing data in embedded agent manifest")
			return
		}
		if parsed.SchemaVersion != 1 || len(parsed.Releases) > 256 {
			agentArtifactsErr = errors.New("unsupported embedded agent manifest")
			return
		}
		if parsed.Releases == nil {
			parsed.Releases = []agentArtifactRelease{}
		}
		byKey := make(map[string]agentArtifactRelease, len(parsed.Releases))
		for i := range parsed.Releases {
			r := &parsed.Releases[i]
			if !agentArtifactVersionRx.MatchString(r.Version) || !agentArtifactNameRx.MatchString(r.Artifact) ||
				!agentArtifactPlatformRx.MatchString(r.OS) || !agentArtifactPlatformRx.MatchString(r.Arch) ||
				!agentArtifactSHA256Rx.MatchString(r.SHA256) || r.Size < 1 || r.Size > 134217728 ||
				r.MinVersion == "" || len(r.MinVersion) > 64 || len(r.PublishedAt) < 1 || len(r.PublishedAt) > 64 {
				agentArtifactsErr = fmt.Errorf("invalid embedded agent release metadata")
				return
			}
			if _, err := time.Parse(time.RFC3339Nano, r.PublishedAt); err != nil {
				agentArtifactsErr = errors.New("invalid embedded agent release timestamp")
				return
			}
			key := r.Version + "/" + r.Artifact
			if _, exists := byKey[key]; exists {
				agentArtifactsErr = errors.New("duplicate embedded agent release")
				return
			}
			data, err := fs.ReadFile(agentEmbeddedArtifactFS, key)
			if err != nil {
				agentArtifactsErr = fmt.Errorf("missing embedded agent artifact: %s", key)
				return
			}
			if int64(len(data)) != r.Size {
				agentArtifactsErr = fmt.Errorf("embedded agent artifact size mismatch: %s", key)
				return
			}
			digest := sha256.Sum256(data)
			if !strings.EqualFold(hex.EncodeToString(digest[:]), r.SHA256) {
				agentArtifactsErr = fmt.Errorf("embedded agent artifact checksum mismatch: %s", key)
				return
			}
			byKey[key] = *r
		}
		releasesJSON, err := json.Marshal(parsed.Releases)
		if err != nil {
			agentArtifactsErr = err
			return
		}
		manifestSHA := sha256.Sum256(manifest)
		agentArtifacts = agentArtifactCatalog{
			Manifest: manifest, ManifestSHA256: manifestSHA[:], Releases: parsed.Releases,
			ReleasesJSON: releasesJSON, ByKey: byKey,
		}
	})
	if agentArtifactsErr != nil {
		return nil, agentArtifactsErr
	}
	return &agentArtifacts, nil
}

func resetAgentArtifactsForTest(root fs.FS) {
	agentEmbeddedArtifactFS = root
	agentArtifactsOnce = sync.Once{}
	agentArtifacts = agentArtifactCatalog{}
	agentArtifactsErr = nil
}

func (s *identity) agentPublicRateLimit(w http.ResponseWriter, r *http.Request, kind string) bool {
	bucket := s.agentRemoteIP(r) + ":" + kind
	if len(bucket) > 200 {
		bucket = bucket[:200]
	}
	var allowed bool
	if err := s.pool.QueryRow(r.Context(), "SELECT mirv_agent.public_artifact_request($1)", bucket).Scan(&allowed); err != nil {
		kbError(w, err)
		return false
	}
	if !allowed {
		w.Header().Set("Retry-After", "60")
		failure(w, 429, "rate_limited")
		return false
	}
	return true
}

func serveAgentBytes(w http.ResponseWriter, r *http.Request, data []byte, contentType, cacheControl string, extra map[string]string) {
	digest := sha256.Sum256(data)
	etag := `"` + hex.EncodeToString(digest[:]) + `"`
	w.Header().Set("Content-Type", contentType)
	w.Header().Set("Content-Length", strconv.Itoa(len(data)))
	w.Header().Set("ETag", etag)
	w.Header().Set("Cache-Control", cacheControl)
	w.Header().Set("X-Content-Type-Options", "nosniff")
	for k, v := range extra {
		w.Header().Set(k, v)
	}
	if r.Header.Get("If-None-Match") == etag {
		w.WriteHeader(http.StatusNotModified)
		return
	}
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(data)
}

func (s *identity) registerAgentArtifacts(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/v1/mirv-agent/artifacts/manifest.json", s.agentArtifactManifest)
	mux.HandleFunc("GET /api/v1/mirv-agent/artifacts/install.sh", s.agentArtifactInstallScript("install.sh", "text/x-shellscript; charset=utf-8"))
	mux.HandleFunc("GET /api/v1/mirv-agent/artifacts/install.ps1", s.agentArtifactInstallScript("install.ps1", "text/plain; charset=utf-8"))
	mux.HandleFunc("GET /api/v1/mirv-agent/artifacts/{version}/{artifact}", s.agentPublicArtifact)
	mux.HandleFunc("GET /api/v1/mirv-agent/install-options", s.agentInstallOptions)
	mux.HandleFunc("GET /api/v1/mirv-agent/install-packages/{variant}", s.agentPublicInstallPackage)
}

func (s *identity) agentArtifactManifest(w http.ResponseWriter, r *http.Request) {
	if !s.agentPublicRateLimit(w, r, "manifest") {
		return
	}
	cat, err := loadAgentArtifacts()
	if err != nil {
		failure(w, 503, "unavailable")
		return
	}
	serveAgentBytes(w, r, cat.Manifest, "application/json; charset=utf-8", "no-cache", nil)
}

func (s *identity) agentArtifactInstallScript(name, contentType string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !s.agentPublicRateLimit(w, r, "script") {
			return
		}
		data, err := fs.ReadFile(agentEmbeddedArtifactFS, name)
		if err != nil {
			failure(w, 404, "not_found")
			return
		}
		serveAgentBytes(w, r, data, contentType, "public, max-age=300", map[string]string{
			"Content-Disposition": `inline; filename="` + name + `"`,
		})
	}
}

func readAgentArtifactFile(cat *agentArtifactCatalog, version, artifact, expectedSHA string, expectedSize int64) ([]byte, error) {
	r, ok := cat.ByKey[version+"/"+artifact]
	if !ok || r.SHA256 != expectedSHA || r.Size != expectedSize {
		return nil, errors.New("artifact unavailable")
	}
	data, err := fs.ReadFile(agentEmbeddedArtifactFS, version+"/"+artifact)
	if err != nil {
		return nil, errors.New("artifact unavailable")
	}
	if int64(len(data)) != expectedSize {
		return nil, errors.New("artifact integrity failure")
	}
	digest := sha256.Sum256(data)
	if hex.EncodeToString(digest[:]) != expectedSHA {
		return nil, errors.New("artifact integrity failure")
	}
	return data, nil
}

func (s *identity) agentPublicArtifact(w http.ResponseWriter, r *http.Request) {
	version, artifact := r.PathValue("version"), r.PathValue("artifact")
	if !agentArtifactVersionRx.MatchString(version) || !agentArtifactNameRx.MatchString(artifact) {
		failure(w, 400, "invalid_input")
		return
	}
	if !s.agentPublicRateLimit(w, r, "artifact") {
		return
	}
	cat, err := loadAgentArtifacts()
	if err != nil {
		failure(w, 503, "unavailable")
		return
	}
	release, ok := cat.ByKey[version+"/"+artifact]
	if !ok {
		failure(w, 404, "not_found")
		return
	}
	data, err := readAgentArtifactFile(cat, version, artifact, release.SHA256, release.Size)
	if err != nil {
		failure(w, 503, "unavailable")
		return
	}
	serveAgentBytes(w, r, data, "application/octet-stream", "public, max-age=31536000, immutable", map[string]string{
		"Content-Disposition": `attachment; filename="` + artifact + `"`,
		"X-MIRV-SHA256":       release.SHA256,
		"X-MIRV-Version":      release.Version,
	})
}

func (s *identity) agentUpdateDownload(w http.ResponseWriter, r *http.Request) {
	p, ok := s.agentAuth(w, r)
	if !ok {
		return
	}
	requestID, artifact := r.PathValue("request_id"), r.PathValue("artifact")
	if !orgIDPattern.MatchString(requestID) || !agentArtifactNameRx.MatchString(artifact) {
		failure(w, 400, "invalid_input")
		return
	}
	var raw json.RawMessage
	if err := s.pool.QueryRow(r.Context(), "SELECT mirv_agent.artifact_for_update($1,$2::uuid,$3)",
		p.digest, requestID, artifact).Scan(&raw); err != nil {
		kbError(w, err)
		return
	}
	var release agentArtifactRelease
	if err := json.Unmarshal(raw, &release); err != nil || !agentArtifactVersionRx.MatchString(release.Version) ||
		!agentArtifactNameRx.MatchString(release.Artifact) || release.Artifact != artifact ||
		!agentArtifactSHA256Rx.MatchString(release.SHA256) || release.Size < 1 || release.Size > 134217728 {
		failure(w, 503, "unavailable")
		return
	}
	cat, err := loadAgentArtifacts()
	if err != nil {
		failure(w, 503, "unavailable")
		return
	}
	data, err := readAgentArtifactFile(cat, release.Version, release.Artifact, release.SHA256, release.Size)
	if err != nil {
		failure(w, 404, "not_found")
		return
	}
	digest := sha256.Sum256(data)
	etag := `"` + hex.EncodeToString(digest[:]) + `"`
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Length", strconv.Itoa(len(data)))
	w.Header().Set("ETag", etag)
	w.Header().Set("X-MIRV-SHA256", release.SHA256)
	w.Header().Set("X-MIRV-Version", release.Version)
	w.Header().Set("Content-Disposition", `attachment; filename="`+release.Artifact+`"`)
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	if r.Header.Get("If-None-Match") == etag {
		w.WriteHeader(http.StatusNotModified)
		return
	}
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(data)
}

func (s *identity) agentAdminArtifacts(w http.ResponseWriter, r *http.Request) {
	_, digest, ok := s.session(w, r)
	if !ok {
		return
	}
	_ = digest
	cat, err := loadAgentArtifacts()
	if err != nil {
		failure(w, 503, "unavailable")
		return
	}
	var releases json.RawMessage
	if err = s.pool.QueryRow(r.Context(), "SELECT mirv_agent.artifact_list()").Scan(&releases); err != nil {
		kbError(w, err)
		return
	}
	jsonResponse(w, 200, map[string]any{
		"releases":        releases,
		"manifest_sha256": hex.EncodeToString(cat.ManifestSHA256),
		"embedded_count":  len(cat.Releases),
	})
}

func (s *identity) agentAdminArtifactsSync(w http.ResponseWriter, r *http.Request) {
	if !s.mutation(w, r) {
		return
	}
	u, digest, ok := s.session(w, r)
	if !ok {
		return
	}
	if !u.InstanceAdmin {
		failure(w, 403, "forbidden")
		return
	}
	cat, err := loadAgentArtifacts()
	if err != nil {
		failure(w, 503, "unavailable")
		return
	}
	var inserted int
	if err = s.pool.QueryRow(r.Context(), "SELECT mirv_agent.artifact_sync_admin($1,$2,$3::jsonb)",
		digest, cat.ManifestSHA256, cat.ReleasesJSON).Scan(&inserted); err != nil {
		kbError(w, err)
		return
	}
	jsonResponse(w, 200, map[string]any{
		"inserted":        inserted,
		"manifest_sha256": hex.EncodeToString(cat.ManifestSHA256),
	})
}

func (s *identity) syncEmbeddedArtifacts(ctx context.Context) error {
	cat, err := loadAgentArtifacts()
	if err != nil {
		return err
	}
	var inserted int
	if err := s.pool.QueryRow(ctx, "SELECT mirv_agent.artifact_sync($1,$2::jsonb)",
		cat.ManifestSHA256, cat.ReleasesJSON).Scan(&inserted); err != nil {
		return err
	}
	return nil
}

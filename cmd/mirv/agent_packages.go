// SPDX-License-Identifier: AGPL-3.0-or-later
package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"net/http"
	"strconv"
	"strings"
)

type agentPackageVariant struct {
	ID     string
	OS     string
	Arch   string
	Format string
	Legacy bool
}

var agentPackageVariants = []agentPackageVariant{
	{ID: "linux-deb-amd64", OS: "linux", Arch: "amd64", Format: "deb"},
	{ID: "linux-deb-arm64", OS: "linux", Arch: "arm64", Format: "deb"},
	{ID: "linux-rpm-amd64", OS: "linux", Arch: "amd64", Format: "rpm"},
	{ID: "linux-rpm-arm64", OS: "linux", Arch: "arm64", Format: "rpm"},
	{ID: "windows-exe", OS: "windows", Arch: "amd64", Format: "exe"},
	{ID: "windows-msi-modern", OS: "windows", Arch: "amd64", Format: "msi"},
	{ID: "windows-msi-legacy", OS: "windows", Arch: "amd64", Format: "msi", Legacy: true},
}

var errAgentArtifactUnavailable = errors.New("artifact unavailable")

func findAgentPackageVariant(id string) (agentPackageVariant, bool) {
	for _, variant := range agentPackageVariants {
		if variant.ID == id {
			return variant, true
		}
	}
	return agentPackageVariant{}, false
}

func versionCompare(left, right string) int {
	parse := func(value string) (int, int, int, bool, int) {
		rc := 0
		hasRC := false
		main := value
		if index := strings.Index(value, "-rc."); index >= 0 {
			main = value[:index]
			hasRC = true
			rc, _ = strconv.Atoi(value[index+4:])
		}
		parts := strings.Split(main, ".")
		if len(parts) != 3 {
			return 0, 0, 0, false, 0
		}
		a, _ := strconv.Atoi(parts[0])
		b, _ := strconv.Atoi(parts[1])
		c, _ := strconv.Atoi(parts[2])
		return a, b, c, hasRC, rc
	}
	la, lb, lc, lrc, lr := parse(left)
	ra, rb, rc, rrc, rr := parse(right)
	if la != ra {
		return la - ra
	}
	if lb != rb {
		return lb - rb
	}
	if lc != rc {
		return lc - rc
	}
	// A stable release sorts after an rc of the same version.
	if lrc != rrc {
		if lrc {
			return -1
		}
		return 1
	}
	return lr - rr
}

func releaseMatchesVariant(release agentArtifactRelease, variant agentPackageVariant) bool {
	if release.OS != variant.OS || release.Arch != variant.Arch {
		return false
	}
	lower := strings.ToLower(release.Artifact)
	switch variant.Format {
	case "deb":
		return strings.HasSuffix(lower, ".deb")
	case "rpm":
		return strings.HasSuffix(lower, ".rpm")
	case "exe":
		return strings.HasSuffix(lower, ".exe") && strings.HasPrefix(lower, "mirv-agent-setup-")
	case "msi":
		isLegacy := strings.Contains(lower, "legacy")
		return strings.HasSuffix(lower, ".msi") && isLegacy == variant.Legacy
	default:
		return false
	}
}

func selectAgentPackageRelease(cat *agentArtifactCatalog, variant agentPackageVariant) (agentArtifactRelease, bool) {
	var selected agentArtifactRelease
	found := false
	for _, release := range cat.Releases {
		if !releaseMatchesVariant(release, variant) {
			continue
		}
		if !found || versionCompare(release.Version, selected.Version) > 0 {
			selected = release
			found = true
		}
	}
	return selected, found
}

type agentPackageBootstrap struct {
	ServerURL    string `json:"server_url"`
	Key          string `json:"key,omitempty"`
	OS           string `json:"os"`
	Arch         string `json:"arch"`
	OrgID        string `json:"org_id,omitempty"`
	DepartmentID string `json:"department_id,omitempty"`
	LocationID   string `json:"location_id,omitempty"`
}

func encodePackageBootstrap(value agentPackageBootstrap) ([]byte, error) {
	var buffer bytes.Buffer
	encoder := json.NewEncoder(&buffer)
	encoder.SetEscapeHTML(false)
	if err := encoder.Encode(value); err != nil {
		return nil, errors.New("encode package bootstrap failed")
	}
	encoded := bytes.TrimSuffix(buffer.Bytes(), []byte("\n"))
	if len(encoded) == 0 || len(encoded) > agentPackageBootstrapSize {
		return nil, errors.New("package bootstrap too large")
	}
	padded := make([]byte, agentPackageBootstrapSize)
	copy(padded, encoded)
	for index := len(encoded); index < len(padded); index++ {
		padded[index] = ' '
	}
	return padded, nil
}

func packageExtension(format string) string {
	switch format {
	case "deb":
		return ".deb"
	case "rpm":
		return ".rpm"
	case "exe":
		return ".exe"
	case "msi":
		return ".msi"
	default:
		return ""
	}
}

func packageFilename(version, variantID, mode string, variant agentPackageVariant) string {
	return "mirv-agent-" + version + "-" + variantID + "-" + mode + packageExtension(variant.Format)
}

func buildConfiguredAgentPackage(variant agentPackageVariant, serverURL, mode, key, orgID, deptID, locID string) ([]byte, agentArtifactRelease, error) {
	cat, err := loadAgentArtifacts()
	if err != nil {
		return nil, agentArtifactRelease{}, err
	}
	release, ok := selectAgentPackageRelease(cat, variant)
	if !ok {
		return nil, agentArtifactRelease{}, errAgentArtifactUnavailable
	}
	base, err := readAgentArtifactFile(cat, release.Version, release.Artifact, release.SHA256, release.Size)
	if err != nil {
		return nil, agentArtifactRelease{}, err
	}
	padded, err := encodePackageBootstrap(agentPackageBootstrap{
		ServerURL: serverURL, Key: key, OS: variant.OS, Arch: variant.Arch,
		OrgID: orgID, DepartmentID: deptID, LocationID: locID,
	})
	if err != nil {
		return nil, agentArtifactRelease{}, err
	}
	var patched []byte
	switch variant.Format {
	case "deb":
		patched, err = patchAgentDEB(base, padded)
	case "rpm":
		patched, err = patchAgentRPM(base, padded)
	case "exe":
		patched, err = patchAgentEXE(base, padded)
	case "msi":
		patched, err = patchAgentMSI(base, padded)
	default:
		err = errAgentArtifactUnavailable
	}
	if err != nil {
		return nil, agentArtifactRelease{}, err
	}
	return patched, release, nil
}

func (s *identity) agentInstallOptions(w http.ResponseWriter, r *http.Request) {
	if !s.agentPublicRateLimit(w, r, "options") {
		return
	}
	cat, err := loadAgentArtifacts()
	if err != nil {
		failure(w, 503, "unavailable")
		return
	}
	type download struct {
		ID        string `json:"id"`
		OS        string `json:"os"`
		Arch      string `json:"arch"`
		Format    string `json:"format"`
		Available bool   `json:"available"`
		Version   string `json:"version"`
		Href      string `json:"href"`
	}
	downloads := make([]download, 0, len(agentPackageVariants))
	latest := ""
	for _, variant := range agentPackageVariants {
		item := download{ID: variant.ID, OS: variant.OS, Arch: variant.Arch, Format: variant.Format}
		if release, ok := selectAgentPackageRelease(cat, variant); ok {
			item.Available = true
			item.Version = release.Version
			item.Href = "/api/v1/mirv-agent/install-packages/" + variant.ID
			if latest == "" || versionCompare(release.Version, latest) > 0 {
				latest = release.Version
			}
		}
		downloads = append(downloads, item)
	}
	w.Header().Set("Cache-Control", "no-store")
	jsonResponse(w, 200, map[string]any{
		"server_url": s.origin,
		"version":    latest,
		"downloads":  downloads,
	})
}

func (s *identity) agentPublicInstallPackage(w http.ResponseWriter, r *http.Request) {
	variantID := r.PathValue("variant")
	variant, ok := findAgentPackageVariant(variantID)
	if !ok {
		failure(w, 404, "not_found")
		return
	}
	if !s.agentPublicRateLimit(w, r, "package") {
		return
	}
	data, release, err := buildConfiguredAgentPackage(variant, s.origin, "pending", "", "", "", "")
	if errors.Is(err, errAgentArtifactUnavailable) {
		failure(w, 404, "not_found")
		return
	}
	if err != nil {
		failure(w, 503, "unavailable")
		return
	}
	filename := packageFilename(release.Version, variant.ID, "pending", variant)
	serveAgentBytes(w, r, data, "application/octet-stream", "no-store", map[string]string{
		"Content-Disposition": `attachment; filename="` + filename + `"`,
		"Pragma":              "no-cache",
	})
}

func (s *identity) agentConfiguredPackageDownload(w http.ResponseWriter, r *http.Request) {
	if !s.mutation(w, r) {
		return
	}
	_, digest, ok := s.session(w, r)
	if !ok {
		return
	}
	var in struct {
		Variant string `json:"variant"`
		Key     string `json:"key"`
		OrgID   string `json:"org_id"`
	}
	if !agentDecodeJSON(w, r, &in, 16384) {
		return
	}
	variant, ok := findAgentPackageVariant(in.Variant)
	if !ok || in.Key == "" || len([]rune(in.Key)) > 256 {
		failure(w, 400, "invalid_input")
		return
	}
	keyDigest, keyOK := agentTokenDigest(in.Key, "mirvk_")
	if !keyOK {
		failure(w, 400, "invalid_input")
		return
	}
	var orgArg any
	if in.OrgID != "" {
		if !orgIDPattern.MatchString(in.OrgID) {
			failure(w, 400, "invalid_input")
			return
		}
		orgArg = in.OrgID
	}
	var raw json.RawMessage
	if err := s.pool.QueryRow(r.Context(), "SELECT mirv_agent.registration_key_package($1,$2,$3::uuid)", digest, keyDigest, orgArg).Scan(&raw); err != nil {
		kbError(w, err)
		return
	}
	var keyMeta struct {
		ID                  string  `json:"id"`
		Scope               string  `json:"scope"`
		OrgID               *string `json:"org_id"`
		Label               string  `json:"label"`
		BindingDepartmentID *string `json:"binding_department_id"`
		BindingLocationID   *string `json:"binding_location_id"`
	}
	if err := json.Unmarshal(raw, &keyMeta); err != nil {
		failure(w, 503, "unavailable")
		return
	}
	if keyMeta.OrgID == nil {
		failure(w, 400, "organization_required")
		return
	}
	if !orgIDPattern.MatchString(*keyMeta.OrgID) {
		failure(w, 400, "invalid_input")
		return
	}
	orgID := *keyMeta.OrgID
	deptID, locID := "", ""
	if keyMeta.BindingDepartmentID != nil {
		deptID = *keyMeta.BindingDepartmentID
	}
	if keyMeta.BindingLocationID != nil {
		locID = *keyMeta.BindingLocationID
	}
	data, release, err := buildConfiguredAgentPackage(variant, s.origin, "auto", in.Key, orgID, deptID, locID)
	if errors.Is(err, errAgentArtifactUnavailable) {
		failure(w, 404, "not_found")
		return
	}
	if err != nil {
		failure(w, 503, "unavailable")
		return
	}
	filename := packageFilename(release.Version, variant.ID, "auto", variant)
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Length", strconv.Itoa(len(data)))
	w.Header().Set("Content-Disposition", `attachment; filename="`+filename+`"`)
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(data)
}

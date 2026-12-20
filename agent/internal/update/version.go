package update

import (
	"strconv"
	"strings"
)

// IsUpgrade reports whether target is a strictly newer semantic version than
// installed. Both optional leading "v" and 3- or 4-component versions are
// accepted; pre-release versions sort before their release.
func IsUpgrade(installed, target string) bool {
	installedParts, installedPre, okInstalled := parseVersion(installed)
	targetParts, targetPre, okTarget := parseVersion(target)
	if !okInstalled || !okTarget {
		return false
	}
	for index := range installedParts {
		if targetParts[index] != installedParts[index] {
			return targetParts[index] > installedParts[index]
		}
	}
	if targetPre == installedPre {
		return false
	}
	if installedPre == "" {
		return false
	}
	return targetPre == "" || targetPre > installedPre
}

// SatisfiesMinimum reports whether version is at least minimum.
func SatisfiesMinimum(version, minimum string) bool {
	if version == minimum {
		return true
	}
	return IsUpgrade(minimum, version)
}

func parseVersion(value string) ([4]int, string, bool) {
	var parts [4]int
	value = strings.TrimPrefix(strings.TrimSpace(value), "v")
	if value == "" || len(value) > 64 {
		return parts, "", false
	}
	release, prerelease, hasPre := strings.Cut(value, "-")
	components := strings.Split(release, ".")
	if len(components) < 3 || len(components) > 4 {
		return parts, "", false
	}
	for index, component := range components {
		if component == "" || (len(component) > 1 && component[0] == '0') {
			return parts, "", false
		}
		number, err := strconv.Atoi(component)
		if err != nil || number < 0 {
			return parts, "", false
		}
		parts[index] = number
	}
	if hasPre && (prerelease == "" || strings.ContainsAny(prerelease, " \t\r\n")) {
		return parts, "", false
	}
	return parts, prerelease, true
}

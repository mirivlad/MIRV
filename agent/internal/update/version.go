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
	if targetPre == "" {
		return true
	}
	return comparePrerelease(targetPre, installedPre) > 0
}

// comparePrerelease orders pre-release labels: numeric identifiers compare
// numerically, a numeric identifier is lower than an alphanumeric one,
// alphanumeric identifiers compare lexically, and a larger identifier
// set wins when all shared identifiers are equal.
func comparePrerelease(a, b string) int {
	aParts := strings.Split(a, ".")
	bParts := strings.Split(b, ".")
	for index := range aParts {
		if index >= len(bParts) {
			return 1
		}
		if aParts[index] == bParts[index] {
			continue
		}
		aNumber, aErr := strconv.Atoi(aParts[index])
		bNumber, bErr := strconv.Atoi(bParts[index])
		switch {
		case aErr == nil && bErr == nil:
			switch {
			case aNumber < bNumber:
				return -1
			case aNumber > bNumber:
				return 1
			}
			continue
		case aErr == nil:
			return -1
		case bErr == nil:
			return 1
		default:
			if aParts[index] < bParts[index] {
				return -1
			}
			return 1
		}
	}
	if len(aParts) < len(bParts) {
		return -1
	}
	return 0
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

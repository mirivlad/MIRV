package collector

import (
	"encoding/hex"
	"fmt"
	"net"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode"
)

var (
	sensitiveValuePattern = regexp.MustCompile(`(?i)(password|passwd|secret|token|credential|license[_ -]?key|product[_ -]?key|api[_ -]?key)\s*[:=]`)
	uuidPlaceholderZero   = "00000000-0000-0000-0000-000000000000"
	uuidPlaceholderFF     = "ffffffff-ffff-ffff-ffff-ffffffffffff"
)

func stringPtr(value string) *string  { return &value }
func intPtr(value int) *int           { return &value }
func int64Ptr(value int64) *int64     { return &value }
func floatPtr(value float64) *float64 { return &value }
func boolPtr(value bool) *bool        { return &value }

func isPlaceholder(raw string) bool {
	value := strings.ToUpper(strings.TrimSpace(raw))
	if value == "" {
		return true
	}
	switch value {
	case "TO BE FILLED BY O.E.M.", "TO BE FILLED BY OEM", "DEFAULT STRING", "NONE", "N/A", "NA",
		"UNKNOWN", "NOT SPECIFIED", "NOT AVAILABLE", "NOT APPLICABLE", "O.E.M.", "OEM",
		"SYSTEM SERIAL NUMBER", "SYSTEM PRODUCT NAME", "SYSTEM MANUFACTURER", "SYSTEM VERSION",
		"CHASSIS SERIAL NUMBER", "CHASSIS MANUFACTURE", "CHASSIS MANUFACTURER",
		"BASE BOARD SERIAL NUMBER", "BASEBOARD SERIAL NUMBER",
		"NO ASSET TAG", "ASSET TAG", "INVALID", "UNINITIALIZED", "-", "--", "NO DIMM",
		"0123456789", "123456789", "1234567890":
		return true
	}
	if strings.HasPrefix(value, "TO BE FILLED BY") || strings.HasPrefix(value, "FILL BY OEM") {
		return true
	}
	if strings.Trim(value, "0-: ") == "" {
		return true
	}
	if len(value) >= 8 && strings.Trim(value, "0") == "" {
		return true
	}
	if len(value) >= 32 && strings.Trim(value, "F- ") == "" {
		return true
	}
	return false
}

func cleanText(raw string, maximum int) *string {
	if strings.ContainsRune(raw, 0) {
		raw = strings.ReplaceAll(raw, "\x00", "")
	}
	var builder strings.Builder
	space := false
	for _, character := range raw {
		switch {
		case character == '\r' || character == '\n' || character == '\t':
			if !space && builder.Len() > 0 {
				builder.WriteByte(' ')
				space = true
			}
		case character == 0 || character == 0x7f || unicode.IsControl(character):
			continue
		case character == ' ':
			if !space && builder.Len() > 0 {
				builder.WriteByte(' ')
				space = true
			}
		default:
			builder.WriteRune(character)
			space = false
		}
	}
	value := strings.TrimSpace(builder.String())
	if value == "" || isPlaceholder(value) || sensitiveValuePattern.MatchString(value) {
		return nil
	}
	runes := []rune(value)
	if len(runes) > maximum {
		value = strings.TrimSpace(string(runes[:maximum]))
		if value == "" {
			return nil
		}
	}
	return &value
}

func cleanShort(raw string) *string { return cleanText(raw, 255) }

// virtualInterfaceName recognizes common software/container network interfaces
// when sysfs or WMI metadata is incomplete. Physical interfaces keep their own
// names (eth*, enp*, wlp*, etc.) and are never filtered by this heuristic.
func virtualInterfaceName(name string) bool {
	lower := strings.ToLower(strings.TrimSpace(name))
	if lower == "" || lower == "lo" || lower == "loopback" {
		return true
	}
	for _, prefix := range []string{
		"veth", "docker", "br-", "virbr", "vnet", "tun", "tap", "wg", "tailscale", "zt", "bond", "team",
		"vlan", "vxlan", "dummy", "cni", "flannel", "calico", "cilium", "kube", "podman", "lxcbr", "lxdbr",
		"isatap", "teredo", "pseudo", "vethernet", "vmware", "vbox", "hyper-v", "wsl",
	} {
		if strings.HasPrefix(lower, prefix) {
			return true
		}
	}
	for _, fragment := range []string{"virtual", "docker", "veth", "vmware", "hyper-v", "loopback", "kernel debug", "wi-fi direct"} {
		if strings.Contains(lower, fragment) {
			return true
		}
	}
	return false
}

func cleanMessage(raw string) string {
	value := strings.Join(strings.Fields(strings.ReplaceAll(raw, "\x00", "")), " ")
	if len([]rune(value)) > 1024 {
		value = string([]rune(value)[:1024])
	}
	return value
}

func parseUnsigned(raw string) (uint64, bool) {
	value := strings.TrimSpace(raw)
	if value == "" {
		return 0, false
	}
	number, err := strconv.ParseUint(value, 10, 64)
	if err != nil {
		return 0, false
	}
	return number, true
}

func parsePositiveInt(raw string) *int {
	number, ok := parseUnsigned(raw)
	if !ok || number == 0 || number > 1<<30 {
		return nil
	}
	value := int(number)
	return &value
}

func parseNonNegativeInt(raw string) *int {
	number, ok := parseUnsigned(raw)
	if !ok || number > 1<<30 || number == 0 {
		return nil
	}
	value := int(number)
	return &value
}

func parseNonNegativeInt64(raw string) *int64 {
	number, ok := parseUnsigned(raw)
	if !ok || number == 0 || number > 1<<63-1 {
		return nil
	}
	value := int64(number)
	return &value
}

func parsePositiveFloat(raw string) *float64 {
	value := strings.TrimSpace(raw)
	if value == "" {
		return nil
	}
	number, err := strconv.ParseFloat(value, 64)
	if err != nil || number <= 0 {
		return nil
	}
	return &number
}

func normalizeUUID(raw string) *string {
	candidate := strings.TrimSpace(raw)
	if candidate == "" {
		return nil
	}
	if len(candidate) == 36 {
		if _, err := hex.DecodeString(strings.ReplaceAll(candidate, "-", "")); err == nil {
			lower := strings.ToLower(candidate)
			if lower == uuidPlaceholderZero || lower == uuidPlaceholderFF || isPlaceholder(lower) {
				return nil
			}
			return &lower
		}
	}
	if len(candidate) == 32 {
		if _, err := hex.DecodeString(candidate); err == nil {
			return normalizeUUID(candidate[0:8] + "-" + candidate[8:12] + "-" + candidate[12:16] + "-" + candidate[16:20] + "-" + candidate[20:32])
		}
	}
	return cleanShort(candidate)
}

func smbiosUUID(raw []byte) *string {
	if len(raw) < 16 {
		return nil
	}
	formatted := make([]byte, 16)
	copy(formatted, raw[:16])
	formatted[0], formatted[3] = formatted[3], formatted[0]
	formatted[1], formatted[2] = formatted[2], formatted[1]
	formatted[4], formatted[5] = formatted[5], formatted[4]
	formatted[6], formatted[7] = formatted[7], formatted[6]
	encoded := hex.EncodeToString(formatted)
	return normalizeUUID(encoded)
}

func normalizeMAC(raw string) *string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || isPlaceholder(trimmed) {
		return nil
	}
	mac, err := net.ParseMAC(trimmed)
	if err != nil || len(mac) == 0 {
		return nil
	}
	if len(mac) == 6 {
		allZero, allFF := true, true
		for _, b := range mac {
			if b != 0 {
				allZero = false
			}
			if b != 0xff {
				allFF = false
			}
		}
		if allZero || allFF {
			return nil
		}
	}
	parts := make([]string, len(mac))
	for i, b := range mac {
		parts[i] = fmt.Sprintf("%02x", b)
	}
	value := strings.Join(parts, ":")
	return &value
}

func validDate(value string) bool {
	_, err := time.Parse("2006-01-02", value)
	return err == nil
}

func normalizeDate(raw string) *string {
	value := strings.TrimSpace(raw)
	if value == "" || isPlaceholder(value) {
		return nil
	}
	if len(value) > 10 && value[4] == '-' && value[7] == '-' {
		value = value[:10]
	}
	if len(value) == 10 && value[4] == '-' && value[7] == '-' {
		if validDate(value) {
			return &value
		}
		return nil
	}
	if len(value) == 8 {
		if _, err := strconv.Atoi(value); err == nil {
			formatted := value[0:4] + "-" + value[4:6] + "-" + value[6:8]
			if validDate(formatted) {
				return &formatted
			}
		}
		return nil
	}
	if len(value) == 10 && value[2] == '/' && value[5] == '/' {
		if month, err := strconv.Atoi(value[0:2]); err == nil && month >= 1 && month <= 12 {
			if day, err := strconv.Atoi(value[3:5]); err == nil && day >= 1 && day <= 31 {
				if year, err := strconv.Atoi(value[6:10]); err == nil && year >= 1990 && year <= 2200 {
					formatted := fmt.Sprintf("%04d-%02d-%02d", year, month, day)
					if validDate(formatted) {
						return &formatted
					}
				}
			}
		}
		return nil
	}
	// CIM/WMI datetime: yyyymmddHHMMSS.ffffff+UUU.
	if len(value) >= 8 && value[:8] >= "19900101" && value[:8] <= "22001231" {
		if _, err := strconv.Atoi(value[:8]); err == nil {
			formatted := value[0:4] + "-" + value[4:6] + "-" + value[6:8]
			if validDate(formatted) {
				return &formatted
			}
		}
	}
	return nil
}

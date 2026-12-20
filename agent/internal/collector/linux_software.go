package collector

import (
	"context"
	"os"
	"sort"
	"strings"
	"time"

	"github.com/mirivlad/MIRV/agent/internal/protocol"
)

func collectLinuxOS(source platformSource, arch string) *protocol.OSSection {
	section := &protocol.OSSection{Arch: cleanShort(arch)}
	if data, err := source.readFile("/etc/os-release"); err == nil {
		values := parseKeyValueLines(string(data), "=")
		section.Name = cleanShort(unquote(values["NAME"]))
		version := unquote(values["VERSION_ID"])
		if strings.TrimSpace(version) == "" {
			version = unquote(values["VERSION"])
		}
		section.Version = cleanShort(version)
		section.Build = cleanShort(unquote(values["BUILD_ID"]))
	}
	if section.Name == nil {
		section.Name = stringPtr("linux")
	}
	if machineID := cleanShort(readSourceText(source, "/etc/machine-id")); machineID != nil {
		section.InstallationID = machineID
	}
	if machineID := cleanShort(readSourceText(source, "/var/lib/dbus/machine-id")); machineID != nil {
		section.MachineID = machineID
	}
	return section
}

func parseKeyValueLines(raw, separator string) map[string]string {
	values := map[string]string{}
	for _, line := range strings.Split(raw, "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		key, value, ok := strings.Cut(trimmed, separator)
		if ok {
			values[strings.TrimSpace(key)] = strings.TrimSpace(value)
		}
	}
	return values
}

func unquote(value string) string {
	value = strings.TrimSpace(value)
	if len(value) >= 2 && ((value[0] == '"' && value[len(value)-1] == '"') || (value[0] == '\'' && value[len(value)-1] == '\'')) {
		value = value[1 : len(value)-1]
	}
	value = strings.ReplaceAll(value, `\"`, `"`)
	value = strings.ReplaceAll(value, `\\`, `\`)
	return value
}

func collectLinuxSoftware(ctx context.Context, collector Collector, source platformSource, diags *diagnostics) *protocol.SoftwareSection {
	if data, err := source.readFile("/var/lib/dpkg/status"); err == nil {
		packages := parseDpkgStatus(string(data))
		return buildSoftwareSection(packages, collector.maxSoftware())
	} else if !os.IsNotExist(err) && err != errReadTooLarge {
		diags.warning("software", "collector.limited", "dpkg package database could not be read")
	}
	if source.exists("/var/lib/rpm") || source.exists("/usr/lib/sysimage/rpm") {
		commandCtx, cancel := context.WithTimeout(ctx, collector.commandTimeout())
		defer cancel()
		output, err := source.command(commandCtx, "rpm", "-qa", "--qf", "%{NAME}\t%{VERSION}-%{RELEASE}\t%{ARCH}\t%{VENDOR}\t%{INSTALLTIME}\n")
		if err != nil {
			diags.warning("software", "collector.unavailable", "rpm package database could not be queried")
			return nil
		}
		return buildSoftwareSection(parseRPMQuery(string(output)), collector.maxSoftware())
	}
	return nil
}

func parseDpkgStatus(raw string) []protocol.Package {
	var packages []protocol.Package
	for _, block := range strings.Split(strings.ReplaceAll(raw, "\r\n", "\n"), "\n\n") {
		fields := map[string]string{}
		lastKey := ""
		for _, line := range strings.Split(block, "\n") {
			if line == "" {
				continue
			}
			if (line[0] == ' ' || line[0] == '\t') && lastKey != "" {
				fields[lastKey] += " " + strings.TrimSpace(line)
				continue
			}
			key, value, ok := strings.Cut(line, ":")
			if !ok {
				continue
			}
			lastKey = strings.TrimSpace(key)
			fields[lastKey] = strings.TrimSpace(value)
		}
		statusFields := strings.Fields(fields["Status"])
		if len(statusFields) != 3 || statusFields[0] != "install" || statusFields[1] != "ok" || statusFields[2] != "installed" {
			continue
		}
		name := cleanShort(fields["Package"])
		if name == nil {
			continue
		}
		pkg := protocol.Package{
			Name:         name,
			Version:      cleanShort(fields["Version"]),
			Publisher:    cleanShort(fields["Maintainer"]),
			Architecture: cleanShort(fields["Architecture"]),
			Source:       stringPtr("dpkg"),
			InstalledAt:  normalizeDate(fields["Installed-Date"]),
		}
		packages = append(packages, pkg)
	}
	return packages
}

func parseRPMQuery(raw string) []protocol.Package {
	var packages []protocol.Package
	for _, line := range strings.Split(raw, "\n") {
		fields := strings.Split(strings.TrimSpace(line), "\t")
		if len(fields) < 2 {
			continue
		}
		name := cleanShort(fields[0])
		if name == nil {
			continue
		}
		pkg := protocol.Package{Name: name, Version: cleanShort(fields[1]), Source: stringPtr("rpm")}
		if len(fields) > 2 {
			pkg.Architecture = cleanShort(fields[2])
		}
		if len(fields) > 3 {
			pkg.Publisher = cleanShort(fields[3])
		}
		if len(fields) > 4 {
			if seconds, ok := parseUnsigned(fields[4]); ok && seconds > 0 && seconds < 1<<40 {
				date := time.Unix(int64(seconds), 0).UTC().Format("2006-01-02")
				pkg.InstalledAt = &date
			}
		}
		packages = append(packages, pkg)
	}
	return packages
}

func buildSoftwareSection(packages []protocol.Package, maximum int) *protocol.SoftwareSection {
	seen := map[string]bool{}
	unique := make([]protocol.Package, 0, len(packages))
	for _, pkg := range packages {
		if pkg.Name == nil {
			continue
		}
		key := strings.ToLower(*pkg.Name) + "\x00"
		if pkg.Version != nil {
			key += *pkg.Version
		}
		key += "\x00"
		if pkg.Architecture != nil {
			key += *pkg.Architecture
		}
		key += "\x00"
		if pkg.Source != nil {
			key += *pkg.Source
		}
		if seen[key] {
			continue
		}
		seen[key] = true
		unique = append(unique, pkg)
	}
	sort.SliceStable(unique, func(i, j int) bool {
		left, right := strings.ToLower(*unique[i].Name), strings.ToLower(*unique[j].Name)
		if left != right {
			return left < right
		}
		if unique[i].Version != nil && unique[j].Version != nil && *unique[i].Version != *unique[j].Version {
			return *unique[i].Version < *unique[j].Version
		}
		return false
	})
	total := len(unique)
	truncated := false
	if maximum <= 0 {
		maximum = defaultMaxSoftware
	}
	if total > maximum {
		unique = unique[:maximum]
		truncated = true
	}
	return &protocol.SoftwareSection{Packages: unique, Total: intPtr(total), Truncated: boolPtr(truncated)}
}

func collectLinuxPeripherals(source platformSource) (*[]protocol.Peripheral, bool) {
	peripherals := []protocol.Peripheral{}
	found := false
	if entries, err := source.readDir("/sys/bus/usb/devices"); err == nil {
		found = true
		for _, entry := range entries {
			if strings.Contains(entry, ":") || strings.HasPrefix(entry, "usb") {
				continue
			}
			base := "/sys/bus/usb/devices/" + entry
			vendorID := strings.ToLower(strings.TrimPrefix(strings.TrimSpace(readSourceText(source, base+"/idVendor")), "0x"))
			productID := strings.ToLower(strings.TrimPrefix(strings.TrimSpace(readSourceText(source, base+"/idProduct")), "0x"))
			if vendorID == "" && productID == "" {
				continue
			}
			name := firstNonNil(cleanShort(readSourceText(source, base+"/product")), cleanShort(readSourceText(source, base+"/manufacturer")))
			classCode := strings.ToLower(strings.TrimPrefix(strings.TrimSpace(readSourceText(source, base+"/bDeviceClass")), "0x"))
			peripheral := protocol.Peripheral{
				Kind:         stringPtr("usb"),
				Name:         name,
				VendorID:     cleanShort(vendorID),
				ProductID:    cleanShort(productID),
				SerialNumber: cleanShort(readSourceText(source, base+"/serial")),
				DeviceClass:  usbClass(classCode),
				Connected:    boolPtr(true),
			}
			peripherals = append(peripherals, peripheral)
			if len(peripherals) >= 256 {
				break
			}
		}
	}
	if entries, err := source.readDir("/sys/bus/bluetooth/devices"); err == nil {
		found = true
		for _, entry := range entries {
			if len(peripherals) >= 256 {
				break
			}
			if bluetoothControllerName(entry) {
				continue
			}
			base := "/sys/bus/bluetooth/devices/" + entry
			name := firstNonNil(cleanShort(readSourceText(source, base+"/name")), cleanShort(entry))
			if name == nil {
				continue
			}
			peripherals = append(peripherals, protocol.Peripheral{
				Kind:        stringPtr("bluetooth"),
				Name:        name,
				VendorID:    cleanShort(strings.TrimPrefix(strings.TrimSpace(readSourceText(source, base+"/vendor")), "0x")),
				ProductID:   cleanShort(strings.TrimPrefix(strings.TrimSpace(readSourceText(source, base+"/product")), "0x")),
				DeviceClass: cleanShort(readSourceText(source, base+"/class")),
				Connected:   boolPtr(true),
			})
		}
	}
	if data, err := source.readFile("/etc/cups/printers.conf"); err == nil {
		found = true
		for _, line := range strings.Split(string(data), "\n") {
			trimmed := strings.TrimSpace(line)
			var name string
			if strings.HasPrefix(trimmed, "<Printer ") || strings.HasPrefix(trimmed, "<DefaultPrinter ") {
				start := strings.IndexByte(trimmed, ' ') + 1
				end := strings.IndexByte(trimmed[start:], '>')
				if end > 0 {
					name = strings.TrimSpace(trimmed[start : start+end])
				}
			}
			if name == "" || len(peripherals) >= 256 {
				continue
			}
			if cleanShort(name) != nil {
				peripherals = append(peripherals, protocol.Peripheral{
					Kind:        stringPtr("printer"),
					Name:        cleanShort(name),
					DeviceClass: stringPtr("printer"),
					Connected:   boolPtr(true),
				})
			}
		}
	}
	if !found {
		return nil, false
	}
	return &peripherals, true
}

func bluetoothControllerName(name string) bool {
	if !strings.HasPrefix(name, "hci") || len(name) <= 3 {
		return false
	}
	for _, character := range name[3:] {
		if character < '0' || character > '9' {
			return false
		}
	}
	return true
}

func usbClass(code string) *string {
	names := map[string]string{
		"01": "Audio", "02": "Communications", "03": "HID", "06": "Imaging",
		"07": "Printer", "08": "Mass Storage", "09": "Hub", "0a": "CDC Data",
		"0b": "Smart Card", "0d": "Content Security", "0e": "Video",
		"0f": "Personal Healthcare", "dc": "Diagnostic", "e0": "Wireless",
		"fe": "Application Specific", "ff": "Vendor Specific",
	}
	if name, ok := names[code]; ok {
		return &name
	}
	return nil
}

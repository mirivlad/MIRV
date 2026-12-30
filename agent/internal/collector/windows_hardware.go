package collector

import (
	"context"
	"net"
	"regexp"
	"sort"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/mirivlad/MIRV/agent/internal/protocol"
)

var windowsPCIPattern = regexp.MustCompile(`(?i)VEN_([0-9a-f]{4})&DEV_([0-9a-f]{4})`)

func windowsDiskSerialKey(object map[string]any) string {
	serial := cleanText(windowsText(object, "SerialNumber"), 128)
	if serial == nil {
		return ""
	}
	return strings.ToUpper(strings.TrimSpace(*serial))
}

func (collector Collector) collectWindowsHardware(ctx context.Context, source platformSource, now time.Time, snapshot *protocol.Snapshot, diags *diagnostics) {
	if objects, ok := collector.windowsWMI(ctx, source, "disks", diags); ok {
		physicalObjects, _ := collector.windowsWMI(ctx, source, "physical_disks", diags)
		// Match Win32_DiskDrive to MSFT_PhysicalDisk only by a non-placeholder
		// serial that is unique on both sides. Model, size and WMI list order are
		// not identity: assigning another disk's serial/model on ambiguity would
		// corrupt inventory. Missing/ambiguous IDs keep only Win32_DiskDrive data.
		physicalBySerial := map[string]map[string]any{}
		physicalSerialCounts := map[string]int{}
		for _, physical := range physicalObjects {
			if serial := windowsDiskSerialKey(physical); serial != "" {
				physicalSerialCounts[serial]++
				if physicalSerialCounts[serial] == 1 {
					physicalBySerial[serial] = physical
				}
			}
		}
		diskSerialCounts := map[string]int{}
		for _, object := range objects {
			if serial := windowsDiskSerialKey(object); serial != "" {
				diskSerialCounts[serial]++
			}
		}
		disks := []protocol.Disk{}
		for _, object := range objects {
			if len(disks) >= 256 {
				break
			}
			disk := protocol.Disk{
				Model:        cleanShort(windowsText(object, "Model")),
				SerialNumber: cleanShort(windowsText(object, "SerialNumber")),
				AssetTag:     cleanShort(windowsText(object, "AssetTag")),
				Interface:    cleanShort(windowsText(object, "InterfaceType")),
				Firmware:     cleanShort(windowsText(object, "FirmwareRevision")),
				Volumes:      []protocol.DiskVolume{},
			}
			if size := windowsUint(object, "Size"); size > 0 && size <= 1<<62 {
				disk.SizeBytes = int64Ptr(int64(size))
			}
			pnp := strings.ToUpper(windowsText(object, "PNPDeviceID"))
			if disk.Interface == nil {
				switch {
				case strings.Contains(pnp, "NVME"):
					disk.Interface = stringPtr("NVMe")
				case strings.Contains(pnp, "USBSTOR"):
					disk.Interface = stringPtr("USB")
				}
			}
			var physical map[string]any
			if serial := windowsDiskSerialKey(object); serial != "" &&
				diskSerialCounts[serial] == 1 && physicalSerialCounts[serial] == 1 {
				physical = physicalBySerial[serial]
			}
			if physical != nil {
				if disk.Model == nil {
					disk.Model = cleanShort(windowsText(physical, "FriendlyName"))
				} else if physicalModel := cleanShort(windowsText(physical, "FriendlyName")); disk.Model != nil && physicalModel != nil {
					// Keep the more descriptive model when Win32_DiskDrive only returned a generic alias.
					if strings.Contains(strings.ToLower(*disk.Model), "disk drive") {
						disk.Model = physicalModel
					}
				}
				if disk.SerialNumber == nil {
					disk.SerialNumber = cleanShort(windowsText(physical, "SerialNumber"))
				}
				if disk.SizeBytes == nil {
					if size := windowsUint(physical, "Size"); size > 0 && size <= 1<<62 {
						disk.SizeBytes = int64Ptr(int64(size))
					}
				}
				switch windowsUint(physical, "BusType") {
				case 7:
					if disk.Interface == nil {
						disk.Interface = stringPtr("USB")
					}
				case 8:
					if disk.Interface == nil {
						disk.Interface = stringPtr("RAID")
					}
				case 11:
					if disk.Interface == nil {
						disk.Interface = stringPtr("SATA")
					}
				case 17:
					if disk.Interface == nil {
						disk.Interface = stringPtr("NVMe")
					}
				}
			}
			mediaText := strings.ToLower(windowsText(object, "MediaType") + " " + windowsText(object, "Model") + " " + pnp)
			switch {
			case strings.Contains(mediaText, "nvme"):
				disk.MediaType = stringPtr("nvme")
			case strings.Contains(mediaText, "ssd") || strings.Contains(mediaText, "solid state"):
				disk.MediaType = stringPtr("ssd")
			case strings.Contains(mediaText, "raid"):
				disk.MediaType = stringPtr("raid")
			case physical != nil:
				switch windowsUint(physical, "MediaType") {
				case 3:
					disk.MediaType = stringPtr("hdd")
				case 4:
					disk.MediaType = stringPtr("ssd")
				}
			}
			for _, volumeValue := range windowsList(object, "Volumes") {
				if len(disk.Volumes) >= 64 {
					break
				}
				volumeObject, ok := volumeValue.(map[string]any)
				if !ok {
					continue
				}
				volume := protocol.DiskVolume{
					Name:       cleanShort(windowsText(volumeObject, "Name")),
					FileSystem: cleanShort(windowsText(volumeObject, "FileSystem")),
				}
				if capacity := windowsUint(volumeObject, "CapacityBytes", "Size"); capacity > 0 && capacity <= 1<<62 {
					volume.CapacityBytes = int64Ptr(int64(capacity))
				}
				if volume.Name != nil || volume.FileSystem != nil || volume.CapacityBytes != nil {
					disk.Volumes = append(disk.Volumes, volume)
				}
			}
			if disk.Model == nil && disk.SerialNumber == nil && disk.SizeBytes == nil && len(disk.Volumes) == 0 {
				continue
			}
			disks = append(disks, disk)
		}
		sort.SliceStable(disks, func(i, j int) bool {
			return diskSortKey(disks[i]) < diskSortKey(disks[j])
		})
		snapshot.Sections.Disks = &disks
	}

	if objects, ok := collector.windowsWMI(ctx, source, "gpus", diags); ok {
		gpus := []protocol.GPU{}
		for _, object := range objects {
			if len(gpus) >= 64 {
				break
			}
			model := cleanShort(windowsText(object, "Name"))
			vendor := cleanShort(windowsText(object, "AdapterCompatibility"))
			pnp := windowsText(object, "PNPDeviceID")
			var pciID *string
			if match := windowsPCIPattern.FindStringSubmatch(pnp); len(match) == 3 {
				value := strings.ToLower(match[1]) + ":" + strings.ToLower(match[2])
				pciID = &value
			}
			if model == nil && vendor == nil && pciID == nil {
				continue
			}
			gpus = append(gpus, protocol.GPU{
				Model:  model,
				Vendor: vendor,
				PCIID:  pciID,
			})
		}
		sort.SliceStable(gpus, func(i, j int) bool {
			return gpuSortKey(gpus[i]) < gpuSortKey(gpus[j])
		})
		snapshot.Sections.GPUs = &gpus
	}

	nicObjects, _ := collector.windowsWMI(ctx, source, "nics", diags)
	nicByConnection := map[string]map[string]any{}
	nicByName := map[string]map[string]any{}
	for _, object := range nicObjects {
		if connection := strings.ToLower(cleanWindowsText(windowsText(object, "NetConnectionID"))); connection != "" {
			nicByConnection[connection] = object
		}
		if adapterName := strings.ToLower(cleanWindowsText(windowsText(object, "Name"))); adapterName != "" {
			nicByName[adapterName] = object
		}
	}
	if interfaces, err := source.netInterfaces(); err == nil {
		nics := []protocol.NIC{}
		observedAt := now.UTC().Format(time.RFC3339)
		for _, item := range interfaces {
			if len(nics) >= 256 {
				break
			}
			name := cleanShort(item.Name)
			if name == nil {
				continue
			}
			wmiAdapter := nicByConnection[strings.ToLower(item.Name)]
			if wmiAdapter == nil {
				wmiAdapter = nicByName[strings.ToLower(item.Name)]
			}
			mac := item.MAC
			permanentMAC := item.PermanentMAC
			nicType := item.Type
			virtual := item.Virtual
			if wmiAdapter != nil {
				if strings.TrimSpace(mac) == "" {
					mac = windowsText(wmiAdapter, "MACAddress")
				}
				if strings.TrimSpace(permanentMAC) == "" {
					permanentMAC = windowsText(wmiAdapter, "PermanentAddress")
				}
				if physical, ok := windowsBool(wmiAdapter, "PhysicalAdapter"); ok {
					virtual = boolPtr(!physical)
				}
				if strings.TrimSpace(nicType) == "" || nicType == "ethernet" {
					pnp := strings.ToUpper(windowsText(wmiAdapter, "PNPDeviceID"))
					switch {
					case strings.Contains(pnp, "BTH"):
						nicType = "bluetooth"
					case strings.Contains(pnp, "USB"):
						nicType = "usb"
					}
				}
			}
			if virtual == nil && virtualInterfaceName(item.Name) {
				virtual = boolPtr(true)
			}
			nic := protocol.NIC{
				Name:         name,
				MAC:          normalizeMAC(mac),
				PermanentMAC: normalizeMAC(permanentMAC),
				Type:         cleanShort(nicType),
				Virtual:      virtual,
				IPs:          []protocol.NICIP{},
			}
			seenAddresses := map[string]bool{}
			for _, address := range item.IPs {
				if len(nic.IPs) >= 64 {
					break
				}
				parsed := net.ParseIP(strings.TrimSpace(address))
				if parsed == nil {
					continue
				}
				value := parsed.String()
				if seenAddresses[value] {
					continue
				}
				seenAddresses[value] = true
				timestamp := observedAt
				nic.IPs = append(nic.IPs, protocol.NICIP{Address: &value, ObservedAt: &timestamp})
			}
			sort.Slice(nic.IPs, func(i, j int) bool {
				if nic.IPs[i].Address == nil || nic.IPs[j].Address == nil {
					return nic.IPs[i].Address != nil
				}
				return *nic.IPs[i].Address < *nic.IPs[j].Address
			})
			nics = append(nics, nic)
		}
		sort.Slice(nics, func(i, j int) bool {
			if nics[i].Name == nil || nics[j].Name == nil {
				return nics[i].Name != nil
			}
			return *nics[i].Name < *nics[j].Name
		})
		snapshot.Sections.NICs = &nics
	} else {
		diags.warning("nics", "collector.unavailable", "network interface inventory is unavailable")
	}

	monitors, monitorsOK := collectWindowsMonitors(source)
	if monitorsOK {
		snapshot.Sections.Monitors = monitors
	}
	peripherals, peripheralsOK := collectWindowsPeripherals(source)
	if peripheralsOK {
		snapshot.Sections.Peripherals = peripherals
	}
}

func collectWindowsMonitors(source platformSource) (*[]protocol.Monitor, bool) {
	const displayRoot = `HKLM\SYSTEM\CurrentControlSet\Enum\DISPLAY`
	vendors, ok := source.registrySubkeys(displayRoot)
	if !ok {
		return nil, false
	}
	sort.Strings(vendors)
	monitors := []protocol.Monitor{}
	seen := map[string]bool{}
	for _, vendor := range vendors {
		if len(monitors) >= 64 {
			break
		}
		vendorPath := displayRoot + `\` + vendor
		instances, ok := source.registrySubkeys(vendorPath)
		if !ok {
			continue
		}
		sort.Strings(instances)
		for _, instance := range instances {
			if len(monitors) >= 64 {
				break
			}
			value, ok := source.registryValue(vendorPath+`\`+instance+`\Device Parameters`, "EDID")
			if !ok || value.Kind != "binary" || len(value.Bytes) < 128 {
				continue
			}
			monitor, ok := parseEDID(value.Bytes, "")
			if !ok || monitor.EDIDHash == nil {
				continue
			}
			if seen[*monitor.EDIDHash] {
				continue
			}
			seen[*monitor.EDIDHash] = true
			monitors = append(monitors, monitor)
		}
	}
	sort.Slice(monitors, func(i, j int) bool {
		left, right := "", ""
		if monitors[i].EDIDHash != nil {
			left = *monitors[i].EDIDHash
		}
		if monitors[j].EDIDHash != nil {
			right = *monitors[j].EDIDHash
		}
		return left < right
	})
	return &monitors, true
}

func collectWindowsPeripherals(source platformSource) (*[]protocol.Peripheral, bool) {
	found := false
	peripherals := []protocol.Peripheral{}
	seen := map[string]bool{}
	add := func(item protocol.Peripheral) {
		if len(peripherals) >= 256 {
			return
		}
		key := peripheralKey(item)
		if seen[key] {
			return
		}
		seen[key] = true
		peripherals = append(peripherals, item)
	}
	const usbRoot = `HKLM\SYSTEM\CurrentControlSet\Enum\USB`
	if hardwareIDs, ok := source.registrySubkeys(usbRoot); ok {
		found = true
		sort.Strings(hardwareIDs)
		for _, hardwareID := range hardwareIDs {
			hardwarePath := usbRoot + `\` + hardwareID
			vendorID, productID := parseWindowsHardwareID(hardwareID)
			if vendorID == nil && productID == nil {
				continue
			}
			instances, ok := source.registrySubkeys(hardwarePath)
			if !ok {
				continue
			}
			sort.Strings(instances)
			for _, instance := range instances {
				instancePath := hardwarePath + `\` + instance
				rawName := windowsRegistryText(source, instancePath, "FriendlyName")
				if rawName == "" {
					rawName = windowsRegistryText(source, instancePath, "DeviceDesc")
				}
				name := cleanShort(windowsSubkeyDisplayName(rawName))
				var serial *string
				if !strings.Contains(instance, "&") {
					serial = cleanShort(instance)
				}
				if serial == nil {
					serial = cleanShort(windowsRegistryText(source, instancePath, "SerialNumber"))
				}
				if name == nil && serial == nil && vendorID == nil && productID == nil {
					continue
				}
				classText := windowsRegistryText(source, instancePath, "Class")
				if classText == "" {
					classText = windowsRegistryText(source, instancePath, "DeviceClass")
				}
				add(protocol.Peripheral{
					Kind:         stringPtr("usb"),
					Name:         name,
					VendorID:     vendorID,
					ProductID:    productID,
					SerialNumber: serial,
					DeviceClass:  normalizeWindowsDeviceClass(classText),
				})
			}
		}
	}
	const bluetoothRoot = `HKLM\SYSTEM\CurrentControlSet\Services\BTHPORT\Parameters\Devices`
	if devices, ok := source.registrySubkeys(bluetoothRoot); ok {
		found = true
		sort.Strings(devices)
		for _, device := range devices {
			devicePath := bluetoothRoot + `\` + device
			rawName := windowsRegistryText(source, devicePath, "Name")
			if rawName == "" {
				if value, ok := source.registryValue(devicePath, "Name"); ok && value.Kind == "binary" {
					rawName = decodeWindowsBinaryText(value.Bytes)
				}
			}
			name := cleanShort(rawName)
			if name == nil {
				continue
			}
			add(protocol.Peripheral{
				Kind: stringPtr("bluetooth"),
				Name: name,
			})
		}
	}
	const printersRoot = `HKLM\SYSTEM\CurrentControlSet\Control\Print\Printers`
	if printers, ok := source.registrySubkeys(printersRoot); ok {
		found = true
		sort.Strings(printers)
		for _, printer := range printers {
			name := cleanShort(printer)
			if name == nil {
				continue
			}
			add(protocol.Peripheral{
				Kind:        stringPtr("printer"),
				Name:        name,
				DeviceClass: stringPtr("printer"),
			})
		}
	}
	if !found {
		return nil, false
	}
	sort.SliceStable(peripherals, func(i, j int) bool {
		return peripheralSortKey(peripherals[i]) < peripheralSortKey(peripherals[j])
	})
	return &peripherals, true
}

func diskSortKey(item protocol.Disk) string {
	return strings.ToLower(derefString(item.SerialNumber) + "\x00" + derefString(item.Model) + "\x00" + derefString(item.Interface))
}

func gpuSortKey(item protocol.GPU) string {
	return strings.ToLower(derefString(item.PCIID) + "\x00" + derefString(item.Model))
}

func peripheralKey(item protocol.Peripheral) string {
	return strings.Join([]string{
		derefString(item.Kind), derefString(item.Name), derefString(item.VendorID),
		derefString(item.ProductID), derefString(item.SerialNumber), derefString(item.DeviceClass),
	}, "\x00")
}

func peripheralSortKey(item protocol.Peripheral) string {
	return strings.ToLower(peripheralKey(item))
}

func derefString(value *string) string {
	if value == nil {
		return ""
	}
	return *value
}

func parseWindowsHardwareID(value string) (vendorID, productID *string) {
	upper := strings.ToUpper(value)
	for _, part := range strings.Split(upper, "&") {
		part = strings.TrimSpace(part)
		switch {
		case strings.HasPrefix(part, "VID_"):
			if value := normalizeHexID(strings.TrimPrefix(part, "VID_")); value != "" && value != "0000" && value != "ffff" {
				vendorID = &value
			}
		case strings.HasPrefix(part, "PID_"):
			if value := normalizeHexID(strings.TrimPrefix(part, "PID_")); value != "" && value != "0000" && value != "ffff" {
				productID = &value
			}
		}
	}
	return vendorID, productID
}

func normalizeWindowsDeviceClass(raw string) *string {
	value := strings.TrimSpace(raw)
	if value == "" {
		return nil
	}
	if strings.HasSuffix(strings.ToLower(value), "class") && len(value) > 5 {
		value = value[:len(value)-5]
	}
	return cleanShort(value)
}

func decodeWindowsBinaryText(raw []byte) string {
	trimmed := strings.TrimRight(string(raw), "\x00")
	if !utf8.ValidString(trimmed) {
		trimmed = string([]rune(strings.ToValidUTF8(trimmed, "")))
	}
	if strings.HasPrefix(strings.ToLower(trimmed), "0x") {
		return ""
	}
	return strings.TrimSpace(trimmed)
}

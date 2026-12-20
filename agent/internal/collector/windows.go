package collector

import (
	"context"
	"errors"
	"sort"
	"strings"
	"time"

	"github.com/mirivlad/MIRV/agent/internal/protocol"
)

const (
	windowsCurrentVersionKey = `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion`
	windowsTimeZoneKey       = `HKLM\SYSTEM\CurrentControlSet\Control\TimeZoneInformation`
	windowsControlKey        = `HKLM\SYSTEM\CurrentControlSet\Control`
	windowsCryptographyKey   = `HKLM\SOFTWARE\Microsoft\Cryptography`
	uninstallRoot64          = `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall`
	uninstallRoot32          = `HKLM\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall`
	uninstallRootUser        = `HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall`
)

func (collector Collector) collectWindows(ctx context.Context, source platformSource, now time.Time, hostname, arch string, snapshot *protocol.Snapshot, diags *diagnostics) {
	systemObjects, _ := collector.windowsWMI(ctx, source, "system", diags)
	systemObject := firstWindowsObject(systemObjects)
	productObjects, _ := collector.windowsWMI(ctx, source, "product", diags)
	productObject := firstWindowsObject(productObjects)

	domainText := ""
	if systemObject != nil {
		candidate := cleanWindowsText(windowsText(systemObject, "Domain"))
		if partOfDomain, ok := windowsBool(systemObject, "PartOfDomain"); ok {
			if partOfDomain {
				domainText = candidate
			}
		} else if strings.Contains(candidate, ".") {
			domainText = candidate
		}
	}
	if domainText == "" {
		if value := strings.TrimSpace(windowsRegistryText(source, `HKLM\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters`, "Domain")); value != "" {
			domainText = cleanWindowsText(value)
		}
	}
	var domain *string
	if domainText != "" {
		domain = cleanShort(domainText)
	}
	snapshot.Host.Domain = domain
	fqdnText := hostname
	if strings.Contains(hostname, ".") {
		if parts := strings.SplitN(hostname, ".", 2); len(parts) == 2 && domain == nil {
			domain = cleanShort(parts[1])
			snapshot.Host.Domain = domain
		}
	} else if domain != nil {
		fqdnText = hostname + "." + *domain
	}
	snapshot.Host.FQDN = cleanShort(fqdnText)
	snapshot.Host.Timezone = cleanShort(windowsRegistryText(source, windowsTimeZoneKey, "TimeZoneKeyName"))

	firmwareMode := stringPtr(windowsFirmwareMode(source))
	var bootTime *string
	if boot, ok := source.bootTime(); ok && !boot.IsZero() {
		formatted := boot.UTC().Format(time.RFC3339)
		bootTime = &formatted
	}

	system := &protocol.SystemSection{
		Hostname:     cleanShort(hostname),
		Domain:       snapshot.Host.Domain,
		Arch:         cleanShort(arch),
		BootTime:     bootTime,
		FirmwareMode: firmwareMode,
	}
	if systemObject != nil {
		system.Vendor = cleanShort(windowsText(systemObject, "Manufacturer"))
		system.Model = cleanShort(windowsText(systemObject, "Model"))
	}
	if productObject != nil {
		if system.Vendor == nil {
			system.Vendor = cleanShort(windowsText(productObject, "Vendor"))
		}
		if system.Model == nil {
			system.Model = cleanShort(windowsText(productObject, "Name"))
		}
		system.Version = cleanShort(windowsText(productObject, "Version"))
	}
	system.TPM = collector.collectWindowsTPM(ctx, source, diags)
	snapshot.Sections.System = system

	if systemObject != nil || productObject != nil {
		smbios := &protocol.SMBIOSSection{}
		if systemObject != nil {
			smbios.Manufacturer = cleanShort(windowsText(systemObject, "Manufacturer"))
			smbios.ProductName = cleanShort(windowsText(systemObject, "Model"))
			smbios.Family = cleanShort(windowsText(systemObject, "SystemFamily"))
		}
		if productObject != nil {
			if smbios.Manufacturer == nil {
				smbios.Manufacturer = cleanShort(windowsText(productObject, "Vendor"))
			}
			if smbios.ProductName == nil {
				smbios.ProductName = cleanShort(windowsText(productObject, "Name"))
			}
			smbios.UUID = normalizeUUID(windowsText(productObject, "UUID"))
			smbios.SerialNumber = cleanShort(windowsText(productObject, "IdentifyingNumber"))
			smbios.SKU = cleanShort(windowsText(productObject, "SKUNumber"))
			smbios.AssetTag = cleanShort(windowsText(productObject, "AssetTag"))
		}
		if !emptySMBIOS(smbios) {
			snapshot.Sections.SMBIOS = smbios
		}
	}

	if objects, ok := collector.windowsWMI(ctx, source, "bios", diags); ok && len(objects) > 0 {
		object := objects[0]
		bios := &protocol.BIOSSection{
			Vendor:      cleanShort(windowsText(object, "Manufacturer")),
			Version:     cleanShort(windowsText(object, "SMBIOSBIOSVersion")),
			ReleaseDate: normalizeDate(windowsText(object, "ReleaseDate")),
		}
		if bios.ReleaseDate == nil {
			if parsed := parseCIMDate(windowsText(object, "ReleaseDate")); parsed != nil {
				date := parsed.Format("2006-01-02")
				bios.ReleaseDate = &date
			}
		}
		if bios.Vendor != nil || bios.Version != nil || bios.ReleaseDate != nil {
			snapshot.Sections.BIOS = bios
		}
	}
	if objects, ok := collector.windowsWMI(ctx, source, "baseboard", diags); ok && len(objects) > 0 {
		object := objects[0]
		board := &protocol.BaseboardSection{
			Manufacturer: cleanShort(windowsText(object, "Manufacturer")),
			Product:      cleanShort(windowsText(object, "Product")),
			Version:      cleanShort(windowsText(object, "Version")),
			SerialNumber: cleanShort(windowsText(object, "SerialNumber")),
		}
		if board.Manufacturer != nil || board.Product != nil || board.Version != nil || board.SerialNumber != nil {
			snapshot.Sections.Baseboard = board
		}
	}
	if objects, ok := collector.windowsWMI(ctx, source, "chassis", diags); ok && len(objects) > 0 {
		object := objects[0]
		chassis := &protocol.ChassisSection{
			Manufacturer: cleanShort(windowsText(object, "Manufacturer")),
			SerialNumber: cleanShort(windowsText(object, "SerialNumber")),
			AssetTag:     cleanShort(windowsText(object, "SMBIOSAssetTag")),
		}
		if codes := windowsUintList(object, "ChassisTypes"); len(codes) > 0 && codes[0] <= 255 {
			chassis.Type = chassisType(byte(codes[0]))
		}
		if chassis.Manufacturer != nil || chassis.Type != nil || chassis.SerialNumber != nil || chassis.AssetTag != nil {
			snapshot.Sections.Chassis = chassis
		}
		if snapshot.Sections.SMBIOS != nil && snapshot.Sections.SMBIOS.AssetTag == nil && chassis.AssetTag != nil {
			snapshot.Sections.SMBIOS.AssetTag = chassis.AssetTag
		}
	}

	if objects, ok := collector.windowsWMI(ctx, source, "cpu", diags); ok && len(objects) > 0 {
		cpu := &protocol.CPUSection{Sockets: []protocol.CPUSocket{}}
		for index, object := range objects {
			if len(cpu.Sockets) >= 64 {
				break
			}
			socket := protocol.CPUSocket{
				Socket:       cleanShort(windowsText(object, "SocketDesignation")),
				Model:        cleanShort(windowsText(object, "Name")),
				Vendor:       cleanShort(windowsText(object, "Manufacturer")),
				SerialNumber: cleanShort(windowsText(object, "SerialNumber")),
				AssetTag:     cleanShort(windowsText(object, "AssetTag")),
			}
			if socket.Socket == nil {
				socket.Socket = cleanShort("CPU" + itoa(index))
			}
			if cores := windowsUint(object, "NumberOfCores"); cores > 0 && cores <= 1<<16 {
				socket.Cores = intPtr(int(cores))
			}
			if threads := windowsUint(object, "NumberOfLogicalProcessors"); threads > 0 && threads <= 1<<16 {
				socket.Threads = intPtr(int(threads))
			}
			if mhz := windowsUint(object, "MaxClockSpeed"); mhz > 0 && mhz <= 1<<20 {
				socket.FrequencyMHz = floatPtr(float64(mhz))
			}
			if socket.Model != nil || socket.Vendor != nil || socket.Cores != nil || socket.Threads != nil {
				cpu.Sockets = append(cpu.Sockets, socket)
			}
		}
		if len(cpu.Sockets) > 0 {
			cpu.TotalCores = sumOptionalInts(cpu.Sockets, func(socket protocol.CPUSocket) *int { return socket.Cores })
			cpu.TotalThreads = sumOptionalInts(cpu.Sockets, func(socket protocol.CPUSocket) *int { return socket.Threads })
			snapshot.Sections.CPU = cpu
		}
	}

	memoryObjects, memoryOK := collector.windowsWMI(ctx, source, "memory", diags)
	if memoryOK || systemObject != nil {
		memory := &protocol.MemorySection{Modules: []protocol.MemoryModule{}}
		if systemObject != nil {
			if total := windowsUint(systemObject, "TotalPhysicalMemory"); total > 0 && total <= 1<<62 {
				memory.TotalBytes = int64Ptr(int64(total))
			}
		}
		if memoryOK {
			for _, object := range memoryObjects {
				if len(memory.Modules) >= 256 {
					break
				}
				module := protocol.MemoryModule{
					Locator:      cleanShort(windowsText(object, "DeviceLocator")),
					Bank:         cleanShort(windowsText(object, "BankLabel")),
					Manufacturer: cleanShort(windowsText(object, "Manufacturer")),
					PartNumber:   cleanShort(windowsText(object, "PartNumber")),
					SerialNumber: cleanShort(windowsText(object, "SerialNumber")),
					AssetTag:     cleanShort(windowsText(object, "AssetTag")),
				}
				if capacity := windowsUint(object, "Capacity"); capacity > 0 && capacity <= 1<<62 {
					module.SizeBytes = int64Ptr(int64(capacity))
				}
				if memoryCode := windowsUint(object, "SMBIOSMemoryType", "MemoryType"); memoryCode > 0 && memoryCode <= 255 {
					module.Type = memoryType(byte(memoryCode))
				}
				if module.Type == nil {
					if rawType := windowsText(object, "SMBIOSMemoryType"); rawType != "" {
						module.Type = cleanShort(rawType)
					}
				}
				speed := windowsUint(object, "ConfiguredClockSpeed")
				if speed == 0 {
					speed = windowsUint(object, "Speed")
				}
				if speed > 0 && speed <= 1<<32 {
					module.SpeedMTS = int64Ptr(int64(speed))
				}
				if module.Locator != nil || module.SizeBytes != nil || module.PartNumber != nil || module.SerialNumber != nil {
					memory.Modules = append(memory.Modules, module)
				}
			}
		}
		if memory.TotalBytes == nil && len(memory.Modules) > 0 {
			var sum int64
			allKnown := true
			for _, module := range memory.Modules {
				if module.SizeBytes == nil {
					allKnown = false
					break
				}
				sum += *module.SizeBytes
			}
			if allKnown && sum > 0 {
				memory.TotalBytes = &sum
			}
		}
		if len(memory.Modules) > 1 {
			sort.SliceStable(memory.Modules, func(i, j int) bool {
				left := derefString(memory.Modules[i].Locator) + "\x00" + derefString(memory.Modules[i].Bank) + "\x00" + derefString(memory.Modules[i].SerialNumber)
				right := derefString(memory.Modules[j].Locator) + "\x00" + derefString(memory.Modules[j].Bank) + "\x00" + derefString(memory.Modules[j].SerialNumber)
				return strings.ToLower(left) < strings.ToLower(right)
			})
		}
		if memory.TotalBytes != nil || memoryOK {
			snapshot.Sections.Memory = memory
		}
	}
	collector.collectWindowsHardware(ctx, source, now, snapshot, diags)

	snapshot.Sections.OS = collectWindowsOS(source, arch, hostname)
	if software, ok := collectWindowsSoftware(source, collector.maxSoftware()); ok {
		snapshot.Sections.Software = software
	} else {
		diags.warning("software", "collector.unavailable", "windows software registry is unavailable")
	}
	snapshot.Sections.Virtualization = detectWindowsVirtualization(source, systemObject)
}

func firstWindowsObject(objects []map[string]any) map[string]any {
	if len(objects) == 0 {
		return nil
	}
	return objects[0]
}

func (collector Collector) windowsWMI(ctx context.Context, source platformSource, key string, diags *diagnostics) ([]map[string]any, bool) {
	script, ok := windowsWMIScripts[key]
	if !ok {
		return nil, false
	}
	commandCtx, cancel := context.WithTimeout(ctx, collector.commandTimeout())
	defer cancel()
	raw, err := source.command(commandCtx, "powershell.exe", "-NoLogo", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", script)
	if err != nil {
		code := "collector.unavailable"
		if errors.Is(err, context.DeadlineExceeded) || errors.Is(commandCtx.Err(), context.DeadlineExceeded) {
			code = "collector.timeout"
		}
		diags.warning(key, code, "windows inventory query "+key+" failed")
		return nil, false
	}
	return decodeWindowsObjects(raw), true
}

func (collector Collector) collectWindowsTPM(ctx context.Context, source platformSource, diags *diagnostics) *protocol.TPMSection {
	objects, ok := collector.windowsWMI(ctx, source, "tpm", diags)
	if !ok || len(objects) == 0 {
		return nil
	}
	object := objects[0]
	section := &protocol.TPMSection{Present: boolPtr(true)}
	spec := strings.TrimSpace(windowsText(object, "SpecVersion"))
	if spec != "" {
		if comma := strings.IndexAny(spec, ",;"); comma > 0 {
			spec = strings.TrimSpace(spec[:comma])
		}
		switch {
		case strings.HasPrefix(spec, "2."):
			section.Version = stringPtr("2.0")
		case strings.HasPrefix(spec, "1."):
			section.Version = stringPtr("1.2")
		default:
			section.Version = cleanShort(spec)
		}
	}
	return section
}

func windowsFirmwareMode(source platformSource) string {
	value, ok := source.registryValue(windowsControlKey, "PEFirmwareType")
	if ok {
		switch value.Kind {
		case "dword", "qword":
			if value.Uint64 == 1 {
				return "legacy"
			}
			if value.Uint64 == 2 {
				return "uefi"
			}
		case "string", "multi":
			raw := value.String
			if value.Kind == "multi" && len(value.Strings) > 0 {
				raw = value.Strings[0]
			}
			text := strings.ToLower(strings.TrimSpace(raw))
			if text == "1" || text == "bios" || text == "legacy" {
				return "legacy"
			}
			if text == "2" || text == "uefi" {
				return "uefi"
			}
		}
	}
	return "unknown"
}

func registryUint(source platformSource, registryPath, name string) (uint64, bool) {
	value, ok := source.registryValue(registryPath, name)
	if !ok {
		return 0, false
	}
	switch value.Kind {
	case "dword", "qword":
		return value.Uint64, true
	case "string":
		if number, ok := parseUnsigned(value.String); ok {
			return number, true
		}
	}
	return 0, false
}

func cleanWindowsText(raw string) string {
	return strings.TrimSpace(strings.Trim(raw, "\x00"))
}

func collectWindowsOS(source platformSource, arch, hostname string) *protocol.OSSection {
	section := &protocol.OSSection{Arch: cleanShort(arch)}
	productName := cleanShort(windowsRegistryText(source, windowsCurrentVersionKey, "ProductName"))
	displayVersion := cleanShort(windowsRegistryText(source, windowsCurrentVersionKey, "DisplayVersion"))
	if displayVersion == nil {
		displayVersion = cleanShort(windowsRegistryText(source, windowsCurrentVersionKey, "ReleaseId"))
	}
	if productName == nil {
		productName = cleanShort("Windows")
	}
	section.Name = productName
	build := cleanShort(windowsRegistryText(source, windowsCurrentVersionKey, "CurrentBuild"))
	if build == nil {
		build = cleanShort(windowsRegistryText(source, windowsCurrentVersionKey, "CurrentBuildNumber"))
	}
	section.Build = build
	major, majorOK := registryUint(source, windowsCurrentVersionKey, "CurrentMajorVersionNumber")
	minor, _ := registryUint(source, windowsCurrentVersionKey, "CurrentMinorVersionNumber")
	if majorOK && major > 0 && build != nil {
		version := itoa(int(major)) + "." + itoa(int(minor)) + "." + *build
		section.Version = cleanShort(version)
	} else {
		section.Version = displayVersion
	}
	if installationID := cleanShort(windowsRegistryText(source, windowsCurrentVersionKey, "InstallationID")); installationID != nil {
		section.InstallationID = installationID
	}
	if machineID := cleanShort(windowsRegistryText(source, windowsCryptographyKey, "MachineGuid")); machineID != nil {
		section.MachineID = machineID
	}
	section.InstalledAt = windowsRegistryDate(source, windowsCurrentVersionKey, "InstallDate")
	_ = hostname
	return section
}

func collectWindowsSoftware(source platformSource, maximum int) (*protocol.SoftwareSection, bool) {
	roots := []struct {
		path string
		arch string
	}{
		{path: uninstallRoot64, arch: "x64"},
		{path: uninstallRoot32, arch: "x86"},
		{path: uninstallRootUser, arch: ""},
	}
	found := false
	packages := []protocol.Package{}
	for _, root := range roots {
		subkeys, ok := source.registrySubkeys(root.path)
		if !ok {
			continue
		}
		found = true
		sort.Strings(subkeys)
		for _, subkey := range subkeys {
			if len(subkey) > 255 {
				continue
			}
			keyPath := root.path + `\` + subkey
			if value, ok := source.registryValue(keyPath, "SystemComponent"); ok && value.Kind == "dword" && value.Uint64 == 1 {
				continue
			}
			if value, ok := source.registryValue(keyPath, "ParentKeyName"); ok && strings.TrimSpace(value.String) != "" {
				continue
			}
			if value, ok := source.registryValue(keyPath, "ReleaseType"); ok {
				lower := strings.ToLower(strings.TrimSpace(value.String))
				if strings.Contains(lower, "update") || strings.Contains(lower, "hotfix") || strings.Contains(lower, "security update") {
					continue
				}
			}
			name := cleanShort(windowsRegistryText(source, keyPath, "DisplayName"))
			if name == nil {
				continue
			}
			pkg := protocol.Package{
				Name:         name,
				Version:      cleanShort(windowsRegistryText(source, keyPath, "DisplayVersion")),
				Publisher:    cleanShort(windowsRegistryText(source, keyPath, "Publisher")),
				Architecture: cleanShort(root.arch),
				InstalledAt:  windowsRegistryDate(source, keyPath, "InstallDate"),
				Source:       stringPtr("registry"),
			}
			if value, ok := source.registryValue(keyPath, "WindowsInstaller"); ok && value.Kind == "dword" && value.Uint64 == 1 {
				pkg.Source = stringPtr("msi")
			}
			if strings.HasPrefix(subkey, "{") && strings.HasSuffix(subkey, "}") && len(subkey) == 38 {
				pkg.ProductCode = cleanShort(subkey)
			}
			packages = append(packages, pkg)
		}
	}
	if !found {
		return nil, false
	}
	return buildSoftwareSection(packages, maximum), true
}

func detectWindowsVirtualization(source platformSource, systemObject map[string]any) *protocol.VirtualizationSection {
	section := &protocol.VirtualizationSection{}
	if _, ok := source.env("CONTAINER_SANDBOX_MOUNT_POINT"); ok {
		section.VirtualizationType = stringPtr("container")
		section.Hypervisor = stringPtr("windows-container")
		section.Provider = stringPtr("microsoft")
		return section
	}
	if systemObject == nil {
		section.VirtualizationType = stringPtr("unknown")
		return section
	}
	vendor := strings.ToLower(windowsText(systemObject, "Manufacturer"))
	model := strings.ToLower(windowsText(systemObject, "Model"))
	combined := vendor + " " + model
	hypervisor := ""
	provider := ""
	switch {
	case strings.Contains(combined, "vmware"):
		hypervisor = "vmware"
	case strings.Contains(combined, "virtualbox") || strings.Contains(combined, "innotek"):
		hypervisor = "virtualbox"
	case strings.Contains(combined, "xen"):
		hypervisor = "xen"
	case strings.Contains(combined, "amazon ec2"):
		hypervisor, provider = "kvm", "aws"
	case strings.Contains(combined, "google compute engine"):
		hypervisor, provider = "kvm", "gcp"
	case strings.Contains(combined, "openstack"):
		hypervisor, provider = "kvm", "openstack"
	case strings.Contains(combined, "qemu"):
		hypervisor = "qemu"
	case strings.Contains(combined, "kvm"):
		hypervisor = "kvm"
	case strings.Contains(combined, "microsoft corporation") && strings.Contains(combined, "virtual"):
		hypervisor = "hyperv"
	}
	hypervisorPresent, _ := windowsBool(systemObject, "HypervisorPresent")
	if hypervisor != "" || hypervisorPresent {
		section.VirtualizationType = stringPtr("vm")
		if hypervisor != "" {
			section.Hypervisor = stringPtr(hypervisor)
		}
		if provider != "" {
			section.Provider = stringPtr(provider)
		}
		return section
	}
	section.VirtualizationType = stringPtr("physical")
	return section
}

func windowsSubkeyDisplayName(raw string) string {
	value := strings.TrimSpace(raw)
	if strings.HasPrefix(value, "@") {
		if index := strings.LastIndex(value, ";"); index >= 0 && index+1 < len(value) {
			value = strings.TrimSpace(value[index+1:])
		}
	}
	return value
}

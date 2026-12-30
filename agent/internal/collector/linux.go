package collector

import (
	"context"
	"strings"
	"time"

	"github.com/mirivlad/MIRV/agent/internal/protocol"
)

func (collector Collector) collectLinux(ctx context.Context, source platformSource, now time.Time, hostname, arch string, snapshot *protocol.Snapshot, diags *diagnostics) {
	hostDomain, hostFQDN, hostTimezone := collectLinuxHost(source, hostname)
	snapshot.Host.Domain = hostDomain
	snapshot.Host.FQDN = hostFQDN
	snapshot.Host.Timezone = hostTimezone

	var facts smbiosFacts
	smbiosRead := false
	if table, err := source.readFile("/sys/firmware/dmi/tables/DMI"); err == nil {
		facts = parseSMBIOSTable(table)
		smbiosRead = true
	} else {
		if native, ok := source.(interface{ nativeHost() bool }); ok && native.nativeHost() {
			if modules, available, helperErr := requestSMBIOSModules(ctx); helperErr == nil && available {
				facts.Present = true
				facts.MemoryModules = modules
				smbiosRead = true
			}
		}
		if !smbiosRead {
			diags.warning("memory", "collector.smbios_unavailable", "SMBIOS memory module details are unavailable")
		}
	}
	dmiPresent := facts.Present || source.exists("/sys/class/dmi/id")
	vendor := firstNonNil(cleanShort(readSourceText(source, "/sys/class/dmi/id/sys_vendor")), facts.SystemVendor)
	model := firstNonNil(cleanShort(readSourceText(source, "/sys/class/dmi/id/product_name")), facts.SystemModel)
	version := firstNonNil(cleanShort(readSourceText(source, "/sys/class/dmi/id/product_version")), facts.SystemVersion)

	firmwareMode := "unknown"
	if source.exists("/sys/firmware/efi") {
		firmwareMode = "uefi"
	} else if dmiPresent {
		firmwareMode = "legacy"
	}
	system := &protocol.SystemSection{
		Hostname:     cleanShort(hostname),
		Domain:       hostDomain,
		Arch:         cleanShort(arch),
		FirmwareMode: &firmwareMode,
		Vendor:       vendor,
		Model:        model,
		Version:      version,
	}
	if boot := readLinuxBootTime(source); boot != nil {
		system.BootTime = boot
	}
	system.TPM = readLinuxTPM(source)
	snapshot.Sections.System = system

	if dmiPresent || facts.SMBIOS != nil {
		smbios := &protocol.SMBIOSSection{}
		if facts.SMBIOS != nil {
			*smbios = *facts.SMBIOS
		}
		if smbios.Manufacturer == nil {
			smbios.Manufacturer = cleanShort(readSourceText(source, "/sys/class/dmi/id/sys_vendor"))
		}
		if smbios.ProductName == nil {
			smbios.ProductName = cleanShort(readSourceText(source, "/sys/class/dmi/id/product_name"))
		}
		if smbios.UUID == nil {
			smbios.UUID = normalizeUUID(readSourceText(source, "/sys/class/dmi/id/product_uuid"))
		}
		if smbios.SerialNumber == nil {
			smbios.SerialNumber = cleanShort(readSourceText(source, "/sys/class/dmi/id/product_serial"))
		}
		if smbios.SKU == nil {
			smbios.SKU = cleanShort(readSourceText(source, "/sys/class/dmi/id/product_sku"))
		}
		if smbios.Family == nil {
			smbios.Family = cleanShort(readSourceText(source, "/sys/class/dmi/id/product_family"))
		}
		if !emptySMBIOS(smbios) {
			snapshot.Sections.SMBIOS = smbios
		}
	}
	if facts.BIOS != nil || source.exists("/sys/class/dmi/id/bios_vendor") {
		bios := &protocol.BIOSSection{}
		if facts.BIOS != nil {
			*bios = *facts.BIOS
		}
		if bios.Vendor == nil {
			bios.Vendor = cleanShort(readSourceText(source, "/sys/class/dmi/id/bios_vendor"))
		}
		if bios.Version == nil {
			bios.Version = cleanShort(readSourceText(source, "/sys/class/dmi/id/bios_version"))
		}
		if bios.ReleaseDate == nil {
			bios.ReleaseDate = normalizeDate(readSourceText(source, "/sys/class/dmi/id/bios_date"))
		}
		if bios.Vendor != nil || bios.Version != nil || bios.ReleaseDate != nil {
			snapshot.Sections.BIOS = bios
		}
	}
	if facts.Baseboard != nil || source.exists("/sys/class/dmi/id/board_vendor") {
		board := &protocol.BaseboardSection{}
		if facts.Baseboard != nil {
			*board = *facts.Baseboard
		}
		if board.Manufacturer == nil {
			board.Manufacturer = cleanShort(readSourceText(source, "/sys/class/dmi/id/board_vendor"))
		}
		if board.Product == nil {
			board.Product = cleanShort(readSourceText(source, "/sys/class/dmi/id/board_name"))
		}
		if board.Version == nil {
			board.Version = cleanShort(readSourceText(source, "/sys/class/dmi/id/board_version"))
		}
		if board.SerialNumber == nil {
			board.SerialNumber = cleanShort(readSourceText(source, "/sys/class/dmi/id/board_serial"))
		}
		if board.AssetTag == nil {
			board.AssetTag = cleanShort(readSourceText(source, "/sys/class/dmi/id/board_asset_tag"))
		}
		if board.Manufacturer != nil || board.Product != nil || board.Version != nil || board.SerialNumber != nil || board.AssetTag != nil {
			snapshot.Sections.Baseboard = board
		}
	}
	if facts.Chassis != nil || source.exists("/sys/class/dmi/id/chassis_vendor") {
		chassis := &protocol.ChassisSection{}
		if facts.Chassis != nil {
			*chassis = *facts.Chassis
		}
		if chassis.Manufacturer == nil {
			chassis.Manufacturer = cleanShort(readSourceText(source, "/sys/class/dmi/id/chassis_vendor"))
		}
		if chassis.Type == nil {
			rawType := strings.TrimSpace(readSourceText(source, "/sys/class/dmi/id/chassis_type"))
			if number, ok := parseUnsigned(rawType); ok && number <= 255 {
				chassis.Type = chassisType(byte(number))
			} else {
				chassis.Type = cleanShort(rawType)
			}
		}
		if chassis.SerialNumber == nil {
			chassis.SerialNumber = cleanShort(readSourceText(source, "/sys/class/dmi/id/chassis_serial"))
		}
		if chassis.AssetTag == nil {
			chassis.AssetTag = cleanShort(readSourceText(source, "/sys/class/dmi/id/chassis_asset_tag"))
		}
		if chassis.Manufacturer != nil || chassis.SerialNumber != nil || chassis.AssetTag != nil {
			snapshot.Sections.Chassis = chassis
		}
	}

	procCPU, procFlags := parseProcCPUInfo(source)
	cpu := mergeCPUSockets(facts.CPU, procCPU)
	if len(cpu) > 0 {
		cpuSection := &protocol.CPUSection{Sockets: cpu}
		cpuSection.TotalCores = sumOptionalInts(cpu, func(socket protocol.CPUSocket) *int { return socket.Cores })
		cpuSection.TotalThreads = sumOptionalInts(cpu, func(socket protocol.CPUSocket) *int { return socket.Threads })
		snapshot.Sections.CPU = cpuSection
	}

	memory := collectLinuxMemory(source, facts)
	if memory != nil {
		snapshot.Sections.Memory = memory
	}
	if disks, ok := collectLinuxDisks(source); ok {
		snapshot.Sections.Disks = disks
	} else {
		diags.warning("disks", "collector.unavailable", "block device metadata is unavailable")
	}
	if gpus, ok := collectLinuxGPUs(source); ok {
		snapshot.Sections.GPUs = gpus
	}
	if nics, ok := collectLinuxNICs(source, now); ok {
		snapshot.Sections.NICs = nics
	}
	if monitors, ok := collectLinuxMonitors(source); ok {
		snapshot.Sections.Monitors = monitors
	}
	snapshot.Sections.OS = collectLinuxOS(source, arch)
	if software := collectLinuxSoftware(ctx, collector, source, diags); software != nil {
		snapshot.Sections.Software = software
	}
	if peripherals, ok := collectLinuxPeripherals(source); ok {
		snapshot.Sections.Peripherals = peripherals
	}
	snapshot.Sections.Virtualization = detectLinuxVirtualization(source, dmiPresent, vendor, model, procFlags, facts)
}

func readSourceText(source platformSource, logicalPath string) string {
	data, err := source.readFile(logicalPath)
	if err != nil {
		return ""
	}
	return strings.TrimSpace(strings.Trim(string(data), "\x00"))
}

func firstNonNil(values ...*string) *string {
	for _, value := range values {
		if value != nil {
			return value
		}
	}
	return nil
}

func emptySMBIOS(section *protocol.SMBIOSSection) bool {
	return section == nil || (section.Manufacturer == nil && section.ProductName == nil && section.UUID == nil &&
		section.SerialNumber == nil && section.SKU == nil && section.AssetTag == nil && section.Family == nil)
}

func collectLinuxHost(source platformSource, hostname string) (*string, *string, *string) {
	var domain *string
	if data, err := source.readFile("/etc/resolv.conf"); err == nil {
		for _, line := range strings.Split(string(data), "\n") {
			fields := strings.Fields(strings.TrimSpace(line))
			if len(fields) >= 2 && (fields[0] == "search" || fields[0] == "domain") {
				candidate := strings.TrimSuffix(fields[1], ".")
				domain = cleanShort(candidate)
				break
			}
		}
	}
	fqdnText := hostname
	if strings.Contains(hostname, ".") {
		parts := strings.SplitN(hostname, ".", 2)
		if candidate := cleanShort(parts[0]); candidate != nil {
			if domain == nil {
				domain = cleanShort(parts[1])
			}
			fqdnText = hostname
		}
	} else if domain != nil {
		fqdnText = hostname + "." + *domain
	}
	fqdn := cleanShort(fqdnText)
	var timezone *string
	if text := readSourceText(source, "/etc/timezone"); text != "" {
		if line, _, _ := strings.Cut(text, "\n"); line != "" {
			timezone = cleanShort(line)
		}
	}
	if timezone == nil {
		if target, err := source.readlink("/etc/localtime"); err == nil {
			if index := strings.Index(target, "zoneinfo/"); index >= 0 {
				candidate := strings.TrimSpace(target[index+len("zoneinfo/"):])
				if !strings.Contains(candidate, "..") {
					timezone = cleanShort(candidate)
				}
			}
		}
	}
	return domain, fqdn, timezone
}

func readLinuxBootTime(source platformSource) *string {
	data, err := source.readFile("/proc/stat")
	if err != nil {
		return nil
	}
	for _, line := range strings.Split(string(data), "\n") {
		fields := strings.Fields(line)
		if len(fields) == 2 && fields[0] == "btime" {
			if seconds, ok := parseUnsigned(fields[1]); ok && seconds > 0 {
				formatted := time.Unix(int64(seconds), 0).UTC().Format(time.RFC3339)
				return &formatted
			}
		}
	}
	return nil
}

func readLinuxTPM(source platformSource) *protocol.TPMSection {
	entries, err := source.readDir("/sys/class/tpm")
	if err != nil {
		return nil
	}
	var device string
	for _, entry := range entries {
		if strings.HasPrefix(entry, "tpm") {
			device = entry
			break
		}
	}
	if device == "" {
		return &protocol.TPMSection{Present: boolPtr(false)}
	}
	section := &protocol.TPMSection{Present: boolPtr(true)}
	raw := strings.TrimSpace(readSourceText(source, "/sys/class/tpm/"+device+"/tpm_version_major"))
	switch raw {
	case "", "0", "unknown":
		return section
	case "1":
		section.Version = stringPtr("1.2")
	case "2":
		section.Version = stringPtr("2.0")
	default:
		section.Version = cleanShort(raw)
	}
	return section
}

type procCPUSocket struct {
	socket  string
	model   string
	vendor  string
	cores   int
	threads int
	mhz     float64
}

func parseProcCPUInfo(source platformSource) ([]protocol.CPUSocket, map[string]bool) {
	data, err := source.readFile("/proc/cpuinfo")
	if err != nil {
		return nil, nil
	}
	flags := map[string]bool{}
	type block struct {
		fields map[string]string
	}
	var blocks []block
	var current map[string]string
	global := map[string]string{}
	flush := func() {
		if len(current) > 0 {
			blocks = append(blocks, block{fields: current})
			current = nil
		}
	}
	for _, line := range strings.Split(string(data), "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" {
			flush()
			continue
		}
		key, value, ok := strings.Cut(trimmed, ":")
		if !ok {
			continue
		}
		key = strings.ToLower(strings.TrimSpace(key))
		value = strings.TrimSpace(value)
		if key == "flags" || key == "features" {
			for _, flag := range strings.Fields(value) {
				flags[flag] = true
			}
		}
		if key == "processor" {
			flush()
			current = map[string]string{key: value}
			continue
		}
		if current != nil {
			current[key] = value
		} else {
			global[key] = value
		}
	}
	flush()
	socketIndex := map[string]int{}
	stabledFrequency := map[string]float64{}
	var sockets []procCPUSocket
	for _, block := range blocks {
		fields := block.fields
		physicalID, hasPhysical := fields["physical id"]
		key := "default"
		if hasPhysical && physicalID != "" {
			key = "physical:" + physicalID
		}
		index, exists := socketIndex[key]
		if !exists {
			index = len(sockets)
			socketIndex[key] = index
			sockets = append(sockets, procCPUSocket{})
		}
		socket := &sockets[index]
		if socket.model == "" {
			for _, candidate := range []string{fields["model name"], fields["processor model"], fields["cpu model"], global["hardware"]} {
				if candidate != "" {
					socket.model = candidate
					break
				}
			}
		}
		if socket.vendor == "" {
			for _, candidate := range []string{fields["vendor_id"], armImplementerVendor(fields["cpu implementer"]), fields["vendor"]} {
				if candidate != "" {
					socket.vendor = candidate
					break
				}
			}
		}
		// Current /proc/cpuinfo MHz fluctuates with frequency scaling. Prefer
		// the kernel's stable maximum frequency for that logical CPU when exposed.
		if processorID := fields["processor"]; processorID != "" {
			if maxMHz, known := stabledFrequency[processorID]; known {
				if maxMHz > socket.mhz {
					socket.mhz = maxMHz
				}
			} else if raw := strings.TrimSpace(readSourceText(source, "/sys/devices/system/cpu/cpu"+processorID+"/cpufreq/cpuinfo_max_freq")); raw != "" {
				if khz, ok := parseUnsigned(raw); ok && khz > 0 && khz <= 100_000_000 {
					maxMHz := float64(khz) / 1000
					stabledFrequency[processorID] = maxMHz
					if maxMHz > socket.mhz {
						socket.mhz = maxMHz
					}
					goto frequencyDone
				}
			}
		}
		if mhz := parseFloat(fields["cpu mhz"]); mhz > socket.mhz {
			socket.mhz = mhz
		}
	frequencyDone:
		socket.threads++
		if value, ok := parseUnsigned(fields["cpu cores"]); ok && int(value) > socket.cores {
			socket.cores = int(value)
		}
	}
	if len(sockets) == 0 && len(global) > 0 {
		sockets = append(sockets, procCPUSocket{model: global["hardware"], vendor: global["vendor_id"]})
	}
	out := make([]protocol.CPUSocket, 0, len(sockets))
	for index, socket := range sockets {
		result := protocol.CPUSocket{
			Socket: stringPtr("CPU" + itoa(index)),
			Model:  cleanShort(socket.model),
			Vendor: cleanShort(socket.vendor),
		}
		if socket.cores <= 0 {
			socket.cores = socket.threads
		}
		if socket.cores > 0 {
			result.Cores = intPtr(socket.cores)
		}
		if socket.threads > 0 {
			result.Threads = intPtr(socket.threads)
		}
		if socket.mhz > 0 {
			result.FrequencyMHz = floatPtr(socket.mhz)
		}
		out = append(out, result)
	}
	return out, flags
}

func armImplementerVendor(raw string) string {
	implementer := normalizeHexID(raw)
	names := map[string]string{
		"0041": "ARM", "0042": "Broadcom", "0043": "Cavium", "0048": "HiSilicon",
		"004e": "NVIDIA", "0051": "Qualcomm", "0061": "Apple",
	}
	return names[implementer]
}

func parseFloat(raw string) float64 {
	fields := strings.Fields(strings.TrimSpace(raw))
	if len(fields) == 0 {
		return 0
	}
	value := parsePositiveFloat(fields[0])
	if value == nil {
		return 0
	}
	return *value
}

func itoa(value int) string {
	if value == 0 {
		return "0"
	}
	digits := make([]byte, 0, 10)
	for value > 0 {
		digits = append([]byte{byte('0' + value%10)}, digits...)
		value /= 10
	}
	return string(digits)
}

func mergeCPUSockets(dmi []protocol.CPUSocket, proc []protocol.CPUSocket) []protocol.CPUSocket {
	if len(dmi) == 0 {
		if len(proc) > 64 {
			return proc[:64]
		}
		return proc
	}
	if len(proc) == 0 {
		if len(dmi) > 64 {
			return dmi[:64]
		}
		return dmi
	}
	out := make([]protocol.CPUSocket, 0, len(dmi))
	for index, socket := range dmi {
		fallback := protocol.CPUSocket{}
		if index < len(proc) {
			fallback = proc[index]
		}
		merged := socket
		if merged.Socket == nil {
			merged.Socket = fallback.Socket
		}
		if merged.Model == nil {
			merged.Model = fallback.Model
		}
		if merged.Vendor == nil {
			merged.Vendor = fallback.Vendor
		}
		if merged.Cores == nil {
			merged.Cores = fallback.Cores
		}
		if merged.Threads == nil {
			merged.Threads = fallback.Threads
		}
		if merged.FrequencyMHz == nil {
			merged.FrequencyMHz = fallback.FrequencyMHz
		}
		out = append(out, merged)
	}
	if len(proc) > len(dmi) {
		out = append(out, proc[len(dmi):]...)
	}
	if len(out) > 64 {
		out = out[:64]
	}
	return out
}

func sumOptionalInts(sockets []protocol.CPUSocket, getter func(protocol.CPUSocket) *int) *int {
	total := 0
	for _, socket := range sockets {
		value := getter(socket)
		if value == nil {
			return nil
		}
		total += *value
	}
	if total == 0 {
		return nil
	}
	return &total
}

func collectLinuxMemory(source platformSource, facts smbiosFacts) *protocol.MemorySection {
	totalData, meminfoErr := source.readFile("/proc/meminfo")
	var totalBytes *int64
	if meminfoErr == nil {
		for _, line := range strings.Split(string(totalData), "\n") {
			if strings.HasPrefix(line, "MemTotal:") {
				fields := strings.Fields(line)
				if len(fields) >= 2 {
					if kB, ok := parseUnsigned(fields[1]); ok && kB > 0 {
						bytes := kB * 1024
						if bytes <= 1<<62 {
							totalBytes = int64Ptr(int64(bytes))
						}
					}
				}
				break
			}
		}
	}
	modules := facts.MemoryModules
	if modules == nil {
		modules = []protocol.MemoryModule{}
	}
	if totalBytes == nil && len(modules) > 0 {
		var sum int64
		allKnown := true
		for _, module := range modules {
			if module.SizeBytes == nil {
				allKnown = false
				break
			}
			sum += *module.SizeBytes
		}
		if allKnown && sum > 0 {
			totalBytes = &sum
		}
	}
	if meminfoErr != nil && len(modules) == 0 {
		return nil
	}
	return &protocol.MemorySection{TotalBytes: totalBytes, Modules: modules}
}

func detectLinuxVirtualization(source platformSource, dmiPresent bool, vendor, model *string, flags map[string]bool, facts smbiosFacts) *protocol.VirtualizationSection {
	section := &protocol.VirtualizationSection{}
	cgroup := readSourceText(source, "/proc/1/cgroup")
	container := ""
	if source.exists("/.dockerenv") {
		container = "docker"
	} else if source.exists("/run/.containerenv") {
		container = "podman"
	} else {
		lower := strings.ToLower(cgroup)
		switch {
		case strings.Contains(lower, "kubepods"):
			container = "kubernetes"
		case strings.Contains(lower, "docker"):
			container = "docker"
		case strings.Contains(lower, "containerd"):
			container = "containerd"
		case strings.Contains(lower, "lxc"):
			container = "lxc"
		}
	}
	if container != "" {
		section.VirtualizationType = stringPtr("container")
		section.Hypervisor = stringPtr(container)
		section.Provider = stringPtr(container)
		if instance := containerInstanceID(cgroup); instance != "" {
			section.InstanceID = cleanShort(instance)
		}
		return section
	}
	combined := ""
	if vendor != nil {
		combined += strings.ToLower(*vendor) + " "
	}
	if model != nil {
		combined += strings.ToLower(*model) + " "
	}
	if facts.SMBIOS != nil && facts.SMBIOS.SerialNumber != nil {
		combined += strings.ToLower(*facts.SMBIOS.SerialNumber)
	}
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
	case strings.Contains(combined, "microsoft corporation") && strings.Contains(combined, "virtual"):
		hypervisor = "hyperv"
	case strings.Contains(combined, "qemu") || strings.Contains(combined, "kvm") || strings.Contains(combined, "openstack"):
		hypervisor = "kvm"
		if strings.Contains(combined, "openstack") {
			provider = "openstack"
		}
	}
	if hypervisor != "" || flags["hypervisor"] {
		section.VirtualizationType = stringPtr("vm")
		if hypervisor != "" {
			section.Hypervisor = stringPtr(hypervisor)
		}
		if provider != "" {
			section.Provider = stringPtr(provider)
		}
		return section
	}
	if dmiPresent {
		section.VirtualizationType = stringPtr("physical")
	} else {
		section.VirtualizationType = stringPtr("unknown")
	}
	return section
}

func containerInstanceID(cgroup string) string {
	for _, field := range strings.FieldsFunc(cgroup, func(r rune) bool {
		return r == '/' || r == ':' || r == '\n' || r == ' ' || r == '\t'
	}) {
		trimmed := strings.TrimSuffix(field, ".scope")
		for _, prefix := range []string{"docker-", "libpod-", "cri-containerd-", "containerd-"} {
			if strings.HasPrefix(trimmed, prefix) {
				trimmed = strings.TrimPrefix(trimmed, prefix)
				break
			}
		}
		if len(trimmed) == 64 && isHexString(trimmed) {
			return strings.ToLower(trimmed)
		}
	}
	return ""
}

func isHexString(value string) bool {
	if value == "" {
		return false
	}
	for _, character := range value {
		if !strings.ContainsRune("0123456789abcdefABCDEF", character) {
			return false
		}
	}
	return true
}

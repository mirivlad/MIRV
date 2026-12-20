package collector

import (
	"path"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/mirivlad/MIRV/agent/internal/protocol"
)

var linuxCardPattern = regexp.MustCompile(`^card[0-9]+$`)

func collectLinuxDisks(source platformSource) (*[]protocol.Disk, bool) {
	names, err := source.readDir("/sys/block")
	if err != nil {
		return nil, false
	}
	partitions := parseProcPartitions(source)
	mounts := parseProcMounts(source)
	disks := []protocol.Disk{}
	for _, name := range names {
		if len(disks) >= 256 {
			break
		}
		lower := strings.ToLower(name)
		if strings.HasPrefix(lower, "loop") || strings.HasPrefix(lower, "ram") ||
			strings.HasPrefix(lower, "zram") || strings.HasPrefix(lower, "fd") {
			continue
		}
		base := "/sys/block/" + name
		disk := protocol.Disk{
			Model:        cleanShort(firstSourceText(source, base+"/device/model", base+"/device/name")),
			SerialNumber: cleanShort(firstSourceText(source, base+"/device/serial", base+"/serial")),
			AssetTag:     cleanShort(firstSourceText(source, base+"/device/asset_tag")),
			Interface:    cleanShort(firstSourceText(source, base+"/device/transport", base+"/device/interface")),
			Firmware:     cleanShort(firstSourceText(source, base+"/device/firmware_rev", base+"/device/rev")),
			Volumes:      []protocol.DiskVolume{},
		}
		if rawSize := readSourceText(source, base+"/size"); rawSize != "" {
			if sectors, ok := parseUnsigned(rawSize); ok && sectors > 0 && sectors <= (1<<63-1)/512 {
				disk.SizeBytes = int64Ptr(int64(sectors * 512))
			}
		}
		if disk.Interface == nil {
			switch {
			case strings.HasPrefix(lower, "nvme"):
				disk.Interface = stringPtr("NVMe")
			case strings.HasPrefix(lower, "mmcblk"):
				disk.Interface = stringPtr("MMC")
			case strings.HasPrefix(lower, "vd"):
				disk.Interface = stringPtr("VirtIO")
			case strings.HasPrefix(lower, "dm-"):
				disk.Interface = stringPtr("RAID")
			case strings.HasPrefix(lower, "sd"), strings.HasPrefix(lower, "hd"):
				disk.Interface = stringPtr("SCSI")
			}
		}
		mediaType := ""
		if rotational := strings.TrimSpace(readSourceText(source, base+"/queue/rotational")); rotational != "" {
			if rotational == "0" {
				mediaType = "ssd"
			} else if rotational == "1" {
				mediaType = "hdd"
			}
		}
		if strings.HasPrefix(lower, "nvme") {
			mediaType = "nvme"
		} else if strings.HasPrefix(lower, "dm-") || strings.HasPrefix(lower, "md") {
			mediaType = "raid"
		}
		if mediaType != "" {
			disk.MediaType = &mediaType
		}
		disk.Volumes = linuxVolumesForDisk(name, names, mounts, partitions)
		if disk.Model == nil && disk.SerialNumber == nil && disk.SizeBytes == nil && len(disk.Volumes) == 0 {
			continue
		}
		disks = append(disks, disk)
	}
	return &disks, true
}

func firstSourceText(source platformSource, paths ...string) string {
	for _, logicalPath := range paths {
		if value := readSourceText(source, logicalPath); value != "" {
			return value
		}
	}
	return ""
}

func parseProcPartitions(source platformSource) map[string]uint64 {
	result := map[string]uint64{}
	data, err := source.readFile("/proc/partitions")
	if err != nil {
		return result
	}
	for _, line := range strings.Split(string(data), "\n") {
		fields := strings.Fields(line)
		if len(fields) != 4 {
			continue
		}
		blocks, ok := parseUnsigned(fields[2])
		if !ok || blocks == 0 || blocks > (1<<63-1)/1024 {
			continue
		}
		result[fields[3]] = blocks * 1024
	}
	return result
}

type linuxMount struct {
	source     string
	mountpoint string
	fileSystem string
}

func parseProcMounts(source platformSource) []linuxMount {
	var mounts []linuxMount
	data, err := source.readFile("/proc/mounts")
	if err != nil {
		return mounts
	}
	for _, line := range strings.Split(string(data), "\n") {
		fields := strings.Fields(line)
		if len(fields) < 3 || !strings.HasPrefix(fields[0], "/dev/") {
			continue
		}
		mountpoint := strings.ReplaceAll(fields[1], `\040`, " ")
		mounts = append(mounts, linuxMount{source: fields[0], mountpoint: mountpoint, fileSystem: fields[2]})
	}
	return mounts
}

func linuxVolumesForDisk(diskName string, devices []string, mounts []linuxMount, partitions map[string]uint64) []protocol.DiskVolume {
	volumes := []protocol.DiskVolume{}
	for _, mount := range mounts {
		if len(volumes) >= 64 {
			break
		}
		base := path.Base(mount.source)
		matched := matchLinuxDisk(base, devices)
		if matched != diskName {
			continue
		}
		name := cleanShort(mount.mountpoint)
		fileSystem := cleanShort(mount.fileSystem)
		if name == nil && fileSystem == nil {
			continue
		}
		volume := protocol.DiskVolume{Name: name, FileSystem: fileSystem}
		if capacity, ok := partitions[base]; ok && capacity > 0 && capacity <= 1<<62 {
			volume.CapacityBytes = int64Ptr(int64(capacity))
		}
		volumes = append(volumes, volume)
	}
	return volumes
}

func matchLinuxDisk(partition string, devices []string) string {
	sorted := append([]string(nil), devices...)
	sort.Slice(sorted, func(i, j int) bool { return len(sorted[i]) > len(sorted[j]) })
	for _, device := range sorted {
		if partition == device {
			return device
		}
		if strings.HasPrefix(partition, device) {
			rest := partition[len(device):]
			if rest != "" && (rest[0] == 'p' || (rest[0] >= '0' && rest[0] <= '9')) {
				return device
			}
		}
	}
	return ""
}

func parseUevent(raw string) map[string]string {
	values := map[string]string{}
	for _, line := range strings.Split(raw, "\n") {
		key, value, ok := strings.Cut(strings.TrimSpace(line), "=")
		if ok && key != "" {
			values[key] = strings.TrimSpace(value)
		}
	}
	return values
}

func collectLinuxGPUs(source platformSource) (*[]protocol.GPU, bool) {
	names, err := source.readDir("/sys/class/drm")
	if err != nil {
		return nil, false
	}
	gpus := []protocol.GPU{}
	for _, name := range names {
		if len(gpus) >= 64 {
			break
		}
		if !linuxCardPattern.MatchString(name) {
			continue
		}
		base := "/sys/class/drm/" + name + "/device"
		uevent := parseUevent(readSourceText(source, base+"/uevent"))
		pciID := strings.ToLower(strings.TrimSpace(uevent["PCI_ID"]))
		vendorHex := normalizeHexID(uevent["PCI_VENDOR_ID"])
		if vendorHex == "" {
			vendorHex = normalizeHexID(readSourceText(source, base+"/vendor"))
		}
		deviceHex := normalizeHexID(uevent["PCI_DEVICE_ID"])
		if deviceHex == "" {
			deviceHex = normalizeHexID(readSourceText(source, base+"/device"))
		}
		if pciID == "" && vendorHex != "" && deviceHex != "" {
			pciID = vendorHex + ":" + deviceHex
		}
		vendorName := gpuVendorName(vendorHex)
		model := cleanShort(uevent["PRODUCT_NAME"])
		if pciID == "" && vendorName == nil && model == nil {
			continue
		}
		gpu := protocol.GPU{Model: model, PCIID: cleanShort(pciID), SerialNumber: cleanShort(uevent["SERIAL"]), VBIOSVersion: cleanShort(uevent["VBIOS_VERSION"])}
		if vendorName != nil {
			gpu.Vendor = cleanShort(*vendorName)
		}
		gpus = append(gpus, gpu)
	}
	return &gpus, true
}

func normalizeHexID(raw string) string {
	value := strings.ToLower(strings.TrimSpace(raw))
	value = strings.TrimPrefix(value, "0x")
	if value == "" || len(value) > 8 {
		return ""
	}
	for _, character := range value {
		if !strings.ContainsRune("0123456789abcdef", character) {
			return ""
		}
	}
	for len(value) < 4 {
		value = "0" + value
	}
	return value
}

func gpuVendorName(vendorHex string) *string {
	names := map[string]string{
		"10de": "NVIDIA", "1002": "AMD", "1022": "AMD", "8086": "Intel",
		"1af4": "Red Hat", "1234": "QEMU", "15ad": "VMware", "1414": "Microsoft",
	}
	if name, ok := names[vendorHex]; ok {
		return &name
	}
	return nil
}

func collectLinuxNICs(source platformSource, now time.Time) (*[]protocol.NIC, bool) {
	names, err := source.readDir("/sys/class/net")
	if err != nil {
		return nil, false
	}
	nics := []protocol.NIC{}
	observedAt := now.UTC().Format(time.RFC3339)
	for _, name := range names {
		if len(nics) >= 256 {
			break
		}
		if name == "lo" {
			continue
		}
		base := "/sys/class/net/" + name
		mac := normalizeMAC(readSourceText(source, base+"/address"))
		permanent := normalizeMAC(readSourceText(source, base+"/permanent_address"))
		if permanent == nil && mac != nil && strings.TrimSpace(readSourceText(source, base+"/addr_assign_type")) == "0" {
			copyMAC := *mac
			permanent = &copyMAC
		}
		nicType := linkType(readSourceText(source, base+"/type"))
		if source.exists(base + "/wireless") {
			nicType = stringPtr("wifi")
		}
		var virtual *bool
		if source.exists("/sys/devices/virtual/net/" + name) {
			virtual = boolPtr(true)
		} else if source.exists(base + "/device") {
			virtual = boolPtr(false)
		}
		ips := []protocol.NICIP{}
		seen := map[string]bool{}
		for _, address := range source.interfaceAddresses(name) {
			if len(ips) >= 64 {
				break
			}
			cleaned := cleanShort(address)
			if cleaned == nil || seen[*cleaned] {
				continue
			}
			seen[*cleaned] = true
			timestamp := observedAt
			ips = append(ips, protocol.NICIP{Address: cleaned, ObservedAt: &timestamp})
		}
		nic := protocol.NIC{
			Name:         cleanShort(name),
			MAC:          mac,
			PermanentMAC: permanent,
			Type:         nicType,
			Virtual:      virtual,
			IPs:          ips,
		}
		if nic.Name == nil {
			continue
		}
		nics = append(nics, nic)
	}
	return &nics, true
}

func linkType(raw string) *string {
	switch strings.TrimSpace(raw) {
	case "1":
		return stringPtr("ethernet")
	case "32":
		return stringPtr("infiniband")
	case "512":
		return stringPtr("ppp")
	case "772":
		return stringPtr("loopback")
	case "776":
		return stringPtr("ip6tnl")
	case "65534":
		return stringPtr("none")
	}
	return nil
}

func collectLinuxMonitors(source platformSource) (*[]protocol.Monitor, bool) {
	entries, err := source.readDir("/sys/class/drm")
	if err != nil {
		return nil, false
	}
	monitors := []protocol.Monitor{}
	for _, entry := range entries {
		if len(monitors) >= 64 {
			break
		}
		if !strings.Contains(entry, "-") {
			continue
		}
		raw, err := source.readFile("/sys/class/drm/" + entry + "/edid")
		if err != nil || len(raw) == 0 {
			continue
		}
		connector := drmConnector(entry)
		monitor, ok := parseEDID(raw, connector)
		if ok {
			monitors = append(monitors, monitor)
		}
	}
	return &monitors, true
}

func drmConnector(entry string) string {
	index := strings.Index(entry, "-")
	if index < 0 || index+1 >= len(entry) {
		return ""
	}
	suffix := entry[index+1:]
	parts := strings.Split(suffix, "-")
	base := parts[0]
	switch base {
	case "DP":
		return "DisplayPort"
	case "HDMI", "HDMI-A":
		return "HDMI"
	case "eDP":
		return "eDP"
	case "DVI", "DVI-D", "DVI-I":
		return "DVI"
	case "VGA":
		return "VGA"
	case "DSI":
		return "DSI"
	case "Virtual":
		return "Virtual"
	}
	return base
}

package protocol

import (
	"math"
	"regexp"
	"strings"
	"time"
	"unicode/utf8"
)

var dateOnlyPattern = regexp.MustCompile(`^[0-9]{4}-[0-9]{2}-[0-9]{2}$`)

func checkShortText(value *string) bool { return checkTextMax(value, 255) }

func checkTextMax(value *string, maximum int) bool {
	if value == nil {
		return true
	}
	return utf8.ValidString(*value) && !strings.ContainsRune(*value, 0) && utf8.RuneCountInString(*value) <= maximum
}

func checkDateOnly(value *string) bool {
	if value == nil {
		return true
	}
	if !dateOnlyPattern.MatchString(*value) {
		return false
	}
	_, err := time.Parse("2006-01-02", *value)
	return err == nil
}

func checkUTCTime(value *string) bool {
	if value == nil {
		return true
	}
	if !strings.HasSuffix(*value, "Z") || !utf8.ValidString(*value) {
		return false
	}
	_, err := time.Parse(time.RFC3339Nano, *value)
	return err == nil
}

func checkEnum(value *string, allowed ...string) bool {
	if value == nil {
		return true
	}
	for _, item := range allowed {
		if *value == item {
			return true
		}
	}
	return false
}

func nonNegativeInt(value *int) bool {
	return value == nil || *value >= 0
}

func nonNegativeInt64(value *int64) bool {
	return value == nil || *value >= 0
}

func nonNegativeFloat(value *float64) bool {
	return value == nil || (!math.IsNaN(*value) && !math.IsInf(*value, 0) && *value >= 0)
}

func validateSnapshotSections(snapshot Snapshot) error {
	if !checkShortText(snapshot.Host.Domain) || !checkShortText(snapshot.Host.FQDN) || !checkShortText(snapshot.Host.Timezone) {
		return ErrInvalidSnapshot
	}
	sections := snapshot.Sections
	if sections.System != nil {
		s := sections.System
		if !checkShortText(s.Hostname) || !checkShortText(s.Domain) || !checkShortText(s.Arch) ||
			!checkUTCTime(s.BootTime) || !checkEnum(s.FirmwareMode, "uefi", "legacy", "unknown") ||
			!checkShortText(s.Vendor) || !checkShortText(s.Model) || !checkShortText(s.Version) {
			return ErrInvalidSnapshot
		}
		if s.TPM != nil && !checkShortText(s.TPM.Version) {
			return ErrInvalidSnapshot
		}
	}
	if sections.SMBIOS != nil {
		s := sections.SMBIOS
		if !checkShortText(s.Manufacturer) || !checkShortText(s.ProductName) || !checkShortText(s.UUID) ||
			!checkShortText(s.SerialNumber) || !checkShortText(s.SKU) || !checkShortText(s.AssetTag) ||
			!checkShortText(s.Family) {
			return ErrInvalidSnapshot
		}
	}
	if sections.BIOS != nil {
		s := sections.BIOS
		if !checkShortText(s.Vendor) || !checkShortText(s.Version) || !checkDateOnly(s.ReleaseDate) {
			return ErrInvalidSnapshot
		}
	}
	if sections.Baseboard != nil {
		s := sections.Baseboard
		if !checkShortText(s.Manufacturer) || !checkShortText(s.Product) || !checkShortText(s.Version) ||
			!checkShortText(s.SerialNumber) || !checkShortText(s.AssetTag) {
			return ErrInvalidSnapshot
		}
	}
	if sections.Chassis != nil {
		s := sections.Chassis
		if !checkShortText(s.Manufacturer) || !checkShortText(s.Type) || !checkShortText(s.SerialNumber) ||
			!checkShortText(s.AssetTag) {
			return ErrInvalidSnapshot
		}
	}
	if sections.CPU != nil {
		s := sections.CPU
		if s.Sockets == nil || len(s.Sockets) > 64 || !nonNegativeInt(s.TotalCores) || !nonNegativeInt(s.TotalThreads) {
			return ErrInvalidSnapshot
		}
		for _, socket := range s.Sockets {
			if !checkShortText(socket.Socket) || !checkShortText(socket.Model) || !checkShortText(socket.Vendor) ||
				!nonNegativeInt(socket.Cores) || !nonNegativeInt(socket.Threads) || !nonNegativeFloat(socket.FrequencyMHz) ||
				!checkShortText(socket.SerialNumber) || !checkShortText(socket.AssetTag) {
				return ErrInvalidSnapshot
			}
		}
	}
	if sections.Memory != nil {
		s := sections.Memory
		if s.Modules == nil || len(s.Modules) > 256 || !nonNegativeInt64(s.TotalBytes) {
			return ErrInvalidSnapshot
		}
		for _, module := range s.Modules {
			if !checkShortText(module.Locator) || !checkShortText(module.Bank) || !nonNegativeInt64(module.SizeBytes) ||
				!checkShortText(module.Type) || !nonNegativeInt64(module.SpeedMTS) || !checkShortText(module.Manufacturer) ||
				!checkShortText(module.PartNumber) || !checkShortText(module.SerialNumber) || !checkShortText(module.AssetTag) {
				return ErrInvalidSnapshot
			}
		}
	}
	if sections.Disks != nil {
		if len(*sections.Disks) > 256 {
			return ErrInvalidSnapshot
		}
		for _, disk := range *sections.Disks {
			if !checkShortText(disk.Model) || !checkShortText(disk.SerialNumber) || !checkShortText(disk.AssetTag) ||
				!nonNegativeInt64(disk.SizeBytes) || !checkEnum(disk.MediaType, "hdd", "ssd", "nvme", "raid", "unknown") ||
				!checkShortText(disk.Interface) || !checkShortText(disk.Firmware) || disk.Volumes == nil || len(disk.Volumes) > 64 {
				return ErrInvalidSnapshot
			}
			for _, volume := range disk.Volumes {
				if !checkShortText(volume.Name) || !checkShortText(volume.FileSystem) || !nonNegativeInt64(volume.CapacityBytes) {
					return ErrInvalidSnapshot
				}
			}
		}
	}
	if sections.GPUs != nil {
		if len(*sections.GPUs) > 64 {
			return ErrInvalidSnapshot
		}
		for _, gpu := range *sections.GPUs {
			if !checkShortText(gpu.Model) || !checkShortText(gpu.Vendor) || !checkShortText(gpu.PCIID) ||
				!checkShortText(gpu.SerialNumber) || !checkShortText(gpu.VBIOSVersion) {
				return ErrInvalidSnapshot
			}
		}
	}
	if sections.NICs != nil {
		if len(*sections.NICs) > 256 {
			return ErrInvalidSnapshot
		}
		for _, nic := range *sections.NICs {
			if !checkShortText(nic.Name) || !checkShortText(nic.MAC) || !checkShortText(nic.PermanentMAC) ||
				!checkShortText(nic.Type) || nic.IPs == nil || len(nic.IPs) > 64 {
				return ErrInvalidSnapshot
			}
			for _, ip := range nic.IPs {
				if !checkShortText(ip.Address) || ip.ObservedAt == nil || !checkUTCTime(ip.ObservedAt) {
					return ErrInvalidSnapshot
				}
			}
		}
	}
	if sections.Monitors != nil {
		if len(*sections.Monitors) > 64 {
			return ErrInvalidSnapshot
		}
		for _, monitor := range *sections.Monitors {
			if !checkShortText(monitor.Manufacturer) || !checkShortText(monitor.Model) || !checkShortText(monitor.SerialNumber) ||
				!checkShortText(monitor.ProductCode) || !checkShortText(monitor.Connector) || !checkShortText(monitor.EDIDHash) ||
				!nonNegativeFloat(monitor.DiagonalCM) {
				return ErrInvalidSnapshot
			}
			if monitor.Week != nil && (*monitor.Week < 0 || *monitor.Week > 53) {
				return ErrInvalidSnapshot
			}
			if monitor.Year != nil && (*monitor.Year < 1990 || *monitor.Year > 2200) {
				return ErrInvalidSnapshot
			}
		}
	}
	if sections.OS != nil {
		s := sections.OS
		if !checkShortText(s.Name) || !checkShortText(s.Version) || !checkShortText(s.Build) || !checkShortText(s.Arch) ||
			!checkShortText(s.InstallationID) || !checkShortText(s.MachineID) || !checkDateOnly(s.InstalledAt) {
			return ErrInvalidSnapshot
		}
	}
	if sections.Software != nil {
		s := sections.Software
		if s.Packages == nil || len(s.Packages) > 5000 || !nonNegativeInt(s.Total) {
			return ErrInvalidSnapshot
		}
		for _, pkg := range s.Packages {
			if !checkShortText(pkg.Name) || !checkShortText(pkg.Version) || !checkShortText(pkg.Publisher) ||
				!checkDateOnly(pkg.InstalledAt) || !checkShortText(pkg.Architecture) ||
				!checkEnum(pkg.Source, "registry", "msi", "dpkg", "rpm", "other") || !checkShortText(pkg.ProductCode) {
				return ErrInvalidSnapshot
			}
		}
	}
	if sections.Peripherals != nil {
		if len(*sections.Peripherals) > 256 {
			return ErrInvalidSnapshot
		}
		for _, peripheral := range *sections.Peripherals {
			if !checkEnum(peripheral.Kind, "usb", "bluetooth", "printer", "other") ||
				!checkShortText(peripheral.Name) || !checkShortText(peripheral.VendorID) ||
				!checkShortText(peripheral.ProductID) || !checkShortText(peripheral.SerialNumber) ||
				!checkShortText(peripheral.DeviceClass) {
				return ErrInvalidSnapshot
			}
		}
	}
	if sections.Virtualization != nil {
		s := sections.Virtualization
		if !checkShortText(s.Hypervisor) ||
			!checkEnum(s.VirtualizationType, "physical", "vm", "container", "unknown") ||
			!checkShortText(s.InstanceID) || !checkShortText(s.Provider) {
			return ErrInvalidSnapshot
		}
	}
	return nil
}

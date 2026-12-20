package protocol

// Sections contains all snapshot v1 collector sections. Sections that a
// collector could not read are absent; array sections distinguish an absent
// collector (nil pointer) from a collector that ran and found no devices
// (pointer to an empty slice).
type Sections struct {
	System         *SystemSection         `json:"system,omitempty"`
	SMBIOS         *SMBIOSSection         `json:"smbios,omitempty"`
	BIOS           *BIOSSection           `json:"bios,omitempty"`
	Baseboard      *BaseboardSection      `json:"baseboard,omitempty"`
	Chassis        *ChassisSection        `json:"chassis,omitempty"`
	CPU            *CPUSection            `json:"cpu,omitempty"`
	Memory         *MemorySection         `json:"memory,omitempty"`
	Disks          *[]Disk                `json:"disks,omitempty"`
	GPUs           *[]GPU                 `json:"gpus,omitempty"`
	NICs           *[]NIC                 `json:"nics,omitempty"`
	Monitors       *[]Monitor             `json:"monitors,omitempty"`
	OS             *OSSection             `json:"os,omitempty"`
	Software       *SoftwareSection       `json:"software,omitempty"`
	Peripherals    *[]Peripheral          `json:"peripherals,omitempty"`
	Virtualization *VirtualizationSection `json:"virtualization,omitempty"`
}

// SystemSection describes platform identity and firmware state.
type SystemSection struct {
	Hostname     *string     `json:"hostname,omitempty"`
	Domain       *string     `json:"domain,omitempty"`
	Arch         *string     `json:"arch,omitempty"`
	BootTime     *string     `json:"boot_time,omitempty"`
	FirmwareMode *string     `json:"firmware_mode,omitempty"`
	TPM          *TPMSection `json:"tpm,omitempty"`
	Vendor       *string     `json:"vendor,omitempty"`
	Model        *string     `json:"model,omitempty"`
	Version      *string     `json:"version,omitempty"`
}

// TPMSection is optional trusted-platform-module presence metadata.
type TPMSection struct {
	Present *bool   `json:"present,omitempty"`
	Version *string `json:"version,omitempty"`
}

// SMBIOSSection contains system SMBIOS identity facts.
type SMBIOSSection struct {
	Manufacturer *string `json:"manufacturer,omitempty"`
	ProductName  *string `json:"product_name,omitempty"`
	UUID         *string `json:"uuid,omitempty"`
	SerialNumber *string `json:"serial_number,omitempty"`
	SKU          *string `json:"sku,omitempty"`
	AssetTag     *string `json:"asset_tag,omitempty"`
	Family       *string `json:"family,omitempty"`
}

// BIOSSection contains firmware vendor/version/date.
type BIOSSection struct {
	Vendor      *string `json:"vendor,omitempty"`
	Version     *string `json:"version,omitempty"`
	ReleaseDate *string `json:"release_date,omitempty"`
}

// BaseboardSection contains mainboard facts.
type BaseboardSection struct {
	Manufacturer *string `json:"manufacturer,omitempty"`
	Product      *string `json:"product,omitempty"`
	Version      *string `json:"version,omitempty"`
	SerialNumber *string `json:"serial_number,omitempty"`
	AssetTag     *string `json:"asset_tag,omitempty"`
}

// ChassisSection contains enclosure facts.
type ChassisSection struct {
	Manufacturer *string `json:"manufacturer,omitempty"`
	Type         *string `json:"type,omitempty"`
	SerialNumber *string `json:"serial_number,omitempty"`
	AssetTag     *string `json:"asset_tag,omitempty"`
}

// CPUSection contains per-socket processor facts.
type CPUSection struct {
	Sockets      []CPUSocket `json:"sockets"`
	TotalCores   *int        `json:"total_cores,omitempty"`
	TotalThreads *int        `json:"total_threads,omitempty"`
}

// CPUSocket is one physical processor socket.
type CPUSocket struct {
	Socket       *string  `json:"socket,omitempty"`
	Model        *string  `json:"model,omitempty"`
	Vendor       *string  `json:"vendor,omitempty"`
	Cores        *int     `json:"cores,omitempty"`
	Threads      *int     `json:"threads,omitempty"`
	FrequencyMHz *float64 `json:"frequency_mhz,omitempty"`
	SerialNumber *string  `json:"serial_number,omitempty"`
	AssetTag     *string  `json:"asset_tag,omitempty"`
}

// MemorySection contains total memory and DIMM modules.
type MemorySection struct {
	TotalBytes *int64         `json:"total_bytes,omitempty"`
	Modules    []MemoryModule `json:"modules"`
}

// MemoryModule is one DIMM or soldered memory module.
type MemoryModule struct {
	Locator      *string `json:"locator,omitempty"`
	Bank         *string `json:"bank,omitempty"`
	SizeBytes    *int64  `json:"size_bytes,omitempty"`
	Type         *string `json:"type,omitempty"`
	SpeedMTS     *int64  `json:"speed_mts,omitempty"`
	Manufacturer *string `json:"manufacturer,omitempty"`
	PartNumber   *string `json:"part_number,omitempty"`
	SerialNumber *string `json:"serial_number,omitempty"`
	AssetTag     *string `json:"asset_tag,omitempty"`
}

// Disk contains physical disk metadata and bounded volume capacity facts.
type Disk struct {
	Model        *string      `json:"model,omitempty"`
	SerialNumber *string      `json:"serial_number,omitempty"`
	AssetTag     *string      `json:"asset_tag,omitempty"`
	SizeBytes    *int64       `json:"size_bytes,omitempty"`
	MediaType    *string      `json:"media_type,omitempty"`
	Interface    *string      `json:"interface,omitempty"`
	Firmware     *string      `json:"firmware,omitempty"`
	Volumes      []DiskVolume `json:"volumes"`
}

// DiskVolume contains only name/filesystem/capacity, never file contents.
type DiskVolume struct {
	Name          *string `json:"name,omitempty"`
	FileSystem    *string `json:"file_system,omitempty"`
	CapacityBytes *int64  `json:"capacity_bytes,omitempty"`
}

// GPU is one display controller.
type GPU struct {
	Model        *string `json:"model,omitempty"`
	Vendor       *string `json:"vendor,omitempty"`
	PCIID        *string `json:"pci_id,omitempty"`
	SerialNumber *string `json:"serial_number,omitempty"`
	VBIOSVersion *string `json:"vbios_version,omitempty"`
}

// NIC is one network interface with weak identifiers and observed addresses.
type NIC struct {
	Name         *string `json:"name,omitempty"`
	MAC          *string `json:"mac,omitempty"`
	PermanentMAC *string `json:"permanent_mac,omitempty"`
	Type         *string `json:"type,omitempty"`
	Virtual      *bool   `json:"virtual,omitempty"`
	IPs          []NICIP `json:"ips"`
}

// NICIP is one observed interface address with UTC observation time.
type NICIP struct {
	Address    *string `json:"address,omitempty"`
	ObservedAt *string `json:"observed_at,omitempty"`
}

// Monitor is one EDID-derived display.
type Monitor struct {
	Manufacturer *string  `json:"manufacturer,omitempty"`
	Model        *string  `json:"model,omitempty"`
	SerialNumber *string  `json:"serial_number,omitempty"`
	ProductCode  *string  `json:"product_code,omitempty"`
	Week         *int     `json:"week,omitempty"`
	Year         *int     `json:"year,omitempty"`
	DiagonalCM   *float64 `json:"diagonal_cm,omitempty"`
	Connector    *string  `json:"connector,omitempty"`
	EDIDHash     *string  `json:"edid_hash,omitempty"`
}

// OSSection contains operating system facts and weak installation identifiers.
type OSSection struct {
	Name           *string `json:"name,omitempty"`
	Version        *string `json:"version,omitempty"`
	Build          *string `json:"build,omitempty"`
	Arch           *string `json:"arch,omitempty"`
	InstallationID *string `json:"installation_id,omitempty"`
	MachineID      *string `json:"machine_id,omitempty"`
	InstalledAt    *string `json:"installed_at,omitempty"`
}

// SoftwareSection contains bounded deduplicated package/application facts.
type SoftwareSection struct {
	Packages  []Package `json:"packages"`
	Total     *int      `json:"total,omitempty"`
	Truncated *bool     `json:"truncated,omitempty"`
}

// Package is one installed software entry; license keys are never collected.
type Package struct {
	Name         *string `json:"name,omitempty"`
	Version      *string `json:"version,omitempty"`
	Publisher    *string `json:"publisher,omitempty"`
	InstalledAt  *string `json:"installed_at,omitempty"`
	Architecture *string `json:"architecture,omitempty"`
	Source       *string `json:"source,omitempty"`
	ProductCode  *string `json:"product_code,omitempty"`
}

// Peripheral is one USB/Bluetooth/printer device.
type Peripheral struct {
	Kind         *string `json:"kind,omitempty"`
	Name         *string `json:"name,omitempty"`
	VendorID     *string `json:"vendor_id,omitempty"`
	ProductID    *string `json:"product_id,omitempty"`
	SerialNumber *string `json:"serial_number,omitempty"`
	DeviceClass  *string `json:"device_class,omitempty"`
	Connected    *bool   `json:"connected,omitempty"`
}

// VirtualizationSection describes hypervisor/container presence.
type VirtualizationSection struct {
	Hypervisor         *string `json:"hypervisor,omitempty"`
	VirtualizationType *string `json:"virtualization_type,omitempty"`
	InstanceID         *string `json:"instance_id,omitempty"`
	Provider           *string `json:"provider,omitempty"`
}

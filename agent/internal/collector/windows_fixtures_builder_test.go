package collector

import (
	"time"
)

func windowsFixtureCollector(arch string) (Collector, *fixtureSource) {
	fixedNow := time.Date(2026, 12, 19, 9, 15, 40, 0, time.UTC)
	boot := time.Date(2026, 12, 15, 3, 2, 11, 0, time.UTC)
	source := newFixtureSource()
	source.boot = boot

	source.addRegistryDWORD(windowsControlKey, "PEFirmwareType", 2)
	source.addRegistryString(windowsTimeZoneKey, "TimeZoneKeyName", "Europe/Moscow")
	source.addRegistryString(windowsCurrentVersionKey, "ProductName", "Windows Server 2022 Standard")
	source.addRegistryString(windowsCurrentVersionKey, "DisplayVersion", "21H2")
	source.addRegistryString(windowsCurrentVersionKey, "CurrentBuild", "20348")
	source.addRegistryDWORD(windowsCurrentVersionKey, "CurrentMajorVersionNumber", 10)
	source.addRegistryDWORD(windowsCurrentVersionKey, "CurrentMinorVersionNumber", 0)
	source.addRegistryDWORD(windowsCurrentVersionKey, "InstallDate", uint64(time.Date(2026, 1, 10, 0, 0, 0, 0, time.UTC).Unix()))
	source.addRegistryString(windowsCurrentVersionKey, "InstallationID", "win-install-example-001")
	source.addRegistryString(windowsCryptographyKey, "MachineGuid", "win-machine-guid-example-001")

	source.addRegistryKey(uninstallRoot64,
		"{23170F69-40C1-2702-2409-000001000000}", "MIRV Agent", "Update for Test", "Hidden Component", "Placeholder App", "Sensitive App")
	source.addRegistryString(uninstallRoot64+`\{23170F69-40C1-2702-2409-000001000000}`, "DisplayName", "7-Zip")
	source.addRegistryString(uninstallRoot64+`\{23170F69-40C1-2702-2409-000001000000}`, "DisplayVersion", "24.09")
	source.addRegistryString(uninstallRoot64+`\{23170F69-40C1-2702-2409-000001000000}`, "Publisher", "Igor Pavlov")
	source.addRegistryString(uninstallRoot64+`\{23170F69-40C1-2702-2409-000001000000}`, "InstallDate", "20260201")
	source.addRegistryDWORD(uninstallRoot64+`\{23170F69-40C1-2702-2409-000001000000}`, "WindowsInstaller", 1)
	source.addRegistryString(uninstallRoot64+`\MIRV Agent`, "DisplayName", "MIRV Agent")
	source.addRegistryString(uninstallRoot64+`\MIRV Agent`, "DisplayVersion", "1.0.0")
	source.addRegistryString(uninstallRoot64+`\MIRV Agent`, "Publisher", "MIRV")
	source.addRegistryString(uninstallRoot64+`\MIRV Agent`, "InstallDate", "20261215")
	source.addRegistryString(uninstallRoot64+`\Update for Test`, "DisplayName", "Update for Test")
	source.addRegistryString(uninstallRoot64+`\Update for Test`, "ReleaseType", "Security Update")
	source.addRegistryString(uninstallRoot64+`\Hidden Component`, "DisplayName", "Hidden Component")
	source.addRegistryDWORD(uninstallRoot64+`\Hidden Component`, "SystemComponent", 1)
	source.addRegistryString(uninstallRoot64+`\Placeholder App`, "DisplayName", "To Be Filled By O.E.M.")
	source.addRegistryString(uninstallRoot64+`\Sensitive App`, "DisplayName", "license_key=SECRET")
	source.addRegistryKey(uninstallRoot32)

	source.addRegistryKey(`HKLM\SYSTEM\CurrentControlSet\Enum\USB`, "VID_046D&PID_C31C", "VID_0000&PID_0000")
	source.addRegistryKey(`HKLM\SYSTEM\CurrentControlSet\Enum\USB\VID_046D&PID_C31C`, "KB-SERIAL-001")
	source.addRegistryString(`HKLM\SYSTEM\CurrentControlSet\Enum\USB\VID_046D&PID_C31C\KB-SERIAL-001`, "FriendlyName", "@usb.inf,%test%;Example Keyboard")
	source.addRegistryString(`HKLM\SYSTEM\CurrentControlSet\Enum\USB\VID_046D&PID_C31C\KB-SERIAL-001`, "Class", "HIDClass")
	source.addRegistryKey(`HKLM\SYSTEM\CurrentControlSet\Enum\USB\VID_0000&PID_0000`)
	source.addRegistryKey(`HKLM\SYSTEM\CurrentControlSet\Services\BTHPORT\Parameters\Devices`, "112233445566")
	source.addRegistryBinary(`HKLM\SYSTEM\CurrentControlSet\Services\BTHPORT\Parameters\Devices\112233445566`, "Name", []byte("Example Headset\x00"))
	source.addRegistryKey(`HKLM\SYSTEM\CurrentControlSet\Control\Print\Printers`, "Example Printer")

	displayRoot := `HKLM\SYSTEM\CurrentControlSet\Enum\DISPLAY`
	source.addRegistryKey(displayRoot, "DELA0B8")
	source.addRegistryKey(displayRoot+`\DELA0B8`, "5&abc&0&1")
	source.addRegistryBinary(displayRoot+`\DELA0B8\5&abc&0&1\Device Parameters`, "EDID", testEDID())

	source.interfaces = []interfaceInfo{
		{
			Name: "Ethernet 1", MAC: "02:00:00:00:00:11", PermanentMAC: "02:00:00:00:00:11",
			Type: "ethernet", Virtual: boolPtr(false), IPs: []string{"192.168.50.11"},
		},
	}

	source.addWMI("system", `{"Manufacturer":"Example Systems","Model":"RackStore R240","Name":"WIN-TEST","Domain":"corp.example.test","PartOfDomain":true,"TotalPhysicalMemory":68719476736,"SystemFamily":"RackStore","HypervisorPresent":false}`)
	source.addWMI("product", `{"Vendor":"Example Systems","Name":"RackStore R240","Version":"1.2","IdentifyingNumber":"EX-SRV-0001","UUID":"4f9d2a7c-3b1e-4d8a-a6c5-2e7b9d0f1a3c","SKUNumber":"RS-R240-01","AssetTag":"IT-001"}`)
	source.addWMI("bios", `{"Manufacturer":"Example BIOS","SMBIOSBIOSVersion":"1.2.3","ReleaseDate":"20260101000000.000000+000"}`)
	source.addWMI("baseboard", `{"Manufacturer":"Example Boards","Product":"LB-MB","Version":"A1","SerialNumber":"MB-SN-0001"}`)
	source.addWMI("chassis", `{"Manufacturer":"Example Systems","ChassisTypes":[23],"SerialNumber":"EX-SRV-0001","SMBIOSAssetTag":"IT-001"}`)
	source.addWMI("cpu", `[{"SocketDesignation":"CPU0","Name":"Example Xeon 4310","Manufacturer":"ExampleCPU","NumberOfCores":12,"NumberOfLogicalProcessors":24,"MaxClockSpeed":2100,"SerialNumber":"EX-CPU-0001","AssetTag":"To Be Filled By O.E.M."}]`)
	source.addWMI("memory", `[{"DeviceLocator":"DIMM_A1","BankLabel":"BANK 0","Capacity":34359738368,"SMBIOSMemoryType":26,"Speed":3200,"ConfiguredClockSpeed":3200,"Manufacturer":"ExampleMemory","PartNumber":"EM-DDR4-32G","SerialNumber":"EX-DIMM-0001","AssetTag":"IT-001-D1"},{"DeviceLocator":"DIMM_B1","BankLabel":"BANK 1","Capacity":34359738368,"SMBIOSMemoryType":26,"Speed":3200,"ConfiguredClockSpeed":3200,"Manufacturer":"ExampleMemory","PartNumber":"EM-DDR4-32G","SerialNumber":"EX-DIMM-0002","AssetTag":"Not Specified"}]`)
	source.addWMI("gpus", `[{"Name":"Example Matrox G200","AdapterCompatibility":"ExampleGPU","PNPDeviceID":"PCI\\VEN_1234&DEV_5678&SUBSYS_00011111&REV_00\\0001"}]`)
	source.addWMI("nics", `[{"NetConnectionID":"Ethernet 1","Name":"Example Ethernet","MACAddress":"02:00:00:00:00:11","PermanentAddress":"02:00:00:00:00:11","PhysicalAdapter":true,"PNPDeviceID":"PCI\\VEN_8086&DEV_1234"}]`)
	source.addWMI("tpm", `{"IsEnabled_InitialValue":true,"SpecVersion":"2.0, 1.3"}`)
	source.addWMI("disks", `[{"Model":"Example SSD 960","SerialNumber":"EX-DISK-0001","Size":960197124096,"InterfaceType":"NVMe","MediaType":"Fixed hard disk media","FirmwareRevision":"FW1.2","PNPDeviceID":"SCSI\\DISK&VEN_NVME&PROD_EXAMPLE\\0001","Volumes":[{"Name":"C:","FileSystem":"NTFS","CapacityBytes":959000000000}]},{"Model":"Example HDD 4T","SerialNumber":"EX-DISK-0002","Size":4000787030016,"InterfaceType":"SATA","MediaType":"Fixed hard disk media","FirmwareRevision":"FW3.1","PNPDeviceID":"SCSI\\DISK&VEN_EXAMPLE\\0002","Volumes":[{"Name":"D:","FileSystem":"NTFS","CapacityBytes":4000000000000}]}]`)
	source.addWMI("physical_disks", `[{"FriendlyName":"Example SSD 960","SerialNumber":"EX-DISK-0001","MediaType":4,"BusType":17,"Size":960197124096},{"FriendlyName":"Example HDD 4T","SerialNumber":"EX-DISK-0002","MediaType":3,"BusType":11,"Size":4000787030016}]`)

	collector := Collector{
		Version: "0.6.0", CollectorVersion: "1.0.0",
		Now:      func() time.Time { return fixedNow },
		Hostname: func() (string, error) { return "win-test", nil },
		SampleID: func() (string, error) { return "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb", nil },
		GOOS:     "windows", GOARCH: arch,
		source: source,
	}
	return collector, source
}

func windowsLegacyFixtureCollector(arch string) (Collector, *fixtureSource) {
	collector, source := windowsFixtureCollector(arch)
	source.addRegistryDWORD(windowsControlKey, "PEFirmwareType", 1)
	source.addWMI("physical_disks", `[]`)
	return collector, source
}

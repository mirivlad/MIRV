package collector

import (
	"context"
	"testing"
	"time"
)

func TestLinuxCollectorHardwareQualityAndVirtualNICFiltering(t *testing.T) {
	fixedNow := time.Date(2026, 12, 30, 10, 50, 0, 0, time.UTC)
	boot := time.Date(2026, 12, 30, 9, 0, 0, 0, time.UTC)
	source := newFixtureSource()
	source.addText("/etc/os-release", "NAME=\"Debian GNU/Linux\"\nVERSION_ID=\"12\"\nVERSION=\"12 (bookworm)\"\n")
	source.addText("/etc/resolv.conf", "search office.kp.ru\n")
	source.addText("/etc/timezone", "Asia/Irkutsk\n")
	source.addText("/etc/machine-id", "deb-install-real-example\n")
	source.addText("/proc/stat", "cpu 0 0 0 0\nbtime "+itoa(int(boot.Unix()))+"\n")
	source.addText("/proc/cpuinfo", "processor\t: 0\nvendor_id\t: AuthenticAMD\nmodel name\t: AMD Ryzen 7 7700 8-Core Processor\nphysical id\t: 0\ncpu cores\t: 8\ncpu MHz\t: 3800.000\n\nprocessor\t: 1\nvendor_id\t: AuthenticAMD\nmodel name\t: AMD Ryzen 7 7700 8-Core Processor\nphysical id\t: 0\ncpu cores\t: 8\ncpu MHz\t: 3800.000\n")
	source.addText("/proc/meminfo", "MemTotal:       32768000 kB\nMemFree:        1024 kB\n")
	source.addText("/proc/1/cgroup", "0::/\n")
	source.addText("/proc/partitions", "major minor #blocks name\n8 0 500000000 sda\n8 1 499000000 sda1\n259 0 488386584 nvme0n1\n")
	source.addText("/proc/mounts", "/dev/sda1 / ext4 rw 0 0\n/dev/nvme0n1p1 /data ext4 rw 0 0\n")

	// Unprivileged agent: world-readable DMI identity only; root-only serial/UUID
	// files and the DMI table cannot be read.
	source.markPath("/sys/firmware/efi")
	source.addDir("/sys/class/dmi/id")
	source.addText("/sys/class/dmi/id/sys_vendor", "Gigabyte Technology Co., Ltd.\n")
	source.addText("/sys/class/dmi/id/product_name", "B650M K\n")
	source.addText("/sys/class/dmi/id/board_vendor", "Gigabyte Technology Co., Ltd.\n")
	source.addText("/sys/class/dmi/id/board_name", "B650M K\n")
	source.addText("/sys/class/dmi/id/chassis_vendor", "Default string\n")
	source.addText("/sys/class/dmi/id/chassis_type", "3\n")

	source.addDir("/sys/block", "dm-0", "md0", "loop0", "sda", "nvme0n1")
	source.addDir("/sys/block/dm-0")
	source.addDir("/sys/block/md0")
	source.addDir("/sys/block/loop0")
	source.addDir("/sys/block/sda")
	source.addText("/sys/block/sda/size", "976773168\n")
	source.addText("/sys/block/sda/queue/rotational", "0\n")
	source.addText("/sys/block/sda/device/model", "KINGSTON SA400S3\n")
	source.addText("/sys/block/sda/device/wwid", "naa.50026b7683f2a1b4\n")
	source.addText("/sys/block/sda/device/rev", "0101\n")
	source.addDir("/sys/block/nvme0n1")
	source.addText("/sys/block/nvme0n1/size", "976773168\n")
	source.addText("/sys/block/nvme0n1/queue/rotational", "0\n")
	source.addText("/sys/block/nvme0n1/device/model", "MSI M450 500GB V1\n")
	source.addText("/sys/block/nvme0n1/device/serial", "MSI-M450-SERIAL-001\n")
	source.addText("/sys/block/nvme0n1/device/firmware_rev", "EJFM\n")

	source.addDir("/sys/class/drm", "card1", "card1-DP-1", "card1-HDMI-A-1", "card2-VGA-1")
	source.addDir("/sys/class/drm/card1")
	source.addText("/sys/class/drm/card1/device/uevent", "PCI_ID=1002:164E\nPCI_VENDOR_ID=1002\nPCI_DEVICE_ID=164E\n")
	source.addFile("/sys/class/drm/card1-DP-1/edid", testEDID())
	source.addDir("/sys/class/drm/card1-DP-1")
	source.addFile("/sys/class/drm/card1-HDMI-A-1/edid", testEDID())
	source.addDir("/sys/class/drm/card1-HDMI-A-1")
	source.addDir("/sys/class/drm/card2-VGA-1")
	source.addText("/usr/share/misc/pci.ids", "1002  Advanced Micro Devices, Inc. [AMD/ATI]\n\t164e  Raphael\n")

	source.addDir("/sys/class/net", "br-0f31a2", "docker0", "enp4s0", "eth0", "lo", "veth13ab", "vethdeadbeef")
	for name, mac := range map[string]string{
		"eth0": "00:11:22:33:44:55", "enp4s0": "00:11:22:33:44:66",
		"veth13ab": "aa:bb:cc:dd:ee:01", "vethdeadbeef": "aa:bb:cc:dd:ee:02",
		"docker0": "02:42:ac:11:00:01", "br-0f31a2": "02:42:55:11:22:33",
	} {
		source.addText("/sys/class/net/"+name+"/address", mac+"\n")
		source.addText("/sys/class/net/"+name+"/type", "1\n")
	}
	source.markPath("/sys/class/net/eth0/device")
	source.markPath("/sys/class/net/enp4s0/device")
	for _, name := range []string{"veth13ab", "vethdeadbeef", "docker0", "br-0f31a2"} {
		source.markPath("/sys/devices/virtual/net/" + name)
	}
	source.interfaces = []interfaceInfo{
		{Name: "eth0", IPs: []string{"192.168.1.20"}},
		{Name: "enp4s0", IPs: []string{"10.0.0.5"}},
		{Name: "veth13ab", IPs: []string{"172.17.0.2"}},
		{Name: "vethdeadbeef", IPs: []string{"172.18.0.2"}},
		{Name: "docker0", IPs: []string{"172.17.0.1"}},
		{Name: "br-0f31a2", IPs: []string{"172.19.0.1"}},
		{Name: "lo", IPs: []string{"127.0.0.1"}},
	}

	source.addDir("/sys/bus/usb/devices", "1-1", "1-2", "1-3", "usb1")
	source.addText("/sys/bus/usb/devices/1-1/idVendor", "046d\n")
	source.addText("/sys/bus/usb/devices/1-1/idProduct", "c31c\n")
	source.addText("/sys/bus/usb/devices/1-1/product", "USB Keyboard\n")
	source.addText("/sys/bus/usb/devices/1-1/bDeviceClass", "00\n")
	source.addText("/sys/bus/usb/devices/1-2/idVendor", "046d\n")
	source.addText("/sys/bus/usb/devices/1-2/idProduct", "c077\n")
	source.addText("/sys/bus/usb/devices/1-2/product", "USB Mouse\n")
	source.addText("/sys/bus/usb/devices/1-2/bDeviceClass", "00\n")
	source.addText("/sys/bus/usb/devices/1-3/idVendor", "0bda\n")
	source.addText("/sys/bus/usb/devices/1-3/idProduct", "0129\n")
	source.addText("/sys/bus/usb/devices/1-3/product", "ITE Device\n")
	source.addText("/sys/bus/usb/devices/1-3/bDeviceClass", "ff\n")
	source.addText("/etc/cups/printers.conf", "<DefaultPrinter HP_LaserJet_P1005>\n  DeviceURI ipp://printer.local/ipp/print\n</Printer>\n")

	collector := Collector{
		Version: "0.6.0", CollectorVersion: "1.0.0",
		Now:      func() time.Time { return fixedNow },
		Hostname: func() (string, error) { return "mirv.office.kp.ru", nil },
		SampleID: func() (string, error) { return "cccccccc-cccc-4ccc-8ccc-cccccccccccc", nil },
		GOOS:     "linux", GOARCH: "amd64",
		source: source,
	}
	snapshot, err := collector.Collect(context.Background(), "offline", "")
	if err != nil {
		t.Fatal(err)
	}
	if snapshot.Sections.System == nil || snapshot.Sections.System.Model == nil || *snapshot.Sections.System.Model != "B650M K" {
		t.Fatalf("system model not collected: %+v", snapshot.Sections.System)
	}
	if snapshot.Sections.Baseboard == nil || snapshot.Sections.Baseboard.Product == nil || *snapshot.Sections.Baseboard.Product != "B650M K" {
		t.Fatalf("baseboard not collected: %+v", snapshot.Sections.Baseboard)
	}
	if snapshot.Sections.Chassis != nil {
		t.Fatalf("placeholder chassis should be omitted: %+v", snapshot.Sections.Chassis)
	}
	if snapshot.Sections.SMBIOS == nil || snapshot.Sections.SMBIOS.UUID != nil || snapshot.Sections.SMBIOS.SerialNumber != nil {
		t.Fatalf("unreadable DMI identity must not be invented: %+v", snapshot.Sections.SMBIOS)
	}
	if snapshot.Sections.Memory == nil || snapshot.Sections.Memory.TotalBytes == nil ||
		*snapshot.Sections.Memory.TotalBytes != 32768000*1024 || len(snapshot.Sections.Memory.Modules) != 0 {
		t.Fatalf("memory fallback incorrect: %+v", snapshot.Sections.Memory)
	}
	if snapshot.Sections.CPU == nil || len(snapshot.Sections.CPU.Sockets) != 1 ||
		snapshot.Sections.CPU.Sockets[0].Model == nil || *snapshot.Sections.CPU.Sockets[0].Model != "AMD Ryzen 7 7700 8-Core Processor" {
		t.Fatalf("CPU fallback incorrect: %+v", snapshot.Sections.CPU)
	}
	if snapshot.Sections.Disks == nil || len(*snapshot.Sections.Disks) != 2 {
		t.Fatalf("expected only physical disks, got %+v", snapshot.Sections.Disks)
	}
	diskByModel := map[string]string{}
	for _, disk := range *snapshot.Sections.Disks {
		model, serial := derefString(disk.Model), derefString(disk.SerialNumber)
		diskByModel[model] = serial
	}
	if diskByModel["KINGSTON SA400S3"] == "" || diskByModel["MSI M450 500GB V1"] != "MSI-M450-SERIAL-001" {
		t.Fatalf("disk model/serial incomplete: %+v", diskByModel)
	}
	if snapshot.Sections.GPUs == nil || len(*snapshot.Sections.GPUs) != 1 ||
		(*snapshot.Sections.GPUs)[0].Model == nil || *(*snapshot.Sections.GPUs)[0].Model != "Raphael" ||
		(*snapshot.Sections.GPUs)[0].Vendor == nil || *(*snapshot.Sections.GPUs)[0].Vendor != "Advanced Micro Devices, Inc. [AMD/ATI]" {
		t.Fatalf("GPU pci.ids lookup failed: %+v", snapshot.Sections.GPUs)
	}
	if snapshot.Sections.NICs == nil {
		t.Fatal("NIC section missing")
	}
	virtualByName := map[string]bool{}
	for _, nic := range *snapshot.Sections.NICs {
		name := derefString(nic.Name)
		virtual := nic.Virtual != nil && *nic.Virtual
		virtualByName[name] = virtual
	}
	for _, name := range []string{"veth13ab", "vethdeadbeef", "docker0", "br-0f31a2"} {
		if virtual, ok := virtualByName[name]; !ok || !virtual {
			t.Fatalf("virtual interface %s not marked virtual: %+v", name, virtualByName)
		}
	}
	for _, name := range []string{"eth0", "enp4s0"} {
		if virtual, ok := virtualByName[name]; !ok || virtual {
			t.Fatalf("physical interface %s lost or marked virtual: %+v", name, virtualByName)
		}
	}
	if snapshot.Sections.Peripherals == nil {
		t.Fatal("peripherals missing")
	}
	kinds := map[string]bool{}
	for _, item := range *snapshot.Sections.Peripherals {
		kinds[derefString(item.Kind)] = true
	}
	if !kinds["printer"] || !kinds["usb"] {
		t.Fatalf("printer/USB peripherals missing: %+v", kinds)
	}
	if snapshot.Sections.Monitors == nil || len(*snapshot.Sections.Monitors) == 0 {
		t.Fatal("monitor EDID not collected")
	}
}

func TestWindowsCollectorVirtualNICAndDiskFallback(t *testing.T) {
	collector, source := windowsFixtureCollector("amd64")
	source.interfaces = append(source.interfaces, interfaceInfo{
		Name: "vEthernet (Default Switch)", MAC: "00:15:5d:01:02:03", Type: "ethernet",
		IPs: []string{"172.20.0.1"},
	})
	source.addWMI("nics", `[{"NetConnectionID":"Ethernet 1","Name":"Example Ethernet","MACAddress":"02:00:00:00:00:11","PermanentAddress":"02:00:00:00:00:11","PhysicalAdapter":true,"PNPDeviceID":"PCI\\VEN_8086&DEV_1234"},{"NetConnectionID":"vEthernet (Default Switch)","Name":"Hyper-V Virtual Ethernet Adapter","MACAddress":"00:15:5d:01:02:03","PermanentAddress":"","PhysicalAdapter":false,"PNPDeviceID":"ROOT\\VMS_MP"}]`)
	source.addWMI("disks", `[{"Model":"Disk drive","SerialNumber":"","Size":512110190592,"InterfaceType":"SCSI","MediaType":"Fixed hard disk media","FirmwareRevision":"","PNPDeviceID":"SCSI\\DISK&VEN_NVME\\0001","Volumes":[]}]`)
	source.addWMI("physical_disks", `[{"FriendlyName":"MSI M450 500GB V1","SerialNumber":"MSI-WIN-SERIAL-001","MediaType":4,"BusType":17,"Size":512110190592}]`)
	snapshot, err := collector.Collect(context.Background(), "offline", "")
	if err != nil {
		t.Fatal(err)
	}
	if snapshot.Sections.NICs == nil {
		t.Fatal("NIC section missing")
	}
	virtualByName := map[string]bool{}
	for _, nic := range *snapshot.Sections.NICs {
		virtualByName[derefString(nic.Name)] = nic.Virtual != nil && *nic.Virtual
	}
	if !virtualByName["vEthernet (Default Switch)"] || virtualByName["Ethernet 1"] {
		t.Fatalf("Windows virtual NIC classification wrong: %+v", virtualByName)
	}
	if snapshot.Sections.Disks == nil || len(*snapshot.Sections.Disks) != 1 {
		t.Fatalf("unexpected Windows disks: %+v", snapshot.Sections.Disks)
	}
	disk := (*snapshot.Sections.Disks)[0]
	if derefString(disk.Model) != "MSI M450 500GB V1" || derefString(disk.SerialNumber) != "MSI-WIN-SERIAL-001" {
		t.Fatalf("Windows physical disk fallback failed: %+v", disk)
	}
}

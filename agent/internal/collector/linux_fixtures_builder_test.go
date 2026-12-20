package collector

import (
	"time"
)

func linuxFixtureCollector(arch string) (Collector, *fixtureSource) {
	fixedNow := time.Date(2026, 12, 19, 9, 19, 58, 0, time.UTC)
	boot := time.Date(2026, 12, 18, 22, 10, 5, 0, time.UTC)
	source := newFixtureSource()
	source.addText("/etc/resolv.conf", "search lab.example.test\nnameserver 192.0.2.53\n")
	source.addText("/etc/timezone", "Europe/Moscow\n")
	source.addText("/etc/os-release", "NAME=\"Debian GNU/Linux\"\nVERSION_ID=\"12\"\nVERSION=\"12 (bookworm)\"\nBUILD_ID=\"testbuild\"\n")
	source.addText("/etc/machine-id", "deb-install-example-001\n")
	source.addText("/var/lib/dbus/machine-id", "deb-machine-example-001\n")
	source.markPath("/sys/firmware/efi")
	source.addFile("/sys/firmware/dmi/tables/DMI", testSMBIOSTable())
	source.addText("/sys/class/dmi/id/board_asset_tag", "To Be Filled By O.E.M.\n")
	source.addDir("/sys/class/tpm", "tpm0")
	source.addText("/sys/class/tpm/tpm0/tpm_version_major", "2\n")
	source.addText("/proc/stat", "cpu  0 0 0 0 0 0 0 0 0 0\nbtime "+itoa(int(boot.Unix()))+"\n")
	source.addText("/proc/cpuinfo", testCPUInfo())
	source.addText("/proc/meminfo", "MemTotal:       16777216 kB\nMemFree:        1024 kB\n")
	source.addText("/proc/1/cgroup", "0::/\n")
	source.addText("/proc/partitions", "major minor  #blocks  name\n\n   8        0  976000000 nvme0n1\n   8        1  975000000 nvme0n1p1\n   8       16  500000000 sda\n   8       17  499000000 sda1\n")
	source.addText("/proc/mounts", "/dev/nvme0n1p1 / ext4 rw,relatime 0 0\n/dev/sda1 /data xfs rw,relatime 0 0\n")
	source.addDir("/sys/block", "loop0", "nvme0n1", "sda")
	source.addDir("/sys/block/loop0")
	source.addDir("/sys/block/nvme0n1")
	source.addText("/sys/block/nvme0n1/size", "1953525168\n")
	source.addText("/sys/block/nvme0n1/queue/rotational", "0\n")
	source.addText("/sys/block/nvme0n1/device/model", "Example NVMe 1T\n")
	source.addText("/sys/block/nvme0n1/device/serial", "ARM-DISK-0001\n")
	source.addText("/sys/block/nvme0n1/device/asset_tag", "LAB-01-DK1\n")
	source.addText("/sys/block/nvme0n1/device/firmware_rev", "NV1.0\n")
	source.addDir("/sys/block/sda")
	source.addText("/sys/block/sda/size", "1000215216\n")
	source.addText("/sys/block/sda/queue/rotational", "0\n")
	source.addText("/sys/block/sda/device/model", "Example SSD 512\n")
	source.addText("/sys/block/sda/device/serial", "SATA-SN-0001\n")
	source.addText("/sys/block/sda/device/rev", "FW1\n")
	source.addDir("/sys/class/drm", "card0", "card0-DP-1", "card1", "card1-HDMI-A-1", "renderD128")
	source.addText("/sys/class/drm/card0/device/uevent", "PCI_ID=10DE:2684\nPCI_VENDOR_ID=10DE\nPCI_DEVICE_ID=2684\nPRODUCT_NAME=Example GPU 1\nVBIOS_VERSION=1.0\n")
	source.addText("/sys/class/drm/card1/device/uevent", "PCI_ID=8086:46A6\nPCI_VENDOR_ID=8086\nPCI_DEVICE_ID=46A6\nPRODUCT_NAME=Example GPU 2\n")
	source.addFile("/sys/class/drm/card0-DP-1/edid", testEDID())
	source.addDir("/sys/class/drm/card0-DP-1")
	source.addDir("/sys/class/drm/card1-HDMI-A-1")
	source.addDir("/sys/class/net", "docker0", "eth0", "lo")
	source.addText("/sys/class/net/eth0/address", "02:00:00:00:00:22\n")
	source.addText("/sys/class/net/eth0/permanent_address", "02:00:00:00:00:22\n")
	source.addText("/sys/class/net/eth0/type", "1\n")
	source.markPath("/sys/class/net/eth0/device")
	source.addText("/sys/class/net/docker0/address", "02:42:ac:11:00:01\n")
	source.addText("/sys/class/net/docker0/type", "1\n")
	source.addText("/sys/class/net/docker0/addr_assign_type", "3\n")
	source.markPath("/sys/devices/virtual/net/docker0")
	source.interfaces = []interfaceInfo{
		{Name: "eth0", IPs: []string{"10.20.30.40", "fd00::40"}},
		{Name: "docker0", IPs: []string{"172.17.0.1"}},
	}
	source.addText("/var/lib/dpkg/status", "Package: openssh-server\nStatus: install ok installed\nVersion: 1:9.2p1-2+deb12u3\nMaintainer: Debian\nArchitecture: "+arch+"\nInstalled-Date: 2026-06-01\n\nPackage: removed-pkg\nStatus: deinstall ok config-files\nVersion: 1.0\nArchitecture: "+arch+"\n\nPackage: mirv-agent\nStatus: install ok installed\nVersion: 1.0.0\nMaintainer: MIRV\nArchitecture: "+arch+"\nInstalled-Date: 2026-12-18\n")
	source.addDir("/sys/bus/usb/devices", "1-1", "usb1")
	source.addText("/sys/bus/usb/devices/1-1/idVendor", "046d\n")
	source.addText("/sys/bus/usb/devices/1-1/idProduct", "c31c\n")
	source.addText("/sys/bus/usb/devices/1-1/product", "Example Keyboard\n")
	source.addText("/sys/bus/usb/devices/1-1/manufacturer", "Example\n")
	source.addText("/sys/bus/usb/devices/1-1/serial", "KB-SN-0001\n")
	source.addText("/sys/bus/usb/devices/1-1/bDeviceClass", "03\n")
	source.addDir("/sys/bus/bluetooth/devices", "hci0", "hci0:aa")
	source.addText("/sys/bus/bluetooth/devices/hci0:aa/name", "Example Earbuds\n")
	source.addText("/sys/bus/bluetooth/devices/hci0:aa/vendor", "0x0001\n")
	source.addText("/sys/bus/bluetooth/devices/hci0:aa/product", "0x0002\n")
	source.addText("/sys/bus/bluetooth/devices/hci0:aa/class", "0x240404\n")
	source.addText("/etc/cups/printers.conf", "# Printer configuration file\n<DefaultPrinter ExamplePrinter>\n  DeviceURI ipp://printer.example.test/ipp/print\n</Printer>\n")
	collector := Collector{
		Version: "0.6.0", CollectorVersion: "1.0.0",
		Now:      func() time.Time { return fixedNow },
		Hostname: func() (string, error) { return "lab-node", nil },
		SampleID: func() (string, error) { return "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa", nil },
		GOOS:     "linux", GOARCH: arch,
		source: source,
	}
	return collector, source
}

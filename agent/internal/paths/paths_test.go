package paths

import (
	"strings"
	"testing"
)

func TestProductNamesAreDisjointFromMirvMon(t *testing.T) {
	values := []string{
		ProductName, BinaryName, LinuxInstallDir, LinuxConfigDir, LinuxStateDir,
		LinuxServiceName, LinuxInitScript, WindowsInstallDir, WindowsStateDir, WindowsService,
	}
	for _, value := range values {
		if strings.Contains(strings.ToLower(value), "mirvmon") {
			t.Fatalf("path %q collides with MirvMon", value)
		}
	}
	if WindowsService == "MirvMonAgent" || LinuxServiceName != "mirv-agent.service" || BinaryName != "mirv-agent" {
		t.Fatal("service/binary names are not the MIRV Agent contract")
	}
	if LinuxInstallDir != "/opt/mirv-agent" || LinuxConfigDir != "/etc/mirv-agent" || LinuxStateDir != "/var/lib/mirv-agent" {
		t.Fatal("Linux paths are not the MIRV Agent contract")
	}
}

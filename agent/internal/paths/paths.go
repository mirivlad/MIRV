// Package paths defines the fixed MIRV Agent product paths and service names.
// Every value is intentionally disjoint from MirvMon.
package paths

import (
	"os"
	"path/filepath"
	"runtime"
)

const (
	ProductName = "MIRV Agent"
	BinaryName  = "mirv-agent"

	LinuxInstallDir           = "/opt/mirv-agent"
	LinuxConfigDir            = "/etc/mirv-agent"
	LinuxStateDir             = "/var/lib/mirv-agent"
	LinuxServiceName          = "mirv-agent.service"
	LinuxInitScript           = "/etc/init.d/mirv-agent"
	LinuxUpdaterInitScript    = "/etc/init.d/mirv-agent-updater"
	LinuxSmbiosInitScript     = "/etc/init.d/mirv-agent-smbios"
	LinuxSmbiosRequest        = "/var/lib/mirv-agent/smbios-request"
	LinuxSmbiosFallbackResult = "/var/lib/mirv-agent/smbios-result.json"
	LinuxSmbiosResultDir      = "/run/mirv-agent-smbios"
	LinuxSmbiosResult         = "/run/mirv-agent-smbios/result.json"
	LinuxSmbiosGroup          = "mirv-agent"

	WindowsInstallDir = `MIRV\Agent`
	WindowsStateDir   = `MIRV\Agent`
	WindowsService    = "MirvAgent"
)

// DefaultConfigPath returns the installed configuration path for this host.
func DefaultConfigPath() string {
	if runtime.GOOS == "windows" {
		if programData := os.Getenv("ProgramData"); programData != "" {
			return filepath.Join(programData, WindowsStateDir, "config.json")
		}
		return `C:\ProgramData\MIRV\Agent\config.json`
	}
	return filepath.Join(LinuxConfigDir, "config.json")
}

// DefaultQueuePath returns the installed durable queue path for this host.
func DefaultQueuePath() string {
	if runtime.GOOS == "windows" {
		if programData := os.Getenv("ProgramData"); programData != "" {
			return filepath.Join(programData, WindowsStateDir, "queue.json")
		}
		return `C:\ProgramData\MIRV\Agent\queue.json`
	}
	return filepath.Join(LinuxStateDir, "queue.json")
}

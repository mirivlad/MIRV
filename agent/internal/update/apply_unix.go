//go:build !windows

package update

import (
	"errors"
	"os"
	"os/exec"
	"strings"
	"time"

	"github.com/mirivlad/MIRV/agent/internal/paths"
)

func platformApply(staged, installed string, _ int, previousVersion, targetVersion, healthPath string, beforeRestart func() error) error {
	var restartStarted time.Time
	stop := func() error {
		return runLinuxAgentService("stop")
	}
	restart := func() error {
		restartStarted = time.Now()
		if err := runLinuxAgentService("restart"); err != nil {
			return err
		}
		return runLinuxAgentService("status")
	}
	return replaceExecutable(staged, installed, stop, beforeRestart, restart, func() error {
		return waitForTargetHealth(healthPath, targetVersion, restartStarted, 30*time.Second)
	}, stop, func() error {
		return waitForTargetHealth(healthPath, previousVersion, restartStarted, 30*time.Second)
	})
}

func runLinuxAgentService(action string) error {
	serviceName := paths.LinuxServiceName
	initScript := paths.LinuxInitScript
	if linuxUsesSystemd() {
		if action == "status" {
			return runServiceCommand("systemctl", "is-active", "--quiet", serviceName)
		}
		return runServiceCommand("systemctl", action, serviceName)
	}
	if info, err := os.Stat(initScript); err == nil && !info.IsDir() {
		return runServiceCommand(initScript, action)
	}
	plainName := strings.TrimSuffix(serviceName, ".service")
	if _, err := exec.LookPath("service"); err == nil {
		return runServiceCommand("service", plainName, action)
	}
	return errors.New("no supported Linux service manager found")
}

func linuxUsesSystemd() bool {
	contents, err := os.ReadFile("/proc/1/comm")
	if err != nil || strings.TrimSpace(string(contents)) != "systemd" {
		return false
	}
	_, err = exec.LookPath("systemctl")
	return err == nil
}

// ensureAgentServiceRunning ensures the agent service is running,
// starting it when it is stopped.
func ensureAgentServiceRunning() error {
	if err := runLinuxAgentService("status"); err != nil {
		return runLinuxAgentService("start")
	}
	return nil
}

// PlatformRecoverHandoff restores a missing installed executable from its
// `.previous` backup, then ensures the unchanged agent service is running if
// the privileged helper failed before or while restarting it. If the service
// is still active the running old process is left untouched.
func PlatformRecoverHandoff(installedPath string, _ int) error {
	if installedPath != "" {
		if err := RecoverInstalledBinary(installedPath); err != nil {
			return err
		}
	}
	if runLinuxAgentService("status") == nil {
		return nil
	}
	return runLinuxAgentService("start")
}

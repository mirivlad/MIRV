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

func platformApply(staged, installed string, _ int, targetVersion, healthPath string, beforeRestart func() error) error {
	stop := func() error {
		return runLinuxAgentService("stop")
	}
	restart := func() error {
		if err := runLinuxAgentService("restart"); err != nil {
			return err
		}
		return runLinuxAgentService("status")
	}
	return replaceExecutable(staged, installed, stop, beforeRestart, restart, func() error {
		return waitForTargetHealth(healthPath, targetVersion, 30*time.Second)
	}, stop)
}

func runLinuxAgentService(action string) error {
	serviceName := paths.LinuxServiceName
	initScript := paths.LinuxInitScript
	if linuxUsesSystemd() {
		if action == "status" {
			return exec.Command("systemctl", "is-active", "--quiet", serviceName).Run()
		}
		return exec.Command("systemctl", action, serviceName).Run()
	}
	if info, err := os.Stat(initScript); err == nil && !info.IsDir() {
		return exec.Command(initScript, action).Run()
	}
	plainName := strings.TrimSuffix(serviceName, ".service")
	if _, err := exec.LookPath("service"); err == nil {
		return exec.Command("service", plainName, action).Run()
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

// PlatformRecoverHandoff ensures the unchanged agent service is running if
// the privileged helper failed before or while restarting it. If the service
// is still active the running old process is left untouched.
func PlatformRecoverHandoff(int) error {
	if runLinuxAgentService("status") == nil {
		return nil
	}
	return runLinuxAgentService("start")
}

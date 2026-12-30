//go:build linux

package main

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"sync"
	"time"

	"github.com/mirivlad/MIRV/agent/internal/atomicfile"
	"github.com/mirivlad/MIRV/agent/internal/config"
	"github.com/mirivlad/MIRV/agent/internal/install"
	"github.com/mirivlad/MIRV/agent/internal/paths"
)

const hostIntegrationRequestName = "host-integration-request"

func linuxSystemdHost() bool {
	info, err := os.Stat("/run/systemd/system")
	return err == nil && info.IsDir()
}

func hostSmbiosIntegrationPresent() bool {
	if linuxSystemdHost() {
		info, err := os.Stat("/etc/systemd/system/mirv-agent-smbios.path")
		return err == nil && !info.IsDir()
	}
	info, err := os.Stat("/etc/init.d/mirv-agent-smbios")
	return err == nil && !info.IsDir()
}

func hostIntegrationRequestPath(requestPath string) string {
	return filepath.Join(filepath.Dir(requestPath), hostIntegrationRequestName)
}

func hostIntegrationRequested(requestPath string) bool {
	info, err := os.Lstat(hostIntegrationRequestPath(requestPath))
	if err != nil || !info.Mode().IsRegular() || info.Size() < 1 || info.Size() > 64 {
		return false
	}
	return true
}

func finishHostIntegrationRefresh(requestPath string) {
	_ = os.Remove(hostIntegrationRequestPath(requestPath))
}

// transientSystemdRefresh uses a fixed transient root unit to install the
// embedded templates when the older update.service sandbox cannot write /etc.
func transientSystemdRefresh() error {
	systemdRun, err := exec.LookPath("systemd-run")
	if err != nil {
		return err
	}
	systemctl, err := exec.LookPath("systemctl")
	if err != nil {
		return err
	}
	binary := filepath.Join(paths.LinuxInstallDir, paths.BinaryName)
	unit := fmt.Sprintf("mirv-agent-host-refresh-%d", os.Getpid())
	ctx, cancel := context.WithTimeout(context.Background(), 35*time.Second)
	defer cancel()
	installCmd := exec.CommandContext(ctx, systemdRun, "--quiet", "--wait", "--collect",
		"--unit="+unit, binary, "install", "--no-start")
	installCmd.Stdout = nil
	installCmd.Stderr = nil
	if err := installCmd.Run(); err != nil {
		return err
	}
	startCmd := exec.CommandContext(ctx, systemctl, "start", "mirv-agent-smbios.path")
	startCmd.Stdout = nil
	startCmd.Stderr = nil
	return startCmd.Run()
}

func refreshHostIntegration(requestPath string) error {
	if err := install.RefreshLinuxRuntime(); err == nil {
		finishHostIntegrationRefresh(requestPath)
		return nil
	} else if !linuxSystemdHost() {
		return err
	}
	if err := transientSystemdRefresh(); err == nil && hostSmbiosIntegrationPresent() {
		finishHostIntegrationRefresh(requestPath)
		return nil
	}
	// Older systemd update.service sandboxes cannot write /etc. Fall back to
	// the existing fixed update watcher per SMBIOS request instead of blocking
	// agent startup; the helper still runs as root through the installed new
	// binary and the dedicated units are not required for correctness.
	finishHostIntegrationRefresh(requestPath)
	return nil
}

// ensureHostIntegration asks the existing root update watcher to refresh the
// fixed host service templates after a self-update from an older agent that
// did not install the privileged SMBIOS helper yet. It uses only fixed paths
// and never runs arbitrary commands or touches pending update handoffs.
var hostIntegrationOnce sync.Once

func ensureHostIntegration(configuration config.Config) {
	stateDir := filepath.Clean(filepath.Dir(configuration.QueuePath))
	if stateDir != paths.LinuxStateDir || hostSmbiosIntegrationPresent() {
		return
	}
	hostIntegrationOnce.Do(func() {
		go func() {
			// The old apply-update helper removes the update request only
			// after the new service becomes healthy; wait for that cleanup
			// so we never overwrite an active update handoff.
			deadline := time.Now().Add(30 * time.Second)
			for time.Now().Before(deadline) {
				if hostSmbiosIntegrationPresent() {
					return
				}
				_, reqErr := os.Stat(filepath.Join(stateDir, "update-request.json"))
				_, handoffErr := os.Stat(filepath.Join(stateDir, "update-handoff"))
				if os.IsNotExist(reqErr) && os.IsNotExist(handoffErr) {
					break
				}
				time.Sleep(100 * time.Millisecond)
			}
			if hostSmbiosIntegrationPresent() {
				return
			}
			if err := atomicfile.Write(filepath.Join(stateDir, hostIntegrationRequestName),
				[]byte("host-integration-v1\n"), 0600); err != nil {
				return
			}
			if err := atomicfile.Write(filepath.Join(stateDir, "update-handoff"),
				[]byte("host-integration-v1"), 0600); err != nil {
				return
			}
			wait := time.Now().Add(5 * time.Second)
			for time.Now().Before(wait) {
				if hostSmbiosIntegrationPresent() {
					return
				}
				time.Sleep(100 * time.Millisecond)
			}
		}()
	})
}

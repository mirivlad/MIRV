//go:build windows

package update

import (
	"errors"
	"time"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"

	"github.com/mirivlad/MIRV/agent/internal/paths"
)

func platformApply(staged, installed string, parentPID int, previousVersion, targetVersion, healthPath string, beforeRestart func() error) error {
	if err := waitForParent(parentPID); err != nil {
		return err
	}
	var restartStarted time.Time
	restart := func() error {
		restartStarted = time.Now()
		return startService()
	}
	return replaceExecutable(staged, installed, nil, beforeRestart, restart, func() error {
		return waitForTargetHealth(healthPath, targetVersion, restartStarted, 30*time.Second)
	}, stopService, func() error {
		return waitForTargetHealth(healthPath, previousVersion, restartStarted, 30*time.Second)
	})
}

// PlatformRecoverHandoff restores a missing installed executable from its
// `.previous` backup and restarts the unchanged Windows service if the helper
// cannot authorize or apply an update after the service process has exited.
func PlatformRecoverHandoff(installedPath string, parentPID int) error {
	if err := waitForParent(parentPID); err != nil {
		return err
	}
	if installedPath != "" {
		if err := RecoverInstalledBinary(installedPath); err != nil {
			return err
		}
	}
	return startService()
}

// ensureAgentServiceRunning ensures the agent service is running,
// starting it when it is stopped.
func ensureAgentServiceRunning() error {
	return startService()
}

func waitForParent(parentPID int) error {
	if parentPID <= 0 {
		return nil
	}
	handle, err := windows.OpenProcess(windows.SYNCHRONIZE, false, uint32(parentPID))
	if err != nil {
		return nil
	}
	defer windows.CloseHandle(handle)
	status, waitErr := windows.WaitForSingleObject(handle, 30000)
	if waitErr != nil || status == uint32(windows.WAIT_TIMEOUT) {
		return errors.New("agent service did not stop")
	}
	return nil
}

func startService() error {
	manager, err := mgr.Connect()
	if err != nil {
		return err
	}
	defer manager.Disconnect()
	service, err := manager.OpenService(paths.WindowsService)
	if err != nil {
		return err
	}
	defer service.Close()
	startRequested := false
	deadline := time.Now().Add(30 * time.Second)
	for {
		status, err := service.Query()
		if err != nil {
			return err
		}
		switch status.State {
		case svc.Running:
			return nil
		case svc.Stopped:
			if startRequested {
				return errors.New("agent service did not start")
			}
			if err := service.Start(); err != nil && !errors.Is(err, windows.ERROR_SERVICE_ALREADY_RUNNING) {
				return err
			}
			startRequested = true
		}
		if !time.Now().Before(deadline) {
			return errors.New("agent service did not start")
		}
		time.Sleep(250 * time.Millisecond)
	}
}

func stopService() error {
	manager, err := mgr.Connect()
	if err != nil {
		return err
	}
	defer manager.Disconnect()
	service, err := manager.OpenService(paths.WindowsService)
	if err != nil {
		return err
	}
	defer service.Close()
	stopRequested := false
	deadline := time.Now().Add(30 * time.Second)
	for {
		status, err := service.Query()
		if err != nil {
			return err
		}
		if status.State == svc.Stopped {
			return nil
		}
		if !stopRequested && status.State != svc.StartPending && status.State != svc.StopPending {
			if _, err := service.Control(svc.Stop); err != nil {
				if !errors.Is(err, windows.ERROR_SERVICE_NOT_ACTIVE) &&
					!errors.Is(err, windows.ERROR_SERVICE_CANNOT_ACCEPT_CTRL) {
					return err
				}
			} else {
				stopRequested = true
			}
		}
		if !time.Now().Before(deadline) {
			return errors.New("agent service did not stop")
		}
		time.Sleep(250 * time.Millisecond)
	}
}

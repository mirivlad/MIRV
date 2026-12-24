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

func platformApply(staged, installed string, parentPID int, targetVersion, healthPath string, beforeRestart func() error) error {
	if err := waitForParent(parentPID); err != nil {
		return err
	}
	restart := func() error { return startService() }
	return replaceExecutable(staged, installed, nil, beforeRestart, restart, func() error {
		return waitForTargetHealth(healthPath, targetVersion, 30*time.Second)
	}, stopService)
}

// PlatformRecoverHandoff restarts the unchanged Windows service if the helper
// cannot authorize or apply an update after the service process has exited.
func PlatformRecoverHandoff(parentPID int) error {
	if err := waitForParent(parentPID); err != nil {
		return err
	}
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
	status, queryErr := service.Query()
	if queryErr == nil && status.State == svc.Running {
		return nil
	}
	if err := service.Start(); err != nil {
		if errors.Is(err, windows.ERROR_SERVICE_ALREADY_RUNNING) {
			return nil
		}
		return err
	}
	return nil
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
	status, err := service.Query()
	if err != nil || status.State == svc.Stopped {
		return err
	}
	if _, err := service.Control(svc.Stop); err != nil {
		return err
	}
	deadline := time.Now().Add(30 * time.Second)
	for time.Now().Before(deadline) {
		status, err = service.Query()
		if err != nil {
			return err
		}
		if status.State == svc.Stopped {
			return nil
		}
		time.Sleep(250 * time.Millisecond)
	}
	return errors.New("agent service did not stop")
}

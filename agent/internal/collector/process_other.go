//go:build !windows

package collector

import (
	"errors"
	"os"
	"os/exec"
	"syscall"
)

type platformProcess struct {
	job uintptr
}

func preparePlatformProcess(command *exec.Cmd, controlled bool) (platformProcess, error) {
	if !controlled {
		command.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	}
	return platformProcess{}, nil
}

func afterStartPlatformProcess(*exec.Cmd, *platformProcess, bool) error {
	return nil
}

func terminatePlatformProcess(command *exec.Cmd, _ *platformProcess, controlled bool) error {
	if command == nil || command.Process == nil {
		return nil
	}
	if controlled {
		descendantErr := killControlledDescendants(command.Process.Pid)
		err := command.Process.Kill()
		if errors.Is(err, os.ErrProcessDone) {
			return descendantErr
		}
		if err != nil {
			return err
		}
		return descendantErr
	}
	pid := command.Process.Pid
	var killErr error
	if pid > 0 {
		if err := syscall.Kill(-pid, syscall.SIGKILL); err != nil && !errors.Is(err, syscall.ESRCH) {
			killErr = err
		}
	}
	if err := command.Process.Kill(); err != nil && !errors.Is(err, os.ErrProcessDone) && killErr == nil {
		killErr = err
	}
	return killErr
}

func closePlatformProcess(*platformProcess) error {
	return nil
}

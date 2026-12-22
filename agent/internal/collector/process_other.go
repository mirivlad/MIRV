//go:build !windows

package collector

import (
	"errors"
	"os/exec"
	"syscall"
)

type platformProcess struct {
	pgid     int
	identity int
}

func preparePlatformProcess(command *exec.Cmd, controlled bool) (platformProcess, error) {
	if controlled {
		// Internal commands inherit the worker's process group. Never create
		// a nested group that could escape the parent's group termination.
		return platformProcess{identity: -1}, nil
	}
	command.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	return platformProcess{identity: -1}, nil
}

func afterStartPlatformProcess(command *exec.Cmd, platform *platformProcess, controlled bool) error {
	if controlled {
		return nil
	}
	if command == nil || command.Process == nil || command.Process.Pid <= 0 {
		return errors.New("process isolation unavailable")
	}
	platform.pgid = command.Process.Pid
	identity, err := openProcessIdentity(command.Process.Pid)
	if err != nil {
		return err
	}
	platform.identity = identity
	return nil
}

func terminatePlatformProcess(command *exec.Cmd, platform *platformProcess, controlled bool) error {
	if controlled {
		return nil
	}
	pgid := 0
	if platform != nil {
		pgid = platform.pgid
	}
	if pgid <= 0 && command != nil && command.Process != nil {
		pgid = command.Process.Pid
	}
	if pgid <= 0 {
		return errors.New("process containment identity unavailable")
	}
	if err := unixLifecycleHooks.terminateGroup(pgid); err != nil && !errors.Is(err, syscall.ESRCH) {
		return err
	}
	return nil
}

func containmentGonePlatform(platform *platformProcess) (bool, error) {
	if platform == nil || platform.pgid <= 0 {
		return false, errors.New("process containment identity unavailable")
	}
	return unixLifecycleHooks.groupGone(platform.pgid)
}

func closePlatformProcess(platform *platformProcess) error {
	if platform == nil || platform.identity < 0 {
		return nil
	}
	identity := platform.identity
	platform.identity = -1
	return closeProcessIdentity(identity)
}

package collector

import (
	"errors"
	"os/exec"
	"time"
)

const processWaitDelay = 500 * time.Millisecond

// managedProcess owns one child process tree. On Unix the leader may be a
// process-group leader; on Windows it owns a Job Object. controlled means the
// child already runs inside an enclosing managed worker tree and must not
// escape it by creating a new group or Job Object.
type managedProcess struct {
	cmd        *exec.Cmd
	controlled bool
	platform   platformProcess
}

func prepareManagedProcess(cmd *exec.Cmd, controlled bool) (*managedProcess, error) {
	platform, err := preparePlatformProcess(cmd, controlled)
	if err != nil {
		return nil, err
	}
	process := &managedProcess{cmd: cmd, controlled: controlled, platform: platform}
	// exec.CommandContext installs a default Cancel that only kills the direct
	// child. Route cancellation through the managed process tree instead.
	cmd.Cancel = func() error { return process.terminate() }
	return process, nil
}

func (process *managedProcess) start() error {
	if err := process.cmd.Start(); err != nil {
		_ = closePlatformProcess(&process.platform)
		return err
	}
	if err := afterStartPlatformProcess(process.cmd, &process.platform, process.controlled); err != nil {
		// Isolation could not be established. Fail closed: terminate the
		// process tree and reap it before returning.
		_ = process.terminate()
		_ = closePlatformProcess(&process.platform)
		reapFailedStart(process.cmd)
		return err
	}
	return nil
}

func reapFailedStart(cmd *exec.Cmd) {
	if cmd == nil || cmd.Process == nil {
		return
	}
	_ = cmd.Process.Kill()
	_ = cmd.Wait()
}

func (process *managedProcess) terminate() error {
	if process == nil || process.cmd == nil || process.cmd.Process == nil {
		return nil
	}
	return terminatePlatformProcess(process.cmd, &process.platform, process.controlled)
}

// finishTree kills descendants left behind after Wait observed the direct
// child exit or cancellation, then releases platform handles.
func (process *managedProcess) finishTree() error {
	if process == nil || process.cmd == nil {
		return nil
	}
	var err error
	if process.cmd.Process != nil {
		if process.controlled {
			// Internal commands live in the worker's own group/job; never
			// kill the enclosing worker tree from here.
			if killErr := killControlledDescendants(process.cmd.Process.Pid); killErr != nil {
				err = killErr
			}
		} else {
			err = terminatePlatformProcess(process.cmd, &process.platform, false)
		}
	}
	if closeErr := closePlatformProcess(&process.platform); err == nil {
		err = closeErr
	}
	if errors.Is(err, exec.ErrNotFound) {
		return nil
	}
	return err
}

func (process *managedProcess) wait() error {
	waitErr := process.cmd.Wait()
	finishErr := process.finishTree()
	if waitErr != nil {
		return waitErr
	}
	return finishErr
}

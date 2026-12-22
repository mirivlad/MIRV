package collector

import (
	"errors"
	"fmt"
	"os/exec"
	"sync"
	"time"
)

const (
	processWaitDelay   = 500 * time.Millisecond
	processGroupWait   = 300 * time.Millisecond
	processGroupPoll   = 10 * time.Millisecond
	commandCleanupWait = processWaitDelay + processGroupWait + 250*time.Millisecond
)

var (
	// errProcessContainmentPending means the platform could not yet confirm
	// that every member of a process tree has exited. Callers must keep the
	// worker reservation and clean up later instead of starting a new worker.
	errProcessContainmentPending = errors.New("process containment still pending")
)

func containmentError(err error) error {
	if err == nil || errors.Is(err, errProcessContainmentPending) {
		return err
	}
	return fmt.Errorf("%w: %v", errProcessContainmentPending, err)
}

// managedProcess owns one child process tree. On Unix the leader may be a
// process-group leader; on Windows it owns a Job Object. controlled means the
// child already runs inside an enclosing managed worker tree and must not
// escape it by creating a new group or Job Object. A controlled command is
// never terminated individually: a fatal condition aborts the whole worker
// and the parent terminates the enclosing group/job.
type managedProcess struct {
	cmd                 *exec.Cmd
	controlled          bool
	platform            platformProcess
	mu                  sync.Mutex
	reaped              bool
	closed              bool
	containmentReleased bool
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
		_ = process.closePlatform()
		return err
	}
	process.mu.Lock()
	err := afterStartPlatformProcess(process.cmd, &process.platform, process.controlled)
	process.mu.Unlock()
	if err != nil {
		// Isolation could not be established. Fail closed: terminate the
		// process tree and reap it before returning.
		_ = process.terminate()
		if !process.controlled && process.cmd.Process != nil {
			// No verified job/group assignment exists yet; kill only the
			// direct child we just started and have not reaped.
			_ = process.cmd.Process.Kill()
		}
		_ = process.waitLeader()
		_ = process.finishTree()
		return err
	}
	return nil
}

// waitLeader reaps the direct child. Process-tree cleanup is separate so a
// leader that exits while descendants remain never releases containment.
func (process *managedProcess) waitLeader() error {
	err := process.cmd.Wait()
	process.mu.Lock()
	process.reaped = true
	process.mu.Unlock()
	return err
}

// terminate requests termination of the whole owned group/job. Controlled
// commands are owned by the enclosing worker and are never signaled here.
// Once containment has been confirmed empty, the group/PID identity is never
// signaled again (on Linux a pidfd pins the numeric PID/PGID while held).
func (process *managedProcess) terminate() error {
	if process == nil || process.cmd == nil || process.cmd.Process == nil {
		return nil
	}
	process.mu.Lock()
	defer process.mu.Unlock()
	return process.terminateLocked()
}

func (process *managedProcess) terminateLocked() error {
	if process.controlled || process.closed || process.containmentReleased {
		return nil
	}
	return terminatePlatformProcess(process.cmd, &process.platform, false)
}

func (process *managedProcess) containmentGone() (bool, error) {
	process.mu.Lock()
	defer process.mu.Unlock()
	return process.containmentGoneLocked()
}

func (process *managedProcess) containmentGoneLocked() (bool, error) {
	if process.containmentReleased {
		return true, nil
	}
	if process.controlled {
		process.containmentReleased = true
		return true, nil
	}
	gone, err := containmentGonePlatform(&process.platform)
	if err != nil {
		return false, containmentError(err)
	}
	if gone {
		process.containmentReleased = true
	}
	return gone, nil
}

func (process *managedProcess) closePlatform() error {
	process.mu.Lock()
	defer process.mu.Unlock()
	return process.closePlatformLocked()
}

func (process *managedProcess) closePlatformLocked() error {
	if process.closed {
		return nil
	}
	if !process.containmentReleased {
		gone, err := process.containmentGoneLocked()
		if err != nil {
			return err
		}
		if !gone {
			return errProcessContainmentPending
		}
	}
	if err := closePlatformProcess(&process.platform); err != nil {
		return containmentError(err)
	}
	process.closed = true
	return nil
}

// finishTree kills any remaining descendants and releases platform handles
// only after every process in the group/job is confirmed gone.
func (process *managedProcess) finishTree() error {
	if process == nil || process.cmd == nil {
		return nil
	}
	if process.controlled {
		return process.closePlatform()
	}
	terminateErr := process.terminate()
	deadline := time.Now().Add(processGroupWait)
	for {
		gone, checkErr := process.containmentGone()
		if gone {
			if closeErr := process.closePlatform(); closeErr != nil {
				return closeErr
			}
			return nil
		}
		if checkErr != nil && !errors.Is(checkErr, errProcessContainmentPending) {
			checkErr = containmentError(checkErr)
		}
		if time.Now().After(deadline) {
			if checkErr != nil {
				return errors.Join(terminateErr, checkErr)
			}
			if terminateErr != nil {
				return errors.Join(terminateErr, errProcessContainmentPending)
			}
			return errProcessContainmentPending
		}
		time.Sleep(processGroupPoll)
	}
}

// cleanupStep performs one bounded cleanup attempt for the reaper. It returns
// true only after the process group/job is confirmed empty and handles are
// released. It never signals a group/job again after containment was
// confirmed empty.
func (process *managedProcess) cleanupStep() (bool, error) {
	if process == nil || process.cmd == nil {
		return true, nil
	}
	if process.controlled {
		err := process.closePlatform()
		return err == nil, err
	}
	process.mu.Lock()
	defer process.mu.Unlock()
	if process.closed {
		return true, nil
	}
	if process.containmentReleased {
		if err := process.closePlatformLocked(); err != nil {
			return false, err
		}
		return true, nil
	}
	terminateErr := process.terminateLocked()
	gone, checkErr := process.containmentGoneLocked()
	if !gone {
		return false, errors.Join(terminateErr, checkErr)
	}
	if err := process.closePlatformLocked(); err != nil {
		return false, err
	}
	return true, nil
}

// wait waits for the leader, then finishes the process tree and reports
// success only when containment is confirmed empty.
func (process *managedProcess) wait() error {
	waitErr := process.waitLeader()
	finishErr := process.finishTree()
	if finishErr != nil {
		if errors.Is(finishErr, errProcessContainmentPending) {
			if waitErr != nil {
				return errors.Join(waitErr, finishErr)
			}
			return finishErr
		}
		if waitErr != nil {
			return waitErr
		}
		return finishErr
	}
	if waitErr != nil {
		return waitErr
	}
	return nil
}

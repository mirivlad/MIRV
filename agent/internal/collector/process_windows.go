//go:build windows

package collector

import (
	"errors"
	"os"
	"os/exec"
	"sync"
	"unsafe"

	"golang.org/x/sys/windows"
)

type windowsJob struct {
	mu     sync.Mutex
	handle windows.Handle
	closed bool
}

type platformProcess struct {
	job *windowsJob
}

func preparePlatformProcess(_ *exec.Cmd, controlled bool) (platformProcess, error) {
	var platform platformProcess
	if controlled {
		// Internal commands inherit the collection worker's Job Object and
		// must not create an escape path or a nested job.
		return platform, nil
	}
	handle, err := windows.CreateJobObject(nil, nil)
	if err != nil {
		return platform, err
	}
	info := windows.JOBOBJECT_EXTENDED_LIMIT_INFORMATION{
		BasicLimitInformation: windows.JOBOBJECT_BASIC_LIMIT_INFORMATION{
			LimitFlags: windows.JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
		},
	}
	if _, err := windows.SetInformationJobObject(
		handle,
		windows.JobObjectExtendedLimitInformation,
		uintptr(unsafe.Pointer(&info)),
		uint32(unsafe.Sizeof(info)),
	); err != nil {
		_ = windows.CloseHandle(handle)
		return platform, err
	}
	platform.job = &windowsJob{handle: handle}
	return platform, nil
}

func afterStartPlatformProcess(command *exec.Cmd, platform *platformProcess, controlled bool) error {
	if controlled {
		return nil
	}
	if platform.job == nil || platform.job.handle == 0 || command == nil || command.Process == nil {
		return errors.New("process isolation unavailable")
	}
	// The worker blocks on its stdin startup gate before executing any
	// collector code; assignment therefore completes before descendants can
	// be created. Fail closed when assignment cannot be verified.
	process, err := windows.OpenProcess(
		windows.PROCESS_SET_QUOTA|windows.PROCESS_TERMINATE,
		false,
		uint32(command.Process.Pid),
	)
	if err != nil {
		return err
	}
	assignErr := windows.AssignProcessToJobObject(platform.job.handle, process)
	closeErr := windows.CloseHandle(process)
	if assignErr != nil {
		return assignErr
	}
	return closeErr
}

func terminatePlatformProcess(command *exec.Cmd, platform *platformProcess, controlled bool) error {
	if command == nil || command.Process == nil {
		return nil
	}
	var firstErr error
	if !controlled && platform != nil && platform.job != nil {
		// Keep the job handle alive for the duration of the termination call;
		// closePlatformProcess serializes on the same lock and is idempotent.
		platform.job.mu.Lock()
		if !platform.job.closed && platform.job.handle != 0 {
			if err := windows.TerminateJobObject(platform.job.handle, 1); err != nil {
				firstErr = err
			}
		}
		platform.job.mu.Unlock()
	}
	if err := command.Process.Kill(); err != nil && !errors.Is(err, os.ErrProcessDone) && firstErr == nil {
		firstErr = err
	}
	return firstErr
}

func killControlledDescendants(int) error { return nil }

func closePlatformProcess(platform *platformProcess) error {
	if platform == nil || platform.job == nil {
		return nil
	}
	platform.job.mu.Lock()
	defer platform.job.mu.Unlock()
	if platform.job.closed {
		return nil
	}
	platform.job.closed = true
	if platform.job.handle == 0 {
		return nil
	}
	err := windows.CloseHandle(platform.job.handle)
	platform.job.handle = 0
	return err
}

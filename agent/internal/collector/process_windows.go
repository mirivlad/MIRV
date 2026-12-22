//go:build windows

package collector

import (
	"errors"
	"os/exec"
	"sync"
	"unsafe"

	"golang.org/x/sys/windows"
)

// windowsJobAccounting mirrors JOBOBJECT_BASIC_ACCOUNTING_INFORMATION,
// which x/sys/windows does not declare. QueryInformationJobObject confirms
// ActiveProcesses==0 before a Job Object handle is released.
type windowsJobAccounting struct {
	TotalUserTime             uint64
	TotalKernelTime           uint64
	ThisPeriodTotalUserTime   uint64
	ThisPeriodTotalKernelTime uint64
	TotalPageFaultCount       uint32
	TotalProcesses            uint32
	ActiveProcesses           uint32
	TotalTerminatedProcesses  uint32
}

type windowsJob struct {
	mu                 sync.Mutex
	handle             windows.Handle
	closed             bool
	assigned           bool
	terminateRequested bool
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
	if platform.job == nil || command == nil || command.Process == nil {
		return errors.New("process isolation unavailable")
	}
	process, err := windows.OpenProcess(
		windows.PROCESS_SET_QUOTA|windows.PROCESS_TERMINATE,
		false,
		uint32(command.Process.Pid),
	)
	if err != nil {
		return err
	}
	platform.job.mu.Lock()
	if platform.job.closed || platform.job.handle == 0 {
		platform.job.mu.Unlock()
		_ = windows.CloseHandle(process)
		return errors.New("process isolation job closed")
	}
	assignErr := windows.AssignProcessToJobObject(platform.job.handle, process)
	if assignErr == nil {
		platform.job.assigned = true
		// Cancellation may race startup before assignment. Re-apply the
		// termination request to the now-assigned job.
		if platform.job.terminateRequested {
			_ = windows.TerminateJobObject(platform.job.handle, 1)
		}
	}
	platform.job.mu.Unlock()
	closeErr := windows.CloseHandle(process)
	if assignErr != nil {
		return assignErr
	}
	return closeErr
}

func terminatePlatformProcess(_ *exec.Cmd, platform *platformProcess, controlled bool) error {
	if controlled {
		return nil
	}
	if platform == nil || platform.job == nil {
		return errors.New("process isolation unavailable")
	}
	platform.job.mu.Lock()
	defer platform.job.mu.Unlock()
	if platform.job.closed || platform.job.handle == 0 {
		return errors.New("process isolation job closed")
	}
	platform.job.terminateRequested = true
	if err := windows.TerminateJobObject(platform.job.handle, 1); err != nil {
		return err
	}
	return nil
}

func containmentGonePlatform(platform *platformProcess) (bool, error) {
	if platform == nil || platform.job == nil {
		return false, errors.New("process isolation unavailable")
	}
	platform.job.mu.Lock()
	defer platform.job.mu.Unlock()
	return jobEmptyLocked(platform.job)
}

func jobEmptyLocked(job *windowsJob) (bool, error) {
	if job.closed {
		return true, nil
	}
	if job.handle == 0 {
		return false, errors.New("process isolation unavailable")
	}
	var accounting windowsJobAccounting
	if err := windows.QueryInformationJobObject(
		job.handle,
		windows.JobObjectBasicAccountingInformation,
		uintptr(unsafe.Pointer(&accounting)),
		uint32(unsafe.Sizeof(accounting)),
		nil,
	); err != nil {
		return false, err
	}
	return accounting.ActiveProcesses == 0, nil
}

func closePlatformProcess(platform *platformProcess) error {
	if platform == nil || platform.job == nil {
		return nil
	}
	platform.job.mu.Lock()
	defer platform.job.mu.Unlock()
	if platform.job.closed {
		return nil
	}
	if platform.job.handle == 0 {
		platform.job.closed = true
		return nil
	}
	empty, err := jobEmptyLocked(platform.job)
	if err != nil {
		return err
	}
	if !empty {
		return errProcessContainmentPending
	}
	err = windows.CloseHandle(platform.job.handle)
	if err == nil {
		platform.job.handle = 0
		platform.job.closed = true
	}
	return err
}

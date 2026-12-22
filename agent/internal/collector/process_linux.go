//go:build linux

package collector

import (
	"errors"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"
	"syscall"

	"golang.org/x/sys/unix"
)

const (
	maxProcessScanEntries = 65536
	maxProcessStatBytes   = 4096
)

// unixLifecycleHooks isolates group verification for tests. Production code
// only signals the owned process group (-pgid), never individual scanned PIDs.
type unixLifecycleHooksType struct {
	terminateGroup func(pgid int) error
	groupGone      func(pgid int) (bool, error)
	groupMembers   func(pgid int) (live, zombies int, uncertain bool)
}

var unixLifecycleHooks unixLifecycleHooksType

func init() {
	unixLifecycleHooks = unixLifecycleHooksType{
		terminateGroup: func(pgid int) error { return syscall.Kill(-pgid, syscall.SIGKILL) },
		groupGone:      linuxGroupGone,
		groupMembers:   linuxGroupMembers,
	}
}

// openProcessIdentity pins the leader's numeric PID with a pidfd. While the
// descriptor is open the kernel cannot recycle that PID number, so the worker
// process-group ID (leader PID) cannot be reused by an unrelated group before
// containment is confirmed and the descriptor is closed. Kernels without
// pidfd_open fall back to process-group verification and the documented
// limitation.
func openProcessIdentity(pid int) (int, error) {
	if pid <= 0 {
		return -1, errors.New("invalid process identity")
	}
	fd, err := unix.PidfdOpen(pid, 0)
	if err == nil {
		return fd, nil
	}
	if errors.Is(err, unix.ENOSYS) || errors.Is(err, unix.EINVAL) {
		return -1, nil
	}
	return -1, err
}

func closeProcessIdentity(fd int) error {
	if fd < 0 {
		return nil
	}
	return unix.Close(fd)
}

// linuxGroupMembers inspects /proc only to classify members of one owned
// process group. It never signals scanned PIDs. Zombies are counted
// separately from live processes; unreadable or malformed evidence is
// reported as uncertain so callers fail closed.
func linuxGroupMembers(pgid int) (live, zombies int, uncertain bool) {
	if pgid <= 0 {
		return 0, 0, true
	}
	directory, err := os.Open("/proc")
	if err != nil {
		return 0, 0, true
	}
	entries, readErr := directory.ReadDir(maxProcessScanEntries + 1)
	_ = directory.Close()
	if readErr != nil && !errors.Is(readErr, io.EOF) {
		return 0, 0, true
	}
	if len(entries) > maxProcessScanEntries {
		return 0, 0, true
	}
	for _, entry := range entries {
		if !entry.IsDir() {
			continue
		}
		pid, err := strconv.Atoi(entry.Name())
		if err != nil || pid <= 1 {
			continue
		}
		stat, err := readBoundedProcStat("/proc/" + entry.Name() + "/stat")
		if err != nil {
			if os.IsNotExist(err) {
				continue
			}
			uncertain = true
			continue
		}
		// The comm field is parenthesized and may contain spaces or ')'.
		text := string(stat)
		end := strings.LastIndexByte(text, ')')
		if end < 0 || end+2 >= len(text) {
			uncertain = true
			continue
		}
		fields := strings.Fields(text[end+2:])
		if len(fields) < 3 {
			uncertain = true
			continue
		}
		processGroup, err := strconv.Atoi(fields[2])
		if err != nil {
			uncertain = true
			continue
		}
		if processGroup != pgid {
			continue
		}
		switch fields[0] {
		case "Z", "X", "x":
			zombies++
		default:
			live++
		}
	}
	return live, zombies, uncertain
}

func linuxGroupGone(pgid int) (bool, error) {
	if pgid <= 0 {
		return false, errors.New("invalid process group")
	}
	err := syscall.Kill(-pgid, 0)
	if errors.Is(err, syscall.ESRCH) {
		return true, nil
	}
	if err != nil {
		return false, fmt.Errorf("process group %d probe failed: %w", pgid, err)
	}
	live, zombies, uncertain := unixLifecycleHooks.groupMembers(pgid)
	if uncertain {
		return false, fmt.Errorf("process group %d membership uncertain", pgid)
	}
	if live == 0 && zombies == 0 {
		// The group exists according to kill(0) but no member was found.
		// Treat that as uncertain and keep the reservation held.
		return false, fmt.Errorf("process group %d exists without observable members", pgid)
	}
	// Live members (including D-state) and unreaped zombies both keep the
	// group identity alive; keep the reservation held until kill(0) reports
	// ESRCH. Signals are never sent to individual scanned PIDs.
	_ = live
	_ = zombies
	return false, nil
}

func readBoundedProcStat(path string) ([]byte, error) {
	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	data, err := io.ReadAll(io.LimitReader(file, maxProcessStatBytes+1))
	if err != nil {
		return nil, err
	}
	if len(data) > maxProcessStatBytes {
		return nil, errors.New("proc stat exceeds read bound")
	}
	return data, nil
}

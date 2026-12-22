//go:build !windows && !linux

package collector

import (
	"errors"
	"syscall"
)

type unixLifecycleHooksType struct {
	terminateGroup func(pgid int) error
	groupGone      func(pgid int) (bool, error)
}

var unixLifecycleHooks = unixLifecycleHooksType{
	terminateGroup: func(pgid int) error { return syscall.Kill(-pgid, syscall.SIGKILL) },
	groupGone: func(pgid int) (bool, error) {
		if pgid <= 0 {
			return false, errors.New("invalid process group")
		}
		err := syscall.Kill(-pgid, 0)
		if errors.Is(err, syscall.ESRCH) {
			return true, nil
		}
		if err != nil {
			return false, err
		}
		return false, nil
	},
}

func openProcessIdentity(int) (int, error) { return -1, nil }

func closeProcessIdentity(int) error { return nil }

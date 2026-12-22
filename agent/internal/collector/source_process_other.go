//go:build !windows

package collector

import (
	"os/exec"
	"syscall"
)

// prepareCommand puts the child in its own process group so timeout or
// cancellation can terminate the whole tree rather than only the direct child.
func prepareCommand(command *exec.Cmd) {
	command.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
}

func killCommandTree(command *exec.Cmd) {
	if command == nil || command.Process == nil {
		return
	}
	pid := command.Process.Pid
	if pid > 0 {
		_ = syscall.Kill(-pid, syscall.SIGKILL)
	}
	_ = command.Process.Kill()
}

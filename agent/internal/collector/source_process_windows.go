//go:build windows

package collector

import (
	"os/exec"
	"strconv"
	"syscall"
)

// prepareCommand creates the child in a new process group so the tree can be
// terminated on timeout, cancellation or output bound violations.
func prepareCommand(command *exec.Cmd) {
	command.SysProcAttr = &syscall.SysProcAttr{CreationFlags: syscall.CREATE_NEW_PROCESS_GROUP}
}

func killCommandTree(command *exec.Cmd) {
	if command == nil || command.Process == nil {
		return
	}
	pid := command.Process.Pid
	if pid > 0 {
		treeKill := exec.Command("taskkill", "/PID", strconv.Itoa(pid), "/T", "/F")
		treeKill.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
		_ = treeKill.Run()
	}
	_ = command.Process.Kill()
}

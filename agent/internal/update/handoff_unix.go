//go:build !windows

package update

import (
	"errors"
	"os"

	"github.com/mirivlad/MIRV/agent/internal/paths"
)

// ErrUpdateHandoffUnavailable reports that no installed privileged update
// watcher can consume the fixed handoff request.
var ErrUpdateHandoffUnavailable = errors.New("update handoff watcher unavailable")

var linuxUpdateWatcherReadyHook = linuxUpdateWatcherReady

// PlatformHandoff relies on the installed root-owned systemd path unit or
// SysV updater. It fails closed when no running watcher is present so the
// agent never reports a restart pending that can never happen.
func PlatformHandoff(requestPath, configPath string) error {
	if requestPath == "" || configPath == "" {
		return ErrInvalidRequest
	}
	if !linuxUpdateWatcherReadyHook() {
		return ErrUpdateHandoffUnavailable
	}
	return nil
}

func linuxUpdateWatcherReady() bool {
	if linuxUsesSystemd() {
		_, err := runBoundedCommand(watcherCommandTimeout, 0, "systemctl", "is-active", "--quiet", "mirv-agent-update.path")
		return err == nil
	}
	info, err := os.Stat(paths.LinuxUpdaterInitScript)
	if err != nil || info.IsDir() {
		return false
	}
	_, err = runBoundedCommand(watcherCommandTimeout, 0, paths.LinuxUpdaterInitScript, "status")
	return err == nil
}

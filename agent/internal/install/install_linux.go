//go:build linux

package install

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"

	"github.com/mirivlad/MIRV/agent/internal/atomicfile"
	"github.com/mirivlad/MIRV/agent/internal/buildinfo"
	"github.com/mirivlad/MIRV/agent/internal/enroll"
	"github.com/mirivlad/MIRV/agent/internal/paths"
	"github.com/mirivlad/MIRV/agent/packaging"
)

const (
	linuxUser       = "mirv-agent"
	linuxGroup      = "mirv-agent"
	linuxInstallDir = paths.LinuxInstallDir
	linuxConfigDir  = paths.LinuxConfigDir
	linuxStateDir   = paths.LinuxStateDir
)

var linuxRoot = "/"

func linuxPath(elements ...string) string {
	parts := append([]string{linuxRoot}, elements...)
	return filepath.Join(parts...)
}

// Install creates the fixed product account, directories and service units,
// consumes the protected enrollment bootstrap when no configuration exists,
// and enables/starts the service. Existing configuration and credentials are
// preserved on upgrade.
func Install(ctx context.Context, options Options) error {
	normalized, err := options.normalized()
	if err != nil {
		return err
	}
	if os.Geteuid() != 0 {
		return errors.New("installation must run as root")
	}
	uid, gid, err := ensureLinuxAccount()
	if err != nil {
		return err
	}
	for _, dir := range []struct {
		path string
		mode os.FileMode
		uid  int
		gid  int
	}{
		{linuxInstallDir, 0755, 0, 0},
		{linuxConfigDir, 0700, uid, gid},
		{linuxStateDir, 0700, uid, gid},
	} {
		if err := os.MkdirAll(linuxPath(dir.path), dir.mode); err != nil {
			return errors.New("create product directory failed")
		}
		if err := os.Chmod(linuxPath(dir.path), dir.mode); err != nil {
			return errors.New("set product directory permissions failed")
		}
		if err := os.Chown(linuxPath(dir.path), dir.uid, dir.gid); err != nil {
			return errors.New("set product directory ownership failed")
		}
	}
	if err := writeLinuxTemplates(); err != nil {
		return err
	}

	configExists := regularFile(normalized.ConfigPath)
	pendingExists := enroll.PendingAvailable(normalized.ConfigPath)
	bootstrapPath := normalized.BootstrapPath
	if bootstrapPath == "" && normalized.BootstrapBase64 != "" {
		raw, err := decodeBootstrapBase64(normalized.BootstrapBase64)
		if err != nil {
			return err
		}
		created, err := writeRawBootstrapLinux(raw, filepath.Dir(normalized.ConfigPath))
		if err != nil {
			return err
		}
		bootstrapPath = created
		defer os.Remove(created)
	}
	if bootstrapPath == "" && normalized.ServerURL != "" {
		created, err := writePropertyBootstrap(normalized)
		if err != nil {
			return err
		}
		bootstrapPath = created
		defer os.Remove(created)
	}
	if !configExists && bootstrapPath != "" {
		if err := enroll.Activate(ctx, enroll.Request{
			BootstrapPath: bootstrapPath,
			OutputConfig:  normalized.ConfigPath,
			QueuePath:     normalized.QueuePath,
			Version:       buildinfo.Version,
		}); err != nil {
			if errors.Is(err, enroll.ErrPendingApproval) {
				pendingExists = true
			} else if errors.Is(err, enroll.ErrEnrollmentRejected) {
				return errors.New("agent enrollment rejected")
			} else if atomicfile.Committed(err) {
				return errors.New("enrollment committed with warning; durability not confirmed")
			} else {
				return errors.New("agent enrollment failed")
			}
		} else {
			if err := os.Chown(normalized.ConfigPath, uid, gid); err != nil {
				return errors.New("protect enrollment configuration failed")
			}
			if err := os.Chmod(normalized.ConfigPath, 0600); err != nil {
				return errors.New("protect enrollment configuration failed")
			}
			configExists = true
		}
	} else if configExists && bootstrapPath != "" {
		// An upgrade keeps the existing agent identity and credential. Remove
		// any supplied bootstrap secret instead of enrolling a second agent.
		if err := os.Remove(bootstrapPath); err != nil && !os.IsNotExist(err) {
			return errors.New("remove unused bootstrap failed")
		}
	}
	for _, name := range []string{"identity.json", "pending-enrollment.json"} {
		path := filepath.Join(filepath.Dir(normalized.ConfigPath), name)
		if regularFile(path) {
			if err := os.Chown(path, uid, gid); err != nil {
				return errors.New("protect enrollment state failed")
			}
			if err := os.Chmod(path, 0600); err != nil {
				return errors.New("protect enrollment state failed")
			}
		}
	}
	return configureLinuxService((configExists || pendingExists) && !normalized.NoStart)
}

func ensureLinuxAccount() (int, int, error) {
	existing, err := user.Lookup(linuxUser)
	if err != nil {
		if _, lookupErr := user.LookupGroup(linuxGroup); lookupErr != nil {
			if runErr := runCommand("groupadd", "--system", linuxGroup); runErr != nil {
				return 0, 0, errors.New("create product group failed")
			}
		}
		if runErr := runCommand("useradd", "--system", "--gid", linuxGroup, "--home-dir", linuxStateDir,
			"--shell", "/usr/sbin/nologin", linuxUser); runErr != nil {
			return 0, 0, errors.New("create product user failed")
		}
		existing, err = user.Lookup(linuxUser)
		if err != nil {
			return 0, 0, errors.New("resolve product user failed")
		}
	}
	uid, err := strconv.Atoi(existing.Uid)
	if err != nil {
		return 0, 0, errors.New("resolve product user failed")
	}
	group, err := user.LookupGroup(linuxGroup)
	if err != nil {
		if runErr := runCommand("groupadd", "--system", linuxGroup); runErr != nil {
			return 0, 0, errors.New("create product group failed")
		}
		group, err = user.LookupGroup(linuxGroup)
		if err != nil {
			return 0, 0, errors.New("resolve product group failed")
		}
	}
	gid, err := strconv.Atoi(group.Gid)
	if err != nil {
		return 0, 0, errors.New("resolve product group failed")
	}
	return uid, gid, nil
}

func writeLinuxTemplates() error {
	systemdDir := linuxPath("/etc/systemd/system")
	initDir := linuxPath("/etc/init.d")
	if err := os.MkdirAll(systemdDir, 0755); err != nil {
		return errors.New("create systemd directory failed")
	}
	if err := os.MkdirAll(initDir, 0755); err != nil {
		return errors.New("create init directory failed")
	}
	for _, name := range []string{"mirv-agent.service", "mirv-agent-update.path", "mirv-agent-update.service",
		"mirv-agent-smbios.path", "mirv-agent-smbios.service"} {
		data, err := packaging.LinuxTemplate(name)
		if err != nil {
			return errors.New("load service template failed")
		}
		if err := os.WriteFile(filepath.Join(systemdDir, name), data, 0644); err != nil {
			return errors.New("write service template failed")
		}
		if err := os.Chmod(filepath.Join(systemdDir, name), 0644); err != nil {
			return errors.New("protect service template failed")
		}
	}
	for _, name := range []string{"mirv-agent.init", "mirv-agent-updater.init", "mirv-agent-smbios.init"} {
		data, err := packaging.LinuxTemplate(name)
		if err != nil {
			return errors.New("load service template failed")
		}
		destination := filepath.Join(initDir, strings.TrimSuffix(name, ".init"))
		if err := os.WriteFile(destination, data, 0755); err != nil {
			return errors.New("write init template failed")
		}
		if err := os.Chmod(destination, 0755); err != nil {
			return errors.New("protect init template failed")
		}
	}
	return nil
}

func configureLinuxService(start bool) error {
	if linuxUsesSystemd() {
		if err := runCommand("systemctl", "daemon-reload"); err != nil {
			return errors.New("systemd daemon-reload failed")
		}
		if err := runCommand("systemctl", "enable", "mirv-agent.service", "mirv-agent-update.path", "mirv-agent-smbios.path"); err != nil {
			return errors.New("enable MIRV Agent service failed")
		}
		if start {
			if err := runCommand("systemctl", "restart", "mirv-agent.service"); err != nil {
				return errors.New("start MIRV Agent service failed")
			}
			if err := runCommand("systemctl", "restart", "mirv-agent-update.path"); err != nil {
				return errors.New("start MIRV Agent update watcher failed")
			}
			if err := runCommand("systemctl", "restart", "mirv-agent-smbios.path"); err != nil {
				return errors.New("start MIRV Agent SMBIOS watcher failed")
			}
			if err := runCommand("systemctl", "is-active", "--quiet", "mirv-agent.service"); err != nil {
				return errors.New("MIRV Agent service is not active")
			}
		}
		return nil
	}
	if commandExists("update-rc.d") {
		_ = runCommand("update-rc.d", "mirv-agent", "defaults")
		_ = runCommand("update-rc.d", "mirv-agent-updater", "defaults")
		_ = runCommand("update-rc.d", "mirv-agent-smbios", "defaults")
	} else if commandExists("chkconfig") {
		_ = runCommand("chkconfig", "--add", "mirv-agent")
		_ = runCommand("chkconfig", "--add", "mirv-agent-updater")
		_ = runCommand("chkconfig", "--add", "mirv-agent-smbios")
		_ = runCommand("chkconfig", "mirv-agent", "on")
		_ = runCommand("chkconfig", "mirv-agent-updater", "on")
		_ = runCommand("chkconfig", "mirv-agent-smbios", "on")
	}
	if !start {
		return nil
	}
	if err := runCommand(linuxPath("/etc/init.d/mirv-agent"), "restart"); err != nil {
		return errors.New("start MIRV Agent service failed")
	}
	if err := runCommand(linuxPath("/etc/init.d/mirv-agent-updater"), "restart"); err != nil {
		return errors.New("start MIRV Agent update watcher failed")
	}
	if err := runCommand(linuxPath("/etc/init.d/mirv-agent-smbios"), "restart"); err != nil {
		return errors.New("start MIRV Agent SMBIOS watcher failed")
	}
	return nil
}

// RefreshLinuxRuntime rewrites the embedded service templates and ensures the
// fixed privileged SMBIOS watcher is active. It is used after a self-update
// whose older apply-update helper did not yet know the new templates.
func RefreshLinuxRuntime() error {
	if os.Geteuid() != 0 {
		return errors.New("host integration refresh must run as root")
	}
	if err := writeLinuxTemplates(); err != nil {
		return err
	}
	if err := configureLinuxService(false); err != nil {
		return err
	}
	if linuxUsesSystemd() {
		if err := runCommand("systemctl", "restart", "mirv-agent-smbios.path"); err != nil {
			return errors.New("start MIRV Agent SMBIOS watcher failed")
		}
		return nil
	}
	smbiosInit := linuxPath("/etc/init.d/mirv-agent-smbios")
	if regularFile(smbiosInit) {
		if err := runCommand(smbiosInit, "restart"); err != nil {
			return errors.New("start MIRV Agent SMBIOS watcher failed")
		}
	}
	return nil
}

// Uninstall removes the MirvAgent service and watcher. Credentials and state
// are kept unless the explicit revoke policy was requested.
func Uninstall(_ context.Context, options Options) error {
	normalized, err := options.normalized()
	if err != nil {
		return err
	}
	if os.Geteuid() != 0 {
		return errors.New("uninstallation must run as root")
	}
	if err := stopLinuxService(); err != nil {
		return err
	}
	if err := removeLinuxTemplates(); err != nil {
		return err
	}
	if err := os.Remove(linuxPath(paths.LinuxSmbiosResult)); err != nil && !os.IsNotExist(err) {
		return errors.New("remove smbios helper result failed")
	}
	if err := os.Remove(linuxPath(paths.LinuxSmbiosFallbackResult)); err != nil && !os.IsNotExist(err) {
		return errors.New("remove smbios fallback result failed")
	}
	_ = os.Remove(linuxPath(paths.LinuxSmbiosResultDir))
	if normalized.Credentials == CredentialsRevoke {
		for _, path := range []string{
			normalized.ConfigPath,
			filepath.Join(filepath.Dir(normalized.ConfigPath), "identity.json"),
			filepath.Join(filepath.Dir(normalized.ConfigPath), "pending-enrollment.json"),
			filepath.Join(linuxStateDir, "queue.json"),
			filepath.Join(linuxStateDir, "last-collection.json"),
			filepath.Join(linuxStateDir, "snapshot-delivery.json"),
			filepath.Join(linuxStateDir, "health.json"),
			filepath.Join(linuxStateDir, "update-state.json"),
			filepath.Join(linuxStateDir, "update-request.json"),
			filepath.Join(linuxStateDir, "update-handoff"),
			filepath.Join(linuxStateDir, "update-staged"),
			filepath.Join(linuxStateDir, "update-helper"),
			paths.LinuxSmbiosRequest,
		} {
			if err := os.Remove(linuxPath(path)); err != nil && !os.IsNotExist(err) {
				return errors.New("remove agent credentials or state failed")
			}
		}
		_ = os.Remove(linuxPath(normalized.ConfigPath) + ".previous")
	}
	if normalized.RemoveBinary {
		if err := os.Remove(linuxPath(linuxInstallDir, paths.BinaryName)); err != nil && !os.IsNotExist(err) {
			return errors.New("remove agent binary failed")
		}
		_ = os.Remove(linuxPath(linuxInstallDir, paths.BinaryName+".previous"))
	}
	return nil
}

func stopLinuxService() error {
	if linuxUsesSystemd() {
		for _, unit := range []string{"mirv-agent-smbios.path", "mirv-agent-smbios.service",
			"mirv-agent-update.path", "mirv-agent-update.service", "mirv-agent.service"} {
			if regularFile(linuxPath("/etc/systemd/system", unit)) {
				if err := runCommand("systemctl", "disable", "--now", unit); err != nil {
					return errors.New("disable MIRV Agent unit failed")
				}
			} else {
				_ = runCommand("systemctl", "disable", "--now", unit)
			}
		}
		if err := runCommand("systemctl", "is-active", "--quiet", "mirv-agent.service"); err == nil {
			return errors.New("MIRV Agent service is still active")
		}
		return nil
	}
	smbiosInit := linuxPath("/etc/init.d/mirv-agent-smbios")
	if regularFile(smbiosInit) {
		if err := runCommand(smbiosInit, "stop"); err != nil {
			return errors.New("stop MIRV Agent SMBIOS watcher failed")
		}
	}
	updaterInit := linuxPath("/etc/init.d/mirv-agent-updater")
	if regularFile(updaterInit) {
		if err := runCommand(updaterInit, "stop"); err != nil {
			return errors.New("stop MIRV Agent update watcher failed")
		}
	}
	agentInit := linuxPath("/etc/init.d/mirv-agent")
	if regularFile(agentInit) {
		if err := runCommand(agentInit, "stop"); err != nil {
			return errors.New("stop MIRV Agent service failed")
		}
	}
	if !regularFile(agentInit) && !regularFile(updaterInit) && !regularFile(smbiosInit) {
		return nil
	}
	if commandExists("update-rc.d") {
		for _, service := range []string{"mirv-agent", "mirv-agent-updater", "mirv-agent-smbios"} {
			_ = runCommand("update-rc.d", "-f", service, "remove")
		}
	} else if commandExists("chkconfig") {
		for _, service := range []string{"mirv-agent", "mirv-agent-updater", "mirv-agent-smbios"} {
			_ = runCommand("chkconfig", service, "off")
			_ = runCommand("chkconfig", "--del", service)
		}
	}
	return nil
}

func removeLinuxTemplates() error {
	for _, name := range []string{"mirv-agent.service", "mirv-agent-update.path", "mirv-agent-update.service",
		"mirv-agent-smbios.path", "mirv-agent-smbios.service"} {
		if err := os.Remove(linuxPath("/etc/systemd/system", name)); err != nil && !os.IsNotExist(err) {
			return errors.New("remove systemd unit failed")
		}
	}
	for _, name := range []string{"mirv-agent", "mirv-agent-updater", "mirv-agent-smbios"} {
		if err := os.Remove(linuxPath("/etc/init.d", name)); err != nil && !os.IsNotExist(err) {
			return errors.New("remove SysV init script failed")
		}
	}
	if linuxUsesSystemd() {
		if err := runCommand("systemctl", "daemon-reload"); err != nil {
			return errors.New("systemd daemon-reload failed")
		}
	}
	return nil
}

func writeRawBootstrapLinux(raw []byte, directory string) (string, error) {
	file, err := os.CreateTemp(directory, ".bootstrap-*.json")
	if err != nil {
		return "", errors.New("create bootstrap file failed")
	}
	path := file.Name()
	if err := file.Chmod(0600); err != nil {
		_ = file.Close()
		_ = os.Remove(path)
		return "", errors.New("write bootstrap failed")
	}
	if _, err := file.Write(raw); err != nil {
		_ = file.Close()
		_ = os.Remove(path)
		return "", errors.New("write bootstrap failed")
	}
	if err := file.Close(); err != nil {
		_ = os.Remove(path)
		return "", errors.New("write bootstrap failed")
	}
	return path, nil
}

func writePropertyBootstrap(options Options) (string, error) {
	file, err := os.CreateTemp("", "mirv-agent-bootstrap-*.json")
	if err != nil {
		return "", errors.New("create bootstrap file failed")
	}
	path := file.Name()
	_ = file.Close()
	_ = os.Remove(path)
	bootstrap := enroll.Bootstrap{
		ServerURL: options.ServerURL,
		Key:       options.Key,
		OS:        "linux",
		Arch:      runtime.GOARCH,
	}
	if options.OrgID != "" {
		value := options.OrgID
		bootstrap.OrgID = &value
	}
	if options.DepartmentID != "" {
		value := options.DepartmentID
		bootstrap.DepartmentID = &value
	}
	if options.LocationID != "" {
		value := options.LocationID
		bootstrap.LocationID = &value
	}
	raw, err := json.Marshal(bootstrap)
	if err != nil {
		return "", errors.New("encode bootstrap failed")
	}
	if err := atomicfile.Write(path, raw, 0600); err != nil && !atomicfile.Succeeded(err) {
		return "", errors.New("write bootstrap failed")
	}
	return path, nil
}

func linuxUsesSystemd() bool {
	contents, err := os.ReadFile("/proc/1/comm")
	if err != nil || strings.TrimSpace(string(contents)) != "systemd" {
		return false
	}
	return commandExists("systemctl")
}

func commandExists(name string) bool {
	_, err := exec.LookPath(name)
	return err == nil
}

func runCommand(name string, arguments ...string) error {
	command := exec.Command(name, arguments...)
	command.Stdout = nil
	command.Stderr = nil
	if err := command.Run(); err != nil {
		var exit *exec.ExitError
		if errors.As(err, &exit) {
			return fmt.Errorf("command failed: %w", exit)
		}
		return err
	}
	return nil
}

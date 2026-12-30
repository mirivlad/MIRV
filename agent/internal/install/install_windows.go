//go:build windows

package install

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"syscall"
	"time"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"

	"github.com/mirivlad/MIRV/agent/internal/atomicfile"
	"github.com/mirivlad/MIRV/agent/internal/buildinfo"
	"github.com/mirivlad/MIRV/agent/internal/enroll"
	"github.com/mirivlad/MIRV/agent/internal/paths"
)

const (
	windowsDirectorySDDL = "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)"
	windowsSecretSDDL    = "D:P(A;;FA;;;SY)(A;;FA;;;BA)"
	windowsServiceWait   = 30 * time.Second
)

// Install creates the fixed product directories and protected ACLs, consumes
// the protected enrollment bootstrap when no configuration exists, registers
// the MirvAgent service and starts it. Existing configuration is preserved on
// upgrade.
func Install(ctx context.Context, options Options) error {
	normalized, err := options.normalized()
	if err != nil {
		return err
	}
	if err := requireElevated(); err != nil {
		return err
	}
	installDir, stateDir, err := productDirectories()
	if err != nil {
		return err
	}
	for _, dir := range []string{installDir, stateDir} {
		if err := os.MkdirAll(dir, 0700); err != nil {
			return errors.New("create product directory failed")
		}
		if err := protectPath(dir, windowsDirectorySDDL); err != nil {
			return errors.New("protect product directory failed")
		}
	}
	installedBinary := filepath.Join(installDir, paths.BinaryName+".exe")
	currentBinary, err := os.Executable()
	if err != nil {
		return errors.New("resolve installer executable failed")
	}
	if !sameWindowsPath(currentBinary, installedBinary) {
		if err := stopWindowsService(); err != nil {
			return err
		}
		if err := copyExecutableAtomic(currentBinary, installedBinary); err != nil {
			return errors.New("install agent binary failed")
		}
	}
	if err := protectPath(installedBinary, windowsSecretSDDL); err != nil {
		return errors.New("protect agent binary failed")
	}

	configPath := filepath.Join(stateDir, "config.json")
	queuePath := filepath.Join(stateDir, "queue.json")
	configExists := regularFile(configPath)
	pendingExists := enroll.PendingAvailable(configPath)
	bootstrapPath := normalized.BootstrapPath
	if bootstrapPath == "" && normalized.BootstrapBase64 != "" {
		raw, err := decodeBootstrapBase64(normalized.BootstrapBase64)
		if err != nil {
			return err
		}
		created, err := writeRawBootstrapWindows(stateDir, raw)
		if err != nil {
			return err
		}
		bootstrapPath = created
		defer os.Remove(created)
	}
	if bootstrapPath == "" && normalized.ServerURL != "" {
		created, err := writeWindowsBootstrap(stateDir, normalized)
		if err != nil {
			return err
		}
		bootstrapPath = created
		defer os.Remove(created)
	}
	if !configExists && bootstrapPath != "" {
		if err := enroll.Activate(ctx, enroll.Request{
			BootstrapPath: bootstrapPath,
			OutputConfig:  configPath,
			QueuePath:     queuePath,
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
			if err := protectPath(configPath, windowsSecretSDDL); err != nil {
				return errors.New("protect enrollment configuration failed")
			}
			configExists = true
		}
	} else if configExists && bootstrapPath != "" {
		if err := os.Remove(bootstrapPath); err != nil && !os.IsNotExist(err) {
			return errors.New("remove unused bootstrap failed")
		}
	}
	for _, name := range []string{"identity.json", "pending-enrollment.json"} {
		path := filepath.Join(stateDir, name)
		if regularFile(path) {
			if err := protectPath(path, windowsSecretSDDL); err != nil {
				return errors.New("protect enrollment state failed")
			}
		}
	}
	if err := configureWindowsService(installedBinary, configPath); err != nil {
		return err
	}
	if (configExists || pendingExists) && !normalized.NoStart {
		if err := startWindowsService(); err != nil {
			return errors.New("start MirvAgent service failed")
		}
	}
	return nil
}

// Uninstall stops and removes the MirvAgent service. Credentials and state
// are kept unless the explicit revoke policy was requested.
func Uninstall(_ context.Context, options Options) error {
	normalized, err := options.normalized()
	if err != nil {
		return err
	}
	if err := requireElevated(); err != nil {
		return err
	}
	if err := removeWindowsService(); err != nil {
		return err
	}
	installDir, stateDir, err := productDirectories()
	if err != nil {
		return err
	}
	if normalized.Credentials == CredentialsRevoke {
		if err := os.RemoveAll(stateDir); err != nil {
			return errors.New("remove agent credentials or state failed")
		}
	}
	if normalized.RemoveBinary {
		for _, name := range []string{paths.BinaryName + ".exe", paths.BinaryName + ".exe.previous"} {
			if err := os.Remove(filepath.Join(installDir, name)); err != nil && !os.IsNotExist(err) {
				return errors.New("remove agent binary failed")
			}
		}
		_ = os.Remove(installDir)
	}
	return nil
}

func productDirectories() (string, string, error) {
	programFiles := os.Getenv("ProgramW6432")
	if programFiles == "" {
		programFiles = os.Getenv("ProgramFiles")
	}
	programData := os.Getenv("ProgramData")
	if programFiles == "" || programData == "" {
		return "", "", errors.New("Windows product directories are unavailable")
	}
	return filepath.Join(programFiles, paths.WindowsInstallDir), filepath.Join(programData, paths.WindowsStateDir), nil
}

func requireElevated() error {
	var token windows.Token
	if err := windows.OpenProcessToken(windows.CurrentProcess(), windows.TOKEN_QUERY, &token); err != nil {
		return errors.New("elevated administrator token required")
	}
	defer token.Close()
	if !token.IsElevated() {
		return errors.New("elevated administrator token required")
	}
	return nil
}

func protectPath(path, sddl string) error {
	descriptor, err := windows.SecurityDescriptorFromString(sddl)
	if err != nil {
		return err
	}
	dacl, _, err := descriptor.DACL()
	if err != nil {
		return err
	}
	return windows.SetNamedSecurityInfo(path, windows.SE_FILE_OBJECT,
		windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION,
		nil, nil, dacl, nil)
}

func copyExecutableAtomic(source, destination string) error {
	input, err := os.Open(source)
	if err != nil {
		return err
	}
	defer input.Close()
	info, err := input.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Size() < 1 || info.Size() > 128*1024*1024 {
		return errors.New("source executable is invalid")
	}
	directory := filepath.Dir(destination)
	temporary, err := os.CreateTemp(directory, "."+filepath.Base(destination)+".tmp-")
	if err != nil {
		return err
	}
	temporaryPath := temporary.Name()
	committed := false
	defer func() {
		if !committed {
			_ = os.Remove(temporaryPath)
		}
	}()
	written, err := io.Copy(temporary, io.LimitReader(input, 128*1024*1024+1))
	if err != nil || written != info.Size() {
		_ = temporary.Close()
		return errors.New("copy executable failed")
	}
	if err := temporary.Sync(); err != nil {
		_ = temporary.Close()
		return err
	}
	if err := temporary.Close(); err != nil {
		return err
	}
	if err := atomicfile.Replace(temporaryPath, destination); err != nil {
		if !atomicfile.Committed(err) {
			return err
		}
	}
	committed = true
	return nil
}

func configureWindowsService(installedBinary, configPath string) error {
	manager, err := mgr.Connect()
	if err != nil {
		return errors.New("connect to service manager failed")
	}
	defer manager.Disconnect()
	service, openErr := manager.OpenService(paths.WindowsService)
	if openErr == nil {
		defer service.Close()
		configuration, err := service.Config()
		if err != nil {
			return errors.New("read MirvAgent service configuration failed")
		}
		configuration.StartType = mgr.StartAutomatic
		configuration.ServiceStartName = "LocalSystem"
		configuration.DisplayName = "MIRV Agent"
		configuration.Description = "MIRV outbound inventory agent"
		configuration.BinaryPathName = syscall.EscapeArg(installedBinary) + " run --config " + syscall.EscapeArg(configPath)
		if err := service.UpdateConfig(configuration); err != nil {
			return errors.New("update MirvAgent service configuration failed")
		}
		return nil
	}
	// LocalSystem is retained because the accepted #221 update helper runs
	// under the service token, replaces the binary under ProgramFiles, and
	// controls this service, while config/state ACLs remain SYSTEM/Administrators.
	// An unprivileged split needs an explicitly approved ACL/helper design.
	configuration := mgr.Config{
		DisplayName:      "MIRV Agent",
		Description:      "MIRV outbound inventory agent",
		StartType:        mgr.StartAutomatic,
		ServiceStartName: "LocalSystem",
	}
	service, err = manager.CreateService(paths.WindowsService, installedBinary, configuration, "run", "--config", configPath)
	if service != nil {
		defer service.Close()
	}
	if err != nil {
		return errors.New("create MirvAgent service failed")
	}
	return nil
}

func startWindowsService() error {
	manager, err := mgr.Connect()
	if err != nil {
		return err
	}
	defer manager.Disconnect()
	service, err := manager.OpenService(paths.WindowsService)
	if err != nil {
		return err
	}
	defer service.Close()
	status, err := service.Query()
	if err != nil {
		return err
	}
	if status.State != svc.Running {
		if err := service.Start(); err != nil && !errors.Is(err, windows.ERROR_SERVICE_ALREADY_RUNNING) {
			return err
		}
	}
	deadline := time.Now().Add(windowsServiceWait)
	for time.Now().Before(deadline) {
		status, err := service.Query()
		if err == nil && status.State == svc.Running {
			return nil
		}
		time.Sleep(250 * time.Millisecond)
	}
	return errors.New("MirvAgent service did not start")
}

func stopWindowsService() error {
	manager, err := mgr.Connect()
	if err != nil {
		return errors.New("connect to service manager failed")
	}
	defer manager.Disconnect()
	service, err := manager.OpenService(paths.WindowsService)
	if err != nil {
		if errors.Is(err, windows.ERROR_SERVICE_DOES_NOT_EXIST) {
			return nil
		}
		return errors.New("open MirvAgent service failed")
	}
	defer service.Close()
	status, err := service.Query()
	if err != nil || status.State == svc.Stopped {
		return nil
	}
	if status.State != svc.StopPending {
		if _, err := service.Control(svc.Stop); err != nil &&
			!errors.Is(err, windows.ERROR_SERVICE_NOT_ACTIVE) &&
			!errors.Is(err, windows.ERROR_SERVICE_CANNOT_ACCEPT_CTRL) {
			return errors.New("stop MirvAgent service failed")
		}
	}
	deadline := time.Now().Add(windowsServiceWait)
	for time.Now().Before(deadline) {
		status, err = service.Query()
		if err == nil && status.State == svc.Stopped {
			return nil
		}
		time.Sleep(250 * time.Millisecond)
	}
	return errors.New("MirvAgent service did not stop")
}

func removeWindowsService() error {
	if err := stopWindowsService(); err != nil {
		return err
	}
	manager, err := mgr.Connect()
	if err != nil {
		return errors.New("connect to service manager failed")
	}
	defer manager.Disconnect()
	service, err := manager.OpenService(paths.WindowsService)
	if err != nil {
		if errors.Is(err, windows.ERROR_SERVICE_DOES_NOT_EXIST) {
			return nil
		}
		return errors.New("open MirvAgent service failed")
	}
	defer service.Close()
	if err := service.Delete(); err != nil && !errors.Is(err, windows.ERROR_SERVICE_MARKED_FOR_DELETE) {
		return errors.New("delete MirvAgent service failed")
	}
	return nil
}

func writeRawBootstrapWindows(stateDir string, raw []byte) (string, error) {
	file, err := os.CreateTemp(stateDir, ".bootstrap-*.json")
	if err != nil {
		return "", errors.New("create bootstrap file failed")
	}
	path := file.Name()
	if _, err := file.Write(raw); err != nil {
		_ = file.Close()
		_ = os.Remove(path)
		return "", errors.New("write bootstrap failed")
	}
	if err := file.Close(); err != nil {
		_ = os.Remove(path)
		return "", errors.New("write bootstrap failed")
	}
	if err := protectPath(path, windowsSecretSDDL); err != nil {
		_ = os.Remove(path)
		return "", errors.New("protect bootstrap file failed")
	}
	return path, nil
}

func writeWindowsBootstrap(stateDir string, options Options) (string, error) {
	bootstrap := enroll.Bootstrap{
		ServerURL: options.ServerURL,
		Key:       options.Key,
		OS:        "windows",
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
	file, err := os.CreateTemp(stateDir, ".bootstrap-*.json")
	if err != nil {
		return "", errors.New("create bootstrap file failed")
	}
	path := file.Name()
	_ = file.Close()
	_ = os.Remove(path)
	if err := atomicfile.Write(path, raw, 0600); err != nil && !atomicfile.Succeeded(err) {
		return "", errors.New("write bootstrap failed")
	}
	if err := protectPath(path, windowsSecretSDDL); err != nil {
		_ = os.Remove(path)
		return "", errors.New("protect bootstrap file failed")
	}
	return path, nil
}

func sameWindowsPath(first, second string) bool {
	return filepath.Clean(first) == filepath.Clean(second)
}

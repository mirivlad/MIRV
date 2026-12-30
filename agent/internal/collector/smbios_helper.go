//go:build linux

package collector

import (
	"encoding/json"
	"errors"
	"io"
	"os"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/mirivlad/MIRV/agent/internal/paths"
	"github.com/mirivlad/MIRV/agent/internal/protocol"
)

const (
	smbiosHelperVersion       = 1
	smbiosHelperRequestPrefix = "smbios-v1:"
	smbiosHelperMaxRequest    = 128
	smbiosHelperMaxDMI        = 1 << 20
	smbiosHelperMaxResult     = 4 << 20
	smbiosHelperWait          = 5 * time.Second
	smbiosHelperPoll          = 50 * time.Millisecond
)

type smbiosHelperResult struct {
	Version     int                     `json:"version"`
	Nonce       string                  `json:"nonce"`
	CollectedAt string                  `json:"collected_at"`
	Available   bool                    `json:"available"`
	Modules     []protocol.MemoryModule `json:"modules"`
	ErrorCode   string                  `json:"error_code,omitempty"`
}

type smbiosPaths struct {
	request   string
	dmi       string
	resultDir string
	result    string
}

var activeSMBIOSPaths = smbiosPaths{
	request:   paths.LinuxSmbiosRequest,
	dmi:       "/sys/firmware/dmi/tables/DMI",
	resultDir: paths.LinuxSmbiosResultDir,
	result:    paths.LinuxSmbiosResult,
}
var smbiosWaitTimeout = smbiosHelperWait

func validSMBIOSNonce(value string) bool {
	if len(value) != 64 {
		return false
	}
	for _, r := range value {
		if !((r >= '0' && r <= '9') || (r >= 'a' && r <= 'f')) {
			return false
		}
	}
	return true
}

func readBoundedFixedRegular(path string, limit int64) ([]byte, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 || info.Size() < 1 || info.Size() > limit {
		return nil, errors.New("invalid fixed input file")
	}
	file, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	opened, err := file.Stat()
	if err != nil || !opened.Mode().IsRegular() || !os.SameFile(info, opened) || opened.Size() > limit {
		return nil, errors.New("fixed input changed")
	}
	data, err := io.ReadAll(io.LimitReader(file, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > limit {
		return nil, errors.New("fixed input too large")
	}
	return data, nil
}

func readSMBIOSRequest(path string) (string, error) {
	raw, err := readBoundedFixedRegular(path, smbiosHelperMaxRequest)
	if err != nil {
		return "", err
	}
	text := strings.TrimSpace(string(raw))
	if !strings.HasPrefix(text, smbiosHelperRequestPrefix) {
		return "", errors.New("invalid request")
	}
	nonce := strings.TrimPrefix(text, smbiosHelperRequestPrefix)
	if !validSMBIOSNonce(nonce) {
		return "", errors.New("invalid request nonce")
	}
	return nonce, nil
}

func ensureSMBIOSResultDir(directory string, gid int, agentDir bool) error {
	info, err := os.Lstat(directory)
	if os.IsNotExist(err) {
		if agentDir {
			return errors.New("smbios state directory is missing")
		}
		if err := os.Mkdir(directory, 0750); err != nil && !os.IsExist(err) {
			return err
		}
		info, err = os.Lstat(directory)
	}
	if err != nil || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		return errors.New("invalid smbios result directory")
	}
	if os.Geteuid() == 0 && !agentDir {
		if stat, ok := info.Sys().(*syscall.Stat_t); ok && stat.Uid != 0 {
			return errors.New("smbios result directory has unsafe owner")
		}
		if err := os.Chmod(directory, 0750); err != nil {
			return err
		}
		if gid >= 0 {
			if err := os.Chown(directory, 0, gid); err != nil {
				return err
			}
		}
	}
	return nil
}

func writeSMBIOSResultAtomic(path, directory string, gid int, agentDir bool, result smbiosHelperResult) error {
	encoded, err := json.Marshal(result)
	if err != nil || len(encoded) > smbiosHelperMaxResult {
		return errors.New("invalid smbios result")
	}
	if err := ensureSMBIOSResultDir(directory, gid, agentDir); err != nil {
		return err
	}
	temp, err := os.CreateTemp(directory, ".smbios-result-*.tmp")
	if err != nil {
		return err
	}
	tempPath := temp.Name()
	failed := true
	defer func() {
		if failed {
			_ = os.Remove(tempPath)
		}
	}()
	if err := temp.Chmod(0640); err != nil {
		_ = temp.Close()
		return err
	}
	if os.Geteuid() == 0 && gid >= 0 {
		if err := temp.Chown(0, gid); err != nil {
			_ = temp.Close()
			return err
		}
	}
	if _, err := temp.Write(append(encoded, '\n')); err != nil {
		_ = temp.Close()
		return err
	}
	if err := temp.Sync(); err != nil {
		_ = temp.Close()
		return err
	}
	if err := temp.Close(); err != nil {
		return err
	}
	destination := filepath.Clean(path)
	if filepath.Dir(destination) != filepath.Clean(directory) {
		return errors.New("invalid smbios result path")
	}
	if err := os.Rename(tempPath, destination); err != nil {
		return err
	}
	if dir, err := os.Open(directory); err == nil {
		_ = dir.Sync()
		_ = dir.Close()
	}
	failed = false
	return nil
}

// RunSMBIOSCollector implements the fixed privileged oneshot interface. It
// accepts no arguments or paths from the caller, reads only the fixed request
// and DMI table paths, performs no network access and atomically writes the
// fixed protected result file. Repeated invocations for the same request nonce
// are idempotent.
func runSMBIOSCollectorAt(p smbiosPaths, gid int) int {
	nonce, err := readSMBIOSRequest(p.request)
	if err != nil {
		if os.IsNotExist(err) {
			return 0
		}
		return 1
	}
	if existing, ok := readSMBIOSResultFile(p.result); ok &&
		existing.Version == smbiosHelperVersion && existing.Nonce == nonce {
		removeProcessedSMBIOSRequest(p.request, nonce)
		return 0
	}
	result := smbiosHelperResult{
		Version:     smbiosHelperVersion,
		Nonce:       nonce,
		CollectedAt: time.Now().UTC().Format(time.RFC3339),
		Available:   false,
		Modules:     []protocol.MemoryModule{},
	}
	table, readErr := readBoundedFixedRegular(p.dmi, smbiosHelperMaxDMI)
	if readErr != nil {
		result.ErrorCode = "dmi_unavailable"
	} else {
		facts := parseSMBIOSTable(table)
		result.Available = true
		if facts.MemoryModules != nil {
			result.Modules = facts.MemoryModules
		}
	}
	if err := writeSMBIOSResultAtomic(p.result, p.resultDir, gid, false, result); err != nil {
		return 1
	}
	removeProcessedSMBIOSRequest(p.request, nonce)
	return 0
}

func removeProcessedSMBIOSRequest(path, nonce string) {
	if current, err := readSMBIOSRequest(path); err == nil && current == nonce {
		_ = os.Remove(path)
	}
}

func smbiosGroupID() int {
	if group, lookupErr := user.LookupGroup(paths.LinuxSmbiosGroup); lookupErr == nil {
		if parsed, parseErr := strconv.Atoi(group.Gid); parseErr == nil {
			return parsed
		}
	}
	return -1
}

func RunSMBIOSCollector() int {
	if os.Geteuid() != 0 {
		return 2
	}
	gid := smbiosGroupID()
	if gid < 0 {
		return 1
	}
	return runSMBIOSCollectorAt(activeSMBIOSPaths, gid)
}

// RunSMBIOSCollectorFallback runs the same fixed collector using the fixed
// state-directory result path when an older self-updated agent still uses the
// existing protected update watcher instead of the dedicated SMBIOS units.
// It returns handled=false when no valid pending request exists.
func RunSMBIOSCollectorFallback() (bool, int) {
	if os.Geteuid() != 0 {
		return false, 2
	}
	if _, err := readSMBIOSRequest(paths.LinuxSmbiosRequest); err != nil {
		return false, 0
	}
	gid := smbiosGroupID()
	if gid < 0 {
		return true, 1
	}
	p := smbiosPaths{
		request:   paths.LinuxSmbiosRequest,
		dmi:       "/sys/firmware/dmi/tables/DMI",
		resultDir: paths.LinuxStateDir,
		result:    paths.LinuxSmbiosFallbackResult,
	}
	nonce, err := readSMBIOSRequest(p.request)
	if err != nil {
		return false, 0
	}
	if existing, ok := readSMBIOSResultFile(p.result); ok &&
		existing.Version == smbiosHelperVersion && existing.Nonce == nonce {
		removeProcessedSMBIOSRequest(p.request, nonce)
		return true, 0
	}
	result := smbiosHelperResult{
		Version: smbiosHelperVersion, Nonce: nonce,
		CollectedAt: time.Now().UTC().Format(time.RFC3339),
		Available:   false, Modules: []protocol.MemoryModule{},
	}
	table, readErr := readBoundedFixedRegular(p.dmi, smbiosHelperMaxDMI)
	if readErr != nil {
		result.ErrorCode = "dmi_unavailable"
	} else {
		facts := parseSMBIOSTable(table)
		result.Available = true
		if facts.MemoryModules != nil {
			result.Modules = facts.MemoryModules
		}
	}
	if err := writeSMBIOSResultAtomic(p.result, p.resultDir, gid, true, result); err != nil {
		return true, 1
	}
	removeProcessedSMBIOSRequest(p.request, nonce)
	return true, 0
}

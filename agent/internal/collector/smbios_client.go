//go:build linux

package collector

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"

	"github.com/mirivlad/MIRV/agent/internal/atomicfile"
	"github.com/mirivlad/MIRV/agent/internal/paths"
	"github.com/mirivlad/MIRV/agent/internal/protocol"
)

func dedicatedSMBIOSPresent() bool {
	if _, err := os.Stat("/run/systemd/system"); err == nil {
		info, statErr := os.Stat("/etc/systemd/system/mirv-agent-smbios.path")
		return statErr == nil && !info.IsDir()
	}
	info, err := os.Stat("/etc/init.d/mirv-agent-smbios")
	return err == nil && !info.IsDir()
}

func readSMBIOSResultFile(path string) (smbiosHelperResult, bool) {
	raw, err := readBoundedFixedRegular(path, smbiosHelperMaxResult)
	if err != nil {
		return smbiosHelperResult{}, false
	}
	var result smbiosHelperResult
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&result); err != nil {
		return smbiosHelperResult{}, false
	}
	if err := decoder.Decode(new(any)); !errors.Is(err, io.EOF) {
		return smbiosHelperResult{}, false
	}
	if result.Version != smbiosHelperVersion || !validSMBIOSNonce(result.Nonce) ||
		len(result.Modules) > 256 || result.CollectedAt == "" {
		return smbiosHelperResult{}, false
	}
	if _, err := time.Parse(time.RFC3339, result.CollectedAt); err != nil {
		return smbiosHelperResult{}, false
	}
	return result, true
}

func newSMBIOSNonce() (string, error) {
	var raw [32]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", err
	}
	return hex.EncodeToString(raw[:]), nil
}

// requestSMBIOSModules performs one fresh request/response exchange with the
// privileged oneshot SMBIOS collector through the fixed local files. Every
// collection uses a new nonce, so a previously saved result can never satisfy
// a later request.
func requestSMBIOSModules(ctx context.Context) ([]protocol.MemoryModule, bool, error) {
	nonce, err := newSMBIOSNonce()
	if err != nil {
		return nil, false, err
	}
	request := []byte(smbiosHelperRequestPrefix + nonce + "\n")
	if err := atomicfile.Write(activeSMBIOSPaths.request, request, 0600); err != nil {
		return nil, false, err
	}
	resultPath := activeSMBIOSPaths.result
	if activeSMBIOSPaths.request == paths.LinuxSmbiosRequest &&
		activeSMBIOSPaths.result == paths.LinuxSmbiosResult && !dedicatedSMBIOSPresent() {
		resultPath = paths.LinuxSmbiosFallbackResult
		handoff := filepath.Join(paths.LinuxStateDir, "update-handoff")
		if _, err := os.Lstat(handoff); os.IsNotExist(err) {
			_ = atomicfile.Write(handoff, []byte("smbios"), 0600)
		}
	}
	timer := time.NewTimer(smbiosWaitTimeout)
	defer timer.Stop()
	ticker := time.NewTicker(smbiosHelperPoll)
	defer ticker.Stop()
	for {
		if result, ok := readSMBIOSResultFile(resultPath); ok && result.Nonce == nonce {
			if !result.Available {
				code := result.ErrorCode
				if code == "" {
					code = "dmi_unavailable"
				}
				return nil, false, fmt.Errorf("SMBIOS unavailable: %s", code)
			}
			if result.Modules == nil {
				return []protocol.MemoryModule{}, true, nil
			}
			return result.Modules, true, nil
		}
		select {
		case <-ctx.Done():
			return nil, false, ctx.Err()
		case <-timer.C:
			return nil, false, errors.New("SMBIOS collector response timeout")
		case <-ticker.C:
		}
	}
}

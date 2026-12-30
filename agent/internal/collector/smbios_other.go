//go:build !linux

package collector

import (
	"context"
	"errors"

	"github.com/mirivlad/MIRV/agent/internal/protocol"
)

func RunSMBIOSCollector() int { return 2 }

func RunSMBIOSCollectorFallback() (bool, int) { return false, 2 }

func requestSMBIOSModules(context.Context) ([]protocol.MemoryModule, bool, error) {
	return nil, false, errors.New("SMBIOS helper is only supported on Linux")
}

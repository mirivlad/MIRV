package update

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os/exec"
	"time"
)

const (
	versionCommandTimeout = 10 * time.Second
	serviceCommandTimeout = 35 * time.Second
	watcherCommandTimeout = 10 * time.Second
	maxVersionOutputBytes = 4096
	commandWaitDelay      = 2 * time.Second
)

// ErrCommandOutputLimit reports output beyond the fixed bound for an external
// command. Version output is tiny; oversized output is treated as failure.
var ErrCommandOutputLimit = errors.New("command output limit exceeded")

type limitedOutput struct {
	buffer   bytes.Buffer
	limit    int
	exceeded bool
	cancel   func()
}

func (output *limitedOutput) Write(data []byte) (int, error) {
	if output.buffer.Len()+len(data) > output.limit {
		output.exceeded = true
		if output.cancel != nil {
			output.cancel()
		}
		return 0, ErrCommandOutputLimit
	}
	return output.buffer.Write(data)
}

// runBoundedCommand runs one external command with a hard wall-clock timeout
// and optional bounded stdout capture. Service commands run with discarded
// output; version probes may capture only a few KiB.
func runBoundedCommand(timeout time.Duration, maxOutput int, name string, arguments ...string) ([]byte, error) {
	if timeout <= 0 {
		return nil, errors.New("command timeout must be positive")
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	command := exec.CommandContext(ctx, name, arguments...)
	command.WaitDelay = commandWaitDelay
	var output limitedOutput
	if maxOutput > 0 {
		output.limit = maxOutput
		output.cancel = cancel
		command.Stdout = &output
	}
	err := command.Run()
	if output.exceeded {
		return nil, ErrCommandOutputLimit
	}
	if err != nil {
		if errors.Is(ctx.Err(), context.DeadlineExceeded) {
			return nil, fmt.Errorf("command timed out after %s: %w", timeout, err)
		}
		return nil, err
	}
	return append([]byte(nil), output.buffer.Bytes()...), nil
}

func runServiceCommand(name string, arguments ...string) error {
	_, err := runBoundedCommand(serviceCommandTimeout, 0, name, arguments...)
	return err
}

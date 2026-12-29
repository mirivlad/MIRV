//go:build !windows

package runner

import "context"

// RunServiceFunc runs the supplied loop in the foreground on non-Windows
// platforms.
func RunServiceFunc(ctx context.Context, run func(context.Context) error) error {
	return run(ctx)
}

// RunService runs in the foreground on non-Windows platforms.
func RunService(ctx context.Context, runner *Runner) error {
	return RunServiceFunc(ctx, runner.Run)
}

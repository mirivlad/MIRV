//go:build windows

package runner

import (
	"context"
	"errors"

	"golang.org/x/sys/windows/svc"

	"github.com/mirivlad/MIRV/agent/internal/paths"
	"github.com/mirivlad/MIRV/agent/internal/update"
)

// RunServiceFunc enters SCM hosting when invoked as a Windows service; a
// command-line invocation runs the supplied loop in the foreground.
func RunServiceFunc(ctx context.Context, run func(context.Context) error) error {
	isService, err := svc.IsWindowsService()
	if err != nil || !isService {
		return run(ctx)
	}
	return svc.Run(paths.WindowsService, serviceFuncHandler{parent: ctx, run: run})
}

// RunService enters SCM hosting when invoked as a Windows service; command-line
// use remains foreground to keep installer checks deterministic.
func RunService(ctx context.Context, runner *Runner) error {
	return RunServiceFunc(ctx, runner.Run)
}

type serviceFuncHandler struct {
	parent context.Context
	run    func(context.Context) error
}

func (handler serviceFuncHandler) Execute(_ []string, requests <-chan svc.ChangeRequest, statuses chan<- svc.Status) (bool, uint32) {
	statuses <- svc.Status{State: svc.StartPending}
	ctx, cancel := context.WithCancel(handler.parent)
	defer cancel()
	statuses <- svc.Status{State: svc.Running, Accepts: svc.AcceptStop | svc.AcceptShutdown}
	done := make(chan error, 1)
	go func() { done <- handler.run(ctx) }()
	for {
		select {
		case request := <-requests:
			if request.Cmd == svc.Stop || request.Cmd == svc.Shutdown {
				statuses <- svc.Status{State: svc.StopPending}
				cancel()
				<-done
				statuses <- svc.Status{State: svc.Stopped}
				return false, 0
			}
		case err := <-done:
			statuses <- svc.Status{State: svc.Stopped}
			if err == nil || errors.Is(err, context.Canceled) || errors.Is(err, update.ErrRestartRequired) {
				return false, 0
			}
			return false, 1
		}
	}
}

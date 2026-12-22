package runner

import (
	"context"
	"encoding/json"
	"errors"
	"time"

	"github.com/mirivlad/MIRV/agent/internal/atomicfile"
	"github.com/mirivlad/MIRV/agent/internal/journal"
	"github.com/mirivlad/MIRV/agent/internal/transport"
	"github.com/mirivlad/MIRV/agent/internal/update"
)

type pendingUpdateCoordinator interface {
	PendingResult() (update.PendingResult, bool, error)
	MarkResultDelivered(string, time.Time) error
}

// deliverPendingUpdate sends the single logical terminal result after an
// actual restart, retrying idempotently across lost responses, crashes and an
// expired command lease. Before the restart PendingResult returns nothing.
func (runner *Runner) deliverPendingUpdate(ctx context.Context) error {
	coordinator, ok := runner.updater.(pendingUpdateCoordinator)
	if !ok {
		return nil
	}
	pending, ok, err := coordinator.PendingResult()
	if err != nil || !ok {
		return err
	}
	record, have := runner.journal.Get(pending.CommandID)
	if !have {
		result, encodeErr := json.Marshal(pending.Result)
		if encodeErr != nil || len(result) == 0 || len(result) > runner.resultLimit() {
			return errors.New("encode update result")
		}
		record = journal.Record{
			CommandID: pending.CommandID,
			Kind:      "update",
			State:     "succeeded",
			Result:    result,
			UpdatedAt: runner.now().UTC().Format(time.RFC3339),
		}
		if err := runner.journal.Put(record); err != nil {
			if !atomicfile.Committed(err) {
				return err
			}
			runner.rememberError("journal_committed_warning")
		}
	}
	if err := runner.sendUpdateResult(ctx, pending.CommandID, pending.LeaseToken, record); err != nil {
		return err
	}
	if err := coordinator.MarkResultDelivered(pending.CommandID, runner.now().UTC()); err != nil {
		if !atomicfile.Committed(err) {
			return err
		}
		runner.rememberError("update_state_committed_warning")
	}
	runner.writeHealth("accepted", "")
	return nil
}

func (runner *Runner) sendUpdateResult(ctx context.Context, commandID, leaseToken string, record journal.Record) error {
	send := func() error {
		return runner.api.CommandResult(ctx, commandID, leaseToken, record.State, record.Result, record.ErrorCode, record.ErrorMessage)
	}
	err := send()
	if err == nil {
		return nil
	}
	if isAuthError(err) {
		return err
	}
	if errors.Is(err, transport.ErrCommandConflict) {
		// The server already stored a different terminal result; retries
		// cannot change it and must not loop forever.
		return nil
	}
	if !errors.Is(err, transport.ErrCommandUnavailable) {
		return err
	}
	// The active command lease may have expired while the host restarted.
	// Reuse the existing running status call to renew it, then retry the
	// exact same terminal result once.
	renewErr := runner.api.CommandStatus(ctx, commandID, leaseToken, "running", nil)
	if renewErr != nil {
		if isAuthError(renewErr) {
			return renewErr
		}
		if errors.Is(renewErr, transport.ErrCommandUnavailable) || errors.Is(renewErr, transport.ErrCommandConflict) {
			return nil
		}
		return renewErr
	}
	retryErr := send()
	if retryErr == nil {
		return nil
	}
	if isAuthError(retryErr) {
		return retryErr
	}
	if errors.Is(retryErr, transport.ErrCommandUnavailable) || errors.Is(retryErr, transport.ErrCommandConflict) {
		return nil
	}
	return retryErr
}

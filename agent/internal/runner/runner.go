// Package runner coordinates configuration polling, fixed command handling,
// minimal snapshot collection, redelivery of the single actual snapshot and
// secret-safe health state. It opens no listening socket.
package runner

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/mirivlad/MIRV/agent/internal/atomicfile"
	"github.com/mirivlad/MIRV/agent/internal/config"
	"github.com/mirivlad/MIRV/agent/internal/diagnostic"
	"github.com/mirivlad/MIRV/agent/internal/health"
	"github.com/mirivlad/MIRV/agent/internal/journal"
	"github.com/mirivlad/MIRV/agent/internal/lastcollection"
	"github.com/mirivlad/MIRV/agent/internal/protocol"
	agentSchedule "github.com/mirivlad/MIRV/agent/internal/schedule"
	"github.com/mirivlad/MIRV/agent/internal/snapshot"
	"github.com/mirivlad/MIRV/agent/internal/transport"
	"github.com/mirivlad/MIRV/agent/internal/update"
)

var (
	ErrDeliveryPending     = errors.New("delivery pending")
	ErrDeliveryUnconfirmed = errors.New("snapshot delivery not confirmed")
	ErrAuthentication      = errors.New("authentication failed")
	ErrDisabled            = errors.New("agent disabled")
)

// SnapshotStore is the single-actual-snapshot store boundary. It holds at
// most one snapshot: a new snapshot atomically replaces the current one.
// Delivered/MarkDelivered persist the confirmed acceptance of that exact
// snapshot so a restart does not upload an already-confirmed snapshot.
type SnapshotStore interface {
	Current() []byte
	Replace(raw []byte) error
	Delete() error
	Delivered() bool
	MarkDelivered(sampleID string) error
}

// API is the authenticated agent transport boundary.
type API interface {
	PullConfig(context.Context, int) (protocol.RemoteConfig, bool, error)
	UploadSnapshot(context.Context, []byte) (transport.SnapshotReceipt, transport.Outcome, error)
	AckCommand(context.Context, string, string, bool, string) error
	CommandStatus(context.Context, string, string, string, json.RawMessage) error
	CommandResult(context.Context, string, string, string, json.RawMessage, string, string) error
	SendDiagnostics(context.Context, protocol.DiagnosticReport) error
}

// HostCollector is the minimal collector boundary.
type HostCollector interface {
	CollectRaw(context.Context, string, string) ([]byte, error)
}

// Updater is the self-update scaffold boundary.
type Updater interface {
	Process(context.Context, protocol.Command) (update.Result, error)
}

// Dependencies are the explicit runtime boundaries.
type Dependencies struct {
	Snapshot   SnapshotStore
	API        API
	Collector  HostCollector
	Config     config.Config
	ConfigPath string
	Version    string
	Commit     string
	Artifact   string
	Now        func() time.Time
	Updater    Updater
}

// Runner owns one native agent instance.
type Runner struct {
	store              SnapshotStore
	api                API
	collector          HostCollector
	config             config.Config
	configPath         string
	version            string
	commit             string
	artifact           string
	now                func() time.Time
	updater            Updater
	journal            *journal.Journal
	health             health.Store
	limits             protocol.Limits
	startedAt          time.Time
	lastConfigPull     time.Time
	lastCollection     time.Time
	lastCollectionPath string
	saveLastCollection func(string, time.Time) error
	writeConfigFile    func(string, config.Config) error
	writeHealthStatus  func(health.Status) error
	deliveryPending    bool
	lastErrors         []protocol.DiagnosticError
	authPaused         bool
	// Per-cycle bookkeeping prevents a single scheduled command from
	// triggering a second collection or upload in the same cycle, and lets
	// mandatory Once report success only after a confirmed acceptance.
	collectedThisCycle         bool
	deliveryAttemptedThisCycle bool
	acceptedThisCycle          bool
}

// New validates dependencies, opens the command journal and clears stale
// health state.
func New(dependencies Dependencies) (*Runner, error) {
	if dependencies.Snapshot == nil || dependencies.API == nil || dependencies.Collector == nil {
		return nil, errors.New("runner dependencies are required")
	}
	if err := dependencies.Config.Validate(); err != nil {
		return nil, err
	}
	if dependencies.Now == nil {
		dependencies.Now = time.Now
	}
	commandJournal, err := journal.Open(journal.Path(dependencies.Config.QueuePath))
	if err != nil {
		return nil, err
	}
	startedAt := dependencies.Now().UTC()
	if reconciler, ok := dependencies.Updater.(interface{ Reconcile(time.Time) error }); ok {
		if err := reconciler.Reconcile(startedAt); err != nil {
			return nil, err
		}
	}
	lastCollectionPath := lastcollection.Path(dependencies.Config.QueuePath)
	lastCollection, err := lastcollection.Load(lastCollectionPath)
	if err != nil {
		return nil, err
	}
	healthStore := health.New(dependencies.Config.QueuePath)
	runner := &Runner{
		store:      dependencies.Snapshot,
		api:        dependencies.API,
		collector:  dependencies.Collector,
		config:     dependencies.Config,
		configPath: dependencies.ConfigPath,
		version:    dependencies.Version,
		commit:     dependencies.Commit,
		artifact:   dependencies.Artifact,
		now:        dependencies.Now,
		updater:    dependencies.Updater,
		journal:    commandJournal,
		health:     healthStore,
		limits: protocol.Limits{
			PollSeconds:   60,
			SnapshotBytes: protocol.MaxSnapshotBytes,
			ResultBytes:   65536,
		},
		startedAt:          startedAt,
		lastCollection:     lastCollection,
		lastCollectionPath: lastCollectionPath,
		saveLastCollection: lastcollection.Save,
		writeConfigFile:    config.WriteAtomic,
		writeHealthStatus:  healthStore.Write,
		lastErrors:         []protocol.DiagnosticError{},
	}
	runner.deliveryPending = runner.store.Current() != nil && !runner.store.Delivered()
	if err := runner.health.Clear(); err != nil {
		return nil, err
	}
	return runner, nil
}

// Cycle refreshes configuration if due, processes delivered commands, then
// collects or redelivers the current snapshot.
func (runner *Runner) Cycle(ctx context.Context) error {
	return runner.cycle(ctx, false)
}

// Once performs one cycle; forceCollection guarantees one collection when no
// current snapshot or inventory command already did work. When requireDelivery
// is true, success requires a snapshot accepted by the server in this cycle:
// a permanent rejection, a local limit rejection or a failed inventory
// command is an error even when the cycle itself completed cleanly.
func (runner *Runner) Once(ctx context.Context, requireDelivery bool) error {
	err := runner.cycle(ctx, true)
	if err != nil && !errors.Is(err, ErrDeliveryPending) {
		return err
	}
	if requireDelivery {
		if runner.hasPendingDelivery() {
			return ErrDeliveryPending
		}
		if !runner.acceptedThisCycle {
			return ErrDeliveryUnconfirmed
		}
	}
	return err
}

// hasPendingDelivery reports whether the current snapshot exists and has not
// been accepted by the server yet.
func (runner *Runner) hasPendingDelivery() bool {
	return runner.store.Current() != nil && runner.deliveryPending
}

func (runner *Runner) cycle(ctx context.Context, forceCollection bool) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	runner.collectedThisCycle = false
	runner.deliveryAttemptedThisCycle = false
	runner.acceptedThisCycle = false
	if err := runner.deliverPendingUpdate(ctx); err != nil {
		if isAuthError(err) {
			runner.authPaused = true
			runner.writeHealth("authentication_error", diagnostic.AuthenticationError)
			return fmt.Errorf("%w: %w", ErrAuthentication, err)
		}
		return err
	}
	var configErr error
	if runner.configDue() {
		runner.lastConfigPull = runner.now().UTC()
		if err := runner.refreshConfig(ctx); err != nil {
			if isAuthError(err) {
				runner.authPaused = true
				runner.writeHealth("authentication_error", diagnostic.AuthenticationError)
				return fmt.Errorf("%w: %w", ErrAuthentication, err)
			}
			errorCode := diagnostic.Classify(err)
			if atomicfile.Committed(err) {
				errorCode = "config_committed_warning"
			}
			runner.writeHealth("retrying", errorCode)
			// Keep the cached schedule active as a fallback while the server
			// is unreachable instead of dropping scheduled collection.
			configErr = err
		}
	}
	if !runner.config.Enabled {
		runner.writeHealth("disabled", "")
		return ErrDisabled
	}
	if runner.authPaused {
		return ErrAuthentication
	}
	// A pending delivery never blocks a due or forced collection. The new
	// actual snapshot replaces the pending one and becomes the delivery
	// target, so multi-day offline recovery sends only the latest snapshot.
	if !runner.collectedThisCycle && (forceCollection || runner.collectionDue()) {
		if err := runner.collectAndFlush(ctx); err != nil {
			return err
		}
		return configErr
	}
	if runner.hasPendingDelivery() && !runner.deliveryAttemptedThisCycle {
		if err := runner.deliverCurrent(ctx); err != nil {
			return err
		}
	}
	return configErr
}

// Run loops until context cancellation and never listens on a port.
func (runner *Runner) Run(ctx context.Context) error {
	for attempt := 0; ; attempt++ {
		err := runner.cycle(ctx, false)
		if ctx.Err() != nil {
			return ctx.Err()
		}
		delay := runner.pollDelay()
		if err != nil && !errors.Is(err, ErrDisabled) {
			delay = transport.RetryDelay(attempt)
		} else {
			attempt = 0
		}
		timer := time.NewTimer(delay)
		select {
		case <-ctx.Done():
			timer.Stop()
			return ctx.Err()
		case <-timer.C:
		}
	}
}

func (runner *Runner) refreshConfig(ctx context.Context) error {
	remote, changed, err := runner.api.PullConfig(ctx, runner.config.ConfigRevision)
	if err != nil {
		return err
	}
	if !changed {
		runner.authPaused = false
		runner.writeHealth("idle", "")
		return nil
	}
	updated, err := config.ApplyRemote(runner.config, remote)
	if err != nil {
		return fmt.Errorf("%w: %v", transport.ErrInvalidRemoteConfig, err)
	}
	var committedWarning error
	if runner.configPath != "" {
		writeConfig := runner.writeConfigFile
		if writeConfig == nil {
			writeConfig = config.WriteAtomic
		}
		if err := writeConfig(runner.configPath, updated); err != nil {
			if !atomicfile.Committed(err) {
				// Pre-commit failure: keep the previous in-memory config so
				// memory matches the unchanged file.
				return fmt.Errorf("persist remote config: %w", err)
			}
			// Post-commit sync failure: the new config is visible on disk,
			// so memory follows the commit point while the warning is
			// surfaced instead of being hidden.
			runner.config = updated
			committedWarning = fmt.Errorf("persist remote config (durability not confirmed): %w", err)
		} else {
			runner.config = updated
		}
	} else {
		runner.config = updated
	}
	if err := remote.Limits.Validate(); err == nil {
		runner.limits = remote.Limits
	}
	runner.authPaused = false
	for _, command := range remote.Commands {
		if err := runner.processCommand(ctx, command); err != nil {
			if isAuthError(err) {
				runner.authPaused = true
				return err
			}
			return err
		}
	}
	runner.writeHealth("configured", "")
	return committedWarning
}

func (runner *Runner) processCommand(ctx context.Context, command protocol.Command) error {
	if err := command.Validate(); err != nil {
		if ackErr := runner.api.AckCommand(ctx, command.CommandID, command.LeaseToken, false, "invalid_command"); ackErr != nil {
			if isAuthError(ackErr) {
				return ackErr
			}
			if errors.Is(ackErr, transport.ErrCommandUnavailable) || errors.Is(ackErr, transport.ErrCommandConflict) {
				return nil
			}
			return ackErr
		}
		runner.recordCanceled(command)
		return nil
	}
	if record, ok := runner.journal.Get(command.CommandID); ok {
		return runner.replayCommand(ctx, command, record)
	}
	if err := runner.api.AckCommand(ctx, command.CommandID, command.LeaseToken, true, ""); err != nil {
		if isAuthError(err) {
			return err
		}
		if errors.Is(err, transport.ErrCommandUnavailable) || errors.Is(err, transport.ErrCommandConflict) {
			runner.recordCanceled(command)
			return nil
		}
		return err
	}
	if err := runner.api.CommandStatus(ctx, command.CommandID, command.LeaseToken, "running", nil); err != nil {
		if isAuthError(err) {
			return err
		}
		if errors.Is(err, transport.ErrCommandUnavailable) || errors.Is(err, transport.ErrCommandConflict) {
			runner.recordCanceled(command)
			return nil
		}
		return err
	}
	state, result, errorCode, errorMessage, pending := runner.executeCommand(ctx, command)
	if errorCode == "authentication_failed" {
		return transport.ErrAuthentication
	}
	if pending {
		return nil
	}
	return runner.finishCommand(ctx, command, state, result, errorCode, errorMessage)
}

func (runner *Runner) executeCommand(ctx context.Context, command protocol.Command) (string, json.RawMessage, string, string, bool) {
	switch command.Kind {
	case "inventory":
		runner.collectedThisCycle = true
		raw, err := runner.collector.CollectRaw(ctx, "agent", runner.config.AgentID)
		if err != nil {
			return "failed", nil, "collection_failed", safeError(err), false
		}
		if len(raw) > runner.snapshotLimit() {
			return "failed", nil, "collection_failed", "snapshot exceeds negotiated size limit", false
		}
		metadata, err := protocol.ParseSnapshotMetadata(raw)
		if err != nil || metadata.Source != "agent" {
			return "failed", nil, "collection_failed", "invalid snapshot metadata", false
		}
		if err := runner.store.Replace(raw); err != nil {
			if !snapshot.Committed(err) {
				return "failed", nil, "collection_failed", safeError(err), false
			}
			runner.rememberError("snapshot_store_warning")
		}
		// The new current snapshot is undelivered until the upload is
		// accepted, even if persisting lastCollection below fails. Do not
		// auto-deliver in this cycle after a persistence failure; the next
		// cycle retries collection/delivery.
		runner.deliveryPending = true
		runner.deliveryAttemptedThisCycle = true
		if err := runner.markCollection(); err != nil {
			if !lastcollection.Committed(err) {
				return "failed", nil, "last_collection_failed", safeError(err), false
			}
			runner.rememberError("last_collection_warning")
		}
		receipt, outcome, err := runner.api.UploadSnapshot(ctx, raw)
		switch {
		case outcome == transport.Accepted && err == nil:
			if markErr := runner.store.MarkDelivered(metadata.SampleID); markErr != nil {
				if !snapshot.Committed(markErr) {
					return "failed", nil, "delivery_pending", safeError(markErr), false
				}
				runner.rememberError("delivery_state_warning")
			}
			runner.deliveryPending = false
			runner.acceptedThisCycle = true
			result, _ := json.Marshal(map[string]string{"sample_id": metadata.SampleID, "snapshot_status": receipt.Status})
			return "succeeded", result, "", "", false
		case outcome == transport.Accepted && err != nil:
			return "failed", nil, "delivery_pending", safeError(err), false
		case outcome == transport.Authentication:
			runner.authPaused = true
			return "failed", nil, "authentication_failed", "authentication failed", false
		case outcome == transport.Permanent:
			// The server rejected the snapshot: drop it from the store and
			// retain pending state if removal fails so disk and memory stay
			// consistent.
			if err := runner.store.Delete(); err != nil {
				if !snapshot.Committed(err) {
					return "failed", nil, "snapshot_store_failed", safeError(err), false
				}
				runner.rememberError("snapshot_store_warning")
			}
			runner.deliveryPending = false
			return "failed", nil, "snapshot_rejected", "snapshot rejected", false
		default:
			// Delivery stays pending: the snapshot remains the current
			// one and is redelivered on later cycles.
			return "failed", nil, "delivery_pending", "snapshot delivery pending", false
		}
	case "config":
		result, _ := json.Marshal(map[string]int{"config_revision": runner.config.ConfigRevision})
		return "succeeded", result, "", "", false
	case "diagnostics":
		report := runner.diagnosticsReport(true)
		if err := report.Validate(); err != nil {
			return "failed", nil, "diagnostics_failed", "invalid diagnostics report", false
		}
		if err := runner.api.SendDiagnostics(ctx, report); err != nil {
			if isAuthError(err) {
				runner.authPaused = true
				return "failed", nil, "authentication_failed", "authentication failed", false
			}
			return "failed", nil, "diagnostics_failed", safeError(err), false
		}
		result, _ := json.Marshal(report)
		return "succeeded", result, "", "", false
	case "update":
		if runner.updater == nil {
			return "failed", nil, "update_unavailable", "update scaffold unavailable", false
		}
		updateResult, err := runner.updater.Process(ctx, command)
		if updateResult.IsPending() {
			if err != nil {
				if atomicfile.Committed(err) {
					runner.rememberError("update_state_committed_warning")
				} else {
					return "failed", nil, "update_failed", safeError(err), false
				}
			}
			// The applied update stays pending until an actual restart and
			// startup reconciliation. Do not journal or send a terminal result.
			return "", nil, "", "", true
		}
		if err != nil {
			if errors.Is(err, protocol.ErrInvalidCommand) {
				return "failed", nil, "invalid_update", "invalid update command", false
			}
			if atomicfile.Committed(err) {
				runner.rememberError("update_state_committed_warning")
			}
			return "failed", nil, "update_failed", safeError(err), false
		}
		if updateResult.IsPending() {
			return "", nil, "", "", true
		}
		result, err := json.Marshal(updateResult)
		if err != nil || len(result) > runner.resultLimit() {
			return "failed", nil, "update_failed", "encode update result", false
		}
		return "succeeded", result, "", "", false
	default:
		return "failed", nil, "unsupported_command", "unsupported command", false
	}
}

func (runner *Runner) finishCommand(ctx context.Context, command protocol.Command, state string, result json.RawMessage, errorCode, errorMessage string) error {
	if errorCode != "" && !validErrorCode(errorCode) {
		errorCode = "command_failed"
	}
	errorMessage = truncateRunes(protocol.RedactSecretMaterial(errorMessage), 512)
	if len(result) > runner.resultLimit() {
		state, result, errorCode, errorMessage = "failed", nil, "result_too_large", "command result too large"
	}
	record := journal.Record{
		CommandID:    command.CommandID,
		Kind:         command.Kind,
		State:        state,
		Result:       result,
		ErrorCode:    errorCode,
		ErrorMessage: errorMessage,
		UpdatedAt:    runner.now().UTC().Format(time.RFC3339),
	}
	journalWarning := false
	if err := runner.journal.Put(record); err != nil {
		if !atomicfile.Committed(err) {
			return err
		}
		journalWarning = true
		runner.rememberError("journal_committed_warning")
	}
	if err := runner.api.CommandResult(ctx, command.CommandID, command.LeaseToken, state, result, errorCode, errorMessage); err != nil {
		if isAuthError(err) {
			runner.authPaused = true
			return err
		}
		if errors.Is(err, transport.ErrCommandUnavailable) || errors.Is(err, transport.ErrCommandConflict) {
			return nil
		}
		return err
	}
	if journalWarning {
		runner.writeHealth("command_result_recorded", "journal_committed_warning")
	} else if state == "succeeded" {
		runner.writeHealth("accepted", "")
	} else {
		runner.writeHealth("command_failed", errorCode)
	}
	return nil
}

func (runner *Runner) replayCommand(ctx context.Context, command protocol.Command, record journal.Record) error {
	if record.State == "canceled" {
		return nil
	}
	if err := runner.api.AckCommand(ctx, command.CommandID, command.LeaseToken, true, "duplicate"); err != nil {
		if isAuthError(err) {
			return err
		}
		if errors.Is(err, transport.ErrCommandUnavailable) || errors.Is(err, transport.ErrCommandConflict) {
			return nil
		}
		return err
	}
	if err := runner.api.CommandResult(ctx, command.CommandID, command.LeaseToken, record.State, record.Result, record.ErrorCode, record.ErrorMessage); err != nil {
		if isAuthError(err) {
			return err
		}
		if errors.Is(err, transport.ErrCommandUnavailable) || errors.Is(err, transport.ErrCommandConflict) {
			return nil
		}
		return err
	}
	return nil
}

func (runner *Runner) recordCanceled(command protocol.Command) {
	if err := runner.journal.Put(journal.Record{
		CommandID: command.CommandID,
		Kind:      command.Kind,
		State:     "canceled",
		UpdatedAt: runner.now().UTC().Format(time.RFC3339),
	}); err != nil {
		if atomicfile.Committed(err) {
			runner.rememberError("journal_committed_warning")
		} else {
			runner.rememberError("journal_write_failed")
		}
	}
}

func (runner *Runner) collectAndFlush(ctx context.Context) error {
	runner.collectedThisCycle = true
	raw, err := runner.collector.CollectRaw(ctx, "agent", runner.config.AgentID)
	if err != nil {
		runner.writeHealth("collection_error", "collection_failed")
		return err
	}
	if len(raw) > runner.snapshotLimit() {
		runner.writeHealth("collection_error", "collection_failed")
		return errors.New("snapshot exceeds negotiated size limit")
	}
	if metadata, err := protocol.ParseSnapshotMetadata(raw); err != nil || metadata.Source != "agent" {
		runner.writeHealth("collection_error", "collection_failed")
		return errors.New("invalid snapshot metadata")
	}
	if err := runner.store.Replace(raw); err != nil {
		if !snapshot.Committed(err) {
			runner.writeHealth("snapshot_store_error", "snapshot_store_failed")
			return err
		}
		runner.rememberError("snapshot_store_warning")
	}
	// The new current snapshot is undelivered until the server accepts it.
	// Keep pending true even if persisting lastCollection below fails.
	runner.deliveryPending = true
	if err := runner.markCollection(); err != nil {
		if !lastcollection.Committed(err) {
			runner.writeHealth("last_collection_error", "last_collection_failed")
			return err
		}
		runner.rememberError("last_collection_warning")
	}
	return runner.deliverCurrent(ctx)
}

// deliverCurrent uploads the current snapshot until the server accepts it.
// A transient failure keeps the snapshot in the store and reports a pending
// delivery so the next cycle redelivers the same actual snapshot.
func (runner *Runner) deliverCurrent(ctx context.Context) error {
	raw := runner.store.Current()
	if raw == nil {
		runner.deliveryPending = false
		return nil
	}
	runner.deliveryPending = true
	runner.deliveryAttemptedThisCycle = true
	if len(raw) > runner.snapshotLimit() {
		// A previously stored snapshot may exceed a newly negotiated lower
		// limit. It is rejected locally exactly like a permanent server
		// rejection and never uploaded.
		if err := runner.store.Delete(); err != nil {
			if !snapshot.Committed(err) {
				runner.writeHealth("snapshot_store_error", "snapshot_store_failed")
				return err
			}
			runner.rememberError("snapshot_store_warning")
		}
		runner.deliveryPending = false
		runner.writeHealth("rejected", "snapshot_rejected")
		return nil
	}
	_, outcome, err := runner.api.UploadSnapshot(ctx, raw)
	switch {
	case outcome == transport.Accepted && err == nil:
		if markErr := runner.store.MarkDelivered(""); markErr != nil {
			if !snapshot.Committed(markErr) {
				runner.writeHealth("delivery_state_error", "delivery_state_failed")
				return markErr
			}
			runner.rememberError("delivery_state_warning")
		}
		runner.deliveryPending = false
		runner.acceptedThisCycle = true
		runner.writeHealth("accepted", "")
		return nil
	case outcome == transport.Accepted && err != nil:
		runner.writeHealth("retrying", diagnostic.Classify(err))
		return fmt.Errorf("%w: %w", ErrDeliveryPending, err)
	case outcome == transport.Permanent:
		// The server rejected the snapshot: drop it from the local store.
		// If removal fails, pending stays true so memory/disk/pending stay
		// consistent and the rejection is retried on a later cycle.
		if err := runner.store.Delete(); err != nil {
			if !snapshot.Committed(err) {
				runner.writeHealth("snapshot_store_error", "snapshot_store_failed")
				return err
			}
			runner.rememberError("snapshot_store_warning")
		}
		runner.deliveryPending = false
		runner.writeHealth("rejected", "snapshot_rejected")
		return nil
	case outcome == transport.Authentication:
		runner.authPaused = true
		runner.writeHealth("authentication_error", diagnostic.AuthenticationError)
		if err == nil {
			err = transport.ErrAuthentication
		}
		return fmt.Errorf("%w: %w", ErrAuthentication, err)
	default:
		runner.writeHealth("retrying", diagnostic.Classify(err))
		if err == nil {
			err = errors.New("snapshot delivery pending")
		}
		return fmt.Errorf("%w: %w", ErrDeliveryPending, err)
	}
}

// markCollection persists the last collection time before updating memory so
// a failed save cannot leave a falsely advanced in-memory collection time.
// A post-commit warning means the new time is already on disk, so memory is
// updated as well and the warning is returned to the caller.
func (runner *Runner) markCollection() error {
	now := runner.now().UTC()
	save := runner.saveLastCollection
	if save == nil {
		save = lastcollection.Save
	}
	err := save(runner.lastCollectionPath, now)
	if err != nil && !lastcollection.Committed(err) {
		return err
	}
	runner.lastCollection = now
	return err
}

// snapshotLimit returns the effective negotiated snapshot byte limit, bounded
// by the protocol envelope maximum.
func (runner *Runner) snapshotLimit() int {
	limit := runner.limits.SnapshotBytes
	if limit <= 0 || limit > protocol.MaxSnapshotBytes {
		limit = protocol.MaxSnapshotBytes
	}
	return limit
}

// resultLimit returns the effective negotiated command result byte limit,
// bounded by the unchanged command journal maximum.
func (runner *Runner) resultLimit() int {
	limit := runner.limits.ResultBytes
	if limit <= 0 || limit > 65536 {
		limit = 65536
	}
	return limit
}

// storeSize returns the number of snapshots retained in the local store.
// Only one actual snapshot can be stored; a redelivery target counts as
// one when present.
func (runner *Runner) storeSize() int {
	if runner.store.Current() != nil {
		return 1
	}
	return 0
}

func (runner *Runner) diagnosticsReport(serverReachable bool) protocol.DiagnosticReport {
	errorsCopy := append([]protocol.DiagnosticError(nil), runner.lastErrors...)
	if errorsCopy == nil {
		errorsCopy = []protocol.DiagnosticError{}
	}
	return protocol.DiagnosticReport{
		AgentVersion:    runner.version,
		ConfigHash:      runner.configHash(),
		ServerReachable: serverReachable,
		QueueSize:       runner.storeSize(),
		LastErrors:      errorsCopy,
	}
}

func (runner *Runner) configHash() string {
	payload := struct {
		ServerURL      string             `json:"server_url"`
		AgentID        string             `json:"agent_id"`
		OrgID          string             `json:"org_id"`
		ConfigRevision int                `json:"config_revision"`
		Schedule       *protocol.Schedule `json:"schedule"`
		Enabled        bool               `json:"enabled"`
	}{
		ServerURL:      runner.config.ServerURL,
		AgentID:        runner.config.AgentID,
		OrgID:          runner.config.OrgID,
		ConfigRevision: runner.config.ConfigRevision,
		Schedule:       runner.config.Schedule,
		Enabled:        runner.config.Enabled,
	}
	encoded, _ := json.Marshal(payload)
	digest := sha256.Sum256(encoded)
	return hex.EncodeToString(digest[:])
}

func (runner *Runner) writeHealth(state, errorCode string) {
	status := health.Status{
		AgentVersion:  runner.version,
		State:         state,
		QueueCount:    runner.storeSize(),
		LastErrorCode: errorCode,
		UpdatedAt:     runner.now().UTC(),
	}
	writeHealth := runner.writeHealthStatus
	if writeHealth == nil {
		writeHealth = runner.health.Write
	}
	if err := writeHealth(status); err != nil {
		if atomicfile.Committed(err) {
			// The health file already reflects status, but directory sync
			// failed; surface a safe warning without claiming durability.
			runner.rememberError("health_committed_warning")
		} else {
			runner.rememberError("health_write_failed")
		}
	}
	if errorCode != "" {
		runner.rememberError(errorCode)
	}
}

func (runner *Runner) rememberError(code string) {
	if !validErrorCode(code) {
		code = "runtime_error"
	}
	message := code
	if len(message) > 512 {
		message = message[:512]
	}
	runner.lastErrors = append(runner.lastErrors, protocol.DiagnosticError{
		At:              runner.now().UTC().Format(time.RFC3339),
		Code:            code,
		MessageRedacted: message,
	})
	if len(runner.lastErrors) > 20 {
		runner.lastErrors = runner.lastErrors[len(runner.lastErrors)-20:]
	}
}

func (runner *Runner) configDue() bool {
	if runner.lastConfigPull.IsZero() {
		return true
	}
	seconds := runner.limits.PollSeconds
	if seconds < 1 {
		seconds = 60
	}
	return runner.now().UTC().Sub(runner.lastConfigPull) >= time.Duration(seconds)*time.Second
}

func (runner *Runner) scheduleSpec() (agentSchedule.Spec, bool) {
	schedule := runner.config.Schedule
	if schedule == nil {
		return agentSchedule.Spec{}, false
	}
	spec := agentSchedule.Spec{
		ID:            schedule.ID,
		ScopeType:     schedule.ScopeType,
		AgentID:       runner.config.AgentID,
		Kind:          schedule.Kind,
		Timezone:      schedule.Timezone,
		JitterSeconds: schedule.JitterSeconds,
		Enabled:       schedule.Enabled,
	}
	if schedule.ScopeID != nil {
		spec.ScopeID = *schedule.ScopeID
	}
	if schedule.IntervalSeconds != nil {
		spec.IntervalSeconds = *schedule.IntervalSeconds
	}
	if schedule.TimeOfDay != nil {
		spec.TimeOfDay = *schedule.TimeOfDay
	}
	if schedule.Cron != nil {
		spec.Cron = *schedule.Cron
	}
	return spec, true
}

func (runner *Runner) collectionDue() bool {
	now := runner.now().UTC()
	spec, hasSchedule := runner.scheduleSpec()
	if !hasSchedule {
		if runner.lastCollection.IsZero() {
			return true
		}
		return now.Sub(runner.lastCollection) >= 24*time.Hour
	}
	if !spec.Enabled {
		return false
	}
	if runner.lastCollection.IsZero() {
		return true
	}
	due, err := spec.Due(now, runner.lastCollection)
	return err == nil && due
}

func (runner *Runner) pollDelay() time.Duration {
	seconds := runner.limits.PollSeconds
	if seconds < 1 {
		seconds = 60
	}
	// Deterministic 0-15% jitter from the current clock avoids synchronized
	// polling without adding mutable random state.
	jitterPercent := runner.now().UTC().UnixNano() % 16
	delay := time.Duration(seconds) * time.Second
	return delay + delay*time.Duration(jitterPercent)/100
}

func isAuthError(err error) bool {
	return errors.Is(err, transport.ErrAuthentication) || errors.Is(err, transport.ErrForbidden) ||
		errors.Is(err, ErrAuthentication)
}

func safeError(err error) string {
	if err == nil {
		return ""
	}
	return truncateRunes(protocol.RedactSecretMaterial(diagnostic.SafeMessage(err)), 512)
}

func truncateRunes(value string, maximum int) string {
	if utf8.RuneCountInString(value) <= maximum {
		return value
	}
	runes := []rune(value)
	return string(runes[:maximum])
}

func validErrorCode(code string) bool {
	if code == "" || len(code) > 64 {
		return false
	}
	for _, character := range code {
		if !(character >= 'a' && character <= 'z' || character >= '0' && character <= '9' ||
			character == '_' || character == '.' || character == '-') {
			return false
		}
	}
	return !strings.HasPrefix(code, "-")
}

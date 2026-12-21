// Package runner coordinates configuration polling, fixed command handling,
// minimal snapshot collection, durable queue delivery and secret-safe health
// state. It opens no listening socket.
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

	"github.com/mirivlad/MIRV/agent/internal/config"
	"github.com/mirivlad/MIRV/agent/internal/diagnostic"
	"github.com/mirivlad/MIRV/agent/internal/health"
	"github.com/mirivlad/MIRV/agent/internal/journal"
	"github.com/mirivlad/MIRV/agent/internal/protocol"
	agentSchedule "github.com/mirivlad/MIRV/agent/internal/schedule"
	"github.com/mirivlad/MIRV/agent/internal/transport"
	"github.com/mirivlad/MIRV/agent/internal/update"
)

var (
	ErrDeliveryPending = errors.New("delivery pending")
	ErrAuthentication  = errors.New("authentication failed")
	ErrDisabled        = errors.New("agent disabled")
)

// Queue is the durable bounded queue boundary.
type Queue interface {
	Enqueue([]byte) error
	Peek() []byte
	Accept() error
	Reject(string) error
	Len() int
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
	Queue      Queue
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
	queue          Queue
	api            API
	collector      HostCollector
	config         config.Config
	configPath     string
	version        string
	commit         string
	artifact       string
	now            func() time.Time
	updater        Updater
	journal        *journal.Journal
	health         health.Store
	limits         protocol.Limits
	startedAt      time.Time
	lastConfigPull time.Time
	lastCollection time.Time
	lastErrors     []protocol.DiagnosticError
	authPaused     bool
}

// New validates dependencies, opens the command journal and clears stale
// health state.
func New(dependencies Dependencies) (*Runner, error) {
	if dependencies.Queue == nil || dependencies.API == nil || dependencies.Collector == nil {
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
	runner := &Runner{
		queue:      dependencies.Queue,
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
		health:     health.New(dependencies.Config.QueuePath),
		limits: protocol.Limits{
			PollSeconds:   60,
			SnapshotBytes: protocol.MaxSnapshotBytes,
			QueueBytes:    64 << 20,
			ResultBytes:   65536,
		},
		startedAt:  startedAt,
		lastErrors: []protocol.DiagnosticError{},
	}
	if err := runner.health.Clear(); err != nil {
		return nil, err
	}
	return runner, nil
}

// Cycle refreshes configuration if due, processes delivered commands, then
// collects or delivers one queued snapshot.
func (runner *Runner) Cycle(ctx context.Context) error {
	return runner.cycle(ctx, false)
}

// Once performs one cycle; forceCollection guarantees one collection when no
// queued snapshot or inventory command already did work.
func (runner *Runner) Once(ctx context.Context, requireDelivery bool) error {
	err := runner.cycle(ctx, true)
	if err != nil && !errors.Is(err, ErrDeliveryPending) {
		return err
	}
	if requireDelivery && runner.queue.Len() > 0 {
		return ErrDeliveryPending
	}
	return err
}

func (runner *Runner) cycle(ctx context.Context, forceCollection bool) error {
	if err := ctx.Err(); err != nil {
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
			runner.writeHealth("retrying", diagnostic.Classify(err))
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
	if runner.queue.Len() > 0 {
		if err := runner.flushOne(ctx); err != nil {
			return err
		}
		return configErr
	}
	if forceCollection || runner.collectionDue() {
		if err := runner.collectAndFlush(ctx); err != nil {
			return err
		}
		return configErr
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
	runner.config = updated
	if runner.configPath != "" {
		if err := config.WriteAtomic(runner.configPath, runner.config); err != nil {
			return fmt.Errorf("persist remote config: %w", err)
		}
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
	return nil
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
	state, result, errorCode, errorMessage := runner.executeCommand(ctx, command)
	if errorCode == "authentication_failed" {
		return transport.ErrAuthentication
	}
	return runner.finishCommand(ctx, command, state, result, errorCode, errorMessage)
}

func (runner *Runner) executeCommand(ctx context.Context, command protocol.Command) (string, json.RawMessage, string, string) {
	switch command.Kind {
	case "inventory":
		raw, err := runner.collector.CollectRaw(ctx, "agent", runner.config.AgentID)
		if err != nil {
			return "failed", nil, "collection_failed", safeError(err)
		}
		metadata, err := protocol.ParseSnapshotMetadata(raw)
		if err != nil {
			return "failed", nil, "collection_failed", safeError(err)
		}
		receipt, outcome, err := runner.api.UploadSnapshot(ctx, raw)
		switch outcome {
		case transport.Accepted:
			if err != nil {
				return "failed", nil, "snapshot_failed", safeError(err)
			}
			runner.lastCollection = runner.now().UTC()
			result, _ := json.Marshal(map[string]string{"sample_id": metadata.SampleID, "snapshot_status": receipt.Status})
			return "succeeded", result, "", ""
		case transport.Authentication:
			runner.authPaused = true
			return "failed", nil, "authentication_failed", "authentication failed"
		case transport.Permanent:
			return "failed", nil, "snapshot_rejected", "snapshot rejected"
		default:
			if queueErr := runner.queue.Enqueue(raw); queueErr != nil {
				return "failed", nil, "queue_failed", safeError(queueErr)
			}
			runner.lastCollection = runner.now().UTC()
			return "failed", nil, "delivery_pending", "snapshot queued for delivery"
		}
	case "config":
		result, _ := json.Marshal(map[string]int{"config_revision": runner.config.ConfigRevision})
		return "succeeded", result, "", ""
	case "diagnostics":
		report := runner.diagnosticsReport(true)
		if err := report.Validate(); err != nil {
			return "failed", nil, "diagnostics_failed", "invalid diagnostics report"
		}
		if err := runner.api.SendDiagnostics(ctx, report); err != nil {
			if isAuthError(err) {
				runner.authPaused = true
				return "failed", nil, "authentication_failed", "authentication failed"
			}
			return "failed", nil, "diagnostics_failed", safeError(err)
		}
		result, _ := json.Marshal(report)
		return "succeeded", result, "", ""
	case "update":
		if runner.updater == nil {
			return "failed", nil, "update_unavailable", "update scaffold unavailable"
		}
		updateResult, err := runner.updater.Process(ctx, command)
		if err != nil {
			if errors.Is(err, protocol.ErrInvalidCommand) {
				return "failed", nil, "invalid_update", "invalid update command"
			}
			return "failed", nil, "update_failed", safeError(err)
		}
		result, err := json.Marshal(updateResult)
		if err != nil || len(result) > 65536 {
			return "failed", nil, "update_failed", "encode update result"
		}
		return "succeeded", result, "", ""
	default:
		return "failed", nil, "unsupported_command", "unsupported command"
	}
}

func (runner *Runner) finishCommand(ctx context.Context, command protocol.Command, state string, result json.RawMessage, errorCode, errorMessage string) error {
	if errorCode != "" && !validErrorCode(errorCode) {
		errorCode = "command_failed"
	}
	errorMessage = truncateRunes(protocol.RedactSecretMaterial(errorMessage), 512)
	if len(result) > 65536 {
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
	if err := runner.journal.Put(record); err != nil {
		return err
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
	if state == "succeeded" {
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
	_ = runner.journal.Put(journal.Record{
		CommandID: command.CommandID,
		Kind:      command.Kind,
		State:     "canceled",
		UpdatedAt: runner.now().UTC().Format(time.RFC3339),
	})
}

func (runner *Runner) collectAndFlush(ctx context.Context) error {
	raw, err := runner.collector.CollectRaw(ctx, "agent", runner.config.AgentID)
	if err != nil {
		runner.writeHealth("collection_error", "collection_failed")
		return err
	}
	if err := runner.queue.Enqueue(raw); err != nil {
		runner.writeHealth("queue_error", "queue_failed")
		return err
	}
	runner.lastCollection = runner.now().UTC()
	runner.writeHealth("queued", "")
	return runner.flushOne(ctx)
}

func (runner *Runner) flushOne(ctx context.Context) error {
	raw := runner.queue.Peek()
	if raw == nil {
		return nil
	}
	_, outcome, err := runner.api.UploadSnapshot(ctx, raw)
	switch outcome {
	case transport.Accepted:
		if err != nil {
			runner.writeHealth("retrying", diagnostic.Classify(err))
			return fmt.Errorf("%w: %w", ErrDeliveryPending, err)
		}
		if err := runner.queue.Accept(); err != nil {
			return err
		}
		runner.writeHealth("accepted", "")
		return nil
	case transport.Permanent:
		if err := runner.queue.Reject("http_permanent"); err != nil {
			return err
		}
		runner.writeHealth("rejected", "snapshot_rejected")
		return nil
	case transport.Authentication:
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

func (runner *Runner) diagnosticsReport(serverReachable bool) protocol.DiagnosticReport {
	errorsCopy := append([]protocol.DiagnosticError(nil), runner.lastErrors...)
	if errorsCopy == nil {
		errorsCopy = []protocol.DiagnosticError{}
	}
	return protocol.DiagnosticReport{
		AgentVersion:    runner.version,
		ConfigHash:      runner.configHash(),
		ServerReachable: serverReachable,
		QueueSize:       runner.queue.Len(),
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
		QueueCount:    runner.queue.Len(),
		LastErrorCode: errorCode,
		UpdatedAt:     runner.now().UTC(),
	}
	_ = runner.health.Write(status)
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

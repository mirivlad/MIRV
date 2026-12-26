package collector

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"sync"
	"time"

	"github.com/mirivlad/MIRV/agent/internal/protocol"
)

const (
	workerModeCommand = "collect-worker"
	workerReadyMarker = "MIRV_COLLECT_WORKER_READY"
	maxWorkerStderr   = 64 << 10
	workerExitSuccess = 0
	workerExitRuntime = 1
	workerExitInvalid = 2
)

var (
	// ErrCollectorDegraded reports that a previous collection worker could not
	// be reaped and another one must not be started yet.
	ErrCollectorDegraded = errors.New("collector worker degraded")
	errWorkerProtocol    = errors.New("invalid collector worker protocol")
	errSnapshotOutput    = errors.New("snapshot output exceeds bound")
)

var (
	workerReapGrace     = processWaitDelay
	workerReaperMinWait = 20 * time.Millisecond
	workerReaperMaxWait = 500 * time.Millisecond
)

type workerCleanup struct {
	process *managedProcess
	reaped  <-chan struct{}
	stop    chan struct{}
	stopped sync.Once
}

func newWorkerCleanup(process *managedProcess, reaped <-chan struct{}) *workerCleanup {
	return &workerCleanup{process: process, reaped: reaped, stop: make(chan struct{})}
}

func (cleanup *workerCleanup) closeStop() {
	if cleanup == nil {
		return
	}
	cleanup.stopped.Do(func() { close(cleanup.stop) })
}

// workerRuntime keeps at most one outstanding collection worker and one
// bounded reaper. A reservation is released only after the entire process
// group/job is confirmed empty and the leader has been reaped.
type workerRuntime struct {
	mu          sync.Mutex
	outstanding bool
	cleanup     *workerCleanup
}

func (state *workerRuntime) reserve() bool {
	if state == nil {
		return true
	}
	state.mu.Lock()
	defer state.mu.Unlock()
	if state.outstanding {
		return false
	}
	state.outstanding = true
	return true
}

func (state *workerRuntime) release() {
	if state == nil {
		return
	}
	state.mu.Lock()
	cleanup := state.cleanup
	state.cleanup = nil
	state.outstanding = false
	state.mu.Unlock()
	if cleanup != nil {
		cleanup.closeStop()
	}
}

func (state *workerRuntime) registerReaper(cleanup *workerCleanup) bool {
	if state == nil || cleanup == nil {
		return false
	}
	state.mu.Lock()
	defer state.mu.Unlock()
	if state.cleanup == cleanup {
		return false
	}
	if state.cleanup != nil {
		// An earlier cleanup still owns the reservation; never start a second
		// reaper or release it from this attempt.
		return false
	}
	state.cleanup = cleanup
	return true
}

func (state *workerRuntime) finishCleanup(cleanup *workerCleanup) {
	if state == nil || cleanup == nil {
		return
	}
	state.mu.Lock()
	if state.cleanup != nil && state.cleanup != cleanup {
		state.mu.Unlock()
		return
	}
	state.cleanup = nil
	state.outstanding = false
	state.mu.Unlock()
	cleanup.closeStop()
}

func (state *workerRuntime) startReaper(cleanup *workerCleanup) {
	if !state.registerReaper(cleanup) {
		return
	}
	go func() {
		delay := workerReaperMinWait
		timer := time.NewTimer(0)
		defer timer.Stop()
		for {
			select {
			case <-cleanup.stop:
				return
			case <-timer.C:
			}
			reaped := false
			select {
			case <-cleanup.reaped:
				reaped = true
			default:
			}
			done, _ := cleanup.process.cleanupStep()
			if reaped && done {
				state.finishCleanup(cleanup)
				return
			}
			if delay < workerReaperMaxWait {
				delay *= 2
				if delay > workerReaperMaxWait {
					delay = workerReaperMaxWait
				}
			}
			timer.Reset(delay)
		}
	}()
}

func (collector Collector) collectViaWorker(ctx context.Context, source, agentID string) (protocol.Snapshot, error) {
	timeout := collector.Timeout
	if timeout <= 0 {
		timeout = defaultCollectTimeout
	}
	state := collector.worker
	if state == nil {
		state = &workerRuntime{}
	}
	if !state.reserve() {
		return protocol.Snapshot{}, fmt.Errorf("%w: previous collection worker has not exited", ErrCollectorDegraded)
	}
	released := false
	releaseImmediate := func() {
		if !released {
			released = true
			state.release()
		}
	}
	collectCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	if err := ctx.Err(); err != nil {
		releaseImmediate()
		return protocol.Snapshot{}, err
	}
	executable := collector.workerPath
	if executable == "" {
		var err error
		executable, err = os.Executable()
		if err != nil {
			releaseImmediate()
			return protocol.Snapshot{}, err
		}
	}
	arguments := []string{
		workerModeCommand,
		"--source", source,
		"--agent-id", agentID,
		"--version", collector.Version,
		"--collector-version", collector.CollectorVersion,
		"--startup-gate",
	}
	command := exec.CommandContext(collectCtx, executable, arguments...)
	if collector.workerEnv != nil {
		command.Env = collector.workerEnv
	} else {
		command.Env = workerEnvironment()
	}
	stdout := newWorkerStdoutWriter(protocol.MaxSnapshotBytes, cancel)
	stderr := &boundedBuffer{limit: maxWorkerStderr}
	command.Stdout = stdout
	command.Stderr = stderr
	stdin, err := command.StdinPipe()
	if err != nil {
		releaseImmediate()
		return protocol.Snapshot{}, err
	}
	defer stdin.Close()
	process, err := prepareManagedProcess(command, false)
	if err != nil {
		releaseImmediate()
		return protocol.Snapshot{}, err
	}
	command.WaitDelay = processWaitDelay
	if err := process.start(); err != nil {
		releaseImmediate()
		return protocol.Snapshot{}, err
	}
	done := make(chan error, 1)
	reaped := make(chan struct{})
	go func() {
		waitErr := process.wait()
		done <- waitErr
		close(reaped)
	}()
	cleanup := newWorkerCleanup(process, reaped)
	holdForReaper := func() {
		released = true
		state.startReaper(cleanup)
	}
	finish := func(waitErr error, ready bool) (protocol.Snapshot, error) {
		if errors.Is(waitErr, errProcessContainmentPending) {
			holdForReaper()
			return protocol.Snapshot{}, fmt.Errorf("%w: %v", ErrCollectorDegraded, waitErr)
		}
		if !released {
			released = true
			state.finishCleanup(cleanup)
		}
		if stdout.overflowed() {
			return protocol.Snapshot{}, errSnapshotOutput
		}
		if protocolErr := stdout.protocolError(); protocolErr != nil {
			return protocol.Snapshot{}, protocolErr
		}
		if err := collectCtx.Err(); err != nil {
			return protocol.Snapshot{}, err
		}
		if !ready {
			if waitErr != nil {
				return protocol.Snapshot{}, fmt.Errorf("collection worker failed: %w", waitErr)
			}
			return protocol.Snapshot{}, errWorkerProtocol
		}
		if waitErr != nil {
			return protocol.Snapshot{}, fmt.Errorf("collection worker failed: %w", waitErr)
		}
		return validateWorkerSnapshot(stdout.Bytes(), source, agentID, collector.Version, collector.CollectorVersion)
	}
	waitReaped := func() (error, bool) {
		select {
		case err := <-done:
			return err, true
		default:
			return nil, false
		}
	}
	failAndReap := func() (protocol.Snapshot, error) {
		_ = process.terminate()
		timer := time.NewTimer(workerReapGrace)
		defer timer.Stop()
		select {
		case <-reaped:
			waitErr := <-done
			return finish(waitErr, false)
		case <-timer.C:
			holdForReaper()
			return protocol.Snapshot{}, fmt.Errorf("%w: %w", ErrCollectorDegraded, collectCtx.Err())
		}
	}
	select {
	case <-stdout.Ready():
		_, _ = stdin.Write([]byte{'1'})
		_ = stdin.Close()
	case <-reaped:
		waitErr, _ := waitReaped()
		return finish(waitErr, false)
	case <-collectCtx.Done():
		return failAndReap()
	}
	select {
	case <-reaped:
		waitErr, _ := waitReaped()
		return finish(waitErr, true)
	case <-collectCtx.Done():
		_ = process.terminate()
		timer := time.NewTimer(workerReapGrace)
		defer timer.Stop()
		select {
		case <-reaped:
			waitErr := <-done
			return finish(waitErr, true)
		case <-timer.C:
			holdForReaper()
			return protocol.Snapshot{}, fmt.Errorf("%w: %w", ErrCollectorDegraded, collectCtx.Err())
		}
	}
}

func validateWorkerSnapshot(raw []byte, source, agentID, version, collectorVersion string) (protocol.Snapshot, error) {
	if len(raw) == 0 || len(raw) > protocol.MaxSnapshotBytes {
		return protocol.Snapshot{}, protocol.ErrInvalidSnapshot
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	var snapshot protocol.Snapshot
	if err := decoder.Decode(&snapshot); err != nil {
		return protocol.Snapshot{}, protocol.ErrInvalidSnapshot
	}
	var trailing any
	if err := decoder.Decode(&trailing); !errors.Is(err, io.EOF) {
		return protocol.Snapshot{}, protocol.ErrInvalidSnapshot
	}
	if err := snapshot.Validate(); err != nil {
		return protocol.Snapshot{}, err
	}
	if snapshot.Source != source || snapshot.AgentVersion != version || snapshot.CollectorVersion != collectorVersion {
		return protocol.Snapshot{}, protocol.ErrInvalidSnapshot
	}
	if source == "agent" {
		if snapshot.AgentID == nil || *snapshot.AgentID != agentID {
			return protocol.Snapshot{}, protocol.ErrInvalidSnapshot
		}
	} else if snapshot.AgentID != nil {
		return protocol.Snapshot{}, protocol.ErrInvalidSnapshot
	}
	return snapshot, nil
}

func workerEnvironment() []string {
	allowed := map[string]bool{
		"PATH": true, "LANG": true, "LC_ALL": true, "LC_CTYPE": true, "TZ": true,
		"SYSTEMROOT": true, "WINDIR": true, "COMSPEC": true, "PATHEXT": true,
		"TEMP": true, "TMP": true, "CONTAINER_SANDBOX_MOUNT_POINT": true,
	}
	var out []string
	for _, item := range os.Environ() {
		key, _, ok := strings.Cut(item, "=")
		if !ok {
			continue
		}
		if runtime.GOOS == "windows" {
			if allowed[strings.ToUpper(key)] {
				out = append(out, item)
			}
		} else if allowed[key] {
			out = append(out, item)
		}
	}
	return out
}

type workerStdoutWriter struct {
	mu          sync.Mutex
	limit       int
	data        bytes.Buffer
	line        []byte
	ready       bool
	readyCh     chan struct{}
	closeReady  sync.Once
	overflow    bool
	protocolErr error
	cancel      context.CancelFunc
}

func newWorkerStdoutWriter(limit int, cancel context.CancelFunc) *workerStdoutWriter {
	return &workerStdoutWriter{limit: limit, readyCh: make(chan struct{}), cancel: cancel}
}

func (writer *workerStdoutWriter) Ready() <-chan struct{} { return writer.readyCh }

func (writer *workerStdoutWriter) Write(p []byte) (int, error) {
	total := len(p)
	writer.mu.Lock()
	if writer.overflow || writer.protocolErr != nil {
		writer.mu.Unlock()
		return 0, errors.New("collector worker output already failed")
	}
	for len(p) > 0 && !writer.ready {
		index := bytes.IndexByte(p, '\n')
		if index < 0 {
			writer.line = append(writer.line, p...)
			p = nil
			if len(writer.line) > len(workerReadyMarker) {
				writer.protocolErr = errWorkerProtocol
				writer.mu.Unlock()
				writer.cancel()
				return 0, writer.protocolErr
			}
			break
		}
		writer.line = append(writer.line, p[:index]...)
		p = p[index+1:]
		if string(writer.line) != workerReadyMarker {
			writer.protocolErr = errWorkerProtocol
			writer.mu.Unlock()
			writer.cancel()
			return 0, writer.protocolErr
		}
		writer.line = nil
		writer.ready = true
		writer.closeReady.Do(func() { close(writer.readyCh) })
	}
	if writer.ready && len(p) > 0 {
		if writer.data.Len()+len(p) > writer.limit {
			writer.overflow = true
			writer.data.Reset()
			writer.mu.Unlock()
			writer.cancel()
			return 0, errSnapshotOutput
		}
		_, _ = writer.data.Write(p)
	}
	writer.mu.Unlock()
	return total, nil
}

func (writer *workerStdoutWriter) Bytes() []byte {
	writer.mu.Lock()
	defer writer.mu.Unlock()
	return append([]byte(nil), writer.data.Bytes()...)
}

func (writer *workerStdoutWriter) overflowed() bool {
	writer.mu.Lock()
	defer writer.mu.Unlock()
	return writer.overflow
}

func (writer *workerStdoutWriter) protocolError() error {
	writer.mu.Lock()
	defer writer.mu.Unlock()
	return writer.protocolErr
}

type boundedBuffer struct {
	mu        sync.Mutex
	limit     int
	data      bytes.Buffer
	truncated bool
}

func (buffer *boundedBuffer) Write(p []byte) (int, error) {
	total := len(p)
	buffer.mu.Lock()
	remaining := buffer.limit - buffer.data.Len()
	if remaining > 0 {
		if len(p) > remaining {
			_, _ = buffer.data.Write(p[:remaining])
			buffer.truncated = true
		} else {
			_, _ = buffer.data.Write(p)
		}
	} else if len(p) > 0 {
		buffer.truncated = true
	}
	buffer.mu.Unlock()
	return total, nil
}

func (buffer *boundedBuffer) Bytes() []byte {
	buffer.mu.Lock()
	defer buffer.mu.Unlock()
	return append([]byte(nil), buffer.data.Bytes()...)
}

// RunWorker implements the internal collect-worker mode. It never loads
// configuration, talks to the network or launches another worker; the parent
// controls its deadline and owns snapshot validation/persistence.
func RunWorker(arguments []string, stdin io.Reader, stdout, stderr io.Writer) int {
	flags := flag.NewFlagSet(workerModeCommand, flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	source := flags.String("source", "", "snapshot source")
	agentID := flags.String("agent-id", "", "agent identifier")
	version := flags.String("version", "", "agent version")
	collectorVersion := flags.String("collector-version", "", "collector version")
	startupGate := flags.Bool("startup-gate", false, "require parent startup gate")
	if err := flags.Parse(arguments); err != nil || flags.NArg() != 0 ||
		!*startupGate || *version == "" || *collectorVersion == "" ||
		(*source != "agent" && *source != "offline") ||
		(*source == "agent" && !protocol.IsUUID(*agentID)) ||
		(*source == "offline" && *agentID != "") {
		fmt.Fprintln(stderr, "invalid collect-worker arguments")
		return workerExitInvalid
	}
	if _, err := io.WriteString(stdout, workerReadyMarker+"\n"); err != nil {
		return workerExitRuntime
	}
	var gate [1]byte
	if count, err := stdin.Read(gate[:]); err != nil || count != 1 || gate[0] != '1' {
		fmt.Fprintln(stderr, "collect-worker startup gate rejected")
		return workerExitRuntime
	}
	collector := New(*version, *collectorVersion)
	ctx := withControlledProcesses(context.Background())
	snapshot, err := collector.collectDirect(ctx, newNativeSource(), *source, *agentID)
	if err != nil {
		fmt.Fprintln(stderr, "collection failed")
		return workerExitRuntime
	}
	raw, err := protocol.MarshalSnapshot(snapshot)
	if err != nil {
		fmt.Fprintln(stderr, "snapshot validation failed")
		return workerExitRuntime
	}
	for len(raw) > 0 {
		written, err := stdout.Write(raw)
		if err != nil || written <= 0 {
			return workerExitRuntime
		}
		raw = raw[written:]
	}
	return workerExitSuccess
}

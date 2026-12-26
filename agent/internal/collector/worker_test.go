package collector

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"io"
	"os"
	"os/exec"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/mirivlad/MIRV/agent/internal/protocol"
)

const (
	workerTestModeEnv     = "MIRV_COLLECT_TEST_MODE"
	workerTestPIDFileEnv  = "MIRV_COLLECT_TEST_PIDFILE"
	workerTestChildPIDEnv = "MIRV_COLLECT_TEST_CHILDPID"
)

func TestMain(m *testing.M) {
	if len(os.Args) > 1 && os.Args[1] == workerModeCommand {
		os.Exit(runWorkerTestMode(os.Args[2:]))
	}
	os.Exit(m.Run())
}

func runWorkerTestMode(arguments []string) int {
	if path := os.Getenv(workerTestPIDFileEnv); path != "" {
		_ = os.WriteFile(path, []byte(strconv.Itoa(os.Getpid())), 0600)
	}
	mode := os.Getenv(workerTestModeEnv)
	if mode == "" {
		return RunWorker(arguments, os.Stdin, os.Stdout, os.Stderr)
	}
	if mode == "sleep" {
		time.Sleep(30 * time.Second)
		return 0
	}
	if mode == "startup-block" {
		reader, writer, err := os.Pipe()
		if err != nil {
			return 1
		}
		defer reader.Close()
		defer writer.Close()
		var buffer [1]byte
		_, _ = reader.Read(buffer[:])
		return 1
	}
	if _, err := io.WriteString(os.Stdout, workerReadyMarker+"\n"); err != nil {
		return 1
	}
	var gate [1]byte
	if count, err := os.Stdin.Read(gate[:]); err != nil || count != 1 || gate[0] != '1' {
		return 1
	}
	switch mode {
	case "block":
		reader, writer, err := os.Pipe()
		if err != nil {
			return 1
		}
		defer reader.Close()
		defer writer.Close()
		var buffer [1]byte
		_, _ = reader.Read(buffer[:])
		return 1
	case "block-inherit", "exit-inherit", "overflow":
		if err := spawnSleepHelper(); err != nil {
			return 1
		}
		if mode == "exit-inherit" {
			return workerExitSuccess
		}
		if mode == "overflow" {
			_, _ = os.Stdout.Write([]byte(strings.Repeat("x", protocol.MaxSnapshotBytes+16)))
			return workerExitSuccess
		}
		reader, writer, err := os.Pipe()
		if err != nil {
			return 1
		}
		defer reader.Close()
		defer writer.Close()
		var buffer [1]byte
		_, _ = reader.Read(buffer[:])
		return 1
	case "controlled-timeout":
		return runControlledFatalTest("timeout")
	case "controlled-overflow":
		return runControlledFatalTest("overflow")
	case "invalid":
		_, _ = io.WriteString(os.Stdout, "not-json")
		return workerExitSuccess
	case "snapshot":
		return writeTestSnapshot(arguments)
	default:
		return workerExitInvalid
	}
}

func runControlledFatalTest(mode string) int {
	ctx := withControlledProcesses(context.Background())
	if mode == "timeout" {
		commandCtx, cancel := context.WithTimeout(ctx, 150*time.Millisecond)
		defer cancel()
		pidFile := os.Getenv(workerTestChildPIDEnv)
		_, err := runBoundedCommand(commandCtx, maxCommandBytes, "sh", "-c", `sleep 30 & echo $! > "$1"; wait`, "sh", pidFile)
		if !errors.Is(err, context.DeadlineExceeded) || collectionFatal(ctx) == nil {
			return workerExitInvalid
		}
		return workerExitRuntime
	}
	output, err := runBoundedCommand(ctx, 16, "sh", "-c", "printf '012345678901234567890123456789'")
	if err != errCommandOutput || len(output) != 0 || collectionFatal(ctx) == nil {
		return workerExitInvalid
	}
	return workerExitRuntime
}

func spawnSleepHelper() error {
	executable, err := os.Executable()
	if err != nil {
		return err
	}
	child := exec.Command(executable, workerModeCommand)
	var environment []string
	for _, item := range os.Environ() {
		if strings.HasPrefix(item, workerTestModeEnv+"=") || strings.HasPrefix(item, workerTestPIDFileEnv+"=") {
			continue
		}
		environment = append(environment, item)
	}
	child.Env = append(environment, workerTestModeEnv+"=sleep")
	child.Stdout = os.Stdout
	child.Stderr = os.Stderr
	if err := child.Start(); err != nil {
		return err
	}
	if path := os.Getenv(workerTestChildPIDEnv); path != "" {
		_ = os.WriteFile(path, []byte(strconv.Itoa(child.Process.Pid)), 0600)
	}
	return nil
}

func writeTestSnapshot(arguments []string) int {
	flags := flag.NewFlagSet(workerModeCommand, flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	source := flags.String("source", "", "")
	agentID := flags.String("agent-id", "", "")
	version := flags.String("version", "", "")
	collectorVersion := flags.String("collector-version", "", "")
	startupGate := flags.Bool("startup-gate", false, "")
	if err := flags.Parse(arguments); err != nil || !*startupGate {
		return workerExitInvalid
	}
	snapshot, err := protocol.NewMinimalSnapshot(*source, *agentID, "worker-host", *version, *collectorVersion, "linux", time.Unix(100, 0).UTC(), "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa")
	if err != nil {
		return workerExitInvalid
	}
	raw, err := protocol.MarshalSnapshot(snapshot)
	if err != nil {
		return workerExitRuntime
	}
	if _, err := os.Stdout.Write(raw); err != nil {
		return workerExitRuntime
	}
	return workerExitSuccess
}

func newWorkerTestCollector(mode string, timeout time.Duration, paths ...string) Collector {
	environment := append(workerEnvironment(), workerTestModeEnv+"="+mode)
	if len(paths) > 0 && paths[0] != "" {
		environment = append(environment, workerTestPIDFileEnv+"="+paths[0])
	}
	if len(paths) > 1 && paths[1] != "" {
		environment = append(environment, workerTestChildPIDEnv+"="+paths[1])
	}
	collector := New("0.5.0", "1.0.0")
	collector.Timeout = timeout
	collector.workerEnv = environment
	return collector
}

func readPIDFile(t *testing.T, path string) int {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for {
		raw, err := os.ReadFile(path)
		if err == nil {
			pid, parseErr := strconv.Atoi(strings.TrimSpace(string(raw)))
			if parseErr == nil && pid > 0 {
				return pid
			}
		}
		if time.Now().After(deadline) {
			t.Fatalf("pid file %s not written: %v", path, err)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func readOptionalPIDFile(t *testing.T, path string) int {
	t.Helper()
	deadline := time.Now().Add(300 * time.Millisecond)
	for {
		raw, err := os.ReadFile(path)
		if err == nil {
			if pid, parseErr := strconv.Atoi(strings.TrimSpace(string(raw))); parseErr == nil && pid > 0 {
				return pid
			}
		}
		if time.Now().After(deadline) {
			return 0
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func TestCollectWorkerRealDeadlineAndRecovery(t *testing.T) {
	pidFile := t.TempDir() + "/worker.pid"
	collector := newWorkerTestCollector("block", 300*time.Millisecond, pidFile)
	start := time.Now()
	_, err := collector.Collect(context.Background(), "offline", "")
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("Collect error = %v, want deadline exceeded", err)
	}
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Fatalf("blocked worker delayed collection for %s", elapsed)
	}
	assertTestPIDGonePid(t, readPIDFile(t, pidFile))

	recovery := newWorkerTestCollector("snapshot", 2*time.Second)
	snapshot, err := recovery.Collect(context.Background(), "offline", "")
	if err != nil || snapshot.Validate() != nil || snapshot.Host.Hostname != "worker-host" {
		t.Fatalf("recovery snapshot = %+v, err = %v", snapshot, err)
	}
}

func TestCollectWorkerStartupBlockAndRecovery(t *testing.T) {
	pidFile := t.TempDir() + "/worker.pid"
	collector := newWorkerTestCollector("startup-block", 300*time.Millisecond, pidFile)
	start := time.Now()
	_, err := collector.Collect(context.Background(), "offline", "")
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("Collect error = %v, want deadline exceeded", err)
	}
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Fatalf("startup-blocked worker delayed collection for %s", elapsed)
	}
	if pid := readOptionalPIDFile(t, pidFile); pid > 0 {
		assertTestPIDGonePid(t, pid)
	}
	collector.workerEnv = append(workerEnvironment(), workerTestModeEnv+"=snapshot")
	collector.Timeout = 5 * time.Second
	if _, err := collector.Collect(context.Background(), "offline", ""); err != nil {
		t.Fatalf("collection did not recover: %v", err)
	}
}

func TestCollectWorkerInheritedStdoutDoesNotHang(t *testing.T) {
	directory := t.TempDir()
	pidFile := directory + "/worker.pid"
	childPIDFile := directory + "/child.pid"
	collector := newWorkerTestCollector("exit-inherit", 5*time.Second, pidFile, childPIDFile)
	start := time.Now()
	_, err := collector.Collect(context.Background(), "offline", "")
	if err == nil {
		t.Fatal("exited worker without snapshot reported success")
	}
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Fatalf("inherited stdout delayed cleanup for %s", elapsed)
	}
	assertTestPIDGonePid(t, readPIDFile(t, childPIDFile))
	collector.workerEnv = append(workerEnvironment(), workerTestModeEnv+"=snapshot")
	if _, err := collector.Collect(context.Background(), "offline", ""); err != nil {
		t.Fatalf("collection did not recover: %v", err)
	}
}

func TestCollectWorkerTimeoutKillsInheritedStdoutDescendant(t *testing.T) {
	directory := t.TempDir()
	pidFile := directory + "/worker.pid"
	childPIDFile := directory + "/child.pid"
	collector := newWorkerTestCollector("block-inherit", 300*time.Millisecond, pidFile, childPIDFile)
	start := time.Now()
	_, err := collector.Collect(context.Background(), "offline", "")
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("Collect error = %v, want deadline exceeded", err)
	}
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Fatalf("timeout with inherited stdout took %s", elapsed)
	}
	assertTestPIDGonePid(t, readPIDFile(t, pidFile))
	assertTestPIDGonePid(t, readPIDFile(t, childPIDFile))
}

func TestCollectWorkerOutputOverflowKillsTree(t *testing.T) {
	directory := t.TempDir()
	pidFile := directory + "/worker.pid"
	childPIDFile := directory + "/child.pid"
	collector := newWorkerTestCollector("overflow", 5*time.Second, pidFile, childPIDFile)
	start := time.Now()
	_, err := collector.Collect(context.Background(), "offline", "")
	if !errors.Is(err, errSnapshotOutput) {
		t.Fatalf("Collect error = %v, want snapshot output bound error", err)
	}
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Fatalf("overflow cleanup took %s", elapsed)
	}
	assertTestPIDGonePid(t, readPIDFile(t, pidFile))
	assertTestPIDGonePid(t, readPIDFile(t, childPIDFile))
	collector.workerEnv = append(workerEnvironment(), workerTestModeEnv+"=snapshot")
	if _, err := collector.Collect(context.Background(), "offline", ""); err != nil {
		t.Fatalf("collection did not recover: %v", err)
	}
}

func TestCollectWorkerInvalidOutputRejected(t *testing.T) {
	pidFile := t.TempDir() + "/worker.pid"
	collector := newWorkerTestCollector("invalid", 2*time.Second, pidFile)
	_, err := collector.Collect(context.Background(), "offline", "")
	if !errors.Is(err, protocol.ErrInvalidSnapshot) {
		t.Fatalf("Collect error = %v, want invalid snapshot", err)
	}
	assertTestPIDGonePid(t, readPIDFile(t, pidFile))
}

func TestCollectWorkerDegradedStateBlocksNewWorker(t *testing.T) {
	pidFile := t.TempDir() + "/worker.pid"
	collector := newWorkerTestCollector("snapshot", 2*time.Second, pidFile)
	if !collector.worker.reserve() {
		t.Fatal("initial runtime reservation failed")
	}
	start := time.Now()
	_, err := collector.Collect(context.Background(), "offline", "")
	if !errors.Is(err, ErrCollectorDegraded) {
		t.Fatalf("Collect error = %v, want ErrCollectorDegraded", err)
	}
	if elapsed := time.Since(start); elapsed > time.Second {
		t.Fatalf("degraded collection took %s", elapsed)
	}
	if _, statErr := os.Stat(pidFile); !os.IsNotExist(statErr) {
		t.Fatalf("new worker was spawned while previous worker outstanding: %v", statErr)
	}
	collector.worker.release()
	if snapshot, err := collector.Collect(context.Background(), "offline", ""); err != nil || snapshot.Validate() != nil {
		t.Fatalf("recovery after release = %+v, %v", snapshot, err)
	}
}

func TestWorkerEnvironmentAllowlist(t *testing.T) {
	t.Setenv("MIRV_TEST_CREDENTIAL", "mirva_secretvalue")
	t.Setenv("AWS_SECRET_ACCESS_KEY", "secret")
	t.Setenv("MIRV_CONFIG", "/etc/mirv/config.json")
	t.Setenv("PATH", "/usr/bin")
	environment := workerEnvironment()
	joined := strings.Join(environment, "\n")
	for _, forbidden := range []string{"MIRV_TEST_CREDENTIAL", "AWS_SECRET_ACCESS_KEY", "MIRV_CONFIG", "mirva_secretvalue"} {
		if strings.Contains(joined, forbidden) {
			t.Fatalf("worker environment leaked %q: %v", forbidden, environment)
		}
	}
	if runtime.GOOS != "windows" && !strings.Contains(joined, "PATH=/usr/bin") {
		t.Fatalf("worker environment lost PATH: %v", environment)
	}
}

func TestValidateWorkerSnapshotStrict(t *testing.T) {
	snapshot := protocol.NewMinimalSnapshot
	valid, err := snapshot("agent", testAgentID, "host", "0.5.0", "1.0.0", "linux", time.Unix(100, 0).UTC(), "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa")
	if err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(valid)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := validateWorkerSnapshot(raw, "agent", testAgentID, "0.5.0", "1.0.0"); err != nil {
		t.Fatalf("valid snapshot rejected: %v", err)
	}
	for name, mutate := range map[string]func() ([]byte, string, string, string, string){
		"wrong source": func() ([]byte, string, string, string, string) {
			return raw, "offline", testAgentID, "0.5.0", "1.0.0"
		},
		"wrong agent": func() ([]byte, string, string, string, string) {
			return raw, "agent", "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb", "0.5.0", "1.0.0"
		},
		"wrong version": func() ([]byte, string, string, string, string) {
			return raw, "agent", testAgentID, "0.6.0", "1.0.0"
		},
		"wrong collector": func() ([]byte, string, string, string, string) {
			return raw, "agent", testAgentID, "0.5.0", "2.0.0"
		},
		"unknown field": func() ([]byte, string, string, string, string) {
			return []byte(strings.TrimSuffix(string(raw), "}") + `,"extra":true}`), "agent", testAgentID, "0.5.0", "1.0.0"
		},
	} {
		t.Run(name, func(t *testing.T) {
			data, source, agentID, version, collectorVersion := mutate()
			if _, err := validateWorkerSnapshot(data, source, agentID, version, collectorVersion); !errors.Is(err, protocol.ErrInvalidSnapshot) {
				t.Fatalf("error = %v, want invalid snapshot", err)
			}
		})
	}
}

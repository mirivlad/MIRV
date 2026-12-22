//go:build !windows

package collector

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

func TestRunBoundedCommandTimeoutKillsProcessTree(t *testing.T) {
	pidFile := filepath.Join(t.TempDir(), "child.pid")
	ctx, cancel := context.WithTimeout(context.Background(), 250*time.Millisecond)
	defer cancel()
	start := time.Now()
	_, err := runBoundedCommand(ctx, maxCommandBytes, "sh", "-c", `sleep 30 & echo $! > "$1"; wait`, "sh", pidFile)
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("timeout error = %v, want context.DeadlineExceeded", err)
	}
	if time.Since(start) > 3*time.Second {
		t.Fatalf("command timeout did not cancel promptly: %s", time.Since(start))
	}
	assertPIDGone(t, pidFile)
}

func TestRunBoundedCommandCancellationAndOversizeKillProcess(t *testing.T) {
	pidFile := filepath.Join(t.TempDir(), "child.pid")
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		_, err := runBoundedCommand(ctx, maxCommandBytes, "sh", "-c", `sleep 30 & echo $! > "$1"; wait`, "sh", pidFile)
		done <- err
	}()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if data, err := os.ReadFile(pidFile); err == nil && strings.TrimSpace(string(data)) != "" {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	cancel()
	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("cancel error = %v, want context.Canceled", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("canceled command did not return")
	}
	assertPIDGone(t, pidFile)

	output, err := runBoundedCommand(context.Background(), 16, "sh", "-c", "printf '012345678901234567890123456789'")
	if err != errCommandOutput || len(output) != 0 {
		t.Fatalf("oversize result=%q err=%v, want errCommandOutput", output, err)
	}
}

func assertTestPIDGonePid(t *testing.T, pid int) {
	t.Helper()
	if pid <= 0 {
		t.Fatalf("invalid pid %d", pid)
	}
	deadline := time.Now().Add(2 * time.Second)
	for {
		err := syscall.Kill(pid, 0)
		if errors.Is(err, syscall.ESRCH) {
			return
		}
		if time.Now().After(deadline) {
			_ = syscall.Kill(pid, syscall.SIGKILL)
			t.Fatalf("process %d survived cleanup", pid)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func TestRunBoundedCommandControlledTimeoutAbortsWithoutGroupSignal(t *testing.T) {
	directory := t.TempDir()
	shellPIDFile := filepath.Join(directory, "shell.pid")
	childPIDFile := filepath.Join(directory, "child.pid")
	ctx, cancel := context.WithTimeout(withControlledProcesses(context.Background()), 400*time.Millisecond)
	defer cancel()
	start := time.Now()
	_, err := runBoundedCommand(ctx, maxCommandBytes, "sh", "-c", `echo $$ > "$1"; sleep 30 & echo $! > "$2"; wait`, "sh", shellPIDFile, childPIDFile)
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("controlled timeout error = %v, want context.DeadlineExceeded", err)
	}
	if elapsed := time.Since(start); elapsed > 3*time.Second {
		t.Fatalf("controlled timeout did not abort promptly: %s", elapsed)
	}
	if fatal := collectionFatal(ctx); fatal == nil {
		t.Fatal("controlled timeout did not mark the collection fatal")
	}
	shellPID := readPIDFile(t, shellPIDFile)
	childPID := readPIDFile(t, childPIDFile)
	defer func() {
		_ = syscall.Kill(shellPID, syscall.SIGKILL)
		_ = syscall.Kill(childPID, syscall.SIGKILL)
	}()
	// A controlled command runs in the worker's own group and must never
	// signal or escape it; only the parent terminates the isolated worker.
	if err := syscall.Kill(childPID, 0); err != nil {
		t.Fatalf("controlled timeout signaled the inherited group child: %v", err)
	}

	fatalCtx := withControlledProcesses(context.Background())
	output, err := runBoundedCommand(fatalCtx, 16, "sh", "-c", "printf '012345678901234567890123456789'")
	if err != errCommandOutput || len(output) != 0 {
		t.Fatalf("controlled oversize result=%q err=%v, want errCommandOutput", output, err)
	}
	if fatal := collectionFatal(fatalCtx); fatal == nil {
		t.Fatal("controlled overflow did not mark the collection fatal")
	}
}

func assertPIDGone(t *testing.T, pidFile string) {
	t.Helper()
	var raw []byte
	var err error
	deadlineFile := time.Now().Add(time.Second)
	for {
		raw, err = os.ReadFile(pidFile)
		if err == nil && strings.TrimSpace(string(raw)) != "" {
			break
		}
		if time.Now().After(deadlineFile) {
			t.Fatalf("child pid file was not written: %v", err)
		}
		time.Sleep(10 * time.Millisecond)
	}
	pid, err := strconv.Atoi(strings.TrimSpace(string(raw)))
	if err != nil || pid <= 0 {
		t.Fatalf("invalid child pid %q: %v", raw, err)
	}
	deadline := time.Now().Add(2 * time.Second)
	for {
		if err := syscall.Kill(pid, 0); errors.Is(err, syscall.ESRCH) {
			return
		}
		if time.Now().After(deadline) {
			_ = syscall.Kill(pid, syscall.SIGKILL)
			t.Fatalf("child process %d survived timeout/cancel", pid)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

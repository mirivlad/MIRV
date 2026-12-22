//go:build linux

package collector

import (
	"context"
	"errors"
	"os"
	"runtime"
	"testing"
	"time"
)

func openFDCount(t *testing.T) int {
	t.Helper()
	entries, err := os.ReadDir("/proc/self/fd")
	if err != nil {
		t.Fatal(err)
	}
	return len(entries)
}

func TestCollectWorkerRepeatedCancellationsNoLeaks(t *testing.T) {
	pidFile := t.TempDir() + "/worker.pid"
	collector := newWorkerTestCollector("block", 300*time.Millisecond, pidFile)
	// Warm up process creation, runtime pollers and the os/exec path before
	// taking the baseline. The worker must really block on a pipe and be
	// killed/reaped by the parent deadline.
	if _, err := collector.Collect(context.Background(), "offline", ""); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("warmup Collect error = %v, want deadline exceeded", err)
	}
	assertTestPIDGonePid(t, readPIDFile(t, pidFile))
	time.Sleep(20 * time.Millisecond)
	runtime.GC()
	baselineGoroutines := runtime.NumGoroutine()
	baselineFDs := openFDCount(t)

	const iterations = 50
	for index := 0; index < iterations; index++ {
		_ = os.Remove(pidFile)
		start := time.Now()
		_, err := collector.Collect(context.Background(), "offline", "")
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("iteration %d error = %v, want deadline exceeded", index, err)
		}
		if errors.Is(err, ErrCollectorDegraded) {
			t.Fatalf("iteration %d degraded instead of reaping worker: %v", index, err)
		}
		if elapsed := time.Since(start); elapsed > 2*time.Second {
			t.Fatalf("iteration %d cancellation took %s", index, elapsed)
		}
		pid := readPIDFile(t, pidFile)
		assertTestPIDGonePid(t, pid)
	}
	time.Sleep(50 * time.Millisecond)
	runtime.GC()
	if current := runtime.NumGoroutine(); current > baselineGoroutines+2 {
		t.Fatalf("goroutines grew from %d to %d after %d cancellations", baselineGoroutines, current, iterations)
	}
	if current := openFDCount(t); current > baselineFDs+2 {
		t.Fatalf("file descriptors grew from %d to %d after %d cancellations", baselineFDs, current, iterations)
	}
	collector.workerEnv = append(workerEnvironment(), workerTestModeEnv+"=snapshot")
	collector.Timeout = 5 * time.Second
	snapshot, err := collector.Collect(context.Background(), "offline", "")
	if err != nil || snapshot.Validate() != nil {
		t.Fatalf("recovery collection = %+v, %v", snapshot, err)
	}
}

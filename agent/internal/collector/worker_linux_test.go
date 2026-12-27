//go:build linux

package collector

import (
	"context"
	"errors"
	"os"
	"runtime"
	"sync"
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

func TestCollectWorkerControlledFatalCommandsAbortWholeWorker(t *testing.T) {
	for _, mode := range []string{"controlled-timeout", "controlled-overflow"} {
		t.Run(mode, func(t *testing.T) {
			directory := t.TempDir()
			workerPIDFile := directory + "/worker.pid"
			childPIDFile := directory + "/child.pid"
			collector := newWorkerTestCollector(mode, 5*time.Second, workerPIDFile, childPIDFile)
			start := time.Now()
			_, err := collector.Collect(context.Background(), "offline", "")
			if err == nil {
				t.Fatal("fatal internal command produced a successful snapshot")
			}
			if elapsed := time.Since(start); elapsed > 3*time.Second {
				t.Fatalf("fatal internal command cleanup took %s", elapsed)
			}
			workerPID := readPIDFile(t, workerPIDFile)
			assertTestPIDGonePid(t, workerPID)
			if mode == "controlled-timeout" {
				childPID := readPIDFile(t, childPIDFile)
				assertTestPIDGonePid(t, childPID)
			}
			collector.workerEnv = append(workerEnvironment(), workerTestModeEnv+"=snapshot")
			collector.Timeout = 5 * time.Second
			if snapshot, err := collector.Collect(context.Background(), "offline", ""); err != nil || snapshot.Validate() != nil {
				t.Fatalf("recovery after fatal command = %+v, %v", snapshot, err)
			}
		})
	}
}

func TestCollectWorkerHoldsReservationForInjectedContainment(t *testing.T) {
	directory := t.TempDir()
	workerPIDFile := directory + "/worker.pid"
	childPIDFile := directory + "/child.pid"
	collector := newWorkerTestCollector("block-inherit", 250*time.Millisecond, workerPIDFile, childPIDFile)

	original := unixLifecycleHooks
	defer func() { unixLifecycleHooks = original }()
	var mu sync.Mutex
	checks := 0
	released := false
	unixLifecycleHooks.groupGone = func(pgid int) (bool, error) {
		mu.Lock()
		checks++
		clear := released
		mu.Unlock()
		if !clear {
			return false, errors.New("injected unreapable descendant")
		}
		return original.groupGone(pgid)
	}
	start := time.Now()
	_, err := collector.Collect(context.Background(), "offline", "")
	if !errors.Is(err, ErrCollectorDegraded) {
		t.Fatalf("Collect error = %v, want ErrCollectorDegraded", err)
	}
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Fatalf("degraded collection took %s", elapsed)
	}
	workerPID := readPIDFile(t, workerPIDFile)
	childPID := readPIDFile(t, childPIDFile)
	assertTestPIDGonePid(t, workerPID)
	assertTestPIDGonePid(t, childPID)

	if err := os.Remove(workerPIDFile); err != nil && !os.IsNotExist(err) {
		t.Fatal(err)
	}
	for attempt := 0; attempt < 3; attempt++ {
		start = time.Now()
		_, err := collector.Collect(context.Background(), "offline", "")
		if !errors.Is(err, ErrCollectorDegraded) {
			t.Fatalf("attempt %d error = %v, want ErrCollectorDegraded", attempt, err)
		}
		if elapsed := time.Since(start); elapsed > time.Second {
			t.Fatalf("attempt %d degraded response took %s", attempt, elapsed)
		}
		if _, statErr := os.Stat(workerPIDFile); !os.IsNotExist(statErr) {
			t.Fatalf("attempt %d spawned a new worker while containment pending: %v", attempt, statErr)
		}
	}
	mu.Lock()
	before := checks
	mu.Unlock()
	time.Sleep(400 * time.Millisecond)
	mu.Lock()
	delta := checks - before
	mu.Unlock()
	if delta > 20 {
		t.Fatalf("reaper performed %d containment probes in 400ms (busy loop)", delta)
	}

	mu.Lock()
	released = true
	mu.Unlock()
	collector.workerEnv = append(workerEnvironment(), workerTestModeEnv+"=snapshot")
	collector.Timeout = 5 * time.Second
	deadline := time.Now().Add(3 * time.Second)
	for {
		snapshot, err := collector.Collect(context.Background(), "offline", "")
		if err == nil && snapshot.Validate() == nil {
			break
		}
		if !errors.Is(err, ErrCollectorDegraded) {
			t.Fatalf("recovery error = %v", err)
		}
		if time.Now().After(deadline) {
			t.Fatal("collector did not recover after injected containment cleared")
		}
		time.Sleep(30 * time.Millisecond)
	}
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

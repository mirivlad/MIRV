//go:build linux

package collector

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"sync"
	"syscall"
	"testing"
	"time"
)

func TestLinuxGroupDistinguishesZombieMembers(t *testing.T) {
	command := exec.Command("true")
	command.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	if err := command.Start(); err != nil {
		t.Fatal(err)
	}
	pgid := command.Process.Pid
	// Let the child exit without reaping it so it remains a zombie in its own
	// process group.
	deadline := time.Now().Add(2 * time.Second)
	for {
		live, zombies, uncertain := linuxGroupMembers(pgid)
		if !uncertain && live == 0 && zombies == 1 {
			break
		}
		if time.Now().After(deadline) {
			_ = command.Process.Kill()
			_ = command.Wait()
			t.Fatalf("zombie member not observed: live=%d zombies=%d uncertain=%v", live, zombies, uncertain)
		}
		time.Sleep(10 * time.Millisecond)
	}
	gone, err := linuxGroupGone(pgid)
	if err != nil || gone {
		_ = command.Wait()
		t.Fatalf("zombie group gone=%v err=%v, want held", gone, err)
	}
	if err := command.Wait(); err != nil {
		t.Fatal(err)
	}
	deadline = time.Now().Add(2 * time.Second)
	for {
		gone, err = linuxGroupGone(pgid)
		if gone && err == nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("reaped group gone=%v err=%v", gone, err)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func TestLinuxManagedProcessNeverSignalsAfterContainmentReleased(t *testing.T) {
	original := unixLifecycleHooks
	defer func() { unixLifecycleHooks = original }()
	var mu sync.Mutex
	terminateCalls := 0
	unixLifecycleHooks.terminateGroup = func(int) error {
		mu.Lock()
		terminateCalls++
		mu.Unlock()
		return nil
	}
	unixLifecycleHooks.groupGone = func(int) (bool, error) { return true, nil }
	process, err := prepareManagedProcess(exec.Command("true"), false)
	if err != nil {
		t.Fatal(err)
	}
	process.platform.pgid = 987654
	process.cmd.Process, _ = os.FindProcess(987654)
	done, err := process.cleanupStep()
	if !done || err != nil {
		t.Fatalf("initial cleanupStep done=%v err=%v", done, err)
	}
	for index := 0; index < 5; index++ {
		done, err = process.cleanupStep()
		if !done || err != nil {
			t.Fatalf("repeated cleanupStep done=%v err=%v", done, err)
		}
		if err := process.terminate(); err != nil {
			t.Fatalf("repeated terminate err=%v", err)
		}
	}
	mu.Lock()
	calls := terminateCalls
	mu.Unlock()
	if calls != 1 {
		t.Fatalf("process group signaled %d times after release, want exactly 1", calls)
	}
}

func TestLinuxManagedProcessConcurrentCancelWaitCleanup(t *testing.T) {
	for iteration := 0; iteration < 3; iteration++ {
		command := exec.CommandContext(context.Background(), "sh", "-c", `sleep 30 & wait`)
		process, err := prepareManagedProcess(command, false)
		if err != nil {
			t.Fatal(err)
		}
		if err := process.start(); err != nil {
			t.Fatal(err)
		}
		var waitGroup sync.WaitGroup
		waitGroup.Add(3)
		go func() { defer waitGroup.Done(); _ = process.terminate() }()
		go func() { defer waitGroup.Done(); _ = process.terminate() }()
		go func() { defer waitGroup.Done(); _, _ = process.cleanupStep() }()
		_ = process.wait()
		waitGroup.Wait()
		done, err := process.cleanupStep()
		if !done || err != nil {
			t.Fatalf("iteration %d final cleanupStep done=%v err=%v", iteration, done, err)
		}
		gone, err := linuxGroupGone(process.platform.pgid)
		if !gone || err != nil {
			t.Fatalf("iteration %d group gone=%v err=%v", iteration, gone, err)
		}
	}
}

func TestLinuxUncertainContainmentKeepsReservation(t *testing.T) {
	command := exec.CommandContext(context.Background(), "sh", "-c", `sleep 30 & wait`)
	process, err := prepareManagedProcess(command, false)
	if err != nil {
		t.Fatal(err)
	}
	if err := process.start(); err != nil {
		t.Fatal(err)
	}
	original := unixLifecycleHooks
	defer func() { unixLifecycleHooks = original }()
	unwrapped := original
	unixLifecycleHooks.groupGone = func(pgid int) (bool, error) {
		return false, errors.New("injected containment uncertainty")
	}
	if err := process.terminate(); err != nil {
		t.Fatal(err)
	}
	waitErr := process.wait()
	if !errors.Is(waitErr, errProcessContainmentPending) {
		t.Fatalf("wait error = %v, want containment pending", waitErr)
	}
	done, err := process.cleanupStep()
	if done || !errors.Is(err, errProcessContainmentPending) {
		t.Fatalf("uncertain cleanupStep done=%v err=%v", done, err)
	}
	unixLifecycleHooks.groupGone = unwrapped.groupGone
	done, err = process.cleanupStep()
	if !done || err != nil {
		t.Fatalf("cleanupStep after group probe restored done=%v err=%v", done, err)
	}
	gone, err := linuxGroupGone(process.platform.pgid)
	if !gone || err != nil {
		t.Fatalf("group gone=%v err=%v", gone, err)
	}
}

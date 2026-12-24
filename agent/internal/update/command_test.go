package update

import (
	"errors"
	"runtime"
	"strings"
	"testing"
	"time"
)

func TestRunBoundedCommandLimitsDurationAndOutput(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("shell command probe is Unix-only")
	}
	started := time.Now()
	if _, err := runBoundedCommand(120*time.Millisecond, 64, "sh", "-c", "sleep 5"); err == nil || !strings.Contains(err.Error(), "timed out") {
		t.Fatalf("timeout error = %v", err)
	}
	if elapsed := time.Since(started); elapsed > 3*time.Second {
		t.Fatalf("bounded command took %v instead of stopping near timeout", elapsed)
	}
	if _, err := runBoundedCommand(2*time.Second, 16, "sh", "-c", "printf '%s' 012345678901234567890123456789"); !errors.Is(err, ErrCommandOutputLimit) {
		t.Fatalf("oversized output error = %v", err)
	}
	output, err := runBoundedCommand(2*time.Second, 64, "sh", "-c", "printf 'bounded-output'")
	if err != nil || string(output) != "bounded-output" {
		t.Fatalf("bounded command output=%q error=%v", output, err)
	}
	if _, err := runBoundedCommand(0, 0, "sh", "-c", "true"); err == nil {
		t.Fatal("non-positive timeout accepted")
	}
}

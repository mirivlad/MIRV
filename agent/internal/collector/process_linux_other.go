//go:build !windows && !linux

package collector

// Non-Linux Unix systems keep internal commands in the worker group; the
// parent still kills the whole group on timeout. Direct child termination is
// handled by process_other.go.
func killControlledDescendants(int) error { return nil }

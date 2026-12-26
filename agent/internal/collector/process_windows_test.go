//go:build windows

package collector

import "testing"

func assertTestPIDGonePid(t *testing.T, _ int) {
	t.Helper()
	t.Skip("Windows runtime process cleanup assertions require a Windows host")
}

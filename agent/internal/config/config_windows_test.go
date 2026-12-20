//go:build windows

package config

import (
	"os"
	"path/filepath"
	"testing"
	"unsafe"

	"golang.org/x/sys/windows"
)

// TestWriteAtomicAppliesRestrictedWindowsACL verifies the protected DACL on
// a real Windows host: only SYSTEM and the built-in Administrators group are
// allowed. The test is compiled for the Windows targets in CI and executed
// when a Windows runner is available.
func TestWriteAtomicAppliesRestrictedWindowsACL(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.json")
	if err := WriteAtomic(path, validConfig(t)); err != nil {
		t.Fatal(err)
	}
	descriptor, err := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		t.Fatal(err)
	}
	dacl, _, err := descriptor.DACL()
	if err != nil || dacl == nil {
		t.Fatalf("missing DACL: %v", err)
	}
	if dacl.AceCount != 2 {
		t.Fatalf("ACE count = %d, want 2", dacl.AceCount)
	}
	for index := uint32(0); index < uint32(dacl.AceCount); index++ {
		var ace *windows.ACCESS_ALLOWED_ACE
		if err := windows.GetAce(dacl, index, &ace); err != nil {
			t.Fatal(err)
		}
		if ace.Header.AceType != windows.ACCESS_ALLOWED_ACE_TYPE {
			t.Fatalf("unexpected ACE type %d", ace.Header.AceType)
		}
		sid := (*windows.SID)(unsafe.Pointer(&ace.SidStart))
		if !sid.IsWellKnown(windows.WinLocalSystemSid) && !sid.IsWellKnown(windows.WinBuiltinAdministratorsSid) {
			t.Fatalf("unexpected ACE SID %s", sid.String())
		}
	}
	if _, err := os.Stat(path); err != nil {
		t.Fatal(err)
	}
}

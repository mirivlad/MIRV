//go:build windows

package atomicfile

import (
	"fmt"
	"os"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

const (
	moveFileReplaceExisting = 0x1
	moveFileWriteThrough    = 0x8

	// Secret files are readable and writable only by SYSTEM and the built-in
	// Administrators group, matching docs/agent.md.
	secretFileSDDL = "D:P(A;;FA;;;SY)(A;;FA;;;BA)"
)

var moveFileEx = syscall.NewLazyDLL("kernel32.dll").NewProc("MoveFileExW")

// replace is the atomic commit point. MoveFileEx with WRITE_THROUGH replaces
// the destination and flushes metadata before returning.
func replace(temporaryPath, destination string) error {
	temporary, err := syscall.UTF16PtrFromString(temporaryPath)
	if err != nil {
		return fmt.Errorf("encode temporary path: %w", err)
	}
	target, err := syscall.UTF16PtrFromString(destination)
	if err != nil {
		return fmt.Errorf("encode destination path: %w", err)
	}
	result, _, callErr := moveFileEx.Call(
		uintptr(unsafe.Pointer(temporary)),
		uintptr(unsafe.Pointer(target)),
		moveFileReplaceExisting|moveFileWriteThrough,
	)
	if result == 0 {
		return fmt.Errorf("replace destination: %w", callErr)
	}
	return nil
}

// syncDirectory is a no-op on Windows: MoveFileEx WRITE_THROUGH already
// flushes the rename before replace returns.
func syncDirectory(string) error {
	return nil
}

func secureFile(path string, _ os.FileMode) error {
	descriptor, err := windows.SecurityDescriptorFromString(secretFileSDDL)
	if err != nil {
		return fmt.Errorf("build file ACL: %w", err)
	}
	dacl, _, err := descriptor.DACL()
	if err != nil {
		return fmt.Errorf("read file ACL: %w", err)
	}
	if err := windows.SetNamedSecurityInfo(path, windows.SE_FILE_OBJECT,
		windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION,
		nil, nil, dacl, nil); err != nil {
		return fmt.Errorf("apply file ACL: %w", err)
	}
	return nil
}

//go:build linux

package collector

import (
	"context"
	"encoding/binary"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func memoryModuleFields(sizeCode uint16, extended uint32, locator, bank string, memoryType byte, speed uint16) []byte {
	fields := make([]byte, 0x24)
	binary.LittleEndian.PutUint16(fields[0x08:0x0A], sizeCode)
	fields[0x0C] = 1
	fields[0x0D] = 2
	fields[0x0E] = memoryType
	binary.LittleEndian.PutUint16(fields[0x11:0x13], speed)
	binary.LittleEndian.PutUint32(fields[0x18:0x1C], extended)
	if locator == "" {
		fields[0x0C] = 0
	}
	if bank == "" {
		fields[0x0D] = 0
	}
	return fields
}

func TestParseSMBIOSMemoryType17SizesAndMissingStrings(t *testing.T) {
	var table []byte
	// Structure with no strings must consume the double NUL and continue.
	table = append(table, smbiosStructure(0, 0, make([]byte, 0x0e))...)
	table = append(table, smbiosStructure(17, 1, memoryModuleFields(0x0400, 0, "DIMM_A1", "", 0x22, 5600))...)
	table = append(table, smbiosStructure(17, 2, memoryModuleFields(0x8400, 0, "DIMM_A2", "", 0x20, 0))...)
	table = append(table, smbiosStructure(17, 3, memoryModuleFields(0x7fff, 65536, "DIMM_B1", "", 0x22, 4800))...)
	table = append(table, smbiosStructure(17, 4, memoryModuleFields(0xffff, 0, "DIMM_B2", "", 0xee, 0),
		"DIMM_B2")...)
	// Empty slot must be skipped.
	table = append(table, smbiosStructure(17, 5, memoryModuleFields(0, 0, "DIMM_EMPTY", "", 0x22, 3200),
		"EMPTY")...)
	// Module with valid size and no strings/fields is real memory.
	table = append(table, smbiosStructure(17, 6, memoryModuleFields(0x0200, 0, "", "", 0, 0))...)
	// Truncated/invalid extended size still keeps the slot module, and must
	// not drop the following module.
	table = append(table, smbiosStructure(17, 7, memoryModuleFields(0x7fff, 0, "DIMM_C1", "", 0x21, 0), "DIMM_C1")...)
	table = append(table, smbiosStructure(17, 8, memoryModuleFields(0x0100, 0, "DIMM_C2", "BANK 0", 0x1a, 2666),
		"DIMM_C2", "BANK 0")...)
	table = append(table, smbiosStructure(127, 0xffff, nil)...)

	facts := parseSMBIOSTable(table)
	if len(facts.MemoryModules) != 7 {
		t.Fatalf("modules = %d, want 7: %+v", len(facts.MemoryModules), facts.MemoryModules)
	}
	checkSize := func(index int, want int64) {
		t.Helper()
		module := facts.MemoryModules[index]
		if module.SizeBytes == nil || *module.SizeBytes != want {
			t.Fatalf("module %d (%v) size = %v, want %d", index, module.Locator, module.SizeBytes, want)
		}
	}
	checkSize(0, 1024*1024*1024)
	checkSize(1, 1024*1024) // 1024 KiB
	checkSize(2, 64*1024*1024*1024)
	if facts.MemoryModules[3].SizeBytes != nil || facts.MemoryModules[3].Locator == nil ||
		*facts.MemoryModules[3].Locator != "DIMM_B2" || facts.MemoryModules[3].Type != nil {
		t.Fatalf("unknown-size module must keep slot without inventing size/type: %+v", facts.MemoryModules[3])
	}
	checkSize(4, 512*1024*1024)
	// Module 5 is the invalid extended-size slot DIMM_C1.
	if facts.MemoryModules[5].SizeBytes != nil || derefString(facts.MemoryModules[5].Locator) != "DIMM_C1" {
		t.Fatalf("invalid extended module = %+v", facts.MemoryModules[5])
	}
	checkSize(6, 256*1024*1024)
	if got := derefString(facts.MemoryModules[6].Bank); got != "BANK 0" {
		t.Fatalf("bank = %q", got)
	}
	if facts.MemoryModules[6].Manufacturer != nil || facts.MemoryModules[6].SerialNumber != nil {
		t.Fatalf("missing manufacturer/serial must stay nil: %+v", facts.MemoryModules[6])
	}
	if facts.MemoryModules[0].Manufacturer != nil || facts.MemoryModules[0].SerialNumber != nil ||
		facts.MemoryModules[0].Type == nil || *facts.MemoryModules[0].Type != "DDR5" {
		t.Fatalf("module without strings incorrect: %+v", facts.MemoryModules[0])
	}
}

func TestSMBIOSHelperAtomicResultAndFreshness(t *testing.T) {
	root := t.TempDir()
	paths := smbiosPaths{
		request:   filepath.Join(root, "request"),
		dmi:       filepath.Join(root, "dmi"),
		resultDir: filepath.Join(root, "result"),
		result:    filepath.Join(root, "result", "result.json"),
	}
	if err := os.WriteFile(paths.dmi, testSMBIOSTable(), 0600); err != nil {
		t.Fatal(err)
	}
	nonce := "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	if err := os.WriteFile(paths.request, []byte("smbios-v1:"+nonce+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if code := runSMBIOSCollectorAt(paths, -1); code != 0 {
		t.Fatalf("collector exit = %d", code)
	}
	result, ok := readSMBIOSResultFile(paths.result)
	if !ok || !result.Available || result.Nonce != nonce || len(result.Modules) != 1 {
		t.Fatalf("result = %+v ok=%v", result, ok)
	}
	info, err := os.Stat(paths.result)
	if err != nil || info.Mode().Perm() != 0640 {
		t.Fatalf("result mode = %v err=%v", info, err)
	}
	if _, err := os.Stat(paths.request); !os.IsNotExist(err) {
		t.Fatalf("processed request was not removed: %v", err)
	}
	// Same request nonce is idempotent even if a client retries the request.
	if err := os.WriteFile(paths.request, []byte("smbios-v1:"+nonce+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if code := runSMBIOSCollectorAt(paths, -1); code != 0 {
		t.Fatalf("repeat exit = %d", code)
	}
	if resultAgain, ok := readSMBIOSResultFile(paths.result); !ok || resultAgain.Nonce != nonce {
		t.Fatalf("repeat result = %+v ok=%v", resultAgain, ok)
	}
	// New nonce with unavailable DMI returns a fresh diagnostic result.
	if err := os.Remove(paths.dmi); err != nil {
		t.Fatal(err)
	}
	nonce2 := "abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789"
	if err := os.WriteFile(paths.request, []byte("smbios-v1:"+nonce2+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if code := runSMBIOSCollectorAt(paths, -1); code != 0 {
		t.Fatalf("unavailable exit = %d", code)
	}
	result, ok = readSMBIOSResultFile(paths.result)
	if !ok || result.Available || result.Nonce != nonce2 || result.ErrorCode != "dmi_unavailable" {
		t.Fatalf("unavailable result = %+v ok=%v", result, ok)
	}
	// Symlink request must be rejected rather than followed.
	if err := os.Remove(paths.request); err != nil && !os.IsNotExist(err) {
		t.Fatal(err)
	}
	target := filepath.Join(root, "target")
	if err := os.WriteFile(target, []byte("smbios-v1:"+nonce+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, paths.request); err != nil {
		t.Fatal(err)
	}
	if code := runSMBIOSCollectorAt(paths, -1); code == 0 {
		t.Fatal("symlink request accepted")
	}
}

func TestSMBIOSHelperClientExchangeAndFailure(t *testing.T) {
	root := t.TempDir()
	previousPaths, previousWait := activeSMBIOSPaths, smbiosWaitTimeout
	activeSMBIOSPaths = smbiosPaths{
		request:   filepath.Join(root, "request"),
		dmi:       filepath.Join(root, "dmi"),
		resultDir: filepath.Join(root, "result"),
		result:    filepath.Join(root, "result", "result.json"),
	}
	smbiosWaitTimeout = time.Second
	defer func() { activeSMBIOSPaths, smbiosWaitTimeout = previousPaths, previousWait }()
	if err := os.WriteFile(activeSMBIOSPaths.dmi, testSMBIOSTable(), 0600); err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		deadline := time.Now().Add(2 * time.Second)
		for time.Now().Before(deadline) {
			if _, err := readSMBIOSRequest(activeSMBIOSPaths.request); err == nil {
				_ = runSMBIOSCollectorAt(activeSMBIOSPaths, -1)
				return
			}
			time.Sleep(10 * time.Millisecond)
		}
	}()
	modules, available, err := requestSMBIOSModules(context.Background())
	if err != nil || !available || len(modules) != 1 || derefString(modules[0].Locator) != "DIMM0" {
		t.Fatalf("modules=%+v available=%v err=%v", modules, available, err)
	}
	<-done
	// Unavailable DMI response is surfaced as an error without modules.
	if err := os.Remove(activeSMBIOSPaths.dmi); err != nil {
		t.Fatal(err)
	}
	go func() {
		for attempt := 0; attempt < 100; attempt++ {
			if _, err := readSMBIOSRequest(activeSMBIOSPaths.request); err == nil {
				_ = runSMBIOSCollectorAt(activeSMBIOSPaths, -1)
				return
			}
			time.Sleep(10 * time.Millisecond)
		}
	}()
	smbiosWaitTimeout = 300 * time.Millisecond
	if _, _, err := requestSMBIOSModules(context.Background()); err == nil {
		t.Fatal("unavailable helper result accepted")
	} else if errors.Is(err, context.Canceled) {
		t.Fatal("unexpected cancellation")
	}
}

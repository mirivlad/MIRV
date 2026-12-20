package collector

import (
	"encoding/binary"
	"encoding/hex"
	"strings"
)

func testEDID() []byte {
	raw := make([]byte, 128)
	copy(raw[0:8], []byte{0x00, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x00})
	// PNP manufacturer "DEL" -> Dell.
	binary.BigEndian.PutUint16(raw[8:10], (4<<10)|(5<<5)|12)
	binary.LittleEndian.PutUint16(raw[10:12], 0x240A)
	binary.LittleEndian.PutUint32(raw[12:16], 0x11223344)
	raw[16] = 10
	raw[17] = 35 // 2025
	raw[18] = 1
	raw[19] = 3
	raw[20] = 0x80
	raw[21] = 52
	raw[22] = 30
	raw[23] = 120
	// Detailed timing descriptor 0 is zero so the model descriptor can be at 54.
	descriptor := raw[54:72]
	descriptor[3] = 0xfc
	copy(descriptor[5:18], []byte("ED240"))
	for index := 5; index < 12; index++ {
		descriptor[5+index] = ' '
	}
	descriptor[5+12] = 0x0a
	raw[127] = byte(256 - int(sumBytes(raw[:127])%256))
	return raw
}

func sumBytes(data []byte) int {
	total := 0
	for _, value := range data {
		total += int(value)
	}
	return total
}

func smbiosStructure(structureType byte, handle uint16, fields []byte, stringsList ...string) []byte {
	length := 4 + len(fields)
	out := []byte{structureType, byte(length), byte(handle), byte(handle >> 8)}
	out = append(out, fields...)
	for _, value := range stringsList {
		out = append(out, []byte(value)...)
		out = append(out, 0)
	}
	out = append(out, 0)
	return out
}

func testSMBIOSTable() []byte {
	var table []byte

	biosFields := make([]byte, 0x0e)
	biosFields[0x00] = 1 // vendor
	biosFields[0x01] = 2 // version
	biosFields[0x04] = 3 // release date
	table = append(table, smbiosStructure(0, 0, biosFields, "Example BIOS Vendor", "1.2.3", "04/15/2025")...)

	systemFields := make([]byte, 0x17)
	systemFields[0x00] = 1 // manufacturer
	systemFields[0x01] = 2 // product
	systemFields[0x02] = 3 // version
	systemFields[0x03] = 4 // serial
	systemFields[0x15] = 5 // SKU
	systemFields[0x16] = 6 // family
	uuid, _ := hex.DecodeString("4f9d2a7c3b1e4d8aa6c52e7b9d0f1a3c")
	copy(systemFields[0x04:0x14], uuid)
	swapSMBIOSUUID(systemFields[0x04:0x14])
	table = append(table, smbiosStructure(1, 1, systemFields,
		"Example Systems", "LabBox 64", "B1", "ARM-LAB-0001", "LB64", "LabBox")...)

	boardFields := make([]byte, 0x0d)
	boardFields[0x00] = 1
	boardFields[0x01] = 2
	boardFields[0x02] = 3
	boardFields[0x03] = 4
	boardFields[0x04] = 5 // placeholder asset tag
	table = append(table, smbiosStructure(2, 2, boardFields,
		"Example Boards", "LB-MB", "A1", "MB-SN-0001", "To Be Filled By O.E.M.")...)

	chassisFields := make([]byte, 0x0a)
	chassisFields[0x00] = 1
	chassisFields[0x01] = 23
	chassisFields[0x02] = 2
	chassisFields[0x03] = 3
	chassisFields[0x04] = 4
	table = append(table, smbiosStructure(3, 3, chassisFields,
		"Example Systems", "1.0", "CHASSIS-SN-0001", "LAB-01")...)

	cpuFields := make([]byte, 0x24)
	cpuFields[0x00] = 1
	cpuFields[0x03] = 2
	cpuFields[0x0c] = 3
	binary.LittleEndian.PutUint16(cpuFields[0x10:0x12], 2500)
	binary.LittleEndian.PutUint16(cpuFields[0x12:0x14], 2500)
	cpuFields[0x1c] = 4
	cpuFields[0x1d] = 5
	cpuFields[0x1f] = 4
	cpuFields[0x21] = 8
	table = append(table, smbiosStructure(4, 4, cpuFields,
		"CPU0", "ExampleCPU", "Example Xeon 8-core", "CPU-SN-0001", "To Be Filled By O.E.M.")...)

	dimmFields := make([]byte, 0x24)
	binary.LittleEndian.PutUint16(dimmFields[0x08:0x0a], 0x4000) // 16384 MB
	dimmFields[0x0c] = 1
	dimmFields[0x0d] = 2
	dimmFields[0x0e] = 0x22 // DDR5
	binary.LittleEndian.PutUint16(dimmFields[0x11:0x13], 6400)
	dimmFields[0x13] = 3
	dimmFields[0x14] = 4
	dimmFields[0x15] = 5
	dimmFields[0x16] = 6
	table = append(table, smbiosStructure(17, 5, dimmFields,
		"DIMM0", "BANK 0", "ExampleMemory", "ARM-DIMM-0001", "DIMM-ASSET-1", "EM-LPDDR5-16G")...)

	emptyDIMM := make([]byte, 0x24)
	emptyDIMM[0x0c] = 1
	table = append(table, smbiosStructure(17, 6, emptyDIMM, "NO DIMM")...)

	endFields := make([]byte, 0)
	table = append(table, smbiosStructure(127, 0xffff, endFields)...)
	return table
}

func swapSMBIOSUUID(raw []byte) {
	if len(raw) < 16 {
		return
	}
	raw[0], raw[3] = raw[3], raw[0]
	raw[1], raw[2] = raw[2], raw[1]
	raw[4], raw[5] = raw[5], raw[4]
	raw[6], raw[7] = raw[7], raw[6]
}

func testCPUInfo() string {
	var builder strings.Builder
	for index := 0; index < 8; index++ {
		if index > 0 {
			builder.WriteString("\n")
		}
		builder.WriteString("processor\t: ")
		builder.WriteString(itoa(index))
		builder.WriteString("\nvendor_id\t: GenuineIntel\nmodel name\t: Example Xeon 8-core\nphysical id\t: 0\ncpu cores\t: 4\ncpu MHz\t\t: 2500.000\nflags\t\t: fpu vme de\n")
	}
	return builder.String()
}

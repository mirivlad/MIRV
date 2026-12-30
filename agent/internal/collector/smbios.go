package collector

import (
	"encoding/binary"

	"github.com/mirivlad/MIRV/agent/internal/protocol"
)

type smbiosFacts struct {
	Present       bool
	SystemVendor  *string
	SystemModel   *string
	SystemVersion *string
	SMBIOS        *protocol.SMBIOSSection
	BIOS          *protocol.BIOSSection
	Baseboard     *protocol.BaseboardSection
	Chassis       *protocol.ChassisSection
	CPU           []protocol.CPUSocket
	MemoryModules []protocol.MemoryModule
}

func parseSMBIOSTable(table []byte) smbiosFacts {
	var facts smbiosFacts
	for offset := 0; offset+4 <= len(table); {
		structureType := table[offset]
		length := int(table[offset+1])
		if length < 4 || offset+length > len(table) {
			break
		}
		formatted := table[offset : offset+length]
		stringsStart := offset + length
		var strings []string
		cursor := stringsStart
		if cursor < len(table) && table[cursor] == 0 {
			// A structure without strings is terminated by two NUL bytes.
			cursor++
			if cursor < len(table) && table[cursor] == 0 {
				cursor++
			}
		} else {
			for cursor < len(table) {
				end := cursor
				for end < len(table) && table[end] != 0 {
					end++
				}
				if end == cursor {
					cursor = end + 1
					break
				}
				if end >= len(table) {
					cursor = len(table)
					break
				}
				strings = append(strings, string(table[cursor:end]))
				cursor = end + 1
			}
		}
		next := cursor
		if next <= offset {
			break
		}
		getString := func(index byte) string {
			if index == 0 || int(index) > len(strings) {
				return ""
			}
			return strings[int(index)-1]
		}
		facts.Present = true
		switch structureType {
		case 0:
			if len(formatted) > 0x08 {
				facts.BIOS = &protocol.BIOSSection{
					Vendor:      cleanShort(getString(formatted[0x04])),
					Version:     cleanShort(getString(formatted[0x05])),
					ReleaseDate: normalizeDate(getString(formatted[0x08])),
				}
			}
		case 1:
			if len(formatted) > 0x07 {
				manufacturer := cleanShort(getString(formatted[0x04]))
				product := cleanShort(getString(formatted[0x05]))
				version := cleanShort(getString(formatted[0x06]))
				facts.SystemVendor = manufacturer
				facts.SystemModel = product
				facts.SystemVersion = version
				section := &protocol.SMBIOSSection{
					Manufacturer: manufacturer,
					ProductName:  product,
					SerialNumber: cleanShort(getString(formatted[0x07])),
				}
				if len(formatted) >= 0x18 {
					section.UUID = smbiosUUID(formatted[0x08:0x18])
				}
				if len(formatted) > 0x19 {
					section.SKU = cleanShort(getString(formatted[0x19]))
				}
				if len(formatted) > 0x1A {
					section.Family = cleanShort(getString(formatted[0x1A]))
				}
				facts.SMBIOS = section
			}
		case 2:
			if len(formatted) > 0x08 {
				facts.Baseboard = &protocol.BaseboardSection{
					Manufacturer: cleanShort(getString(formatted[0x04])),
					Product:      cleanShort(getString(formatted[0x05])),
					Version:      cleanShort(getString(formatted[0x06])),
					SerialNumber: cleanShort(getString(formatted[0x07])),
					AssetTag:     cleanShort(getString(formatted[0x08])),
				}
			}
		case 3:
			if len(formatted) > 0x08 {
				chassis := &protocol.ChassisSection{
					Manufacturer: cleanShort(getString(formatted[0x04])),
					Type:         chassisType(formatted[0x05] & 0x7f),
					SerialNumber: cleanShort(getString(formatted[0x07])),
					AssetTag:     cleanShort(getString(formatted[0x08])),
				}
				facts.Chassis = chassis
			}
		case 4:
			if len(formatted) > 0x10 && len(facts.CPU) < 64 {
				socket := protocol.CPUSocket{
					Socket: cleanShort(getString(formatted[0x04])),
					Model:  cleanShort(getString(formatted[0x10])),
					Vendor: cleanShort(getString(formatted[0x07])),
				}
				if len(formatted) > 0x16 {
					if speed := binary.LittleEndian.Uint16(formatted[0x16:0x18]); speed > 0 {
						socket.FrequencyMHz = floatPtr(float64(speed))
					} else if len(formatted) > 0x14 {
						if speed := binary.LittleEndian.Uint16(formatted[0x14:0x16]); speed > 0 {
							socket.FrequencyMHz = floatPtr(float64(speed))
						}
					}
				}
				if len(formatted) > 0x20 {
					socket.SerialNumber = cleanShort(getString(formatted[0x20]))
				}
				if len(formatted) > 0x21 {
					socket.AssetTag = cleanShort(getString(formatted[0x21]))
				}
				if len(formatted) > 0x23 {
					if cores := int(formatted[0x23]); cores > 0 && cores != 0xff {
						socket.Cores = intPtr(cores)
					}
				}
				if len(formatted) > 0x25 {
					if threads := int(formatted[0x25]); threads > 0 && threads != 0xff {
						socket.Threads = intPtr(threads)
					}
				}
				if socket.Model != nil || socket.Vendor != nil || socket.Cores != nil || socket.Threads != nil {
					facts.CPU = append(facts.CPU, socket)
				}
			}
		case 17:
			if len(formatted) > 0x1A && len(facts.MemoryModules) < 256 {
				sizeCode := binary.LittleEndian.Uint16(formatted[0x0C:0x0E])
				if sizeCode == 0 {
					// Empty DIMM slot.
					break
				}
				var sizeBytes *int64
				validSize := false
				switch {
				case sizeCode == 0xffff:
					// Unknown size; keep a real module if it has identity fields.
				case sizeCode == 0x7fff:
					if len(formatted) >= 0x20 {
						if extended := uint64(binary.LittleEndian.Uint32(formatted[0x1C:0x20]) & 0x7fffffff); extended > 0 && extended <= 1<<20 {
							if bytes := extended * 1024 * 1024; bytes <= 1<<62 {
								sizeBytes = int64Ptr(int64(bytes))
								validSize = true
							}
						}
					}
				case sizeCode&0x8000 != 0:
					if kib := uint64(sizeCode & 0x7fff); kib > 0 && kib*1024 <= 1<<62 {
						sizeBytes = int64Ptr(int64(kib * 1024))
						validSize = true
					}
				default:
					if mb := uint64(sizeCode); mb > 0 && mb <= 1<<20 {
						if bytes := mb * 1024 * 1024; bytes <= 1<<62 {
							sizeBytes = int64Ptr(int64(bytes))
							validSize = true
						}
					}
				}
				module := protocol.MemoryModule{
					Locator:      cleanShort(getString(formatted[0x10])),
					Bank:         cleanShort(getString(formatted[0x11])),
					Type:         memoryType(formatted[0x12]),
					Manufacturer: cleanShort(getString(formatted[0x17])),
					SerialNumber: cleanShort(getString(formatted[0x18])),
					AssetTag:     cleanShort(getString(formatted[0x19])),
					PartNumber:   cleanShort(getString(formatted[0x1A])),
					SizeBytes:    sizeBytes,
				}
				if speed := binary.LittleEndian.Uint16(formatted[0x15:0x17]); speed > 0 {
					module.SpeedMTS = int64Ptr(int64(speed))
				} else if len(formatted) >= 0x22 {
					if speed := binary.LittleEndian.Uint16(formatted[0x20:0x22]); speed > 0 {
						module.SpeedMTS = int64Ptr(int64(speed))
					}
				}
				hasFields := module.Locator != nil || module.Bank != nil || module.Type != nil ||
					module.Manufacturer != nil || module.SerialNumber != nil || module.AssetTag != nil ||
					module.PartNumber != nil || module.SpeedMTS != nil
				if validSize || hasFields {
					facts.MemoryModules = append(facts.MemoryModules, module)
				}
			}
		}
		offset = next
		if structureType == 127 {
			break
		}
	}
	return facts
}

func chassisType(value byte) *string {
	names := map[byte]string{
		1: "Other", 2: "Unknown", 3: "Desktop", 4: "Low Profile Desktop", 5: "Pizza Box",
		6: "Mini Tower", 7: "Tower", 8: "Portable", 9: "Laptop", 10: "Notebook",
		11: "Hand Held", 12: "Docking Station", 13: "All in One", 14: "Sub Notebook",
		15: "Space-saving", 16: "Lunch Box", 17: "Main Server Chassis", 18: "Expansion Chassis",
		19: "SubChassis", 20: "Bus Expansion Chassis", 21: "Peripheral Chassis",
		22: "Storage Chassis", 23: "Rack Mount Chassis", 24: "Sealed-case PC",
		25: "Multi-system Chassis", 26: "CompactPCI", 27: "AdvancedTCA", 28: "Blade",
		29: "Blade Enclosure", 30: "Tablet", 31: "Convertible", 32: "Detachable",
		33: "IoT Gateway", 34: "Embedded PC", 35: "Mini PC", 36: "Stick PC",
	}
	if name, ok := names[value]; ok {
		return &name
	}
	return nil
}

func memoryType(value byte) *string {
	names := map[byte]string{
		0x01: "Other", 0x03: "DRAM", 0x04: "EDRAM", 0x05: "VRAM", 0x06: "SRAM",
		0x07: "RAM", 0x08: "ROM", 0x09: "Flash", 0x0A: "EEPROM", 0x0B: "FEPROM",
		0x0C: "EPROM", 0x0D: "CDRAM", 0x0E: "3DRAM", 0x0F: "SDRAM", 0x10: "SGRAM",
		0x11: "RDRAM", 0x12: "DDR", 0x13: "DDR2", 0x14: "DDR2 FB-DIMM", 0x18: "DDR3",
		0x19: "FBD2", 0x1A: "DDR4", 0x1B: "LPDDR", 0x1C: "LPDDR2", 0x1D: "LPDDR3",
		0x1E: "LPDDR4", 0x1F: "Logical non-volatile device", 0x20: "HBM", 0x21: "HBM2",
		0x22: "DDR5", 0x23: "LPDDR5", 0x24: "HBM3",
	}
	if name, ok := names[value]; ok && value != 0x01 && value != 0x02 {
		return &name
	}
	return nil
}

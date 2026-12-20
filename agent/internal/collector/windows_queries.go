package collector

import (
	"bytes"
	"encoding/json"
	"strconv"
	"strings"
	"time"
)

const windowsWMIPrefix = `$ErrorActionPreference='Stop'; function MIRVQ($c){ if (Get-Command Get-CimInstance -ErrorAction SilentlyContinue) { Get-CimInstance -ClassName $c } else { Get-WmiObject -Class $c } }; `

// Each script is fixed and contains a MIRV_WMI_<key> marker so fixture tests
// can feed captured synthetic command output without running PowerShell.
var windowsWMIScripts = map[string]string{
	"system": windowsWMIPrefix + `# MIRV_WMI_system
MIRVQ Win32_ComputerSystem | Select-Object Manufacturer,Model,Name,Domain,PartOfDomain,TotalPhysicalMemory,SystemFamily,HypervisorPresent | ConvertTo-Json -Depth 4 -Compress`,
	"product": windowsWMIPrefix + `# MIRV_WMI_product
MIRVQ Win32_ComputerSystemProduct | Select-Object Vendor,Name,Version,IdentifyingNumber,UUID,SKUNumber,AssetTag | ConvertTo-Json -Depth 4 -Compress`,
	"bios": windowsWMIPrefix + `# MIRV_WMI_bios
MIRVQ Win32_BIOS | Select-Object Manufacturer,SMBIOSBIOSVersion,ReleaseDate,SerialNumber | ConvertTo-Json -Depth 4 -Compress`,
	"baseboard": windowsWMIPrefix + `# MIRV_WMI_baseboard
MIRVQ Win32_BaseBoard | Select-Object Manufacturer,Product,Version,SerialNumber | ConvertTo-Json -Depth 4 -Compress`,
	"chassis": windowsWMIPrefix + `# MIRV_WMI_chassis
MIRVQ Win32_SystemEnclosure | Select-Object Manufacturer,ChassisTypes,SerialNumber,SMBIOSAssetTag,Version,SKU | ConvertTo-Json -Depth 4 -Compress`,
	"cpu": windowsWMIPrefix + `# MIRV_WMI_cpu
MIRVQ Win32_Processor | Select-Object SocketDesignation,Name,Manufacturer,NumberOfCores,NumberOfLogicalProcessors,MaxClockSpeed,SerialNumber,AssetTag | ConvertTo-Json -Depth 4 -Compress`,
	"memory": windowsWMIPrefix + `# MIRV_WMI_memory
MIRVQ Win32_PhysicalMemory | Select-Object DeviceLocator,BankLabel,Capacity,SMBIOSMemoryType,MemoryType,Speed,ConfiguredClockSpeed,Manufacturer,PartNumber,SerialNumber,AssetTag | ConvertTo-Json -Depth 4 -Compress`,
	"gpus": windowsWMIPrefix + `# MIRV_WMI_gpus
MIRVQ Win32_VideoController | Select-Object Name,AdapterCompatibility,PNPDeviceID | ConvertTo-Json -Depth 4 -Compress`,
	"nics": windowsWMIPrefix + `# MIRV_WMI_nics
MIRVQ Win32_NetworkAdapter | Where-Object { $_.NetConnectionID } | Select-Object NetConnectionID,Name,MACAddress,PermanentAddress,PhysicalAdapter,PNPDeviceID | ConvertTo-Json -Depth 3 -Compress`,
	"tpm": windowsWMIPrefix + `# MIRV_WMI_tpm
try { if (Get-Command Get-CimInstance -ErrorAction SilentlyContinue) { Get-CimInstance -Namespace root/cimv2/security/microsofttpm -ClassName Win32_Tpm -ErrorAction Stop | Select-Object IsEnabled_InitialValue,SpecVersion | ConvertTo-Json -Compress } else { Get-WmiObject -Namespace root/cimv2/security/microsofttpm -Class Win32_Tpm -ErrorAction Stop | Select-Object IsEnabled_InitialValue,SpecVersion | ConvertTo-Json -Compress } } catch { '[]' }`,
	"physical_disks": windowsWMIPrefix + `# MIRV_WMI_physical_disks
try { Get-CimInstance -Namespace root/Microsoft/Windows/Storage -ClassName MSFT_PhysicalDisk -ErrorAction Stop | Select-Object FriendlyName,SerialNumber,MediaType,BusType,Size | ConvertTo-Json -Depth 3 -Compress } catch { '[]' }`,
	"disks": windowsWMIPrefix + `# MIRV_WMI_disks
$items = @();
if (Get-Command Get-CimInstance -ErrorAction SilentlyContinue) {
  foreach ($d in (MIRVQ Win32_DiskDrive)) {
    $vols = @();
    foreach ($p in (Get-CimAssociatedInstance -InputObject $d -ResultClassName Win32_DiskPartition -ErrorAction SilentlyContinue)) {
      foreach ($l in (Get-CimAssociatedInstance -InputObject $p -ResultClassName Win32_LogicalDisk -ErrorAction SilentlyContinue)) {
        $vols += [pscustomobject]@{Name=$l.DeviceID; FileSystem=$l.FileSystem; CapacityBytes=$l.Size}
      }
    }
    $items += [pscustomobject]@{Model=$d.Model; SerialNumber=$d.SerialNumber; Size=$d.Size; InterfaceType=$d.InterfaceType; MediaType=$d.MediaType; FirmwareRevision=$d.FirmwareRevision; PNPDeviceID=$d.PNPDeviceID; Volumes=$vols}
  }
} else {
  foreach ($d in (MIRVQ Win32_DiskDrive)) {
    $items += [pscustomobject]@{Model=$d.Model; SerialNumber=$d.SerialNumber; Size=$d.Size; InterfaceType=$d.InterfaceType; MediaType=$d.MediaType; FirmwareRevision=$d.FirmwareRevision; PNPDeviceID=$d.PNPDeviceID; Volumes=@()}
  }
}
$items | ConvertTo-Json -Depth 6 -Compress`,
}

func decodeWindowsObjects(raw []byte) []map[string]any {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || string(trimmed) == "null" {
		return nil
	}
	if trimmed[0] != '[' {
		trimmed = append(append([]byte{'['}, trimmed...), ']')
	}
	decoder := json.NewDecoder(bytes.NewReader(trimmed))
	decoder.UseNumber()
	var values []any
	if err := decoder.Decode(&values); err != nil {
		return nil
	}
	objects := make([]map[string]any, 0, len(values))
	for _, value := range values {
		if object, ok := value.(map[string]any); ok {
			objects = append(objects, object)
		}
	}
	return objects
}

func windowsLookup(object map[string]any, keys ...string) (any, bool) {
	for _, key := range keys {
		if value, ok := object[key]; ok && value != nil {
			return value, true
		}
	}
	for _, key := range keys {
		for existing, value := range object {
			if strings.EqualFold(existing, key) && value != nil {
				return value, true
			}
		}
	}
	return nil, false
}

func windowsText(object map[string]any, keys ...string) string {
	value, ok := windowsLookup(object, keys...)
	if !ok {
		return ""
	}
	switch typed := value.(type) {
	case string:
		return typed
	case json.Number:
		return typed.String()
	case float64:
		return formatFloat(typed)
	default:
		return ""
	}
}

func formatFloat(value float64) string {
	formatted := strconv.FormatFloat(value, 'f', -1, 64)
	if strings.Contains(formatted, ".") {
		formatted = strings.TrimRight(strings.TrimRight(formatted, "0"), ".")
	}
	return formatted
}

func windowsUint(object map[string]any, keys ...string) uint64 {
	value, ok := windowsLookup(object, keys...)
	if !ok {
		return 0
	}
	switch typed := value.(type) {
	case json.Number:
		if number, err := typed.Int64(); err == nil && number > 0 {
			return uint64(number)
		}
		if number, err := typed.Float64(); err == nil && number > 0 {
			return uint64(number)
		}
	case string:
		if number, ok := parseUnsigned(typed); ok {
			return number
		}
	case float64:
		if typed > 0 {
			return uint64(typed)
		}
	}
	return 0
}

func windowsBool(object map[string]any, keys ...string) (bool, bool) {
	value, ok := windowsLookup(object, keys...)
	if !ok {
		return false, false
	}
	switch typed := value.(type) {
	case bool:
		return typed, true
	case json.Number:
		number, err := typed.Int64()
		if err == nil {
			return number != 0, true
		}
	}
	return false, false
}

func windowsList(object map[string]any, key string) []any {
	value, ok := windowsLookup(object, key)
	if !ok {
		return nil
	}
	switch typed := value.(type) {
	case []any:
		return typed
	case map[string]any:
		return []any{typed}
	default:
		return []any{value}
	}
}

func windowsUintList(object map[string]any, key string) []uint64 {
	var out []uint64
	for _, item := range windowsList(object, key) {
		switch typed := item.(type) {
		case json.Number:
			if number, err := typed.Int64(); err == nil && number > 0 {
				out = append(out, uint64(number))
			}
		case float64:
			if typed > 0 {
				out = append(out, uint64(typed))
			}
		case string:
			if number, ok := parseUnsigned(typed); ok && number > 0 {
				out = append(out, number)
			}
		}
	}
	return out
}

func windowsStringList(object map[string]any, key string) []string {
	var out []string
	for _, item := range windowsList(object, key) {
		switch typed := item.(type) {
		case string:
			if strings.TrimSpace(typed) != "" {
				out = append(out, typed)
			}
		case json.Number:
			out = append(out, typed.String())
		}
	}
	return out
}

func windowsRegistryText(source platformSource, path, name string) string {
	value, ok := source.registryValue(path, name)
	if !ok {
		return ""
	}
	if value.Kind == "multi" && len(value.Strings) > 0 {
		return value.Strings[0]
	}
	if value.Kind == "string" {
		return value.String
	}
	return ""
}

func windowsRegistryDate(source platformSource, path, name string) *string {
	value, ok := source.registryValue(path, name)
	if !ok {
		return nil
	}
	if value.Kind == "dword" || value.Kind == "qword" {
		if value.Uint64 > 0 && value.Uint64 < 1<<40 {
			date := time.Unix(int64(value.Uint64), 0).UTC().Format("2006-01-02")
			return &date
		}
		return nil
	}
	if value.Kind == "string" {
		return normalizeDate(value.String)
	}
	return nil
}

func parseCIMDate(raw string) *time.Time {
	value := strings.TrimSpace(raw)
	if value == "" {
		return nil
	}
	if strings.HasPrefix(value, "/Date(") {
		end := strings.Index(value, ")/")
		if end < 0 {
			end = strings.IndexByte(value, ')')
		}
		if end > 6 {
			if milliseconds, ok := parseUnsigned(value[6:end]); ok {
				parsed := time.Unix(0, int64(milliseconds)*int64(time.Millisecond)).UTC()
				return &parsed
			}
		}
	}
	if len(value) >= 14 {
		if parsed, err := time.Parse("20060102150405", value[:14]); err == nil {
			utc := parsed.UTC()
			return &utc
		}
	}
	for _, layout := range []string{time.RFC3339, "2006-01-02T15:04:05", "2006-01-02"} {
		if parsed, err := time.Parse(layout, value); err == nil {
			utc := parsed.UTC()
			return &utc
		}
	}
	return nil
}

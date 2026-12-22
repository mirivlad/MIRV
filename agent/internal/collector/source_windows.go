//go:build windows

package collector

import (
	"context"
	"net"
	"os"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/windows/registry"
)

const maxRegistryValueBytes = 64 << 10

type windowsSource struct{}

func newNativeSource() platformSource { return windowsSource{} }

func (windowsSource) readFile(string) ([]byte, error)  { return nil, errUnsupported }
func (windowsSource) readDir(string) ([]string, error) { return nil, errUnsupported }
func (windowsSource) exists(string) bool               { return false }
func (windowsSource) readlink(string) (string, error)  { return "", errUnsupported }

func (windowsSource) command(ctx context.Context, name string, args ...string) ([]byte, error) {
	return runBoundedCommand(ctx, maxCommandBytes, name, args...)
}

func registryRoot(path string) (registry.Key, string, bool) {
	trimmed := strings.TrimSpace(path)
	upper := strings.ToUpper(trimmed)
	switch {
	case strings.HasPrefix(upper, "HKLM\\"):
		return registry.LOCAL_MACHINE, trimmed[5:], true
	case strings.HasPrefix(upper, "HKCU\\"):
		return registry.CURRENT_USER, trimmed[5:], true
	case strings.HasPrefix(upper, "HKCR\\"):
		return registry.CLASSES_ROOT, trimmed[5:], true
	default:
		return 0, "", false
	}
}

func (source windowsSource) registryValue(path, name string) (registryValue, bool) {
	return source.registryValueContext(context.Background(), path, name)
}

func (source windowsSource) registryValueContext(ctx context.Context, path, name string) (registryValue, bool) {
	if ctx.Err() != nil {
		return registryValue{}, false
	}
	root, subkey, ok := registryRoot(path)
	if !ok {
		return registryValue{}, false
	}
	key, err := registry.OpenKey(root, subkey, registry.READ)
	if err != nil {
		return registryValue{}, false
	}
	defer key.Close()
	size, kind, err := key.GetValue(name, nil)
	if err != nil || size < 0 || size > maxRegistryValueBytes {
		return registryValue{}, false
	}
	switch kind {
	case registry.SZ, registry.EXPAND_SZ:
		text, _, err := key.GetStringValue(name)
		if err != nil {
			return registryValue{}, false
		}
		return registryValue{Kind: "string", String: text}, true
	case registry.MULTI_SZ:
		values, _, err := key.GetStringsValue(name)
		if err != nil {
			return registryValue{}, false
		}
		return registryValue{Kind: "multi", Strings: values}, true
	case registry.QWORD:
		number, _, err := key.GetIntegerValue(name)
		if err != nil {
			return registryValue{}, false
		}
		return registryValue{Kind: "qword", Uint64: number}, true
	case registry.DWORD:
		number, _, err := key.GetIntegerValue(name)
		if err != nil {
			return registryValue{}, false
		}
		return registryValue{Kind: "dword", Uint64: number}, true
	case registry.BINARY:
		data, _, err := key.GetBinaryValue(name)
		if err != nil {
			return registryValue{}, false
		}
		return registryValue{Kind: "binary", Bytes: append([]byte(nil), data...)}, true
	default:
		return registryValue{}, false
	}
}

func (source windowsSource) registrySubkeys(path string) ([]string, bool) {
	return source.registrySubkeysContext(context.Background(), path)
}

func (source windowsSource) registrySubkeysContext(ctx context.Context, path string) ([]string, bool) {
	if ctx.Err() != nil {
		return nil, false
	}
	root, subkey, ok := registryRoot(path)
	if !ok {
		return nil, false
	}
	key, err := registry.OpenKey(root, subkey, registry.READ|registry.QUERY_VALUE)
	if err != nil {
		return nil, false
	}
	defer key.Close()
	// Read at most one entry beyond the bound instead of requesting an
	// unbounded registry listing.
	names, err := key.ReadSubKeyNames(maxDirectoryEntries + 1)
	if err != nil {
		return nil, false
	}
	if len(names) > maxDirectoryEntries {
		names = names[:maxDirectoryEntries]
	}
	return names, true
}

func (windowsSource) interfaceAddresses(string) []string { return nil }

func (windowsSource) netInterfaces() ([]interfaceInfo, error) {
	interfaces, err := net.Interfaces()
	if err != nil {
		return nil, err
	}
	out := make([]interfaceInfo, 0, len(interfaces))
	for _, networkInterface := range interfaces {
		if networkInterface.Flags&net.FlagLoopback != 0 {
			continue
		}
		nameLower := strings.ToLower(networkInterface.Name)
		var virtual *bool
		if strings.Contains(nameLower, "vethernet") || strings.Contains(nameLower, "virtual") ||
			strings.Contains(nameLower, "vmware") || strings.Contains(nameLower, "hyper-v") {
			value := true
			virtual = &value
		}
		mac := networkInterface.HardwareAddr.String()
		out = append(out, interfaceInfo{
			Name:         networkInterface.Name,
			MAC:          mac,
			PermanentMAC: "",
			Type:         "ethernet",
			Virtual:      virtual,
			IPs:          interfaceAddresses(networkInterface),
		})
	}
	return out, nil
}

var (
	kernel32DLL       = syscall.NewLazyDLL("kernel32.dll")
	getTickCount64Raw = kernel32DLL.NewProc("GetTickCount64")
)

func (windowsSource) bootTime() (time.Time, bool) {
	value, _, _ := getTickCount64Raw.Call()
	if value == 0 {
		return time.Time{}, false
	}
	uptime := time.Duration(uint64(value)) * time.Millisecond
	return time.Now().UTC().Add(-uptime), true
}

func (windowsSource) env(name string) (string, bool) { return os.LookupEnv(name) }

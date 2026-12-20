package collector

import (
	"context"
	"errors"
	"os"
	"path"
	"sort"
	"strings"
	"time"
)

type fixtureCommand struct {
	output []byte
	err    error
}

type fixtureSource struct {
	files        map[string][]byte
	dirs         map[string][]string
	links        map[string]string
	paths        map[string]bool
	commands     map[string]fixtureCommand
	registry     map[string]map[string]registryValue
	registryKeys map[string][]string
	interfaces   []interfaceInfo
	boot         time.Time
	envs         map[string]string
}

func newFixtureSource() *fixtureSource {
	return &fixtureSource{
		files:        map[string][]byte{},
		dirs:         map[string][]string{},
		links:        map[string]string{},
		paths:        map[string]bool{},
		commands:     map[string]fixtureCommand{},
		registry:     map[string]map[string]registryValue{},
		registryKeys: map[string][]string{},
		envs:         map[string]string{},
	}
}

func cleanFixturePath(value string) string {
	cleaned := path.Clean("/" + strings.TrimSpace(value))
	if cleaned == "." {
		return "/"
	}
	return cleaned
}

func (source *fixtureSource) addFile(logicalPath string, content []byte) *fixtureSource {
	cleaned := cleanFixturePath(logicalPath)
	source.files[cleaned] = append([]byte(nil), content...)
	return source
}

func (source *fixtureSource) addText(logicalPath, content string) *fixtureSource {
	return source.addFile(logicalPath, []byte(content))
}

func (source *fixtureSource) addDir(logicalPath string, entries ...string) *fixtureSource {
	cleaned := cleanFixturePath(logicalPath)
	source.dirs[cleaned] = append([]string(nil), entries...)
	return source
}

func (source *fixtureSource) addLink(logicalPath, target string) *fixtureSource {
	source.links[cleanFixturePath(logicalPath)] = target
	return source
}

func (source *fixtureSource) markPath(logicalPath string) *fixtureSource {
	source.paths[cleanFixturePath(logicalPath)] = true
	return source
}

func (source *fixtureSource) addCommand(key string, output string, err error) *fixtureSource {
	source.commands[key] = fixtureCommand{output: []byte(output), err: err}
	return source
}

func (source *fixtureSource) addWMI(key, output string) *fixtureSource {
	return source.addCommand("MIRV_WMI_"+key, output, nil)
}

func normalizeRegistryPath(registryPath string) string {
	cleaned := strings.TrimRight(strings.TrimSpace(registryPath), `\`)
	for strings.Contains(cleaned, `\\`) {
		cleaned = strings.ReplaceAll(cleaned, `\\`, `\`)
	}
	return strings.ToLower(cleaned)
}

func (source *fixtureSource) addRegistryValue(registryPath, name string, value registryValue) *fixtureSource {
	key := normalizeRegistryPath(registryPath)
	if source.registry[key] == nil {
		source.registry[key] = map[string]registryValue{}
	}
	source.registry[key][strings.ToLower(strings.TrimSpace(name))] = value
	return source
}

func (source *fixtureSource) addRegistryString(registryPath, name, value string) *fixtureSource {
	return source.addRegistryValue(registryPath, name, registryValue{Kind: "string", String: value})
}

func (source *fixtureSource) addRegistryDWORD(registryPath, name string, value uint64) *fixtureSource {
	return source.addRegistryValue(registryPath, name, registryValue{Kind: "dword", Uint64: value})
}

func (source *fixtureSource) addRegistryBinary(registryPath, name string, value []byte) *fixtureSource {
	return source.addRegistryValue(registryPath, name, registryValue{Kind: "binary", Bytes: append([]byte(nil), value...)})
}

func (source *fixtureSource) addRegistryKey(registryPath string, subkeys ...string) *fixtureSource {
	source.registryKeys[normalizeRegistryPath(registryPath)] = append([]string(nil), subkeys...)
	return source
}

func (source *fixtureSource) readFile(logicalPath string) ([]byte, error) {
	cleaned := cleanFixturePath(logicalPath)
	if data, ok := source.files[cleaned]; ok {
		return append([]byte(nil), data...), nil
	}
	return nil, os.ErrNotExist
}

func (source *fixtureSource) readDir(logicalPath string) ([]string, error) {
	cleaned := cleanFixturePath(logicalPath)
	if entries, ok := source.dirs[cleaned]; ok {
		out := append([]string(nil), entries...)
		sort.Strings(out)
		return out, nil
	}
	return nil, os.ErrNotExist
}

func (source *fixtureSource) exists(logicalPath string) bool {
	cleaned := cleanFixturePath(logicalPath)
	if source.paths[cleaned] {
		return true
	}
	if _, ok := source.files[cleaned]; ok {
		return true
	}
	if _, ok := source.dirs[cleaned]; ok {
		return true
	}
	if _, ok := source.links[cleaned]; ok {
		return true
	}
	return false
}

func (source *fixtureSource) readlink(logicalPath string) (string, error) {
	cleaned := cleanFixturePath(logicalPath)
	if target, ok := source.links[cleaned]; ok {
		return target, nil
	}
	return "", os.ErrNotExist
}

func (source *fixtureSource) command(_ context.Context, name string, args ...string) ([]byte, error) {
	joined := name + " " + strings.Join(args, " ")
	for marker, result := range source.commands {
		if strings.HasPrefix(marker, "MIRV_WMI_") && strings.Contains(joined, marker) {
			return append([]byte(nil), result.output...), result.err
		}
	}
	if result, ok := source.commands[name]; ok {
		return append([]byte(nil), result.output...), result.err
	}
	return nil, errors.New("fixture command unavailable")
}

func (source *fixtureSource) registryValue(registryPath, name string) (registryValue, bool) {
	values, ok := source.registry[normalizeRegistryPath(registryPath)]
	if !ok {
		return registryValue{}, false
	}
	value, ok := values[strings.ToLower(strings.TrimSpace(name))]
	if !ok {
		return registryValue{}, false
	}
	if value.Bytes != nil {
		value.Bytes = append([]byte(nil), value.Bytes...)
	}
	if value.Strings != nil {
		value.Strings = append([]string(nil), value.Strings...)
	}
	return value, true
}

func (source *fixtureSource) registrySubkeys(registryPath string) ([]string, bool) {
	subkeys, ok := source.registryKeys[normalizeRegistryPath(registryPath)]
	if !ok {
		return nil, false
	}
	out := append([]string(nil), subkeys...)
	return out, true
}

func (source *fixtureSource) interfaceAddresses(name string) []string {
	for _, item := range source.interfaces {
		if item.Name == name {
			return append([]string(nil), item.IPs...)
		}
	}
	return nil
}

func (source *fixtureSource) netInterfaces() ([]interfaceInfo, error) {
	out := make([]interfaceInfo, 0, len(source.interfaces))
	for _, item := range source.interfaces {
		copyItem := item
		copyItem.IPs = append([]string(nil), item.IPs...)
		out = append(out, copyItem)
	}
	return out, nil
}

func (source *fixtureSource) bootTime() (time.Time, bool) {
	if source.boot.IsZero() {
		return time.Time{}, false
	}
	return source.boot, true
}

func (source *fixtureSource) env(name string) (string, bool) {
	value, ok := source.envs[name]
	return value, ok
}

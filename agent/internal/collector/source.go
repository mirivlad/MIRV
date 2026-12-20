package collector

import (
	"context"
	"errors"
	"io"
	"net"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

const (
	defaultMaxReadBytes = 16 << 20
	maxCommandBytes     = 4 << 20
	maxDirectoryEntries = 10000
)

var (
	errReadTooLarge  = errors.New("source file exceeds read bound")
	errCommandOutput = errors.New("command output exceeds bound")
	errUnsupported   = errors.New("source operation is not supported")
)

// registryValue is a bounded, non-secret registry value used by the Windows
// fixture collector. It supports only the value kinds the collectors need.
type registryValue struct {
	Kind    string
	String  string
	Strings []string
	Uint64  uint64
	Bytes   []byte
}

// interfaceInfo is one local network interface observation.
type interfaceInfo struct {
	Name         string
	MAC          string
	PermanentMAC string
	Type         string
	Virtual      *bool
	IPs          []string
}

// platformSource isolates all host reads from parsers and normalization. It
// makes every collector deterministic and fixture-injectable without
// executing host commands in tests.
type platformSource interface {
	readFile(logicalPath string) ([]byte, error)
	readDir(logicalPath string) ([]string, error)
	exists(logicalPath string) bool
	readlink(logicalPath string) (string, error)
	command(ctx context.Context, name string, args ...string) ([]byte, error)
	registryValue(path, name string) (registryValue, bool)
	registrySubkeys(path string) ([]string, bool)
	interfaceAddresses(name string) []string
	netInterfaces() ([]interfaceInfo, error)
	bootTime() (time.Time, bool)
	env(name string) (string, bool)
}

// fileSource reads a Unix-style logical tree rooted at Root. With Root "/" it
// reads the live Linux host; with a fixture directory it is fully synthetic.
type fileSource struct {
	Root         string
	MaxReadBytes int64
}

func (source *fileSource) hostPath(logicalPath string) (string, error) {
	if strings.ContainsRune(logicalPath, 0) {
		return "", errors.New("invalid source path")
	}
	cleaned := path.Clean("/" + strings.TrimSpace(logicalPath))
	relative := strings.TrimPrefix(cleaned, "/")
	root := source.Root
	if root == "" {
		root = "/"
	}
	joined := filepath.Join(root, filepath.FromSlash(relative))
	rel, err := filepath.Rel(root, joined)
	if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return "", errors.New("source path escapes root")
	}
	return joined, nil
}

func (source *fileSource) limit() int64 {
	if source.MaxReadBytes <= 0 {
		return defaultMaxReadBytes
	}
	return source.MaxReadBytes
}

func (source *fileSource) readFile(logicalPath string) ([]byte, error) {
	host, err := source.hostPath(logicalPath)
	if err != nil {
		return nil, err
	}
	file, err := os.Open(host)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	limit := source.limit()
	data, err := io.ReadAll(io.LimitReader(file, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > limit {
		return nil, errReadTooLarge
	}
	return data, nil
}

func (source *fileSource) readDir(logicalPath string) ([]string, error) {
	host, err := source.hostPath(logicalPath)
	if err != nil {
		return nil, err
	}
	entries, err := os.ReadDir(host)
	if err != nil {
		return nil, err
	}
	if len(entries) > maxDirectoryEntries {
		entries = entries[:maxDirectoryEntries]
	}
	names := make([]string, 0, len(entries))
	for _, entry := range entries {
		names = append(names, entry.Name())
	}
	sort.Strings(names)
	return names, nil
}

func (source *fileSource) exists(logicalPath string) bool {
	host, err := source.hostPath(logicalPath)
	if err != nil {
		return false
	}
	_, err = os.Stat(host)
	return err == nil
}

func (source *fileSource) readlink(logicalPath string) (string, error) {
	host, err := source.hostPath(logicalPath)
	if err != nil {
		return "", err
	}
	return os.Readlink(host)
}

func (source *fileSource) command(ctx context.Context, name string, args ...string) ([]byte, error) {
	return runBoundedCommand(ctx, maxCommandBytes, name, args...)
}

func (source *fileSource) registryValue(string, string) (registryValue, bool) {
	return registryValue{}, false
}

func (source *fileSource) registrySubkeys(string) ([]string, bool) {
	return nil, false
}

func (source *fileSource) interfaceAddresses(name string) []string {
	root := source.Root
	if root != "" && root != "/" {
		return nil
	}
	interfaces, err := net.Interfaces()
	if err != nil {
		return nil
	}
	for _, networkInterface := range interfaces {
		if networkInterface.Name != name {
			continue
		}
		return interfaceAddresses(networkInterface)
	}
	return nil
}

func (source *fileSource) netInterfaces() ([]interfaceInfo, error) {
	return nil, errUnsupported
}

func (source *fileSource) bootTime() (time.Time, bool) {
	return time.Time{}, false
}

func (source *fileSource) env(name string) (string, bool) {
	return os.LookupEnv(name)
}

func interfaceAddresses(networkInterface net.Interface) []string {
	addresses, err := networkInterface.Addrs()
	if err != nil {
		return nil
	}
	out := make([]string, 0, len(addresses))
	for _, address := range addresses {
		value := address.String()
		if slash := strings.IndexByte(value, '/'); slash >= 0 {
			value = value[:slash]
		}
		if percent := strings.IndexByte(value, '%'); percent >= 0 {
			value = value[:percent]
		}
		value = strings.TrimSpace(value)
		if value != "" && net.ParseIP(value) != nil {
			out = append(out, value)
		}
	}
	sort.Strings(out)
	return out
}

func runBoundedCommand(ctx context.Context, limit int64, name string, args ...string) ([]byte, error) {
	command := exec.CommandContext(ctx, name, args...)
	command.WaitDelay = 2 * time.Second
	stdout, err := command.StdoutPipe()
	if err != nil {
		return nil, err
	}
	command.Stderr = io.Discard
	if err := command.Start(); err != nil {
		return nil, err
	}
	data, readErr := io.ReadAll(io.LimitReader(stdout, limit+1))
	if readErr != nil || int64(len(data)) > limit {
		if command.Process != nil {
			_ = command.Process.Kill()
		}
		_ = command.Wait()
		if readErr != nil {
			return nil, readErr
		}
		return nil, errCommandOutput
	}
	if err := command.Wait(); err != nil {
		return nil, err
	}
	return data, nil
}

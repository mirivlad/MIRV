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
	return source.readFileContext(context.Background(), logicalPath)
}

func (source *fileSource) readFileContext(ctx context.Context, logicalPath string) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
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
	data := make([]byte, 0, 4096)
	buffer := make([]byte, 32*1024)
	for {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		count, readErr := file.Read(buffer)
		if count > 0 {
			if int64(len(data)+count) > limit {
				return nil, errReadTooLarge
			}
			data = append(data, buffer[:count]...)
		}
		if readErr == io.EOF {
			break
		}
		if readErr != nil {
			return nil, readErr
		}
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return data, nil
}

func (source *fileSource) readDir(logicalPath string) ([]string, error) {
	return source.readDirContext(context.Background(), logicalPath)
}

func (source *fileSource) readDirContext(ctx context.Context, logicalPath string) ([]string, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	host, err := source.hostPath(logicalPath)
	if err != nil {
		return nil, err
	}
	file, err := os.Open(host)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	// Read at most one entry beyond the bound so an oversized directory is
	// detected without loading an unbounded listing into memory.
	entries, err := file.ReadDir(maxDirectoryEntries + 1)
	if err != nil && !errors.Is(err, io.EOF) {
		return nil, err
	}
	if err := ctx.Err(); err != nil {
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

// contextSource makes every platformSource operation observe collection
// cancellation. Sources that support context-aware reads use them directly;
// injected fixture sources are still checked before and after each call.
type contextSource struct {
	ctx    context.Context
	source platformSource
}

func (wrapper *contextSource) readFile(logicalPath string) ([]byte, error) {
	if err := wrapper.ctx.Err(); err != nil {
		return nil, err
	}
	if source, ok := wrapper.source.(interface {
		readFileContext(context.Context, string) ([]byte, error)
	}); ok {
		return source.readFileContext(wrapper.ctx, logicalPath)
	}
	type readResult struct {
		data []byte
		err  error
	}
	done := make(chan readResult, 1)
	go func() {
		data, err := wrapper.source.readFile(logicalPath)
		done <- readResult{data: data, err: err}
	}()
	select {
	case <-wrapper.ctx.Done():
		return nil, wrapper.ctx.Err()
	case result := <-done:
		if result.err != nil {
			return nil, result.err
		}
		if err := wrapper.ctx.Err(); err != nil {
			return nil, err
		}
		return result.data, nil
	}
}

func (wrapper *contextSource) readDir(logicalPath string) ([]string, error) {
	if err := wrapper.ctx.Err(); err != nil {
		return nil, err
	}
	var (
		names []string
		err   error
	)
	if source, ok := wrapper.source.(interface {
		readDirContext(context.Context, string) ([]string, error)
	}); ok {
		names, err = source.readDirContext(wrapper.ctx, logicalPath)
	} else {
		type dirResult struct {
			names []string
			err   error
		}
		done := make(chan dirResult, 1)
		go func() {
			names, readErr := wrapper.source.readDir(logicalPath)
			done <- dirResult{names: names, err: readErr}
		}()
		select {
		case <-wrapper.ctx.Done():
			return nil, wrapper.ctx.Err()
		case result := <-done:
			names, err = result.names, result.err
		}
		if err == nil {
			err = wrapper.ctx.Err()
		}
	}
	if err != nil {
		return nil, err
	}
	if len(names) > maxDirectoryEntries {
		names = names[:maxDirectoryEntries]
	}
	return names, nil
}

func (wrapper *contextSource) exists(logicalPath string) bool {
	if wrapper.ctx.Err() != nil {
		return false
	}
	if source, ok := wrapper.source.(interface {
		existsContext(context.Context, string) bool
	}); ok {
		return source.existsContext(wrapper.ctx, logicalPath)
	}
	return wrapper.ctx.Err() == nil && wrapper.source.exists(logicalPath)
}

func (wrapper *contextSource) readlink(logicalPath string) (string, error) {
	if err := wrapper.ctx.Err(); err != nil {
		return "", err
	}
	if source, ok := wrapper.source.(interface {
		readlinkContext(context.Context, string) (string, error)
	}); ok {
		return source.readlinkContext(wrapper.ctx, logicalPath)
	}
	type linkResult struct {
		target string
		err    error
	}
	done := make(chan linkResult, 1)
	go func() {
		target, err := wrapper.source.readlink(logicalPath)
		done <- linkResult{target: target, err: err}
	}()
	select {
	case <-wrapper.ctx.Done():
		return "", wrapper.ctx.Err()
	case result := <-done:
		return result.target, result.err
	}
}

func (wrapper *contextSource) command(ctx context.Context, name string, args ...string) ([]byte, error) {
	if err := wrapper.ctx.Err(); err != nil {
		return nil, err
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	type commandResult struct {
		data []byte
		err  error
	}
	done := make(chan commandResult, 1)
	go func() {
		data, err := wrapper.source.command(ctx, name, args...)
		done <- commandResult{data: data, err: err}
	}()
	select {
	case <-wrapper.ctx.Done():
		return nil, wrapper.ctx.Err()
	case <-ctx.Done():
		return nil, ctx.Err()
	case result := <-done:
		return result.data, result.err
	}
}

func (wrapper *contextSource) registryValue(path, name string) (registryValue, bool) {
	if wrapper.ctx.Err() != nil {
		return registryValue{}, false
	}
	if source, ok := wrapper.source.(interface {
		registryValueContext(context.Context, string, string) (registryValue, bool)
	}); ok {
		return source.registryValueContext(wrapper.ctx, path, name)
	}
	value, ok := wrapper.source.registryValue(path, name)
	if wrapper.ctx.Err() != nil {
		return registryValue{}, false
	}
	return value, ok
}

func (wrapper *contextSource) registrySubkeys(path string) ([]string, bool) {
	if wrapper.ctx.Err() != nil {
		return nil, false
	}
	if source, ok := wrapper.source.(interface {
		registrySubkeysContext(context.Context, string) ([]string, bool)
	}); ok {
		names, ok := source.registrySubkeysContext(wrapper.ctx, path)
		if len(names) > maxDirectoryEntries {
			names = names[:maxDirectoryEntries]
		}
		return names, ok
	}
	names, ok := wrapper.source.registrySubkeys(path)
	if wrapper.ctx.Err() != nil {
		return nil, false
	}
	if len(names) > maxDirectoryEntries {
		names = names[:maxDirectoryEntries]
	}
	return names, ok
}

func (wrapper *contextSource) interfaceAddresses(name string) []string {
	if wrapper.ctx.Err() != nil {
		return nil
	}
	return wrapper.source.interfaceAddresses(name)
}

func (wrapper *contextSource) netInterfaces() ([]interfaceInfo, error) {
	if err := wrapper.ctx.Err(); err != nil {
		return nil, err
	}
	interfaces, err := wrapper.source.netInterfaces()
	if err != nil {
		return nil, err
	}
	if err := wrapper.ctx.Err(); err != nil {
		return nil, err
	}
	return interfaces, nil
}

func (wrapper *contextSource) bootTime() (time.Time, bool) {
	if wrapper.ctx.Err() != nil {
		return time.Time{}, false
	}
	boot, ok := wrapper.source.bootTime()
	if wrapper.ctx.Err() != nil {
		return time.Time{}, false
	}
	return boot, ok
}

func (wrapper *contextSource) env(name string) (string, bool) {
	if wrapper.ctx.Err() != nil {
		return "", false
	}
	value, ok := wrapper.source.env(name)
	if wrapper.ctx.Err() != nil {
		return "", false
	}
	return value, ok
}

func (source *fileSource) exists(logicalPath string) bool {
	return source.existsContext(context.Background(), logicalPath)
}

func (source *fileSource) existsContext(ctx context.Context, logicalPath string) bool {
	if ctx.Err() != nil {
		return false
	}
	host, err := source.hostPath(logicalPath)
	if err != nil {
		return false
	}
	_, err = os.Stat(host)
	return err == nil
}

func (source *fileSource) readlink(logicalPath string) (string, error) {
	return source.readlinkContext(context.Background(), logicalPath)
}

func (source *fileSource) readlinkContext(ctx context.Context, logicalPath string) (string, error) {
	if err := ctx.Err(); err != nil {
		return "", err
	}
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
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	command := exec.CommandContext(ctx, name, args...)
	prepareCommand(command)
	// Override CommandContext's direct-child kill so timeout, cancellation,
	// read failure or an oversized output bound terminates the whole process
	// tree while staying compatible with the legacy Go 1.20 Windows build.
	command.Cancel = func() error {
		killCommandTree(command)
		return nil
	}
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
		killCommandTree(command)
		_ = command.Wait()
		if ctxErr := ctx.Err(); ctxErr != nil {
			return nil, ctxErr
		}
		if int64(len(data)) > limit {
			return nil, errCommandOutput
		}
		return nil, readErr
	}
	if err := command.Wait(); err != nil {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return nil, ctxErr
		}
		return nil, err
	}
	return data, nil
}

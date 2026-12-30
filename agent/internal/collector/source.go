package collector

import (
	"bytes"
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
	"sync"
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
// cancellation without spawning watchdog goroutines around synchronous
// syscalls. Production collection runs in a child process so the parent can
// bound uninterruptible calls and recover without leaking goroutines.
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
		data, err := source.readFileContext(wrapper.ctx, logicalPath)
		if err != nil {
			return nil, err
		}
		if err := wrapper.ctx.Err(); err != nil {
			return nil, err
		}
		return data, nil
	}
	data, err := wrapper.source.readFile(logicalPath)
	if err != nil {
		return nil, err
	}
	if err := wrapper.ctx.Err(); err != nil {
		return nil, err
	}
	return data, nil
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
		names, err = wrapper.source.readDir(logicalPath)
	}
	if err != nil {
		return nil, err
	}
	if err := wrapper.ctx.Err(); err != nil {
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
	var (
		target string
		err    error
	)
	if source, ok := wrapper.source.(interface {
		readlinkContext(context.Context, string) (string, error)
	}); ok {
		target, err = source.readlinkContext(wrapper.ctx, logicalPath)
	} else {
		target, err = wrapper.source.readlink(logicalPath)
	}
	if err != nil {
		return "", err
	}
	if err := wrapper.ctx.Err(); err != nil {
		return "", err
	}
	return target, nil
}

func (wrapper *contextSource) command(ctx context.Context, name string, args ...string) ([]byte, error) {
	if err := wrapper.ctx.Err(); err != nil {
		if fatal := collectionFatal(wrapper.ctx); fatal != nil {
			return nil, fatal
		}
		return nil, err
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	data, err := wrapper.source.command(ctx, name, args...)
	if err != nil {
		if fatal := collectionFatal(wrapper.ctx); fatal != nil {
			return nil, fatal
		}
		return nil, err
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if err := wrapper.ctx.Err(); err != nil {
		if fatal := collectionFatal(wrapper.ctx); fatal != nil {
			return nil, fatal
		}
		return nil, err
	}
	return data, nil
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

func (wrapper *contextSource) nativeHost() bool {
	if native, ok := wrapper.source.(interface{ nativeHost() bool }); ok {
		return native.nativeHost()
	}
	return false
}

func (source *fileSource) nativeHost() bool {
	return source.Root == "" || source.Root == "/"
}

// readBoundedSubKeyNames applies the x/sys/windows/registry contract for
// ReadSubKeyNames(n): when the key has fewer than n names it returns the
// complete partial slice together with io.EOF. Accept that partial result,
// reject real errors and cap the returned names at the configured bound.
func readBoundedSubKeyNames(read func(int) ([]string, error), maximum int) ([]string, bool) {
	if maximum <= 0 {
		maximum = maxDirectoryEntries
	}
	names, err := read(maximum + 1)
	if err != nil && !errors.Is(err, io.EOF) {
		return nil, false
	}
	if len(names) > maximum {
		names = names[:maximum]
	}
	return names, true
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

type controlledProcessesKey struct{}
type collectionControlKey struct{}

type collectionControl struct {
	mu     sync.Mutex
	fatal  error
	cancel context.CancelCauseFunc
}

// withControlledProcesses marks a worker collection context. Internal
// commands must remain in the worker's process group/Job Object so the parent
// can terminate the whole tree on timeout.
func withControlledProcesses(ctx context.Context) context.Context {
	cancelCtx, cancel := context.WithCancelCause(ctx)
	control := &collectionControl{cancel: cancel}
	cancelCtx = context.WithValue(cancelCtx, controlledProcessesKey{}, true)
	return context.WithValue(cancelCtx, collectionControlKey{}, control)
}

func controlledProcesses(ctx context.Context) bool {
	controlled, _ := ctx.Value(controlledProcessesKey{}).(bool)
	return controlled
}

func markCollectionFatal(ctx context.Context, err error) {
	if err == nil {
		return
	}
	control, _ := ctx.Value(collectionControlKey{}).(*collectionControl)
	if control == nil {
		return
	}
	control.mu.Lock()
	if control.fatal == nil {
		control.fatal = err
		control.cancel(err)
	}
	control.mu.Unlock()
}

func collectionFatal(ctx context.Context) error {
	control, _ := ctx.Value(collectionControlKey{}).(*collectionControl)
	if control == nil {
		return nil
	}
	control.mu.Lock()
	defer control.mu.Unlock()
	return control.fatal
}

type boundedCommandOutput struct {
	mu       sync.Mutex
	limit    int64
	written  int64
	data     bytes.Buffer
	overflow bool
	cancel   context.CancelFunc
}

func (output *boundedCommandOutput) Write(p []byte) (int, error) {
	output.mu.Lock()
	if output.written+int64(len(p)) > output.limit {
		output.overflow = true
		output.data.Reset()
		output.mu.Unlock()
		output.cancel()
		return 0, errCommandOutput
	}
	output.written += int64(len(p))
	_, _ = output.data.Write(p)
	output.mu.Unlock()
	return len(p), nil
}

func (output *boundedCommandOutput) result() ([]byte, bool) {
	output.mu.Lock()
	defer output.mu.Unlock()
	if output.overflow {
		return nil, true
	}
	return append([]byte(nil), output.data.Bytes()...), false
}

func runBoundedCommand(ctx context.Context, limit int64, name string, args ...string) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	controlled := controlledProcesses(ctx)
	commandCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	command := exec.CommandContext(commandCtx, name, args...)
	process, err := prepareManagedProcess(command, controlled)
	if err != nil {
		return nil, err
	}
	output := &boundedCommandOutput{limit: limit, cancel: cancel}
	command.Stdout = output
	// Leaving Stderr nil connects the child to the null device directly,
	// without creating a pipe whose descendant writers could keep it open.
	command.Stderr = nil
	command.WaitDelay = processWaitDelay
	if err := process.start(); err != nil {
		return nil, err
	}
	done := make(chan error, 1)
	go func() {
		done <- process.wait()
	}()
	waitResult := func(waitErr error) ([]byte, error) {
		data, overflow := output.result()
		if overflow {
			if controlled {
				markCollectionFatal(ctx, errCommandOutput)
			}
			return nil, errCommandOutput
		}
		if err := ctx.Err(); err != nil {
			if controlled {
				markCollectionFatal(ctx, err)
			}
			if fatal := collectionFatal(ctx); fatal != nil {
				return nil, fatal
			}
			return nil, err
		}
		if err := commandCtx.Err(); err != nil {
			if controlled {
				markCollectionFatal(ctx, err)
			}
			if fatal := collectionFatal(ctx); fatal != nil {
				return nil, fatal
			}
			return nil, err
		}
		if waitErr != nil {
			if controlled {
				var exitErr *exec.ExitError
				if !errors.As(waitErr, &exitErr) || exitErr.ExitCode() < 0 {
					markCollectionFatal(ctx, waitErr)
				}
			}
			if controlled && errors.Is(waitErr, exec.ErrWaitDelay) {
				markCollectionFatal(ctx, waitErr)
				return nil, waitErr
			}
			if errors.Is(waitErr, errProcessContainmentPending) {
				if controlled {
					markCollectionFatal(ctx, waitErr)
				}
				return nil, waitErr
			}
			if fatal := collectionFatal(ctx); fatal != nil {
				return nil, fatal
			}
			return nil, waitErr
		}
		return data, nil
	}
	select {
	case waitErr := <-done:
		return waitResult(waitErr)
	case <-commandCtx.Done():
		cause := commandCtx.Err()
		if ctx.Err() != nil {
			cause = ctx.Err()
		}
		if _, overflow := output.result(); overflow {
			cause = errCommandOutput
		}
		if controlled {
			// Never signal the worker's own group. Abort the whole
			// collection; the parent will terminate the isolated worker.
			markCollectionFatal(ctx, cause)
			return nil, cause
		}
		_ = process.terminate()
		timer := time.NewTimer(commandCleanupWait)
		defer timer.Stop()
		select {
		case waitErr := <-done:
			if err := commandCtx.Err(); err != nil {
				if _, overflow := output.result(); overflow {
					return nil, errCommandOutput
				}
				return nil, cause
			}
			return waitResult(waitErr)
		case <-timer.C:
			return nil, errProcessContainmentPending
		}
	}
}

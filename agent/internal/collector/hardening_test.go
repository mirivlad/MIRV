package collector

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestFileSourceBoundedDirectoryRead(t *testing.T) {
	root := t.TempDir()
	for index := 0; index < maxDirectoryEntries+5; index++ {
		name := filepath.Join(root, "entry-"+string(rune('a'+index%26))+"-"+time.Duration(index).String())
		if err := os.WriteFile(name, nil, 0600); err != nil {
			t.Fatal(err)
		}
	}
	source := &fileSource{Root: root}
	names, err := source.readDir("/")
	if err != nil {
		t.Fatal(err)
	}
	if len(names) != maxDirectoryEntries {
		t.Fatalf("directory read returned %d entries, want bounded %d", len(names), maxDirectoryEntries)
	}
}

func TestFileSourceReadCancellationAndBounds(t *testing.T) {
	root := t.TempDir()
	path := filepath.Join(root, "data")
	if err := os.WriteFile(path, []byte("0123456789abcdef"), 0600); err != nil {
		t.Fatal(err)
	}
	source := &fileSource{Root: root, MaxReadBytes: 8}
	if _, err := source.readFile("/data"); err != errReadTooLarge {
		t.Fatalf("oversized read error = %v, want %v", err, errReadTooLarge)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := source.readFileContext(ctx, "/data"); !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled read error = %v, want context.Canceled", err)
	}
	if _, err := source.readDirContext(ctx, "/"); !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled dir error = %v, want context.Canceled", err)
	}
	wrapper := &contextSource{ctx: ctx, source: newFixtureSource()}
	if _, err := wrapper.readFile("/etc/os-release"); !errors.Is(err, context.Canceled) {
		t.Fatalf("wrapper canceled read error = %v", err)
	}
	if _, err := wrapper.readDir("/"); !errors.Is(err, context.Canceled) {
		t.Fatalf("wrapper canceled dir error = %v", err)
	}
	if _, err := wrapper.command(context.Background(), "rpm"); !errors.Is(err, context.Canceled) {
		t.Fatalf("wrapper canceled command error = %v", err)
	}
}

type blockingReadSource struct {
	*fixtureSource
}

func (source *blockingReadSource) readFile(string) ([]byte, error) {
	select {}
}

func TestCollectTimeoutDoesNotWaitForBlockingReadFallback(t *testing.T) {
	source := &blockingReadSource{fixtureSource: newFixtureSource()}
	collector := Collector{
		Version: "0.5.0", CollectorVersion: "1.0.0",
		Hostname:       func() (string, error) { return "host-1", nil },
		SampleID:       func() (string, error) { return "77777777-7777-4777-8777-777777777777", nil },
		GOOS:           "linux",
		GOARCH:         "amd64",
		Timeout:        60 * time.Millisecond,
		CommandTimeout: time.Second,
		Now:            func() time.Time { return time.Unix(0, 0).UTC() },
		source:         source,
	}
	start := time.Now()
	_, err := collector.Collect(context.Background(), "offline", "")
	if err == nil || !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("Collect error = %v, want context deadline exceeded", err)
	}
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Fatalf("blocking read delayed collection beyond timeout: %s", elapsed)
	}
}

type blockingCommandSource struct {
	*fixtureSource
}

func (source *blockingCommandSource) command(ctx context.Context, _ string, _ ...string) ([]byte, error) {
	<-ctx.Done()
	return nil, ctx.Err()
}

func TestCollectRealTimeoutCancelsBlockingChildOperation(t *testing.T) {
	source := &blockingCommandSource{fixtureSource: newFixtureSource()}
	source.markPath("/var/lib/rpm")
	collector := Collector{
		Version: "0.5.0", CollectorVersion: "1.0.0",
		Hostname:       func() (string, error) { return "host-1", nil },
		SampleID:       func() (string, error) { return "66666666-6666-4666-8666-666666666666", nil },
		GOOS:           "linux",
		GOARCH:         "amd64",
		Timeout:        80 * time.Millisecond,
		CommandTimeout: 8 * time.Second,
		Now:            func() time.Time { return time.Unix(0, 0).UTC() },
		source:         source,
	}
	start := time.Now()
	_, err := collector.Collect(context.Background(), "offline", "")
	if err == nil || !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("Collect error = %v, want context deadline exceeded", err)
	}
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Fatalf("collection timeout took %s, want real cancellation near 80ms", elapsed)
	}
}

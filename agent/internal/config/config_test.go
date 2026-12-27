package config

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/mirivlad/MIRV/agent/internal/atomicfile"
	"github.com/mirivlad/MIRV/agent/internal/protocol"
)

const (
	testAgentID    = "11111111-1111-4111-8111-111111111111"
	testOrgID      = "22222222-2222-4222-8222-222222222222"
	testDeptID     = "33333333-3333-4333-8333-333333333333"
	testLocID      = "44444444-4444-4444-8444-444444444444"
	testCredential = "mirva_AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
)

func validConfig(t *testing.T) Config {
	t.Helper()
	return Config{
		ServerURL:      "https://mirv.example.test",
		AgentID:        testAgentID,
		OrgID:          testOrgID,
		DepartmentID:   testDeptID,
		LocationID:     testLocID,
		Credential:     testCredential,
		QueuePath:      filepath.Join(t.TempDir(), "queue.json"),
		ConfigRevision: 1,
		VerifyTLS:      true,
		Enabled:        true,
		LogLevel:       DefaultLogLevel,
	}
}

func TestWriteAtomicRoundTripAndPrivatePermissions(t *testing.T) {
	directory := t.TempDir()
	path := filepath.Join(directory, "config.json")
	configuration := validConfig(t)
	if err := WriteAtomic(path, configuration); err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != "windows" {
		info, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		if got := info.Mode().Perm(); got != 0600 {
			t.Fatalf("mode = %o, want 600", got)
		}
	}
	loaded, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if loaded.AgentID != configuration.AgentID || loaded.Credential != configuration.Credential ||
		loaded.ConfigRevision != configuration.ConfigRevision || !loaded.VerifyTLS || !loaded.Enabled {
		t.Fatalf("round trip mismatch: %+v", loaded)
	}
	if !ConfigPathIsPrivate(path) {
		t.Fatal("ConfigPathIsPrivate rejected an owner-only file")
	}
}

func TestLoadRejectsPermissivePermissions(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX permission bits are not used on Windows")
	}
	path := filepath.Join(t.TempDir(), "config.json")
	configuration := validConfig(t)
	if err := WriteAtomic(path, configuration); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, 0644); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(path); err == nil || !strings.Contains(err.Error(), "0600") {
		t.Fatalf("Load error = %v, want permissions error", err)
	}
}

func TestLoadRejectsUnknownFieldsTrailingDataAndInvalidValues(t *testing.T) {
	cases := map[string]string{
		"unknown field":   `{"server_url":"https://mirv.example.test","unknown":1}`,
		"trailing data":   `{} {}`,
		"array":           `[]`,
		"http remote":     `{"server_url":"http://mirv.example.test"}`,
		"url credentials": `{"server_url":"https://user:pass@mirv.example.test"}`,
		"url path":        `{"server_url":"https://mirv.example.test/sub"}`,
	}
	for name, body := range cases {
		t.Run(name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "config.json")
			if err := os.WriteFile(path, []byte(body), 0600); err != nil {
				t.Fatal(err)
			}
			if _, err := Load(path); err == nil {
				t.Fatalf("Load accepted %q", body)
			}
		})
	}
}

func TestValidateRejectsUnsafeConfiguration(t *testing.T) {
	cases := map[string]func(*Config){
		"insecure tls remote": func(c *Config) { c.VerifyTLS = false },
		"bad credential":      func(c *Config) { c.Credential = "mirva_short" },
		"bad agent id":        func(c *Config) { c.AgentID = "not-a-uuid" },
		"bad org id":          func(c *Config) { c.OrgID = "not-a-uuid" },
		"bad binding":         func(c *Config) { c.DepartmentID = "nope" },
		"empty queue path":    func(c *Config) { c.QueuePath = " " },
		"log level":           func(c *Config) { c.LogLevel = "trace" },
		"revision":            func(c *Config) { c.ConfigRevision = -1 },
		"bad schedule": func(c *Config) {
			scope := "not-a-uuid"
			c.Schedule = &protocol.Schedule{ScopeType: "org", ScopeID: &scope, Kind: "interval"}
		},
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			configuration := validConfig(t)
			mutate(&configuration)
			if err := configuration.Validate(); err == nil {
				t.Fatalf("Validate accepted invalid %s configuration", name)
			}
		})
	}
}

func TestLoopbackHTTPAllowsDisabledTLSOnlyForLoopback(t *testing.T) {
	configuration := validConfig(t)
	configuration.ServerURL = "http://127.0.0.1:8080"
	configuration.VerifyTLS = false
	if err := configuration.Validate(); err != nil {
		t.Fatalf("loopback HTTP rejected: %v", err)
	}
	configuration.ServerURL = "http://localhost:8080/"
	if err := configuration.Validate(); err != nil {
		t.Fatalf("localhost HTTP rejected: %v", err)
	}
	configuration.ServerURL = "http://192.0.2.10:8080"
	if err := configuration.Validate(); err == nil {
		t.Fatal("non-loopback HTTP accepted")
	}
}

func TestApplyRemoteUpdatesRevisionAndSchedule(t *testing.T) {
	configuration := validConfig(t)
	interval := 300
	scope := testOrgID
	remote := protocol.RemoteConfig{
		ConfigRevision: 7,
		ServerTime:     "2026-12-20T00:00:00Z",
		Schedule: &protocol.Schedule{
			ScopeType: "org", ScopeID: &scope, Kind: "interval",
			IntervalSeconds: &interval, Timezone: "UTC", JitterSeconds: 10, Enabled: true,
		},
		Requests: []protocol.Request{},
		Limits:   protocol.Limits{PollSeconds: 60, SnapshotBytes: 4 << 20, ResultBytes: 65536},
	}
	updated, err := ApplyRemote(configuration, remote)
	if err != nil {
		t.Fatal(err)
	}
	if updated.ConfigRevision != 7 || updated.Schedule == nil || *updated.Schedule.IntervalSeconds != 300 {
		t.Fatalf("unexpected updated config: %+v", updated)
	}
	if configuration.ConfigRevision != 1 {
		t.Fatal("ApplyRemote mutated its input")
	}
	encoded, err := json.Marshal(updated)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(encoded), "mirvmon") {
		t.Fatal("serialized config contains MirvMon references")
	}
}

func TestLoadAcceptsLegacyQueueLimitWithoutRewritingIt(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.json")
	body := `{"server_url":"https://mirv.example.test","agent_id":"` + testAgentID +
		`","org_id":"` + testOrgID + `","credential":"` + testCredential +
		`","queue_path":"/var/lib/mirv-agent/queue.json","config_revision":1,"verify_tls":true,"enabled":true,"queue_limit":1000,"log_level":"info"}`
	if err := os.WriteFile(path, []byte(body), 0600); err != nil {
		t.Fatal(err)
	}
	configuration, err := Load(path)
	if err != nil {
		t.Fatalf("legacy config with queue_limit rejected: %v", err)
	}
	if configuration.AgentID != testAgentID || configuration.QueuePath == "" {
		t.Fatalf("unexpected legacy config: %+v", configuration)
	}
	encoded, err := json.Marshal(configuration)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(encoded), "queue_limit") {
		t.Fatalf("queue_limit re-emitted: %s", encoded)
	}
	output := filepath.Join(t.TempDir(), "written.json")
	if err := WriteAtomic(output, configuration); err != nil {
		t.Fatal(err)
	}
	written, err := os.ReadFile(output)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(written), "queue_limit") {
		t.Fatalf("WriteAtomic emitted removed queue_limit: %s", written)
	}
	// null was accepted by the old decoder and means the removed default.
	nullPath := filepath.Join(t.TempDir(), "config.json")
	if err := os.WriteFile(nullPath, []byte(strings.Replace(body, `"queue_limit":1000`, `"queue_limit":null`, 1)), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(nullPath); err != nil {
		t.Fatalf("legacy null queue_limit rejected: %v", err)
	}
	for _, invalid := range []string{`0`, `-1`, `10001`, `"many"`, `{}`} {
		invalidPath := filepath.Join(t.TempDir(), "config.json")
		if err := os.WriteFile(invalidPath, []byte(strings.Replace(body, `"queue_limit":1000`, `"queue_limit":`+invalid, 1)), 0600); err != nil {
			t.Fatal(err)
		}
		if _, err := Load(invalidPath); err == nil {
			t.Fatalf("Load accepted invalid legacy queue_limit %s", invalid)
		}
	}
}

func TestWriteAtomicPropagatesPostCommitSyncFailure(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.json")
	configuration := validConfig(t)
	err := writeConfigAtomic(path, configuration, func(target string, data []byte, mode os.FileMode) error {
		if err := os.WriteFile(target, data, mode); err != nil {
			return err
		}
		return &atomicfile.CommittedError{Err: errors.New("directory sync failed")}
	})
	if err == nil || !atomicfile.Committed(err) {
		t.Fatalf("WriteAtomic error = %v, want committed warning", err)
	}
	if !strings.Contains(err.Error(), "durability") && !strings.Contains(err.Error(), "post-commit error") {
		t.Fatalf("diagnostic hides sync failure: %q", err.Error())
	}
	// The new config is visible at the commit point.
	loaded, loadErr := Load(path)
	if loadErr != nil || loaded.ConfigRevision != configuration.ConfigRevision || loaded.AgentID != configuration.AgentID {
		t.Fatalf("committed config not visible: %+v, %v", loaded, loadErr)
	}
}

func TestWriteAtomicPreCommitFailureDoesNotCreateConfig(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.json")
	err := writeConfigAtomic(path, validConfig(t), func(string, []byte, os.FileMode) error {
		return errors.New("rename failed")
	})
	if err == nil || atomicfile.Committed(err) {
		t.Fatalf("pre-commit error = %v, want non-committed error", err)
	}
	if _, statErr := os.Stat(path); !os.IsNotExist(statErr) {
		t.Fatalf("pre-commit failure created config: %v", statErr)
	}
}

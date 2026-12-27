package examples

import (
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/mirivlad/MIRV/agent/internal/config"
	"github.com/mirivlad/MIRV/agent/internal/enroll"
	"github.com/mirivlad/MIRV/agent/internal/protocol"
)

func loadExampleConfig(t *testing.T, name string) config.Config {
	t.Helper()
	contents, err := os.ReadFile(name)
	if err != nil {
		t.Fatalf("read example %s: %v", name, err)
	}
	path := filepath.Join(t.TempDir(), "config.json")
	if err := os.WriteFile(path, contents, 0600); err != nil {
		t.Fatalf("prepare example %s: %v", name, err)
	}
	configuration, err := config.Load(path)
	if err != nil {
		t.Fatalf("load example %s: %v", name, err)
	}
	return configuration
}

func TestExampleConfigurationsValidate(t *testing.T) {
	linux := loadExampleConfig(t, "config-linux.json")
	if linux.QueuePath != "/var/lib/mirv-agent/queue.json" || linux.Schedule == nil ||
		linux.Schedule.Kind != "cron" || linux.Schedule.Cron == nil || *linux.Schedule.Cron != "0 3 * * *" {
		t.Fatalf("unexpected Linux example: %+v", linux)
	}
	windows := loadExampleConfig(t, "config-windows.json")
	if windows.QueuePath != `C:\ProgramData\MIRV\Agent\queue.json` || windows.Schedule == nil ||
		windows.Schedule.Kind != "time" || windows.Schedule.TimeOfDay == nil || *windows.Schedule.TimeOfDay != "03:00" {
		t.Fatalf("unexpected Windows example: %+v", windows)
	}
	if !protocol.ValidAgentCredential(linux.Credential) || !protocol.ValidRegistrationKey(
		"mirvk_ISIjJCUmJygpKissLS4vMDEyMzQ1Njc4OTo7PD0-P0A") {
		t.Fatal("example secret shapes are not syntactically valid")
	}
}

func TestExampleBootstrapsValidate(t *testing.T) {
	linuxBytes, err := os.ReadFile("bootstrap-linux.json")
	if err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS == "linux" && runtime.GOARCH == "amd64" {
		if _, err := enroll.ParseBootstrap(linuxBytes); err != nil {
			t.Fatalf("parse Linux bootstrap example: %v", err)
		}
	}
	for _, name := range []string{"bootstrap-linux.json", "bootstrap-windows.json"} {
		contents, err := os.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		var bootstrap enroll.Bootstrap
		if err := json.Unmarshal(contents, &bootstrap); err != nil {
			t.Fatalf("decode %s: %v", name, err)
		}
		if err := config.ValidateServerURL(bootstrap.ServerURL); err != nil {
			t.Fatalf("%s server_url: %v", name, err)
		}
		if !protocol.ValidRegistrationKey(bootstrap.Key) {
			t.Fatalf("%s key is not syntactically valid", name)
		}
		if bootstrap.OS == "" || bootstrap.Arch != "amd64" {
			t.Fatalf("%s has invalid platform", name)
		}
	}
}

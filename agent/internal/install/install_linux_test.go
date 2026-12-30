//go:build linux

package install

import (
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/mirivlad/MIRV/agent/packaging"
)

func TestWriteLinuxTemplatesUsesEmbeddedSource(t *testing.T) {
	root := t.TempDir()
	previous := linuxRoot
	linuxRoot = root
	defer func() { linuxRoot = previous }()
	if err := writeLinuxTemplates(); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"mirv-agent.service", "mirv-agent-update.path", "mirv-agent-update.service",
		"mirv-agent-smbios.path", "mirv-agent-smbios.service"} {
		data, err := os.ReadFile(filepath.Join(root, "etc", "systemd", "system", name))
		if err != nil {
			t.Fatalf("read %s: %v", name, err)
		}
		want, _ := packaging.LinuxTemplate(name)
		if string(data) != string(want) {
			t.Fatalf("%s differs from embedded template", name)
		}
		info, err := os.Stat(filepath.Join(root, "etc", "systemd", "system", name))
		if err != nil || info.Mode().Perm() != 0644 {
			t.Fatalf("%s mode = %v, want 0644", name, info.Mode().Perm())
		}
	}
	for _, name := range []string{"mirv-agent", "mirv-agent-updater", "mirv-agent-smbios"} {
		info, err := os.Stat(filepath.Join(root, "etc", "init.d", name))
		if err != nil || info.Mode().Perm() != 0755 {
			t.Fatalf("%s init mode invalid: %v", name, err)
		}
	}
}

func TestWritePropertyBootstrapIsPrivateAndComplete(t *testing.T) {
	path, err := writePropertyBootstrap(Options{
		ServerURL:    "https://mirv.example",
		Key:          "mirvk_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
		OrgID:        "20000000-0000-4000-8000-000000000001",
		DepartmentID: "20000000-0000-4000-8000-000000000002",
		LocationID:   "20000000-0000-4000-8000-000000000003",
	})
	if err != nil {
		t.Fatal(err)
	}
	defer os.Remove(path)
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0600 {
		t.Fatalf("bootstrap mode = %o, want 0600", info.Mode().Perm())
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var bootstrap map[string]any
	if err := json.Unmarshal(raw, &bootstrap); err != nil {
		t.Fatal(err)
	}
	if bootstrap["server_url"] != "https://mirv.example" || bootstrap["os"] != "linux" || bootstrap["arch"] != runtime.GOARCH ||
		bootstrap["org_id"] == nil || bootstrap["department_id"] == nil || bootstrap["location_id"] == nil {
		t.Fatalf("unexpected bootstrap: %v", bootstrap)
	}
}

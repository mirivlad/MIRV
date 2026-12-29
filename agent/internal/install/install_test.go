package install

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestOptionsValidation(t *testing.T) {
	validKey := "mirvk_" + strings.Repeat("A", 32)
	if _, err := (Options{ServerURL: "https://mirv.example", Key: validKey}).normalized(); err != nil {
		t.Fatalf("valid options rejected: %v", err)
	}
	if _, err := (Options{ServerURL: "https://mirv.example", Key: "bad"}).normalized(); err == nil {
		t.Fatal("invalid key accepted")
	}
	if _, err := (Options{ServerURL: "https://mirv.example"}).normalized(); err != nil {
		t.Fatalf("keyless URL options rejected: %v", err)
	}
	if _, err := (Options{ServerURL: "https://mirv.example", OrgID: "20000000-0000-4000-8000-000000000001"}).normalized(); err == nil {
		t.Fatal("keyless organization binding accepted")
	}
	if _, err := (Options{BootstrapBase64: "not-base64"}).normalized(); err == nil {
		t.Fatal("invalid embedded bootstrap accepted")
	}
	if _, err := (Options{BootstrapPath: "/tmp/a", Key: validKey}).normalized(); err == nil {
		t.Fatal("bootstrap and key accepted together")
	}
	if _, err := (Options{OrgID: "not-a-uuid", ServerURL: "https://mirv.example", Key: validKey}).normalized(); err == nil {
		t.Fatal("invalid binding UUID accepted")
	}
	if _, err := (Options{Credentials: "other"}).normalized(); err == nil {
		t.Fatal("invalid credentials policy accepted")
	}
	defaults, err := (Options{}).normalized()
	if err != nil {
		t.Fatal(err)
	}
	if defaults.Credentials != CredentialsPreserve || defaults.ConfigPath == "" || defaults.QueuePath == "" {
		t.Fatalf("unexpected defaults: %+v", defaults)
	}
}

func TestUnsupportedPlatformFailsClosed(t *testing.T) {
	if RuntimeOS() == "linux" || RuntimeOS() == "windows" {
		t.Skip("supported platform")
	}
	if err := Install(nil, Options{}); err == nil {
		t.Fatal("install succeeded on unsupported platform")
	}
	if err := Uninstall(nil, Options{}); err == nil {
		t.Fatal("uninstall succeeded on unsupported platform")
	}
}

func TestRegularFile(t *testing.T) {
	directory := t.TempDir()
	path := filepath.Join(directory, "file")
	if err := os.WriteFile(path, []byte("x"), 0600); err != nil {
		t.Fatal(err)
	}
	if !regularFile(path) || regularFile(directory) || regularFile(filepath.Join(directory, "missing")) {
		t.Fatal("regularFile classification failed")
	}
}

func TestBootstrapJSONShape(t *testing.T) {
	// The bootstrap shape is shared by the installer and enrollment contract.
	var value map[string]any
	raw := []byte(`{"server_url":"https://mirv.example","key":"mirvk_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","os":"linux","arch":"amd64","org_id":"20000000-0000-4000-8000-000000000001"}`)
	if err := json.Unmarshal(raw, &value); err != nil {
		t.Fatal(err)
	}
	if value["server_url"] != "https://mirv.example" || value["os"] != "linux" {
		t.Fatalf("unexpected bootstrap: %v", value)
	}
}

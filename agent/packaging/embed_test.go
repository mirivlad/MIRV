package packaging

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
)

func TestLinuxTemplatesMatchSourceAndAreComplete(t *testing.T) {
	names := LinuxTemplateNames()
	if len(names) != 5 {
		t.Fatalf("template count = %d, want 5", len(names))
	}
	for _, name := range names {
		embedded, err := LinuxTemplate(name)
		if err != nil {
			t.Fatalf("read embedded %s: %v", name, err)
		}
		source, err := os.ReadFile(filepath.Join("linux", name))
		if err != nil {
			t.Fatalf("read source %s: %v", name, err)
		}
		if len(embedded) == 0 || !bytes.Equal(embedded, source) {
			t.Fatalf("embedded template %s differs from source", name)
		}
	}
	if _, err := LinuxTemplate("../embed.go"); err == nil {
		t.Fatal("path traversal template accepted")
	}
}

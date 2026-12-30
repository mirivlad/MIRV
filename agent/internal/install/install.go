// Package install implements the fixed MIRV Agent host installer and
// uninstaller. It installs only MIRV Agent paths and the MirvAgent service;
// it never touches MirvMon or arbitrary user paths.
package install

import (
	"encoding/base64"
	"errors"
	"os"
	"regexp"
	"runtime"
	"strings"

	"github.com/mirivlad/MIRV/agent/internal/config"
	"github.com/mirivlad/MIRV/agent/internal/paths"
)

// CredentialsPolicy selects whether uninstall keeps or removes local
// credentials and collected state. Preserve is the safe default; revoke is an
// explicit operator choice.
type CredentialsPolicy string

const (
	CredentialsPreserve CredentialsPolicy = "preserve"
	CredentialsRevoke   CredentialsPolicy = "revoke"
)

// Options controls one installer or uninstaller operation.
type Options struct {
	BootstrapPath   string
	BootstrapBase64 string
	ServerURL       string
	Key             string
	OrgID           string
	DepartmentID    string
	LocationID      string
	ConfigPath      string
	QueuePath       string
	NoStart         bool
	Credentials     CredentialsPolicy
	RemoveBinary    bool
}

var (
	uuidPattern = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)
	keyPattern  = regexp.MustCompile(`^mirvk_[A-Za-z0-9_-]{16,}$`)
)

func (options Options) normalized() (Options, error) {
	if options.ConfigPath == "" {
		options.ConfigPath = paths.DefaultConfigPath()
	}
	if options.QueuePath == "" {
		options.QueuePath = paths.DefaultQueuePath()
	}
	if options.Credentials == "" {
		options.Credentials = CredentialsPreserve
	}
	if options.Credentials != CredentialsPreserve && options.Credentials != CredentialsRevoke {
		return options, errors.New("invalid credentials policy")
	}
	if options.BootstrapPath != "" && (options.BootstrapBase64 != "" || options.ServerURL != "" || options.Key != "" ||
		options.OrgID != "" || options.DepartmentID != "" || options.LocationID != "") {
		return options, errors.New("bootstrap file and URL/key options are mutually exclusive")
	}
	if options.BootstrapBase64 != "" && (options.ServerURL != "" || options.Key != "" || options.OrgID != "" ||
		options.DepartmentID != "" || options.LocationID != "") {
		return options, errors.New("bootstrap data and URL/key options are mutually exclusive")
	}
	if options.BootstrapBase64 != "" {
		if _, err := decodeBootstrapBase64(options.BootstrapBase64); err != nil {
			return options, err
		}
	}
	if options.BootstrapPath == "" && options.BootstrapBase64 == "" && (options.ServerURL != "" || options.Key != "" || options.OrgID != "" ||
		options.DepartmentID != "" || options.LocationID != "") {
		if options.ServerURL == "" {
			return options, errors.New("invalid URL or registration key")
		}
		if _, err := config.NormalizeServerURL(options.ServerURL); err != nil {
			return options, errors.New("invalid URL or registration key")
		}
		if options.Key != "" && !keyPattern.MatchString(options.Key) {
			return options, errors.New("invalid URL or registration key")
		}
		for _, value := range []string{options.OrgID, options.DepartmentID, options.LocationID} {
			if value != "" && (options.Key == "" || !uuidPattern.MatchString(value)) {
				return options, errors.New("invalid organization binding UUID")
			}
		}
	}
	return options, nil
}

func decodeBootstrapBase64(value string) ([]byte, error) {
	trimmed := strings.TrimSpace(value)
	if trimmed == "" || len(trimmed) > 24*1024 {
		return nil, errors.New("invalid bootstrap data")
	}
	raw, err := base64.StdEncoding.DecodeString(trimmed)
	if err != nil || len(raw) == 0 || len(raw) > 16*1024 {
		return nil, errors.New("invalid bootstrap data")
	}
	return raw, nil
}

func regularFile(path string) bool {
	info, err := os.Stat(path)
	return err == nil && info.Mode().IsRegular()
}

// CurrentBinary returns the running executable path.
func CurrentBinary() (string, error) {
	return os.Executable()
}

// RuntimeOS reports the supported platform name for diagnostics.
func RuntimeOS() string { return runtime.GOOS }

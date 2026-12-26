// Package config loads, validates and atomically writes the native MIRV Agent
// configuration. It rejects unknown JSON fields and never contains MirvMon
// monitoring, metrics or website-probe settings.
package config

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"

	"github.com/mirivlad/MIRV/agent/internal/atomicfile"
	"github.com/mirivlad/MIRV/agent/internal/protocol"
)

const (
	DefaultLogLevel = "info"
)

// Config is the validated local configuration used by every agent build.
type Config struct {
	ServerURL      string             `json:"server_url"`
	AgentID        string             `json:"agent_id"`
	OrgID          string             `json:"org_id"`
	DepartmentID   string             `json:"department_id,omitempty"`
	LocationID     string             `json:"location_id,omitempty"`
	Credential     string             `json:"credential"`
	QueuePath      string             `json:"queue_path"`
	Schedule       *protocol.Schedule `json:"schedule,omitempty"`
	ConfigRevision int                `json:"config_revision"`
	VerifyTLS      bool               `json:"verify_tls"`
	Enabled        bool               `json:"enabled"`
	LogLevel       string             `json:"log_level"`
}

// legacyConfig accepts the removed queue_limit field from existing
// configuration files without ever emitting it again. Every other unknown
// field remains rejected by strict decoding.
type legacyConfig struct {
	configAlias
	QueueLimit *json.RawMessage `json:"queue_limit,omitempty"`
}

type configAlias Config

var windowsEnvironmentVariable = regexp.MustCompile(`%([^%]+)%`)

func expandEnvironment(value string) string {
	value = os.ExpandEnv(value)
	return windowsEnvironmentVariable.ReplaceAllStringFunc(value, func(match string) string {
		name := match[1 : len(match)-1]
		if replacement, ok := os.LookupEnv(name); ok {
			return replacement
		}
		return match
	})
}

func withDefaults(configuration Config) Config {
	if configuration.LogLevel == "" {
		configuration.LogLevel = DefaultLogLevel
	}
	return configuration
}

// Load strictly decodes a private UTF-8 JSON configuration file.
func Load(path string) (Config, error) {
	info, err := os.Stat(path)
	if err != nil {
		return Config{}, fmt.Errorf("read config: %w", err)
	}
	if info.IsDir() {
		return Config{}, errors.New("config path is a directory")
	}
	if runtime.GOOS != "windows" && info.Mode().Perm()&0077 != 0 {
		return Config{}, errors.New("config permissions must be 0600")
	}
	contents, err := os.ReadFile(path)
	if err != nil {
		return Config{}, fmt.Errorf("read config: %w", err)
	}
	contents = bytes.TrimPrefix(contents, []byte{0xef, 0xbb, 0xbf})
	trimmed := bytes.TrimSpace(contents)
	if len(trimmed) == 0 || trimmed[0] != '{' {
		return Config{}, errors.New("config must be a JSON object")
	}

	legacy := legacyConfig{configAlias: configAlias{
		VerifyTLS: true,
		Enabled:   true,
		LogLevel:  DefaultLogLevel,
	}}
	decoder := json.NewDecoder(bytes.NewReader(trimmed))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&legacy); err != nil {
		return Config{}, fmt.Errorf("decode config: %w", err)
	}
	var trailing any
	if err := decoder.Decode(&trailing); !errors.Is(err, io.EOF) {
		return Config{}, errors.New("config contains trailing data")
	}
	if legacy.QueueLimit != nil {
		limitBytes := bytes.TrimSpace(*legacy.QueueLimit)
		if !bytes.Equal(limitBytes, []byte("null")) {
			var limit int
			if err := json.Unmarshal(limitBytes, &limit); err != nil || limit < 1 || limit > 10000 {
				return Config{}, errors.New("invalid legacy queue_limit")
			}
		}
	}
	configuration := Config(legacy.configAlias)
	configuration.QueuePath = expandEnvironment(configuration.QueuePath)
	if err := configuration.Validate(); err != nil {
		return Config{}, err
	}
	return configuration, nil
}

// Validate enforces transport, storage, identity and schedule safety.
func (configuration Config) Validate() error {
	if err := ValidateServerURL(configuration.ServerURL); err != nil {
		return fmt.Errorf("invalid server_url: %w", err)
	}
	if !protocol.IsUUID(configuration.AgentID) {
		return errors.New("invalid agent_id")
	}
	if !protocol.IsUUID(configuration.OrgID) {
		return errors.New("invalid org_id")
	}
	for _, value := range []string{configuration.DepartmentID, configuration.LocationID} {
		if value != "" && !protocol.IsUUID(value) {
			return errors.New("invalid enrollment binding")
		}
	}
	if !protocol.ValidAgentCredential(configuration.Credential) {
		return errors.New("invalid credential")
	}
	if strings.TrimSpace(configuration.QueuePath) == "" || strings.ContainsRune(configuration.QueuePath, 0) {
		return errors.New("queue path is required")
	}
	if configuration.Schedule != nil {
		if err := configuration.Schedule.Validate(); err != nil {
			return errors.New("invalid schedule cache")
		}
	}
	if configuration.ConfigRevision < 0 || configuration.ConfigRevision > 2147483647 {
		return errors.New("invalid config revision")
	}
	if !configuration.VerifyTLS && !IsLoopbackHTTP(configuration.ServerURL) {
		return errors.New("verify_tls=false is only allowed for loopback HTTP")
	}
	switch configuration.LogLevel {
	case "debug", "info", "warn", "error":
	default:
		return errors.New("invalid log level")
	}
	return nil
}

// WriteAtomic validates and durably replaces path with a private 0600 file
// (Windows ACL: SYSTEM and Administrators only). A post-rename sync failure is
// returned as *atomicfile.CommittedError: the new configuration is visible at
// path, but durability was not confirmed.
func WriteAtomic(path string, configuration Config) error {
	return writeConfigAtomic(path, configuration, atomicfile.Write)
}

func writeConfigAtomic(path string, configuration Config, write func(string, []byte, os.FileMode) error) error {
	configuration = withDefaults(configuration)
	configuration.QueuePath = expandEnvironment(configuration.QueuePath)
	if err := configuration.Validate(); err != nil {
		return err
	}
	encoded, err := json.Marshal(configuration)
	if err != nil {
		return fmt.Errorf("encode config: %w", err)
	}
	if err := write(path, encoded, 0600); err != nil {
		return fmt.Errorf("write config: %w", err)
	}
	return nil
}

// ApplyRemote returns an updated configuration for a validated remote poll
// response. The caller must persist it atomically when changed.
func ApplyRemote(configuration Config, remote protocol.RemoteConfig) (Config, error) {
	if err := remote.Validate(); err != nil {
		return configuration, err
	}
	updated := configuration
	updated.ConfigRevision = remote.ConfigRevision
	if remote.Schedule != nil {
		schedule := *remote.Schedule
		if remote.Schedule.ScopeID != nil {
			scopeID := *remote.Schedule.ScopeID
			schedule.ScopeID = &scopeID
		}
		if remote.Schedule.IntervalSeconds != nil {
			value := *remote.Schedule.IntervalSeconds
			schedule.IntervalSeconds = &value
		}
		if remote.Schedule.TimeOfDay != nil {
			value := *remote.Schedule.TimeOfDay
			schedule.TimeOfDay = &value
		}
		if remote.Schedule.Cron != nil {
			value := *remote.Schedule.Cron
			schedule.Cron = &value
		}
		updated.Schedule = &schedule
	} else {
		updated.Schedule = nil
	}
	if err := updated.Validate(); err != nil {
		return configuration, err
	}
	return updated, nil
}

// ValidateServerURL accepts an HTTPS origin or a loopback HTTP development
// origin without credentials, query or fragment.
func ValidateServerURL(value string) error {
	parsed, err := url.ParseRequestURI(value)
	if err != nil || parsed.Host == "" || parsed.User != nil || parsed.RawQuery != "" || parsed.Fragment != "" ||
		(parsed.Path != "" && parsed.Path != "/") {
		return errors.New("must be an absolute origin URL without credentials")
	}
	if parsed.Scheme == "https" {
		return nil
	}
	if parsed.Scheme == "http" && isLoopbackHost(parsed.Hostname()) {
		return nil
	}
	return errors.New("must use HTTPS")
}

// NormalizeServerURL validates and trims a trailing slash from the origin.
func NormalizeServerURL(value string) (string, error) {
	if err := ValidateServerURL(value); err != nil {
		return "", err
	}
	return strings.TrimSuffix(value, "/"), nil
}

// IsLoopbackHTTP reports whether value is an HTTP URL on a loopback host.
func IsLoopbackHTTP(value string) bool {
	parsed, err := url.Parse(value)
	if err != nil || parsed.Scheme != "http" {
		return false
	}
	return isLoopbackHost(parsed.Hostname())
}

func isLoopbackHost(host string) bool {
	if strings.EqualFold(host, "localhost") {
		return true
	}
	address := net.ParseIP(host)
	return address != nil && address.IsLoopback()
}

// ConfigPathIsPrivate reports whether path has owner-only permissions on
// non-Windows hosts. Windows ACLs are enforced by atomicfile.Write.
func ConfigPathIsPrivate(path string) bool {
	info, err := os.Stat(filepath.Clean(path))
	if err != nil {
		return false
	}
	if runtime.GOOS == "windows" {
		return true
	}
	return info.Mode().Perm()&0077 == 0
}

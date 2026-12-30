// Package packaging exposes the product service templates that are installed
// by the native installer. The files under linux/ are the single source used
// by the agent binary and by the distribution packaging build.
package packaging

import (
	"embed"
	"errors"
	"io/fs"
)

//go:embed linux/*
var linuxTemplates embed.FS

var linuxTemplateNames = []string{
	"mirv-agent.service",
	"mirv-agent-update.path",
	"mirv-agent-update.service",
	"mirv-agent-smbios.path",
	"mirv-agent-smbios.service",
	"mirv-agent.init",
	"mirv-agent-updater.init",
	"mirv-agent-smbios.init",
}

// LinuxTemplate returns one embedded Linux service/init template by filename.
func LinuxTemplate(name string) ([]byte, error) {
	for _, allowed := range linuxTemplateNames {
		if name == allowed {
			data, err := fs.ReadFile(linuxTemplates, "linux/"+name)
			if err != nil {
				return nil, err
			}
			return append([]byte(nil), data...), nil
		}
	}
	return nil, errors.New("unknown Linux service template")
}

// LinuxTemplateNames returns the fixed list of embedded template filenames.
func LinuxTemplateNames() []string {
	return append([]string(nil), linuxTemplateNames...)
}

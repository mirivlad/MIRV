package collector

import (
	"strings"
	"time"

	"github.com/mirivlad/MIRV/agent/internal/protocol"
)

type diagnostics struct {
	now      time.Time
	warnings []protocol.Diagnostic
	errors   []protocol.Diagnostic
}

func newDiagnostics(now time.Time) *diagnostics {
	return &diagnostics{now: now.UTC(), warnings: []protocol.Diagnostic{}, errors: []protocol.Diagnostic{}}
}

func (d *diagnostics) warning(collector, code, message string) {
	if len(d.warnings) >= 100 {
		return
	}
	d.warnings = append(d.warnings, d.entry(collector, code, message))
}

func (d *diagnostics) failure(collector, code, message string) {
	if len(d.errors) >= 100 {
		return
	}
	d.errors = append(d.errors, d.entry(collector, code, message))
}

func (d *diagnostics) entry(collector, code, message string) protocol.Diagnostic {
	message = strings.Join(strings.Fields(message), " ")
	if message == "" {
		message = "collector failed"
	}
	if len([]rune(message)) > 1024 {
		message = string([]rune(message)[:1024])
	}
	occurred := d.now.UTC().Format(time.RFC3339)
	item := protocol.Diagnostic{Code: code, Message: message, OccurredAt: &occurred}
	if collector != "" {
		name := collector
		if len(name) > protocol.MaxCollectorName {
			name = name[:protocol.MaxCollectorName]
		}
		item.Collector = &name
	}
	return item
}

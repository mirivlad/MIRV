// Package schedule implements the cached agent schedule fallback: simple
// interval/time-of-day and five-field CRON evaluation in an IANA timezone with
// deterministic per-occurrence jitter. It uses only the Go standard library.
package schedule

import (
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"strconv"
	"strings"
	"time"
	_ "time/tzdata"
)

var (
	ErrInvalidCron     = errors.New("invalid cron expression")
	ErrInvalidTimezone = errors.New("invalid timezone")
	ErrInvalidSchedule = errors.New("invalid schedule")
)

// Spec is the cached effective schedule shape used by the agent.
type Spec struct {
	ID              string
	ScopeType       string
	ScopeID         string
	AgentID         string
	Kind            string
	IntervalSeconds int
	TimeOfDay       string
	Cron            string
	Timezone        string
	JitterSeconds   int
	Enabled         bool
}

// Cron is a parsed five-field expression (minute hour day-of-month month
// day-of-week). Day-of-week accepts 0-7 where 0 and 7 are Sunday.
type Cron struct {
	minute  [60]bool
	hour    [24]bool
	day     [31]bool
	month   [12]bool
	weekday [8]bool
}

// ValidTimezone reports whether name is a safe IANA timezone name available to
// the embedded timezone database.
func ValidTimezone(name string) bool {
	if name == "" || len(name) > 64 || name == "Local" || strings.ContainsRune(name, 0) {
		return false
	}
	if strings.HasPrefix(name, "/") || strings.Contains(name, "..") || strings.ContainsRune(name, '\\') {
		return false
	}
	for _, r := range name {
		if r <= 0x20 || r == 0x7f {
			return false
		}
	}
	_, err := time.LoadLocation(name)
	return err == nil
}

// ParseCron parses and validates a five-field CRON expression with bounded
// ranges and steps. Supported part forms mirror the PostgreSQL validator:
// "*", "N", "A-B", "*/S", "A-B/S".
func ParseCron(expression string) (Cron, error) {
	var zero Cron
	if expression == "" || len(expression) > 128 {
		return zero, ErrInvalidCron
	}
	for i := 0; i < len(expression); i++ {
		c := expression[i]
		if (c >= '0' && c <= '9') || c == '*' || c == '/' || c == ',' || c == '-' || c == ' ' || c == '\t' {
			continue
		}
		return zero, ErrInvalidCron
	}
	fields := strings.Fields(expression)
	if len(fields) != 5 {
		return zero, ErrInvalidCron
	}
	minute, err := parseField(fields[0], 0, 59)
	if err != nil {
		return zero, err
	}
	hour, err := parseField(fields[1], 0, 23)
	if err != nil {
		return zero, err
	}
	day, err := parseField(fields[2], 1, 31)
	if err != nil {
		return zero, err
	}
	month, err := parseField(fields[3], 1, 12)
	if err != nil {
		return zero, err
	}
	weekday, err := parseField(fields[4], 0, 7)
	if err != nil {
		return zero, err
	}
	var parsed Cron
	copy(parsed.minute[:], minute)
	copy(parsed.hour[:], hour)
	copy(parsed.day[:], day)
	copy(parsed.month[:], month)
	copy(parsed.weekday[:], weekday)
	return parsed, nil
}

// ValidateCron reports whether expression is a valid five-field CRON.
func ValidateCron(expression string) error {
	_, err := ParseCron(expression)
	return err
}

func parseDigits(value string) (int, bool) {
	if value == "" || len(value) > 3 {
		return 0, false
	}
	for i := 0; i < len(value); i++ {
		if value[i] < '0' || value[i] > '9' {
			return 0, false
		}
	}
	parsed, err := strconv.Atoi(value)
	if err != nil {
		return 0, false
	}
	return parsed, true
}

func parseField(field string, min, max int) ([]bool, error) {
	if field == "" {
		return nil, ErrInvalidCron
	}
	values := make([]bool, max-min+1)
	for _, part := range strings.Split(field, ",") {
		if part == "" {
			return nil, ErrInvalidCron
		}
		base := part
		step := 1
		hasStep := false
		if slash := strings.IndexByte(part, '/'); slash >= 0 {
			if strings.IndexByte(part[slash+1:], '/') >= 0 {
				return nil, ErrInvalidCron
			}
			base = part[:slash]
			stepText := part[slash+1:]
			if base == "" || stepText == "" {
				return nil, ErrInvalidCron
			}
			parsed, ok := parseDigits(stepText)
			if !ok || parsed < 1 || parsed > max-min {
				return nil, ErrInvalidCron
			}
			step = parsed
			hasStep = true
		}
		var lo, hi int
		switch {
		case base == "*":
			lo, hi = min, max
		case strings.Contains(base, "-"):
			if strings.Count(base, "-") != 1 {
				return nil, ErrInvalidCron
			}
			bounds := strings.SplitN(base, "-", 2)
			first, okFirst := parseDigits(bounds[0])
			second, okSecond := parseDigits(bounds[1])
			if !okFirst || !okSecond || first < min || second > max || first > second {
				return nil, ErrInvalidCron
			}
			lo, hi = first, second
		default:
			if hasStep {
				return nil, ErrInvalidCron
			}
			value, ok := parseDigits(base)
			if !ok || value < min || value > max {
				return nil, ErrInvalidCron
			}
			lo, hi = value, value
		}
		for value := lo; value <= hi; value += step {
			values[value-min] = true
		}
	}
	return values, nil
}

func (cron Cron) matchesDate(year int, month time.Month, day int, weekday time.Weekday) bool {
	if !cron.month[int(month)-1] || !cron.day[day-1] {
		return false
	}
	dow := int(weekday)
	return cron.weekday[dow] || (dow == 0 && cron.weekday[7])
}

// Next returns the first CRON occurrence strictly after after in loc.
func (cron Cron) Next(after time.Time, loc *time.Location) (time.Time, bool) {
	local := after.In(loc)
	base := time.Date(local.Year(), local.Month(), local.Day(), 12, 0, 0, 0, loc)
	const maxDays = 5*366 + 1
	for offset := 0; offset <= maxDays; offset++ {
		day := base.AddDate(0, 0, offset)
		year, month, dayOfMonth := day.Date()
		if !cron.matchesDate(year, month, dayOfMonth, day.Weekday()) {
			continue
		}
		for hour := 0; hour < 24; hour++ {
			if !cron.hour[hour] {
				continue
			}
			for minute := 0; minute < 60; minute++ {
				if !cron.minute[minute] {
					continue
				}
				candidate := time.Date(year, month, dayOfMonth, hour, minute, 0, 0, loc)
				// Skip local times that do not exist because of DST jumps.
				localCandidate := candidate.In(loc)
				if localCandidate.Year() != year || localCandidate.Month() != month ||
					localCandidate.Day() != dayOfMonth || localCandidate.Hour() != hour ||
					localCandidate.Minute() != minute {
					continue
				}
				if candidate.After(after) {
					return candidate, true
				}
			}
		}
	}
	return time.Time{}, false
}

func parseTimeOfDay(value string) (int, int, bool) {
	parts := strings.Split(value, ":")
	if len(parts) != 2 || len(parts[0]) != 2 || len(parts[1]) != 2 {
		return 0, 0, false
	}
	hour, okHour := parseDigits(parts[0])
	minute, okMinute := parseDigits(parts[1])
	if !okHour || !okMinute || hour < 0 || hour > 23 || minute < 0 || minute > 59 {
		return 0, 0, false
	}
	return hour, minute, true
}

// Next returns the next scheduled occurrence strictly after after.
func (spec Spec) Next(after time.Time) (time.Time, bool, error) {
	switch spec.Kind {
	case "interval":
		if spec.IntervalSeconds < 1 || spec.IntervalSeconds > 31536000 {
			return time.Time{}, false, ErrInvalidSchedule
		}
		return after.Add(time.Duration(spec.IntervalSeconds) * time.Second), true, nil
	case "time":
		if !ValidTimezone(spec.Timezone) {
			return time.Time{}, false, ErrInvalidTimezone
		}
		hour, minute, ok := parseTimeOfDay(spec.TimeOfDay)
		if !ok {
			return time.Time{}, false, ErrInvalidSchedule
		}
		loc, err := time.LoadLocation(spec.Timezone)
		if err != nil {
			return time.Time{}, false, ErrInvalidTimezone
		}
		local := after.In(loc)
		base := time.Date(local.Year(), local.Month(), local.Day(), 12, 0, 0, 0, loc)
		for offset := 0; offset <= 3; offset++ {
			day := base.AddDate(0, 0, offset)
			year, month, dayOfMonth := day.Date()
			candidates := []time.Time{
				time.Date(year, month, dayOfMonth, hour, minute, 0, 0, loc),
				time.Date(year, month, dayOfMonth, hour, minute, 0, 0, loc).Add(time.Hour),
			}
			var best time.Time
			for _, candidate := range candidates {
				localCandidate := candidate.In(loc)
				if localCandidate.Year() != year || localCandidate.Month() != month ||
					localCandidate.Day() != dayOfMonth || localCandidate.Hour() != hour ||
					localCandidate.Minute() != minute {
					continue
				}
				if !candidate.After(after) {
					continue
				}
				if best.IsZero() || candidate.Before(best) {
					best = candidate
				}
			}
			if !best.IsZero() {
				return best, true, nil
			}
		}
		return time.Time{}, false, nil
	case "cron":
		if !ValidTimezone(spec.Timezone) {
			return time.Time{}, false, ErrInvalidTimezone
		}
		cron, err := ParseCron(spec.Cron)
		if err != nil {
			return time.Time{}, false, err
		}
		loc, err := time.LoadLocation(spec.Timezone)
		if err != nil {
			return time.Time{}, false, ErrInvalidTimezone
		}
		next, ok := cron.Next(after, loc)
		return next, ok, nil
	default:
		return time.Time{}, false, ErrInvalidSchedule
	}
}

// JitterKey returns the deterministic jitter input for this agent/schedule.
func (spec Spec) JitterKey() string {
	return spec.AgentID + "|" + spec.ID + "|" + spec.ScopeType + "|" + spec.ScopeID
}

// Jitter returns deterministic jitter in [0, jitterSeconds] for candidate.
func (spec Spec) Jitter(candidate time.Time) time.Duration {
	if spec.JitterSeconds <= 0 {
		return 0
	}
	digest := sha256.Sum256([]byte(spec.JitterKey() + "|" + candidate.UTC().Format(time.RFC3339Nano)))
	value := binary.BigEndian.Uint64(digest[:8])
	return time.Duration(value%uint64(spec.JitterSeconds+1)) * time.Second
}

// Due reports whether a schedule occurrence after last is due at now, taking
// deterministic jitter into account.
func (spec Spec) Due(now, last time.Time) (bool, error) {
	if !spec.Enabled {
		return false, nil
	}
	if last.IsZero() {
		return true, nil
	}
	next, ok, err := spec.Next(last)
	if err != nil || !ok {
		return false, err
	}
	dueAt := next.Add(spec.Jitter(next))
	return !now.Before(dueAt), nil
}

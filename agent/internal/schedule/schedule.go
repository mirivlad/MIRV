// Package schedule implements the cached agent schedule fallback: simple
// interval/time-of-day and five-field CRON evaluation in an IANA timezone with
// deterministic per-occurrence jitter. It uses only the Go standard library.
package schedule

import (
	"crypto/md5"
	"encoding/binary"
	"errors"
	"sort"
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
	minute        [60]bool
	hour          [24]bool
	day           [31]bool
	month         [12]bool
	weekday       [8]bool
	domRestricted bool
	dowRestricted bool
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
	// Match classic Vixie cron: a field that starts with '*' is considered
	// unrestricted for the day-of-month/day-of-week OR rule.
	parsed.domRestricted = !strings.HasPrefix(fields[2], "*")
	parsed.dowRestricted = !strings.HasPrefix(fields[4], "*")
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
	if !cron.month[int(month)-1] {
		return false
	}
	domMatch := cron.day[day-1]
	dow := int(weekday)
	dowMatch := cron.weekday[dow] || (dow == 0 && cron.weekday[7])
	if cron.domRestricted && cron.dowRestricted {
		return domMatch || dowMatch
	}
	return domMatch && dowMatch
}

// zoneOffsets returns the distinct UTC offsets active near a local calendar
// date. Sampling around the naive UTC day covers every offset that can map a
// wall-clock time on that local date.
func zoneOffsets(year int, month time.Month, day int, loc *time.Location) []int {
	base := time.Date(year, month, day, 0, 0, 0, 0, time.UTC)
	seen := make(map[int]bool)
	offsets := make([]int, 0, 2)
	for hours := -48; hours <= 48; hours += 3 {
		_, offset := base.Add(time.Duration(hours) * time.Hour).In(loc).Zone()
		if !seen[offset] {
			seen[offset] = true
			offsets = append(offsets, offset)
		}
	}
	return offsets
}

// resolveLocal returns every UTC instant whose local wall-clock time matches
// the requested date and time. Nonexistent local times (DST gaps) yield no
// instants; repeated local times (DST overlap) yield both instants sorted by
// UTC.
func resolveLocal(year int, month time.Month, day, hour, minute int, loc *time.Location, offsets []int) []time.Time {
	wallUTC := time.Date(year, month, day, hour, minute, 0, 0, time.UTC)
	instants := make([]time.Time, 0, 2)
	for _, offset := range offsets {
		instant := wallUTC.Add(-time.Duration(offset) * time.Second).In(loc)
		localYear, localMonth, localDay := instant.Date()
		if localYear != year || localMonth != month || localDay != day || instant.Hour() != hour || instant.Minute() != minute {
			continue
		}
		duplicate := false
		for _, existing := range instants {
			if existing.Equal(instant) {
				duplicate = true
				break
			}
		}
		if !duplicate {
			instants = append(instants, instant)
		}
	}
	sort.Slice(instants, func(i, j int) bool { return instants[i].Before(instants[j]) })
	return instants
}

// Next returns the first CRON occurrence strictly after after in loc.
func (cron Cron) Next(after time.Time, loc *time.Location) (time.Time, bool) {
	local := after.In(loc)
	base := time.Date(local.Year(), local.Month(), local.Day(), 12, 0, 0, 0, loc)
	// Ten years covers rare dates such as Feb 29 across the 2096-2104 gap.
	const maxDays = 10 * 366
	for offset := 0; offset <= maxDays; offset++ {
		day := base.AddDate(0, 0, offset)
		year, month, dayOfMonth := day.Date()
		if !cron.matchesDate(year, month, dayOfMonth, day.Weekday()) {
			continue
		}
		offsets := zoneOffsets(year, month, dayOfMonth, loc)
		var best time.Time
		for hour := 0; hour < 24; hour++ {
			if !cron.hour[hour] {
				continue
			}
			for minute := 0; minute < 60; minute++ {
				if !cron.minute[minute] {
					continue
				}
				for _, candidate := range resolveLocal(year, month, dayOfMonth, hour, minute, loc, offsets) {
					if !candidate.After(after) {
						continue
					}
					if best.IsZero() || candidate.Before(best) {
						best = candidate
					}
				}
			}
		}
		if !best.IsZero() {
			return best, true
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
		for offset := 0; offset <= 4; offset++ {
			day := base.AddDate(0, 0, offset)
			year, month, dayOfMonth := day.Date()
			offsets := zoneOffsets(year, month, dayOfMonth, loc)
			var best time.Time
			for _, candidate := range resolveLocal(year, month, dayOfMonth, hour, minute, loc, offsets) {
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
	candidateUTC := candidate.UTC().Truncate(time.Microsecond)
	input := strings.ToLower(spec.JitterKey() + "|" + candidateUTC.Format("2006-01-02T15:04:05.000000Z"))
	digest := md5.Sum([]byte(input))
	value := binary.BigEndian.Uint32(digest[:4])
	return time.Duration(uint64(value)%(uint64(spec.JitterSeconds)+1)) * time.Second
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

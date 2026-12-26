package schedule

import (
	"testing"
	"time"
)

func TestValidateCronRangesAndSteps(t *testing.T) {
	valid := []string{
		"* * * * *",
		"0 3 * * *",
		"*/5 0-23/2 1,15 1-12 0-7",
		"30 1 29 2 7",
		"0 0 31 12 5-7",
	}
	for _, expression := range valid {
		if err := ValidateCron(expression); err != nil {
			t.Fatalf("valid cron rejected %q: %v", expression, err)
		}
	}
	invalid := []string{
		"", "* * *", "* * * * * *", "60 * * * *", "* 24 * * *", "* * 0 * *",
		"* * 32 * *", "* * * 13 *", "* * * * 8", "*/0 * * * *", "*/60 * * * *",
		"5-2 * * * *", "*/2/3 * * * *", "1/5 * * * *", "1,,2 * * * *",
		"5- * * * *", "*/x * * * *", "* * * * * extra",
	}
	for _, expression := range invalid {
		if ValidateCron(expression) == nil {
			t.Fatalf("invalid cron accepted %q", expression)
		}
	}
}

func TestTimezoneValidation(t *testing.T) {
	for _, zone := range []string{"UTC", "Europe/Moscow", "America/New_York", "Asia/Tokyo"} {
		if !ValidTimezone(zone) {
			t.Fatalf("valid timezone rejected %q", zone)
		}
	}
	for _, zone := range []string{"", "Local", "Mars/Olympus", "../UTC", "/etc/localtime", "UTC\n"} {
		if ValidTimezone(zone) {
			t.Fatalf("invalid timezone accepted %q", zone)
		}
	}
}

func TestCronNextInTimezone(t *testing.T) {
	cron, err := ParseCron("0 3 * * 1-5")
	if err != nil {
		t.Fatal(err)
	}
	loc, err := time.LoadLocation("Europe/Moscow")
	if err != nil {
		t.Fatal(err)
	}
	// Friday 2026-12-18 04:00 MSK -> Monday 2026-12-21 03:00 MSK = 00:00 UTC.
	after := time.Date(2026, 12, 18, 1, 0, 0, 0, time.UTC)
	next, ok := cron.Next(after, loc)
	if !ok {
		t.Fatal("next cron occurrence missing")
	}
	want := time.Date(2026, 12, 21, 0, 0, 0, 0, time.UTC)
	if !next.Equal(want) {
		t.Fatalf("next = %s, want %s", next.UTC(), want)
	}
	// Sunday is both 0 and 7.
	sunday, err := ParseCron("30 2 * * 7")
	if err != nil {
		t.Fatal(err)
	}
	nextSunday, ok := sunday.Next(time.Date(2026, 12, 19, 0, 0, 0, 0, loc), loc)
	if !ok || nextSunday.Weekday() != time.Sunday || nextSunday.Hour() != 2 || nextSunday.Minute() != 30 {
		t.Fatalf("sunday match = %s ok=%v", nextSunday, ok)
	}
}

func TestTimeScheduleAndDST(t *testing.T) {
	spec := Spec{Kind: "time", TimeOfDay: "03:00", Timezone: "Europe/Moscow", Enabled: true}
	after := time.Date(2026, 12, 19, 23, 59, 59, 0, time.UTC)
	next, ok, err := spec.Next(after)
	if err != nil || !ok {
		t.Fatalf("next time: ok=%v err=%v", ok, err)
	}
	if want := time.Date(2026, 12, 20, 0, 0, 0, 0, time.UTC); !next.Equal(want) {
		t.Fatalf("next = %s, want %s", next.UTC(), want)
	}
	already := time.Date(2026, 12, 20, 0, 0, 1, 0, time.UTC)
	next, ok, err = spec.Next(already)
	if err != nil || !ok {
		t.Fatalf("next time day2: ok=%v err=%v", ok, err)
	}
	if want := time.Date(2026, 12, 21, 0, 0, 0, 0, time.UTC); !next.Equal(want) {
		t.Fatalf("next day2 = %s, want %s", next.UTC(), want)
	}

	ny := Spec{Kind: "time", TimeOfDay: "03:00", Timezone: "America/New_York", Enabled: true}
	// 2026-03-07 12:00 EST; 2026-03-08 is DST start, 03:00 EDT = 07:00 UTC.
	next, ok, err = ny.Next(time.Date(2026, 3, 7, 18, 0, 0, 0, time.UTC))
	if err != nil || !ok {
		t.Fatalf("next DST time: ok=%v err=%v", ok, err)
	}
	if want := time.Date(2026, 3, 8, 7, 0, 0, 0, time.UTC); !next.Equal(want) {
		t.Fatalf("DST next = %s, want %s", next.UTC(), want)
	}
}

func TestDueWithJitterAndDisabledOverride(t *testing.T) {
	spec := Spec{
		ID: "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa", AgentID: "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb",
		Kind: "cron", Cron: "0 3 * * *", Timezone: "UTC", JitterSeconds: 300, Enabled: true,
	}
	last := time.Date(2026, 12, 19, 4, 0, 0, 0, time.UTC)
	due, err := spec.Due(time.Date(2026, 12, 20, 2, 59, 59, 0, time.UTC), last)
	if err != nil || due {
		t.Fatalf("due before candidate: due=%v err=%v", due, err)
	}
	candidate := time.Date(2026, 12, 20, 3, 0, 0, 0, time.UTC)
	jitter := spec.Jitter(candidate)
	if jitter < 0 || jitter > 300*time.Second {
		t.Fatalf("jitter out of range: %s", jitter)
	}
	if other := spec.Jitter(candidate); other != jitter {
		t.Fatalf("jitter is not deterministic: %s vs %s", jitter, other)
	}
	if due, _ := spec.Due(candidate.Add(jitter-time.Second), last); due {
		t.Fatal("due before jitter elapsed")
	}
	if due, _ := spec.Due(candidate.Add(jitter), last); !due {
		t.Fatal("not due at jitter deadline")
	}
	spec.Enabled = false
	if due, _ := spec.Due(candidate.Add(time.Hour), last); due {
		t.Fatal("disabled schedule still due")
	}
	if jitter := spec.Jitter(candidate); jitter < 0 || jitter > 300*time.Second {
		t.Fatalf("jitter changed with enabled flag: %s", jitter)
	}
}

func TestIntervalNextAndFirstCollection(t *testing.T) {
	spec := Spec{Kind: "interval", IntervalSeconds: 3600, Enabled: true}
	last := time.Date(2026, 12, 20, 10, 0, 0, 0, time.UTC)
	if due, err := spec.Due(time.Date(2026, 12, 20, 10, 59, 59, 0, time.UTC), last); err != nil || due {
		t.Fatalf("interval due too early: due=%v err=%v", due, err)
	}
	if due, err := spec.Due(time.Date(2026, 12, 20, 11, 0, 0, 0, time.UTC), last); err != nil || !due {
		t.Fatalf("interval not due: due=%v err=%v", due, err)
	}
	if due, err := spec.Due(last, time.Time{}); err != nil || !due {
		t.Fatalf("first collection not due: due=%v err=%v", due, err)
	}
}

func TestCronDayOfMonthDayOfWeekClassicOR(t *testing.T) {
	cron, err := ParseCron("0 12 13 * 5")
	if err != nil {
		t.Fatal(err)
	}
	// 2026-01-02 is Friday (day 2, not 13): matching day-of-week is enough.
	after := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)
	next, ok := cron.Next(after, time.UTC)
	if !ok || !next.Equal(time.Date(2026, 1, 2, 12, 0, 0, 0, time.UTC)) {
		t.Fatalf("Friday OR next = %s ok=%v", next, ok)
	}
	// 2026-01-13 is Tuesday (day 13, not Friday): matching day-of-month is enough.
	after = time.Date(2026, 1, 12, 12, 0, 0, 0, time.UTC)
	next, ok = cron.Next(after, time.UTC)
	if !ok || !next.Equal(time.Date(2026, 1, 13, 12, 0, 0, 0, time.UTC)) {
		t.Fatalf("day OR next = %s ok=%v", next, ok)
	}
	// A restricted DOM with wildcard DOW still means only the 13th.
	monthly, err := ParseCron("0 12 13 * *")
	if err != nil {
		t.Fatal(err)
	}
	next, ok = monthly.Next(time.Date(2026, 1, 2, 0, 0, 0, 0, time.UTC), time.UTC)
	if !ok || next.Day() != 13 || next.Month() != time.January {
		t.Fatalf("restricted DOM only next = %s ok=%v", next, ok)
	}
	// A restricted DOW with wildcard DOM still means only Friday.
	friday, err := ParseCron("0 12 * * 5")
	if err != nil {
		t.Fatal(err)
	}
	next, ok = friday.Next(time.Date(2026, 1, 12, 0, 0, 0, 0, time.UTC), time.UTC)
	if !ok || next.Weekday() != time.Friday || next.Day() != 16 {
		t.Fatalf("restricted DOW only next = %s ok=%v", next, ok)
	}
}

func TestCronRareDatesAcross2096To2104(t *testing.T) {
	cron, err := ParseCron("0 12 29 2 *")
	if err != nil {
		t.Fatal(err)
	}
	after := time.Date(2095, 1, 1, 0, 0, 0, 0, time.UTC)
	want := []time.Time{
		time.Date(2096, 2, 29, 12, 0, 0, 0, time.UTC),
		time.Date(2104, 2, 29, 12, 0, 0, 0, time.UTC),
	}
	for _, expected := range want {
		next, ok := cron.Next(after, time.UTC)
		if !ok || !next.Equal(expected) {
			t.Fatalf("rare next after %s = %s ok=%v, want %s", after, next, ok, expected)
		}
		after = next
	}
	next, ok := cron.Next(time.Date(2096, 3, 1, 0, 0, 0, 0, time.UTC), time.UTC)
	if !ok || !next.Equal(want[1]) {
		t.Fatalf("2096->2104 next = %s ok=%v, want %s", next, ok, want[1])
	}
}

func TestCronDSTSkipsGapAndEnumeratesOverlap(t *testing.T) {
	loc, err := time.LoadLocation("America/New_York")
	if err != nil {
		t.Fatal(err)
	}
	gapCron, err := ParseCron("30 2 * * *")
	if err != nil {
		t.Fatal(err)
	}
	// 2026-03-08 02:30 does not exist: skip that day.
	next, ok := gapCron.Next(time.Date(2026, 3, 7, 12, 0, 0, 0, time.UTC), loc)
	wantGapNext := time.Date(2026, 3, 9, 6, 30, 0, 0, time.UTC)
	if !ok || next.IsZero() || !next.Equal(wantGapNext) {
		t.Fatalf("gap next = %s ok=%v, want %s", next.UTC(), ok, wantGapNext)
	}

	overlapCron, err := ParseCron("30 1 * * *")
	if err != nil {
		t.Fatal(err)
	}
	first, ok := overlapCron.Next(time.Date(2026, 11, 1, 0, 0, 0, 0, time.UTC), loc)
	if !ok || !first.Equal(time.Date(2026, 11, 1, 5, 30, 0, 0, time.UTC)) {
		t.Fatalf("overlap first = %s ok=%v", first.UTC(), ok)
	}
	second, ok := overlapCron.Next(first, loc)
	if !ok || !second.Equal(time.Date(2026, 11, 1, 6, 30, 0, 0, time.UTC)) {
		t.Fatalf("overlap second = %s ok=%v", second.UTC(), ok)
	}
	third, ok := overlapCron.Next(second, loc)
	if !ok || !third.Equal(time.Date(2026, 11, 2, 6, 30, 0, 0, time.UTC)) {
		t.Fatalf("overlap next day = %s ok=%v", third.UTC(), ok)
	}

	// Time-of-day schedules use the same gap/overlap semantics.
	gapSpec := Spec{Kind: "time", TimeOfDay: "02:30", Timezone: "America/New_York", Enabled: true}
	next, ok, err = gapSpec.Next(time.Date(2026, 3, 7, 12, 0, 0, 0, time.UTC))
	if err != nil || !ok || !next.Equal(wantGapNext) {
		t.Fatalf("time gap next = %s ok=%v err=%v", next.UTC(), ok, err)
	}
	overlapSpec := Spec{Kind: "time", TimeOfDay: "01:30", Timezone: "America/New_York", Enabled: true}
	next, ok, err = overlapSpec.Next(time.Date(2026, 11, 1, 0, 0, 0, 0, time.UTC))
	if err != nil || !ok || !next.Equal(time.Date(2026, 11, 1, 5, 30, 0, 0, time.UTC)) {
		t.Fatalf("time overlap first = %s ok=%v err=%v", next.UTC(), ok, err)
	}
	next, ok, err = overlapSpec.Next(next)
	if err != nil || !ok || !next.Equal(time.Date(2026, 11, 1, 6, 30, 0, 0, time.UTC)) {
		t.Fatalf("time overlap second = %s ok=%v err=%v", next.UTC(), ok, err)
	}
}

func TestUnifiedJitterVector(t *testing.T) {
	spec := Spec{
		ID:            "22222222-2222-4222-8222-222222222222",
		AgentID:       "11111111-1111-4111-8111-111111111111",
		ScopeType:     "agent",
		ScopeID:       "33333333-3333-4333-8333-333333333333",
		JitterSeconds: 300,
		Enabled:       true,
	}
	candidate := time.Date(2026, 1, 5, 11, 0, 0, 0, time.UTC)
	if got := spec.Jitter(candidate); got != 65*time.Second {
		t.Fatalf("jitter = %s, want 65s (shared Go/PostgreSQL vector)", got)
	}
	// Microseconds are canonicalized identically to PostgreSQL timestamps.
	withNanos := candidate.Add(123456789 * time.Nanosecond)
	if got := spec.Jitter(withNanos); got != spec.Jitter(withNanos.Truncate(time.Microsecond)) {
		t.Fatalf("microsecond canonicalization mismatch: %s", got)
	}
	if got := (&Spec{JitterSeconds: 0}).Jitter(candidate); got != 0 {
		t.Fatalf("zero jitter = %s", got)
	}
}

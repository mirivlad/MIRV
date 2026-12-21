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

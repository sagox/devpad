package tools

import (
	"strings"
	"testing"
	"time"
)

func TestCronMacros(t *testing.T) {
	now := time.Date(2026, 6, 15, 10, 15, 30, 0, time.UTC)

	cases := []struct {
		expr      string
		wantNorm  string
		firstUTC  string
		secondUTC string
	}{
		{"@hourly", "0 * * * *", "2026-06-15T11:00:00Z", "2026-06-15T12:00:00Z"},
		{"@daily", "0 0 * * *", "2026-06-16T00:00:00Z", "2026-06-17T00:00:00Z"},
		{"@midnight", "0 0 * * *", "2026-06-16T00:00:00Z", "2026-06-17T00:00:00Z"},
		{"@weekly", "0 0 * * 0", "2026-06-21T00:00:00Z", "2026-06-28T00:00:00Z"},
		{"@monthly", "0 0 1 * *", "2026-07-01T00:00:00Z", "2026-08-01T00:00:00Z"},
		{"@yearly", "0 0 1 1 *", "2027-01-01T00:00:00Z", "2028-01-01T00:00:00Z"},
		{"@ANNUALLY", "0 0 1 1 *", "2027-01-01T00:00:00Z", "2028-01-01T00:00:00Z"},
	}

	for _, tc := range cases {
		t.Run(tc.expr, func(t *testing.T) {
			res, err := ExplainCron(tc.expr, 2, "UTC", now)
			if err != nil {
				t.Fatalf("ExplainCron(%s): %v", tc.expr, err)
			}
			if res.Normalized != tc.wantNorm {
				t.Errorf("Normalized = %q, want %q", res.Normalized, tc.wantNorm)
			}
			if len(res.NextRuns) != 2 {
				t.Fatalf("len(NextRuns) = %d, want 2", len(res.NextRuns))
			}
			if res.NextRuns[0].UTC != tc.firstUTC {
				t.Errorf("first run = %q, want %q", res.NextRuns[0].UTC, tc.firstUTC)
			}
			if res.NextRuns[1].UTC != tc.secondUTC {
				t.Errorf("second run = %q, want %q", res.NextRuns[1].UTC, tc.secondUTC)
			}
		})
	}
}

func TestCronNamedRangesStepsAndSunday(t *testing.T) {
	// 2026-06-12 is a Friday.
	now := time.Date(2026, 6, 12, 8, 0, 0, 0, time.UTC)

	t.Run("MON-FRI weekdays", func(t *testing.T) {
		res, err := ExplainCron("30 9 * * MON-FRI", 3, "UTC", now)
		if err != nil {
			t.Fatalf("ExplainCron: %v", err)
		}
		if res.Normalized != "30 9 * * 1-5" {
			t.Errorf("Normalized = %q, want 30 9 * * 1-5", res.Normalized)
		}
		want := []string{
			"2026-06-12T09:30:00Z", // Fri
			"2026-06-15T09:30:00Z", // Mon
			"2026-06-16T09:30:00Z", // Tue
		}
		for i, w := range want {
			if res.NextRuns[i].UTC != w {
				t.Errorf("run[%d] = %q, want %q", i, res.NextRuns[i].UTC, w)
			}
		}
	})

	t.Run("Sunday as 7 and FRI-SUN", func(t *testing.T) {
		res7, err := ExplainCron("0 12 * * 7", 1, "UTC", now)
		if err != nil {
			t.Fatalf("ExplainCron dow=7: %v", err)
		}
		if res7.NextRuns[0].UTC != "2026-06-14T12:00:00Z" {
			t.Errorf("dow=7 first run = %q, want 2026-06-14T12:00:00Z", res7.NextRuns[0].UTC)
		}

		resFriSun, err := ExplainCron("0 12 * * FRI-SUN", 3, "UTC", now)
		if err != nil {
			t.Fatalf("ExplainCron FRI-SUN: %v", err)
		}
		want := []string{
			"2026-06-12T12:00:00Z", // Fri
			"2026-06-13T12:00:00Z", // Sat
			"2026-06-14T12:00:00Z", // Sun
		}
		for i, w := range want {
			if resFriSun.NextRuns[i].UTC != w {
				t.Errorf("FRI-SUN run[%d] = %q, want %q", i, resFriSun.NextRuns[i].UTC, w)
			}
		}
	})

	t.Run("range with step and named month", func(t *testing.T) {
		res, err := ExplainCron("10-40/15 8 * JUN,DEC *", 3, "UTC", now)
		if err != nil {
			t.Fatalf("ExplainCron: %v", err)
		}
		want := []string{
			"2026-06-12T08:10:00Z",
			"2026-06-12T08:25:00Z",
			"2026-06-12T08:40:00Z",
		}
		for i, w := range want {
			if res.NextRuns[i].UTC != w {
				t.Errorf("run[%d] = %q, want %q", i, res.NextRuns[i].UTC, w)
			}
		}
	})
}

func TestCronVixieDOMDOWSemantics(t *testing.T) {
	// June 2026:
	// June 1 is Monday. June 8 is Monday. June 15 is Monday. June 22 is Monday.
	// With "0 0 10 * 1" (10th of month OR every Monday):
	// Starting 2026-06-07 (Sunday), runs should be:
	// 2026-06-08 (Mon), 2026-06-10 (Wed, 10th!), 2026-06-15 (Mon), 2026-06-22 (Mon).
	now := time.Date(2026, 6, 7, 12, 0, 0, 0, time.UTC)
	res, err := ExplainCron("0 0 10 * 1", 4, "UTC", now)
	if err != nil {
		t.Fatalf("ExplainCron: %v", err)
	}

	want := []string{
		"2026-06-08T00:00:00Z",
		"2026-06-10T00:00:00Z",
		"2026-06-15T00:00:00Z",
		"2026-06-22T00:00:00Z",
	}
	for i, w := range want {
		if res.NextRuns[i].UTC != w {
			t.Errorf("OR-semantics run[%d] = %q, want %q", i, res.NextRuns[i].UTC, w)
		}
	}
	if !strings.Contains(res.Description, "or") {
		t.Errorf("Description %q should reflect OR semantics", res.Description)
	}
}

func TestCronLeapYearTimezoneDSTAndCountLimits(t *testing.T) {
	t.Run("leap year Feb 29", func(t *testing.T) {
		now := time.Date(2023, 3, 1, 0, 0, 0, 0, time.UTC)
		res, err := ExplainCron("0 0 29 2 *", 2, "UTC", now)
		if err != nil {
			t.Fatalf("ExplainCron leap year: %v", err)
		}
		if res.NextRuns[0].UTC != "2024-02-29T00:00:00Z" {
			t.Errorf("first leap run = %q, want 2024-02-29T00:00:00Z", res.NextRuns[0].UTC)
		}
		if res.NextRuns[1].UTC != "2028-02-29T00:00:00Z" {
			t.Errorf("second leap run = %q, want 2028-02-29T00:00:00Z", res.NextRuns[1].UTC)
		}
	})

	t.Run("timezone America/New_York and DST spring forward", func(t *testing.T) {
		loc, err := time.LoadLocation("America/New_York")
		if err != nil {
			t.Fatalf("LoadLocation: %v", err)
		}
		// 2025-03-09 02:00 jumps directly to 03:00 EDT in America/New_York.
		now := time.Date(2025, 3, 9, 1, 0, 0, 0, loc)
		res, err := ExplainCron("30 * * * *", 3, "America/New_York", now)
		if err != nil {
			t.Fatalf("ExplainCron DST: %v", err)
		}
		wantLocal := []string{
			"2025-03-09T01:30:00-05:00",
			"2025-03-09T03:30:00-04:00",
			"2025-03-09T04:30:00-04:00",
		}
		for i, w := range wantLocal {
			if res.NextRuns[i].Local != w {
				t.Errorf("DST run[%d].Local = %q, want %q", i, res.NextRuns[i].Local, w)
			}
		}
	})

	t.Run("default count 10 and max cap 50", func(t *testing.T) {
		now := time.Date(2026, 6, 15, 12, 0, 0, 0, time.UTC)
		resDef, err := ExplainCron("* * * * *", 0, "", now)
		if err != nil {
			t.Fatalf("ExplainCron default count: %v", err)
		}
		if len(resDef.NextRuns) != 10 {
			t.Errorf("default count = %d, want 10", len(resDef.NextRuns))
		}

		resMax, err := ExplainCron("* * * * *", 200, "", now)
		if err != nil {
			t.Fatalf("ExplainCron max count: %v", err)
		}
		if len(resMax.NextRuns) != 50 {
			t.Errorf("capped count = %d, want 50", len(resMax.NextRuns))
		}
	})
}

func TestCronDescriptions(t *testing.T) {
	now := time.Date(2026, 6, 15, 12, 0, 0, 0, time.UTC)

	cases := []struct {
		expr         string
		wantContains []string
	}{
		{"* * * * *", []string{"Every minute"}},
		{"*/5 * * * *", []string{"Every 5 minutes"}},
		{"0 * * * *", []string{"Every hour"}},
		{"0 0 * * *", []string{"Every day", "00:00"}},
		{"*/15 9-17 * * 1-5", []string{"Every 15 minutes", "09:00", "17:59", "Monday through Friday"}},
		{"0 0 1 * *", []string{"00:00", "day 1"}},
		{"0 0 1 1 *", []string{"00:00", "day 1", "January"}},
	}

	for _, tc := range cases {
		res, err := ExplainCron(tc.expr, 1, "UTC", now)
		if err != nil {
			t.Fatalf("ExplainCron(%s): %v", tc.expr, err)
		}
		for _, sub := range tc.wantContains {
			if !strings.Contains(res.Description, sub) {
				t.Errorf("ExplainCron(%s) description = %q, want substring %q", tc.expr, res.Description, sub)
			}
		}
	}
}

func TestCronErrors(t *testing.T) {
	now := time.Date(2026, 6, 15, 12, 0, 0, 0, time.UTC)

	bad := []struct {
		expr string
		tz   string
	}{
		{"", "UTC"},
		{"* * * *", "UTC"},
		{"* * * * * *", "UTC"},
		{"@weeklyish", "UTC"},
		{"* * * * *", "Mars/Olympus"},
		{"60 * * * *", "UTC"},
		{"* 24 * * *", "UTC"},
		{"* * 0 * *", "UTC"},
		{"* * 32 * *", "UTC"},
		{"* * * 13 *", "UTC"},
		{"* * * JANU *", "UTC"},
		{"* * * * FUNDAY", "UTC"},
		{"*/0 * * * *", "UTC"},
		{"10-5 * * * *", "UTC"},
		{"1,,2 * * * *", "UTC"},
		{"0 0 31 2 *", "UTC"}, // Feb 31 never occurs
	}

	for _, tc := range bad {
		if _, err := ExplainCron(tc.expr, 5, tc.tz, now); err == nil {
			t.Errorf("expected error for expr=%q tz=%q, got nil", tc.expr, tc.tz)
		}
	}
}

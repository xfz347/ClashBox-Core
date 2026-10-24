package mitm

import (
	"testing"
	"time"
)

func TestCronScheduleValid(t *testing.T) {
	valid := []string{
		"* * * * *",
		"0 9 * * *",
		"*/30 * * * *",
		"0 0 1 1 *",
		"30 8 15 * 1-5",
		"0 9,18 * * *",
		"0-30/10 * * * *",
	}
	invalid := []string{
		"",
		"* * * *",
		"* * * * * *",
		"a b c d e",
		"60 * * * *",
		"* 24 * * *",
		"* * 0 * *",
		"* * * 13 *",
	}
	for _, s := range valid {
		if !cronScheduleValid(s) {
			t.Errorf("expected valid schedule: %q", s)
		}
	}
	for _, s := range invalid {
		if cronScheduleValid(s) {
			t.Errorf("expected invalid schedule: %q", s)
		}
	}
}

func TestCronMatchesEveryMinute(t *testing.T) {
	tm := time.Date(2026, 10, 24, 9, 5, 30, 0, time.Local)
	if !cronMatches("* * * * *", tm) {
		t.Errorf("* * * * * should match any minute")
	}
}

func TestCronMatchesDaily(t *testing.T) {
	match := time.Date(2026, 10, 24, 9, 0, 0, 0, time.Local)
	if !cronMatches("0 9 * * *", match) {
		t.Errorf("0 9 * * * should match 09:00")
	}
	notMatch := time.Date(2026, 10, 24, 9, 1, 0, 0, time.Local)
	if cronMatches("0 9 * * *", notMatch) {
		t.Errorf("0 9 * * * should NOT match 09:01")
	}
}

func TestCronMatchesStep(t *testing.T) {
	// */30 * * * * → every 30 minutes
	for m := 0; m <= 59; m++ {
		tm := time.Date(2026, 1, 1, 0, m, 0, 0, time.Local)
		want := m%30 == 0
		if got := cronMatches("*/30 * * * *", tm); got != want {
			t.Errorf("*/30 * * * * at minute %d: got %v want %v", m, got, want)
		}
	}
}

func TestCronMatchesRangeStep(t *testing.T) {
	// 0-30/10 * * * * → 0,10,20,30
	for m := 0; m <= 59; m++ {
		tm := time.Date(2026, 1, 1, 0, m, 0, 0, time.Local)
		want := m <= 30 && m%10 == 0
		if got := cronMatches("0-30/10 * * * *", tm); got != want {
			t.Errorf("0-30/10 * * * * at minute %d: got %v want %v", m, got, want)
		}
	}
}

func TestCronMatchesList(t *testing.T) {
	m9 := time.Date(2026, 1, 1, 9, 0, 0, 0, time.Local)
	m18 := time.Date(2026, 1, 1, 18, 0, 0, 0, time.Local)
	m12 := time.Date(2026, 1, 1, 12, 0, 0, 0, time.Local)
	if !cronMatches("0 9,18 * * *", m9) {
		t.Errorf("0 9,18 * * * should match 09:00")
	}
	if !cronMatches("0 9,18 * * *", m18) {
		t.Errorf("0 9,18 * * * should match 18:00")
	}
	if cronMatches("0 9,18 * * *", m12) {
		t.Errorf("0 9,18 * * * should NOT match 12:00")
	}
}

func TestCronMatchesWeekday(t *testing.T) {
	mon := time.Date(2026, 10, 26, 9, 0, 0, 0, time.Local) // Monday
	sun := time.Date(2026, 10, 25, 9, 0, 0, 0, time.Local) // Sunday
	if !cronMatches("0 9 * * 1", mon) {
		t.Errorf("0 9 * * 1 should match Monday")
	}
	if cronMatches("0 9 * * 1", sun) {
		t.Errorf("0 9 * * 1 should NOT match Sunday")
	}
}

func TestMatchCronField(t *testing.T) {
	cases := []struct {
		field string
		value int
		want  bool
	}{
		{"*", 5, true},
		{"5", 5, true},
		{"5", 6, false},
		{"1-5", 3, true},
		{"1-5", 6, false},
		{"1-5", 0, false},
		{"*/15", 30, true},
		{"*/15", 31, false},
		{"1,3,5", 3, true},
		{"1,3,5", 4, false},
	}
	for _, c := range cases {
		if got := matchCronField(c.field, c.value, 0, 59); got != c.want {
			t.Errorf("matchCronField(%q, %d): got %v want %v", c.field, c.value, got, c.want)
		}
	}
}

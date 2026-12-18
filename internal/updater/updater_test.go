package updater

import (
	"testing"
	"time"
)

func TestNextUpdateAt(t *testing.T) {
	loc, err := time.LoadLocation("Europe/Madrid")
	if err != nil {
		t.Fatal(err)
	}
	machineID := "incus-container-01"

	// At 01:00 local time, next update should be today between 02:00 and 04:30
	now := time.Date(2026, 12, 17, 1, 0, 0, 0, loc)
	next := NextUpdateAt(now, loc, machineID)
	if next.Day() != 17 || next.Hour() < 2 || next.Hour() > 4 {
		t.Fatalf("unexpected next update time: %v", next)
	}

	// At 05:00 local time, next update should be tomorrow
	nowLater := time.Date(2026, 12, 17, 5, 0, 0, 0, loc)
	nextLater := NextUpdateAt(nowLater, loc, machineID)
	if nextLater.Day() != 18 || nextLater.Hour() < 2 || nextLater.Hour() > 4 {
		t.Fatalf("unexpected next update time after window: %v", nextLater)
	}
}

func TestNextSaturdayUpdateAt(t *testing.T) {
	loc, err := time.LoadLocation("Europe/Madrid")
	if err != nil {
		t.Fatal(err)
	}
	// 2026-12-17 is Thursday
	thursday := time.Date(2026, 12, 17, 14, 0, 0, 0, loc)
	baseSlot := time.Date(2026, 12, 18, 3, 30, 0, 0, loc)
	sat := NextSaturdayUpdateAt(thursday, loc, baseSlot)
	if sat.Weekday() != time.Saturday || sat.Day() != 19 || sat.Hour() != 3 || sat.Minute() != 30 {
		t.Fatalf("unexpected Saturday slot: %v", sat)
	}
	if !IsSaturdayNight(sat, loc) {
		t.Fatal("expected Saturday 03:30 to be IsSaturdayNight")
	}
	if IsSaturdayNight(thursday, loc) {
		t.Fatal("expected Thursday not to be IsSaturdayNight")
	}
}

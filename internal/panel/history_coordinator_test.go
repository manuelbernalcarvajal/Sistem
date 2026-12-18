package panel

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	"github.com/manuelbernalcarvajal/Sistem/internal/protocol"
)

func TestHistoryStoreAndOutage(t *testing.T) {
	dir := t.TempDir()
	hs, err := NewHistoryStore(filepath.Join(dir, "history.json"))
	if err != nil {
		t.Fatal(err)
	}

	now := time.Now().UTC()
	hs.RecordSample("k1", "node-1", 30, 15, 25, now.Add(-40*time.Minute))
	hs.RecordSample("k1", "node-1", 35, 20, 26, now)
	hs.RecordOutage("k1", "node-1", now.Add(-10*time.Minute), now.Add(-5*time.Minute), now)

	list := hs.ListHistory(now)
	if len(list) != 1 || len(list[0].Samples) != 2 || len(list[0].Outages) != 1 {
		t.Fatalf("unexpected history: %+v", list)
	}
}

func TestCoordinatorSpacingAndOverflow(t *testing.T) {
	coord := NewCoordinator(10 * time.Millisecond)
	loc, _ := time.LoadLocation("Europe/Madrid")
	prop := time.Date(2026, 12, 19, 2, 0, 0, 0, loc)

	// 1st node gets 02:00 approved
	r1 := coord.Evaluate(context.Background(), "n1", prop, "Europe/Madrid")
	if !r1.Approved || r1.AssignedAt.Hour() != 2 || r1.AssignedAt.Minute() != 0 {
		t.Fatalf("expected 02:00 approved for n1, got %+v", r1)
	}

	// 2nd node proposing 02:00 gets rebalanced to 02:30
	r2 := coord.Evaluate(context.Background(), "n2", prop, "Europe/Madrid")
	if r2.Approved || r2.AssignedAt.Hour() != 2 || r2.AssignedAt.Minute() != 30 {
		t.Fatalf("expected 02:30 rebalanced for n2, got %+v", r2)
	}

	// Fill remaining 3 slots (03:00, 03:30, 04:00)
	_ = coord.Evaluate(context.Background(), "n3", prop.Add(60*time.Minute), "Europe/Madrid")
	_ = coord.Evaluate(context.Background(), "n4", prop.Add(90*time.Minute), "Europe/Madrid")
	_ = coord.Evaluate(context.Background(), "n5", prop.Add(120*time.Minute), "Europe/Madrid")

	// 6th node overflows cleanly into 2-by-2 balancing (02:00)
	r6 := coord.Evaluate(context.Background(), "n6", prop, "Europe/Madrid")
	if !r6.Approved || r6.AssignedAt.Hour() != 2 || r6.AssignedAt.Minute() != 0 {
		t.Fatalf("expected 6th node to balance into 02:00, got %+v", r6)
	}
}

func TestAddBufferedSamplesAndLogStore(t *testing.T) {
	dir := t.TempDir()
	hs, err := NewHistoryStore(filepath.Join(dir, "history.json"))
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	hs.AddBufferedSamples("k1", "node-1", []protocol.BufferedSample{
		{Timestamp: now.Add(-20 * time.Minute), RAMPct: 20, CPUPct: 10, DiskPct: 30},
		{Timestamp: now.Add(-19 * time.Minute), RAMPct: 21, CPUPct: 11, DiskPct: 30}, // deduplicated (<5m)
		{Timestamp: now.Add(-10 * time.Minute), RAMPct: 25, CPUPct: 15, DiskPct: 31},
	}, now)
	list := hs.ListHistory(now)
	if len(list) != 1 || len(list[0].Samples) != 2 {
		t.Fatalf("expected 2 deduplicated samples, got %+v", list)
	}

	ls, err := NewLogStore(filepath.Join(dir, "logs.json"))
	if err != nil {
		t.Fatal(err)
	}
	ls.Append("k1", "node-1", []protocol.LogEntry{
		{Timestamp: now.Add(-25 * time.Hour), Source: "agent", Level: "INFO", Message: "too old"},
		{Timestamp: now.Add(-1 * time.Hour), Source: "agent", Level: "ERROR", Message: "recent error"},
	}, now)
	logs := ls.List(now)
	if len(logs) != 1 || logs[0].Message != "recent error" || logs[0].Level != "ERROR" {
		t.Fatalf("unexpected logs: %+v", logs)
	}
}

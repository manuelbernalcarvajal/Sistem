package main

import (
	"context"
	"path/filepath"
	"testing"
	"time"
)

func TestPendingBufferAndLogCollector(t *testing.T) {
	dir := t.TempDir()
	pb := NewPendingBuffer(filepath.Join(dir, "pending.json"))

	now := time.Now().UTC()
	pb.AddSample(now.Add(-15*time.Minute), 20, 10, 30)
	pb.AddSample(now.Add(-14*time.Minute), 25, 15, 30) // deduped (<5m)
	pb.AddSample(now.Add(-5*time.Minute), 30, 20, 31)

	batch := pb.PeekBatch(10)
	if len(batch) != 2 {
		t.Fatalf("expected 2 buffered samples, got %d", len(batch))
	}
	pb.AckBatch(2)
	if rem := pb.PeekBatch(10); len(rem) != 0 {
		t.Fatalf("expected empty buffer after ack, got %d", len(rem))
	}

	lc := NewLogCollector()
	_, _ = lc.Write([]byte("INFO normal message\n"))
	_, _ = lc.Write([]byte("WARN something odd\n"))
	_, _ = lc.Write([]byte("ERROR failed apt-get\n"))

	logs := lc.CollectBatch(context.Background())
	if len(logs) < 3 {
		t.Fatalf("expected at least 3 log entries, got %d", len(logs))
	}
	if logs[0].Level != "INFO" || logs[1].Level != "WARN" || logs[2].Level != "ERROR" {
		t.Fatalf("unexpected levels: %+v", logs[:3])
	}
	lc.AckBatch(len(logs))
	if rem := lc.CollectBatch(context.Background()); len(rem) != 0 {
		t.Fatalf("expected empty log queue after ack, got %d", len(rem))
	}
}

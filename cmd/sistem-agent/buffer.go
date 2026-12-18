package main

import (
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/manuelbernalcarvajal/Sistem/internal/protocol"
)

const (
	defaultPendingPath   = "/var/lib/sistem-agent/pending_reports.json"
	maxPendingSamples    = 864 // 72h at 5-minute intervals
	pendingSampleStep    = 5 * time.Minute
	maxLogsPerBatch      = 30
	maxAgentLogLineBytes = 300
)

type PendingBuffer struct {
	path    string
	mu      sync.Mutex
	samples []protocol.BufferedSample
}

func NewPendingBuffer(path string) *PendingBuffer {
	pb := &PendingBuffer{path: path}
	if raw, err := os.ReadFile(path); err == nil {
		_ = json.Unmarshal(raw, &pb.samples)
	}
	return pb
}

func (p *PendingBuffer) saveLocked() {
	if err := os.MkdirAll(filepath.Dir(p.path), 0750); err != nil {
		return
	}
	raw, err := json.Marshal(p.samples)
	if err != nil {
		return
	}
	tmp := p.path + ".tmp"
	if err := os.WriteFile(tmp, raw, 0600); err == nil {
		_ = os.Rename(tmp, p.path)
	}
}

func (p *PendingBuffer) AddSample(now time.Time, ramPct, cpuPct, diskPct int) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if n := len(p.samples); n > 0 && now.Sub(p.samples[n-1].Timestamp) < pendingSampleStep {
		return
	}
	p.samples = append(p.samples, protocol.BufferedSample{
		Timestamp: now,
		RAMPct:    ramPct,
		CPUPct:    cpuPct,
		DiskPct:   diskPct,
	})
	if len(p.samples) > maxPendingSamples {
		p.samples = p.samples[len(p.samples)-maxPendingSamples:]
	}
	p.saveLocked()
}

func (p *PendingBuffer) PeekBatch(limit int) []protocol.BufferedSample {
	p.mu.Lock()
	defer p.mu.Unlock()
	if len(p.samples) == 0 {
		return nil
	}
	if limit > len(p.samples) {
		limit = len(p.samples)
	}
	out := make([]protocol.BufferedSample, limit)
	copy(out, p.samples[:limit])
	return out
}

func (p *PendingBuffer) AckBatch(count int) {
	if count <= 0 {
		return
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if count >= len(p.samples) {
		p.samples = nil
	} else {
		p.samples = append([]protocol.BufferedSample(nil), p.samples[count:]...)
	}
	p.saveLocked()
}

type LogCollector struct {
	mu          sync.Mutex
	entries     []protocol.LogEntry
	lastSysPoll time.Time
	seenSys     map[string]time.Time
}

func NewLogCollector() *LogCollector {
	return &LogCollector{
		lastSysPoll: time.Now().UTC().Add(-2 * time.Minute),
		seenSys:     make(map[string]time.Time),
	}
}

func (l *LogCollector) Write(p []byte) (int, error) {
	lines := strings.Split(strings.TrimSpace(string(p)), "\n")
	now := time.Now().UTC()

	l.mu.Lock()
	for _, line := range lines {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		lvl := "INFO"
		upper := strings.ToUpper(line)
		if strings.Contains(upper, "ERROR") || strings.Contains(upper, "FAILED") || strings.Contains(upper, "FATAL") {
			lvl = "ERROR"
		} else if strings.Contains(upper, "WARN") || strings.Contains(upper, "REINTENTANDO") {
			lvl = "WARN"
		}
		if len(line) > maxAgentLogLineBytes {
			line = line[:maxAgentLogLineBytes-3] + "..."
		}
		l.entries = append(l.entries, protocol.LogEntry{
			Timestamp: now,
			Source:    "sistem-agent",
			Level:     lvl,
			Message:   line,
		})
	}
	if len(l.entries) > 200 {
		l.entries = l.entries[len(l.entries)-200:]
	}
	l.mu.Unlock()
	return len(p), nil
}

func (l *LogCollector) CollectBatch(ctx context.Context) []protocol.LogEntry {
	l.pollSystemErrors(ctx)

	l.mu.Lock()
	defer l.mu.Unlock()
	if len(l.entries) == 0 {
		return nil
	}
	n := len(l.entries)
	if n > maxLogsPerBatch {
		n = maxLogsPerBatch
	}
	out := make([]protocol.LogEntry, n)
	copy(out, l.entries[:n])
	return out
}

func (l *LogCollector) AckBatch(count int) {
	if count <= 0 {
		return
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if count >= len(l.entries) {
		l.entries = nil
	} else {
		l.entries = append([]protocol.LogEntry(nil), l.entries[count:]...)
	}
}

func (l *LogCollector) pollSystemErrors(ctx context.Context) {
	now := time.Now().UTC()
	l.mu.Lock()
	if now.Sub(l.lastSysPoll) < time.Minute {
		l.mu.Unlock()
		return
	}
	since := l.lastSysPoll.Format("2006-01-02 15:04:05")
	l.lastSysPoll = now
	for k, exp := range l.seenSys {
		if now.After(exp) {
			delete(l.seenSys, k)
		}
	}
	l.mu.Unlock()

	jctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	out, err := exec.CommandContext(jctx, "journalctl", "-p", "err", "--since", since, "--no-pager", "-n", "10", "-o", "short-iso").CombinedOutput()
	if err != nil {
		return
	}

	l.mu.Lock()
	defer l.mu.Unlock()
	for _, line := range strings.Split(strings.TrimSpace(string(out)), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "-- ") || strings.Contains(line, "sistem-agent[") {
			continue
		}
		if _, dup := l.seenSys[line]; dup {
			continue
		}
		l.seenSys[line] = now.Add(15 * time.Minute)
		msg := line
		if len(msg) > maxAgentLogLineBytes {
			msg = msg[:maxAgentLogLineBytes-3] + "..."
		}
		l.entries = append(l.entries, protocol.LogEntry{
			Timestamp: now,
			Source:    "system",
			Level:     "ERROR",
			Message:   msg,
		})
	}
}

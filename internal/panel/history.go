package panel

import (
	"encoding/json"
	"os"
	"path/filepath"
	"sort"
	"sync"
	"time"

	"github.com/manuelbernalcarvajal/Sistem/internal/protocol"
)

const (
	HistoryRetention = 30 * 24 * time.Hour
	SampleInterval   = 5 * time.Minute
)

type HistorySample struct {
	Timestamp time.Time `json:"ts"`
	RAMPct    int       `json:"ram_pct"`
	CPUPct    int       `json:"cpu_pct"`
	DiskPct   int       `json:"disk_pct"`
}

type HistoryOutage struct {
	StartedAt   time.Time `json:"started_at"`
	EndedAt     time.Time `json:"ended_at"`
	DurationSec int64     `json:"duration_sec"`
}

type NodeHistory struct {
	KeyID   string          `json:"-"`
	Name    string          `json:"name"`
	Samples []HistorySample `json:"samples"`
	Outages []HistoryOutage `json:"outages,omitempty"`
}

type historyFile struct {
	Nodes map[string]*NodeHistory `json:"nodes"`
}

type HistoryStore struct {
	path string
	mu   sync.Mutex
	data historyFile
}

func NewHistoryStore(path string) (*HistoryStore, error) {
	if err := os.MkdirAll(filepath.Dir(path), 0750); err != nil {
		return nil, err
	}
	hs := &HistoryStore{
		path: path,
		data: historyFile{
			Nodes: make(map[string]*NodeHistory),
		},
	}
	if raw, err := os.ReadFile(path); err == nil {
		var hf historyFile
		if json.Unmarshal(raw, &hf) == nil && hf.Nodes != nil {
			hs.data = hf
		}
	}
	return hs, nil
}

func (h *HistoryStore) saveLocked() error {
	raw, err := json.Marshal(h.data)
	if err != nil {
		return err
	}
	tmp := h.path + ".tmp"
	if err := os.WriteFile(tmp, raw, 0600); err != nil {
		return err
	}
	return os.Rename(tmp, h.path)
}

func (h *HistoryStore) pruneNodeLocked(nh *NodeHistory, cutoff time.Time) {
	keptSamples := nh.Samples[:0]
	for _, s := range nh.Samples {
		if !s.Timestamp.Before(cutoff) {
			keptSamples = append(keptSamples, s)
		}
	}
	nh.Samples = keptSamples

	keptOutages := nh.Outages[:0]
	for _, o := range nh.Outages {
		if !o.EndedAt.Before(cutoff) {
			keptOutages = append(keptOutages, o)
		}
	}
	nh.Outages = keptOutages
}

func (h *HistoryStore) RecordSample(keyID, name string, ramPct, cpuPct, diskPct int, now time.Time) {
	h.mu.Lock()
	defer h.mu.Unlock()

	nh, ok := h.data.Nodes[keyID]
	if !ok {
		nh = &NodeHistory{KeyID: keyID, Name: name}
		h.data.Nodes[keyID] = nh
	}
	nh.Name = name

	if n := len(nh.Samples); n > 0 && now.Sub(nh.Samples[n-1].Timestamp) < SampleInterval {
		return
	}

	nh.Samples = append(nh.Samples, HistorySample{
		Timestamp: now,
		RAMPct:    ramPct,
		CPUPct:    cpuPct,
		DiskPct:   diskPct,
	})
	h.pruneNodeLocked(nh, now.Add(-HistoryRetention))
	_ = h.saveLocked()
}

func (h *HistoryStore) AddBufferedSamples(keyID, name string, samples []protocol.BufferedSample, now time.Time) {
	if len(samples) == 0 {
		return
	}
	h.mu.Lock()
	defer h.mu.Unlock()

	nh, ok := h.data.Nodes[keyID]
	if !ok {
		nh = &NodeHistory{KeyID: keyID, Name: name}
		h.data.Nodes[keyID] = nh
	}
	nh.Name = name

	cutoff := now.Add(-HistoryRetention)
	sort.Slice(samples, func(i, j int) bool {
		return samples[i].Timestamp.Before(samples[j].Timestamp)
	})

	changed := false
	for _, bs := range samples {
		if bs.Timestamp.Before(cutoff) || bs.Timestamp.After(now.Add(2*time.Minute)) {
			continue
		}
		dup := false
		for _, existing := range nh.Samples {
			diff := existing.Timestamp.Sub(bs.Timestamp)
			if diff < 0 {
				diff = -diff
			}
			if diff < SampleInterval {
				dup = true
				break
			}
		}
		if dup {
			continue
		}
		nh.Samples = append(nh.Samples, HistorySample{
			Timestamp: bs.Timestamp,
			RAMPct:    bs.RAMPct,
			CPUPct:    bs.CPUPct,
			DiskPct:   bs.DiskPct,
		})
		changed = true
	}

	if changed {
		sort.Slice(nh.Samples, func(i, j int) bool {
			return nh.Samples[i].Timestamp.Before(nh.Samples[j].Timestamp)
		})
		h.pruneNodeLocked(nh, cutoff)
		_ = h.saveLocked()
	}
}

func (h *HistoryStore) RecordOutage(keyID, name string, startedAt, endedAt, now time.Time) {
	if endedAt.Before(startedAt) || endedAt.Sub(startedAt) < 2*time.Minute {
		return
	}
	h.mu.Lock()
	defer h.mu.Unlock()

	nh, ok := h.data.Nodes[keyID]
	if !ok {
		nh = &NodeHistory{KeyID: keyID, Name: name}
		h.data.Nodes[keyID] = nh
	}
	nh.Name = name

	// Deduplicate if an outage with similar start/end was already recorded
	for _, existing := range nh.Outages {
		diffStart := existing.StartedAt.Sub(startedAt)
		if diffStart < 0 {
			diffStart = -diffStart
		}
		if diffStart < 2*time.Minute {
			return
		}
	}

	nh.Outages = append(nh.Outages, HistoryOutage{
		StartedAt:   startedAt,
		EndedAt:     endedAt,
		DurationSec: int64(endedAt.Sub(startedAt).Seconds()),
	})
	h.pruneNodeLocked(nh, now.Add(-HistoryRetention))
	_ = h.saveLocked()
}

func (h *HistoryStore) DeleteNode(keyID string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if _, ok := h.data.Nodes[keyID]; ok {
		delete(h.data.Nodes, keyID)
		_ = h.saveLocked()
	}
}

func (h *HistoryStore) ListHistory(now time.Time) []NodeHistory {
	h.mu.Lock()
	defer h.mu.Unlock()

	cutoff := now.Add(-HistoryRetention)
	out := make([]NodeHistory, 0, len(h.data.Nodes))
	for _, nh := range h.data.Nodes {
		h.pruneNodeLocked(nh, cutoff)
		cp := NodeHistory{
			Name:    nh.Name,
			Samples: append([]HistorySample(nil), nh.Samples...),
			Outages: append([]HistoryOutage(nil), nh.Outages...),
		}
		out = append(out, cp)
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].Name < out[j].Name
	})
	return out
}

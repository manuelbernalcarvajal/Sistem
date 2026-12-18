package panel

import (
	"encoding/json"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/manuelbernalcarvajal/Sistem/internal/protocol"
)

const (
	LogRetention    = 24 * time.Hour
	MaxLogsPerNode  = 400
	MaxLogMsgLength = 300
)

type StoredLogEntry struct {
	Node      string    `json:"node"`
	Timestamp time.Time `json:"ts"`
	Source    string    `json:"source"`
	Level     string    `json:"level"`
	Message   string    `json:"message"`
}

type logsFile struct {
	Nodes map[string][]StoredLogEntry `json:"nodes"`
}

type LogStore struct {
	path string
	mu   sync.Mutex
	data logsFile
}

func NewLogStore(path string) (*LogStore, error) {
	if err := os.MkdirAll(filepath.Dir(path), 0750); err != nil {
		return nil, err
	}
	ls := &LogStore{
		path: path,
		data: logsFile{
			Nodes: make(map[string][]StoredLogEntry),
		},
	}
	if raw, err := os.ReadFile(path); err == nil {
		var lf logsFile
		if json.Unmarshal(raw, &lf) == nil && lf.Nodes != nil {
			ls.data = lf
		}
	}
	return ls, nil
}

func (l *LogStore) saveLocked() error {
	raw, err := json.Marshal(l.data)
	if err != nil {
		return err
	}
	tmp := l.path + ".tmp"
	if err := os.WriteFile(tmp, raw, 0600); err != nil {
		return err
	}
	return os.Rename(tmp, l.path)
}

func (l *LogStore) pruneNodeLocked(keyID string, cutoff time.Time) {
	list := l.data.Nodes[keyID]
	kept := list[:0]
	for _, e := range list {
		if !e.Timestamp.Before(cutoff) {
			kept = append(kept, e)
		}
	}
	if len(kept) > MaxLogsPerNode {
		kept = kept[len(kept)-MaxLogsPerNode:]
	}
	l.data.Nodes[keyID] = kept
}

func (l *LogStore) Append(keyID, nodeName string, entries []protocol.LogEntry, now time.Time) {
	if len(entries) == 0 {
		return
	}
	l.mu.Lock()
	defer l.mu.Unlock()

	cutoff := now.Add(-LogRetention)
	for _, e := range entries {
		ts := e.Timestamp
		if ts.IsZero() {
			ts = now
		}
		if ts.Before(cutoff) {
			continue
		}
		msg := strings.TrimSpace(e.Message)
		if msg == "" {
			continue
		}
		if len(msg) > MaxLogMsgLength {
			msg = msg[:MaxLogMsgLength-3] + "..."
		}
		lvl := strings.ToUpper(strings.TrimSpace(e.Level))
		if lvl != "ERROR" && lvl != "WARN" && lvl != "INFO" {
			lvl = "INFO"
		}
		src := strings.TrimSpace(e.Source)
		if src == "" {
			src = "agent"
		}
		l.data.Nodes[keyID] = append(l.data.Nodes[keyID], StoredLogEntry{
			Node:      nodeName,
			Timestamp: ts,
			Source:    src,
			Level:     lvl,
			Message:   msg,
		})
	}
	l.pruneNodeLocked(keyID, cutoff)
	_ = l.saveLocked()
}

func (l *LogStore) DeleteNode(keyID string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if _, ok := l.data.Nodes[keyID]; ok {
		delete(l.data.Nodes, keyID)
		_ = l.saveLocked()
	}
}

func (l *LogStore) List(now time.Time) []StoredLogEntry {
	l.mu.Lock()
	defer l.mu.Unlock()

	cutoff := now.Add(-LogRetention)
	var out []StoredLogEntry
	for k := range l.data.Nodes {
		l.pruneNodeLocked(k, cutoff)
		out = append(out, l.data.Nodes[k]...)
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].Timestamp.After(out[j].Timestamp)
	})
	return out
}

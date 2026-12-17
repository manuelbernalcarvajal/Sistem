package panel

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"sync"
	"syscall"
	"time"

	"github.com/manuelbernalcarvajal/Sistem/internal/protocol"
	"github.com/manuelbernalcarvajal/Sistem/internal/security"
)

type TokenRecord struct {
	KeyID      string     `json:"key_id"`
	Name       string     `json:"name"`
	Secret     string     `json:"secret"`
	CreatedAt  time.Time  `json:"created_at"`
	LastUsedAt *time.Time `json:"last_used_at,omitempty"`
}

type persistentState struct {
	Tokens map[string]TokenRecord         `json:"tokens"`
	Nodes  map[string]protocol.NodeStatus `json:"nodes"`
}

type Store struct {
	path      string
	lockPath  string
	mu        sync.Mutex
	lastMtime time.Time
	state     persistentState
	nonces    map[string]time.Time
}

func NewStore(path string) (*Store, error) {
	if err := os.MkdirAll(filepath.Dir(path), 0750); err != nil {
		return nil, err
	}
	s := &Store{
		path:     path,
		lockPath: path + ".lock",
		state: persistentState{
			Tokens: make(map[string]TokenRecord),
			Nodes:  make(map[string]protocol.NodeStatus),
		},
		nonces: make(map[string]time.Time),
	}
	if err := s.reloadIfChanged(); err != nil && !os.IsNotExist(err) {
		return nil, err
	}
	return s, nil
}

func (s *Store) withFileLock(fn func() error) error {
	lf, err := os.OpenFile(s.lockPath, os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		return err
	}
	defer lf.Close()
	if err := syscall.Flock(int(lf.Fd()), syscall.LOCK_EX); err != nil {
		return err
	}
	defer func() { _ = syscall.Flock(int(lf.Fd()), syscall.LOCK_UN) }()
	return fn()
}

func (s *Store) reloadIfChanged() error {
	info, err := os.Stat(s.path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	if !info.ModTime().After(s.lastMtime) {
		return nil
	}
	data, err := os.ReadFile(s.path)
	if err != nil {
		return err
	}
	var st persistentState
	if err := json.Unmarshal(data, &st); err != nil {
		return err
	}
	if st.Tokens == nil {
		st.Tokens = make(map[string]TokenRecord)
	}
	if st.Nodes == nil {
		st.Nodes = make(map[string]protocol.NodeStatus)
	}
	s.state = st
	s.lastMtime = info.ModTime()
	return nil
}

func (s *Store) saveLocked() error {
	data, err := json.MarshalIndent(s.state, "", "  ")
	if err != nil {
		return err
	}
	tmp := s.path + ".tmp"
	if err := os.WriteFile(tmp, data, 0600); err != nil {
		return err
	}
	if err := os.Rename(tmp, s.path); err != nil {
		return err
	}
	if info, err := os.Stat(s.path); err == nil {
		s.lastMtime = info.ModTime()
	}
	return nil
}

func (s *Store) CreateToken(name string) (TokenRecord, string, error) {
	if name == "" {
		return TokenRecord{}, "", errors.New("token name cannot be empty")
	}
	keyID, secret, fullToken, err := security.GenerateToken()
	if err != nil {
		return TokenRecord{}, "", err
	}
	rec := TokenRecord{
		KeyID:     keyID,
		Name:      name,
		Secret:    secret,
		CreatedAt: time.Now().UTC(),
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	err = s.withFileLock(func() error {
		if err := s.reloadIfChanged(); err != nil {
			return err
		}
		s.state.Tokens[keyID] = rec
		return s.saveLocked()
	})
	return rec, fullToken, err
}

func (s *Store) ListTokens() ([]TokenRecord, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.reloadIfChanged(); err != nil {
		return nil, err
	}
	out := make([]TokenRecord, 0, len(s.state.Tokens))
	for _, t := range s.state.Tokens {
		out = append(out, t)
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].CreatedAt.Before(out[j].CreatedAt)
	})
	return out, nil
}

func (s *Store) DeleteToken(identifier string) (TokenRecord, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var deleted TokenRecord
	err := s.withFileLock(func() error {
		if err := s.reloadIfChanged(); err != nil {
			return err
		}
		if rec, ok := s.state.Tokens[identifier]; ok {
			deleted = rec
			delete(s.state.Tokens, identifier)
			delete(s.state.Nodes, identifier)
			return s.saveLocked()
		}
		for k, rec := range s.state.Tokens {
			if rec.Name == identifier {
				deleted = rec
				delete(s.state.Tokens, k)
				delete(s.state.Nodes, k)
				return s.saveLocked()
			}
		}
		return fmt.Errorf("token %q not found", identifier)
	})
	return deleted, err
}

func (s *Store) GetToken(keyID string) (TokenRecord, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.reloadIfChanged(); err != nil {
		return TokenRecord{}, false, err
	}
	rec, ok := s.state.Tokens[keyID]
	return rec, ok, nil
}

func (s *Store) CheckAndRecordNonce(keyID, nonce string, now time.Time) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	for k, exp := range s.nonces {
		if now.After(exp) {
			delete(s.nonces, k)
		}
	}
	composite := keyID + ":" + nonce
	if _, exists := s.nonces[composite]; exists {
		return false
	}
	s.nonces[composite] = now.Add(10 * time.Minute)
	return true
}

func (s *Store) RecordReport(keyID string, report protocol.TelemetryReport, now time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.withFileLock(func() error {
		if err := s.reloadIfChanged(); err != nil {
			return err
		}
		rec, ok := s.state.Tokens[keyID]
		if !ok {
			return errors.New("token revoked")
		}
		rec.LastUsedAt = &now
		s.state.Tokens[keyID] = rec
		s.state.Nodes[keyID] = protocol.NodeStatus{
			KeyID:      keyID,
			Name:       rec.Name,
			Online:     true,
			LastSeenAt: now,
			Report:     report,
		}
		return s.saveLocked()
	})
}

func (s *Store) ListNodes(now time.Time) ([]protocol.NodeStatus, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.reloadIfChanged(); err != nil {
		return nil, err
	}
	out := make([]protocol.NodeStatus, 0, len(s.state.Nodes))
	for _, n := range s.state.Nodes {
		n.Online = now.Sub(n.LastSeenAt) <= 3*time.Minute
		out = append(out, n)
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].Name < out[j].Name
	})
	return out, nil
}

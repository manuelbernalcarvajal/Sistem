package main

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"log"
	"os"
	"os/exec"
	"strings"
	"sync"
	"time"

	"github.com/manuelbernalcarvajal/Sistem/internal/protocol"
	"github.com/manuelbernalcarvajal/Sistem/internal/updater"
)

type InventorySyncer struct {
	mu              sync.Mutex
	lastSentHash    string
	urgentInFlight  bool
	lastUrgentCheck map[string]time.Time
}

func NewInventorySyncer() *InventorySyncer {
	return &InventorySyncer{
		lastUrgentCheck: make(map[string]time.Time),
	}
}

func CollectInventory(ctx context.Context) (protocol.InventoryReport, error) {
	distroID, versionID := readDistroIDs()
	out, err := exec.CommandContext(ctx, "dpkg-query", "-W", "-f=${Package}\t${Version}\n").Output()
	if err != nil {
		return protocol.InventoryReport{}, err
	}

	var pkgs []protocol.PackageItem
	for _, line := range strings.Split(strings.TrimSpace(string(out)), "\n") {
		parts := strings.SplitN(line, "\t", 2)
		if len(parts) != 2 || parts[0] == "" || parts[1] == "" {
			continue
		}
		pkgs = append(pkgs, protocol.PackageItem{
			Name:    parts[0],
			Version: parts[1],
		})
	}

	sum := sha256.Sum256([]byte(distroID + ":" + versionID + "\n" + string(out)))
	return protocol.InventoryReport{
		DistroID:  distroID,
		VersionID: versionID,
		Hash:      hex.EncodeToString(sum[:]),
		Packages:  pkgs,
	}, nil
}

func readDistroIDs() (distroID, versionID string) {
	f, err := os.Open("/etc/os-release")
	if err != nil {
		return "", ""
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := sc.Text()
		if strings.HasPrefix(line, "ID=") {
			distroID = strings.Trim(strings.TrimPrefix(line, "ID="), `"`)
		} else if strings.HasPrefix(line, "VERSION_ID=") {
			versionID = strings.Trim(strings.TrimPrefix(line, "VERSION_ID="), `"`)
		}
	}
	return distroID, versionID
}

func (s *InventorySyncer) SyncIfChanged(ctx context.Context, cfg AgentConfig) {
	if cfg.Token == "" {
		return
	}
	inv, err := CollectInventory(ctx)
	if err != nil || len(inv.Packages) == 0 {
		return
	}

	s.mu.Lock()
	unchanged := s.lastSentHash == inv.Hash
	s.mu.Unlock()
	if unchanged {
		return
	}

	if _, err := signedPost(ctx, cfg, "/api-v1/inventory", inv, 20*time.Second); err != nil {
		return
	}

	s.mu.Lock()
	s.lastSentHash = inv.Hash
	s.mu.Unlock()
}

func (s *InventorySyncer) HandleUrgent(ctx context.Context, pkgs []string, onDone func(upgraded []string)) {
	if len(pkgs) == 0 {
		return
	}
	now := time.Now()
	s.mu.Lock()
	if s.urgentInFlight {
		s.mu.Unlock()
		return
	}
	var filtered []string
	for _, p := range pkgs {
		if last, ok := s.lastUrgentCheck[p]; ok && now.Sub(last) < 30*time.Minute {
			continue
		}
		s.lastUrgentCheck[p] = now
		filtered = append(filtered, p)
	}
	if len(filtered) == 0 {
		s.mu.Unlock()
		return
	}
	s.urgentInFlight = true
	s.mu.Unlock()

	go func() {
		defer func() {
			s.mu.Lock()
			s.urgentInFlight = false
			s.mu.Unlock()
		}()
		uctx, cancel := context.WithTimeout(ctx, 10*time.Minute)
		defer cancel()
		upgraded, err := updater.ApplyUrgentPackages(uctx, filtered)
		if err != nil {
			log.Printf("Urgent CVE upgrade warning: %v", err)
			return
		}
		if len(upgraded) > 0 {
			log.Printf("Urgent CVE packages upgraded: %v", upgraded)
			if onDone != nil {
				onDone(upgraded)
			}
		}
	}()
}

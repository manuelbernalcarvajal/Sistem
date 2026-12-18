package panel

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/manuelbernalcarvajal/Sistem/internal/protocol"
)

const (
	osvQueryBatchURL = "https://api.osv.dev/v1/querybatch"
	cisaKEVURL       = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
	kevRefreshEvery  = 6 * time.Hour
	scanEvery        = 4 * time.Hour
)

var validPkgNameRe = regexp.MustCompile(`^[a-z0-9][a-z0-9+.-]+$`)

type VulnFinding struct {
	Node       string    `json:"node"`
	Package    string    `json:"package"`
	Version    string    `json:"version"`
	VulnID     string    `json:"vuln_id"`
	Severity   string    `json:"severity"`
	InCISAKEV  bool      `json:"in_cisa_kev"`
	Urgent     bool      `json:"urgent"`
	DetectedAt time.Time `json:"detected_at"`
}

type nodeInventory struct {
	NodeName     string                 `json:"node_name"`
	DistroID     string                 `json:"distro_id"`
	VersionID    string                 `json:"version_id"`
	Hash         string                 `json:"hash"`
	Packages     []protocol.PackageItem `json:"packages"`
	LastScanned  *time.Time             `json:"last_scanned,omitempty"`
	ScannedHash  string                 `json:"scanned_hash,omitempty"`
	Findings     []VulnFinding          `json:"findings,omitempty"`
}

type vulnsFile struct {
	Nodes map[string]*nodeInventory `json:"nodes"`
}

type VulnScanner struct {
	path      string
	osvURL    string
	kevURL    string
	client    *http.Client
	mu        sync.Mutex
	data      vulnsFile
	kevSet    map[string]bool
	lastKEV   time.Time
	scanTrigger chan struct{}
}

func NewVulnScanner(path string) (*VulnScanner, error) {
	if err := os.MkdirAll(filepath.Dir(path), 0750); err != nil {
		return nil, err
	}
	vs := &VulnScanner{
		path:        path,
		osvURL:      osvQueryBatchURL,
		kevURL:      cisaKEVURL,
		client:      &http.Client{Timeout: 25 * time.Second},
		data:        vulnsFile{Nodes: make(map[string]*nodeInventory)},
		kevSet:      make(map[string]bool),
		scanTrigger: make(chan struct{}, 1),
	}
	if raw, err := os.ReadFile(path); err == nil {
		var vf vulnsFile
		if json.Unmarshal(raw, &vf) == nil && vf.Nodes != nil {
			vs.data = vf
		}
	}
	return vs, nil
}

func (v *VulnScanner) saveLocked() {
	raw, err := json.Marshal(v.data)
	if err != nil {
		return
	}
	tmp := v.path + ".tmp"
	if err := os.WriteFile(tmp, raw, 0600); err == nil {
		_ = os.Rename(tmp, v.path)
	}
}

func (v *VulnScanner) UpdateInventory(keyID, nodeName string, inv protocol.InventoryReport) {
	v.mu.Lock()
	existing := v.data.Nodes[keyID]
	if existing != nil && existing.Hash == inv.Hash && existing.NodeName == nodeName {
		v.mu.Unlock()
		return
	}
	ni := &nodeInventory{
		NodeName:  nodeName,
		DistroID:  strings.ToLower(strings.TrimSpace(inv.DistroID)),
		VersionID: strings.TrimSpace(inv.VersionID),
		Hash:      inv.Hash,
		Packages:  inv.Packages,
	}
	if existing != nil {
		ni.Findings = existing.Findings
		ni.ScannedHash = existing.ScannedHash
		ni.LastScanned = existing.LastScanned
	}
	v.data.Nodes[keyID] = ni
	v.saveLocked()
	v.mu.Unlock()

	select {
	case v.scanTrigger <- struct{}{}:
	default:
	}
}

func (v *VulnScanner) DeleteNode(keyID string) {
	v.mu.Lock()
	defer v.mu.Unlock()
	if _, ok := v.data.Nodes[keyID]; ok {
		delete(v.data.Nodes, keyID)
		v.saveLocked()
	}
}

func (v *VulnScanner) UrgentPackagesFor(keyID string) []string {
	v.mu.Lock()
	defer v.mu.Unlock()
	ni, ok := v.data.Nodes[keyID]
	if !ok {
		return nil
	}
	seen := make(map[string]bool)
	var out []string
	for _, f := range ni.Findings {
		if f.Urgent && validPkgNameRe.MatchString(f.Package) && !seen[f.Package] {
			seen[f.Package] = true
			out = append(out, f.Package)
		}
	}
	sort.Strings(out)
	return out
}

func (v *VulnScanner) ListFindings() []VulnFinding {
	v.mu.Lock()
	defer v.mu.Unlock()
	var out []VulnFinding
	for _, ni := range v.data.Nodes {
		out = append(out, ni.Findings...)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].InCISAKEV != out[j].InCISAKEV {
			return out[i].InCISAKEV
		}
		if out[i].Urgent != out[j].Urgent {
			return out[i].Urgent
		}
		if out[i].Node != out[j].Node {
			return out[i].Node < out[j].Node
		}
		return out[i].Package < out[j].Package
	})
	return out
}

func (v *VulnScanner) Run(ctx context.Context) {
	defer func() {
		if r := recover(); r != nil {
			log.Printf("vuln scanner recovered: %v", r)
		}
	}()

	ticker := time.NewTicker(scanEvery)
	defer ticker.Stop()

	v.ScanOnce(ctx)

	for {
		select {
		case <-ctx.Done():
			return
		case <-v.scanTrigger:
			v.ScanOnce(ctx)
		case <-ticker.C:
			v.ScanOnce(ctx)
		}
	}
}

func (v *VulnScanner) ScanOnce(ctx context.Context) {
	v.refreshKEV(ctx)

	v.mu.Lock()
	type target struct {
		keyID string
		inv   nodeInventory
	}
	var targets []target
	now := time.Now().UTC()
	for k, ni := range v.data.Nodes {
		if len(ni.Packages) == 0 {
			continue
		}
		if ni.ScannedHash == ni.Hash && ni.LastScanned != nil && now.Sub(*ni.LastScanned) < scanEvery {
			continue
		}
		targets = append(targets, target{keyID: k, inv: *ni})
	}
	v.mu.Unlock()

	for _, t := range targets {
		eco := osvEcosystem(t.inv.DistroID, t.inv.VersionID)
		if eco == "" {
			continue
		}
		findings, err := v.queryOSVForNode(ctx, t.inv.NodeName, eco, t.inv.Packages, now)
		if err != nil {
			log.Printf("vuln scan warning (%s): %v", t.inv.NodeName, err)
			continue
		}
		v.mu.Lock()
		if cur, ok := v.data.Nodes[t.keyID]; ok {
			cur.Findings = findings
			cur.ScannedHash = t.inv.Hash
			tNow := now
			cur.LastScanned = &tNow
			v.saveLocked()
		}
		v.mu.Unlock()
	}
}

func osvEcosystem(distroID, versionID string) string {
	d := strings.ToLower(strings.TrimSpace(distroID))
	ver := strings.TrimSpace(versionID)
	switch d {
	case "debian":
		if ver == "" {
			return "Debian"
		}
		return "Debian:" + ver
	case "ubuntu":
		if ver == "" {
			return "Ubuntu"
		}
		return "Ubuntu:" + ver
	default:
		return ""
	}
}

func (v *VulnScanner) refreshKEV(ctx context.Context) {
	v.mu.Lock()
	stale := len(v.kevSet) == 0 || time.Since(v.lastKEV) > kevRefreshEvery
	v.mu.Unlock()
	if !stale {
		return
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, v.kevURL, nil)
	if err != nil {
		return
	}
	resp, err := v.client.Do(req)
	if err != nil {
		return
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return
	}

	var payload struct {
		Vulnerabilities []struct {
			CVEID string `json:"cveID"`
		} `json:"vulnerabilities"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 8*1024*1024)).Decode(&payload); err != nil {
		return
	}

	newSet := make(map[string]bool, len(payload.Vulnerabilities))
	for _, item := range payload.Vulnerabilities {
		if item.CVEID != "" {
			newSet[strings.ToUpper(item.CVEID)] = true
		}
	}

	v.mu.Lock()
	v.kevSet = newSet
	v.lastKEV = time.Now().UTC()
	v.mu.Unlock()
}

func (v *VulnScanner) queryOSVForNode(ctx context.Context, nodeName, eco string, pkgs []protocol.PackageItem, now time.Time) ([]VulnFinding, error) {
	const batchSize = 500
	var findings []VulnFinding

	v.mu.Lock()
	kev := make(map[string]bool, len(v.kevSet))
	for k := range v.kevSet {
		kev[k] = true
	}
	v.mu.Unlock()

	for start := 0; start < len(pkgs); start += batchSize {
		end := start + batchSize
		if end > len(pkgs) {
			end = len(pkgs)
		}
		chunk := pkgs[start:end]

		type osvQuery struct {
			Version string `json:"version"`
			Package struct {
				Name      string `json:"name"`
				Ecosystem string `json:"ecosystem"`
			} `json:"package"`
		}
		queries := make([]osvQuery, 0, len(chunk))
		for _, p := range chunk {
			var q osvQuery
			q.Version = p.Version
			q.Package.Name = p.Name
			q.Package.Ecosystem = eco
			queries = append(queries, q)
		}
		body, _ := json.Marshal(map[string]any{"queries": queries})

		req, err := http.NewRequestWithContext(ctx, http.MethodPost, v.osvURL, bytes.NewReader(body))
		if err != nil {
			return nil, err
		}
		req.Header.Set("Content-Type", "application/json")
		resp, err := v.client.Do(req)
		if err != nil {
			return nil, err
		}
		raw, err := io.ReadAll(io.LimitReader(resp.Body, 4*1024*1024))
		resp.Body.Close()
		if err != nil {
			return nil, err
		}
		if resp.StatusCode != http.StatusOK {
			return nil, fmt.Errorf("osv HTTP %d", resp.StatusCode)
		}

		var res struct {
			Results []struct {
				Vulns []struct {
					ID               string   `json:"id"`
					Aliases          []string `json:"aliases"`
					DatabaseSpecific struct {
						Severity string `json:"severity"`
					} `json:"database_specific"`
				} `json:"vulns"`
			} `json:"results"`
		}
		if err := json.Unmarshal(raw, &res); err != nil {
			return nil, err
		}

		for i, r := range res.Results {
			if i >= len(chunk) || len(r.Vulns) == 0 {
				continue
			}
			pkg := chunk[i]
			for _, vuln := range r.Vulns {
				inKEV := kev[strings.ToUpper(vuln.ID)]
				for _, al := range vuln.Aliases {
					if kev[strings.ToUpper(al)] {
						inKEV = true
						break
					}
				}
				sev := strings.ToUpper(strings.TrimSpace(vuln.DatabaseSpecific.Severity))
				if sev == "" {
					sev = "MEDIUM"
				}
				urgent := inKEV || sev == "CRITICAL" || sev == "HIGH"
				findings = append(findings, VulnFinding{
					Node:       nodeName,
					Package:    pkg.Name,
					Version:    pkg.Version,
					VulnID:     vuln.ID,
					Severity:   sev,
					InCISAKEV:  inKEV,
					Urgent:     urgent,
					DetectedAt: now,
				})
			}
		}
	}
	return findings, nil
}

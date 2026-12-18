package panel

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"

	"github.com/manuelbernalcarvajal/Sistem/internal/protocol"
)

func TestVulnScannerOSVAndCISAKEV(t *testing.T) {
	kevSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"vulnerabilities": []map[string]string{
				{"cveID": "CVE-2026-9999"},
			},
		})
	}))
	defer kevSrv.Close()

	osvSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"results": []any{
				map[string]any{
					"vulns": []any{
						map[string]any{
							"id":      "DSA-5555-1",
							"aliases": []string{"CVE-2026-9999"},
							"database_specific": map[string]string{
								"severity": "MEDIUM",
							},
						},
					},
				},
				map[string]any{},
			},
		})
	}))
	defer osvSrv.Close()

	dir := t.TempDir()
	vs, err := NewVulnScanner(filepath.Join(dir, "vulns.json"))
	if err != nil {
		t.Fatal(err)
	}
	vs.kevURL = kevSrv.URL
	vs.osvURL = osvSrv.URL

	vs.UpdateInventory("k1", "node-1", protocol.InventoryReport{
		DistroID:  "debian",
		VersionID: "12",
		Hash:      "h1",
		Packages: []protocol.PackageItem{
			{Name: "openssl", Version: "3.0.11-1~deb12u2"},
			{Name: "bash", Version: "5.2.15-2"},
		},
	})

	vs.ScanOnce(context.Background())

	urgent := vs.UrgentPackagesFor("k1")
	if len(urgent) != 1 || urgent[0] != "openssl" {
		t.Fatalf("expected urgent=[openssl], got %v", urgent)
	}

	findings := vs.ListFindings()
	if len(findings) != 1 || !findings[0].InCISAKEV || !findings[0].Urgent {
		t.Fatalf("unexpected findings: %+v", findings)
	}
}

func TestVulnScannerUrgencyAndFixAvailable(t *testing.T) {
	kevSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"vulnerabilities": []any{}})
	}))
	defer kevSrv.Close()

	osvBatch := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"results": []any{
				map[string]any{
					"vulns": []any{
						map[string]any{"id": "DEBIAN-CVE-2026-0001"},
						map[string]any{"id": "DEBIAN-CVE-2026-0002"},
					},
				},
			},
		})
	}))
	defer osvBatch.Close()

	osvDetail := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/DEBIAN-CVE-2026-0001":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"affected": []any{
					map[string]any{
						"package":            map[string]string{"name": "curl", "ecosystem": "Debian:12"},
						"ecosystem_specific": map[string]string{"urgency": "unimportant"},
					},
				},
			})
		case "/DEBIAN-CVE-2026-0002":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"affected": []any{
					map[string]any{
						"package": map[string]string{"name": "curl", "ecosystem": "Debian:12"},
						"ranges": []any{
							map[string]any{"events": []any{map[string]string{"introduced": "0"}, map[string]string{"fixed": "7.88.1-10+deb12u8"}}},
						},
						"ecosystem_specific": map[string]string{"urgency": "high"},
					},
				},
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer osvDetail.Close()

	dir := t.TempDir()
	vs, err := NewVulnScanner(filepath.Join(dir, "vulns.json"))
	if err != nil {
		t.Fatal(err)
	}
	vs.kevURL = kevSrv.URL
	vs.osvURL = osvBatch.URL
	vs.osvVulnURL = osvDetail.URL + "/"

	vs.UpdateInventory("k1", "node-1", protocol.InventoryReport{
		DistroID:  "debian",
		VersionID: "12",
		Hash:      "h2",
		Packages:  []protocol.PackageItem{{Name: "curl", Version: "7.88.1-10+deb12u1"}},
	})
	vs.ScanOnce(context.Background())

	findings := vs.ListFindings()
	if len(findings) != 1 {
		t.Fatalf("expected 1 finding (unimportant filtered), got %d: %+v", len(findings), findings)
	}
	if findings[0].Severity != "HIGH" || !findings[0].FixAvailable || !findings[0].Urgent {
		t.Fatalf("expected HIGH + FixAvailable + Urgent, got %+v", findings[0])
	}
}

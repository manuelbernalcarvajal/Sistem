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

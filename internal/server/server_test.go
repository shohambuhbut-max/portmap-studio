package server

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"path/filepath"
	"strings"
	"testing"

	"github.com/xuri/excelize/v2"

	"adviceportmap/internal/models"
)

func TestServerEndToEnd(t *testing.T) {
	srv := NewAppServer()
	srv.profilePath = filepath.Join(t.TempDir(), "profiles.json")

	url, httpSrv, err := srv.Start()
	if err != nil {
		t.Fatalf("Start failed: %v", err)
	}
	defer httpSrv.Close()

	// 1. Embedded UI HTML loads cleanly
	resp, err := http.Get(url + "/")
	if err != nil {
		t.Fatalf("GET / failed: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != 200 || !strings.Contains(string(body), "ADVICE") {
		t.Fatalf("unexpected UI response: status=%d len=%d", resp.StatusCode, len(body))
	}

	// 2. Local subnet detection endpoint works
	resp, err = http.Get(url + "/api/subnets")
	if err != nil {
		t.Fatalf("GET /api/subnets failed: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != 200 {
		t.Fatalf("/api/subnets status=%d", resp.StatusCode)
	}

	// 3. Load Demo network
	resp, err = http.Post(url+"/api/demo", "application/json", nil)
	if err != nil {
		t.Fatalf("POST /api/demo failed: %v", err)
	}
	var summary models.ScanSummary
	if err := json.NewDecoder(resp.Body).Decode(&summary); err != nil {
		t.Fatalf("decode demo summary: %v", err)
	}
	resp.Body.Close()
	if summary.TotalSwitches != 3 || summary.MatchedDevices < 25 {
		t.Fatalf("unexpected demo summary: switches=%d matched=%d", summary.TotalSwitches, summary.MatchedDevices)
	}

	// 4. Download real Excel workbook from /api/export/download
	optsJSON, _ := json.Marshal(models.ExportOptions{
		IncludeEmptyPorts:  true,
		IncludeUplinkMACs:  false,
		PerSwitchSheets:    true,
		IncludeDiagnostics: true,
	})
	resp, err = http.Post(url+"/api/export/download", "application/json", bytes.NewReader(optsJSON))
	if err != nil {
		t.Fatalf("POST /api/export/download failed: %v", err)
	}
	xlsxBytes, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != 200 {
		t.Fatalf("export status=%d", resp.StatusCode)
	}
	wb, err := excelize.OpenReader(bytes.NewReader(xlsxBytes))
	if err != nil {
		t.Fatalf("downloaded xlsx invalid: %v", err)
	}
	defer wb.Close()
	if len(wb.GetSheetList()) != 6 {
		t.Fatalf("expected 6 sheets in downloaded workbook, got %v", wb.GetSheetList())
	}

	// 5. Verify /api/topology returns switch, core, and device nodes + uplink links
	resp, err = http.Get(url + "/api/topology")
	if err != nil {
		t.Fatalf("GET /api/topology failed: %v", err)
	}
	var topo struct {
		Stats struct {
			SwitchNodes   int `json:"switchNodes"`
			ExternalNodes int `json:"externalNodes"`
			SwitchLinks   int `json:"switchLinks"`
			DeviceNodes   int `json:"deviceNodes"`
		} `json:"stats"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&topo); err != nil {
		t.Fatalf("decode topology: %v", err)
	}
	resp.Body.Close()
	if topo.Stats.SwitchNodes != 3 || topo.Stats.ExternalNodes != 1 || topo.Stats.SwitchLinks != 3 {
		t.Fatalf("unexpected topology stats: %+v", topo.Stats)
	}
}

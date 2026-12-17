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
	tmp := t.TempDir()
	srv.profilePath = filepath.Join(tmp, "profiles.json")
	srv.networksDir = filepath.Join(tmp, "saved-networks")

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
	if resp.StatusCode != 200 || !strings.Contains(string(body), "PORTMAP") {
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

	// 6. Save Network Snapshot -> wipe in-memory summary -> Load Saved Network offline!
	saveReq, _ := json.Marshal(map[string]any{
		"name":  "Test Site Alpha",
		"notes": "Offline verification",
	})
	resp, err = http.Post(url+"/api/networks", "application/json", bytes.NewReader(saveReq))
	if err != nil || resp.StatusCode != 200 {
		t.Fatalf("POST /api/networks failed: err=%v status=%v", err, resp)
	}
	var saveResp struct {
		Saved    models.SavedNetworkMeta   `json:"saved"`
		Networks []models.SavedNetworkMeta `json:"networks"`
	}
	_ = json.NewDecoder(resp.Body).Decode(&saveResp)
	resp.Body.Close()
	if saveResp.Saved.ID == "" || len(saveResp.Networks) != 1 {
		t.Fatalf("unexpected save network response: %+v", saveResp)
	}

	// Clear in-memory summary to simulate restarting the app
	srv.mu.Lock()
	srv.lastSummary = nil
	srv.mu.Unlock()

	loadReq, _ := json.Marshal(map[string]any{"id": saveResp.Saved.ID})
	resp, err = http.Post(url+"/api/networks/load", "application/json", bytes.NewReader(loadReq))
	if err != nil || resp.StatusCode != 200 {
		t.Fatalf("POST /api/networks/load failed: err=%v", err)
	}
	var loaded models.SavedNetwork
	_ = json.NewDecoder(resp.Body).Decode(&loaded)
	resp.Body.Close()
	if loaded.Summary == nil || loaded.Summary.TotalSwitches != 3 {
		t.Fatalf("reloaded snapshot missing summary: %+v", loaded)
	}

	// Delete saved network cleanly
	delReq, _ := http.NewRequest(http.MethodDelete, url+"/api/networks?id="+saveResp.Saved.ID, nil)
	resp, err = http.DefaultClient.Do(delReq)
	if err != nil || resp.StatusCode != 200 {
		t.Fatalf("DELETE /api/networks failed: err=%v", err)
	}
	resp.Body.Close()

	// 7. Port Controls & Auto-Label in Demo Mode
	actPayload, _ := json.Marshal(models.PortActionRequest{
		SwitchID:    "demo-1",
		PortNumber:  2,
		Action:      "set_description",
		Description: "Rhodium RPZ8641VDL-Z37",
	})
	resp, err = http.Post(url+"/api/port/action", "application/json", bytes.NewReader(actPayload))
	if err != nil || resp.StatusCode != 200 {
		t.Fatalf("POST /api/port/action failed: err=%v", err)
	}
	var actRes models.PortActionResult
	_ = json.NewDecoder(resp.Body).Decode(&actRes)
	resp.Body.Close()
	if !actRes.OK || actRes.UpdatedPort == nil || actRes.UpdatedPort.Description != "Rhodium RPZ8641VDL-Z37" {
		t.Fatalf("unexpected set_description result: %+v", actRes)
	}

	poePayload, _ := json.Marshal(models.PortActionRequest{
		SwitchID:   "demo-1",
		PortNumber: 2,
		Action:     "poe_disable",
	})
	resp, err = http.Post(url+"/api/port/action", "application/json", bytes.NewReader(poePayload))
	if err != nil || resp.StatusCode != 200 {
		t.Fatalf("POST /api/port/action poe_disable failed: err=%v", err)
	}
	var poeRes models.PortActionResult
	_ = json.NewDecoder(resp.Body).Decode(&poeRes)
	resp.Body.Close()
	if !poeRes.OK || poeRes.UpdatedPort == nil || poeRes.UpdatedPort.PoEEnabled || poeRes.UpdatedPort.PoEWatts != 0 {
		t.Fatalf("unexpected poe_disable result: %+v", poeRes)
	}

	vlanPayload, _ := json.Marshal(models.PortActionRequest{
		SwitchID:   "demo-1",
		PortNumber: 2,
		Action:     "set_vlan",
		VLAN:       50,
	})
	resp, err = http.Post(url+"/api/port/action", "application/json", bytes.NewReader(vlanPayload))
	if err != nil || resp.StatusCode != 200 {
		t.Fatalf("POST /api/port/action set_vlan failed: err=%v", err)
	}
	var vlanRes models.PortActionResult
	_ = json.NewDecoder(resp.Body).Decode(&vlanRes)
	resp.Body.Close()
	if !vlanRes.OK || vlanRes.UpdatedPort == nil || vlanRes.UpdatedPort.VLAN != "50" {
		t.Fatalf("unexpected set_vlan result: %+v", vlanRes)
	}

	bulkPayload, _ := json.Marshal(models.BulkLabelRequest{
		SwitchID: "demo-1",
		Items: []models.BulkLabelItem{
			{PortNumber: 3, Description: "Cam Entrance (.12)"},
			{PortNumber: 4, Description: "Cam Bay (.13)"},
		},
	})
	resp, err = http.Post(url+"/api/port/auto-label", "application/json", bytes.NewReader(bulkPayload))
	if err != nil || resp.StatusCode != 200 {
		t.Fatalf("POST /api/port/auto-label failed: err=%v", err)
	}
	var bulkRes models.BulkLabelResult
	_ = json.NewDecoder(resp.Body).Decode(&bulkRes)
	resp.Body.Close()
	if !bulkRes.OK || bulkRes.AppliedCount != 2 {
		t.Fatalf("unexpected auto-label result: %+v", bulkRes)
	}
}

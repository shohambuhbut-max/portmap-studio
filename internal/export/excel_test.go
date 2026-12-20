package export

import (
	"bytes"
	"testing"

	"github.com/xuri/excelize/v2"

	"adviceportmap/internal/demo"
	"adviceportmap/internal/models"
)

func TestBuildExcelWorkbook(t *testing.T) {
	summary := demo.BuildDemoSummary()
	opts := models.ExportOptions{
		IncludeEmptyPorts:   true,
		IncludeUplinkMACs:   false,
		PerSwitchSheets:     true,
		IncludeDiagnostics:  true,
		IncludeAvailableIPs: true,
	}

	raw, err := BuildExcel(summary, opts)
	if err != nil {
		t.Fatalf("BuildExcel failed: %v", err)
	}
	if len(raw) < 5000 {
		t.Fatalf("expected substantial xlsx workbook, got %d bytes", len(raw))
	}

	f, err := excelize.OpenReader(bytes.NewReader(raw))
	if err != nil {
		t.Fatalf("failed to reopen generated xlsx: %v", err)
	}
	defer f.Close()

	sheets := f.GetSheetList()
	wantSheets := []string{"Switch Port Map", "Overview", "SW-CORE-01", "SW-FL2", "SW-GATE", "Available IPs", "Unmatched & Notes"}
	if len(sheets) != len(wantSheets) {
		t.Fatalf("expected %d sheets (%v), got %d (%v)", len(wantSheets), wantSheets, len(sheets), sheets)
	}
	for i, ws := range wantSheets {
		if sheets[i] != ws {
			t.Errorf("sheet[%d]: expected %q, got %q", i, ws, sheets[i])
		}
	}

	// Verify Sectioned Switch Port Map starts with first switch section & Switch row
	secTitle, _ := f.GetCellValue("Switch Port Map", "A1")
	if secTitle == "" {
		t.Errorf("Switch Port Map A1 section title missing")
	}
	swTag, _ := f.GetCellValue("Switch Port Map", "A3")
	if swTag != "Switch" {
		t.Errorf("expected A3='Switch', got %q", swTag)
	}
	rows, err := f.GetRows("Switch Port Map")
	if err != nil || len(rows) < 35 {
		t.Fatalf("expected >= 35 rows in Switch Port Map, got %d (err=%v)", len(rows), err)
	}

	// Verify per-switch sheet contains all 28 ports of SW-CORE-01
	coreRows, err := f.GetRows("SW-CORE-01")
	if err != nil || len(coreRows) < 30 {
		t.Fatalf("expected >= 30 rows in SW-CORE-01 sheet, got %d (err=%v)", len(coreRows), err)
	}

	// Verify Available IPs sheet has subnet summary & free IP list
	availRows, err := f.GetRows("Available IPs")
	if err != nil || len(availRows) < 200 {
		t.Fatalf("expected >= 200 rows in Available IPs sheet, got %d (err=%v)", len(availRows), err)
	}
}

func TestExcelNoRemoteLinkDuplicationAndCredAutofill(t *testing.T) {
	summary := &models.ScanSummary{
		Switches: []models.SwitchResult{
			{
				ID: "sw-1", Name: "Pole 1", Host: "172.17.7.231", BaseMAC: "54:A4:93:00:00:01", Success: true,
				Ports: []models.PortInfo{
					{
						PortNumber: 1, ShortLabel: "1", OperStatus: "Up", SpeedLabel: "1G",
						Devices: []models.ConnectedDevice{
							{MAC: "74:FE:48:00:00:01", Vendor: "Advantech (ADAM)", Model: "ADAM-6060", PrimaryIP: "172.17.10.62", IPs: []string{"172.17.10.62"}},
						},
					},
					{
						// Wireless link port seeing Switch 2 + Switch 2's Rhodium camera (only 2 MACs, even below uplink threshold!)
						PortNumber: 8, ShortLabel: "8", OperStatus: "Up", SpeedLabel: "1G", IsUplink: false,
						Devices: []models.ConnectedDevice{
							{MAC: "54:A4:93:00:00:02", Vendor: "Advice Electronics", PrimaryIP: "172.17.7.232", IPs: []string{"172.17.7.232"}},
							{MAC: "00:1C:27:00:00:02", Vendor: "Rhodium", Model: "RPZ8641VDL-Z37", DeviceHint: "Cam-PTZ", PrimaryIP: "172.17.10.31", IPs: []string{"172.17.10.31"}},
						},
					},
				},
			},
			{
				ID: "sw-2", Name: "Pole 2", Host: "172.17.7.232", BaseMAC: "54:A4:93:00:00:02", Success: true,
				Ports: []models.PortInfo{
					{
						PortNumber: 2, ShortLabel: "2", OperStatus: "Up", SpeedLabel: "1G",
						Devices: []models.ConnectedDevice{
							{MAC: "00:1C:27:00:00:02", Vendor: "Rhodium", Model: "RPZ8641VDL-Z37", DeviceHint: "Cam-PTZ", PrimaryIP: "172.17.10.31", IPs: []string{"172.17.10.31"}},
						},
					},
					{
						PortNumber: 8, ShortLabel: "8", OperStatus: "Up", SpeedLabel: "1G", IsUplink: true,
						Devices: []models.ConnectedDevice{
							{MAC: "54:A4:93:00:00:01", Vendor: "Advice Electronics", PrimaryIP: "172.17.7.231", IPs: []string{"172.17.7.231"}},
							{MAC: "74:FE:48:00:00:01", Vendor: "Advantech (ADAM)", Model: "ADAM-6060", PrimaryIP: "172.17.10.62", IPs: []string{"172.17.10.62"}},
						},
					},
				},
			},
		},
	}

	opts := models.ExportOptions{
		IncludeUplinks:    false,
		IncludeUplinkMACs: false,
		Credentials: models.ExportCredentials{
			Default: models.CredPair{Username: "admin", Password: "DefaultPass"},
			ADAM:    models.CredPair{Username: "admin", Password: "00000000"},
			Camera:  models.CredPair{Username: "admin", Password: "CamPass!"},
		},
	}

	raw, err := BuildExcel(summary, opts)
	if err != nil {
		t.Fatalf("BuildExcel failed: %v", err)
	}
	f, err := excelize.OpenReader(bytes.NewReader(raw))
	if err != nil {
		t.Fatalf("reopen xlsx: %v", err)
	}
	defer f.Close()

	rows, _ := f.GetRows("Switch Port Map")
	countADAM := 0
	countCam := 0
	for _, r := range rows {
		if len(r) < 5 {
			continue
		}
		if r[1] == "172.17.10.62" {
			countADAM++
			if r[3] != "admin" || r[4] != "00000000" {
				t.Fatalf("expected ADAM creds admin/00000000, got %q/%q", r[3], r[4])
			}
		}
		if r[1] == "172.17.10.31" {
			countCam++
			if r[3] != "admin" || r[4] != "CamPass!" {
				t.Fatalf("expected Camera creds admin/CamPass!, got %q/%q", r[3], r[4])
			}
		}
	}
	if countADAM != 1 {
		t.Fatalf("expected ADAM 172.17.10.62 to appear exactly once (not duplicated across link), got %d", countADAM)
	}
	if countCam != 1 {
		t.Fatalf("expected Camera 172.17.10.31 to appear exactly once (not duplicated across link), got %d", countCam)
	}
}

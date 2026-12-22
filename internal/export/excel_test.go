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

	// Verify Sectioned Switch Port Map starts with Fortinet Management section (Demo has FG-100F-CORE)
	// followed by the Access Switches sections
	secTitle, _ := f.GetCellValue("Switch Port Map", "A1")
	if secTitle == "" {
		t.Errorf("Switch Port Map A1 section title missing")
	}
	fortiRole, _ := f.GetCellValue("Switch Port Map", "A3")
	if fortiRole != "Firewall" {
		t.Errorf("expected A3='Firewall' in Fortinet section, got %q", fortiRole)
	}
	rows, err := f.GetRows("Switch Port Map")
	if err != nil || len(rows) < 35 {
		t.Fatalf("expected >= 35 rows in Switch Port Map, got %d (err=%v)", len(rows), err)
	}
	foundSwitchRow := false
	for _, r := range rows {
		if len(r) > 0 && r[0] == "Switch" {
			foundSwitchRow = true
			break
		}
	}
	if !foundSwitchRow {
		t.Errorf("expected Switch row in Switch Port Map sections")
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

func TestExcelShowsWirelessLinksAndHidesPureSwitchUplinks(t *testing.T) {
	summary := &models.ScanSummary{
		Switches: []models.SwitchResult{
			{
				ID: "rekuz-1", Name: "rekuz-1", Host: "192.168.12.10", BaseMAC: "54:A4:93:00:00:01",
				Manufacturer: "Advice", Model: "Advice <nil>", Firmware: "<nil>", SerialNumber: "<nil>", Success: true,
				Ports: []models.PortInfo{
					{
						PortNumber: 1, Name: "Gi1", ShortLabel: "1", OperStatus: "Up", SpeedLabel: "100M",
						Devices: []models.ConnectedDevice{
							{MAC: "84:94:59:00:00:11", Vendor: "Hikvision", DeviceHint: "IP Camera", PrimaryIP: "192.168.12.11", IPs: []string{"192.168.12.11"}},
						},
					},
					{
						// Ubiquiti Wave Nano (6C:63:F8) with blank LLDP name/mgmtIP and Unknown vendor (simulating older snapshot)
						PortNumber: 3, Name: "Gi3", ShortLabel: "3", OperStatus: "Up", SpeedLabel: "1G", PoEWatts: 9.1, PoEActive: true, IsUplink: true,
						LLDP: &models.LLDPNeighbor{ChassisID: "6C:63:F8:AC:59:5F", RemotePort: "eth0"},
						Devices: []models.ConnectedDevice{
							{MAC: "6C:63:F8:AC:59:5F", Vendor: "Unknown", PrimaryIP: "192.168.12.18", IPs: []string{"192.168.12.18"}},
							{MAC: "54:A4:93:00:00:02", Vendor: "Advice Electronics", DeviceHint: "Switch", PrimaryIP: "192.168.12.20", IPs: []string{"192.168.12.20"}},
							{MAC: "84:94:59:00:00:21", Vendor: "Hikvision", DeviceHint: "IP Camera", PrimaryIP: "192.168.12.21", IPs: []string{"192.168.12.21"}},
						},
					},
				},
			},
			{
				ID: "rekuz-2", Name: "rekuz-2", Host: "192.168.12.20", BaseMAC: "54:A4:93:00:00:02",
				Manufacturer: "Advice", Model: "GIS8UP2X360", Success: true,
				Ports: []models.PortInfo{
					{
						PortNumber: 1, Name: "Gi1", ShortLabel: "1", OperStatus: "Up", SpeedLabel: "100M",
						Devices: []models.ConnectedDevice{
							{MAC: "84:94:59:00:00:21", Vendor: "Hikvision", DeviceHint: "IP Camera", PrimaryIP: "192.168.12.21", IPs: []string{"192.168.12.21"}},
						},
					},
					{
						PortNumber: 3, Name: "Gi3", ShortLabel: "3", OperStatus: "Up", SpeedLabel: "1G", PoEWatts: 9.4, PoEActive: true, IsUplink: true,
						LLDP: &models.LLDPNeighbor{ChassisID: "6C:63:F8:AC:59:60", RemotePort: "eth0"},
						Devices: []models.ConnectedDevice{
							{MAC: "6C:63:F8:AC:59:5F", Vendor: "Ubiquiti Networks", DeviceHint: "Wireless Link", PrimaryIP: "192.168.12.18", IPs: []string{"192.168.12.18"}},
							{MAC: "6C:63:F8:AC:59:60", Vendor: "Ubiquiti Networks", Model: "Wave Nano", DeviceHint: "Wireless Link", PrimaryIP: "192.168.12.26", IPs: []string{"192.168.12.26"}},
							{MAC: "54:A4:93:00:00:01", Vendor: "Advice Electronics", DeviceHint: "Switch", PrimaryIP: "192.168.12.10", IPs: []string{"192.168.12.10"}},
							{MAC: "84:94:59:00:00:11", Vendor: "Hikvision", DeviceHint: "IP Camera", PrimaryIP: "192.168.12.11", IPs: []string{"192.168.12.11"}},
						},
					},
				},
			},
			{
				ID: "rekuz-7", Name: "rekuz-7", Host: "192.168.12.70", BaseMAC: "54:A4:93:00:00:07",
				Manufacturer: "Advice", Model: "GIS8UP2X360", Success: true,
				Ports: []models.PortInfo{
					{
						// MikroTik CubeG-5ac60ay with LLDP
						PortNumber: 1, Name: "Gi1", ShortLabel: "1", OperStatus: "Up", SpeedLabel: "1G", PoEWatts: 7.4, PoEActive: true, IsUplink: true,
						LLDP: &models.LLDPNeighbor{
							ChassisID:    "D0:EA:11:AA:BB:77",
							SystemName:   "MikroTik",
							SystemDesc:   "MikroTik RouterOS 6.49.19 (stable) RB CubeG-5ac60ay",
							ManagementIP: "192.168.12.77",
							RemotePort:   "ether1",
						},
						Devices: []models.ConnectedDevice{
							{MAC: "D0:EA:11:AA:BB:77", Vendor: "MikroTik", DeviceHint: "Router", PrimaryIP: "192.168.12.77", IPs: []string{"192.168.12.77"}},
							{MAC: "54:A4:93:00:00:09", Vendor: "Advice Electronics", DeviceHint: "Switch", PrimaryIP: "192.168.12.90", IPs: []string{"192.168.12.90"}},
							{MAC: "D0:EA:11:CC:CE:BA", Vendor: "MikroTik", DeviceHint: "Router", PrimaryIP: "192.168.12.95", IPs: []string{"192.168.12.95"}},
						},
					},
				},
			},
			{
				ID: "rekuz-9", Name: "rekuz-9", Host: "192.168.12.90", BaseMAC: "54:A4:93:00:00:09",
				Manufacturer: "Advice", Model: "GIS8UP2X360", Success: true,
				Ports: []models.PortInfo{
					{
						// Non-LLDP PoE port connected to MikroTik 192.168.12.95 bridging to rekuz-7
						PortNumber: 5, Name: "Gi5", ShortLabel: "5", OperStatus: "Up", SpeedLabel: "1G", PoEWatts: 7.1, PoEActive: true, IsUplink: true,
						Devices: []models.ConnectedDevice{
							{MAC: "54:A4:93:00:00:07", Vendor: "Advice Electronics", DeviceHint: "Switch", PrimaryIP: "192.168.12.70", IPs: []string{"192.168.12.70"}},
							{MAC: "D0:EA:11:AA:BB:77", Vendor: "MikroTik", DeviceHint: "Router", PrimaryIP: "192.168.12.77", IPs: []string{"192.168.12.77"}},
							{MAC: "D0:EA:11:CC:CE:BA", Vendor: "MikroTik", DeviceHint: "Router", PrimaryIP: "192.168.12.95", IPs: []string{"192.168.12.95"}},
						},
					},
					{
						// Pure switch-to-switch SFP fiber uplink to rekuz-10 (must stay hidden when IncludeUplinks=false)
						PortNumber: 12, Name: "Gi12", ShortLabel: "12", MediaType: "SFP", OperStatus: "Up", SpeedLabel: "1G", IsUplink: true,
						LLDP: &models.LLDPNeighbor{ChassisID: "54:A4:93:00:00:10", SystemName: "rekuz-10", ManagementIP: "192.168.12.100"},
						Devices: []models.ConnectedDevice{
							{MAC: "54:A4:93:00:00:10", Vendor: "Advice Electronics", DeviceHint: "Switch", PrimaryIP: "192.168.12.100", IPs: []string{"192.168.12.100"}},
						},
					},
				},
			},
			{
				ID: "rekuz-10", Name: "rekuz-10", Host: "192.168.12.100", BaseMAC: "54:A4:93:00:00:10",
				Manufacturer: "Advice", Model: "GIS8UP2X360", Success: true,
				Ports: []models.PortInfo{
					{
						PortNumber: 12, Name: "Gi12", ShortLabel: "12", MediaType: "SFP", OperStatus: "Up", SpeedLabel: "1G", IsUplink: true,
						LLDP: &models.LLDPNeighbor{ChassisID: "54:A4:93:00:00:09", SystemName: "rekuz-9", ManagementIP: "192.168.12.90"},
						Devices: []models.ConnectedDevice{
							{MAC: "54:A4:93:00:00:09", Vendor: "Advice Electronics", DeviceHint: "Switch", PrimaryIP: "192.168.12.90", IPs: []string{"192.168.12.90"}},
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
			Link: models.CredPair{Username: "ubnt", Password: "LinkPass!"},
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
	seen := make(map[string]int)
	currentSw := ""
	for _, r := range rows {
		for _, cell := range r {
			if cell == "<nil>" || cell == "Advice <nil>" || cell == "FW <nil>" {
				t.Fatalf("unexpected <nil> leaked into exported cell: %q (row=%v)", cell, r)
			}
		}
		if len(r) == 1 && r[0] != "" {
			currentSw = r[0]
			continue
		}
		if len(r) < 8 {
			continue
		}
		if r[0] == "12 (SFP)" {
			t.Fatalf("pure switch-to-switch SFP uplink should be hidden when IncludeUplinks=false, got row=%v under %s", r, currentSw)
		}
		ip := r[1]
		switch ip {
		case "192.168.12.18":
			seen[ip]++
			if currentSw != "rekuz-1" || r[0] != "3" || r[2] != "Wireless Link" || r[5] != "Ubiquiti" || r[3] != "ubnt" || r[4] != "LinkPass!" {
				t.Fatalf("unexpected rekuz-1 Wave Nano row under %s: %v", currentSw, r)
			}
		case "192.168.12.26":
			seen[ip]++
			if currentSw != "rekuz-2" || r[0] != "3" || r[5] != "Ubiquiti" || r[6] != "Wave Nano" {
				t.Fatalf("unexpected rekuz-2 Wave Nano row under %s: %v", currentSw, r)
			}
		case "192.168.12.77":
			seen[ip]++
			if currentSw != "rekuz-7" || r[0] != "1" || r[2] != "Wireless Link" || r[5] != "MikroTik" || r[6] != "RB CubeG-5ac60ay" || r[3] != "ubnt" || r[4] != "LinkPass!" {
				t.Fatalf("unexpected rekuz-7 MikroTik row under %s: %v", currentSw, r)
			}
		case "192.168.12.95":
			seen[ip]++
			if currentSw != "rekuz-9" || r[0] != "5" || r[2] != "Wireless Link" || r[5] != "MikroTik" {
				t.Fatalf("unexpected rekuz-9 non-LLDP MikroTik row under %s: %v", currentSw, r)
			}
		}
	}

	for _, wantIP := range []string{"192.168.12.18", "192.168.12.26", "192.168.12.77", "192.168.12.95"} {
		if seen[wantIP] != 1 {
			t.Fatalf("expected wireless link %s to appear exactly once, got %d", wantIP, seen[wantIP])
		}
	}
}

func TestExcelDedicatedFortinetSectionWithFirewallAndFortiSwitch(t *testing.T) {
	summary := &models.ScanSummary{
		FortiDevices: []models.FortiDevice{
			{
				ID: "sw-fg-1", Name: "FG-100F-MAIN", Role: "Firewall (FortiGate)", RoleKey: "firewall",
				Host: "192.168.12.1", MAC: "08:5B:0E:AA:00:01", Manufacturer: "Fortinet",
				Model: "FortiGate 100F", Firmware: "v7.2.8 (build1639)", SerialNumber: "FG100FTK22001234",
				Status: "Scanned", SwitchID: "fg-1", TotalPorts: 16, ActivePorts: 4,
			},
			{
				ID: "sw-fsw-1", Name: "FSW-124F-CORE", Role: "FortiSwitch", RoleKey: "fortiswitch",
				Host: "192.168.12.2", MAC: "D4:76:A0:BB:00:02", Manufacturer: "Fortinet",
				Model: "FortiSwitch 124F-FPOE", Firmware: "v7.4.3 (build0817)", SerialNumber: "S124FF5921001234",
				Status: "Scanned", SwitchID: "fsw-1", TotalPorts: 24, ActivePorts: 12, TotalPoEWatts: 48.5,
			},
			{
				ID: "fortilink-s108ep", Name: "FSW-108E-GATE", Role: "FortiSwitch", RoleKey: "fortiswitch",
				Host: "169.254.1.3", Manufacturer: "Fortinet",
				Model: "FortiSwitch 108E-POE", Firmware: "v7.4.3", SerialNumber: "S108EP5921005555",
				Status: "Online (FortiLink)", ConnectedVia: "FortiLink via FG-100F-MAIN",
			},
		},
		Switches: []models.SwitchResult{
			{
				ID: "fg-1", Name: "FG-100F-MAIN", Host: "192.168.12.1", DeviceRole: "firewall", IsFortinet: true,
				Manufacturer: "Fortinet", Model: "FortiGate 100F", Firmware: "v7.2.8 (build1639)", SerialNumber: "FG100FTK22001234",
				BaseMAC: "08:5B:0E:AA:00:01", Success: true, TotalPorts: 16, ActivePorts: 4,
				Ports: []models.PortInfo{
					{PortNumber: 1, Name: "internal1", ShortLabel: "1", OperStatus: "Up", SpeedLabel: "1G", IsUplink: false,
						Devices: []models.ConnectedDevice{{MAC: "D4:76:A0:BB:00:02", Vendor: "Fortinet", Model: "FortiSwitch 124F-FPOE", PrimaryIP: "192.168.12.2", IPs: []string{"192.168.12.2"}}}},
				},
			},
			{
				ID: "fsw-1", Name: "FSW-124F-CORE", Host: "192.168.12.2", DeviceRole: "fortiswitch", IsFortinet: true,
				Manufacturer: "Fortinet", Model: "FortiSwitch 124F-FPOE", Firmware: "v7.4.3 (build0817)", SerialNumber: "S124FF5921001234",
				BaseMAC: "D4:76:A0:BB:00:02", Success: true, TotalPorts: 24, ActivePorts: 12, TotalPoEWatts: 48.5,
				Ports: []models.PortInfo{
					{PortNumber: 1, Name: "port1", ShortLabel: "1", OperStatus: "Up", SpeedLabel: "1G", PoEWatts: 8.4, PoEActive: true,
						Devices: []models.ConnectedDevice{{MAC: "04:EE:CD:11:22:33", Vendor: "Hikvision", Model: "DS-2CD2T47G2-L", DeviceHint: "IP Camera", PrimaryIP: "192.168.12.14", IPs: []string{"192.168.12.14"}}}},
				},
			},
			{
				ID: "sw-1", Name: "rekuz-1", Host: "192.168.12.10", DeviceRole: "switch",
				Manufacturer: "Advice", Model: "GIS8UP2X360", BaseMAC: "54:A4:93:00:00:01", Success: true, TotalPorts: 12, ActivePorts: 6,
				Ports: []models.PortInfo{
					{PortNumber: 1, Name: "Gi1", ShortLabel: "1", OperStatus: "Up", SpeedLabel: "100M",
						Devices: []models.ConnectedDevice{{MAC: "74:FE:48:00:00:01", Vendor: "Advantech (ADAM)", Model: "ADAM-6060", PrimaryIP: "192.168.12.19", IPs: []string{"192.168.12.19"}}}},
				},
			},
		},
	}

	opts := models.ExportOptions{
		Credentials: models.ExportCredentials{
			Forti:  models.CredPair{Username: "fortiadmin", Password: "FortiPass!"},
			Switch: models.CredPair{Username: "admin", Password: "SwPass!"},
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
	if len(rows) < 10 {
		t.Fatalf("expected >= 10 rows, got %d", len(rows))
	}
	if rows[0][0] != "FORTINET NETWORK MANAGEMENT  —  FIREWALL & FORTISWITCH" {
		t.Fatalf("expected Fortinet banner on row 1, got %q", rows[0][0])
	}
	// Verify all 3 Fortinet devices appear in the top Fortinet summary table with Forti credentials
	if rows[2][0] != "Firewall" || rows[2][1] != "192.168.12.1" || rows[2][3] != "fortiadmin" || rows[2][4] != "FortiPass!" || rows[2][6] != "FortiGate 100F" {
		t.Fatalf("unexpected FortiGate summary row: %v", rows[2])
	}
	if rows[3][0] != "FortiSwitch" || rows[3][1] != "192.168.12.2" || rows[3][3] != "fortiadmin" || rows[3][4] != "FortiPass!" || rows[3][6] != "FortiSwitch 124F-FPOE" {
		t.Fatalf("unexpected FortiSwitch summary row: %v", rows[3])
	}
	if rows[4][0] != "FortiSwitch" || rows[4][1] != "169.254.1.3" || rows[4][6] != "FortiSwitch 108E-POE" {
		t.Fatalf("unexpected FortiLink FortiSwitch summary row: %v", rows[4])
	}

	// Verify Access Switches divider appears AFTER Fortinet sections and rekuz-1 uses Switch credentials
	accessDividerIdx := -1
	fortiSwSectionIdx := -1
	rekuzRowOK := false
	for i, r := range rows {
		if len(r) > 0 && r[0] == "ACCESS & FIELD SWITCHES" {
			accessDividerIdx = i
		}
		if len(r) > 0 && r[0] == "FSW-124F-CORE  [FortiSwitch]" {
			fortiSwSectionIdx = i
		}
		if len(r) >= 5 && r[0] == "Switch" && r[1] == "192.168.12.10" && r[3] == "admin" && r[4] == "SwPass!" {
			rekuzRowOK = true
		}
	}
	if fortiSwSectionIdx == -1 || accessDividerIdx == -1 || fortiSwSectionIdx > accessDividerIdx {
		t.Fatalf("expected FortiSwitch port section before ACCESS & FIELD SWITCHES divider (fortiSw=%d, divider=%d)", fortiSwSectionIdx, accessDividerIdx)
	}
	if !rekuzRowOK {
		t.Fatalf("expected rekuz-1 Switch row with Switch credentials admin/SwPass!")
	}

	// Verify Overview sheet also includes the Fortinet Management section
	ovRows, _ := f.GetRows("Overview")
	foundOvForti := false
	for _, r := range ovRows {
		if len(r) > 0 && r[0] == "FORTINET NETWORK MANAGEMENT  —  FIREWALL & FORTISWITCH" {
			foundOvForti = true
			break
		}
	}
	if !foundOvForti {
		t.Fatalf("expected Fortinet Management section in Overview sheet")
	}
}

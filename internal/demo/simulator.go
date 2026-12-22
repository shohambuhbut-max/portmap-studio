package demo

import (
	"fmt"
	"time"

	"adviceportmap/internal/discovery"
	"adviceportmap/internal/models"
	"adviceportmap/internal/oui"
)

// BuildDemoSummary produces a realistic 3-switch Advice deployment so users can preview
// the interactive switch faceplate, filters, and Excel export before connecting to live switches.
func BuildDemoSummary() *models.ScanSummary {
	now := time.Now()

	dev := func(mac, ip, host, vlan, src string) models.ConnectedDevice {
		info := oui.Lookup(mac)
		var ips []string
		if ip != "" {
			ips = []string{ip}
		}
		model := ""
		fpSrc := ""
		switch info.Vendor {
		case "Hikvision":
			model = "DS-2DE7232IW-AE"
			fpSrc = "onvif"
		case "Dahua Technology":
			model = "IPC-HFW5442E-ZE"
			fpSrc = "onvif"
		case "Axis Communications":
			model = "AXIS C1310-E Mk II"
			fpSrc = "lldp"
		case "Ubiquiti Networks":
			model = "U6-Pro"
			fpSrc = "lldp"
		case "Yealink":
			model = "SIP-T46U"
			fpSrc = "http"
		case "Advantech (ADAM)":
			model = "ADAM-6060"
			fpSrc = "http"
		}
		return models.ConnectedDevice{
			MAC:            mac,
			Vendor:         info.Vendor,
			Model:          model,
			IPs:            ips,
			PrimaryIP:      ip,
			Hostname:       host,
			VLAN:           vlan,
			LearnType:      "Dynamic",
			MatchSrc:       src,
			DeviceHint:     info.Hint,
			FingerprintSrc: fpSrc,
		}
	}

	// Switch 1: Advice ADV-SWM24P4X (Core / IDF Floor 1 PoE+ Switch - 24 RJ45 + 4x 10G SFP+)
	sw1Ports := make([]models.PortInfo, 0, 28)
	for i := 1; i <= 24; i++ {
		sw1Ports = append(sw1Ports, models.PortInfo{
			PortNumber:  i,
			IfIndex:     i,
			Name:        fmt.Sprintf("Gi1/0/%d", i),
			ShortLabel:  fmt.Sprintf("%d", i),
			AdminStatus: "Up",
			OperStatus:  "Down",
			SpeedLabel:  "Down",
			MediaType:   "RJ45",
			VLAN:        "10",
			PoEEnabled:  true,
			Devices:     []models.ConnectedDevice{},
		})
	}
	for i := 25; i <= 28; i++ {
		sw1Ports = append(sw1Ports, models.PortInfo{
			PortNumber:  i,
			IfIndex:     i,
			Name:        fmt.Sprintf("Te1/0/%d", i),
			ShortLabel:  fmt.Sprintf("%dF", i),
			AdminStatus: "Up",
			OperStatus:  "Down",
			SpeedLabel:  "Down",
			MediaType:   "SFP",
			VLAN:        "1",
			Devices:     []models.ConnectedDevice{},
		})
	}

	setPort := func(ports []models.PortInfo, num int, desc string, speed int, vlan string, poeW float64, devs []models.ConnectedDevice, lldp *models.LLDPNeighbor, uplink bool, uplinkNote string) {
		p := &ports[num-1]
		p.Description = desc
		p.OperStatus = "Up"
		p.SpeedMbps = speed
		switch speed {
		case 10000:
			p.SpeedLabel = "10G"
		case 1000:
			p.SpeedLabel = "1G"
		case 100:
			p.SpeedLabel = "100M"
		}
		p.VLAN = vlan
		if poeW > 0 {
			p.PoEEnabled = true
			p.PoEActive = true
			p.PoEWatts = poeW
		}
		p.Devices = devs
		p.LLDP = lldp
		p.IsUplink = uplink
		p.UplinkNote = uplinkNote
	}

	setPort(sw1Ports, 1, "FortiGate-100F LAN", 1000, "Trunk", 0,
		[]models.ConnectedDevice{
			dev("08:5B:0E:A1:10:01", "10.10.1.1", "fw-core-01.corp.local", "10", "router-snmp"),
		},
		&models.LLDPNeighbor{PortName: "Gi1/0/1", SystemName: "FG-100F-CORE", SystemDesc: "Fortinet FortiGate 100F", RemotePort: "internal1", ManagementIP: "10.10.1.1"},
		true, "LLDP -> FG-100F-CORE (internal1)",
	)
	setPort(sw1Ports, 2, "Lobby PTZ Camera", 100, "30", 14.8,
		[]models.ConnectedDevice{dev("44:19:B6:22:01:02", "10.10.30.11", "cam-lobby-ptz.local", "30", "router-snmp")}, nil, false, "")
	setPort(sw1Ports, 3, "Main Entrance Cam", 100, "30", 7.4,
		[]models.ConnectedDevice{dev("44:19:B6:22:01:03", "10.10.30.12", "cam-entrance-01.local", "30", "router-snmp")}, nil, false, "")
	setPort(sw1Ports, 4, "Loading Bay Cam", 100, "30", 8.1,
		[]models.ConnectedDevice{dev("E0:50:8B:44:11:04", "10.10.30.13", "cam-bay-02.local", "30", "router-snmp")}, nil, false, "")
	setPort(sw1Ports, 5, "Server Room Cam", 100, "30", 5.9,
		[]models.ConnectedDevice{dev("AC:CC:8E:91:05:10", "10.10.30.14", "cam-rack-axis.local", "30", "router-snmp")}, nil, false, "")
	setPort(sw1Ports, 6, "Floor 1 AP-North", 1000, "20", 11.2,
		[]models.ConnectedDevice{dev("74:83:C2:AA:06:11", "10.10.20.21", "ap-f1-north.local", "20", "sendarp")},
		&models.LLDPNeighbor{PortName: "Gi1/0/6", SystemName: "U6-Pro-F1-North", SystemDesc: "Ubiquiti UniFi U6-Pro", RemotePort: "eth0", ManagementIP: "10.10.20.21"},
		false, "")
	setPort(sw1Ports, 7, "Floor 1 AP-South", 1000, "20", 10.6,
		[]models.ConnectedDevice{dev("74:83:C2:AA:07:12", "10.10.20.22", "ap-f1-south.local", "20", "sendarp")},
		&models.LLDPNeighbor{PortName: "Gi1/0/7", SystemName: "U6-Pro-F1-South", SystemDesc: "Ubiquiti UniFi U6-Pro", RemotePort: "eth0", ManagementIP: "10.10.20.22"},
		false, "")
	setPort(sw1Ports, 9, "Reception VoIP + PC", 1000, "10", 4.3,
		[]models.ConnectedDevice{
			dev("80:5E:C0:31:09:01", "10.10.40.101", "phone-reception.local", "40", "router-snmp"),
			dev("54:BF:64:18:09:02", "10.10.10.51", "pc-reception-01.corp.local", "10", "sendarp"),
		}, nil, false, "")
	setPort(sw1Ports, 10, "Desk 102 - Finance", 1000, "10", 3.9,
		[]models.ConnectedDevice{
			dev("80:5E:C0:31:10:01", "10.10.40.102", "phone-fin-01.local", "40", "router-snmp"),
			dev("54:EE:75:02:10:02", "10.10.10.52", "lt-dana-fin.corp.local", "10", "sendarp"),
		}, nil, false, "")
	setPort(sw1Ports, 11, "Desk 103 - Ops", 1000, "10", 0,
		[]models.ConnectedDevice{dev("B4:96:91:77:11:01", "10.10.10.53", "ws-ops-03.corp.local", "10", "sendarp")}, nil, false, "")
	setPort(sw1Ports, 12, "Copy Room Printer", 1000, "10", 0,
		[]models.ConnectedDevice{dev("2C:44:FD:50:12:01", "10.10.10.80", "prn-hp-floor1.corp.local", "10", "sendarp")}, nil, false, "")
	setPort(sw1Ports, 14, "Synology NVR/NAS", 1000, "30", 0,
		[]models.ConnectedDevice{dev("00:11:32:9A:14:01", "10.10.30.5", "nas-nvr-01.corp.local", "30", "router-snmp")}, nil, false, "")
	setPort(sw1Ports, 15, "Access Control Panel", 100, "30", 6.2,
		[]models.ConnectedDevice{dev("00:17:61:4B:15:01", "10.10.30.40", "zk-door-main.local", "30", "router-snmp")}, nil, false, "")
	setPort(sw1Ports, 16, "Rack Smart UPS", 100, "10", 0,
		[]models.ConnectedDevice{dev("00:C0:B7:88:16:01", "10.10.1.20", "ups-rack-main.local", "10", "sendarp")}, nil, false, "")
	setPort(sw1Ports, 19, "Conference Room Display", 1000, "10", 0,
		[]models.ConnectedDevice{dev("A4:83:E7:21:19:01", "", "", "10", "")}, nil, false, "")
	setPort(sw1Ports, 25, "Fiber Uplink -> Floor 2 SW", 10000, "Trunk", 0,
		[]models.ConnectedDevice{
			dev("00:30:4F:A0:02:00", "10.10.1.12", "SW-FL2", "10", "switch-mgmt"),
			dev("34:17:EB:44:21:01", "10.10.10.101", "ws-eng-01.corp.local", "10", "sendarp"),
			dev("34:17:EB:44:21:02", "10.10.10.102", "ws-eng-02.corp.local", "10", "sendarp"),
			dev("98:E7:F4:44:21:03", "10.10.10.103", "ws-eng-03.corp.local", "10", "sendarp"),
			dev("24:6E:96:44:21:04", "10.10.10.104", "srv-build-01.corp.local", "10", "sendarp"),
		},
		&models.LLDPNeighbor{PortName: "Te1/0/25", SystemName: "SW-FL2", SystemDesc: "Managed L2+ Switch SWM24G4C", RemotePort: "Gi1/0/25", ManagementIP: "10.10.1.12"},
		true, "LLDP -> SW-FL2 (Gi1/0/25)",
	)
	setPort(sw1Ports, 26, "Fiber Uplink -> Gate PoE SW", 1000, "Trunk", 0,
		[]models.ConnectedDevice{
			dev("00:30:4F:A0:03:00", "10.10.1.13", "SW-GATE", "10", "switch-mgmt"),
			dev("28:57:BE:99:31:01", "10.10.30.31", "cam-gate-lpr.local", "30", "router-snmp"),
			dev("28:57:BE:99:31:02", "10.10.30.32", "cam-gate-east.local", "30", "router-snmp"),
			dev("00:A8:59:99:31:03", "10.10.40.201", "intercom-gate.local", "40", "router-snmp"),
		},
		&models.LLDPNeighbor{PortName: "Te1/0/26", SystemName: "SW-GATE", SystemDesc: "Managed PoE Switch SWM8P2F", RemotePort: "SFP 9", ManagementIP: "10.10.1.13"},
		true, "LLDP -> SW-GATE (SFP 9)",
	)

	// Switch 2: Advice ADV-SWM24G4C (Floor 2 Office Access Switch - 24 RJ45 + 4 Combo SFP)
	sw2Ports := make([]models.PortInfo, 0, 28)
	for i := 1; i <= 24; i++ {
		sw2Ports = append(sw2Ports, models.PortInfo{
			PortNumber:  i,
			IfIndex:     i,
			Name:        fmt.Sprintf("Gi1/0/%d", i),
			ShortLabel:  fmt.Sprintf("%d", i),
			AdminStatus: "Up",
			OperStatus:  "Down",
			SpeedLabel:  "Down",
			MediaType:   "RJ45",
			VLAN:        "10",
			Devices:     []models.ConnectedDevice{},
		})
	}
	for i := 25; i <= 28; i++ {
		sw2Ports = append(sw2Ports, models.PortInfo{
			PortNumber:  i,
			IfIndex:     i,
			Name:        fmt.Sprintf("Gi1/0/%d", i),
			ShortLabel:  fmt.Sprintf("%dF", i),
			AdminStatus: "Up",
			OperStatus:  "Down",
			SpeedLabel:  "Down",
			MediaType:   "SFP",
			VLAN:        "1",
			Devices:     []models.ConnectedDevice{},
		})
	}
	setPort(sw2Ports, 1, "Eng Desk 201", 1000, "10", 0, []models.ConnectedDevice{dev("34:17:EB:44:21:01", "10.10.10.101", "ws-eng-01.corp.local", "10", "sendarp")}, nil, false, "")
	setPort(sw2Ports, 2, "Eng Desk 202", 1000, "10", 0, []models.ConnectedDevice{dev("34:17:EB:44:21:02", "10.10.10.102", "ws-eng-02.corp.local", "10", "sendarp")}, nil, false, "")
	setPort(sw2Ports, 3, "Eng Desk 203", 1000, "10", 0, []models.ConnectedDevice{dev("98:E7:F4:44:21:03", "10.10.10.103", "ws-eng-03.corp.local", "10", "sendarp")}, nil, false, "")
	setPort(sw2Ports, 4, "Lab Build Server", 1000, "10", 0, []models.ConnectedDevice{dev("24:6E:96:44:21:04", "10.10.10.104", "srv-build-01.corp.local", "10", "sendarp")}, nil, false, "")
	setPort(sw2Ports, 5, "ESXi Host 01", 1000, "10", 0, []models.ConnectedDevice{
		dev("00:50:56:88:01:01", "10.10.10.210", "vm-dc-01.corp.local", "10", "sendarp"),
		dev("00:50:56:88:01:02", "10.10.10.211", "vm-erp-01.corp.local", "10", "sendarp"),
	}, nil, false, "")
	setPort(sw2Ports, 8, "Floor 2 Plotter", 1000, "10", 0, []models.ConnectedDevice{dev("00:80:77:12:08:01", "10.10.10.85", "prn-brother-fl2.corp.local", "10", "sendarp")}, nil, false, "")
	setPort(sw2Ports, 11, "Guest Dock Port", 1000, "20", 0, []models.ConnectedDevice{dev("D2:41:8E:10:11:99", "", "", "20", "")}, nil, false, "")
	setPort(sw2Ports, 25, "Fiber Uplink -> Core SW", 1000, "Trunk", 0,
		[]models.ConnectedDevice{
			dev("00:30:4F:A0:01:00", "10.10.1.11", "SW-CORE-01", "10", "switch-mgmt"),
			dev("08:5B:0E:A1:10:01", "10.10.1.1", "fw-core-01.corp.local", "10", "router-snmp"),
			dev("54:BF:64:18:09:02", "10.10.10.51", "pc-reception-01.corp.local", "10", "sendarp"),
			dev("2C:44:FD:50:12:01", "10.10.10.80", "prn-hp-floor1.corp.local", "10", "sendarp"),
		},
		&models.LLDPNeighbor{PortName: "Gi1/0/25", SystemName: "SW-CORE-01", SystemDesc: "Managed PoE+ Switch SWM24P4X", RemotePort: "Te1/0/25", ManagementIP: "10.10.1.11"},
		true, "LLDP -> SW-CORE-01 (Te1/0/25)",
	)

	// Switch 3: Advice ADV-SWM8P2F (Security Gate Industrial PoE Switch - 8 RJ45 PoE + 2 SFP)
	sw3Ports := make([]models.PortInfo, 0, 10)
	for i := 1; i <= 8; i++ {
		sw3Ports = append(sw3Ports, models.PortInfo{
			PortNumber:  i,
			IfIndex:     i,
			Name:        fmt.Sprintf("Port %d", i),
			ShortLabel:  fmt.Sprintf("%d", i),
			AdminStatus: "Up",
			OperStatus:  "Down",
			SpeedLabel:  "Down",
			MediaType:   "RJ45",
			VLAN:        "30",
			PoEEnabled:  true,
			Devices:     []models.ConnectedDevice{},
		})
	}
	for i := 9; i <= 10; i++ {
		sw3Ports = append(sw3Ports, models.PortInfo{
			PortNumber:  i,
			IfIndex:     i,
			Name:        fmt.Sprintf("SFP %d", i),
			ShortLabel:  fmt.Sprintf("%dF", i),
			AdminStatus: "Up",
			OperStatus:  "Down",
			SpeedLabel:  "Down",
			MediaType:   "SFP",
			VLAN:        "1",
			Devices:     []models.ConnectedDevice{},
		})
	}
	setPort(sw3Ports, 1, "Gate LPR Camera", 100, "30", 18.5, []models.ConnectedDevice{dev("28:57:BE:99:31:01", "10.10.30.31", "cam-gate-lpr.local", "30", "router-snmp")}, nil, false, "")
	setPort(sw3Ports, 2, "Gate East Dome", 100, "30", 9.2, []models.ConnectedDevice{dev("28:57:BE:99:31:02", "10.10.30.32", "cam-gate-east.local", "30", "router-snmp")}, nil, false, "")
	setPort(sw3Ports, 3, "Gate West Bullet", 100, "30", 11.4, []models.ConnectedDevice{dev("4C:BD:8F:99:31:04", "10.10.30.33", "cam-gate-west.local", "30", "router-snmp")}, nil, false, "")
	setPort(sw3Ports, 4, "Gate Intercom SIP", 100, "40", 5.8, []models.ConnectedDevice{dev("00:A8:59:99:31:03", "10.10.40.201", "intercom-gate.local", "40", "router-snmp")}, nil, false, "")
	setPort(sw3Ports, 5, "Barrier RFID Reader", 100, "30", 4.1, []models.ConnectedDevice{dev("00:17:61:99:31:05", "10.10.30.45", "rfid-gate-01.local", "30", "router-snmp")}, nil, false, "")
	setPort(sw3Ports, 9, "Fiber Uplink -> Core SW", 1000, "Trunk", 0,
		[]models.ConnectedDevice{
			dev("00:30:4F:A0:01:00", "10.10.1.11", "SW-CORE-01", "10", "switch-mgmt"),
			dev("00:11:32:9A:14:01", "10.10.30.5", "nas-nvr-01.corp.local", "30", "router-snmp"),
		},
		&models.LLDPNeighbor{PortName: "SFP 9", SystemName: "SW-CORE-01", SystemDesc: "Managed PoE+ Switch SWM24P4X", RemotePort: "Te1/0/26", ManagementIP: "10.10.1.11"},
		true, "LLDP -> SW-CORE-01 (Te1/0/26)",
	)

	makeSwitch := func(id, name, host, proto, model, fw, uptime, baseMAC, loc string, budget float64, dur int64, ports []models.PortInfo) models.SwitchResult {
		sw := models.SwitchResult{
			ID:             id,
			Name:           name,
			Host:           host,
			ProtocolUsed:   proto,
			Success:        true,
			SysName:        name,
			SysDescr:       fmt.Sprintf("Managed L2+ Switch %s, Firmware %s", model, fw),
			Manufacturer:   "Managed",
			Model:          model,
			Firmware:       fw,
			Username:       "admin",
			Uptime:         uptime,
			BaseMAC:        baseMAC,
			Location:       loc,
			PoEBudgetWatts: budget,
			ScanDurationMs: dur,
			ScannedAt:      now,
			Ports:          ports,
		}
		for _, p := range ports {
			sw.TotalPorts++
			if p.OperStatus == "Up" {
				sw.ActivePorts++
			}
			if p.PoEActive {
				sw.PoEPorts++
				sw.TotalPoEWatts += p.PoEWatts
			}
			if p.IsUplink {
				sw.UplinkPorts++
			}
			for _, d := range p.Devices {
				sw.TotalMACs++
				if d.PrimaryIP != "" {
					sw.MatchedMACs++
				} else {
					sw.UnmatchedMACs++
				}
				if !p.IsUplink {
					sw.AccessMACs++
					if d.PrimaryIP != "" {
						sw.AccessMatched++
					}
				}
			}
		}
		return sw
	}

	switches := []models.SwitchResult{
		makeSwitch("demo-1", "SW-CORE-01", "10.10.1.11", "SNMPv2c", "SWM24P4X", "v2.4.18", "48d 14h 22m", "00:30:4F:A0:01:00", "Main Rack / IDF-1", 370, 420, sw1Ports),
		makeSwitch("demo-2", "SW-FL2", "10.10.1.12", "SSH", "SWM24G4C", "v2.3.11", "31d 06h 15m", "00:30:4F:A0:02:00", "Floor 2 Closet", 0, 1180, sw2Ports),
		makeSwitch("demo-3", "SW-GATE", "10.10.1.13", "SNMPv2c", "SWM8P2F", "v1.9.04", "112d 03h 41m", "00:30:4F:A0:03:00", "Security Gate Cabinet", 240, 310, sw3Ports),
	}

	summary := &models.ScanSummary{
		ScanID:        "demo-preview",
		StartedAt:     now.Add(-2 * time.Second),
		CompletedAt:   now,
		DurationMs:    1910,
		IsDemo:        true,
		TotalSwitches: len(switches),
		SuccessCount:  len(switches),
		ARPCacheSize:  34,
		FortiDevices: []models.FortiDevice{
			{
				ID:           "forti-demo-fg100f",
				Name:         "FG-100F-CORE",
				Role:         "Firewall (FortiGate)",
				RoleKey:      "firewall",
				Host:         "10.10.1.1",
				MAC:          "08:5B:0E:A1:10:01",
				Manufacturer: "Fortinet",
				Model:        "FortiGate 100F",
				Status:       "Detected (LLDP)",
				ConnectedVia: "SW-CORE-01 Port 1 (1G) -> internal1",
			},
		},
		Switches: switches,
	}
	uniq := make(map[string]bool)
	for _, s := range switches {
		summary.TotalPorts += s.TotalPorts
		summary.ActivePorts += s.ActivePorts
		summary.TotalDevices += s.TotalMACs
		summary.MatchedDevices += s.MatchedMACs
		summary.AccessDevices += s.AccessMACs
		summary.AccessMatched += s.AccessMatched
		for _, p := range s.Ports {
			for _, d := range p.Devices {
				uniq[d.MAC] = true
			}
		}
	}
	summary.UniqueMACs = len(uniq)
	summary.Subnets = discovery.BuildSubnetAvailability(discovery.AvailabilityInput{
		SweptCIDRs: []string{"10.10.1.0/24", "10.10.10.0/24", "10.10.30.0/24"},
		Switches:   switches,
		RouterHost: "10.10.1.1",
	})
	return summary
}

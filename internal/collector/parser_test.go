package collector

import (
	"testing"

	"github.com/gosnmp/gosnmp"

	"adviceportmap/internal/models"
	"adviceportmap/internal/oui"
)

func TestParseMACTableMultiDialect(t *testing.T) {
	// Combined sample covering Advice/Cisco, Planet/Vitesse, and Realtek/Edgecore formats
	sample := `
Vlan    Mac Address       Type        Ports
----    -----------       --------    -----
  10    001b.21ab.cdef    DYNAMIC     Gi1/0/5
  30    44-19-b6-22-01-02 learned     Eth 1/2
  20    74:83:c2:aa:06:11 Dynamic     Port 6
   1    00:30:4f:a0:01:00 Static      CPU
  10    54bf.6418.0902    DYNAMIC     Gi1/0/9
  40    80:5e:c0:31:09:01 Dynamic     Gi1/0/9
`
	entries := ParseMACTable(sample)
	if len(entries) != 5 {
		t.Fatalf("expected 5 non-CPU MAC entries, got %d: %+v", len(entries), entries)
	}
	wantMACs := map[string]int{
		"00:1B:21:AB:CD:EF": 5,
		"44:19:B6:22:01:02": 2,
		"74:83:C2:AA:06:11": 6,
		"54:BF:64:18:09:02": 9,
		"80:5E:C0:31:09:01": 9,
	}
	for _, e := range entries {
		wantPort, ok := wantMACs[e.MAC]
		if !ok {
			t.Errorf("unexpected MAC parsed: %s", e.MAC)
			continue
		}
		if e.PortNum != wantPort {
			t.Errorf("MAC %s: expected port %d, got %d (%s)", e.MAC, wantPort, e.PortNum, e.PortName)
		}
	}
}

func TestParseInterfaceStatus(t *testing.T) {
	sample := `
Port      Name               Status       Vlan       Duplex  Speed Type
Gi1/0/1   FortiGate-Uplink   connected    trunk      a-full  a-1000 10/100/1000BaseTX
Gi1/0/2   Lobby-Cam          connected    30         a-full  a-100  10/100/1000BaseTX
Gi1/0/3                      notconnect   10         auto    auto   10/100/1000BaseTX
Te1/0/25  Fiber-Core         connected    trunk      full    10G    SFP-10GBase-SR
`
	ports := ParseInterfaceStatus(sample)
	if len(ports) != 4 {
		t.Fatalf("expected 4 ports, got %d", len(ports))
	}
	if ports[0].OperStatus != "Up" || ports[0].SpeedMbps != 1000 {
		t.Errorf("port 1 mismatch: %+v", ports[0])
	}
	if ports[1].VLAN != "30" || ports[1].SpeedMbps != 100 {
		t.Errorf("port 2 mismatch: %+v", ports[1])
	}
	if ports[2].OperStatus != "Down" {
		t.Errorf("port 3 should be Down: %+v", ports[2])
	}
	if ports[3].MediaType != "SFP" || ports[3].SpeedMbps != 10000 {
		t.Errorf("port 25 should be 10G SFP: %+v", ports[3])
	}
}

func TestParseARPAndLLDPAndPoE(t *testing.T) {
	arpSample := `
Protocol  Address          Age (min)  Hardware Addr   Type   Interface
Internet  10.10.30.11            12   4419.b622.0102  ARPA   Vlan30
0 D       10.10.20.21                 74:83:C2:AA:06:11      bridge-lan
`
	arps := ParseARPTable(arpSample, "router-ssh")
	if len(arps) != 2 {
		t.Fatalf("expected 2 ARP entries, got %d", len(arps))
	}
	if arps[0].MAC != "44:19:B6:22:01:02" || arps[0].IP != "10.10.30.11" {
		t.Errorf("unexpected ARP[0]: %+v", arps[0])
	}

	lldpSample := `
Local Intf: Gi1/0/25
Chassis id: 0030.4fa0.0200
Port id: Gi1/0/25
System Name: ADV-SW-FL2
System Description: Advice ADV-SWM24G4C Managed Switch
Management Addresses:
    IP: 10.10.1.12
`
	lldps := ParseLLDPNeighbors(lldpSample)
	if len(lldps) != 1 || lldps[0].SystemName != "ADV-SW-FL2" || lldps[0].ManagementIP != "10.10.1.12" {
		t.Fatalf("unexpected LLDP result: %+v", lldps)
	}

	poeSample := `
Interface Admin  Oper       Power   Device              Class Max
Gi1/0/2   auto   on         14.8W   IP Camera           3     30.0
Gi1/0/3   auto   off        0.0W    n/a                 n/a   30.0
`
	poe := ParsePoEStatus(poeSample)
	if poe["gi1/0/2"] != 14.8 {
		t.Fatalf("expected 14.8W on gi1/0/2, got %+v", poe)
	}

	if v := oui.Lookup("44:19:B6:22:01:02"); v.Vendor != "Hikvision" {
		t.Errorf("expected Hikvision vendor, got %+v", v)
	}
	if v := oui.Lookup("6C:63:F8:AC:59:5F"); v.Vendor != "Ubiquiti Networks" || v.Hint != "Wireless Link" {
		t.Errorf("expected Ubiquiti Wireless Link for 6C:63:F8, got %+v", v)
	}
	if v := oui.Lookup("30:56:0F:11:22:33"); v.Vendor != "Gigabyte" {
		t.Errorf("expected Gigabyte for 30:56:0F, got %+v", v)
	}
	if v := oui.Lookup("C4:B2:5B:11:22:33"); v.Vendor != "Ruijie Networks" {
		t.Errorf("expected Ruijie Networks for C4:B2:5B, got %+v", v)
	}
}

func TestPDUStringNilAndMikroTikLLDP(t *testing.T) {
	if got := pduString(gosnmp.SnmpPDU{Type: gosnmp.NoSuchObject, Value: nil}); got != "" {
		t.Fatalf("expected empty string for NoSuchObject, got %q", got)
	}
	if got := pduString(gosnmp.SnmpPDU{Type: gosnmp.NoSuchInstance, Value: nil}); got != "" {
		t.Fatalf("expected empty string for NoSuchInstance, got %q", got)
	}
	if got := pduString(gosnmp.SnmpPDU{Type: gosnmp.OctetString, Value: []byte("GIS8UP2X360")}); got != "GIS8UP2X360" {
		t.Fatalf("expected GIS8UP2X360, got %q", got)
	}

	lldp := &models.LLDPNeighbor{
		ChassisID:    "D0:EA:11:AA:BB:77",
		SystemName:   "MikroTik",
		SystemDesc:   "MikroTik RouterOS 6.49.19 (stable) RB CubeG-5ac60ay",
		ManagementIP: "192.168.12.77",
	}
	dev := models.ConnectedDevice{MAC: "D0:EA:11:AA:BB:77", PrimaryIP: "192.168.12.77", Vendor: "MikroTik", DeviceHint: "Router"}
	applyFingerprintToDevice(&dev, lldp, true, nil)
	if dev.Model != "RB CubeG-5ac60ay" || dev.DeviceHint != "Wireless Link" {
		t.Fatalf("expected RB CubeG-5ac60ay / Wireless Link, got %+v", dev)
	}
	// Unrelated transit device on same uplink port must NOT inherit MikroTik LLDP model
	other := models.ConnectedDevice{MAC: "84:94:59:00:00:11", PrimaryIP: "192.168.12.11", Vendor: "Hikvision", DeviceHint: "IP Camera"}
	applyFingerprintToDevice(&other, lldp, true, nil)
	if other.Model != "" || other.Vendor != "Hikvision" {
		t.Fatalf("LLDP leaked onto unrelated transit device: %+v", other)
	}
}

func TestFortinetClassificationCLIAndInventory(t *testing.T) {
	// Verify new Fortinet OUIs
	for _, mac := range []string{"08:5B:0E:11:22:33", "D4:76:A0:11:22:33", "80:80:2C:11:22:33", "AC:71:2E:11:22:33"} {
		if !IsFortinetMAC(mac) {
			t.Fatalf("expected %s to be recognized as Fortinet OUI", mac)
		}
	}

	// Verify SNMP model/role classification from serial numbers & sysObjID
	r1, m1 := classifyFortinetSNMP(".1.3.6.1.4.1.12356.101.1.1004", "", "FG100FTK22001234", "FG-MAIN")
	if r1 != "firewall" || m1 != "FortiGate 100F" {
		t.Fatalf("unexpected FortiGate classification: role=%q model=%q", r1, m1)
	}
	r2, m2 := classifyFortinetSNMP(".1.3.6.1.4.1.12356.106.1.124", "", "S124FF5921001234", "FSW-CORE")
	if r2 != "fortiswitch" || m2 != "FortiSwitch 124F-FPOE" {
		t.Fatalf("unexpected FortiSwitch classification: role=%q model=%q", r2, m2)
	}
	r3, m3 := classifyFortinetSNMP(".1.3.6.1.4.1.12356.106.1.248", "", "S248EP3X21001111", "")
	if r3 != "fortiswitch" || m3 != "FortiSwitch 248E-POE" {
		t.Fatalf("unexpected FortiSwitch 248E classification: role=%q model=%q", r3, m3)
	}

	// Verify FortiOS physical interface & FortiSwitch MAC list CLI parsers
	physSample := `
== [wan1]
    mode: static
    status: up
    speed: 1000Mbps (Duplex: full)
== [internal1]
    mode: static
    status: up
    speed: 1000Mbps (Duplex: full)
== [npu0_vlink0]
    status: up
== [ssl.root]
    status: up
`
	ports := parseFortinetPhysicalInterfaces(physSample)
	if len(ports) != 2 || ports[0].Name != "wan1" || ports[1].Name != "internal1" || ports[1].SpeedLabel != "1G" {
		t.Fatalf("unexpected FortiOS physical interfaces: %+v", ports)
	}

	macSample := `
MAC: 04:ee:cd:7b:17:cf  VLAN: 10  Port: port3(port-id 3)  Flags: 0x000320c0
MAC: 54:a4:93:00:00:01  VLAN: 1   Port: port24(port-id 24) Flags: 0x000320c0
`
	macs := parseFortiSwitchMACList(macSample)
	if len(macs) != 2 || macs[0].MAC != "04:EE:CD:7B:17:CF" || macs[0].PortNum != 3 || macs[1].PortNum != 24 {
		t.Fatalf("unexpected FortiSwitch MAC entries: %+v", macs)
	}

	// Verify BuildFortiInventory combines scanned FortiGate + FortiLink FortiSwitch + passive LLDP FortiSwitch without duplicates
	sum := &models.ScanSummary{
		Switches: []models.SwitchResult{
			{
				ID: "fg-1", Name: "FG-100F-CORE", Host: "192.168.12.1", DeviceRole: "firewall", IsFortinet: true,
				Manufacturer: "Fortinet", Model: "FortiGate 100F", SerialNumber: "FG100FTK22001234",
				BaseMAC: "08:5B:0E:AA:00:01", Success: true, TotalPorts: 16, ActivePorts: 5,
			},
			{
				ID: "sw-1", Name: "rekuz-1", Host: "192.168.12.10", Manufacturer: "Advice", BaseMAC: "54:A4:93:00:00:01", Success: true,
				Ports: []models.PortInfo{
					{
						PortNumber: 1, ShortLabel: "1", SpeedLabel: "1G", IsUplink: true,
						LLDP: &models.LLDPNeighbor{
							ChassisID: "08:5B:0E:AA:00:01", SystemName: "FG-100F-CORE",
							SystemDesc: "Fortinet FortiGate 100F", ManagementIP: "192.168.12.1", RemotePort: "internal1",
						},
					},
					{
						PortNumber: 2, ShortLabel: "2", SpeedLabel: "1G", IsUplink: true,
						LLDP: &models.LLDPNeighbor{
							ChassisID: "D4:76:A0:BB:00:02", SystemName: "FSW-CORE-01",
							SystemDesc: "FortiSwitch-124F-POE v7.4.3", ManagementIP: "192.168.12.2", RemotePort: "port24",
						},
					},
				},
			},
		},
	}
	managed := map[string][]models.FortiDevice{
		"fg-1": {
			{
				ID: "fortilink-s108ep", Name: "FSW-GATE-02", Role: "FortiSwitch", RoleKey: "fortiswitch",
				Host: "169.254.1.3", Manufacturer: "Fortinet", Model: "FortiSwitch 108E-POE",
				SerialNumber: "S108EP5921005555", Status: "Online (FortiLink)", ConnectedVia: "FortiLink via FG-100F-CORE",
			},
		},
	}
	inv := BuildFortiInventory(sum, managed)
	if len(inv) != 3 {
		t.Fatalf("expected 3 deduplicated Fortinet devices (1 Firewall + 2 FortiSwitches), got %d: %+v", len(inv), inv)
	}
	if inv[0].RoleKey != "firewall" || inv[0].Host != "192.168.12.1" {
		t.Fatalf("expected Firewall first, got %+v", inv[0])
	}
	if inv[1].RoleKey != "fortiswitch" || inv[2].RoleKey != "fortiswitch" {
		t.Fatalf("expected 2 FortiSwitches after Firewall, got %+v", inv[1:])
	}
}

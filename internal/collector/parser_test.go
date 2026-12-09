package collector

import (
	"testing"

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
}

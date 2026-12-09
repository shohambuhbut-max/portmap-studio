package discovery

import (
	"testing"

	"adviceportmap/internal/models"
)

func TestBuildSubnetAvailability(t *testing.T) {
	arp := NewARPStore()
	arp.Add(models.ARPEntry{IP: "192.168.66.1", MAC: "8C:1F:64:66:30:01", Source: "sendarp"})
	arp.Add(models.ARPEntry{IP: "192.168.66.50", MAC: "AA:BB:CC:DD:EE:01", Hostname: "nvr-01", Source: "sendarp"})
	// Unrelated local ARP noise should NOT create an extra subnet
	arp.Add(models.ARPEntry{IP: "172.24.0.1", MAC: "00:15:5D:01:02:03", Source: "local-arp"})

	switches := []models.SwitchResult{
		{
			ID:      "sw-1",
			Name:    "SW-A.1",
			Host:    "192.168.66.10",
			Model:   "GIS8UP2X360",
			BaseMAC: "54:A4:93:00:01:02",
			Success: true,
			Ports: []models.PortInfo{
				{
					PortNumber: 1,
					ShortLabel: "1",
					Devices: []models.ConnectedDevice{
						{
							MAC:       "7C:83:34:E0:10:05",
							Vendor:    "Balter",
							Model:     "IP-T1600IRE",
							PrimaryIP: "192.168.66.11",
							IPs:       []string{"192.168.66.11"},
						},
					},
				},
			},
		},
		{
			ID:      "sw-2",
			Name:    "SW-Remote",
			Host:    "192.168.0.239",
			Success: true,
		},
	}

	subs := BuildSubnetAvailability(AvailabilityInput{
		SweptCIDRs: []string{"192.168.66.0/24"},
		ARPStore:   arp,
		Switches:   switches,
		LocalSubnets: []models.LocalSubnetInfo{
			{InterfaceName: "Ethernet", LocalIP: "192.168.66.229", CIDR: "192.168.66.0/24", HostCount: 254},
		},
		RouterHost: "192.168.66.254",
	})

	if len(subs) != 2 {
		t.Fatalf("expected 2 subnets (1 swept + 1 inferred from switch), got %d: %+v", len(subs), subs)
	}

	// Primary subnet (most used IPs) should be 192.168.66.0/24
	main := subs[0]
	if main.CIDR != "192.168.66.0/24" || !main.Swept {
		t.Fatalf("expected swept 192.168.66.0/24 first, got %s (swept=%v)", main.CIDR, main.Swept)
	}
	// Used in 192.168.66.0/24: .1, .10, .11, .50, .229, .254 => 6 used, 248 available
	if main.TotalUsable != 254 || main.UsedCount != 6 || main.AvailableCount != 248 {
		t.Fatalf("unexpected counts for 192.168.66.0/24: total=%d used=%d avail=%d", main.TotalUsable, main.UsedCount, main.AvailableCount)
	}
	// First available IP should be 192.168.66.2 (since .1 is occupied)
	if len(main.AvailableIPs) == 0 || main.AvailableIPs[0] != "192.168.66.2" {
		t.Fatalf("expected first available IP to be 192.168.66.2, got %v", main.AvailableIPs[:min(3, len(main.AvailableIPs))])
	}
	// Ensure free ranges collapse properly: .2-.9 (8), .12-.49 (38), .51-.228 (178), .230-.253 (24)
	if len(main.FreeRanges) != 4 {
		t.Fatalf("expected 4 free ranges, got %d: %+v", len(main.FreeRanges), main.FreeRanges)
	}
	if main.FreeRanges[0].Start != "192.168.66.2" || main.FreeRanges[0].End != "192.168.66.9" || main.FreeRanges[0].Count != 8 {
		t.Fatalf("unexpected first free range: %+v", main.FreeRanges[0])
	}

	// Ensure switch & device labels took priority over generic ARP labels
	usedByIP := make(map[string]models.UsedIPInfo)
	for _, u := range main.UsedIPs {
		usedByIP[u.IP] = u
	}
	if usedByIP["192.168.66.10"].Kind != "switch" {
		t.Fatalf("expected .10 kind=switch, got %+v", usedByIP["192.168.66.10"])
	}
	if usedByIP["192.168.66.11"].Kind != "device" {
		t.Fatalf("expected .11 kind=device, got %+v", usedByIP["192.168.66.11"])
	}
	if usedByIP["192.168.66.229"].Kind != "local" {
		t.Fatalf("expected .229 kind=local, got %+v", usedByIP["192.168.66.229"])
	}

	// Second subnet should be observed 192.168.0.0/24 with 1 used (.239) and 253 free
	obs := subs[1]
	if obs.CIDR != "192.168.0.0/24" || obs.Swept || obs.UsedCount != 1 || obs.AvailableCount != 253 {
		t.Fatalf("unexpected observed subnet: %+v", obs)
	}
}

func TestBuildSubnetAvailabilityAliveAndGateways(t *testing.T) {
	subs := BuildSubnetAvailability(AvailabilityInput{
		SweptCIDRs:      []string{"192.168.65.0/24"},
		AliveIPs:        []string{"192.168.65.10", "192.168.65.20"},
		DefaultGateways: []string{"192.168.65.254"},
		LocalSubnets: []models.LocalSubnetInfo{
			{InterfaceName: "Ethernet", LocalIP: "192.168.65.229", CIDR: "192.168.65.0/24", HostCount: 254},
		},
	})
	if len(subs) != 1 {
		t.Fatalf("expected 1 subnet, got %d", len(subs))
	}
	sub := subs[0]
	if sub.UsedCount != 4 || sub.AvailableCount != 250 {
		t.Fatalf("expected 4 used / 250 free, got used=%d free=%d", sub.UsedCount, sub.AvailableCount)
	}
	for _, freeIP := range sub.AvailableIPs {
		if freeIP == "192.168.65.10" || freeIP == "192.168.65.20" || freeIP == "192.168.65.229" || freeIP == "192.168.65.254" {
			t.Fatalf("occupied IP %s leaked into AvailableIPs", freeIP)
		}
	}
}

package discovery

import (
	"encoding/binary"
	"fmt"
	"net"
	"sort"
	"strings"

	"adviceportmap/internal/models"
	"adviceportmap/internal/oui"
)

// AvailabilityInput bundles all observed IP sources from a scan so BuildSubnetAvailability
// can accurately distinguish occupied vs empty/available IPv4 addresses.
type AvailabilityInput struct {
	SweptCIDRs      []string
	ARPStore        *ARPStore
	AliveIPs        []string // Ping/ARP-reachable IPs even without L2 MAC (e.g. routed subnets)
	Switches        []models.SwitchResult
	LocalSubnets    []models.LocalSubnetInfo
	DefaultGateways []string // Configured Windows default gateways (reserved even if silent)
	RouterHost      string
	ExistingUsed    []models.UsedIPInfo // Optional previously known used IPs (preserved during live re-probe)
}

type usedCandidate struct {
	info     models.UsedIPInfo
	priority int // higher wins: switch=50, device=40, gateway=30, local=25, arp=10
}

// BuildSubnetAvailability computes per-subnet used & empty/available IPv4 address inventories.
func BuildSubnetAvailability(in AvailabilityInput) []models.SubnetAvailability {
	used := make(map[uint32]usedCandidate)
	setUsed := func(ipStr, label, mac, kind string, prio int) {
		v4, u32, ok := parseUsableIPv4(ipStr)
		if !ok {
			return
		}
		normMAC := oui.NormalizeMAC(mac)
		prev, exists := used[u32]
		if !exists || prio > prev.priority || (prio == prev.priority && prev.info.Label == "" && label != "") {
			if normMAC == "" && exists {
				normMAC = prev.info.MAC
			}
			if label == "" && exists {
				label = prev.info.Label
			}
			used[u32] = usedCandidate{
				info: models.UsedIPInfo{
					IP:    v4.String(),
					Label: strings.TrimSpace(label),
					MAC:   normMAC,
					Kind:  kind,
				},
				priority: prio,
			}
		} else if exists && prev.info.MAC == "" && normMAC != "" {
			prev.info.MAC = normMAC
			used[u32] = prev
		}
	}

	// Track subnets inferred from switches and switch-connected devices (never random unrelated local ARP noise)
	inferredSlash24 := make(map[uint32]bool)
	recordInferred := func(ipStr string) {
		if _, u32, ok := parseUsableIPv4(ipStr); ok {
			inferredSlash24[u32&0xFFFFFF00] = true
		}
	}

	// 1. Local PC network interfaces & default gateways (so this PC and gateways are never reported as free)
	for _, ls := range in.LocalSubnets {
		if ls.LocalIP != "" {
			lbl := "This PC"
			if ls.InterfaceName != "" {
				lbl = fmt.Sprintf("This PC (%s)", ls.InterfaceName)
			}
			setUsed(ls.LocalIP, lbl, "", "local", 25)
		}
	}
	for _, gw := range in.DefaultGateways {
		if strings.TrimSpace(gw) != "" {
			setUsed(gw, "Default Gateway", "", "gateway", 28)
		}
	}

	// 1b. Preserved existing used IPs (e.g. during single-subnet live re-probe)
	for _, u := range in.ExistingUsed {
		prio := 12
		switch u.Kind {
		case "switch":
			prio = 48
		case "device":
			prio = 38
		case "gateway":
			prio = 28
		case "local":
			prio = 24
		}
		setUsed(u.IP, u.Label, u.MAC, u.Kind, prio)
	}

	// 2. Optional Router / Gateway IP
	if strings.TrimSpace(in.RouterHost) != "" {
		setUsed(in.RouterHost, "Core Router / Gateway", "", "gateway", 30)
		recordInferred(in.RouterHost)
	}

	// 2b. Alive IPs detected via ICMP Echo / active probe (even without L2 MAC on routed subnets)
	for _, ipStr := range in.AliveIPs {
		setUsed(ipStr, "Active host (ICMP ping)", "", "arp", 8)
	}

	// 3. All ARPStore entries (SendARP, local ARP, router ARP, switch ARP, ONVIF/SADP, LLDP)
	if in.ARPStore != nil {
		for _, e := range in.ARPStore.AllEntries() {
			lbl := e.Hostname
			if lbl == "" && e.MAC != "" {
				info := oui.Lookup(e.MAC)
				if info.Vendor != "" && info.Vendor != "Unknown" {
					if info.Hint != "" {
						lbl = fmt.Sprintf("%s (%s)", info.Vendor, info.Hint)
					} else {
						lbl = info.Vendor
					}
				}
			}
			if lbl == "" {
				lbl = "Active host (" + e.Source + ")"
			}
			setUsed(e.IP, lbl, e.MAC, "arp", 10)
		}
	}

	// 4. Scanned switches, LLDP neighbors, and connected port devices
	for _, sw := range in.Switches {
		swName := strings.TrimSpace(sw.Name)
		if swName == "" {
			swName = sw.Host
		}
		swLabel := "Switch: " + swName
		if sw.Model != "" {
			swLabel += " (" + sw.Model + ")"
		}
		setUsed(sw.Host, swLabel, sw.BaseMAC, "switch", 50)
		recordInferred(sw.Host)

		for _, p := range sw.Ports {
			if p.LLDP != nil && p.LLDP.ManagementIP != "" {
				nLabel := p.LLDP.SystemName
				if nLabel == "" {
					nLabel = "LLDP Neighbor"
				}
				setUsed(p.LLDP.ManagementIP, nLabel, p.LLDP.ChassisID, "gateway", 32)
				recordInferred(p.LLDP.ManagementIP)
			}
			for _, d := range p.Devices {
				devLabel := buildDeviceShortLabel(d, swName, p)
				prio := 40
				if p.IsUplink {
					prio = 20 // Don't overwrite the real access switch/port label with an uplink sighting
				}
				if d.PrimaryIP != "" {
					setUsed(d.PrimaryIP, devLabel, d.MAC, "device", prio)
					recordInferred(d.PrimaryIP)
				}
				for _, ip := range d.IPs {
					setUsed(ip, devLabel, d.MAC, "device", prio)
					recordInferred(ip)
				}
			}
		}
	}

	// 5. Build deduplicated list of subnets to analyze
	type subnetSpec struct {
		netIP   uint32
		maskLen int
		cidr    string
		swept   bool
	}
	specMap := make(map[string]*subnetSpec)
	addSpec := func(netU32 uint32, ones int, swept bool) {
		if ones < 22 || ones > 30 {
			return
		}
		mask := uint32(0xFFFFFFFF) << uint32(32-ones)
		netU32 &= mask
		cidr := fmt.Sprintf("%s/%d", u32ToIP(netU32), ones)
		if existing, ok := specMap[cidr]; ok {
			if swept {
				existing.swept = true
			}
			return
		}
		specMap[cidr] = &subnetSpec{
			netIP:   netU32,
			maskLen: ones,
			cidr:    cidr,
			swept:   swept,
		}
	}

	for _, raw := range in.SweptCIDRs {
		raw = strings.TrimSpace(raw)
		if raw == "" {
			continue
		}
		if !strings.Contains(raw, "/") {
			raw += "/24"
		}
		ip, ipNet, err := net.ParseCIDR(raw)
		if err != nil {
			continue
		}
		v4 := ip.To4()
		if v4 == nil {
			continue
		}
		ones, bits := ipNet.Mask.Size()
		if bits != 32 || ones > 30 {
			continue
		}
		if ones < 22 {
			// Clamp wide CIDRs to /24 blocks around the base IP (and any inferred /24s inside it)
			base := binary.BigEndian.Uint32(v4.Mask(net.CIDRMask(24, 32)))
			addSpec(base, 24, true)
			for inf := range inferredSlash24 {
				if ipNet.Contains(u32ToNetIP(inf)) {
					addSpec(inf, 24, true)
				}
			}
			continue
		}
		netU32 := binary.BigEndian.Uint32(v4.Mask(ipNet.Mask))
		addSpec(netU32, ones, true)
	}

	// Add inferred /24s that aren't already covered by an existing subnet spec
	for inf := range inferredSlash24 {
		covered := false
		for _, sp := range specMap {
			mask := uint32(0xFFFFFFFF) << uint32(32-sp.maskLen)
			if (inf & mask) == sp.netIP {
				covered = true
				break
			}
		}
		if !covered {
			addSpec(inf, 24, false)
		}
	}

	if len(specMap) == 0 {
		return nil
	}

	// 6. Compute available & used IPs and compact free ranges for each subnet
	out := make([]models.SubnetAvailability, 0, len(specMap))
	for _, sp := range specMap {
		total := uint32(1) << uint32(32-sp.maskLen)
		if total <= 2 {
			continue
		}
		usable := int(total - 2)
		if usable > 1022 {
			usable = 1022
		}

		avail := make([]string, 0, usable)
		usedList := make([]models.UsedIPInfo, 0, 64)
		freeU32 := make([]uint32, 0, usable)

		for offset := uint32(1); offset <= uint32(usable); offset++ {
			cur := sp.netIP + offset
			if c, isUsed := used[cur]; isUsed {
				usedList = append(usedList, c.info)
			} else {
				avail = append(avail, u32ToIP(cur))
				freeU32 = append(freeU32, cur)
			}
		}

		out = append(out, models.SubnetAvailability{
			CIDR:           sp.cidr,
			Swept:          sp.swept,
			TotalUsable:    usable,
			UsedCount:      len(usedList),
			AvailableCount: len(avail),
			AvailableIPs:   avail,
			UsedIPs:        usedList,
			FreeRanges:     collapseIPRanges(freeU32),
		})
	}

	// Sort: subnets with most used IPs first (primary site subnet on top), tie-break by swept then CIDR
	sort.Slice(out, func(i, j int) bool {
		if out[i].UsedCount != out[j].UsedCount {
			return out[i].UsedCount > out[j].UsedCount
		}
		if out[i].Swept != out[j].Swept {
			return out[i].Swept
		}
		return out[i].CIDR < out[j].CIDR
	})

	return out
}

func collapseIPRanges(sorted []uint32) []models.IPRange {
	if len(sorted) == 0 {
		return nil
	}
	var ranges []models.IPRange
	start := sorted[0]
	prev := sorted[0]
	for i := 1; i < len(sorted); i++ {
		if sorted[i] == prev+1 {
			prev = sorted[i]
			continue
		}
		ranges = append(ranges, models.IPRange{
			Start: u32ToIP(start),
			End:   u32ToIP(prev),
			Count: int(prev-start) + 1,
		})
		start = sorted[i]
		prev = sorted[i]
	}
	ranges = append(ranges, models.IPRange{
		Start: u32ToIP(start),
		End:   u32ToIP(prev),
		Count: int(prev-start) + 1,
	})
	return ranges
}

func buildDeviceShortLabel(d models.ConnectedDevice, swName string, p models.PortInfo) string {
	var main string
	switch {
	case d.Model != "" && d.Vendor != "" && d.Vendor != "Unknown" && !strings.Contains(strings.ToLower(d.Model), strings.ToLower(strings.Fields(d.Vendor)[0])):
		main = d.Vendor + " " + d.Model
	case d.Model != "":
		main = d.Model
	case d.DeviceHint != "":
		main = d.DeviceHint
	case d.Hostname != "":
		main = d.Hostname
	case d.Vendor != "" && d.Vendor != "Unknown":
		main = d.Vendor
	default:
		main = "Connected Device"
	}
	if !p.IsUplink && swName != "" && p.ShortLabel != "" {
		return fmt.Sprintf("%s (%s P%s)", main, swName, p.ShortLabel)
	}
	return main
}

func parseUsableIPv4(s string) (net.IP, uint32, bool) {
	ip := net.ParseIP(strings.TrimSpace(s))
	if ip == nil {
		return nil, 0, false
	}
	v4 := ip.To4()
	if v4 == nil || v4.IsLoopback() || v4.IsMulticast() || v4.IsLinkLocalUnicast() || v4.IsUnspecified() {
		return nil, 0, false
	}
	return v4, binary.BigEndian.Uint32(v4), true
}

func u32ToIP(u uint32) string {
	return fmt.Sprintf("%d.%d.%d.%d", byte(u>>24), byte(u>>16), byte(u>>8), byte(u))
}

func u32ToNetIP(u uint32) net.IP {
	return net.IPv4(byte(u>>24), byte(u>>16), byte(u>>8), byte(u)).To4()
}

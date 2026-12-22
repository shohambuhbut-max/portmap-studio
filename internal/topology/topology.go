package topology

import (
	"fmt"
	"sort"
	"strings"

	"adviceportmap/internal/models"
	"adviceportmap/internal/oui"
)

// Graph represents the computed network topology ready for interactive rendering.
type Graph struct {
	Nodes []Node `json:"nodes"`
	Links []Link `json:"links"`
	Stats Stats  `json:"stats"`
}

type Stats struct {
	SwitchNodes   int `json:"switchNodes"`
	ExternalNodes int `json:"externalNodes"`
	DeviceNodes   int `json:"deviceNodes"`
	SwitchLinks   int `json:"switchLinks"`
	DeviceLinks   int `json:"deviceLinks"`
}

type Node struct {
	ID             string  `json:"id"`
	Kind           string  `json:"kind"` // "core", "switch", "device"
	SwitchID       string  `json:"switchId,omitempty"`
	Label          string  `json:"label"`
	SubLabel       string  `json:"subLabel,omitempty"`
	IP             string  `json:"ip,omitempty"`
	MAC            string  `json:"mac,omitempty"`
	Manufacturer   string  `json:"manufacturer,omitempty"`
	Model          string  `json:"model,omitempty"`
	DeviceType     string  `json:"deviceType,omitempty"`
	Location       string  `json:"location,omitempty"`
	TowerGroup     string  `json:"towerGroup,omitempty"`
	Tier           int     `json:"tier"` // 0=Core/Root, 1=Primary Switch, 2=Secondary Switch, 3+=Leaf/Device
	ActivePorts    int     `json:"activePorts,omitempty"`
	TotalPorts     int     `json:"totalPorts,omitempty"`
	AccessDevices  int     `json:"accessDevices,omitempty"`
	PoEWatts       float64 `json:"poeWatts,omitempty"`
	PoEBudgetWatts float64 `json:"poeBudgetWatts,omitempty"`
	ParentNodeID   string  `json:"parentNodeId,omitempty"`
	ParentPort     string  `json:"parentPort,omitempty"`
	Success        bool    `json:"success"`
}

type Link struct {
	ID         string  `json:"id"`
	Source     string  `json:"source"`
	Target     string  `json:"target"`
	Kind       string  `json:"kind"` // "uplink", "access"
	SourcePort string  `json:"sourcePort,omitempty"`
	TargetPort string  `json:"targetPort,omitempty"`
	SpeedLabel string  `json:"speedLabel,omitempty"`
	SpeedMbps  int     `json:"speedMbps,omitempty"`
	MediaType  string  `json:"mediaType,omitempty"` // "SFP", "RJ45"
	PoEWatts   float64 `json:"poeWatts,omitempty"`
	Discovered string  `json:"discovered"` // "lldp", "mac", "port"
}

// Build constructs a deduplicated switch + external core + end-device topology graph from a ScanSummary.
func Build(summary *models.ScanSummary) *Graph {
	g := &Graph{
		Nodes: []Node{},
		Links: []Link{},
	}
	if summary == nil {
		return g
	}

	// Lookup indexes for scanned switches
	byID := make(map[string]*Node)
	byIP := make(map[string]string)   // IP -> nodeID
	byMAC := make(map[string]string)  // normalized MAC -> nodeID
	byName := make(map[string]string) // lowercase name/sysName -> nodeID

	// 1. Add all scanned switches (and scanned Fortinet Firewalls / FortiSwitches) as nodes
	for _, sw := range summary.Switches {
		nid := "sw:" + sw.ID
		tower := extractTowerGroup(sw.Name, sw.Location)
		kind := "switch"
		devType := "Switch"
		tier := 1
		if sw.DeviceRole == "firewall" {
			kind = "core"
			devType = "Firewall (FortiGate)"
			tower = "FORTINET CORE"
			tier = 0
		} else if sw.DeviceRole == "fortiswitch" || sw.IsFortinet {
			devType = "FortiSwitch"
			tower = "FORTINET CORE"
		}
		n := Node{
			ID:             nid,
			Kind:           kind,
			SwitchID:       sw.ID,
			Label:          sw.Name,
			SubLabel:       sw.Host,
			IP:             sw.Host,
			MAC:            oui.NormalizeMAC(sw.BaseMAC),
			Manufacturer:   sw.Manufacturer,
			Model:          sw.Model,
			DeviceType:     devType,
			Location:       sw.Location,
			TowerGroup:     tower,
			Tier:           tier,
			ActivePorts:    sw.ActivePorts,
			TotalPorts:     sw.TotalPorts,
			AccessDevices:  sw.AccessMACs,
			PoEWatts:       sw.TotalPoEWatts,
			PoEBudgetWatts: sw.PoEBudgetWatts,
			Success:        sw.Success,
		}
		g.Nodes = append(g.Nodes, n)
		byID[nid] = &g.Nodes[len(g.Nodes)-1]
		if sw.Host != "" {
			byIP[sw.Host] = nid
		}
		if n.MAC != "" {
			byMAC[n.MAC] = nid
		}
		if sw.Name != "" {
			byName[strings.ToLower(sw.Name)] = nid
		}
		if sw.SysName != "" {
			byName[strings.ToLower(sw.SysName)] = nid
		}
		g.Stats.SwitchNodes++
	}

	// Track deduplicated switch-to-switch / switch-to-core links
	type linkKey struct {
		a, b string
	}
	edgeMap := make(map[linkKey]int)
	addOrMergeSwitchLink := func(srcID, dstID, srcPort, dstPort, speedLabel string, speedMbps int, media, discovered string) {
		if srcID == "" || dstID == "" || srcID == dstID {
			return
		}
		a, b := srcID, dstID
		swapped := false
		if a > b {
			a, b = b, a
			swapped = true
		}
		key := linkKey{a, b}
		if idx, exists := edgeMap[key]; exists {
			existing := &g.Links[idx]
			// Enrich missing port labels on the reverse direction
			if swapped {
				if existing.TargetPort == "" {
					existing.TargetPort = srcPort
				}
				if existing.SourcePort == "" {
					existing.SourcePort = dstPort
				}
			} else {
				if existing.SourcePort == "" {
					existing.SourcePort = srcPort
				}
				if existing.TargetPort == "" {
					existing.TargetPort = dstPort
				}
			}
			if speedMbps > existing.SpeedMbps {
				existing.SpeedMbps = speedMbps
				existing.SpeedLabel = speedLabel
			}
			if media == "SFP" {
				existing.MediaType = "SFP"
			}
			return
		}
		sp, tp := srcPort, dstPort
		if swapped {
			sp, tp = dstPort, srcPort
		}
		l := Link{
			ID:         fmt.Sprintf("lnk:%d", len(g.Links)+1),
			Source:     a,
			Target:     b,
			Kind:       "uplink",
			SourcePort: sp,
			TargetPort: tp,
			SpeedLabel: speedLabel,
			SpeedMbps:  speedMbps,
			MediaType:  media,
			Discovered: discovered,
		}
		edgeMap[key] = len(g.Links)
		g.Links = append(g.Links, l)
		g.Stats.SwitchLinks++
	}

	// Helper to find or create an external Core/Router/Switch node discovered via LLDP
	ensureExternalNode := func(lldp *models.LLDPNeighbor) string {
		if lldp == nil {
			return ""
		}
		if lldp.ManagementIP != "" {
			if id, ok := byIP[lldp.ManagementIP]; ok {
				return id
			}
		}
		if cmac := oui.NormalizeMAC(lldp.ChassisID); cmac != "" {
			if id, ok := byMAC[cmac]; ok {
				return id
			}
		}
		if lldp.SystemName != "" {
			if id, ok := byName[strings.ToLower(lldp.SystemName)]; ok {
				return id
			}
		}

		// Only promote to external infrastructure node if it looks like a switch/router/firewall/uplink
		label := strings.TrimSpace(lldp.SystemName)
		if label == "" {
			label = lldp.ManagementIP
		}
		if label == "" {
			label = oui.NormalizeMAC(lldp.ChassisID)
		}
		if label == "" {
			return ""
		}
		cmac := oui.NormalizeMAC(lldp.ChassisID)
		vInfo := oui.Lookup(cmac)
		mfg := vInfo.Vendor
		if mfg == "Unknown" {
			mfg = ""
		}
		model := strings.TrimSpace(strings.Split(lldp.SystemDesc, ",")[0])
		if len(model) > 42 {
			model = model[:42]
		}
		nid := "ext:" + strings.ToLower(strings.ReplaceAll(label, " ", "_"))
		if lldp.ManagementIP != "" {
			nid = "ext:" + lldp.ManagementIP
		}
		if _, exists := byID[nid]; exists {
			return nid
		}
		devType := "Core / Upstream Switch"
		towerGrp := "CORE"
		extHay := strings.ToLower(label + " " + model + " " + mfg)
		if strings.Contains(extHay, "fortiswitch") {
			devType = "FortiSwitch"
			towerGrp = "FORTINET CORE"
			if mfg == "" {
				mfg = "Fortinet"
			}
		} else if strings.Contains(extHay, "fortigate") || strings.Contains(extHay, "fortinet") || strings.Contains(extHay, "fortiwifi") {
			devType = "Firewall (FortiGate)"
			towerGrp = "FORTINET CORE"
			if mfg == "" {
				mfg = "Fortinet"
			}
		}
		n := Node{
			ID:           nid,
			Kind:         "core",
			Label:        label,
			SubLabel:     lldp.ManagementIP,
			IP:           lldp.ManagementIP,
			MAC:          cmac,
			Manufacturer: mfg,
			Model:        model,
			DeviceType:   devType,
			TowerGroup:   towerGrp,
			Tier:         0,
			Success:      true,
		}
		g.Nodes = append(g.Nodes, n)
		byID[nid] = &g.Nodes[len(g.Nodes)-1]
		if lldp.ManagementIP != "" {
			byIP[lldp.ManagementIP] = nid
		}
		if cmac != "" {
			byMAC[cmac] = nid
		}
		if lldp.SystemName != "" {
			byName[strings.ToLower(lldp.SystemName)] = nid
		}
		g.Stats.ExternalNodes++
		return nid
	}

	// 2. Discover switch-to-switch & switch-to-core links from LLDP & uplink MACs, plus end-device nodes
	for _, sw := range summary.Switches {
		if !sw.Success {
			continue
		}
		srcID := "sw:" + sw.ID
		for _, p := range sw.Ports {
			pLabel := shortPort(p)

			if p.IsUplink {
				linked := false
				if p.LLDP != nil {
					dstID := ""
					if p.LLDP.ManagementIP != "" {
						dstID = byIP[p.LLDP.ManagementIP]
					}
					if dstID == "" && p.LLDP.ChassisID != "" {
						dstID = byMAC[oui.NormalizeMAC(p.LLDP.ChassisID)]
					}
					if dstID == "" && p.LLDP.SystemName != "" {
						dstID = byName[strings.ToLower(p.LLDP.SystemName)]
					}
					if dstID == "" {
						dstID = ensureExternalNode(p.LLDP)
					}
					if dstID != "" && dstID != srcID {
						addOrMergeSwitchLink(srcID, dstID, pLabel, p.LLDP.RemotePort, p.SpeedLabel, p.SpeedMbps, p.MediaType, "lldp")
						linked = true
					}
				}
				// Fallback: if no LLDP neighbor, look for a direct single scanned switch MAC on this uplink
				if !linked && len(p.Devices) <= 15 {
					for _, d := range p.Devices {
						if dstID, ok := byMAC[oui.NormalizeMAC(d.MAC)]; ok && dstID != srcID {
							addOrMergeSwitchLink(srcID, dstID, pLabel, "", p.SpeedLabel, p.SpeedMbps, p.MediaType, "mac")
							break
						}
					}
				}
				continue
			}

			// Non-uplink access port -> create end-device leaf nodes
			for _, d := range p.Devices {
				devID := fmt.Sprintf("dev:%s:%s:%s", sw.ID, pLabel, d.MAC)
				label := d.DeviceHint
				if label == "" {
					label = d.Hostname
				}
				if label == "" {
					label = d.Vendor
				}
				if label == "" || label == "Unknown" {
					label = "Device"
				}
				sub := d.PrimaryIP
				if sub == "" {
					sub = d.MAC
				}
				g.Nodes = append(g.Nodes, Node{
					ID:           devID,
					Kind:         "device",
					SwitchID:     sw.ID,
					Label:        label,
					SubLabel:     sub,
					IP:           d.PrimaryIP,
					MAC:          d.MAC,
					Manufacturer: d.Vendor,
					Model:        d.Model,
					DeviceType:   d.DeviceHint,
					TowerGroup:   extractTowerGroup(sw.Name, sw.Location),
					Tier:         99,
					PoEWatts:     p.PoEWatts,
					ParentNodeID: srcID,
					ParentPort:   pLabel,
					Success:      true,
				})
				g.Stats.DeviceNodes++

				g.Links = append(g.Links, Link{
					ID:         fmt.Sprintf("lnk:%d", len(g.Links)+1),
					Source:     srcID,
					Target:     devID,
					Kind:       "access",
					SourcePort: pLabel,
					SpeedLabel: p.SpeedLabel,
					SpeedMbps:  p.SpeedMbps,
					MediaType:  p.MediaType,
					PoEWatts:   p.PoEWatts,
					Discovered: "port",
				})
				g.Stats.DeviceLinks++
			}
		}
	}

	// 3. Compute clean hierarchy tiers via BFS from core/root nodes!
	assignHierarchyTiers(g)

	return g
}

func assignHierarchyTiers(g *Graph) {
	adj := make(map[string][]string)
	infraIdx := make(map[string]int)
	for i := range g.Nodes {
		if g.Nodes[i].Kind != "device" {
			infraIdx[g.Nodes[i].ID] = i
		}
	}
	for _, l := range g.Links {
		if l.Kind != "uplink" {
			continue
		}
		adj[l.Source] = append(adj[l.Source], l.Target)
		adj[l.Target] = append(adj[l.Target], l.Source)
	}

	// Pick roots: all "core" external nodes first; if none, pick highest-degree switch(es)
	var queue []string
	visited := make(map[string]bool)
	for i := range g.Nodes {
		if g.Nodes[i].Kind == "core" {
			g.Nodes[i].Tier = 0
			queue = append(queue, g.Nodes[i].ID)
			visited[g.Nodes[i].ID] = true
		}
	}

	if len(queue) == 0 && len(infraIdx) > 0 {
		bestID := ""
		bestDeg := -1
		for id := range infraIdx {
			deg := len(adj[id])
			if deg > bestDeg || (deg == bestDeg && id < bestID) {
				bestDeg = deg
				bestID = id
			}
		}
		if bestID != "" {
			g.Nodes[infraIdx[bestID]].Tier = 0
			g.Nodes[infraIdx[bestID]].Kind = "core"
			queue = append(queue, bestID)
			visited[bestID] = true
		}
	}

	// BFS across connected components
	for len(queue) > 0 {
		cur := queue[0]
		queue = queue[1:]
		curTier := g.Nodes[infraIdx[cur]].Tier
		neighbors := append([]string(nil), adj[cur]...)
		sort.Strings(neighbors)
		for _, nxt := range neighbors {
			if visited[nxt] {
				continue
			}
			idx, ok := infraIdx[nxt]
			if !ok {
				continue
			}
			visited[nxt] = true
			g.Nodes[idx].Tier = curTier + 1
			queue = append(queue, nxt)
		}
	}

	// Any disconnected switch stays cleanly in Tier 1
	for id, idx := range infraIdx {
		if !visited[id] {
			g.Nodes[idx].Tier = 1
		}
	}
}

func shortPort(p models.PortInfo) string {
	if p.PortNumber > 0 {
		if p.MediaType == "SFP" {
			return fmt.Sprintf("P%d (SFP)", p.PortNumber)
		}
		return fmt.Sprintf("P%d", p.PortNumber)
	}
	return p.Name
}

func extractTowerGroup(name, location string) string {
	l := strings.ToLower(location)
	if idx := strings.Index(l, "tower"); idx != -1 {
		rest := strings.TrimSpace(location[idx:])
		fields := strings.Fields(rest)
		if len(fields) >= 2 {
			return "Tower " + strings.ToUpper(strings.Trim(fields[1], "-.,"))
		}
	}
	// Pattern like "switch-a.1" -> "Tower A"
	nl := strings.ToLower(strings.TrimSpace(name))
	if strings.HasPrefix(nl, "switch-") && len(nl) >= 8 {
		letter := strings.ToUpper(nl[7:8])
		if letter >= "A" && letter <= "Z" {
			return "Tower " + letter
		}
	}
	if strings.TrimSpace(location) != "" {
		return strings.TrimSpace(location)
	}
	return "Switches"
}

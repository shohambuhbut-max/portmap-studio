package collector

import (
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"adviceportmap/internal/models"
	"adviceportmap/internal/oui"
)

// RawMACEntry represents a MAC learned on a port before IP enrichment.
type RawMACEntry struct {
	MAC       string
	VLAN      string
	PortName  string
	PortNum   int
	LearnType string
}

var (
	macAnyRe = regexp.MustCompile(`(?i)\b(?:[0-9a-f]{2}[:-]){5}[0-9a-f]{2}\b|\b(?:[0-9a-f]{4}\.){2}[0-9a-f]{4}\b`)
	ipv4Re   = regexp.MustCompile(`\b(?:\d{1,3}\.){3}\d{1,3}\b`)
	portTokRe = regexp.MustCompile(`(?i)^((?:gigabitethernet|fastethernet|tengigabitethernet|ethernet|gi|ge|fa|fe|te|xg|eth|port|sfp|po|lag|tr|ch)[\s]?\d+(?:/\d+){0,2}|\d+/\d+(?:/\d+)?|p\d+)$`)
	trailingNumRe = regexp.MustCompile(`(\d+)\s*$`)
)

// ExtractPortNumber derives a canonical integer port number from a switch interface name.
// Examples: "Gi1/0/14" -> 14, "GigabitEthernet 1/24" -> 24, "Ethernet1/0/3" -> 3, "Port 8" -> 8, "SFP 25" -> 25.
func ExtractPortNumber(name string) int {
	clean := strings.TrimSpace(name)
	if clean == "" {
		return 0
	}
	// Handle formats like "1/0/24", "Gi1/24", "Port 5", "ge-0/0/12"
	if idx := strings.LastIndex(clean, "/"); idx != -1 {
		tail := strings.TrimSpace(clean[idx+1:])
		if n, err := strconv.Atoi(digitsPrefix(tail)); err == nil && n > 0 {
			return n
		}
	}
	if m := trailingNumRe.FindStringSubmatch(clean); len(m) == 2 {
		if n, err := strconv.Atoi(m[1]); err == nil {
			return n
		}
	}
	return 0
}

func digitsPrefix(s string) string {
	var b strings.Builder
	for _, r := range s {
		if r >= '0' && r <= '9' {
			b.WriteRune(r)
		} else {
			break
		}
	}
	return b.String()
}

// NormalizePortKey produces a canonical key for joining port data across CLI/SNMP tables.
func NormalizePortKey(name string) string {
	s := strings.ToLower(strings.TrimSpace(name))
	if s == "" {
		return ""
	}
	// Normalize common prefixes
	replacements := []struct{ old, new string }{
		{"tengigabitethernet", "te"},
		{"gigabitethernet", "gi"},
		{"fastethernet", "fa"},
		{"ethernet", "eth"},
		{"port ", "p"},
		{"port", "p"},
	}
	for _, r := range replacements {
		if strings.HasPrefix(s, r.old) {
			s = r.new + strings.TrimSpace(strings.TrimPrefix(s, r.old))
			break
		}
	}
	s = strings.ReplaceAll(s, " ", "")
	return s
}

// IsLikelySFP detects if a port name/description indicates an SFP / fiber / 10G uplink slot.
func IsLikelySFP(name, desc string, speedMbps int) bool {
	combo := strings.ToLower(name + " " + desc)
	if strings.Contains(combo, "sfp") || strings.Contains(combo, "fiber") ||
		strings.Contains(combo, "gbic") || strings.Contains(combo, "10g") ||
		strings.HasPrefix(strings.ToLower(strings.TrimSpace(name)), "te") ||
		strings.HasPrefix(strings.ToLower(strings.TrimSpace(name)), "xg") ||
		strings.HasPrefix(strings.ToLower(strings.TrimSpace(name)), "xge") {
		return true
	}
	return speedMbps >= 10000
}

// FormatSpeed converts Mbps into a crisp badge label.
func FormatSpeed(mbps int, operStatus string) string {
	if strings.EqualFold(operStatus, "Down") {
		return "Down"
	}
	switch {
	case mbps >= 100000:
		return fmt.Sprintf("%dG", mbps/1000)
	case mbps >= 10000:
		return "10G"
	case mbps >= 5000:
		return "5G"
	case mbps >= 2500:
		return "2.5G"
	case mbps >= 1000:
		return "1G"
	case mbps >= 100:
		return "100M"
	case mbps >= 10:
		return "10M"
	default:
		if strings.EqualFold(operStatus, "Up") {
			return "Up"
		}
		return "—"
	}
}

// ParseMACTable parses CLI MAC address table output across Advice, Cisco, Planet, Edgecore, Realtek, Vitesse, and H3C dialects.
func ParseMACTable(output string) []RawMACEntry {
	var results []RawMACEntry
	seen := make(map[string]bool)

	lines := strings.Split(output, "\n")
	for _, rawLine := range lines {
		line := strings.TrimSpace(rawLine)
		if line == "" {
			continue
		}
		lower := strings.ToLower(line)
		// Skip header/separator/CPU lines
		if strings.HasPrefix(line, "---") || strings.HasPrefix(line, "===") ||
			strings.Contains(lower, "mac address") || strings.Contains(lower, "total mac") ||
			strings.Contains(lower, " cpu") || strings.HasSuffix(lower, "cpu") ||
			strings.Contains(lower, "drop") || strings.Contains(lower, "self") ||
			strings.Contains(lower, "router") {
			continue
		}

		macMatch := macAnyRe.FindString(line)
		if macMatch == "" {
			continue
		}
		mac := oui.NormalizeMAC(macMatch)
		if mac == "" || mac == "FF:FF:FF:FF:FF:FF" || mac == "00:00:00:00:00:00" || strings.HasPrefix(mac, "01:00:5E") {
			continue
		}

		// Remove the MAC so we can inspect remaining tokens cleanly
		rest := strings.Replace(line, macMatch, " ", 1)
		fields := strings.Fields(rest)

		var (
			vlan      string
			portName  string
			learnType = "Dynamic"
		)

		// Merge multi-token port names like "Gi 1/5", "Eth 1/0/4", "Port 12"
		merged := mergePortTokens(fields)

		for _, tok := range merged {
			tl := strings.ToLower(tok)
			switch {
			case tl == "dynamic" || tl == "learned" || tl == "auto" || tl == "dyn":
				learnType = "Dynamic"
			case tl == "static" || tl == "permanent" || tl == "mgmt" || tl == "sec":
				learnType = "Static"
			case tl == "all" || tl == "forward" || tl == "forwarding" || tl == "unicast" || tl == "active":
				continue
			case portTokRe.MatchString(tok):
				if portName == "" {
					portName = tok
				}
			default:
				// Could be a pure numeric VLAN ID or pure numeric port number
				if n, err := strconv.Atoi(tok); err == nil {
					if vlan == "" && n >= 1 && n <= 4094 {
						vlan = tok
					} else if portName == "" && n >= 1 && n <= 128 {
						portName = "Port " + tok
					}
				}
			}
		}

		// If line had a port like "1/0/5" or "5" and vlan wasn't found, handle edge case
		if portName == "" {
			// Check last token as fallback if it looks like an interface name
			if len(merged) > 0 {
				last := merged[len(merged)-1]
				if n, err := strconv.Atoi(last); err == nil && n >= 1 && n <= 128 {
					portName = "Port " + last
				} else if strings.ContainsAny(last, "/:") || regexp.MustCompile(`(?i)[a-z]+\d+`).MatchString(last) {
					portName = last
				}
			}
		}

		if portName == "" {
			continue
		}
		if strings.EqualFold(portName, "cpu") || strings.EqualFold(portName, "self") {
			continue
		}
		if vlan == "" {
			vlan = "1"
		}

		key := mac + "|" + NormalizePortKey(portName) + "|" + vlan
		if seen[key] {
			continue
		}
		seen[key] = true

		results = append(results, RawMACEntry{
			MAC:       mac,
			VLAN:      vlan,
			PortName:  portName,
			PortNum:   ExtractPortNumber(portName),
			LearnType: learnType,
		})
	}
	return results
}

func mergePortTokens(fields []string) []string {
	var out []string
	for i := 0; i < len(fields); i++ {
		f := fields[i]
		fl := strings.ToLower(f)
		if (fl == "gi" || fl == "ge" || fl == "fa" || fl == "fe" || fl == "te" || fl == "eth" || fl == "ethernet" || fl == "port" || fl == "sfp" || fl == "gigabitethernet") && i+1 < len(fields) {
			next := fields[i+1]
			if len(next) > 0 && (next[0] >= '0' && next[0] <= '9') {
				out = append(out, f+" "+next)
				i++
				continue
			}
		}
		out = append(out, f)
	}
	return out
}

// ParseInterfaceStatus parses `show interface status` / `show interfaces brief` / `show port status` CLI output.
func ParseInterfaceStatus(output string) []models.PortInfo {
	var ports []models.PortInfo
	seen := make(map[string]bool)

	for _, rawLine := range strings.Split(output, "\n") {
		line := strings.TrimSpace(rawLine)
		if line == "" || strings.HasPrefix(line, "-") || strings.HasPrefix(line, "=") {
			continue
		}
		lower := strings.ToLower(line)
		if strings.HasPrefix(lower, "port ") && (strings.Contains(lower, "status") || strings.Contains(lower, "name")) {
			continue
		}
		if strings.HasPrefix(lower, "interface") && (strings.Contains(lower, "status") || strings.Contains(lower, "link")) {
			continue
		}

		fields := mergePortTokens(strings.Fields(line))
		if len(fields) < 2 {
			continue
		}
		portName := fields[0]
		if !portTokRe.MatchString(portName) {
			continue
		}
		// Skip VLAN SVIs / Loopbacks / LAGs if they don't look like physical ports
		pl := strings.ToLower(portName)
		if strings.HasPrefix(pl, "vl") || strings.HasPrefix(pl, "lo") || strings.HasPrefix(pl, "po") || strings.HasPrefix(pl, "lag") {
			continue
		}

		key := NormalizePortKey(portName)
		if seen[key] {
			continue
		}
		seen[key] = true

		pNum := ExtractPortNumber(portName)
		oper := "Down"
		admin := "Up"
		speed := 0
		vlan := "1"
		var descParts []string

		for _, tok := range fields[1:] {
			tl := strings.ToLower(tok)
			if strings.Contains(tl, "base") || strings.Contains(tl, "sfp-") {
				continue
			}
			switch {
			case tl == "connected" || tl == "up" || tl == "linkup" || tl == "active":
				oper = "Up"
			case tl == "notconnect" || tl == "down" || tl == "linkdown" || tl == "inactive":
				oper = "Down"
			case tl == "disabled" || tl == "err-disabled" || tl == "admin-down":
				oper = "Down"
				admin = "Down"
			case tl == "10g" || tl == "a-10g" || tl == "10000" || tl == "10000m" || tl == "10gfdx":
				speed = 10000
			case tl == "2.5g" || tl == "a-2.5g" || tl == "2500" || tl == "2500m":
				speed = 2500
			case tl == "1000" || tl == "1000m" || tl == "1g" || tl == "a-1000" || tl == "1gfdx":
				speed = 1000
			case tl == "100m" || tl == "100" || tl == "a-100" || tl == "100fdx" || tl == "100hdx":
				if speed == 0 {
					speed = 100
				}
			case tl == "10m" || tl == "a-10" || tl == "10fdx" || tl == "10hdx":
				if speed == 0 {
					speed = 10
				}
			case tl == "trunk" || tl == "routed" || tl == "full" || tl == "half" || tl == "auto" || tl == "a-full" || tl == "a-half" || tl == "enabled" || tl == "on" || tl == "off" || tl == "copper" || tl == "fiber":
				if tl == "trunk" {
					vlan = "Trunk"
				}
			default:
				if n, err := strconv.Atoi(tok); err == nil && n >= 1 && n <= 4094 && vlan == "1" {
					vlan = tok
				} else if !strings.Contains(tl, "tx") && !strings.Contains(tl, "sfp") {
					if len(descParts) < 4 {
						descParts = append(descParts, tok)
					}
				}
			}
		}

		media := "RJ45"
		if IsLikelySFP(portName, line, speed) {
			media = "SFP"
		}

		shortLabel := strconv.Itoa(pNum)
		if pNum == 0 {
			shortLabel = portName
		} else if media == "SFP" {
			shortLabel = fmt.Sprintf("%dF", pNum)
		}

		ports = append(ports, models.PortInfo{
			PortNumber:  pNum,
			Name:        portName,
			ShortLabel:  shortLabel,
			Description: strings.Join(descParts, " "),
			AdminStatus: admin,
			OperStatus:  oper,
			SpeedMbps:   speed,
			SpeedLabel:  FormatSpeed(speed, oper),
			MediaType:   media,
			VLAN:        vlan,
			Devices:     []models.ConnectedDevice{},
		})
	}

	sort.Slice(ports, func(i, j int) bool {
		if ports[i].PortNumber != ports[j].PortNumber {
			return ports[i].PortNumber < ports[j].PortNumber
		}
		return ports[i].Name < ports[j].Name
	})
	return ports
}

// ParseARPTable parses CLI ARP table output from routers or L3 switches (Cisco, Advice, MikroTik, Fortinet, Edgecore, H3C).
func ParseARPTable(output, source string) []models.ARPEntry {
	var entries []models.ARPEntry
	seen := make(map[string]bool)

	for _, line := range strings.Split(output, "\n") {
		ipMatch := ipv4Re.FindString(line)
		macMatch := macAnyRe.FindString(line)
		if ipMatch == "" || macMatch == "" {
			continue
		}
		mac := oui.NormalizeMAC(macMatch)
		if mac == "" || mac == "FF:FF:FF:FF:FF:FF" || mac == "00:00:00:00:00:00" {
			continue
		}
		key := ipMatch + "|" + mac
		if seen[key] {
			continue
		}
		seen[key] = true
		entries = append(entries, models.ARPEntry{
			IP:     ipMatch,
			MAC:    mac,
			Source: source,
		})
	}
	return entries
}

// ParseLLDPNeighbors parses common `show lldp neighbors` / `show lldp neighbors detail` output.
func ParseLLDPNeighbors(output string) []models.LLDPNeighbor {
	var list []models.LLDPNeighbor
	var cur *models.LLDPNeighbor

	flush := func() {
		if cur != nil && cur.PortName != "" && (cur.SystemName != "" || cur.ChassisID != "" || cur.ManagementIP != "") {
			list = append(list, *cur)
		}
		cur = nil
	}

	for _, rawLine := range strings.Split(output, "\n") {
		line := strings.TrimSpace(rawLine)
		if line == "" {
			continue
		}
		lower := strings.ToLower(line)
		if strings.HasPrefix(lower, "local intf") || strings.HasPrefix(lower, "local port") || strings.HasPrefix(lower, "interface:") {
			flush()
			val := afterColon(line)
			if val != "" {
				cur = &models.LLDPNeighbor{
					PortName:  val,
					PortIndex: ExtractPortNumber(val),
				}
			}
			continue
		}
		if cur != nil {
			switch {
			case strings.HasPrefix(lower, "system name"):
				cur.SystemName = afterColon(line)
			case strings.HasPrefix(lower, "system description"):
				cur.SystemDesc = afterColon(line)
			case strings.HasPrefix(lower, "port id"):
				cur.RemotePort = afterColon(line)
			case strings.HasPrefix(lower, "chassis id"):
				cur.ChassisID = afterColon(line)
			case strings.Contains(lower, "management address") || strings.HasPrefix(lower, "ip:"):
				if ip := ipv4Re.FindString(line); ip != "" {
					cur.ManagementIP = ip
				}
			}
		}
	}
	flush()
	return list
}

func afterColon(line string) string {
	idx := strings.Index(line, ":")
	if idx == -1 {
		return ""
	}
	return strings.TrimSpace(line[idx+1:])
}

// ParsePoEStatus extracts per-port PoE wattage from CLI output (`show power inline` / `show poe status`).
func ParsePoEStatus(output string) map[string]float64 {
	res := make(map[string]float64)
	wattRe := regexp.MustCompile(`(\d+(?:\.\d+)?)\s*(?:w|W)\b`)

	for _, rawLine := range strings.Split(output, "\n") {
		line := strings.TrimSpace(rawLine)
		if line == "" {
			continue
		}
		fields := mergePortTokens(strings.Fields(line))
		if len(fields) < 2 || !portTokRe.MatchString(fields[0]) {
			continue
		}
		key := NormalizePortKey(fields[0])
		if m := wattRe.FindStringSubmatch(line); len(m) == 2 {
			if w, err := strconv.ParseFloat(m[1], 64); err == nil && w > 0 {
				res[key] = w
				continue
			}
		}
		// Fallback: look for decimal wattage column when "on" / "delivering" appears
		lower := strings.ToLower(line)
		if strings.Contains(lower, "on") || strings.Contains(lower, "deliver") || strings.Contains(lower, "powering") {
			for _, f := range fields[1:] {
				if strings.Contains(f, ".") {
					if w, err := strconv.ParseFloat(f, 64); err == nil && w > 0 && w <= 95 {
						res[key] = w
						break
					}
				}
			}
		}
	}
	return res
}

package collector

import (
	"fmt"
	"net"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/gosnmp/gosnmp"

	"adviceportmap/internal/fingerprint"
	"adviceportmap/internal/models"
	"adviceportmap/internal/oui"
)

// Fortinet Enterprise SNMP OIDs (FORTINET-CORE-MIB, FORTINET-FORTIGATE-MIB, FORTINET-FORTISWITCH-MIB).
const (
	oidFortinetBase    = ".1.3.6.1.4.1.12356."
	oidFortiGateBase   = ".1.3.6.1.4.1.12356.101."
	oidFortiSwitchBase = ".1.3.6.1.4.1.12356.106."
	oidFnSysSerial     = ".1.3.6.1.4.1.12356.100.1.1.1.0"
	oidFgSysVersion    = ".1.3.6.1.4.1.12356.101.4.1.1.0"
	oidFsSysSerial     = ".1.3.6.1.4.1.12356.106.1.1.1.0"
	oidFsSysVersion    = ".1.3.6.1.4.1.12356.106.4.1.1.0"
	oidFgSwDevPlatform = ".1.3.6.1.4.1.12356.101.24.1.1.1.1"
	oidFgSwDevSerial   = ".1.3.6.1.4.1.12356.101.24.1.1.1.3"
	oidFgSwDevName     = ".1.3.6.1.4.1.12356.101.24.1.1.1.4"
	oidFgSwDevVersion  = ".1.3.6.1.4.1.12356.101.24.1.1.1.5"
	oidFgSwDevStatus   = ".1.3.6.1.4.1.12356.101.24.1.1.1.7"
	oidFgSwDevIP       = ".1.3.6.1.4.1.12356.101.24.1.1.1.9"
	oidIfPhysAddress   = ".1.3.6.1.2.1.2.2.1.6"
)

// IsFortinetMAC reports whether the MAC address belongs to an IEEE Fortinet, Inc. OUI block.
func IsFortinetMAC(mac string) bool {
	return oui.Lookup(mac).Vendor == "Fortinet"
}

// isFortinetSysObjID reports whether an SNMP sysObjectID belongs to Fortinet (.1.3.6.1.4.1.12356.*).
func isFortinetSysObjID(sysObjID string) bool {
	return strings.HasPrefix(strings.TrimSpace(sysObjID), oidFortinetBase) ||
		strings.HasPrefix(strings.TrimSpace(sysObjID), "1.3.6.1.4.1.12356.")
}

// classifyFortinetSNMP determines exact role ("firewall" or "fortiswitch") and model for a Fortinet device.
func classifyFortinetSNMP(sysObjID, sysDescr, serial, sysName string) (role, model string) {
	if r, m := fingerprint.ParseFortinetModel(serial); m != "" {
		role, model = r, m
	}
	if model == "" {
		if r, m := fingerprint.ParseFortinetModel(sysDescr); m != "" {
			role, model = r, m
		}
	}
	if model == "" {
		if r, m := fingerprint.ParseFortinetModel(sysName); m != "" {
			role, model = r, m
		}
	}
	if role == "" {
		so := strings.TrimSpace(sysObjID)
		switch {
		case strings.HasPrefix(so, oidFortiSwitchBase) || strings.HasPrefix(so, "1.3.6.1.4.1.12356.106."):
			role = "fortiswitch"
		case strings.HasPrefix(so, oidFortiGateBase) || strings.HasPrefix(so, "1.3.6.1.4.1.12356.101."):
			role = "firewall"
		default:
			hay := strings.ToLower(sysDescr + " " + sysName + " " + serial)
			if strings.Contains(hay, "fortiswitch") || strings.HasPrefix(strings.ToUpper(strings.TrimSpace(serial)), "S") && len(strings.TrimSpace(serial)) >= 12 {
				role = "fortiswitch"
			} else {
				role = "firewall"
			}
		}
	}
	if model == "" {
		if role == "fortiswitch" {
			model = "FortiSwitch"
		} else {
			model = "FortiGate"
		}
	}
	return role, model
}

// collectFortinetSNMPInfo enriches RawSwitchData with Fortinet enterprise serial, firmware, model,
// role, and any FortiLink-managed FortiSwitches exposed by a FortiGate firewall.
func collectFortinetSNMPInfo(client *gosnmp.GoSNMP, sysObjID string, data *RawSwitchData) {
	if !isFortinetSysObjID(sysObjID) && !strings.Contains(strings.ToLower(data.SysDescr), "forti") {
		return
	}
	data.IsFortinet = true

	oids := []string{oidFnSysSerial, oidFgSysVersion, oidFsSysSerial, oidFsSysVersion}
	if res, err := client.Get(oids); err == nil {
		for _, pdu := range res.Variables {
			val := pduString(pdu)
			if val == "" {
				continue
			}
			switch pdu.Name {
			case oidFnSysSerial, oidFsSysSerial:
				if data.SerialNumber == "" {
					data.SerialNumber = val
				}
			case oidFgSysVersion:
				data.Firmware = cleanFortiVersion(val)
				if data.DeviceRole == "" {
					data.DeviceRole = "firewall"
				}
			case oidFsSysVersion:
				if data.Firmware == "" {
					data.Firmware = cleanFortiVersion(val)
				}
				data.DeviceRole = "fortiswitch"
			}
		}
	}

	role, model := classifyFortinetSNMP(sysObjID, data.SysDescr, data.SerialNumber, data.SysName)
	data.DeviceRole = role
	data.Model = model

	// If FortiGate firewall, walk FortiLink managed FortiSwitch table (fgSwDeviceTable)
	if role == "firewall" {
		data.ManagedFortiSwitches = walkFortiGateManagedSwitches(client, defaultStr(data.SysName, model))
	}
}

func cleanFortiVersion(v string) string {
	v = strings.TrimSpace(v)
	// e.g. "v7.2.8,build1639,240415 (GA.M)" -> "v7.2.8 (build1639)"
	parts := strings.Split(v, ",")
	if len(parts) >= 2 {
		ver := strings.TrimSpace(parts[0])
		bld := strings.TrimSpace(parts[1])
		if ver != "" && bld != "" {
			return ver + " (" + bld + ")"
		}
		return ver
	}
	return v
}

// walkFortiGateManagedSwitches queries FORTINET-FORTIGATE-MIB::fgSwDeviceTable to automatically
// discover every FortiSwitch managed over FortiLink by a FortiGate firewall.
func walkFortiGateManagedSwitches(client *gosnmp.GoSNMP, fgName string) []models.FortiDevice {
	walkBySuffix := func(baseOID string) map[string]string {
		out := make(map[string]string)
		_ = walkSafe(client, baseOID, func(pdu gosnmp.SnmpPDU) error {
			sfx := strings.TrimPrefix(pdu.Name, baseOID+".")
			if sfx != "" && sfx != pdu.Name {
				if val := pduString(pdu); val != "" {
					out[sfx] = val
				}
			}
			return nil
		})
		return out
	}

	serials := walkBySuffix(oidFgSwDevSerial)
	if len(serials) == 0 {
		return nil
	}
	platforms := walkBySuffix(oidFgSwDevPlatform)
	names := walkBySuffix(oidFgSwDevName)
	versions := walkBySuffix(oidFgSwDevVersion)
	statuses := walkBySuffix(oidFgSwDevStatus)
	ips := walkBySuffix(oidFgSwDevIP)

	var keys []string
	for k := range serials {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	var out []models.FortiDevice
	for _, k := range keys {
		sn := strings.TrimSpace(serials[k])
		if sn == "" {
			continue
		}
		name := strings.TrimSpace(names[k])
		if name == "" {
			name = sn
		}
		plat := strings.TrimSpace(platforms[k])
		_, model := fingerprint.ParseFortinetModel(plat + " " + sn)
		if model == "" {
			model = defaultStr(plat, "FortiSwitch")
		}
		status := "Online (FortiLink)"
		stRaw := strings.ToLower(strings.TrimSpace(statuses[k]))
		if stRaw == "0" || strings.Contains(stRaw, "down") || strings.Contains(stRaw, "off") {
			status = "Offline (FortiLink)"
		}
		fw := cleanFortiVersion(versions[k])
		out = append(out, models.FortiDevice{
			ID:           "fortilink-" + strings.ToLower(sn),
			Name:         name,
			Role:         "FortiSwitch",
			RoleKey:      "fortiswitch",
			Host:         strings.TrimSpace(ips[k]),
			Manufacturer: "Fortinet",
			Model:        model,
			Firmware:     fw,
			SerialNumber: sn,
			Status:       status,
			ConnectedVia: "FortiLink via " + fgName,
			Notes:        "Managed by " + fgName,
		})
	}
	return out
}

// isFortinetVirtualInterface filters out FortiOS software/tunnel pseudo-interfaces while
// keeping real physical hardware ports (port1..N, wan1/2, dmz, internal*, lan*, x1/x2, mgmt, ha, fortilink).
func isFortinetVirtualInterface(name string) bool {
	nl := strings.ToLower(strings.TrimSpace(name))
	if nl == "" {
		return true
	}
	for _, pref := range []string{
		"npu", "naf.", "ssl.", "l2t.", "vlink", "modem", "ipsec", "tun", "gre",
		"vwl", "wqt", "havd", "vsys", "for_", "loop", "null", "cpu", "vlan", "lo",
	} {
		if strings.HasPrefix(nl, pref) {
			return true
		}
	}
	if nl == "root" || strings.Contains(nl, "_vlink") || strings.Contains(nl, "vpn") {
		return true
	}
	return false
}

// walkFirstPhysicalMAC retrieves the first non-zero physical interface MAC via IF-MIB::ifPhysAddress
// as a fallback BaseMAC for firewalls (like FortiGate) that do not expose BRIDGE-MIB::dot1dBaseBridgeAddress.
func walkFirstPhysicalMAC(client *gosnmp.GoSNMP) string {
	var found string
	_ = walkSafe(client, oidIfPhysAddress, func(pdu gosnmp.SnmpPDU) error {
		if found != "" {
			return nil
		}
		m := pduMAC(pdu)
		if m != "" && m != "00:00:00:00:00:00" && m != "FF:FF:FF:FF:FF:FF" {
			found = m
		}
		return nil
	})
	return found
}

// walkSNMPARPWithIfIdx harvests ARP entries along with their SNMP ifIndex so routed FortiGate ports
// can map ARP-learned downstream devices to physical firewall interfaces.
func walkSNMPARPWithIfIdx(client *gosnmp.GoSNMP, source string, ifIdxToPortName map[int]string) ([]models.ARPEntry, []RawMACEntry) {
	var arps []models.ARPEntry
	var macs []RawMACEntry
	seenARP := make(map[string]bool)
	seenPortMAC := make(map[string]bool)

	add := func(ifIdx int, ipStr, mac string) {
		if ipStr == "" || mac == "" || mac == "00:00:00:00:00:00" || mac == "FF:FF:FF:FF:FF:FF" {
			return
		}
		key := ipStr + "|" + mac
		if !seenARP[key] {
			seenARP[key] = true
			arps = append(arps, models.ARPEntry{
				IP:     ipStr,
				MAC:    mac,
				Source: source,
			})
		}
		if portName, ok := ifIdxToPortName[ifIdx]; ok && portName != "" {
			pmKey := portName + "|" + mac
			if !seenPortMAC[pmKey] {
				seenPortMAC[pmKey] = true
				macs = append(macs, RawMACEntry{
					MAC:       mac,
					VLAN:      "1",
					PortName:  portName,
					LearnType: "ARP",
				})
			}
		}
	}

	_ = walkSafe(client, oidIPNetToMediaPhys, func(pdu gosnmp.SnmpPDU) error {
		suffix := strings.TrimPrefix(pdu.Name, oidIPNetToMediaPhys+".")
		parts := strings.Split(suffix, ".")
		if len(parts) >= 5 {
			ifIdx, _ := strconv.Atoi(parts[0])
			ipStr := strings.Join(parts[len(parts)-4:], ".")
			if net.ParseIP(ipStr) != nil {
				add(ifIdx, ipStr, pduMAC(pdu))
			}
		}
		return nil
	})

	if len(arps) == 0 {
		_ = walkSafe(client, oidIPNetToPhysicalPhys, func(pdu gosnmp.SnmpPDU) error {
			suffix := strings.TrimPrefix(pdu.Name, oidIPNetToPhysicalPhys+".")
			parts := strings.Split(suffix, ".")
			if len(parts) >= 7 && parts[1] == "1" && parts[2] == "4" {
				ifIdx, _ := strconv.Atoi(parts[0])
				ipStr := strings.Join(parts[3:7], ".")
				if net.ParseIP(ipStr) != nil {
					add(ifIdx, ipStr, pduMAC(pdu))
				}
			}
			return nil
		})
	}
	return arps, macs
}

// ==================== FORTIOS / FORTISWITCHOS SSH CLI PARSING ====================

var (
	fortiStatusVerRe  = regexp.MustCompile(`(?im)^Version:\s*(.+)$`)
	fortiStatusSNRe   = regexp.MustCompile(`(?im)^Serial-Number:\s*(\S+)`)
	fortiStatusHostRe = regexp.MustCompile(`(?im)^Hostname:\s*(\S+)`)
	fortiPhysIfaceRe  = regexp.MustCompile(`(?m)^\s*==\s*\[([A-Za-z0-9._/-]+)\]`)
	fortiPhysStatusRe = regexp.MustCompile(`(?i)status:\s*(up|down)`)
	fortiPhysSpeedRe  = regexp.MustCompile(`(?i)speed:\s*(\d+)\s*(Mbps|Gbps)`)
	fortiMacLineRe    = regexp.MustCompile(`(?i)MAC:\s*([0-9a-f:.-]{14,17}).*?VLAN:\s*(\d+).*?Port:\s*([A-Za-z0-9._/-]+)`)
)

// tryCollectFortinetCLI attempts FortiOS / FortiSwitchOS CLI collection when standard switch CLI fails.
func tryCollectFortinetCLI(sess cliSession, protoName string, logf func(string)) (*RawSwitchData, bool) {
	statusOut, err := sess.SendCommand("get system status", 2500*time.Millisecond)
	if err != nil || !strings.Contains(strings.ToLower(statusOut), "forti") {
		return nil, false
	}

	data := &RawSwitchData{
		ProtocolUsed: protoName,
		IsFortinet:   true,
		SysDescr:     firstMeaningfulLines(statusOut, 3),
	}
	if m := fortiStatusSNRe.FindStringSubmatch(statusOut); len(m) == 2 {
		data.SerialNumber = strings.TrimSpace(m[1])
	}
	if m := fortiStatusHostRe.FindStringSubmatch(statusOut); len(m) == 2 {
		data.SysName = strings.TrimSpace(m[1])
	}
	verLine := ""
	if m := fortiStatusVerRe.FindStringSubmatch(statusOut); len(m) == 2 {
		verLine = strings.TrimSpace(m[1])
		// e.g. "FortiGate-100F v7.2.8,build1639,240415 (GA.M)"
		if idx := strings.Index(strings.ToLower(verLine), " v"); idx > 0 {
			data.Firmware = cleanFortiVersion(verLine[idx+1:])
		}
	}
	data.DeviceRole, data.Model = classifyFortinetSNMP("", verLine+" "+statusOut, data.SerialNumber, data.SysName)

	// Collect physical interfaces
	if physOut, err := sess.SendCommand("get system interface physical", 3500*time.Millisecond); err == nil {
		data.Ports = parseFortinetPhysicalInterfaces(physOut)
	}

	// Collect switch MAC table (FortiSwitchOS)
	if macOut, err := sess.SendCommand("diagnose switch mac-address list", 4500*time.Millisecond); err == nil && !isCLIError(macOut) {
		data.MACs = parseFortiSwitchMACList(macOut)
	}

	// Collect ARP table (FortiOS + FortiSwitchOS)
	if arpOut, err := sess.SendCommand("get system arp", 3500*time.Millisecond); err == nil && !isCLIError(arpOut) {
		data.ARPEntries = ParseARPTable(arpOut, "fortinet-"+strings.ToLower(protoName))
	}

	// Collect LLDP (FortiSwitchOS / FortiOS)
	if lldpOut, err := sess.SendCommand("get switch lldp neighbors-detail", 3000*time.Millisecond); err == nil && !isCLIError(lldpOut) {
		data.LLDP = ParseLLDPNeighbors(lldpOut)
	}

	if logf != nil {
		logf(fmt.Sprintf("Fortinet %s collected %s (%d ports, %d MACs, %d ARP)", protoName, data.Model, len(data.Ports), len(data.MACs), len(data.ARPEntries)))
	}
	return data, true
}

func parseFortinetPhysicalInterfaces(out string) []models.PortInfo {
	var ports []models.PortInfo
	blocks := fortiPhysIfaceRe.FindAllStringSubmatchIndex(out, -1)
	for i, loc := range blocks {
		name := strings.TrimSpace(out[loc[2]:loc[3]])
		if isFortinetVirtualInterface(name) {
			continue
		}
		end := len(out)
		if i+1 < len(blocks) {
			end = blocks[i+1][0]
		}
		body := out[loc[1]:end]
		oper := "Down"
		if m := fortiPhysStatusRe.FindStringSubmatch(body); len(m) == 2 && strings.EqualFold(m[1], "up") {
			oper = "Up"
		}
		speedMbps := 0
		if m := fortiPhysSpeedRe.FindStringSubmatch(body); len(m) == 3 {
			v, _ := strconv.Atoi(m[1])
			if strings.EqualFold(m[2], "Gbps") {
				v *= 1000
			}
			speedMbps = v
		}
		pNum := ExtractPortNumber(name)
		if pNum <= 0 {
			pNum = len(ports) + 1
		}
		media := "RJ45"
		if IsLikelySFP(name, body, speedMbps) {
			media = "SFP"
		}
		shortLabel := strconv.Itoa(pNum)
		if media == "SFP" {
			shortLabel = fmt.Sprintf("%dF", pNum)
		}
		ports = append(ports, models.PortInfo{
			PortNumber:  pNum,
			Name:        name,
			ShortLabel:  shortLabel,
			AdminStatus: "Up",
			OperStatus:  oper,
			SpeedMbps:   speedMbps,
			SpeedLabel:  FormatSpeed(speedMbps, oper),
			MediaType:   media,
			VLAN:        "1",
			Devices:     []models.ConnectedDevice{},
		})
	}
	return ports
}

func parseFortiSwitchMACList(out string) []RawMACEntry {
	var entries []RawMACEntry
	for _, m := range fortiMacLineRe.FindAllStringSubmatch(out, -1) {
		if len(m) != 4 {
			continue
		}
		mac := oui.NormalizeMAC(m[1])
		if mac == "" {
			continue
		}
		pName := strings.TrimSpace(m[3])
		entries = append(entries, RawMACEntry{
			MAC:       mac,
			VLAN:      strings.TrimSpace(m[2]),
			PortName:  pName,
			PortNum:   ExtractPortNumber(pName),
			LearnType: "Dynamic",
		})
	}
	return entries
}

// ==================== UNIFIED FORTINET MANAGEMENT INVENTORY ====================

// BuildFortiInventory assembles a deduplicated, role-ordered inventory of all Fortinet devices
// managing the network (FortiGate firewalls & FortiSwitches) from:
//  1. Directly scanned Fortinet devices (SNMP/SSH),
//  2. FortiLink-managed FortiSwitches discovered via FortiGate SNMP, and
//  3. Passively observed Fortinet devices (LLDP, Fortinet OUI, HTTPS/TLS cert, HTTP).
func BuildFortiInventory(summary *models.ScanSummary, managedBySwitch map[string][]models.FortiDevice) []models.FortiDevice {
	if summary == nil {
		return nil
	}

	var list []models.FortiDevice
	byMAC := make(map[string]int)
	byIP := make(map[string]int)
	bySN := make(map[string]int)
	connRank := make(map[int]int) // best ConnectedVia priority per entry (higher = more direct)

	findIdx := func(ip, mac, sn string) int {
		if sn != "" {
			if idx, ok := bySN[strings.ToUpper(sn)]; ok {
				return idx
			}
		}
		if nm := oui.NormalizeMAC(mac); nm != "" {
			if idx, ok := byMAC[nm]; ok {
				return idx
			}
		}
		if ip != "" {
			if idx, ok := byIP[ip]; ok {
				return idx
			}
		}
		return -1
	}

	indexEntry := func(idx int) {
		fd := list[idx]
		if fd.SerialNumber != "" {
			bySN[strings.ToUpper(fd.SerialNumber)] = idx
		}
		if nm := oui.NormalizeMAC(fd.MAC); nm != "" {
			byMAC[nm] = idx
		}
		if fd.Host != "" {
			byIP[fd.Host] = idx
		}
	}

	mergeInto := func(idx int, cand models.FortiDevice, rank int) {
		cur := &list[idx]
		if cur.Name == "" || cur.Name == cur.Host || strings.HasPrefix(strings.ToLower(cur.Name), "fortinet") {
			if cand.Name != "" && cand.Name != cand.Host {
				cur.Name = cand.Name
			}
		}
		if cur.Host == "" && cand.Host != "" {
			cur.Host = cand.Host
		}
		if cur.MAC == "" && cand.MAC != "" {
			cur.MAC = oui.NormalizeMAC(cand.MAC)
		}
		if cur.SerialNumber == "" && cand.SerialNumber != "" {
			cur.SerialNumber = cand.SerialNumber
		}
		if cur.Firmware == "" && cand.Firmware != "" {
			cur.Firmware = cand.Firmware
		}
		if cur.Model == "" || cur.Model == "FortiGate" || cur.Model == "FortiSwitch" || cur.Model == "Fortinet" {
			if cand.Model != "" && len(cand.Model) > len(cur.Model) {
				cur.Model = cand.Model
			}
		}
		if cur.RoleKey == "" || cur.RoleKey == "other" {
			if cand.RoleKey != "" {
				cur.RoleKey = cand.RoleKey
				cur.Role = cand.Role
			}
		} else if cur.RoleKey == "firewall" && cand.RoleKey == "fortiswitch" && strings.Contains(strings.ToLower(cand.Model+" "+cand.Name), "fortiswitch") {
			cur.RoleKey = "fortiswitch"
			cur.Role = "FortiSwitch"
		}
		if cand.ConnectedVia != "" && rank > connRank[idx] {
			cur.ConnectedVia = cand.ConnectedVia
			connRank[idx] = rank
		}
		if cur.Notes == "" && cand.Notes != "" {
			cur.Notes = cand.Notes
		}
		indexEntry(idx)
	}

	// 1. Directly scanned Fortinet Firewalls & FortiSwitches
	for _, sw := range summary.Switches {
		if !IsFortinetSwitchResult(sw) {
			continue
		}
		roleKey := sw.DeviceRole
		if roleKey == "" || roleKey == "switch" {
			r, _ := fingerprint.ParseFortinetModel(sw.Model + " " + sw.SysDescr + " " + sw.SerialNumber + " " + sw.Name)
			if r != "" {
				roleKey = r
			} else {
				roleKey = "fortiswitch"
			}
		}
		roleLabel := "FortiSwitch"
		if roleKey == "firewall" {
			roleLabel = "Firewall (FortiGate)"
		}
		status := "Scanned"
		if !sw.Success {
			status = "Scan Failed"
		}
		fd := models.FortiDevice{
			ID:            "sw-" + sw.ID,
			Name:          sw.Name,
			Role:          roleLabel,
			RoleKey:       roleKey,
			Host:          sw.Host,
			MAC:           oui.NormalizeMAC(sw.BaseMAC),
			Manufacturer:  "Fortinet",
			Model:         sw.Model,
			Firmware:      sw.Firmware,
			SerialNumber:  sw.SerialNumber,
			Uptime:        sw.Uptime,
			Location:      sw.Location,
			Status:        status,
			SwitchID:      sw.ID,
			TotalPorts:    sw.TotalPorts,
			ActivePorts:   sw.ActivePorts,
			TotalPoEWatts: sw.TotalPoEWatts,
		}
		idx := findIdx(fd.Host, fd.MAC, fd.SerialNumber)
		if idx == -1 {
			list = append(list, fd)
			connRank[len(list)-1] = 100
			indexEntry(len(list) - 1)
		} else {
			mergeInto(idx, fd, 100)
		}
	}

	// 2. FortiLink-managed FortiSwitches discovered via FortiGate SNMP
	for _, mList := range managedBySwitch {
		for _, m := range mList {
			idx := findIdx(m.Host, m.MAC, m.SerialNumber)
			if idx == -1 {
				list = append(list, m)
				connRank[len(list)-1] = 80
				indexEntry(len(list) - 1)
			} else {
				mergeInto(idx, m, 80)
			}
		}
	}

	// 3. Passively detected Fortinet devices seen on switch ports / LLDP / OUI / TLS
	for _, sw := range summary.Switches {
		if !sw.Success {
			continue
		}
		for _, p := range sw.Ports {
			portDesc := fmt.Sprintf("%s Port %s", sw.Name, defaultStr(p.ShortLabel, p.Name))
			if p.SpeedLabel != "" && p.SpeedLabel != "Down" {
				portDesc += " (" + p.SpeedLabel + ")"
			}

			// 3a. Direct LLDP Fortinet neighbor
			if p.LLDP != nil {
				lldpHay := strings.ToLower(p.LLDP.SystemName + " " + p.LLDP.SystemDesc)
				cm := oui.NormalizeMAC(p.LLDP.ChassisID)
				if strings.Contains(lldpHay, "forti") || IsFortinetMAC(cm) {
					r, model := fingerprint.ParseFortinetModel(p.LLDP.SystemDesc + " " + p.LLDP.SystemName)
					if r == "" {
						if strings.Contains(lldpHay, "switch") {
							r = "fortiswitch"
						} else {
							r = "firewall"
						}
					}
					roleLabel := "Firewall (FortiGate)"
					if r == "fortiswitch" {
						roleLabel = "FortiSwitch"
					}
					if model == "" {
						if r == "fortiswitch" {
							model = "FortiSwitch"
						} else {
							model = "FortiGate"
						}
					}
					ip := strings.TrimSpace(p.LLDP.ManagementIP)
					if ip == "" && cm != "" {
						for _, d := range p.Devices {
							if oui.NormalizeMAC(d.MAC) == cm && d.PrimaryIP != "" {
								ip = d.PrimaryIP
								break
							}
						}
					}
					name := defaultStr(p.LLDP.SystemName, defaultStr(model, ip))
					cand := models.FortiDevice{
						ID:           "forti-" + strings.ToLower(defaultStr(cm, defaultStr(ip, name))),
						Name:         name,
						Role:         roleLabel,
						RoleKey:      r,
						Host:         ip,
						MAC:          cm,
						Manufacturer: "Fortinet",
						Model:        model,
						Status:       "Detected (LLDP)",
						ConnectedVia: portDesc,
					}
					if p.LLDP.RemotePort != "" {
						cand.ConnectedVia = fmt.Sprintf("%s -> %s", portDesc, p.LLDP.RemotePort)
					}
					idx := findIdx(cand.Host, cand.MAC, "")
					if idx == -1 {
						list = append(list, cand)
						connRank[len(list)-1] = 70
						indexEntry(len(list) - 1)
					} else {
						mergeInto(idx, cand, 70)
					}
				}
			}

			// 3b. Connected devices matching Fortinet OUI / vendor / model
			for _, d := range p.Devices {
				hay := strings.ToLower(d.Vendor + " " + d.Model + " " + d.Hostname + " " + d.DeviceHint)
				if !strings.Contains(hay, "forti") && !IsFortinetMAC(d.MAC) {
					continue
				}
				r, model := fingerprint.ParseFortinetModel(d.Model + " " + d.Hostname + " " + d.DeviceHint)
				if r == "" {
					if strings.Contains(hay, "switch") {
						r = "fortiswitch"
					} else {
						r = "firewall"
					}
				}
				roleLabel := "Firewall (FortiGate)"
				if r == "fortiswitch" {
					roleLabel = "FortiSwitch"
				}
				if model == "" {
					if r == "fortiswitch" {
						model = "FortiSwitch"
					} else {
						model = "FortiGate"
					}
				}
				// Prefer non-uplink or smallest-device-count port as ConnectedVia
				rank := 50 - len(p.Devices)
				if !p.IsUplink {
					rank = 60
				}
				if rank < 10 {
					rank = 10
				}
				cand := models.FortiDevice{
					ID:           "forti-" + strings.ToLower(defaultStr(oui.NormalizeMAC(d.MAC), d.PrimaryIP)),
					Name:         defaultStr(d.Hostname, defaultStr(model, d.PrimaryIP)),
					Role:         roleLabel,
					RoleKey:      r,
					Host:         d.PrimaryIP,
					MAC:          oui.NormalizeMAC(d.MAC),
					Manufacturer: "Fortinet",
					Model:        model,
					Status:       "Detected (Network)",
					ConnectedVia: portDesc,
				}
				idx := findIdx(cand.Host, cand.MAC, "")
				if idx == -1 {
					list = append(list, cand)
					connRank[len(list)-1] = rank
					indexEntry(len(list) - 1)
				} else {
					mergeInto(idx, cand, rank)
				}
			}
		}
	}

	// Sort cleanly: Firewalls first, then FortiSwitches, then others; scanned before detected; then by IP/Name
	roleOrder := func(rk string) int {
		switch rk {
		case "firewall":
			return 0
		case "fortiswitch":
			return 1
		default:
			return 2
		}
	}
	sort.Slice(list, func(i, j int) bool {
		ri, rj := roleOrder(list[i].RoleKey), roleOrder(list[j].RoleKey)
		if ri != rj {
			return ri < rj
		}
		si := list[i].SwitchID != ""
		sj := list[j].SwitchID != ""
		if si != sj {
			return si
		}
		if list[i].Host != "" && list[j].Host != "" && list[i].Host != list[j].Host {
			return compareIPv4(list[i].Host, list[j].Host)
		}
		return strings.ToLower(list[i].Name) < strings.ToLower(list[j].Name)
	})

	return list
}

// IsFortinetSwitchResult reports whether a SwitchResult represents a Fortinet Firewall or FortiSwitch.
func IsFortinetSwitchResult(sw models.SwitchResult) bool {
	if sw.IsFortinet || sw.DeviceRole == "firewall" || sw.DeviceRole == "fortiswitch" {
		return true
	}
	if strings.EqualFold(sw.Manufacturer, "Fortinet") {
		return true
	}
	hay := strings.ToLower(sw.Model + " " + sw.SysDescr + " " + sw.SerialNumber)
	if strings.Contains(hay, "fortigate") || strings.Contains(hay, "fortiswitch") || strings.Contains(hay, "fortinet") || strings.Contains(hay, "fortiwifi") {
		return true
	}
	return IsFortinetMAC(sw.BaseMAC)
}

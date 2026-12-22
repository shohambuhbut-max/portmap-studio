package export

import (
	"bytes"
	"fmt"
	"net"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/xuri/excelize/v2"

	"adviceportmap/internal/fingerprint"
	"adviceportmap/internal/models"
	"adviceportmap/internal/oui"
)

type sheetStyles struct {
	titleBanner     int
	subBanner       int
	sectionHdr      int
	fortiBanner     int
	fortiSectionHdr int
	fortiRow        int
	fortiMono       int
	groupDivider    int
	kpiLabel        int
	kpiValue        int
	header          int
	switchRow       int
	switchMono      int
	cell            int
	cellAlt         int
	cellMono        int
	cellMonoAlt     int
	cellCenter      int
	cellMuted       int
	cellUplink      int
	cellUplinkM     int
	cellWarn        int
	cellOk          int
	cellErr         int
	cellPoE         int
	specLabel       int
	specValue       int
}

// BuildExcel generates a styled .xlsx workbook whose primary sheet ("Switch Port Map")
// gives every switch its own dedicated section with the switch on row 1 followed by
// every connected device arranged strictly by port number.
func BuildExcel(summary *models.ScanSummary, opts models.ExportOptions) ([]byte, error) {
	f := excelize.NewFile()
	defer f.Close()

	st, err := createStyles(f)
	if err != nil {
		return nil, err
	}

	// Build cross-switch physical port ownership index so remote devices crossing uplinks/links
	// are never duplicated onto other switches.
	owners := buildPhysicalOwnerMap(summary)

	// Sheet 1 (Primary active sheet): Sectioned Switch Port Map
	const mapSheet = "Switch Port Map"
	_ = f.SetSheetName("Sheet1", mapSheet)
	buildSectionedMapSheet(f, mapSheet, summary, opts, st, owners)

	// Sheet 2: Executive Overview
	const overviewSheet = "Overview"
	_, _ = f.NewSheet(overviewSheet)
	buildOverviewSheet(f, overviewSheet, summary, st)

	// Optional per-switch sheets
	usedNames := map[string]bool{
		strings.ToLower(mapSheet):      true,
		strings.ToLower(overviewSheet): true,
	}
	if opts.PerSwitchSheets {
		for _, sw := range summary.Switches {
			if !sw.Success {
				continue
			}
			sName := uniqueSheetName(sw.Name, usedNames)
			_, _ = f.NewSheet(sName)
			buildSwitchSheet(f, sName, sw, opts, st, owners)
		}
	}

	// Optional Available IPs sheet
	if opts.IncludeAvailableIPs && len(summary.Subnets) > 0 {
		availName := uniqueSheetName("Available IPs", usedNames)
		_, _ = f.NewSheet(availName)
		buildAvailableIPsSheet(f, availName, summary, st)
	}

	// Optional Diagnostics / Unmatched sheet
	if opts.IncludeDiagnostics {
		diagName := uniqueSheetName("Unmatched & Notes", usedNames)
		_, _ = f.NewSheet(diagName)
		buildDiagnosticsSheet(f, diagName, summary, st)
	}

	// Open directly on "Switch Port Map"
	f.SetActiveSheet(0)

	var buf bytes.Buffer
	if err := f.Write(&buf); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

func createStyles(f *excelize.File) (*sheetStyles, error) {
	thinBorder := []excelize.Border{
		{Type: "left", Color: "DFDDD4", Style: 1},
		{Type: "right", Color: "DFDDD4", Style: 1},
		{Type: "top", Color: "DFDDD4", Style: 1},
		{Type: "bottom", Color: "DFDDD4", Style: 1},
	}

	makeStyle := func(s *excelize.Style) int {
		id, _ := f.NewStyle(s)
		return id
	}

	return &sheetStyles{
		titleBanner: makeStyle(&excelize.Style{
			Font:      &excelize.Font{Bold: true, Size: 14, Color: "FFFFFF", Family: "Segoe UI"},
			Fill:      excelize.Fill{Type: "pattern", Color: []string{"16181D"}, Pattern: 1},
			Alignment: &excelize.Alignment{Vertical: "center", Horizontal: "left", Indent: 1},
		}),
		subBanner: makeStyle(&excelize.Style{
			Font:      &excelize.Font{Size: 10, Color: "FFFFFF", Family: "Segoe UI"},
			Fill:      excelize.Fill{Type: "pattern", Color: []string{"E05219"}, Pattern: 1},
			Alignment: &excelize.Alignment{Vertical: "center", Horizontal: "left", Indent: 1},
		}),
		sectionHdr: makeStyle(&excelize.Style{
			Font:      &excelize.Font{Bold: true, Size: 11, Color: "FFFFFF", Family: "Segoe UI"},
			Fill:      excelize.Fill{Type: "pattern", Color: []string{"16181D"}, Pattern: 1},
			Border:    []excelize.Border{{Type: "left", Color: "E05219", Style: 5}},
			Alignment: &excelize.Alignment{Vertical: "center", Horizontal: "left", Indent: 1},
		}),
		fortiBanner: makeStyle(&excelize.Style{
			Font:      &excelize.Font{Bold: true, Size: 11, Color: "FFFFFF", Family: "Segoe UI"},
			Fill:      excelize.Fill{Type: "pattern", Color: []string{"991B1B"}, Pattern: 1},
			Border:    []excelize.Border{{Type: "left", Color: "EF4444", Style: 5}},
			Alignment: &excelize.Alignment{Vertical: "center", Horizontal: "left", Indent: 1},
		}),
		fortiSectionHdr: makeStyle(&excelize.Style{
			Font:      &excelize.Font{Bold: true, Size: 11, Color: "FFFFFF", Family: "Segoe UI"},
			Fill:      excelize.Fill{Type: "pattern", Color: []string{"16181D"}, Pattern: 1},
			Border:    []excelize.Border{{Type: "left", Color: "DC2626", Style: 5}},
			Alignment: &excelize.Alignment{Vertical: "center", Horizontal: "left", Indent: 1},
		}),
		fortiRow: makeStyle(&excelize.Style{
			Font:      &excelize.Font{Bold: true, Size: 10, Color: "14161A", Family: "Segoe UI"},
			Fill:      excelize.Fill{Type: "pattern", Color: []string{"FEF2F2"}, Pattern: 1},
			Border:    thinBorder,
			NumFmt:    49,
			Alignment: &excelize.Alignment{Vertical: "center", Horizontal: "left"},
		}),
		fortiMono: makeStyle(&excelize.Style{
			Font:      &excelize.Font{Bold: true, Size: 10, Color: "991B1B", Family: "Consolas"},
			Fill:      excelize.Fill{Type: "pattern", Color: []string{"FEF2F2"}, Pattern: 1},
			Border:    thinBorder,
			NumFmt:    49,
			Alignment: &excelize.Alignment{Vertical: "center", Horizontal: "left"},
		}),
		groupDivider: makeStyle(&excelize.Style{
			Font:      &excelize.Font{Bold: true, Size: 10, Color: "FFFFFF", Family: "Segoe UI"},
			Fill:      excelize.Fill{Type: "pattern", Color: []string{"2D333E"}, Pattern: 1},
			Border:    []excelize.Border{{Type: "left", Color: "E05219", Style: 5}},
			Alignment: &excelize.Alignment{Vertical: "center", Horizontal: "left", Indent: 1},
		}),
		kpiLabel: makeStyle(&excelize.Style{
			Font:      &excelize.Font{Bold: true, Size: 9, Color: "6B7280", Family: "Segoe UI"},
			Fill:      excelize.Fill{Type: "pattern", Color: []string{"F4F3EF"}, Pattern: 1},
			Border:    thinBorder,
			Alignment: &excelize.Alignment{Vertical: "center", Horizontal: "center"},
		}),
		kpiValue: makeStyle(&excelize.Style{
			Font:      &excelize.Font{Bold: true, Size: 14, Color: "14161A", Family: "Segoe UI"},
			Fill:      excelize.Fill{Type: "pattern", Color: []string{"FFFFFF"}, Pattern: 1},
			Border:    thinBorder,
			Alignment: &excelize.Alignment{Vertical: "center", Horizontal: "center"},
		}),
		header: makeStyle(&excelize.Style{
			Font:      &excelize.Font{Bold: true, Size: 10, Color: "14161A", Family: "Segoe UI"},
			Fill:      excelize.Fill{Type: "pattern", Color: []string{"EAE7DF"}, Pattern: 1},
			Border:    thinBorder,
			Alignment: &excelize.Alignment{Vertical: "center", Horizontal: "left"},
		}),
		switchRow: makeStyle(&excelize.Style{
			Font:      &excelize.Font{Bold: true, Size: 10, Color: "14161A", Family: "Segoe UI"},
			Fill:      excelize.Fill{Type: "pattern", Color: []string{"FBF5EF"}, Pattern: 1},
			Border:    thinBorder,
			NumFmt:    49, // Text (@) so numeric passwords like 00000000 preserve leading zeros
			Alignment: &excelize.Alignment{Vertical: "center", Horizontal: "left"},
		}),
		switchMono: makeStyle(&excelize.Style{
			Font:      &excelize.Font{Bold: true, Size: 10, Color: "B93B0B", Family: "Consolas"},
			Fill:      excelize.Fill{Type: "pattern", Color: []string{"FBF5EF"}, Pattern: 1},
			Border:    thinBorder,
			NumFmt:    49,
			Alignment: &excelize.Alignment{Vertical: "center", Horizontal: "left"},
		}),
		cell: makeStyle(&excelize.Style{
			Font:      &excelize.Font{Size: 10, Color: "14161A", Family: "Segoe UI"},
			Fill:      excelize.Fill{Type: "pattern", Color: []string{"FFFFFF"}, Pattern: 1},
			Border:    thinBorder,
			NumFmt:    49,
			Alignment: &excelize.Alignment{Vertical: "center", Horizontal: "left"},
		}),
		cellAlt: makeStyle(&excelize.Style{
			Font:      &excelize.Font{Size: 10, Color: "14161A", Family: "Segoe UI"},
			Fill:      excelize.Fill{Type: "pattern", Color: []string{"FAF9F6"}, Pattern: 1},
			Border:    thinBorder,
			NumFmt:    49,
			Alignment: &excelize.Alignment{Vertical: "center", Horizontal: "left"},
		}),
		cellMono: makeStyle(&excelize.Style{
			Font:      &excelize.Font{Size: 10, Color: "14161A", Family: "Consolas"},
			Fill:      excelize.Fill{Type: "pattern", Color: []string{"FFFFFF"}, Pattern: 1},
			Border:    thinBorder,
			Alignment: &excelize.Alignment{Vertical: "center", Horizontal: "left"},
		}),
		cellMonoAlt: makeStyle(&excelize.Style{
			Font:      &excelize.Font{Size: 10, Color: "14161A", Family: "Consolas"},
			Fill:      excelize.Fill{Type: "pattern", Color: []string{"FAF9F6"}, Pattern: 1},
			Border:    thinBorder,
			Alignment: &excelize.Alignment{Vertical: "center", Horizontal: "left"},
		}),
		cellCenter: makeStyle(&excelize.Style{
			Font:      &excelize.Font{Size: 10, Color: "14161A", Family: "Consolas"},
			Fill:      excelize.Fill{Type: "pattern", Color: []string{"FFFFFF"}, Pattern: 1},
			Border:    thinBorder,
			Alignment: &excelize.Alignment{Vertical: "center", Horizontal: "center"},
		}),
		cellMuted: makeStyle(&excelize.Style{
			Font:      &excelize.Font{Size: 9, Color: "8C9099", Italic: true, Family: "Segoe UI"},
			Fill:      excelize.Fill{Type: "pattern", Color: []string{"F7F6F2"}, Pattern: 1},
			Border:    thinBorder,
			Alignment: &excelize.Alignment{Vertical: "center", Horizontal: "left"},
		}),
		cellUplink: makeStyle(&excelize.Style{
			Font:      &excelize.Font{Bold: true, Size: 10, Color: "1D4ED8", Family: "Segoe UI"},
			Fill:      excelize.Fill{Type: "pattern", Color: []string{"EFF6FF"}, Pattern: 1},
			Border:    thinBorder,
			Alignment: &excelize.Alignment{Vertical: "center", Horizontal: "left"},
		}),
		cellUplinkM: makeStyle(&excelize.Style{
			Font:      &excelize.Font{Bold: true, Size: 10, Color: "1D4ED8", Family: "Consolas"},
			Fill:      excelize.Fill{Type: "pattern", Color: []string{"EFF6FF"}, Pattern: 1},
			Border:    thinBorder,
			Alignment: &excelize.Alignment{Vertical: "center", Horizontal: "left"},
		}),
		cellWarn: makeStyle(&excelize.Style{
			Font:      &excelize.Font{Bold: true, Size: 10, Color: "B45309", Family: "Segoe UI"},
			Fill:      excelize.Fill{Type: "pattern", Color: []string{"FEF3C7"}, Pattern: 1},
			Border:    thinBorder,
			Alignment: &excelize.Alignment{Vertical: "center", Horizontal: "left"},
		}),
		cellOk: makeStyle(&excelize.Style{
			Font:      &excelize.Font{Bold: true, Size: 10, Color: "047857", Family: "Segoe UI"},
			Fill:      excelize.Fill{Type: "pattern", Color: []string{"D1FAE5"}, Pattern: 1},
			Border:    thinBorder,
			Alignment: &excelize.Alignment{Vertical: "center", Horizontal: "center"},
		}),
		cellErr: makeStyle(&excelize.Style{
			Font:      &excelize.Font{Bold: true, Size: 10, Color: "B91C1C", Family: "Segoe UI"},
			Fill:      excelize.Fill{Type: "pattern", Color: []string{"FEE2E2"}, Pattern: 1},
			Border:    thinBorder,
			Alignment: &excelize.Alignment{Vertical: "center", Horizontal: "center"},
		}),
		cellPoE: makeStyle(&excelize.Style{
			Font:      &excelize.Font{Bold: true, Size: 10, Color: "B45309", Family: "Consolas"},
			Fill:      excelize.Fill{Type: "pattern", Color: []string{"FFFBEB"}, Pattern: 1},
			Border:    thinBorder,
			Alignment: &excelize.Alignment{Vertical: "center", Horizontal: "right"},
		}),
		specLabel: makeStyle(&excelize.Style{
			Font:      &excelize.Font{Bold: true, Size: 9, Color: "575A61", Family: "Segoe UI"},
			Fill:      excelize.Fill{Type: "pattern", Color: []string{"F4F3EF"}, Pattern: 1},
			Border:    thinBorder,
			Alignment: &excelize.Alignment{Vertical: "center", Horizontal: "left"},
		}),
		specValue: makeStyle(&excelize.Style{
			Font:      &excelize.Font{Bold: true, Size: 10, Color: "14161A", Family: "Consolas"},
			Fill:      excelize.Fill{Type: "pattern", Color: []string{"FFFFFF"}, Pattern: 1},
			Border:    thinBorder,
			Alignment: &excelize.Alignment{Vertical: "center", Horizontal: "left"},
		}),
	}, nil
}

var sectionHeaders = []string{
	"Port", "IP", "Device", "Username", "Password",
	"Manufacturer", "Model", "MAC Address", "Speed / PoE", "Notes",
}

type macOwner struct {
	switchID     string
	portDevCount int
	isUplink     bool
}

type directLinkMatch struct {
	device        models.ConnectedDevice
	remoteSwNames []string
	viaLLDP       bool
}

type physicalOwnerIndex struct {
	byMAC          map[string]macOwner
	switchBaseMACs map[string]string          // normMAC -> switchID
	switchHosts    map[string]string          // hostIP -> switchID
	switchNames    map[string]string          // switchID -> switch name
	directLinks    map[string]directLinkMatch // "switchID|portName" -> physical wireless link radio on this port
	directLinkMACs map[string]string          // normMAC -> switchID owning this wireless link radio
}

func buildPhysicalOwnerMap(s *models.ScanSummary) *physicalOwnerIndex {
	idx := &physicalOwnerIndex{
		byMAC:          make(map[string]macOwner),
		switchBaseMACs: make(map[string]string),
		switchHosts:    make(map[string]string),
		switchNames:    make(map[string]string),
		directLinks:    make(map[string]directLinkMatch),
		directLinkMACs: make(map[string]string),
	}
	if s == nil {
		return idx
	}

	// Pass 0: Index all scanned switches by BaseMAC, Host IP, and ID.
	for _, sw := range s.Switches {
		idx.switchNames[sw.ID] = sw.Name
		if m := oui.NormalizeMAC(sw.BaseMAC); m != "" {
			idx.switchBaseMACs[m] = sw.ID
		}
		if h := strings.TrimSpace(sw.Host); h != "" {
			idx.switchHosts[h] = sw.ID
		}
	}

	// Pass 1: Determine access-port MAC ownership AND claim direct LLDP non-switch wireless link radios.
	for _, sw := range s.Switches {
		if !sw.Success {
			continue
		}
		for _, p := range sw.Ports {
			n := len(p.Devices)
			for _, d := range p.Devices {
				mac := oui.NormalizeMAC(d.MAC)
				if mac == "" {
					continue
				}
				cand := macOwner{switchID: sw.ID, portDevCount: n, isUplink: p.IsUplink}
				prev, exists := idx.byMAC[mac]
				if !exists || isBetterPhysicalOwner(cand, prev) {
					idx.byMAC[mac] = cand
				}
			}

			// Direct LLDP link radio match on uplink ports (e.g. Ubiquiti Wave Nano 6C:63:F8 or MikroTik CubeG-5ac60ay)
			if p.IsUplink && p.LLDP != nil && !idx.isScannedSwitchLLDP(sw.ID, p.LLDP) {
				if dev, ok := idx.matchDirectLLDPLink(p); ok {
					portKey := sw.ID + "|" + p.Name
					idx.directLinks[portKey] = directLinkMatch{
						device:        dev,
						remoteSwNames: idx.findRemoteSwitchNames(sw.ID, p),
						viaLLDP:       true,
					}
					if dm := oui.NormalizeMAC(dev.MAC); dm != "" {
						idx.directLinkMACs[dm] = sw.ID
					}
				}
			}
		}
	}

	// Pass 2: Assign unclaimed wireless link radios (e.g. MikroTik 192.168.12.95 on a PoE uplink port without LLDP)
	// globally by highest physical confidence score so each radio appears on its exact local switch port once.
	type linkCand struct {
		swIdx   int
		portKey string
		p       models.PortInfo
		dev     models.ConnectedDevice
		mac     string
		score   int
		swName  string
	}
	var cands []linkCand
	for si, sw := range s.Switches {
		if !sw.Success {
			continue
		}
		for _, p := range sw.Ports {
			if !p.IsUplink {
				continue
			}
			portKey := sw.ID + "|" + p.Name
			if _, already := idx.directLinks[portKey]; already {
				continue
			}
			// Skip direct switch-to-switch LLDP cables and unpowered SFP fiber trunks
			if idx.isScannedSwitchLLDP(sw.ID, p.LLDP) {
				continue
			}
			if p.MediaType == "SFP" && p.PoEWatts == 0 && !p.PoEActive {
				continue
			}
			for _, rawDev := range p.Devices {
				mac := oui.NormalizeMAC(rawDev.MAC)
				if mac == "" {
					continue
				}
				if _, isSw := idx.switchBaseMACs[mac]; isSw {
					continue
				}
				if _, claimed := idx.directLinkMACs[mac]; claimed {
					continue
				}
				if owner, ok := idx.byMAC[mac]; ok && !owner.isUplink {
					continue
				}
				dev := enrichDeviceOUI(rawDev)
				if !isWirelessLinkCandidate(dev, nil) {
					continue
				}
				score := 0
				if p.PoEWatts > 0 || p.PoEActive {
					score += 1000
				}
				if dist, sameSlash24 := ipv4SameSlash24Distance(sw.Host, dev.PrimaryIP); sameSlash24 {
					score += 300 + (256 - dist)
				}
				if bonus := 200 - len(p.Devices)*2; bonus > 0 {
					score += bonus
				}
				cands = append(cands, linkCand{
					swIdx:   si,
					portKey: portKey,
					p:       p,
					dev:     dev,
					mac:     mac,
					score:   score,
					swName:  sw.Name,
				})
			}
		}
	}

	sort.Slice(cands, func(i, j int) bool {
		if cands[i].score != cands[j].score {
			return cands[i].score > cands[j].score
		}
		if cands[i].swName != cands[j].swName {
			return cands[i].swName < cands[j].swName
		}
		if cands[i].p.PortNumber != cands[j].p.PortNumber {
			return cands[i].p.PortNumber < cands[j].p.PortNumber
		}
		return cands[i].mac < cands[j].mac
	})

	for _, c := range cands {
		if _, portTaken := idx.directLinks[c.portKey]; portTaken {
			continue
		}
		if _, macTaken := idx.directLinkMACs[c.mac]; macTaken {
			continue
		}
		swID := s.Switches[c.swIdx].ID
		idx.directLinks[c.portKey] = directLinkMatch{
			device:        c.dev,
			remoteSwNames: idx.findRemoteSwitchNames(swID, c.p),
			viaLLDP:       false,
		}
		idx.directLinkMACs[c.mac] = swID
	}

	return idx
}

func (idx *physicalOwnerIndex) isScannedSwitchLLDP(switchID string, n *models.LLDPNeighbor) bool {
	if n == nil {
		return false
	}
	if cm := oui.NormalizeMAC(n.ChassisID); cm != "" {
		if otherSw, ok := idx.switchBaseMACs[cm]; ok && otherSw != switchID {
			return true
		}
	}
	if ip := strings.TrimSpace(n.ManagementIP); ip != "" {
		if otherSw, ok := idx.switchHosts[ip]; ok && otherSw != switchID {
			return true
		}
	}
	return false
}

func (idx *physicalOwnerIndex) matchDirectLLDPLink(p models.PortInfo) (models.ConnectedDevice, bool) {
	if p.LLDP == nil {
		return models.ConnectedDevice{}, false
	}
	chassisMAC := oui.NormalizeMAC(p.LLDP.ChassisID)
	mgmtIP := strings.TrimSpace(p.LLDP.ManagementIP)

	var matched *models.ConnectedDevice
	for i := range p.Devices {
		dm := oui.NormalizeMAC(p.Devices[i].MAC)
		if (chassisMAC != "" && dm == chassisMAC) || (mgmtIP != "" && p.Devices[i].PrimaryIP == mgmtIP) {
			cp := enrichDeviceOUI(p.Devices[i])
			matched = &cp
			break
		}
	}
	if matched == nil && (chassisMAC != "" || mgmtIP != "") {
		cp := enrichDeviceOUI(models.ConnectedDevice{
			MAC:       chassisMAC,
			PrimaryIP: mgmtIP,
			Hostname:  p.LLDP.SystemName,
		})
		if mgmtIP != "" {
			cp.IPs = []string{mgmtIP}
		}
		matched = &cp
	}
	if matched == nil {
		return models.ConnectedDevice{}, false
	}
	if matched.PrimaryIP == "" && mgmtIP != "" {
		matched.PrimaryIP = mgmtIP
		matched.IPs = []string{mgmtIP}
	}
	if matched.Hostname == "" && p.LLDP.SystemName != "" && !strings.EqualFold(p.LLDP.SystemName, "MikroTik") {
		matched.Hostname = p.LLDP.SystemName
	}
	if isWirelessLinkCandidate(*matched, p.LLDP) {
		return *matched, true
	}
	// If the uplink port supplies PoE to a direct non-switch LLDP device, still surface it
	if (p.PoEWatts > 0 || p.PoEActive) && !isSwitchLikeDevice(*matched, p.LLDP) {
		return *matched, true
	}
	return models.ConnectedDevice{}, false
}

func (idx *physicalOwnerIndex) findRemoteSwitchNames(switchID string, p models.PortInfo) []string {
	seen := make(map[string]bool)
	var names []string
	for _, d := range p.Devices {
		if otherID, ok := idx.switchBaseMACs[oui.NormalizeMAC(d.MAC)]; ok && otherID != switchID && !seen[otherID] {
			seen[otherID] = true
			names = append(names, nonEmpty(idx.switchNames[otherID], d.PrimaryIP))
		}
	}
	sort.Strings(names)
	return names
}

func enrichDeviceOUI(d models.ConnectedDevice) models.ConnectedDevice {
	if d.MAC == "" {
		return d
	}
	if d.Vendor == "" || strings.EqualFold(d.Vendor, "Unknown") {
		v := oui.Lookup(d.MAC)
		if v.Vendor != "" && v.Vendor != "Unknown" {
			d.Vendor = v.Vendor
		}
		if d.DeviceHint == "" && v.Hint != "" {
			d.DeviceHint = v.Hint
		}
	}
	return d
}

func isWirelessLinkCandidate(d models.ConnectedDevice, lldp *models.LLDPNeighbor) bool {
	if isSwitchLikeDevice(d, lldp) {
		return false
	}
	hay := strings.ToLower(d.Vendor + " " + d.DeviceHint + " " + d.Model)
	if lldp != nil {
		hay += " " + strings.ToLower(lldp.SystemName+" "+lldp.SystemDesc)
	}
	for _, kw := range []string{
		"wireless link", "ubiquiti", "ubnt", "mikrotik", "routeros",
		"cambium", "siklu", "mimosa", "radwin", "ceragon", "airspan",
		"airfiber", "airmax", "wave nano", "cubeg", "wireless wire",
	} {
		if strings.Contains(hay, kw) {
			return true
		}
	}
	return false
}

func isSwitchLikeDevice(d models.ConnectedDevice, lldp *models.LLDPNeighbor) bool {
	ml := strings.ToLower(strings.TrimSpace(d.Model))
	dl := strings.ToLower(strings.TrimSpace(d.DeviceHint))
	if strings.HasPrefix(ml, "crs") || strings.HasPrefix(ml, "css") || strings.HasPrefix(ml, "usw") || strings.HasPrefix(ml, "edgeswitch") {
		return true
	}
	if dl == "switch" {
		return true
	}
	if lldp != nil {
		descL := strings.ToLower(lldp.SystemDesc)
		if strings.Contains(descL, "switch") && !strings.Contains(descL, "mikrotik") {
			return true
		}
	}
	return false
}

func ipv4SameSlash24Distance(a, b string) (int, bool) {
	ipa := net.ParseIP(strings.TrimSpace(a)).To4()
	ipb := net.ParseIP(strings.TrimSpace(b)).To4()
	if ipa == nil || ipb == nil {
		return 0, false
	}
	if ipa[0] != ipb[0] || ipa[1] != ipb[1] || ipa[2] != ipb[2] {
		return 0, false
	}
	diff := int(ipa[3]) - int(ipb[3])
	if diff < 0 {
		diff = -diff
	}
	return diff, true
}

func isBetterPhysicalOwner(cand, prev macOwner) bool {
	if !cand.isUplink && prev.isUplink {
		return true
	}
	if cand.isUplink && !prev.isUplink {
		return false
	}
	return cand.portDevCount < prev.portDevCount
}

func (idx *physicalOwnerIndex) isRemoteTransitDevice(switchID string, p models.PortInfo, d models.ConnectedDevice) bool {
	if idx == nil {
		return false
	}
	mac := oui.NormalizeMAC(d.MAC)
	if mac == "" {
		return false
	}
	// Never list another scanned switch's own MAC as a connected device on a link/multi-MAC port
	if otherSw, isSw := idx.switchBaseMACs[mac]; isSw && otherSw != switchID && (p.IsUplink || len(p.Devices) > 1) {
		return true
	}
	// Never duplicate a wireless link radio onto remote switches that only see it across a link
	if linkSw, isLink := idx.directLinkMACs[mac]; isLink && linkSw != switchID && (p.IsUplink || len(p.Devices) > 1) {
		return true
	}
	owner, ok := idx.byMAC[mac]
	if !ok || owner.switchID == switchID {
		return false
	}
	// If another switch owns this MAC on a non-uplink access port with fewer MACs (or this port is an uplink),
	// then this sighting is remote transit traffic crossing a link, not physically connected here.
	if p.IsUplink && !owner.isUplink {
		return true
	}
	if len(p.Devices) > 1 && !owner.isUplink && owner.portDevCount < len(p.Devices) {
		return true
	}
	return false
}

func classifyCredCategory(devLabel, mfgLabel, modelLabel string) string {
	hay := strings.ToLower(devLabel + " " + mfgLabel + " " + modelLabel)
	switch {
	case strings.Contains(hay, "fortinet") || strings.Contains(hay, "fortigate") || strings.Contains(hay, "fortiswitch") || strings.Contains(hay, "firewall"):
		return "forti"
	case strings.Contains(hay, "advantech") || strings.Contains(hay, "adam"):
		return "adam"
	case strings.Contains(hay, "radar") || strings.Contains(hay, "magos") || strings.Contains(hay, "crisp"):
		return "radar"
	case strings.Contains(hay, "link") || strings.Contains(hay, "ubiquiti") || strings.Contains(hay, "cambium") || strings.Contains(hay, "siklu") || strings.Contains(hay, "mikrotik"):
		return "link"
	case strings.Contains(hay, "client pc") || strings.Contains(hay, "server") || strings.Contains(hay, "workstation") || strings.Contains(hay, "gigabyte") || strings.Contains(hay, "dell") || strings.Contains(hay, "lenovo"):
		return "pc"
	case strings.Contains(hay, "cam") || strings.Contains(hay, "ptz") || strings.Contains(hay, "thermal") ||
		strings.Contains(hay, "rhodium") || strings.Contains(hay, "hikvision") || strings.Contains(hay, "balter") ||
		strings.Contains(hay, "uniview") || strings.Contains(hay, "raythink") || strings.Contains(hay, "dahua"):
		return "camera"
	default:
		return "other"
	}
}

func resolveCredsForRow(category, swFallbackUser string, creds models.ExportCredentials) (string, string) {
	var cat models.CredPair
	switch category {
	case "forti":
		cat = creds.Forti
	case "switch":
		cat = creds.Switch
	case "camera":
		cat = creds.Camera
	case "adam":
		cat = creds.ADAM
	case "radar":
		cat = creds.Radar
	case "pc":
		cat = creds.PC
	case "link":
		cat = creds.Link
	}
	user := strings.TrimSpace(cat.Username)
	if user == "" {
		user = strings.TrimSpace(creds.Default.Username)
	}
	if user == "" && (category == "switch" || category == "forti") {
		user = nonEmpty(swFallbackUser, "admin")
	}
	pass := cat.Password
	if pass == "" {
		pass = creds.Default.Password
	}
	return user, pass
}

func isFortinetSwitch(sw models.SwitchResult) bool {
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
	return oui.Lookup(sw.BaseMAC).Vendor == "Fortinet"
}

func resolveFortiDevicesForExport(s *models.ScanSummary) []models.FortiDevice {
	if s == nil {
		return nil
	}
	if len(s.FortiDevices) > 0 {
		return s.FortiDevices
	}
	// Fallback extraction for older saved snapshots that predate ScanSummary.FortiDevices
	var out []models.FortiDevice
	seen := make(map[string]bool)
	addIfNew := func(fd models.FortiDevice) {
		key := strings.ToLower(nonEmpty(oui.NormalizeMAC(fd.MAC), nonEmpty(fd.Host, fd.Name)))
		if key == "" || seen[key] {
			return
		}
		seen[key] = true
		out = append(out, fd)
	}
	for _, sw := range s.Switches {
		if isFortinetSwitch(sw) {
			rk := sw.DeviceRole
			if rk == "" || rk == "switch" {
				r, _ := fingerprint.ParseFortinetModel(sw.Model + " " + sw.SysDescr + " " + sw.SerialNumber + " " + sw.Name)
				if r != "" {
					rk = r
				} else {
					rk = "fortiswitch"
				}
			}
			role := "FortiSwitch"
			if rk == "firewall" {
				role = "Firewall (FortiGate)"
			}
			addIfNew(models.FortiDevice{
				ID:            "sw-" + sw.ID,
				Name:          sw.Name,
				Role:          role,
				RoleKey:       rk,
				Host:          sw.Host,
				MAC:           oui.NormalizeMAC(sw.BaseMAC),
				Manufacturer:  "Fortinet",
				Model:         sw.Model,
				Firmware:      sw.Firmware,
				SerialNumber:  sw.SerialNumber,
				Uptime:        sw.Uptime,
				Location:      sw.Location,
				Status:        "Scanned",
				SwitchID:      sw.ID,
				TotalPorts:    sw.TotalPorts,
				ActivePorts:   sw.ActivePorts,
				TotalPoEWatts: sw.TotalPoEWatts,
			})
		}
	}
	for _, sw := range s.Switches {
		if !sw.Success {
			continue
		}
		for _, p := range sw.Ports {
			portDesc := fmt.Sprintf("%s Port %s", sw.Name, nonEmpty(p.ShortLabel, p.Name))
			if p.LLDP != nil {
				hay := strings.ToLower(p.LLDP.SystemName + " " + p.LLDP.SystemDesc)
				cm := oui.NormalizeMAC(p.LLDP.ChassisID)
				if strings.Contains(hay, "forti") || oui.Lookup(cm).Vendor == "Fortinet" {
					r, model := fingerprint.ParseFortinetModel(p.LLDP.SystemDesc + " " + p.LLDP.SystemName)
					if r == "" {
						if strings.Contains(hay, "switch") {
							r = "fortiswitch"
						} else {
							r = "firewall"
						}
					}
					role := "Firewall (FortiGate)"
					if r == "fortiswitch" {
						role = "FortiSwitch"
					}
					addIfNew(models.FortiDevice{
						Name:         nonEmpty(p.LLDP.SystemName, nonEmpty(model, p.LLDP.ManagementIP)),
						Role:         role,
						RoleKey:      r,
						Host:         p.LLDP.ManagementIP,
						MAC:          cm,
						Manufacturer: "Fortinet",
						Model:        nonEmpty(model, role),
						Status:       "Detected (LLDP)",
						ConnectedVia: portDesc,
					})
				}
			}
			for _, d := range p.Devices {
				hay := strings.ToLower(d.Vendor + " " + d.Model + " " + d.Hostname + " " + d.DeviceHint)
				if strings.Contains(hay, "forti") || oui.Lookup(d.MAC).Vendor == "Fortinet" {
					r, model := fingerprint.ParseFortinetModel(d.Model + " " + d.Hostname + " " + d.DeviceHint)
					if r == "" {
						if strings.Contains(hay, "switch") {
							r = "fortiswitch"
						} else {
							r = "firewall"
						}
					}
					role := "Firewall (FortiGate)"
					if r == "fortiswitch" {
						role = "FortiSwitch"
					}
					addIfNew(models.FortiDevice{
						Name:         nonEmpty(d.Hostname, nonEmpty(model, d.PrimaryIP)),
						Role:         role,
						RoleKey:      r,
						Host:         d.PrimaryIP,
						MAC:          oui.NormalizeMAC(d.MAC),
						Manufacturer: "Fortinet",
						Model:        nonEmpty(model, role),
						Status:       "Detected (Network)",
						ConnectedVia: portDesc,
					})
				}
			}
		}
	}
	return out
}

var fortiSectionHeaders = []string{
	"Role", "IP", "Device", "Username", "Password",
	"Manufacturer", "Model", "MAC Address", "Status / Ports", "Notes",
}

func writeFortinetSection(f *excelize.File, sheet string, row int, fortiDevs []models.FortiDevice, opts models.ExportOptions, st *sheetStyles) int {
	if len(fortiDevs) == 0 {
		return row
	}
	// 1. Fortinet Section Banner
	_ = f.MergeCell(sheet, fmt.Sprintf("A%d", row), fmt.Sprintf("J%d", row))
	_ = f.SetCellValue(sheet, fmt.Sprintf("A%d", row), "FORTINET NETWORK MANAGEMENT  —  FIREWALL & FORTISWITCH")
	_ = f.SetCellStyle(sheet, fmt.Sprintf("A%d", row), fmt.Sprintf("J%d", row), st.fortiBanner)
	_ = f.SetRowHeight(sheet, row, 26)
	row++

	// 2. Column Headers
	_ = f.SetRowHeight(sheet, row, 21)
	for i, h := range fortiSectionHeaders {
		c := colCell(i+1, row)
		_ = f.SetCellValue(sheet, c, h)
		_ = f.SetCellStyle(sheet, c, c, st.header)
	}
	row++

	// 3. One clean row per Fortinet management device (Firewall first, then FortiSwitches)
	for _, fd := range fortiDevs {
		roleShort := "FortiSwitch"
		if fd.RoleKey == "firewall" {
			roleShort = "Firewall"
		} else if fd.Role != "" && fd.Role != "Firewall (FortiGate)" {
			roleShort = fd.Role
		}
		fUser, fPass := resolveCredsForRow("forti", "admin", opts.Credentials)
		statusStr := nonEmpty(fd.Status, "Detected")
		if fd.TotalPorts > 0 {
			statusStr = fmt.Sprintf("%d ports (%d up)", fd.TotalPorts, fd.ActivePorts)
			if fd.TotalPoEWatts > 0 {
				statusStr += fmt.Sprintf(" • %.1fW", fd.TotalPoEWatts)
			}
		}
		var noteParts []string
		if isCleanMetaVal(fd.Firmware) {
			noteParts = append(noteParts, "FW "+strings.TrimSpace(fd.Firmware))
		}
		if isCleanMetaVal(fd.SerialNumber) {
			noteParts = append(noteParts, "SN "+strings.TrimSpace(fd.SerialNumber))
		}
		if fd.ConnectedVia != "" {
			noteParts = append(noteParts, "Via "+fd.ConnectedVia)
		}
		if fd.Location != "" {
			noteParts = append(noteParts, fd.Location)
		}
		if fd.Notes != "" && !strings.Contains(strings.Join(noteParts, " "), fd.Notes) {
			noteParts = append(noteParts, fd.Notes)
		}
		vals := []string{
			roleShort,
			nonEmpty(fd.Host, "—"),
			nonEmpty(fd.Name, nonEmpty(fd.Model, roleShort)),
			fUser,
			fPass,
			"Fortinet",
			cleanSwitchModel(fd.Model, "Fortinet"),
			fd.MAC,
			statusStr,
			strings.Join(noteParts, " | "),
		}
		_ = f.SetRowHeight(sheet, row, 21)
		for i, v := range vals {
			c := colCell(i+1, row)
			_ = f.SetCellValue(sheet, c, v)
			if i == 1 || i == 7 {
				_ = f.SetCellStyle(sheet, c, c, st.fortiMono)
			} else {
				_ = f.SetCellStyle(sheet, c, c, st.fortiRow)
			}
		}
		row++
	}
	return row
}

// buildSectionedMapSheet creates the main single-sheet inventory with a dedicated
// Fortinet Network Management section (Firewall & FortiSwitch) at the top when present,
// followed by each managed switch's port-ordered section.
func buildSectionedMapSheet(f *excelize.File, sheet string, s *models.ScanSummary, opts models.ExportOptions, st *sheetStyles, owners *physicalOwnerIndex) {
	row := 1

	fortiDevs := resolveFortiDevicesForExport(s)
	var fortiSwitches, accessSwitches []models.SwitchResult
	for _, sw := range s.Switches {
		if isFortinetSwitch(sw) {
			fortiSwitches = append(fortiSwitches, sw)
		} else {
			accessSwitches = append(accessSwitches, sw)
		}
	}

	hasForti := len(fortiDevs) > 0 || len(fortiSwitches) > 0
	if hasForti {
		if len(fortiDevs) > 0 {
			row = writeFortinetSection(f, sheet, row, fortiDevs, opts, st)
			_ = f.SetRowHeight(sheet, row, 14)
			row++
		}
		for idx, sw := range fortiSwitches {
			row = writeSwitchSection(f, sheet, row, sw, opts, st, owners)
			if idx < len(fortiSwitches)-1 || len(accessSwitches) > 0 {
				_ = f.SetRowHeight(sheet, row, 14)
				row++
			}
		}
		if len(accessSwitches) > 0 {
			_ = f.MergeCell(sheet, fmt.Sprintf("A%d", row), fmt.Sprintf("J%d", row))
			_ = f.SetCellValue(sheet, fmt.Sprintf("A%d", row), "ACCESS & FIELD SWITCHES")
			_ = f.SetCellStyle(sheet, fmt.Sprintf("A%d", row), fmt.Sprintf("J%d", row), st.groupDivider)
			_ = f.SetRowHeight(sheet, row, 22)
			row++
		}
	}

	for idx, sw := range accessSwitches {
		row = writeSwitchSection(f, sheet, row, sw, opts, st, owners)
		if idx < len(accessSwitches)-1 {
			_ = f.SetRowHeight(sheet, row, 14)
			row++ // Clean blank separator row between switch sections
		}
	}

	widths := map[string]float64{
		"A": 13, // Port / Role
		"B": 16, // IP
		"C": 26, // Device
		"D": 13, // Username
		"E": 13, // Password
		"F": 20, // Manufacturer
		"G": 22, // Model
		"H": 19, // MAC Address
		"I": 16, // Speed / PoE / Status
		"J": 36, // Notes
	}
	for col, w := range widths {
		_ = f.SetColWidth(sheet, col, col, w)
	}
	setupLandscapePrint(f, sheet)
}

func writeSwitchSection(f *excelize.File, sheet string, row int, sw models.SwitchResult, opts models.ExportOptions, st *sheetStyles, owners *physicalOwnerIndex) int {
	isForti := isFortinetSwitch(sw)
	roleLabel := "Switch"
	if isForti {
		if sw.DeviceRole == "firewall" {
			roleLabel = "Firewall"
		} else {
			roleLabel = "FortiSwitch"
		}
	}

	// 1. Switch Section Title Banner (e.g. "FG-100F-CORE [Firewall] — Server Room" or "switch-a.1 — tower A")
	title := sw.Name
	if isForti {
		title = fmt.Sprintf("%s  [%s]", sw.Name, roleLabel)
	}
	if strings.TrimSpace(sw.Location) != "" {
		title = fmt.Sprintf("%s  —  %s", title, strings.TrimSpace(sw.Location))
	}
	hdrStyle := st.sectionHdr
	selfRowStyle := st.switchRow
	selfMonoStyle := st.switchMono
	credCat := "switch"
	if isForti {
		hdrStyle = st.fortiSectionHdr
		selfRowStyle = st.fortiRow
		selfMonoStyle = st.fortiMono
		credCat = "forti"
	}
	_ = f.MergeCell(sheet, fmt.Sprintf("A%d", row), fmt.Sprintf("J%d", row))
	_ = f.SetCellValue(sheet, fmt.Sprintf("A%d", row), title)
	_ = f.SetCellStyle(sheet, fmt.Sprintf("A%d", row), fmt.Sprintf("J%d", row), hdrStyle)
	_ = f.SetRowHeight(sheet, row, 25)
	row++

	// 2. Column Header Row repeated for this section
	_ = f.SetRowHeight(sheet, row, 21)
	for i, h := range sectionHeaders {
		c := colCell(i+1, row)
		_ = f.SetCellValue(sheet, c, h)
		_ = f.SetCellStyle(sheet, c, c, st.header)
	}
	row++

	// 3. Switch / Firewall Itself as Row 1 of the section
	mfg := nonEmpty(sw.Manufacturer, "Advice")
	if isForti {
		mfg = "Fortinet"
	}
	model := cleanSwitchModel(sw.Model, mfg)
	swNotes := buildSwitchNotes(sw)
	swSpeed := fmt.Sprintf("%d ports (%d up)", sw.TotalPorts, sw.ActivePorts)
	if !sw.Success {
		swSpeed = "FAILED"
		swNotes = sw.Error
	}
	swUser, swPass := resolveCredsForRow(credCat, sw.Username, opts.Credentials)
	swVals := []string{
		roleLabel,
		sw.Host,
		roleLabel,
		swUser,
		swPass,
		mfg,
		model,
		sw.BaseMAC,
		swSpeed,
		swNotes,
	}
	_ = f.SetRowHeight(sheet, row, 21)
	for i, v := range swVals {
		c := colCell(i+1, row)
		_ = f.SetCellValue(sheet, c, v)
		if !sw.Success && i == 8 {
			_ = f.SetCellStyle(sheet, c, c, st.cellErr)
		} else if i == 1 || i == 7 {
			_ = f.SetCellStyle(sheet, c, c, selfMonoStyle)
		} else {
			_ = f.SetCellStyle(sheet, c, c, selfRowStyle)
		}
	}
	row++

	if !sw.Success {
		return row
	}

	// 4. Connected Devices Arranged Strictly by Port Number (1, 2, 3, ...)
	ports := make([]models.PortInfo, len(sw.Ports))
	copy(ports, sw.Ports)
	sort.Slice(ports, func(i, j int) bool {
		if ports[i].PortNumber != ports[j].PortNumber {
			if ports[i].PortNumber == 0 {
				return false
			}
			if ports[j].PortNumber == 0 {
				return true
			}
			return ports[i].PortNumber < ports[j].PortNumber
		}
		return ports[i].Name < ports[j].Name
	})

	rowIdx := 0
	for _, p := range ports {
		portLabel := formatSectionPort(p)
		speedPoe := formatSpeedPoE(p)
		lldpNote := formatLLDPNote(p.LLDP)

		// Empty / unused port
		_, hasDirectLink := owners.directLinks[sw.ID+"|"+p.Name]
		if len(p.Devices) == 0 && !hasDirectLink {
			if !opts.IncludeEmptyPorts {
				continue
			}
			vals := []string{
				portLabel, "", "", "", "", "", "", "", speedPoe,
				joinNonEmpty(" | ", p.Description, lldpNote),
			}
			writeSectionRow(f, sheet, row, vals, st.cellMuted, st.cellMuted, false, false, st)
			row++
			rowIdx++
			continue
		}

		// Uplink / Wireless Link Port Handling:
		// 1) If a physical wireless link radio (Ubiquiti Wave Nano, MikroTik CubeG, Cambium, Siklu, etc.)
		//    is physically plugged into this switch port, ALWAYS show that link device as a normal row
		//    (even when pure switch-to-switch uplinks are hidden!).
		// 2) Pure switch-to-switch uplinks (no link radio in between) stay hidden by default when
		//    IncludeUplinks=false && IncludeUplinkMACs=false.
		if p.IsUplink {
			if dl, hasLink := owners.directLinks[sw.ID+"|"+p.Name]; hasLink && !opts.IncludeUplinkMACs {
				baseSt := st.cell
				monoSt := st.cellMono
				if rowIdx%2 == 1 {
					baseSt = st.cellAlt
					monoSt = st.cellMonoAlt
				}
				d := dl.device
				ipStr := d.PrimaryIP
				if len(d.IPs) > 1 {
					ipStr = strings.Join(d.IPs, ", ")
				}
				unmatched := ipStr == ""
				if unmatched {
					ipStr = "Unmatched"
				}
				devLabel, mfgLabel, modelLabel := deriveLinkDeviceColumns(p, d, dl.viaLLDP)
				dUser, dPass := resolveCredsForRow(classifyCredCategory(devLabel, mfgLabel, modelLabel), "", opts.Credentials)
				var noteParts []string
				if p.Description != "" && !isGenericPortAlias(p.Description) && !strings.EqualFold(p.Description, devLabel) {
					noteParts = append(noteParts, p.Description)
				}
				if d.Hostname != "" && !strings.EqualFold(d.Hostname, devLabel) && !strings.EqualFold(d.Hostname, modelLabel) && !strings.EqualFold(d.Hostname, "MikroTik") {
					noteParts = append(noteParts, d.Hostname)
				}
				if len(dl.remoteSwNames) == 1 {
					noteParts = append(noteParts, "Link -> "+dl.remoteSwNames[0])
				} else if len(dl.remoteSwNames) > 1 {
					noteParts = append(noteParts, fmt.Sprintf("Link -> %s (+%d sw)", dl.remoteSwNames[0], len(dl.remoteSwNames)-1))
				}
				if dl.viaLLDP && lldpNote != "" {
					noteParts = append(noteParts, lldpNote)
				}
				if len(p.Devices) > 1 {
					noteParts = append(noteParts, fmt.Sprintf("%d MACs", len(p.Devices)))
				}
				vals := []string{
					portLabel,
					ipStr,
					devLabel,
					dUser,
					dPass,
					mfgLabel,
					modelLabel,
					d.MAC,
					speedPoe,
					strings.Join(noteParts, " | "),
				}
				writeSectionRow(f, sheet, row, vals, baseSt, monoSt, false, unmatched, st)
				row++
				rowIdx++
				continue
			}

			if !opts.IncludeUplinks && !opts.IncludeUplinkMACs {
				continue
			}
			if !opts.IncludeUplinkMACs {
				uIP, uDev, uMfg, uModel, uMAC := resolveUplinkSummary(p)
				uUser, uPass := resolveCredsForRow(classifyCredCategory(uDev, uMfg, uModel), "", opts.Credentials)
				notes := joinNonEmpty(" | ", p.Description, lldpNote, fmt.Sprintf("%d MACs", len(p.Devices)))
				vals := []string{portLabel, uIP, uDev, uUser, uPass, uMfg, uModel, uMAC, speedPoe, notes}
				writeSectionRow(f, sheet, row, vals, st.cellUplink, st.cellUplinkM, true, false, st)
				row++
				rowIdx++
				continue
			}
		}

		// Normal connected device row(s) on this port (deduplicated against remote switches' physical access ports!)
		for _, d := range p.Devices {
			if owners.isRemoteTransitDevice(sw.ID, p, d) {
				continue
			}
			baseSt := st.cell
			monoSt := st.cellMono
			if rowIdx%2 == 1 {
				baseSt = st.cellAlt
				monoSt = st.cellMonoAlt
			}
			if p.IsUplink {
				baseSt = st.cellUplink
				monoSt = st.cellUplinkM
			}

			ipStr := d.PrimaryIP
			if len(d.IPs) > 1 {
				ipStr = strings.Join(d.IPs, ", ")
			}
			unmatched := ipStr == ""
			if unmatched {
				ipStr = "Unmatched"
			}

			devLabel, mfgLabel, modelLabel := deriveDeviceColumns(p, d)
			dUser, dPass := resolveCredsForRow(classifyCredCategory(devLabel, mfgLabel, modelLabel), "", opts.Credentials)
			var noteParts []string
			if p.Description != "" && !isGenericPortAlias(p.Description) && !strings.EqualFold(p.Description, devLabel) {
				noteParts = append(noteParts, p.Description)
			}
			if d.VLAN != "" && d.VLAN != "1" {
				noteParts = append(noteParts, "VLAN "+d.VLAN)
			}
			if lldpNote != "" {
				noteParts = append(noteParts, lldpNote)
			}
			vals := []string{
				portLabel,
				ipStr,
				devLabel,
				dUser,
				dPass,
				mfgLabel,
				modelLabel,
				d.MAC,
				speedPoe,
				strings.Join(noteParts, " | "),
			}
			writeSectionRow(f, sheet, row, vals, baseSt, monoSt, p.IsUplink, unmatched, st)
			row++
			rowIdx++
		}
	}

	return row
}

func writeSectionRow(f *excelize.File, sheet string, row int, vals []string, baseSt, monoSt int, isUplink, unmatched bool, st *sheetStyles) {
	_ = f.SetRowHeight(sheet, row, 20)
	for i, v := range vals {
		c := colCell(i+1, row)
		_ = f.SetCellValue(sheet, c, v)
		style := baseSt
		switch i {
		case 0: // Port
			style = monoSt
		case 1: // IP
			if unmatched {
				style = st.cellWarn
			} else {
				style = monoSt
			}
		case 7: // MAC
			style = monoSt
		case 8: // Speed / PoE
			if strings.Contains(v, "W") && !isUplink {
				style = st.cellPoE
			} else {
				style = monoSt
			}
		}
		_ = f.SetCellStyle(sheet, c, c, style)
	}
}

func formatSectionPort(p models.PortInfo) string {
	if p.PortNumber > 0 {
		if p.MediaType == "SFP" {
			return fmt.Sprintf("%d (SFP)", p.PortNumber)
		}
		return strconv.Itoa(p.PortNumber)
	}
	return p.Name
}

func formatSpeedPoE(p models.PortInfo) string {
	sp := nonEmpty(p.SpeedLabel, p.OperStatus)
	if p.PoEWatts > 0 {
		return fmt.Sprintf("%s • %.1fW", sp, p.PoEWatts)
	}
	if p.PoEActive {
		return sp + " • PoE"
	}
	return sp
}

func formatLLDPNote(n *models.LLDPNeighbor) string {
	if n == nil {
		return ""
	}
	label := nonEmpty(n.SystemName, n.ManagementIP)
	if label == "" {
		return ""
	}
	if n.RemotePort != "" {
		return fmt.Sprintf("LLDP: %s [%s]", label, n.RemotePort)
	}
	return "LLDP: " + label
}

func resolveUplinkSummary(p models.PortInfo) (ip, device, mfg, model, mac string) {
	device = "Uplink"
	if p.LLDP != nil {
		if p.LLDP.ManagementIP != "" {
			ip = p.LLDP.ManagementIP
		}
		if p.LLDP.SystemName != "" {
			device = "Uplink -> " + p.LLDP.SystemName
		}
		if m := oui.NormalizeMAC(p.LLDP.ChassisID); m != "" {
			mac = m
			// Look up exact direct LLDP neighbor in p.Devices before falling back to arbitrary devices
			for _, raw := range p.Devices {
				if oui.NormalizeMAC(raw.MAC) == m {
					d := enrichDeviceOUI(raw)
					if ip == "" && d.PrimaryIP != "" {
						ip = d.PrimaryIP
					}
					if mfg == "" {
						mfg = cleanVendorName(d.Vendor)
					}
					if model == "" && d.Model != "" {
						model = d.Model
					}
					if device == "Uplink" && d.Hostname != "" {
						device = "Uplink -> " + d.Hostname
					}
					break
				}
			}
			if mfg == "" {
				v := oui.Lookup(m)
				mfg = cleanVendorName(v.Vendor)
			}
		}
		if model == "" && p.LLDP.SystemDesc != "" {
			model = extractShortModelFromDesc(p.LLDP.SystemDesc)
		}
	}
	if ip == "" && len(p.Devices) > 0 {
		for _, raw := range p.Devices {
			d := enrichDeviceOUI(raw)
			if d.PrimaryIP != "" && (strings.Contains(strings.ToLower(d.DeviceHint), "switch") || strings.Contains(strings.ToLower(d.DeviceHint), "router") || strings.Contains(strings.ToLower(d.DeviceHint), "firewall")) {
				ip = d.PrimaryIP
				mac = d.MAC
				mfg = cleanVendorName(d.Vendor)
				if device == "Uplink" && d.Hostname != "" {
					device = "Uplink -> " + d.Hostname
				}
				break
			}
		}
	}
	if ip == "" {
		ip = fmt.Sprintf("(%d MACs)", len(p.Devices))
	}
	if mfg == "" && strings.HasPrefix(strings.ToLower(device), "uplink -> switch-") {
		mfg = "Advice"
	}
	return ip, device, mfg, model, mac
}

func deriveLinkDeviceColumns(p models.PortInfo, raw models.ConnectedDevice, viaLLDP bool) (device, mfg, model string) {
	d := enrichDeviceOUI(raw)
	mfg = cleanVendorName(d.Vendor)
	model = strings.TrimSpace(d.Model)
	if model == "" && viaLLDP && p.LLDP != nil && p.LLDP.SystemDesc != "" {
		model = extractShortModelFromDesc(p.LLDP.SystemDesc)
	}
	if strings.Contains(strings.ToLower(model), "mikrotik") || strings.Contains(strings.ToLower(model), "routeros ") {
		if cm := fingerprint.CleanMikroTikModel(model); cm != "" {
			model = cm
		}
	}
	if mfg == "" && viaLLDP && p.LLDP != nil {
		dl := strings.ToLower(p.LLDP.SystemDesc + " " + p.LLDP.SystemName)
		switch {
		case strings.Contains(dl, "mikrotik") || strings.Contains(dl, "routeros"):
			mfg = "MikroTik"
		case strings.Contains(dl, "ubiquiti") || strings.Contains(dl, "ubnt") || strings.Contains(dl, "airos") || strings.Contains(dl, "wave"):
			mfg = "Ubiquiti"
		}
	}

	if p.Description != "" && !isGenericPortAlias(p.Description) {
		device = p.Description
	} else if strings.EqualFold(mfg, "MikroTik") && model != "" && !fingerprint.IsMikroTikWirelessModel(model) &&
		(strings.HasPrefix(strings.ToLower(model), "rb4") || strings.HasPrefix(strings.ToLower(model), "ccr") || strings.HasPrefix(strings.ToLower(model), "hex")) {
		device = "Router"
	} else if d.DeviceHint != "" && !strings.EqualFold(d.DeviceHint, "Router") && !strings.EqualFold(d.DeviceHint, "Router / Switch") && !strings.EqualFold(d.DeviceHint, "Ubiquiti Device") {
		device = d.DeviceHint
	} else {
		device = "Wireless Link"
	}
	return device, mfg, model
}

func deriveDeviceColumns(p models.PortInfo, raw models.ConnectedDevice) (device, mfg, model string) {
	d := enrichDeviceOUI(raw)
	mfg = cleanVendorName(d.Vendor)
	model = strings.TrimSpace(d.Model)

	if strings.Contains(d.Vendor, "ADAM") || strings.HasPrefix(strings.ToUpper(model), "ADAM-") {
		mfg = "Advantech"
		if model == "" {
			model = "ADAM-6000"
		}
	}

	if device == "" {
		switch {
		case p.Description != "" && !isGenericPortAlias(p.Description):
			device = p.Description
		case d.DeviceHint != "":
			device = d.DeviceHint
		case d.Hostname != "":
			device = d.Hostname
		case p.LLDP != nil && p.LLDP.SystemName != "" && (oui.NormalizeMAC(p.LLDP.ChassisID) == "" || oui.NormalizeMAC(p.LLDP.ChassisID) == oui.NormalizeMAC(d.MAC)):
			device = p.LLDP.SystemName
		default:
			device = "Device"
		}
	}

	if model == "" && p.LLDP != nil && p.LLDP.SystemDesc != "" {
		cm := oui.NormalizeMAC(p.LLDP.ChassisID)
		if cm == "" || cm == oui.NormalizeMAC(d.MAC) {
			model = extractShortModelFromDesc(p.LLDP.SystemDesc)
		}
	}
	if strings.Contains(strings.ToLower(model), "mikrotik") || strings.Contains(strings.ToLower(model), "routeros ") {
		if cm := fingerprint.CleanMikroTikModel(model); cm != "" {
			model = cm
		}
	}
	return device, mfg, model
}

var genericAliasRe = regexp.MustCompile(`(?i)^(?:gi|ge|fa|fe|te|10g|eth|port|sfp)[\s]?\d+(?:/\d+){0,2}$`)

func isGenericPortAlias(desc string) bool {
	return genericAliasRe.MatchString(strings.TrimSpace(desc))
}

func cleanVendorName(v string) string {
	v = strings.TrimSpace(v)
	if v == "" || strings.EqualFold(v, "Unknown") {
		return ""
	}
	repl := map[string]string{
		"Advice Electronics": "Advice",
		"Advantech (ADAM)":   "Advantech",
		"Axis Communications": "Axis",
		"Dahua Technology":   "Dahua",
		"Ubiquiti Networks":  "Ubiquiti",
	}
	if short, ok := repl[v]; ok {
		return short
	}
	return v
}

func cleanSwitchModel(model, mfg string) string {
	m := strings.TrimSpace(model)
	for _, pref := range []string{mfg + " ", "Advice Electronics ", "Advice "} {
		if strings.HasPrefix(m, pref) {
			m = strings.TrimSpace(strings.TrimPrefix(m, pref))
		}
	}
	if !isCleanMetaVal(m) {
		return ""
	}
	return m
}

func extractShortModelFromDesc(desc string) string {
	d := strings.TrimSpace(strings.Split(desc, ",")[0])
	dl := strings.ToLower(d)
	if strings.Contains(dl, "mikrotik") || strings.Contains(dl, "routeros ") {
		if cm := fingerprint.CleanMikroTikModel(d); cm != "" {
			d = cm
		}
	}
	if len(d) > 48 {
		d = d[:48]
	}
	return d
}

func isCleanMetaVal(v string) bool {
	t := strings.TrimSpace(v)
	return t != "" && t != "<nil>" && !strings.EqualFold(t, "nil")
}

func buildSwitchNotes(sw models.SwitchResult) string {
	var parts []string
	if isCleanMetaVal(sw.Firmware) {
		parts = append(parts, "FW "+strings.TrimSpace(sw.Firmware))
	}
	if isCleanMetaVal(sw.SerialNumber) {
		parts = append(parts, "SN "+strings.TrimSpace(sw.SerialNumber))
	}
	if isCleanMetaVal(sw.Uptime) {
		parts = append(parts, "Up "+strings.TrimSpace(sw.Uptime))
	}
	return strings.Join(parts, " | ")
}

func joinNonEmpty(sep string, items ...string) string {
	var out []string
	for _, s := range items {
		if t := strings.TrimSpace(s); t != "" {
			out = append(out, t)
		}
	}
	return strings.Join(out, sep)
}

func buildOverviewSheet(f *excelize.File, sheet string, s *models.ScanSummary, st *sheetStyles) {
	_ = f.MergeCell(sheet, "A1", "M1")
	_ = f.SetCellValue(sheet, "A1", "PORTMAP STUDIO — SWITCH & PORT INVENTORY OVERVIEW")
	_ = f.SetCellStyle(sheet, "A1", "M1", st.titleBanner)
	_ = f.SetRowHeight(sheet, 1, 34)

	demoTag := ""
	if s.IsDemo {
		demoTag = "  [DEMO PREVIEW DATA]"
	}
	_ = f.MergeCell(sheet, "A2", "M2")
	_ = f.SetCellValue(sheet, "A2", fmt.Sprintf("Generated %s  |  Duration: %.1fs  |  ARP Table Size: %d entries%s",
		s.CompletedAt.Format("2006-01-02 15:04:05"), float64(s.DurationMs)/1000.0, s.ARPCacheSize, demoTag))
	_ = f.SetCellStyle(sheet, "A2", "M2", st.subBanner)
	_ = f.SetRowHeight(sheet, 2, 22)

	matchPct := 0.0
	matchLabel := fmt.Sprintf("%d / %d", s.AccessMatched, s.AccessDevices)
	if s.AccessDevices > 0 {
		matchPct = float64(s.AccessMatched) * 100.0 / float64(s.AccessDevices)
		matchLabel = fmt.Sprintf("%d / %d (%.0f%%)", s.AccessMatched, s.AccessDevices, matchPct)
	} else if s.TotalDevices > 0 {
		matchPct = float64(s.MatchedDevices) * 100.0 / float64(s.TotalDevices)
		matchLabel = fmt.Sprintf("%d / %d (%.0f%%)", s.MatchedDevices, s.TotalDevices, matchPct)
	}
	totalPoE := 0.0
	for _, sw := range s.Switches {
		totalPoE += sw.TotalPoEWatts
	}

	kpis := []struct {
		c1, c2, label, val string
	}{
		{"A", "B", "SWITCHES SCANNED", fmt.Sprintf("%d / %d", s.SuccessCount, s.TotalSwitches)},
		{"C", "D", "ACTIVE PORTS", fmt.Sprintf("%d / %d", s.ActivePorts, s.TotalPorts)},
		{"E", "F", "ACCESS DEVICES", fmt.Sprintf("%d (%d total MACs)", s.AccessDevices, s.TotalDevices)},
		{"G", "I", "ACCESS IP MATCH RATE", matchLabel},
		{"J", "K", "TOTAL PoE DRAW", fmt.Sprintf("%.1f W", totalPoE)},
		{"L", "M", "ARP ENTRIES", fmt.Sprintf("%d", s.ARPCacheSize)},
	}
	_ = f.SetRowHeight(sheet, 4, 18)
	_ = f.SetRowHeight(sheet, 5, 28)
	for _, k := range kpis {
		_ = f.MergeCell(sheet, k.c1+"4", k.c2+"4")
		_ = f.MergeCell(sheet, k.c1+"5", k.c2+"5")
		_ = f.SetCellValue(sheet, k.c1+"4", k.label)
		_ = f.SetCellValue(sheet, k.c1+"5", k.val)
		_ = f.SetCellStyle(sheet, k.c1+"4", k.c2+"4", st.kpiLabel)
		_ = f.SetCellStyle(sheet, k.c1+"5", k.c2+"5", st.kpiValue)
	}

	startRow := 7
	fortiDevs := resolveFortiDevicesForExport(s)
	if len(fortiDevs) > 0 {
		_ = f.MergeCell(sheet, fmt.Sprintf("A%d", startRow), fmt.Sprintf("M%d", startRow))
		_ = f.SetCellValue(sheet, fmt.Sprintf("A%d", startRow), "FORTINET NETWORK MANAGEMENT  —  FIREWALL & FORTISWITCH")
		_ = f.SetCellStyle(sheet, fmt.Sprintf("A%d", startRow), fmt.Sprintf("M%d", startRow), st.fortiBanner)
		_ = f.SetRowHeight(sheet, startRow, 24)
		startRow++

		fHeaders := []string{
			"Role", "Device Name", "Management IP", "Manufacturer", "Model",
			"Status", "Active Ports", "Total Ports", "PoE (W)",
			"Serial Number", "Firmware", "MAC Address", "Connected Via / Location",
		}
		_ = f.SetRowHeight(sheet, startRow, 22)
		for i, h := range fHeaders {
			cell := colCell(i+1, startRow)
			_ = f.SetCellValue(sheet, cell, h)
			_ = f.SetCellStyle(sheet, cell, cell, st.header)
		}
		startRow++

		for _, fd := range fortiDevs {
			_ = f.SetRowHeight(sheet, startRow, 21)
			poeStr := "—"
			if fd.TotalPoEWatts > 0 {
				poeStr = fmt.Sprintf("%.1f W", fd.TotalPoEWatts)
			}
			apStr := any("—")
			tpStr := any("—")
			if fd.TotalPorts > 0 {
				apStr = fd.ActivePorts
				tpStr = fd.TotalPorts
			}
			fVals := []any{
				nonEmpty(fd.Role, "Fortinet"),
				nonEmpty(fd.Name, fd.Model),
				nonEmpty(fd.Host, "—"),
				"Fortinet",
				cleanSwitchModel(fd.Model, "Fortinet"),
				nonEmpty(fd.Status, "Detected"),
				apStr,
				tpStr,
				poeStr,
				fd.SerialNumber,
				fd.Firmware,
				fd.MAC,
				joinNonEmpty(" | ", fd.ConnectedVia, fd.Location),
			}
			for c, v := range fVals {
				cell := colCell(c+1, startRow)
				_ = f.SetCellValue(sheet, cell, v)
				switch c {
				case 2, 9, 11:
					_ = f.SetCellStyle(sheet, cell, cell, st.fortiMono)
				case 5:
					if strings.Contains(strings.ToLower(fd.Status), "fail") || strings.Contains(strings.ToLower(fd.Status), "offline") {
						_ = f.SetCellStyle(sheet, cell, cell, st.cellErr)
					} else {
						_ = f.SetCellStyle(sheet, cell, cell, st.cellOk)
					}
				case 8:
					if fd.TotalPoEWatts > 0 {
						_ = f.SetCellStyle(sheet, cell, cell, st.cellPoE)
					} else {
						_ = f.SetCellStyle(sheet, cell, cell, st.fortiRow)
					}
				default:
					_ = f.SetCellStyle(sheet, cell, cell, st.fortiRow)
				}
			}
			startRow++
		}
		startRow++ // Clean gap before Scanned Switches table
	}

	headers := []string{
		"Switch Name", "Management IP", "Manufacturer", "Model", "Status",
		"Active Ports", "Total Ports", "Uplinks", "PoE (W)",
		"Access Devs", "Matched IPs", "Uptime", "Location",
	}
	_ = f.SetRowHeight(sheet, startRow, 24)
	for i, h := range headers {
		cell := colCell(i+1, startRow)
		_ = f.SetCellValue(sheet, cell, h)
		_ = f.SetCellStyle(sheet, cell, cell, st.titleBanner)
	}

	for idx, sw := range s.Switches {
		r := startRow + 1 + idx
		_ = f.SetRowHeight(sheet, r, 21)
		baseStyle := st.cell
		monoStyle := st.cellMono
		if idx%2 == 1 {
			baseStyle = st.cellAlt
			monoStyle = st.cellMonoAlt
		}

		statusTxt := "OK"
		statusStyle := st.cellOk
		if !sw.Success {
			statusTxt = "FAILED"
			statusStyle = st.cellErr
		}
		poeStr := "—"
		if sw.TotalPoEWatts > 0 {
			poeStr = fmt.Sprintf("%.1f W", sw.TotalPoEWatts)
		}

		vals := []any{
			sw.Name, sw.Host, nonEmpty(sw.Manufacturer, "Advice"), cleanSwitchModel(sw.Model, sw.Manufacturer), statusTxt,
			sw.ActivePorts, sw.TotalPorts, sw.UplinkPorts, poeStr,
			sw.AccessMACs, sw.AccessMatched, sw.Uptime, sw.Location,
		}
		for c, v := range vals {
			cell := colCell(c+1, r)
			_ = f.SetCellValue(sheet, cell, v)
			switch c {
			case 1:
				_ = f.SetCellStyle(sheet, cell, cell, monoStyle)
			case 4:
				_ = f.SetCellStyle(sheet, cell, cell, statusStyle)
			case 8:
				if sw.TotalPoEWatts > 0 {
					_ = f.SetCellStyle(sheet, cell, cell, st.cellPoE)
				} else {
					_ = f.SetCellStyle(sheet, cell, cell, baseStyle)
				}
			default:
				_ = f.SetCellStyle(sheet, cell, cell, baseStyle)
			}
		}
	}

	widths := map[string]float64{
		"A": 20, "B": 18, "C": 16, "D": 18, "E": 18,
		"F": 14, "G": 11, "H": 10, "I": 11, "J": 18,
		"K": 16, "L": 18, "M": 28,
	}
	for col, w := range widths {
		_ = f.SetColWidth(sheet, col, col, w)
	}
	_ = f.SetPanes(sheet, &excelize.Panes{Freeze: true, Split: false, YSplit: startRow, TopLeftCell: fmt.Sprintf("A%d", startRow+1)})
	setupLandscapePrint(f, sheet)
}

func buildSwitchSheet(f *excelize.File, sheet string, sw models.SwitchResult, opts models.ExportOptions, st *sheetStyles, owners *physicalOwnerIndex) {
	swOpts := opts
	swOpts.IncludeEmptyPorts = true // Individual switch tab acts as a complete 1..N patch-panel map
	writeSwitchSection(f, sheet, 1, sw, swOpts, st, owners)

	widths := map[string]float64{
		"A": 12, "B": 16, "C": 26, "D": 13, "E": 13,
		"F": 20, "G": 20, "H": 19, "I": 14, "J": 32,
	}
	for col, w := range widths {
		_ = f.SetColWidth(sheet, col, col, w)
	}
	_ = f.SetPanes(sheet, &excelize.Panes{Freeze: true, YSplit: 2, TopLeftCell: "A3"})
	setupLandscapePrint(f, sheet)
}

func buildDiagnosticsSheet(f *excelize.File, sheet string, s *models.ScanSummary, st *sheetStyles) {
	_ = f.MergeCell(sheet, "A1", "G1")
	_ = f.SetCellValue(sheet, "A1", "UNMATCHED MAC ADDRESSES & SCAN DIAGNOSTICS")
	_ = f.SetCellStyle(sheet, "A1", "G1", st.titleBanner)
	_ = f.SetRowHeight(sheet, 1, 28)

	headers := []string{"Category", "Switch", "Port", "MAC Address", "Vendor", "VLAN", "Detail / Recommended Fix"}
	_ = f.SetRowHeight(sheet, 3, 24)
	for i, h := range headers {
		c := colCell(i+1, 3)
		_ = f.SetCellValue(sheet, c, h)
		_ = f.SetCellStyle(sheet, c, c, st.header)
	}

	row := 4
	for _, sw := range s.Switches {
		if !sw.Success {
			vals := []string{"Switch Error", sw.Name, "—", "—", "—", "—", sw.Error}
			for i, v := range vals {
				c := colCell(i+1, row)
				_ = f.SetCellValue(sheet, c, v)
				_ = f.SetCellStyle(sheet, c, c, st.cellErr)
			}
			row++
			continue
		}
		for _, w := range sw.Warnings {
			vals := []string{"Warning", sw.Name, "—", "—", "—", "—", w}
			for i, v := range vals {
				c := colCell(i+1, row)
				_ = f.SetCellValue(sheet, c, v)
				_ = f.SetCellStyle(sheet, c, c, st.cellWarn)
			}
			row++
		}
		for _, p := range sw.Ports {
			if p.IsUplink {
				continue
			}
			for _, d := range p.Devices {
				if d.PrimaryIP == "" {
					vals := []string{
						"Unmatched MAC", sw.Name, formatSectionPort(p), d.MAC, cleanVendorName(d.Vendor), d.VLAN,
						"No IP found in local ARP/router ARP. Add Core Router ARP or sweep VLAN " + nonEmpty(d.VLAN, "1") + " subnet.",
					}
					for i, v := range vals {
						c := colCell(i+1, row)
						_ = f.SetCellValue(sheet, c, v)
						if i == 0 {
							_ = f.SetCellStyle(sheet, c, c, st.cellWarn)
						} else if i == 3 {
							_ = f.SetCellStyle(sheet, c, c, st.cellMono)
						} else {
							_ = f.SetCellStyle(sheet, c, c, st.cell)
						}
					}
					row++
				}
			}
		}
	}

	if row == 4 {
		_ = f.MergeCell(sheet, "A4", "G4")
		_ = f.SetCellValue(sheet, "A4", "All non-uplink MAC addresses were successfully matched to IP addresses with zero warnings.")
		_ = f.SetCellStyle(sheet, "A4", "G4", st.cellOk)
	}

	widths := map[string]float64{"A": 16, "B": 20, "C": 12, "D": 19, "E": 20, "F": 8, "G": 56}
	for col, w := range widths {
		_ = f.SetColWidth(sheet, col, col, w)
	}
	setupLandscapePrint(f, sheet)
}

func buildAvailableIPsSheet(f *excelize.File, sheet string, summary *models.ScanSummary, st *sheetStyles) {
	totalFree := 0
	totalUsed := 0
	for _, sub := range summary.Subnets {
		totalFree += sub.AvailableCount
		totalUsed += sub.UsedCount
	}

	maxCols := 7
	if len(summary.Subnets) > maxCols {
		maxCols = len(summary.Subnets)
	}
	lastCol := colName(maxCols)

	_ = f.MergeCell(sheet, "A1", lastCol+"1")
	_ = f.SetCellValue(sheet, "A1", "AVAILABLE / EMPTY IP ADDRESSES")
	_ = f.SetCellStyle(sheet, "A1", lastCol+"1", st.titleBanner)
	_ = f.SetRowHeight(sheet, 1, 28)

	_ = f.MergeCell(sheet, "A2", lastCol+"2")
	_ = f.SetCellValue(sheet, "A2", fmt.Sprintf("Generated %s  |  %d Subnet(s)  |  %d Available IPs  |  %d Used IPs",
		summary.CompletedAt.Format("2006-01-02 15:04"), len(summary.Subnets), totalFree, totalUsed))
	_ = f.SetCellStyle(sheet, "A2", lastCol+"2", st.subBanner)
	_ = f.SetRowHeight(sheet, 2, 20)

	// Section 1: Subnet Utilization Summary
	row := 4
	_ = f.MergeCell(sheet, fmt.Sprintf("A%d", row), fmt.Sprintf("G%d", row))
	_ = f.SetCellValue(sheet, fmt.Sprintf("A%d", row), "SUBNET SUMMARY")
	_ = f.SetCellStyle(sheet, fmt.Sprintf("A%d", row), fmt.Sprintf("G%d", row), st.sectionHdr)
	_ = f.SetRowHeight(sheet, row, 22)
	row++

	sumHeaders := []string{"Subnet (CIDR)", "Discovery Method", "Total Usable", "Used IPs", "Available IPs", "Utilization", "Free IP Ranges"}
	for i, h := range sumHeaders {
		c := colCell(i+1, row)
		_ = f.SetCellValue(sheet, c, h)
		_ = f.SetCellStyle(sheet, c, c, st.header)
	}
	_ = f.SetRowHeight(sheet, row, 21)
	row++

	for idx, sub := range summary.Subnets {
		method := "Observed (not swept)"
		if sub.Swept {
			method = "Active ARP Sweep"
		}
		utilPct := 0.0
		if sub.TotalUsable > 0 {
			utilPct = float64(sub.UsedCount) * 100.0 / float64(sub.TotalUsable)
		}
		rangeStrs := make([]string, 0, len(sub.FreeRanges))
		for _, r := range sub.FreeRanges {
			if r.Count == 1 {
				rangeStrs = append(rangeStrs, r.Start)
			} else {
				rangeStrs = append(rangeStrs, fmt.Sprintf("%s - %s (%d)", r.Start, r.End, r.Count))
			}
		}
		vals := []any{
			sub.CIDR,
			method,
			sub.TotalUsable,
			sub.UsedCount,
			sub.AvailableCount,
			fmt.Sprintf("%.1f%%", utilPct),
			strings.Join(rangeStrs, ", "),
		}
		baseStyle := st.cell
		monoStyle := st.cellMono
		if idx%2 == 1 {
			baseStyle = st.cellAlt
			monoStyle = st.cellMonoAlt
		}
		for i, v := range vals {
			c := colCell(i+1, row)
			_ = f.SetCellValue(sheet, c, v)
			switch i {
			case 0, 6:
				_ = f.SetCellStyle(sheet, c, c, monoStyle)
			case 2, 3, 5:
				_ = f.SetCellStyle(sheet, c, c, st.cellCenter)
			case 4:
				_ = f.SetCellStyle(sheet, c, c, st.cellOk)
			default:
				_ = f.SetCellStyle(sheet, c, c, baseStyle)
			}
		}
		_ = f.SetRowHeight(sheet, row, 20)
		row++
	}

	// Section 2: Side-by-side Available IP Lists (one column per subnet for easy copy/paste)
	row += 2
	listLastCol := colName(len(summary.Subnets))
	if len(summary.Subnets) < 7 {
		listLastCol = "G"
	}
	_ = f.MergeCell(sheet, fmt.Sprintf("A%d", row), fmt.Sprintf("%s%d", listLastCol, row))
	_ = f.SetCellValue(sheet, fmt.Sprintf("A%d", row), "EMPTY / AVAILABLE IP ADDRESSES BY SUBNET (SORTED)")
	_ = f.SetCellStyle(sheet, fmt.Sprintf("A%d", row), fmt.Sprintf("%s%d", listLastCol, row), st.sectionHdr)
	_ = f.SetRowHeight(sheet, row, 22)
	row++

	maxAvail := 0
	for i, sub := range summary.Subnets {
		c := colCell(i+1, row)
		_ = f.SetCellValue(sheet, c, fmt.Sprintf("%s (%d free)", sub.CIDR, sub.AvailableCount))
		_ = f.SetCellStyle(sheet, c, c, st.header)
		if len(sub.AvailableIPs) > maxAvail {
			maxAvail = len(sub.AvailableIPs)
		}
	}
	_ = f.SetRowHeight(sheet, row, 21)
	row++

	for rIdx := 0; rIdx < maxAvail; rIdx++ {
		monoStyle := st.cellMono
		if rIdx%2 == 1 {
			monoStyle = st.cellMonoAlt
		}
		for sIdx, sub := range summary.Subnets {
			if rIdx < len(sub.AvailableIPs) {
				c := colCell(sIdx+1, row+rIdx)
				_ = f.SetCellValue(sheet, c, sub.AvailableIPs[rIdx])
				_ = f.SetCellStyle(sheet, c, c, monoStyle)
			}
		}
		_ = f.SetRowHeight(sheet, row+rIdx, 18)
	}

	widths := map[string]float64{"A": 22, "B": 22, "C": 16, "D": 16, "E": 16, "F": 16, "G": 56}
	for i := 8; i <= maxCols; i++ {
		widths[colName(i)] = 22
	}
	for col, w := range widths {
		_ = f.SetColWidth(sheet, col, col, w)
	}
	setupLandscapePrint(f, sheet)
}

var invalidSheetChars = regexp.MustCompile(`[\\/*?:\[\]]`)

func uniqueSheetName(raw string, used map[string]bool) string {
	clean := invalidSheetChars.ReplaceAllString(strings.TrimSpace(raw), "_")
	if clean == "" {
		clean = "Switch"
	}
	if len(clean) > 31 {
		clean = clean[:31]
	}
	cand := clean
	for n := 2; used[strings.ToLower(cand)]; n++ {
		sfx := fmt.Sprintf("_%d", n)
		maxBase := 31 - len(sfx)
		base := clean
		if len(base) > maxBase {
			base = base[:maxBase]
		}
		cand = base + sfx
	}
	used[strings.ToLower(cand)] = true
	return cand
}

func colName(n int) string {
	s, _ := excelize.ColumnNumberToName(n)
	return s
}

func colCell(col, row int) string {
	return fmt.Sprintf("%s%d", colName(col), row)
}

func nonEmpty(v, fb string) string {
	if strings.TrimSpace(v) == "" {
		return fb
	}
	return v
}

func setupLandscapePrint(f *excelize.File, sheet string) {
	orient := "landscape"
	fitW := 1
	fitH := 0
	_ = f.SetPageLayout(sheet, &excelize.PageLayoutOptions{
		Orientation: &orient,
		FitToWidth:  &fitW,
		FitToHeight: &fitH,
	})
	fit := true
	_ = f.SetSheetProps(sheet, &excelize.SheetPropsOptions{
		FitToPage: &fit,
	})
}

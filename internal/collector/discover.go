package collector

import (
	"context"
	"net"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/gosnmp/gosnmp"

	"adviceportmap/internal/discovery"
	"adviceportmap/internal/models"
)

// DiscoverSwitches sweeps the given CIDR subnet(s) via Win32 SendARP and probes each live host
// via SNMP to automatically identify Advice and other managed network switches.
func DiscoverSwitches(ctx context.Context, cidrs []string, community string) []models.DiscoveredSwitch {
	if strings.TrimSpace(community) == "" {
		community = "public"
	}

	// Parallel SendARP sweep across requested subnets
	var (
		arpMu   sync.Mutex
		arpList []models.ARPEntry
		seenIP  = make(map[string]bool)
		wg      sync.WaitGroup
		sem     = make(chan struct{}, 4)
	)
	for _, rawCIDR := range cidrs {
		c := strings.TrimSpace(rawCIDR)
		if c == "" {
			continue
		}
		wg.Add(1)
		go func(cidr string) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			entries, err := discovery.SweepSubnetARP(ctx, cidr, nil)
			if err != nil {
				return
			}
			arpMu.Lock()
			for _, e := range entries {
				if !seenIP[e.IP] {
					seenIP[e.IP] = true
					arpList = append(arpList, e)
				}
			}
			arpMu.Unlock()
		}(c)
	}
	wg.Wait()

	// Also check local Windows ARP cache in case switches are already cached on another /24 in a /16
	if cached, err := discovery.ReadLocalARPTable(ctx); err == nil {
		for _, e := range cached {
			if !seenIP[e.IP] {
				seenIP[e.IP] = true
				arpList = append(arpList, e)
			}
		}
	}

	// Probe all discovered hosts in parallel via fast SNMP Get
	var (
		resMu  sync.Mutex
		found  []models.DiscoveredSwitch
		pWG    sync.WaitGroup
		pSem   = make(chan struct{}, 32)
	)
	for _, entry := range arpList {
		pWG.Add(1)
		go func(e models.ARPEntry) {
			defer pWG.Done()
			pSem <- struct{}{}
			defer func() { <-pSem }()
			if ctx.Err() != nil {
				return
			}
			if sw, ok := probeSNMPSwitch(ctx, e.IP, e.MAC, community); ok {
				resMu.Lock()
				found = append(found, sw)
				resMu.Unlock()
			}
		}(entry)
	}
	pWG.Wait()

	sort.Slice(found, func(i, j int) bool {
		roleRank := func(r string) int {
			switch r {
			case "firewall":
				return 0
			case "fortiswitch":
				return 1
			default:
				return 2
			}
		}
		ri, rj := roleRank(found[i].DeviceRole), roleRank(found[j].DeviceRole)
		if ri != rj {
			return ri < rj
		}
		return compareIPv4(found[i].Host, found[j].Host)
	})
	return found
}

func probeSNMPSwitch(ctx context.Context, ip, mac, community string) (models.DiscoveredSwitch, bool) {
	g := &gosnmp.GoSNMP{
		Target:    ip,
		Port:      161,
		Community: community,
		Version:   gosnmp.Version2c,
		Timeout:   900 * time.Millisecond,
		Retries:   0,
		Context:   ctx,
	}
	if err := g.Connect(); err != nil {
		return models.DiscoveredSwitch{}, false
	}
	defer g.Conn.Close()

	res, err := g.Get([]string{oidSysDescr, oidSysObjectID, oidSysName, oidSysLocation})
	if err != nil || len(res.Variables) == 0 {
		return models.DiscoveredSwitch{}, false
	}

	var sysDescr, sysObjID, sysName, sysLoc string
	for _, pdu := range res.Variables {
		switch pdu.Name {
		case oidSysDescr:
			sysDescr = pduString(pdu)
		case oidSysObjectID:
			sysObjID = pduString(pdu)
		case oidSysName:
			sysName = pduString(pdu)
		case oidSysLocation:
			sysLoc = pduString(pdu)
		}
	}
	if sysDescr == "" && sysObjID == "" {
		return models.DiscoveredSwitch{}, false
	}

	// Check if it's a Fortinet core device (FortiGate Firewall / FortiSwitch) or a managed switch
	// (skipping printers, ADAM I/O modules, and Windows PCs).
	dl := strings.ToLower(sysDescr)
	isForti := isFortinetSysObjID(sysObjID) ||
		IsFortinetMAC(mac) ||
		strings.Contains(dl, "fortigate") ||
		strings.Contains(dl, "fortiswitch") ||
		strings.Contains(dl, "fortinet") ||
		strings.Contains(dl, "fortios")

	isSwitch := isForti ||
		strings.HasPrefix(mac, "54:A4:93") ||
		strings.HasPrefix(sysObjID, ".1.3.6.1.4.1.5205.") ||
		strings.Contains(dl, "switch") ||
		strings.Contains(dl, "advice") ||
		strings.Contains(dl, "adv-sw") ||
		strings.Contains(dl, "poe+") ||
		strings.Contains(dl, "gs110") ||
		strings.Contains(dl, "aruba") ||
		strings.Contains(dl, "procurve") ||
		strings.Contains(dl, "catalyst") ||
		strings.Contains(dl, "edgecore") ||
		strings.Contains(dl, "planet")

	if !isSwitch {
		return models.DiscoveredSwitch{}, false
	}

	model, _ := extractModelFirmware(sysDescr)
	mfg := ""
	role := "switch"

	if isForti {
		mfg = "Fortinet"
		serial := ""
		if fr, ferr := g.Get([]string{oidFnSysSerial, oidFsSysSerial, oidFgSysVersion, oidFsSysVersion}); ferr == nil {
			for _, pdu := range fr.Variables {
				val := pduString(pdu)
				if val == "" {
					continue
				}
				switch pdu.Name {
				case oidFnSysSerial, oidFsSysSerial:
					if serial == "" {
						serial = val
					}
				case oidFsSysVersion:
					role = "fortiswitch"
				case oidFgSysVersion:
					if role == "switch" {
						role = "firewall"
					}
				}
			}
		}
		r, m := classifyFortinetSNMP(sysObjID, sysDescr, serial, sysName)
		role = r
		model = m
	} else if strings.HasPrefix(sysObjID, ".1.3.6.1.4.1.5205.") {
		mfg = "Advice"
		mOID := sysObjID + ".1.1.1.2.0"
		if er, eerr := g.Get([]string{mOID}); eerr == nil && len(er.Variables) > 0 {
			if m := pduString(er.Variables[0]); m != "" && !strings.Contains(strings.ToLower(m), "nosuch") {
				model = "Advice " + m
			}
		}
	}

	name := sysName
	if name == "" {
		lastOct := ip[strings.LastIndex(ip, ".")+1:]
		switch role {
		case "firewall":
			name = "FG-" + lastOct
		case "fortiswitch":
			name = "FSW-" + lastOct
		default:
			name = "SW-" + lastOct
		}
	}

	return models.DiscoveredSwitch{
		Host:         ip,
		Name:         name,
		MAC:          mac,
		Manufacturer: mfg,
		DeviceRole:   role,
		Model:        model,
		Location:     sysLoc,
		SysDescr:     sysDescr,
		ProtocolHint: "snmp",
	}, true
}

func compareIPv4(a, b string) bool {
	pa := net.ParseIP(a).To4()
	pb := net.ParseIP(b).To4()
	if pa == nil || pb == nil {
		return a < b
	}
	for i := 0; i < 4; i++ {
		if pa[i] != pb[i] {
			return pa[i] < pb[i]
		}
	}
	return false
}

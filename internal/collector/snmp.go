package collector

import (
	"context"
	"encoding/binary"
	"fmt"
	"net"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/gosnmp/gosnmp"

	"adviceportmap/internal/models"
	"adviceportmap/internal/oui"
)

// Standard SNMP OIDs supported by Advice (ADV-SWM), Planet, Edgecore, Cisco, HP, Realtek & Vitesse switches.
const (
	oidSysDescr            = ".1.3.6.1.2.1.1.1.0"
	oidSysObjectID         = ".1.3.6.1.2.1.1.2.0"
	oidSysUpTime           = ".1.3.6.1.2.1.1.3.0"
	oidSysName             = ".1.3.6.1.2.1.1.5.0"
	oidSysLocation         = ".1.3.6.1.2.1.1.6.0"
	oidEntSoftRev          = ".1.3.6.1.2.1.47.1.1.1.1.10.1"
	oidEntSerialNum        = ".1.3.6.1.2.1.47.1.1.1.1.11.1"
	oidEntModelName        = ".1.3.6.1.2.1.47.1.1.1.1.13.1"
	oidIfDescr             = ".1.3.6.1.2.1.2.2.1.2"
	oidIfType              = ".1.3.6.1.2.1.2.2.1.3"
	oidIfSpeed             = ".1.3.6.1.2.1.2.2.1.5"
	oidIfAdminStatus       = ".1.3.6.1.2.1.2.2.1.7"
	oidIfOperStatus        = ".1.3.6.1.2.1.2.2.1.8"
	oidIfName              = ".1.3.6.1.2.1.31.1.1.1.1"
	oidIfHighSpeed         = ".1.3.6.1.2.1.31.1.1.1.15"
	oidIfAlias             = ".1.3.6.1.2.1.31.1.1.1.18"
	oidBridgeAddress       = ".1.3.6.1.2.1.17.1.1.0"
	oidDot1dBasePortIfIdx  = ".1.3.6.1.2.1.17.1.4.1.2"
	oidDot1dTpFdbPort      = ".1.3.6.1.2.1.17.4.3.1.2"
	oidDot1dTpFdbStatus    = ".1.3.6.1.2.1.17.4.3.1.3"
	oidDot1qTpFdbPort      = ".1.3.6.1.2.1.17.7.1.2.2.1.2"
	oidDot1qTpFdbStatus    = ".1.3.6.1.2.1.17.7.1.2.2.1.3"
	oidDot1qPvid           = ".1.3.6.1.2.1.17.7.1.4.5.1.1"
	oidIPNetToMediaPhys    = ".1.3.6.1.2.1.4.22.1.2"
	oidIPNetToPhysicalPhys = ".1.3.6.1.2.1.4.35.1.4"
	oidPethPsePortAdmin    = ".1.3.6.1.2.1.105.1.1.1.3"
	oidPethPsePortDetect   = ".1.3.6.1.2.1.105.1.1.1.6"
	oidLldpLocPortID       = ".1.0.8802.1.1.2.1.3.7.1.3"
	oidLldpRemChassisID    = ".1.0.8802.1.1.2.1.4.1.1.5"
	oidLldpRemPortID       = ".1.0.8802.1.1.2.1.4.1.1.7"
	oidLldpRemSysName      = ".1.0.8802.1.1.2.1.4.1.1.9"
	oidLldpRemSysDesc      = ".1.0.8802.1.1.2.1.4.1.1.10"
	oidLldpRemManAddrIfID  = ".1.0.8802.1.1.2.1.4.2.1.4"
)

type RawSwitchData struct {
	ProtocolUsed         string
	DeviceRole           string // "firewall", "fortiswitch", "switch"
	IsFortinet           bool
	SysName              string
	SysDescr             string
	Model                string
	Firmware             string
	SerialNumber         string
	Uptime               string
	BaseMAC              string
	Location             string
	PoEBudgetWatts       float64
	Ports                []models.PortInfo
	MACs                 []RawMACEntry
	LLDP                 []models.LLDPNeighbor
	ARPEntries           []models.ARPEntry
	ManagedFortiSwitches []models.FortiDevice
	Warnings             []string
}

func buildSNMPClient(host string, port int, ver models.SNMPVersion, community, v3User, v3Auth, v3AuthKey, v3Priv, v3PrivKey string, timeout time.Duration) *gosnmp.GoSNMP {
	if port <= 0 {
		port = 161
	}
	if community == "" {
		community = "public"
	}
	client := &gosnmp.GoSNMP{
		Target:             host,
		Port:               uint16(port),
		Community:          community,
		Timeout:            timeout,
		Retries:            1,
		MaxOids:            40,
		ExponentialTimeout: false,
	}

	switch ver {
	case models.SNMPv1:
		client.Version = gosnmp.Version1
	case models.SNMPv3:
		client.Version = gosnmp.Version3
		client.SecurityModel = gosnmp.UserSecurityModel
		sec := &gosnmp.UsmSecurityParameters{
			UserName: v3User,
		}
		flags := gosnmp.NoAuthNoPriv
		if v3AuthKey != "" {
			flags = gosnmp.AuthNoPriv
			sec.AuthenticationPassphrase = v3AuthKey
			switch strings.ToUpper(v3Auth) {
			case "MD5":
				sec.AuthenticationProtocol = gosnmp.MD5
			case "SHA256":
				sec.AuthenticationProtocol = gosnmp.SHA256
			default:
				sec.AuthenticationProtocol = gosnmp.SHA
			}
		}
		if v3PrivKey != "" && flags == gosnmp.AuthNoPriv {
			flags = gosnmp.AuthPriv
			sec.PrivacyPassphrase = v3PrivKey
			switch strings.ToUpper(v3Priv) {
			case "DES":
				sec.PrivacyProtocol = gosnmp.DES
			case "AES256":
				sec.PrivacyProtocol = gosnmp.AES256
			default:
				sec.PrivacyProtocol = gosnmp.AES
			}
		}
		client.MsgFlags = flags
		client.SecurityParameters = sec
	default:
		client.Version = gosnmp.Version2c
	}
	return client
}

// CollectSwitchSNMP queries an Advice / standard managed switch via SNMPv1/v2c/v3.
func CollectSwitchSNMP(ctx context.Context, target models.SwitchTarget, timeout time.Duration, logf func(string)) (*RawSwitchData, error) {
	if timeout <= 0 {
		timeout = 8 * time.Second
	}
	snmpTimeout := 3 * time.Second
	if timeout < snmpTimeout {
		snmpTimeout = timeout
	}
	client := buildSNMPClient(
		target.Host, target.SNMPPort, target.SNMPVersion, target.SNMPCommunity,
		target.SNMPv3User, target.SNMPv3Auth, target.SNMPv3AuthKey, target.SNMPv3Priv, target.SNMPv3PrivKey,
		snmpTimeout,
	)
	client.Context = ctx

	if err := client.Connect(); err != nil {
		return nil, fmt.Errorf("SNMP connect failed: %w", err)
	}
	defer client.Conn.Close()

	// Verify connectivity by fetching basic system OIDs
	sysRes, err := client.Get([]string{oidSysDescr, oidSysObjectID, oidSysUpTime, oidSysName, oidSysLocation})
	if err != nil {
		return nil, fmt.Errorf("SNMP query failed (check community/v3 credentials & SNMP enabled): %w", err)
	}

	data := &RawSwitchData{
		ProtocolUsed: "SNMPv" + defaultStr(string(target.SNMPVersion), "2c"),
	}
	var sysObjID string
	for _, pdu := range sysRes.Variables {
		switch pdu.Name {
		case oidSysDescr:
			data.SysDescr = pduString(pdu)
		case oidSysObjectID:
			sysObjID = pduString(pdu)
		case oidSysName:
			data.SysName = pduString(pdu)
		case oidSysLocation:
			data.Location = pduString(pdu)
		case oidSysUpTime:
			if ticks := gosnmp.ToBigInt(pdu.Value).Int64(); ticks > 0 {
				data.Uptime = formatUptime(ticks)
			}
		}
	}
	data.Model, data.Firmware = extractModelFirmware(data.SysDescr)

	// Query Advice/KTI/SparX enterprise sysinfo (.1.3.6.1.4.1.5205.*) & standard ENTITY-MIB for exact model/firmware/serial
	if strings.HasPrefix(sysObjID, ".1.3.6.1.4.1.5205.") {
		mOID := sysObjID + ".1.1.1.2.0"
		fwOID := sysObjID + ".1.1.1.10.0"
		snOID := sysObjID + ".1.1.1.13.0"
		if er, eerr := client.Get([]string{mOID, fwOID, snOID}); eerr == nil {
			for _, pdu := range er.Variables {
				val := pduString(pdu)
				if val == "" || strings.Contains(strings.ToLower(val), "nosuch") {
					continue
				}
				switch pdu.Name {
				case mOID:
					data.Model = "Advice " + val
				case fwOID:
					if fields := strings.Fields(val); len(fields) > 0 {
						data.Firmware = fields[0]
					}
				case snOID:
					data.SerialNumber = val
				}
			}
		}
	}
	// Query Fortinet enterprise MIB (.1.3.6.1.4.1.12356.*) for FortiGate / FortiSwitch serial, firmware, model & FortiLink switches
	if isFortinetSysObjID(sysObjID) || strings.Contains(strings.ToLower(data.SysDescr), "forti") {
		collectFortinetSNMPInfo(client, sysObjID, data)
	}

	if data.Firmware == "" || data.Model == "" {
		if er, eerr := client.Get([]string{oidEntSoftRev, oidEntModelName, oidEntSerialNum}); eerr == nil {
			for _, pdu := range er.Variables {
				val := pduString(pdu)
				if val == "" || strings.Contains(strings.ToLower(val), "nosuch") || val == "None" {
					continue
				}
				switch pdu.Name {
				case oidEntSoftRev:
					if data.Firmware == "" {
						data.Firmware = val
					}
					// e.g. "GIS8UP2X360 (standalone) v8.90.1730"
					if strings.HasPrefix(data.Model, "Industrial ") {
						parts := strings.Fields(val)
						if len(parts) > 0 {
							data.Model = "Advice " + parts[0]
						}
					}
				case oidEntSerialNum:
					if data.SerialNumber == "" && !strings.HasPrefix(strings.ToLower(val), "system mac") {
						data.SerialNumber = val
					}
				}
			}
		}
	}

	if macRes, err := client.Get([]string{oidBridgeAddress}); err == nil && len(macRes.Variables) > 0 {
		data.BaseMAC = pduMAC(macRes.Variables[0])
	}
	if data.BaseMAC == "" {
		data.BaseMAC = walkFirstPhysicalMAC(client)
	}
	if !data.IsFortinet && IsFortinetMAC(data.BaseMAC) {
		collectFortinetSNMPInfo(client, sysObjID, data)
	}

	if logf != nil {
		logf(fmt.Sprintf("SNMP connected to %s (%s)", target.Host, defaultStr(data.SysName, data.Model)))
	}

	// 1. Walk physical interfaces (IF-MIB)
	ifDescr := walkIntMapStr(client, oidIfDescr)
	ifName := walkIntMapStr(client, oidIfName)
	ifAlias := walkIntMapStr(client, oidIfAlias)
	ifType := walkIntMapInt(client, oidIfType)
	ifAdmin := walkIntMapInt(client, oidIfAdminStatus)
	ifOper := walkIntMapInt(client, oidIfOperStatus)
	ifSpeed := walkIntMapInt64(client, oidIfSpeed)
	ifHighSpeed := walkIntMapInt64(client, oidIfHighSpeed)

	// BridgePort -> IfIndex mapping
	bridgeToIf := walkIntMapInt(client, oidDot1dBasePortIfIdx)
	ifToBridge := make(map[int]int)
	for bp, ifIdx := range bridgeToIf {
		ifToBridge[ifIdx] = bp
	}

	// Native VLAN PVID per bridge port
	pvidByBridge := walkIntMapInt(client, oidDot1qPvid)

	// PoE admin & detect status (standard POWER-ETHERNET-MIB + Advice enterprise .5205 PoE MIB!)
	poeAdmin := walkLastIndexInt(client, oidPethPsePortAdmin)
	poeDetect := walkLastIndexInt(client, oidPethPsePortDetect)
	advicePoEWatts := make(map[int]float64)
	advicePoECurrent := make(map[int]int)
	advicePoEStatus := make(map[int]string)

	if strings.HasPrefix(sysObjID, ".1.3.6.1.4.1.5205.") {
		// Advice / KTI / Wonders enterprise PoE table (<sysObjectID>.2.13.1.1.1.*)
		// Use SNMP Walk (GetNext) because BulkWalk can skip sparse enterprise tables on SparX switches.
		_ = client.Walk(sysObjID+".2.13.1.1.1.5", func(pdu gosnmp.SnmpPDU) error {
			if idx := lastOIDInt(pdu.Name); idx > 0 {
				if w, ok := parseNumberPrefix(pduString(pdu)); ok {
					advicePoEWatts[idx] = w
				}
			}
			return nil
		})
		_ = client.Walk(sysObjID+".2.13.1.1.1.6", func(pdu gosnmp.SnmpPDU) error {
			if idx := lastOIDInt(pdu.Name); idx > 0 {
				if ma, ok := parseNumberPrefix(pduString(pdu)); ok {
					advicePoECurrent[idx] = int(ma)
				}
			}
			return nil
		})
		_ = client.Walk(sysObjID+".2.13.1.1.1.8", func(pdu gosnmp.SnmpPDU) error {
			if idx := lastOIDInt(pdu.Name); idx > 0 {
				advicePoEStatus[idx] = pduString(pdu)
			}
			return nil
		})
		if bRes, bErr := client.Get([]string{sysObjID + ".2.13.5.4.1.3.1"}); bErr == nil && len(bRes.Variables) > 0 {
			if bw := gosnmp.ToBigInt(bRes.Variables[0].Value).Int64(); bw > 0 && bw < 10000 {
				data.PoEBudgetWatts = float64(bw)
			}
		}
	}

	// Build physical port list
	ifIndices := make([]int, 0, len(ifDescr))
	for idx := range ifDescr {
		ifIndices = append(ifIndices, idx)
	}
	sort.Ints(ifIndices)

	ifIdxToPortName := make(map[int]string)
	portNumCounter := 0

	for _, ifIdx := range ifIndices {
		t := ifType[ifIdx]
		// Standard physical Ethernet ifTypes: 6 (ethernetCsmacd), 62 (fastEther), 69 (fastEtherFX), 117 (gigabitEthernet)
		if t != 6 && t != 62 && t != 69 && t != 117 {
			continue
		}
		name := strings.TrimSpace(ifName[ifIdx])
		if name == "" {
			name = strings.TrimSpace(ifDescr[ifIdx])
		}
		nl := strings.ToLower(name)
		// Filter out virtual/CPU/VLAN/LAG interfaces that sometimes report ifType=6
		if data.IsFortinet {
			if isFortinetVirtualInterface(name) {
				continue
			}
		} else if strings.HasPrefix(nl, "vlan") || strings.HasPrefix(nl, "cpu") ||
			strings.HasPrefix(nl, "loop") || strings.HasPrefix(nl, "null") ||
			strings.HasPrefix(nl, "lo") || strings.HasPrefix(nl, "mgmt") ||
			strings.Contains(nl, "lag") || strings.Contains(nl, "trunk") ||
			strings.HasPrefix(nl, "po") && !strings.HasPrefix(nl, "port") {
			continue
		}

		portNumCounter++
		// On Advice/Vitesse/SparX switches, ifName can be "10GigabitEthernet 1/1" (ifIndex 9)
		// while ifToBridge[ifIdx] and ifDescr ("Port  9") hold the true physical panel port number (9).
		pNum := 0
		if bp, ok := ifToBridge[ifIdx]; ok && bp > 0 {
			pNum = bp
		} else if dNum := ExtractPortNumber(ifDescr[ifIdx]); dNum > 0 {
			pNum = dNum
		} else if nNum := ExtractPortNumber(name); nNum > 0 {
			pNum = nNum
		} else {
			pNum = portNumCounter
		}

		oper := "Down"
		if ifOper[ifIdx] == 1 {
			oper = "Up"
		}
		admin := "Up"
		if ifAdmin[ifIdx] == 2 {
			admin = "Down"
		}

		speedMbps := int(ifHighSpeed[ifIdx])
		if speedMbps <= 0 && ifSpeed[ifIdx] > 0 {
			speedMbps = int(ifSpeed[ifIdx] / 1_000_000)
		}

		media := "RJ45"
		if IsLikelySFP(name, ifDescr[ifIdx]+" "+ifAlias[ifIdx], speedMbps) {
			media = "SFP"
		}

		shortLabel := strconv.Itoa(pNum)
		if media == "SFP" {
			shortLabel = fmt.Sprintf("%dF", pNum)
		}

		vlan := "1"
		if bp, ok := ifToBridge[ifIdx]; ok {
			if pv, ok2 := pvidByBridge[bp]; ok2 && pv > 0 {
				vlan = strconv.Itoa(pv)
			}
		}

		poeEnabled := poeAdmin[pNum] == 1
		// pethPsePortDetectionStatus: 3 = deliveringPower
		poeActive := poeDetect[pNum] == 3
		poeWatts := 0.0
		poeCurrent := 0
		poeStatus := ""

		if st, ok := advicePoEStatus[pNum]; ok {
			poeEnabled = true
			poeStatus = st
			stl := strings.ToLower(st)
			if strings.Contains(stl, "turned on") || strings.Contains(stl, "delivering") {
				poeActive = true
			}
		}
		if w, ok := advicePoEWatts[pNum]; ok {
			poeEnabled = true
			poeWatts = w
			if w > 0 {
				poeActive = true
			}
		}
		if ma, ok := advicePoECurrent[pNum]; ok {
			poeCurrent = ma
		}

		ifIdxToPortName[ifIdx] = name
		data.Ports = append(data.Ports, models.PortInfo{
			PortNumber:   pNum,
			IfIndex:      ifIdx,
			Name:         name,
			ShortLabel:   shortLabel,
			Description:  strings.TrimSpace(ifAlias[ifIdx]),
			AdminStatus:  admin,
			OperStatus:   oper,
			SpeedMbps:    speedMbps,
			SpeedLabel:   FormatSpeed(speedMbps, oper),
			MediaType:    media,
			VLAN:         vlan,
			PoEEnabled:   poeEnabled,
			PoEActive:    poeActive,
			PoEWatts:     poeWatts,
			PoECurrentMa: poeCurrent,
			PoEStatus:    poeStatus,
			Devices:      []models.ConnectedDevice{},
		})
	}

	// 2. Walk MAC address table: prefer Q-BRIDGE-MIB (multi-VLAN), fallback to BRIDGE-MIB
	qMacs := walkQBridgeFDB(client, bridgeToIf, ifIdxToPortName)
	if len(qMacs) > 0 {
		data.MACs = qMacs
	} else {
		bMacs := walkBridgeFDB(client, bridgeToIf, ifIdxToPortName)
		data.MACs = bMacs
		if len(bMacs) == 0 && data.DeviceRole != "firewall" {
			data.Warnings = append(data.Warnings, "SNMP BRIDGE/Q-BRIDGE MAC table returned 0 entries")
		}
	}

	// 3. Walk LLDP neighbors if supported
	data.LLDP = walkLLDP(client, ifIdxToPortName)

	// 4. Walk device's own ARP table (critical on FortiGate firewalls & L3 switches)
	arpSrc := "switch-snmp"
	if data.DeviceRole == "firewall" {
		arpSrc = "fortigate-snmp"
	}
	arpEntries, arpPortMACs := walkSNMPARPWithIfIdx(client, arpSrc, ifIdxToPortName)
	data.ARPEntries = arpEntries
	// On routed FortiGate firewalls where L2 BRIDGE-MIB is empty, map ARP entries to their physical interfaces
	if data.DeviceRole == "firewall" && len(data.MACs) == 0 && len(arpPortMACs) > 0 {
		data.MACs = arpPortMACs
	}

	return data, nil
}

// CollectRouterARPSNMP harvests the full ARP table from a core router / gateway / L3 switch via SNMP.
func CollectRouterARPSNMP(ctx context.Context, cfg models.RouterARPConfig, timeout time.Duration) ([]models.ARPEntry, error) {
	if timeout <= 0 {
		timeout = 6 * time.Second
	}
	client := buildSNMPClient(
		cfg.Host, cfg.SNMPPort, cfg.SNMPVersion, cfg.SNMPCommunity,
		cfg.SNMPv3User, cfg.SNMPv3Auth, cfg.SNMPv3AuthKey, cfg.SNMPv3Priv, cfg.SNMPv3PrivKey,
		timeout,
	)
	client.Context = ctx
	if err := client.Connect(); err != nil {
		return nil, err
	}
	defer client.Conn.Close()
	return walkSNMPARP(client, "router-snmp"), nil
}

func walkSNMPARP(client *gosnmp.GoSNMP, source string) []models.ARPEntry {
	var entries []models.ARPEntry
	seen := make(map[string]bool)

	add := func(ipStr, mac string) {
		if ipStr == "" || mac == "" || mac == "00:00:00:00:00:00" || mac == "FF:FF:FF:FF:FF:FF" {
			return
		}
		key := ipStr + "|" + mac
		if seen[key] {
			return
		}
		seen[key] = true
		entries = append(entries, models.ARPEntry{
			IP:     ipStr,
			MAC:    mac,
			Source: source,
		})
	}

	// Standard IP-MIB ipNetToMediaPhysAddress: .1.3.6.1.2.1.4.22.1.2.<ifIndex>.<a.b.c.d>
	_ = walkSafe(client, oidIPNetToMediaPhys, func(pdu gosnmp.SnmpPDU) error {
		suffix := strings.TrimPrefix(pdu.Name, oidIPNetToMediaPhys+".")
		parts := strings.Split(suffix, ".")
		if len(parts) >= 5 {
			ipStr := strings.Join(parts[len(parts)-4:], ".")
			if net.ParseIP(ipStr) != nil {
				add(ipStr, pduMAC(pdu))
			}
		}
		return nil
	})

	// Newer RFC 4293 ipNetToPhysicalPhysAddress: .1.3.6.1.2.1.4.35.1.4.<ifIndex>.1.4.<a.b.c.d>
	if len(entries) == 0 {
		_ = walkSafe(client, oidIPNetToPhysicalPhys, func(pdu gosnmp.SnmpPDU) error {
			suffix := strings.TrimPrefix(pdu.Name, oidIPNetToPhysicalPhys+".")
			parts := strings.Split(suffix, ".")
			if len(parts) >= 7 && parts[1] == "1" && parts[2] == "4" {
				ipStr := strings.Join(parts[3:7], ".")
				if net.ParseIP(ipStr) != nil {
					add(ipStr, pduMAC(pdu))
				}
			}
			return nil
		})
	}
	return entries
}

func walkQBridgeFDB(client *gosnmp.GoSNMP, bridgeToIf map[int]int, ifIdxToPortName map[int]string) []RawMACEntry {
	statusMap := make(map[string]int)
	_ = walkSafe(client, oidDot1qTpFdbStatus, func(pdu gosnmp.SnmpPDU) error {
		suffix := strings.TrimPrefix(pdu.Name, oidDot1qTpFdbStatus+".")
		statusMap[suffix] = int(gosnmp.ToBigInt(pdu.Value).Int64())
		return nil
	})

	var out []RawMACEntry
	_ = walkSafe(client, oidDot1qTpFdbPort, func(pdu gosnmp.SnmpPDU) error {
		suffix := strings.TrimPrefix(pdu.Name, oidDot1qTpFdbPort+".")
		parts := strings.Split(suffix, ".")
		// Expected: <vlan>.<m1>.<m2>.<m3>.<m4>.<m5>.<m6>
		if len(parts) != 7 {
			return nil
		}
		// Status 4 = self, 2 = invalid -> skip
		st := statusMap[suffix]
		if st == 2 || st == 4 {
			return nil
		}
		bp := int(gosnmp.ToBigInt(pdu.Value).Int64())
		if bp <= 0 {
			return nil
		}
		mac := oidPartsToMAC(parts[1:7])
		if mac == "" {
			return nil
		}
		portName := resolveBridgePortName(bp, bridgeToIf, ifIdxToPortName)
		learn := "Dynamic"
		if st == 5 {
			learn = "Static"
		}
		// Preserve exact bridgePort -> physical port number so MACs on 10GigabitEthernet 1/1 (bp=9) map to Port 9!
		out = append(out, RawMACEntry{
			MAC:       mac,
			VLAN:      parts[0],
			PortName:  portName,
			PortNum:   bp,
			LearnType: learn,
		})
		return nil
	})
	return out
}

func walkBridgeFDB(client *gosnmp.GoSNMP, bridgeToIf map[int]int, ifIdxToPortName map[int]string) []RawMACEntry {
	statusMap := make(map[string]int)
	_ = walkSafe(client, oidDot1dTpFdbStatus, func(pdu gosnmp.SnmpPDU) error {
		suffix := strings.TrimPrefix(pdu.Name, oidDot1dTpFdbStatus+".")
		statusMap[suffix] = int(gosnmp.ToBigInt(pdu.Value).Int64())
		return nil
	})

	var out []RawMACEntry
	_ = walkSafe(client, oidDot1dTpFdbPort, func(pdu gosnmp.SnmpPDU) error {
		suffix := strings.TrimPrefix(pdu.Name, oidDot1dTpFdbPort+".")
		parts := strings.Split(suffix, ".")
		if len(parts) != 6 {
			return nil
		}
		st := statusMap[suffix]
		if st == 2 || st == 4 {
			return nil
		}
		bp := int(gosnmp.ToBigInt(pdu.Value).Int64())
		if bp <= 0 {
			return nil
		}
		mac := oidPartsToMAC(parts)
		if mac == "" {
			return nil
		}
		portName := resolveBridgePortName(bp, bridgeToIf, ifIdxToPortName)
		learn := "Dynamic"
		if st == 5 {
			learn = "Static"
		}
		out = append(out, RawMACEntry{
			MAC:       mac,
			VLAN:      "1",
			PortName:  portName,
			PortNum:   bp,
			LearnType: learn,
		})
		return nil
	})
	return out
}

func walkLLDP(client *gosnmp.GoSNMP, ifIdxToPortName map[int]string) []models.LLDPNeighbor {
	locPorts := walkIntMapStr(client, oidLldpLocPortID)
	remNames := make(map[string]string)
	remDescs := make(map[string]string)
	remPorts := make(map[string]string)
	remChassis := make(map[string]string)
	remIPs := make(map[string]string)

	// Suffix format for LLDP remote tables: <timeMark>.<localPortNum>.<remIndex>
	walkLLDPTable := func(baseOID string, target map[string]string, isMAC bool) {
		_ = walkSafe(client, baseOID, func(pdu gosnmp.SnmpPDU) error {
			suffix := strings.TrimPrefix(pdu.Name, baseOID+".")
			parts := strings.Split(suffix, ".")
			if len(parts) < 3 {
				return nil
			}
			key := parts[1] + "." + parts[2]
			if isMAC {
				if m := pduMAC(pdu); m != "" {
					target[key] = m
					return nil
				}
			}
			target[key] = pduString(pdu)
			return nil
		})
	}

	walkLLDPTable(oidLldpRemSysName, remNames, false)
	walkLLDPTable(oidLldpRemSysDesc, remDescs, false)
	walkLLDPTable(oidLldpRemPortID, remPorts, false)
	walkLLDPTable(oidLldpRemChassisID, remChassis, true)

	// Management IP: <timeMark>.<localPortNum>.<remIndex>.1.4.<a.b.c.d>
	_ = walkSafe(client, oidLldpRemManAddrIfID, func(pdu gosnmp.SnmpPDU) error {
		suffix := strings.TrimPrefix(pdu.Name, oidLldpRemManAddrIfID+".")
		parts := strings.Split(suffix, ".")
		if len(parts) >= 9 && parts[3] == "1" && parts[4] == "4" {
			key := parts[1] + "." + parts[2]
			ipStr := strings.Join(parts[5:9], ".")
			if net.ParseIP(ipStr) != nil {
				remIPs[key] = ipStr
			}
		}
		return nil
	})

	keys := make(map[string]bool)
	for k := range remNames {
		keys[k] = true
	}
	for k := range remChassis {
		keys[k] = true
	}

	var out []models.LLDPNeighbor
	for k := range keys {
		parts := strings.Split(k, ".")
		locNum, _ := strconv.Atoi(parts[0])
		// Prefer ifIdxToPortName[locNum] so LLDP port "09"/"10" joins onto "10GigabitEthernet 1/1"/"1/2" directly!
		pName := ifIdxToPortName[locNum]
		if pName == "" {
			pName = locPorts[locNum]
		}
		if pName == "" {
			pName = fmt.Sprintf("Port %d", locNum)
		}
		out = append(out, models.LLDPNeighbor{
			PortName:     pName,
			PortIndex:    locNum,
			SystemName:   strings.TrimSpace(remNames[k]),
			SystemDesc:   strings.TrimSpace(remDescs[k]),
			RemotePort:   strings.TrimSpace(remPorts[k]),
			ChassisID:    strings.TrimSpace(remChassis[k]),
			ManagementIP: remIPs[k],
		})
	}
	return out
}

func resolveBridgePortName(bp int, bridgeToIf map[int]int, ifIdxToPortName map[int]string) string {
	if ifIdx, ok := bridgeToIf[bp]; ok {
		if name, ok2 := ifIdxToPortName[ifIdx]; ok2 && name != "" {
			return name
		}
	}
	if name, ok := ifIdxToPortName[bp]; ok && name != "" {
		return name
	}
	return fmt.Sprintf("Port %d", bp)
}

func walkSafe(client *gosnmp.GoSNMP, oid string, fn gosnmp.WalkFunc) error {
	if client.Version == gosnmp.Version1 {
		return client.Walk(oid, fn)
	}
	return client.BulkWalk(oid, fn)
}

func walkIntMapStr(client *gosnmp.GoSNMP, oid string) map[int]string {
	m := make(map[int]string)
	_ = walkSafe(client, oid, func(pdu gosnmp.SnmpPDU) error {
		if idx := lastOIDInt(pdu.Name); idx >= 0 {
			m[idx] = pduString(pdu)
		}
		return nil
	})
	return m
}

func walkIntMapInt(client *gosnmp.GoSNMP, oid string) map[int]int {
	m := make(map[int]int)
	_ = walkSafe(client, oid, func(pdu gosnmp.SnmpPDU) error {
		if idx := lastOIDInt(pdu.Name); idx >= 0 {
			m[idx] = int(gosnmp.ToBigInt(pdu.Value).Int64())
		}
		return nil
	})
	return m
}

func walkLastIndexInt(client *gosnmp.GoSNMP, oid string) map[int]int {
	return walkIntMapInt(client, oid)
}

func walkIntMapInt64(client *gosnmp.GoSNMP, oid string) map[int]int64 {
	m := make(map[int]int64)
	_ = walkSafe(client, oid, func(pdu gosnmp.SnmpPDU) error {
		if idx := lastOIDInt(pdu.Name); idx >= 0 {
			m[idx] = gosnmp.ToBigInt(pdu.Value).Int64()
		}
		return nil
	})
	return m
}

func lastOIDInt(oid string) int {
	dot := strings.LastIndex(oid, ".")
	if dot == -1 || dot+1 >= len(oid) {
		return -1
	}
	v, err := strconv.Atoi(oid[dot+1:])
	if err != nil {
		return -1
	}
	return v
}

func pduString(pdu gosnmp.SnmpPDU) string {
	if pdu.Value == nil || pdu.Type == gosnmp.NoSuchObject || pdu.Type == gosnmp.NoSuchInstance || pdu.Type == gosnmp.EndOfMibView {
		return ""
	}
	switch v := pdu.Value.(type) {
	case []byte:
		return strings.TrimSpace(string(v))
	case string:
		return strings.TrimSpace(v)
	default:
		s := strings.TrimSpace(fmt.Sprintf("%v", v))
		if s == "<nil>" {
			return ""
		}
		return s
	}
}

func pduMAC(pdu gosnmp.SnmpPDU) string {
	switch v := pdu.Value.(type) {
	case []byte:
		if len(v) == 6 {
			return fmt.Sprintf("%02X:%02X:%02X:%02X:%02X:%02X", v[0], v[1], v[2], v[3], v[4], v[5])
		}
		return oui.NormalizeMAC(string(v))
	case string:
		if len(v) == 6 {
			b := []byte(v)
			return fmt.Sprintf("%02X:%02X:%02X:%02X:%02X:%02X", b[0], b[1], b[2], b[3], b[4], b[5])
		}
		return oui.NormalizeMAC(v)
	default:
		return ""
	}
}

func oidPartsToMAC(parts []string) string {
	if len(parts) != 6 {
		return ""
	}
	var b [6]byte
	for i, p := range parts {
		n, err := strconv.Atoi(p)
		if err != nil || n < 0 || n > 255 {
			return ""
		}
		b[i] = byte(n)
	}
	mac := fmt.Sprintf("%02X:%02X:%02X:%02X:%02X:%02X", b[0], b[1], b[2], b[3], b[4], b[5])
	if mac == "00:00:00:00:00:00" || mac == "FF:FF:FF:FF:FF:FF" || strings.HasPrefix(mac, "01:00:5E") {
		return ""
	}
	return mac
}

func formatUptime(ticks int64) string {
	secs := ticks / 100
	days := secs / 86400
	hrs := (secs % 86400) / 3600
	mins := (secs % 3600) / 60
	if days > 0 {
		return fmt.Sprintf("%dd %dh %dm", days, hrs, mins)
	}
	return fmt.Sprintf("%dh %dm", hrs, mins)
}

func extractModelFirmware(sysDescr string) (model, fw string) {
	s := strings.TrimSpace(sysDescr)
	if s == "" {
		return "Advice Managed Switch", ""
	}
	firstLine := strings.Split(s, "\n")[0]
	// Look for ADV-SWM... or similar model pattern
	for _, tok := range strings.Fields(firstLine) {
		tl := strings.ToUpper(strings.Trim(tok, ",;()"))
		if strings.HasPrefix(tl, "ADV-") || strings.HasPrefix(tl, "SWM") || strings.HasPrefix(tl, "GS-") || strings.HasPrefix(tl, "SGSW") || strings.HasPrefix(tl, "ECS") {
			model = tl
			break
		}
	}
	if model == "" {
		if len(firstLine) > 48 {
			model = firstLine[:48]
		} else {
			model = firstLine
		}
	}
	verRe := regexp.MustCompile(`(?i)(?:version|ver|fw|firmware)[\s:]*([0-9]+\.[0-9]+[^\s,;]*)`)
	if m := verRe.FindStringSubmatch(s); len(m) == 2 {
		fw = m[1]
	}
	return model, fw
}

func defaultStr(v, fallback string) string {
	if strings.TrimSpace(v) == "" {
		return fallback
	}
	return v
}

var numPrefixRe = regexp.MustCompile(`^\s*([0-9]+(?:\.[0-9]+)?)`)

// parseNumberPrefix extracts numeric value from strings like "19.3[W]" or "348[mA]".
func parseNumberPrefix(s string) (float64, bool) {
	m := numPrefixRe.FindStringSubmatch(s)
	if len(m) != 2 {
		return 0, false
	}
	v, err := strconv.ParseFloat(m[1], 64)
	if err != nil {
		return 0, false
	}
	return v, true
}

// Keep unused encoding/binary import guard cleanly unused if not needed
var _ = binary.BigEndian

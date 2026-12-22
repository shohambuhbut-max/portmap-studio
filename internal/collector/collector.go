package collector

import (
	"context"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"adviceportmap/internal/discovery"
	"adviceportmap/internal/fingerprint"
	"adviceportmap/internal/models"
	"adviceportmap/internal/oui"
)

// ProgressSink receives real-time scan telemetry events.
type ProgressSink func(ev models.ScanEvent)

func emitLog(sink ProgressSink, level, msg string) {
	if sink == nil {
		return
	}
	sink(models.ScanEvent{
		Type:      "log",
		Timestamp: time.Now().Format("15:04:05"),
		Level:     level,
		Message:   msg,
	})
}

func emitProgress(sink ProgressSink, pct int, stage string) {
	if sink == nil {
		return
	}
	sink(models.ScanEvent{
		Type:      "progress",
		Timestamp: time.Now().Format("15:04:05"),
		Percent:   pct,
		Stage:     stage,
	})
}

// RunScan executes the full hybrid ARP + multi-protocol Advice switch collection pipeline.
func RunScan(ctx context.Context, req models.ScanRequest, sink ProgressSink) *models.ScanSummary {
	started := time.Now()
	opts := req.Options
	if opts.UplinkThreshold <= 0 {
		opts.UplinkThreshold = 4
	}
	if opts.TimeoutSeconds <= 0 {
		opts.TimeoutSeconds = 10
	}
	timeout := time.Duration(opts.TimeoutSeconds) * time.Second

	arpStore := discovery.NewARPStore()
	fpStore := fingerprint.NewStore()

	// Phase 1: Local ARP + Active SendARP + Optional Multicast ONVIF/SADP + Optional Router ARP
	emitProgress(sink, 5, "Collecting IP-to-MAC tables")

	var multicastWG sync.WaitGroup
	if opts.FingerprintDevices {
		multicastWG.Add(1)
		go func() {
			defer multicastWG.Done()
			emitLog(sink, "info", "Running LAN discovery (ONVIF, SADP, Ubiquiti, MikroTik MNDP & SSDP)...")
			cnt, mARP := fingerprint.DiscoverMulticast(ctx, fpStore)
			arpStore.AddBatch(mARP)
			if cnt > 0 {
				emitLog(sink, "ok", fmt.Sprintf("LAN discovery identified %d device(s) (%d IP-MAC pairs added)", cnt, len(mARP)))
			}
		}()
	}

	if opts.UseLocalARP {
		if entries, err := discovery.ReadLocalARPTable(ctx); err == nil {
			arpStore.AddBatch(entries)
			emitLog(sink, "info", fmt.Sprintf("Loaded %d entries from Windows local ARP cache", len(entries)))
		} else {
			emitLog(sink, "warn", fmt.Sprintf("Could not read local ARP table: %v", err))
		}
	}

	var (
		sweptMu    sync.Mutex
		sweptCIDRs []string
		aliveIPs   []string
	)
	if opts.ActiveARPSweep && len(opts.Subnets) > 0 {
		var validCIDRs []string
		for _, c := range opts.Subnets {
			if tc := strings.TrimSpace(c); tc != "" {
				validCIDRs = append(validCIDRs, tc)
			}
		}
		if len(validCIDRs) > 0 {
			emitProgress(sink, 12, fmt.Sprintf("ARP + ICMP sweeping %d subnet(s)", len(validCIDRs)))
			emitLog(sink, "info", fmt.Sprintf("Starting paced L2 SendARP + ICMP sweep on %s...", strings.Join(validCIDRs, ", ")))
			var arpWG sync.WaitGroup
			// Limit to 2 concurrent subnets so switches don't drop packets under ARP broadcast storm policing
			arpSem := make(chan struct{}, 2)
			for _, cidr := range validCIDRs {
				arpWG.Add(1)
				go func(c string) {
					defer arpWG.Done()
					arpSem <- struct{}{}
					defer func() { <-arpSem }()
					if ctx.Err() != nil {
						return
					}
					res, err := discovery.SweepSubnetThorough(ctx, c, nil)
					if err != nil {
						emitLog(sink, "warn", fmt.Sprintf("Subnet sweep %s skipped: %v", c, err))
						return
					}
					arpStore.AddBatch(res.ARPEntries)
					sweptMu.Lock()
					aliveIPs = append(aliveIPs, res.AliveIPs...)
					if ctx.Err() == nil {
						sweptCIDRs = append(sweptCIDRs, c)
					}
					sweptMu.Unlock()
					emitLog(sink, "ok", fmt.Sprintf("Subnet %s responded with %d active IP(s) (%d IP-MAC pairs)", c, len(res.AliveIPs), len(res.ARPEntries)))
				}(cidr)
			}
			arpWG.Wait()
		}
	}

	if opts.RouterARP.Enabled && strings.TrimSpace(opts.RouterARP.Host) != "" {
		emitProgress(sink, 25, fmt.Sprintf("Querying router ARP (%s)", opts.RouterARP.Host))
		rEntries, rProto, err := collectRouterARP(ctx, opts.RouterARP, timeout)
		if err != nil {
			emitLog(sink, "warn", fmt.Sprintf("Router ARP (%s) failed: %v", opts.RouterARP.Host, err))
		} else {
			arpStore.AddBatch(rEntries)
			emitLog(sink, "ok", fmt.Sprintf("Router %s (%s) returned %d ARP entries", opts.RouterARP.Host, rProto, len(rEntries)))
		}
	}
	multicastWG.Wait()

	// Phase 2: Poll all configured Advice switches (parallel pool of 10)
	nSw := len(req.Switches)
	rawResults := make([]*RawSwitchData, nSw)
	swErrors := make([]error, nSw)
	swDurations := make([]int64, nSw)

	emitProgress(sink, 30, fmt.Sprintf("Connecting to %d switch(es)", nSw))

	sem := make(chan struct{}, 10)
	var wg sync.WaitGroup
	var doneMu sync.Mutex
	doneCount := 0

	for i, target := range req.Switches {
		wg.Add(1)
		go func(idx int, t models.SwitchTarget) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()

			swStart := time.Now()
			label := defaultStr(t.Name, t.Host)
			emitLog(sink, "info", fmt.Sprintf("[%s] Connecting to %s (%s)...", label, t.Host, strings.ToUpper(defaultStr(string(t.Protocol), "auto"))))

			raw, err := collectSingleSwitch(ctx, t, timeout, func(m string) {
				emitLog(sink, "info", fmt.Sprintf("[%s] %s", label, m))
			})
			swDurations[idx] = time.Since(swStart).Milliseconds()

			if err != nil {
				swErrors[idx] = err
				emitLog(sink, "err", fmt.Sprintf("[%s] Failed: %v", label, err))
			} else {
				rawResults[idx] = raw
				// Harvest any switch-local ARP entries & LLDP management IPs into shared store!
				arpStore.AddBatch(raw.ARPEntries)
				for _, n := range raw.LLDP {
					if n.ManagementIP != "" && oui.NormalizeMAC(n.ChassisID) != "" {
						arpStore.Add(models.ARPEntry{
							IP:       n.ManagementIP,
							MAC:      n.ChassisID,
							Hostname: n.SystemName,
							Source:   "lldp",
						})
					}
				}
				if raw.BaseMAC != "" {
					arpStore.Add(models.ARPEntry{
						IP:       t.Host,
						MAC:      raw.BaseMAC,
						Hostname: defaultStr(raw.SysName, t.Name),
						Source:   "switch-mgmt",
					})
				}
				emitLog(sink, "ok", fmt.Sprintf("[%s] Collected via %s (%d ports, %d MACs)", label, raw.ProtocolUsed, len(raw.Ports), len(raw.MACs)))
			}

			doneMu.Lock()
			doneCount++
			pct := 30 + (doneCount*50)/maxInt(nSw, 1)
			doneMu.Unlock()
			emitProgress(sink, pct, fmt.Sprintf("Scanned %d / %d switches", doneCount, nSw))
		}(i, target)
	}
	wg.Wait()

	// Phase 3: Reverse DNS on matched IPs (optional)
	if opts.ResolveDNS {
		emitProgress(sink, 84, "Resolving DNS hostnames")
		ips := arpStore.AllIPs()
		if len(ips) > 0 {
			resolved := arpStore.ResolveHostnames(ctx, ips)
			emitLog(sink, "info", fmt.Sprintf("Reverse DNS resolved %d / %d hostnames", resolved, len(ips)))
		}
	}

	// Phase 4: Build final enriched SwitchResult structures + detect uplinks
	emitProgress(sink, 92, "Matching MACs to IPs and classifying ports")

	knownSwitchHosts := make(map[string]string)
	knownSwitchMACs := make(map[string]string)
	for i, t := range req.Switches {
		name := defaultStr(t.Name, t.Host)
		knownSwitchHosts[t.Host] = name
		if rawResults[i] != nil {
			if rawResults[i].SysName != "" {
				knownSwitchHosts[t.Host] = rawResults[i].SysName
			}
			if rawResults[i].BaseMAC != "" {
				knownSwitchMACs[oui.NormalizeMAC(rawResults[i].BaseMAC)] = defaultStr(rawResults[i].SysName, name)
			}
		}
	}

	summary := &models.ScanSummary{
		ScanID:        fmt.Sprintf("scan-%d", started.Unix()),
		StartedAt:     started,
		TotalSwitches: nSw,
		ARPCacheSize:  arpStore.Count(),
		Switches:      make([]models.SwitchResult, 0, nSw),
	}

	uniqueMACs := make(map[string]bool)
	managedFortiBySwitch := make(map[string][]models.FortiDevice)

	for i, t := range req.Switches {
		res := models.SwitchResult{
			ID:             t.ID,
			Name:           defaultStr(t.Name, t.Host),
			Host:           t.Host,
			ScanDurationMs: swDurations[i],
			ScannedAt:      time.Now(),
		}
		if swErrors[i] != nil {
			res.Success = false
			res.Error = swErrors[i].Error()
			summary.FailedCount++
			summary.Switches = append(summary.Switches, res)
			continue
		}

		raw := rawResults[i]
		res.Success = true
		res.ProtocolUsed = raw.ProtocolUsed
		res.SysName = raw.SysName
		res.SysDescr = raw.SysDescr
		res.Manufacturer, res.Model = splitManufacturerModel(raw.Model, raw.SysDescr, raw.BaseMAC)
		res.Firmware = raw.Firmware
		res.SerialNumber = raw.SerialNumber
		res.Username = defaultStr(t.Username, "admin")
		res.Uptime = raw.Uptime
		res.BaseMAC = raw.BaseMAC
		res.Location = raw.Location
		res.PoEBudgetWatts = raw.PoEBudgetWatts
		res.Warnings = raw.Warnings
		res.DeviceRole = raw.DeviceRole
		res.IsFortinet = raw.IsFortinet || IsFortinetSwitchResult(res)
		if res.IsFortinet && (res.DeviceRole == "" || res.DeviceRole == "switch") {
			r, m := fingerprint.ParseFortinetModel(res.Model + " " + res.SerialNumber + " " + res.SysDescr + " " + res.Name)
			if r != "" {
				res.DeviceRole = r
			} else {
				res.DeviceRole = "fortiswitch"
			}
			if m != "" && (res.Model == "" || res.Model == "Managed Switch") {
				res.Model = m
			}
		}
		if res.DeviceRole == "" {
			res.DeviceRole = "switch"
		}
		if len(raw.ManagedFortiSwitches) > 0 {
			managedFortiBySwitch[res.ID] = raw.ManagedFortiSwitches
			emitLog(sink, "ok", fmt.Sprintf("[%s] Discovered %d FortiLink-managed FortiSwitch(es)", res.Name, len(raw.ManagedFortiSwitches)))
		}
		if raw.SysName != "" && (res.Name == res.Host || strings.HasPrefix(res.Name, "ADV-") || strings.HasPrefix(res.Name, "Advice-") || strings.HasPrefix(res.Name, "SW-") || strings.HasPrefix(res.Name, "FG-") || strings.HasPrefix(res.Name, "FSW-")) {
			res.Name = raw.SysName
		}

		res.Ports = assemblePorts(raw, arpStore, fpStore, opts.UplinkThreshold, knownSwitchHosts, knownSwitchMACs)

		for _, p := range res.Ports {
			res.TotalPorts++
			if strings.EqualFold(p.OperStatus, "Up") || len(p.Devices) > 0 {
				res.ActivePorts++
			}
			if p.PoEActive || p.PoEWatts > 0 {
				res.PoEPorts++
				res.TotalPoEWatts += p.PoEWatts
			}
			if p.IsUplink {
				res.UplinkPorts++
			}
			for _, d := range p.Devices {
				res.TotalMACs++
				uniqueMACs[d.MAC] = true
				if d.PrimaryIP != "" {
					res.MatchedMACs++
				} else {
					res.UnmatchedMACs++
				}
				if !p.IsUplink {
					res.AccessMACs++
					if d.PrimaryIP != "" {
						res.AccessMatched++
					}
				}
			}
		}

		summary.SuccessCount++
		summary.TotalPorts += res.TotalPorts
		summary.ActivePorts += res.ActivePorts
		summary.TotalDevices += res.TotalMACs
		summary.MatchedDevices += res.MatchedMACs
		summary.AccessDevices += res.AccessMACs
		summary.AccessMatched += res.AccessMatched
		summary.Switches = append(summary.Switches, res)
	}

	// Phase 4b: Per-host multi-protocol name & model fingerprinting (NetBIOS, mDNS, unicast ONVIF/UBNT, HTTP/HTTPS/TLS, SNMP sysName, RTSP)
	if opts.FingerprintDevices {
		var probeIPs []string
		seenProbe := make(map[string]bool)
		switchHostSet := make(map[string]bool, len(summary.Switches))
		switchMACSet := make(map[string]bool, len(summary.Switches))
		for _, sw := range summary.Switches {
			if sw.Host != "" {
				switchHostSet[sw.Host] = true
			}
			if bm := oui.NormalizeMAC(sw.BaseMAC); bm != "" {
				switchMACSet[bm] = true
			}
		}
		for _, sw := range summary.Switches {
			if !sw.Success {
				continue
			}
			for _, p := range sw.Ports {
				if p.IsUplink {
					// On uplink/link ports, skip probing bulk transit traffic behind the link,
					// but DO probe the direct physical wireless link radio (LLDP neighbor or
					// Ubiquiti/MikroTik/Cambium/Siklu radio) so Wave Nano & MikroTik links get identified.
					chassisMAC := ""
					if p.LLDP != nil {
						chassisMAC = oui.NormalizeMAC(p.LLDP.ChassisID)
						if p.LLDP.ManagementIP != "" && !switchHostSet[p.LLDP.ManagementIP] && !seenProbe[p.LLDP.ManagementIP] {
							if chassisMAC == "" || !switchMACSet[chassisMAC] {
								seenProbe[p.LLDP.ManagementIP] = true
								probeIPs = append(probeIPs, p.LLDP.ManagementIP)
							}
						}
					}
					for _, d := range p.Devices {
						if d.PrimaryIP == "" || switchHostSet[d.PrimaryIP] || switchMACSet[oui.NormalizeMAC(d.MAC)] || seenProbe[d.PrimaryIP] {
							continue
						}
						isDirectLLDP := chassisMAC != "" && oui.NormalizeMAC(d.MAC) == chassisMAC
						isForti := IsFortinetMAC(d.MAC) || strings.Contains(strings.ToLower(d.Vendor+" "+d.DeviceHint+" "+d.Model), "forti")
						if (isDirectLLDP || isLikelyWirelessLinkDevice(d) || isForti) && (d.Model == "" || d.Hostname == "") {
							seenProbe[d.PrimaryIP] = true
							probeIPs = append(probeIPs, d.PrimaryIP)
						}
					}
					continue
				}
				for _, d := range p.Devices {
					if d.PrimaryIP != "" && (d.Model == "" || d.Hostname == "") && !seenProbe[d.PrimaryIP] {
						seenProbe[d.PrimaryIP] = true
						probeIPs = append(probeIPs, d.PrimaryIP)
					}
				}
			}
		}
		if len(probeIPs) > 0 {
			emitProgress(sink, 95, fmt.Sprintf("Identifying %d device(s) via NetBIOS/mDNS/UBNT/HTTP/TLS/SNMP", len(probeIPs)))
			probed := fingerprint.ProbeHosts(ctx, probeIPs, fpStore)
			if probed > 0 {
				emitLog(sink, "ok", fmt.Sprintf("Auto-identified %d additional device name/model(s)", probed))
				// Apply newly probed identities back to all port devices (including wireless link radios)
				for si := range summary.Switches {
					for pi := range summary.Switches[si].Ports {
						p := &summary.Switches[si].Ports[pi]
						for di := range p.Devices {
							applyFingerprintToDevice(&p.Devices[di], p.LLDP, p.IsUplink || len(p.Devices) > 1, fpStore)
						}
					}
				}
			}
		}
	}

	// Phase 4c: Order Fortinet management devices first (Firewall -> FortiSwitch -> Access Switches)
	// and build the unified Fortinet Network Management inventory (scanned + FortiLink + passively detected).
	sort.SliceStable(summary.Switches, func(i, j int) bool {
		swRank := func(sw models.SwitchResult) int {
			if !IsFortinetSwitchResult(sw) {
				return 2
			}
			if sw.DeviceRole == "firewall" {
				return 0
			}
			return 1
		}
		return swRank(summary.Switches[i]) < swRank(summary.Switches[j])
	})
	summary.FortiDevices = BuildFortiInventory(summary, managedFortiBySwitch)
	if len(summary.FortiDevices) > 0 {
		emitLog(sink, "ok", fmt.Sprintf("Recognized %d Fortinet network management device(s) (Firewall / FortiSwitch)", len(summary.FortiDevices)))
	}

	// Phase 5: Re-harvest Windows local ARP cache after all switch/HTTP/ONVIF/ICMP traffic,
	// then compute available/empty IP addresses per analyzed subnet.
	if opts.UseLocalARP && ctx.Err() == nil {
		if postEntries, err := discovery.ReadLocalARPTable(ctx); err == nil {
			arpStore.AddBatch(postEntries)
		}
	}
	routerHost := ""
	if opts.RouterARP.Enabled {
		routerHost = opts.RouterARP.Host
	}
	summary.Subnets = discovery.BuildSubnetAvailability(discovery.AvailabilityInput{
		SweptCIDRs:      sweptCIDRs,
		ARPStore:        arpStore,
		AliveIPs:        aliveIPs,
		Switches:        summary.Switches,
		LocalSubnets:    discovery.DetectLocalSubnets(),
		DefaultGateways: discovery.DetectDefaultGateways(),
		RouterHost:      routerHost,
	})
	if len(summary.Subnets) > 0 {
		totalFree := 0
		for _, sub := range summary.Subnets {
			totalFree += sub.AvailableCount
		}
		emitLog(sink, "info", fmt.Sprintf("Analyzed %d subnet(s): %d empty/available IP address(es) found", len(summary.Subnets), totalFree))
	}

	summary.UniqueMACs = len(uniqueMACs)
	summary.CompletedAt = time.Now()
	summary.DurationMs = summary.CompletedAt.Sub(started).Milliseconds()

	emitProgress(sink, 100, "Scan complete")
	emitLog(sink, "ok", fmt.Sprintf("Completed in %.1fs: %d/%d switches, %d devices (%d matched to IPs)",
		float64(summary.DurationMs)/1000.0, summary.SuccessCount, summary.TotalSwitches, summary.TotalDevices, summary.MatchedDevices))

	return summary
}

// TestSwitchConnection tests connectivity to a single switch without running a full ARP sweep.
func TestSwitchConnection(ctx context.Context, target models.SwitchTarget) (string, string, error) {
	timeout := 7 * time.Second
	raw, err := collectSingleSwitch(ctx, target, timeout, nil)
	if err != nil {
		return "", "", err
	}
	info := fmt.Sprintf("%s — %d ports, %d MACs", defaultStr(raw.Model, raw.SysName), len(raw.Ports), len(raw.MACs))
	return raw.ProtocolUsed, info, nil
}

func collectSingleSwitch(ctx context.Context, target models.SwitchTarget, timeout time.Duration, logf func(string)) (*RawSwitchData, error) {
	proto := target.Protocol
	if proto == "" {
		proto = models.ProtoAuto
	}

	switch proto {
	case models.ProtoSNMP:
		return CollectSwitchSNMP(ctx, target, timeout, logf)
	case models.ProtoSSH:
		return CollectSwitchSSH(ctx, target, timeout, logf)
	case models.ProtoTelnet:
		return CollectSwitchTelnet(ctx, target, timeout, logf)
	default:
		// Auto mode: prioritize SNMP if community/v3 present, then SSH if username/password present, then Telnet
		var errs []string

		trySNMP := target.SNMPCommunity != "" || target.SNMPv3User != "" || (target.Username == "" && target.Password == "")
		if trySNMP {
			if target.SNMPCommunity == "" && target.SNMPv3User == "" {
				target.SNMPCommunity = "public"
			}
			if data, err := CollectSwitchSNMP(ctx, target, timeout, logf); err == nil {
				// If SNMP got ports & MACs, great! If SNMP got 0 MACs and SSH creds exist, try enriching or fallback.
				if len(data.MACs) > 0 || (target.Username == "" && target.Password == "") {
					return data, nil
				}
				errs = append(errs, "SNMP returned 0 MACs, trying CLI")
			} else {
				errs = append(errs, err.Error())
			}
		}

		if target.Username != "" || target.Password != "" {
			if data, err := CollectSwitchSSH(ctx, target, timeout, logf); err == nil {
				return data, nil
			} else {
				errs = append(errs, err.Error())
			}
			if data, err := CollectSwitchTelnet(ctx, target, timeout, logf); err == nil {
				return data, nil
			} else {
				errs = append(errs, err.Error())
			}
		}

		return nil, fmt.Errorf("all protocols failed: %s", strings.Join(errs, " | "))
	}
}

func collectRouterARP(ctx context.Context, cfg models.RouterARPConfig, timeout time.Duration) ([]models.ARPEntry, string, error) {
	proto := cfg.Protocol
	if proto == "" {
		proto = models.ProtoAuto
	}
	switch proto {
	case models.ProtoSNMP:
		e, err := CollectRouterARPSNMP(ctx, cfg, timeout)
		return e, "SNMP", err
	case models.ProtoSSH:
		e, err := CollectRouterARPSSH(ctx, cfg, timeout)
		return e, "SSH", err
	case models.ProtoTelnet:
		e, err := CollectRouterARPTelnet(ctx, cfg, timeout)
		return e, "Telnet", err
	default:
		var errs []string
		if cfg.SNMPCommunity != "" || cfg.SNMPv3User != "" {
			if e, err := CollectRouterARPSNMP(ctx, cfg, timeout); err == nil && len(e) > 0 {
				return e, "SNMP", nil
			} else if err != nil {
				errs = append(errs, "SNMP: "+err.Error())
			}
		}
		if cfg.Username != "" || cfg.Password != "" {
			if e, err := CollectRouterARPSSH(ctx, cfg, timeout); err == nil && len(e) > 0 {
				return e, "SSH", nil
			} else if err != nil {
				errs = append(errs, "SSH: "+err.Error())
			}
			if e, err := CollectRouterARPTelnet(ctx, cfg, timeout); err == nil && len(e) > 0 {
				return e, "Telnet", nil
			} else if err != nil {
				errs = append(errs, "Telnet: "+err.Error())
			}
		}
		if len(errs) == 0 {
			return nil, "", fmt.Errorf("no router credentials or SNMP community configured")
		}
		return nil, "", fmt.Errorf("%s", strings.Join(errs, " | "))
	}
}

func assemblePorts(raw *RawSwitchData, arpStore *discovery.ARPStore, fpStore *fingerprint.Store, uplinkThreshold int, knownSwitchHosts, knownSwitchMACs map[string]string) []models.PortInfo {
	byKey := make(map[string]int)
	byNum := make(map[int]int)
	ports := make([]models.PortInfo, 0, len(raw.Ports))

	for _, p := range raw.Ports {
		if p.Devices == nil {
			p.Devices = []models.ConnectedDevice{}
		}
		idx := len(ports)
		ports = append(ports, p)
		byKey[NormalizePortKey(p.Name)] = idx
		if p.PortNumber > 0 {
			if _, exists := byNum[p.PortNumber]; !exists {
				byNum[p.PortNumber] = idx
			}
		}
	}

	findOrCreatePort := func(portName string, portNum int) int {
		k := NormalizePortKey(portName)
		if idx, ok := byKey[k]; ok {
			return idx
		}
		if portNum > 0 {
			if idx, ok := byNum[portNum]; ok {
				return idx
			}
		}
		if portNum <= 0 {
			portNum = ExtractPortNumber(portName)
		}
		media := "RJ45"
		if IsLikelySFP(portName, "", 0) {
			media = "SFP"
		}
		short := strconv.Itoa(portNum)
		if portNum <= 0 {
			short = portName
		} else if media == "SFP" {
			short = fmt.Sprintf("%dF", portNum)
		}
		p := models.PortInfo{
			PortNumber:  portNum,
			Name:        portName,
			ShortLabel:  short,
			AdminStatus: "Up",
			OperStatus:  "Up",
			SpeedLabel:  "Up",
			MediaType:   media,
			VLAN:        "1",
			Devices:     []models.ConnectedDevice{},
		}
		idx := len(ports)
		ports = append(ports, p)
		byKey[k] = idx
		if portNum > 0 {
			byNum[portNum] = idx
		}
		return idx
	}

	// Attach LLDP neighbors
	for i := range raw.LLDP {
		n := raw.LLDP[i]
		pIdx := findOrCreatePort(n.PortName, n.PortIndex)
		nCopy := n
		ports[pIdx].LLDP = &nCopy
	}

	// Attach MAC addresses & match IPs
	for _, m := range raw.MACs {
		pIdx := findOrCreatePort(m.PortName, m.PortNum)
		if ports[pIdx].OperStatus != "Up" {
			ports[pIdx].OperStatus = "Up"
			if ports[pIdx].SpeedLabel == "Down" || ports[pIdx].SpeedLabel == "—" {
				ports[pIdx].SpeedLabel = "Up"
			}
		}
		if ports[pIdx].VLAN == "" || ports[pIdx].VLAN == "1" {
			if m.VLAN != "" {
				ports[pIdx].VLAN = m.VLAN
			}
		}

		// Deduplicate MAC on same port
		dup := false
		for _, existing := range ports[pIdx].Devices {
			if existing.MAC == m.MAC {
				dup = true
				break
			}
		}
		if dup {
			continue
		}

		vInfo := oui.Lookup(m.MAC)
		arpMatches := arpStore.Lookup(m.MAC)
		var ips []string
		var hostname, matchSrc string
		for _, am := range arpMatches {
			ips = append(ips, am.IP)
			if hostname == "" && am.Hostname != "" {
				hostname = am.Hostname
			}
			if matchSrc == "" {
				matchSrc = am.Source
			}
		}
		primaryIP := ""
		if len(ips) > 0 {
			primaryIP = ips[0]
		}
		// Fallback to LLDP management IP/name if this port has an LLDP neighbor matching the MAC or single device
		if ports[pIdx].LLDP != nil {
			if primaryIP == "" && ports[pIdx].LLDP.ManagementIP != "" && oui.NormalizeMAC(ports[pIdx].LLDP.ChassisID) == m.MAC {
				primaryIP = ports[pIdx].LLDP.ManagementIP
				ips = []string{primaryIP}
				matchSrc = "lldp"
			}
			if hostname == "" && ports[pIdx].LLDP.SystemName != "" && (oui.NormalizeMAC(ports[pIdx].LLDP.ChassisID) == m.MAC) {
				hostname = ports[pIdx].LLDP.SystemName
			}
		}

		dev := models.ConnectedDevice{
			MAC:        m.MAC,
			Vendor:     vInfo.Vendor,
			IPs:        ips,
			PrimaryIP:  primaryIP,
			Hostname:   hostname,
			VLAN:       defaultStr(m.VLAN, ports[pIdx].VLAN),
			LearnType:  defaultStr(m.LearnType, "Dynamic"),
			MatchSrc:   matchSrc,
			DeviceHint: vInfo.Hint,
		}
		ports[pIdx].Devices = append(ports[pIdx].Devices, dev)
	}

	// Sort ports naturally by PortNumber then Name, and classify uplinks
	for i := range ports {
		p := &ports[i]
		sort.Slice(p.Devices, func(a, b int) bool {
			if p.Devices[a].PrimaryIP != "" && p.Devices[b].PrimaryIP == "" {
				return true
			}
			if p.Devices[a].PrimaryIP == "" && p.Devices[b].PrimaryIP != "" {
				return false
			}
			if p.Devices[a].PrimaryIP != p.Devices[b].PrimaryIP {
				return p.Devices[a].PrimaryIP < p.Devices[b].PrimaryIP
			}
			return p.Devices[a].MAC < p.Devices[b].MAC
		})

		// Determine if uplink/trunk
		descL := strings.ToLower(p.Description)
		switch {
		case len(p.Devices) >= uplinkThreshold:
			p.IsUplink = true
			p.UplinkNote = fmt.Sprintf("%d MACs learned (likely switch/trunk uplink)", len(p.Devices))
		case p.LLDP != nil && (strings.Contains(strings.ToLower(p.LLDP.SystemDesc), "switch") ||
			strings.Contains(strings.ToLower(p.LLDP.SystemDesc), "router") ||
			strings.Contains(strings.ToLower(p.LLDP.SystemName), "sw-") ||
			knownSwitchHosts[p.LLDP.ManagementIP] != ""):
			p.IsUplink = true
			p.UplinkNote = fmt.Sprintf("LLDP -> %s (%s)", defaultStr(p.LLDP.SystemName, p.LLDP.ManagementIP), p.LLDP.RemotePort)
		case strings.Contains(descL, "uplink") || strings.Contains(descL, "trunk") || strings.Contains(descL, "to sw"):
			p.IsUplink = true
			p.UplinkNote = "Description indicates uplink"
		default:
			for _, d := range p.Devices {
				if swName, ok := knownSwitchMACs[d.MAC]; ok {
					p.IsUplink = true
					p.UplinkNote = "Connected to " + swName
					break
				}
			}
		}

		// Apply multicast/OUI/LLDP fingerprints now that uplink & device counts are known
		isMulti := p.IsUplink || len(p.Devices) > 1
		for di := range p.Devices {
			applyFingerprintToDevice(&p.Devices[di], p.LLDP, isMulti, fpStore)
		}
	}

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

	return ports
}

func isLikelyWirelessLinkDevice(d models.ConnectedDevice) bool {
	hay := strings.ToLower(d.Vendor + " " + d.DeviceHint + " " + d.Model)
	for _, kw := range []string{"wireless link", "ubiquiti", "ubnt", "mikrotik", "cambium", "siklu", "mimosa", "radwin", "ceragon", "airfiber", "wave nano", "cubeg"} {
		if strings.Contains(hay, kw) {
			return true
		}
	}
	return false
}

func applyFingerprintToDevice(d *models.ConnectedDevice, lldp *models.LLDPNeighbor, isMultiMAC bool, fpStore *fingerprint.Store) {
	if fpStore != nil {
		if id, ok := fpStore.Lookup(d.PrimaryIP, d.MAC); ok {
			if id.Manufacturer != "" && (d.Vendor == "" || d.Vendor == "Unknown" ||
				strings.Contains(d.Vendor, "Private") ||
				strings.Contains(d.Vendor, "Xilinx") ||
				strings.Contains(d.Vendor, "Realtek") ||
				strings.Contains(d.Vendor, "ADAM") ||
				strings.Contains(d.Vendor, "Sunell") ||
				id.Manufacturer == "Fortinet" ||
				id.Manufacturer == "Hikvision" ||
				id.Manufacturer == "Rhodium" ||
				id.Manufacturer == "Balter" ||
				id.Manufacturer == "CRISP" ||
				id.Manufacturer == "Raythink" ||
				id.Manufacturer == "Nellysis" ||
				id.Manufacturer == "Ubiquiti" ||
				id.Manufacturer == "MikroTik") {
				d.Vendor = id.Manufacturer
			}
			if id.Model != "" && !strings.EqualFold(id.Model, "RouterOS") && (d.Model == "" || d.Model == "ADAM-6000" || strings.EqualFold(d.Model, "RouterOS")) {
				d.Model = id.Model
			} else if id.Model != "" && d.Model == "" {
				d.Model = id.Model
			}
			if id.DeviceType != "" && !(d.DeviceHint == "Wireless Link" && (id.DeviceType == "Router" || id.DeviceType == "Ubiquiti Device")) {
				d.DeviceHint = id.DeviceType
			}
			if d.Hostname == "" && id.FriendlyName != "" && !strings.EqualFold(id.FriendlyName, id.Model) && !strings.Contains(strings.ToLower(id.FriendlyName), "hikvision ") {
				d.Hostname = id.FriendlyName
			}
			if id.Source != "" {
				d.FingerprintSrc = id.Source
			}
		}
	}
	// Refine role hint from resolved hostname (DNS / NetBIOS / mDNS / SNMP sysName) when generic
	if d.Hostname != "" && (d.DeviceHint == "" || d.DeviceHint == "Workstation" || d.DeviceHint == "Client PC / Server" || d.DeviceHint == "Windows PC / Server") {
		if role := fingerprint.ClassifyHostByName(d.Hostname); role != "" {
			d.DeviceHint = role
		}
	}
	// Enrich from LLDP (only when LLDP matches this exact device MAC/IP, or on a single-device access port)
	if lldp != nil {
		chassisMAC := oui.NormalizeMAC(lldp.ChassisID)
		lldpMatches := (chassisMAC != "" && chassisMAC == d.MAC) ||
			(lldp.ManagementIP != "" && d.PrimaryIP != "" && lldp.ManagementIP == d.PrimaryIP) ||
			(chassisMAC == "" && !isMultiMAC)
		if lldpMatches {
			if d.Hostname == "" && lldp.SystemName != "" && !strings.EqualFold(lldp.SystemName, "MikroTik") {
				d.Hostname = lldp.SystemName
			}
			if lldp.SystemDesc != "" {
				desc := strings.TrimSpace(strings.Split(lldp.SystemDesc, ",")[0])
				dl := strings.ToLower(desc)
				switch {
				case strings.HasPrefix(dl, "axis "):
					d.Vendor = "Axis"
					if d.Model == "" {
						d.Model = desc
					}
					if strings.Contains(dl, "speaker") || strings.Contains(dl, "horn") {
						d.DeviceHint = "Network Horn Speaker"
					} else if strings.Contains(dl, "intercom") {
						d.DeviceHint = "Intercom"
					}
					if d.FingerprintSrc == "" {
						d.FingerprintSrc = "lldp"
					}
				case strings.Contains(dl, "mikrotik") || strings.Contains(dl, "routeros"):
					d.Vendor = "MikroTik"
					cleanModel := fingerprint.CleanMikroTikModel(lldp.SystemDesc)
					if cleanModel != "" && (d.Model == "" || strings.EqualFold(d.Model, "RouterOS")) {
						d.Model = cleanModel
					}
					ml := strings.ToLower(cleanModel)
					if strings.HasPrefix(ml, "crs") || strings.HasPrefix(ml, "css") {
						d.DeviceHint = "Switch"
					} else if fingerprint.IsMikroTikWirelessModel(cleanModel) {
						d.DeviceHint = "Wireless Link"
					} else if d.DeviceHint == "" {
						d.DeviceHint = "Router"
					}
					if d.FingerprintSrc == "" {
						d.FingerprintSrc = "lldp"
					}
				case strings.Contains(dl, "ubiquiti") || strings.Contains(dl, "ubnt") || strings.Contains(dl, "airos") || strings.Contains(dl, "wave") || strings.Contains(dl, "airfiber") || strings.Contains(dl, "airmax"):
					d.Vendor = "Ubiquiti"
					if d.Model == "" && len(desc) <= 48 {
						d.Model = desc
					}
					if strings.Contains(dl, "wave") || strings.Contains(dl, "nano") || strings.Contains(dl, "beam") || strings.Contains(dl, "airmax") || strings.Contains(dl, "airfiber") || strings.Contains(dl, "airos") || strings.Contains(dl, "ltu") {
						d.DeviceHint = "Wireless Link"
					}
					if d.FingerprintSrc == "" {
						d.FingerprintSrc = "lldp"
					}
				default:
					if d.Model == "" && len(desc) <= 48 {
						d.Model = desc
						if d.FingerprintSrc == "" {
							d.FingerprintSrc = "lldp"
						}
					}
				}
			}
		}
	}
}

func maxInt(a, b int) int {
	if a > b {
		return a
	}
	return b
}

func splitManufacturerModel(rawModel, sysDescr, baseMAC string) (string, string) {
	m := strings.TrimSpace(rawModel)
	dl := strings.ToLower(sysDescr + " " + m)

	mfg := ""
	switch {
	case IsFortinetMAC(baseMAC) || strings.Contains(dl, "fortinet") || strings.Contains(dl, "fortigate") || strings.Contains(dl, "fortiswitch") || strings.Contains(dl, "fortiwifi"):
		mfg = "Fortinet"
	case strings.HasPrefix(strings.ToUpper(baseMAC), "54:A4:93") || strings.Contains(dl, "advice") || strings.HasPrefix(strings.ToUpper(m), "ADV-") || strings.HasPrefix(strings.ToUpper(m), "GIS"):
		mfg = "Advice"
	case strings.Contains(dl, "netgear") || strings.HasPrefix(strings.ToUpper(m), "GS1"):
		mfg = "Netgear"
	case strings.Contains(dl, "aruba") || strings.Contains(dl, "procurve") || strings.Contains(dl, "hewlett"):
		mfg = "HPE / Aruba"
	case strings.Contains(dl, "cisco"):
		mfg = "Cisco"
	case strings.Contains(dl, "planet"):
		mfg = "Planet"
	case strings.Contains(dl, "edgecore"):
		mfg = "Edgecore"
	case strings.Contains(dl, "mikrotik"):
		mfg = "MikroTik"
	case strings.Contains(dl, "ubiquiti") || strings.Contains(dl, "unifi"):
		mfg = "Ubiquiti"
	default:
		if info := oui.Lookup(baseMAC); info.Vendor != "" && info.Vendor != "Unknown" {
			mfg = info.Vendor
		} else {
			mfg = "Advice"
		}
	}

	// Strip leading manufacturer prefix from model so Manufacturer="Advice" and Model="GIS8UP2X360"
	// (keep "FortiGate ..." / "FortiSwitch ..." product names intact when Manufacturer="Fortinet")
	cleanModel := m
	for _, pref := range []string{"Fortinet ", "Advice Electronics ", "Advice ", "Netgear ", "NETGEAR ", "Cisco ", "Planet ", "Edgecore ", "HPE ", "Aruba "} {
		if strings.HasPrefix(cleanModel, pref) {
			cleanModel = strings.TrimSpace(strings.TrimPrefix(cleanModel, pref))
			break
		}
	}
	if cleanModel == "" {
		cleanModel = "Managed Switch"
	}
	return mfg, cleanModel
}

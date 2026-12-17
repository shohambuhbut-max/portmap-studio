package collector

import (
	"context"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/gosnmp/gosnmp"

	"adviceportmap/internal/models"
)

const (
	oidIfAdminStatusBase = ".1.3.6.1.2.1.2.2.1.7"
	oidIfAliasBase       = ".1.3.6.1.2.1.31.1.1.1.18"
	oidPethAdminBase     = ".1.3.6.1.2.1.105.1.1.1.3.1"
	oidDot1qPvidBase     = ".1.3.6.1.2.1.17.7.1.4.5.1.1"
)

var (
	cliErrRe    = regexp.MustCompile(`(?i)(%\s*invalid|unknown command|unrecognized|incomplete command|ambiguous|syntax error|not supported|error:|failed|bad command|permission denied)`)
	descCleanRe = regexp.MustCompile(`[\r\n\t]+`)
)

// SanitizePortDescription trims control characters and clamps length so SNMP/CLI never rejects the string.
func SanitizePortDescription(raw string) string {
	s := descCleanRe.ReplaceAllString(strings.TrimSpace(raw), " ")
	s = strings.Join(strings.Fields(s), " ")
	if len(s) > 64 {
		s = s[:64]
	}
	return s
}

// ExecutePortAction runs a port or switch control action via SNMP SET (preferred when write community/v3 is available)
// with automatic fallback to adaptive SSH / Telnet CLI.
func ExecutePortAction(ctx context.Context, target models.SwitchTarget, req models.PortActionRequest) (string, error) {
	if strings.TrimSpace(target.Host) == "" {
		return "", fmt.Errorf("switch host IP is required")
	}

	// Merge optional credential overrides from the action request
	if strings.TrimSpace(req.SNMPWriteCommunity) != "" {
		target.SNMPWriteCommunity = strings.TrimSpace(req.SNMPWriteCommunity)
	}
	if strings.TrimSpace(req.Username) != "" {
		target.Username = strings.TrimSpace(req.Username)
	}
	if req.Password != "" {
		target.Password = req.Password
	}
	if req.EnablePass != "" {
		target.EnablePass = req.EnablePass
	}

	if req.Action == "set_vlan" && (req.VLAN < 1 || req.VLAN > 4094) {
		return "", fmt.Errorf("VLAN must be between 1 and 4094")
	}
	if req.Action == "set_description" {
		req.Description = SanitizePortDescription(req.Description)
	}
	if req.WaitSeconds <= 0 {
		req.WaitSeconds = 4
	}
	if req.WaitSeconds < 2 {
		req.WaitSeconds = 2
	}
	if req.WaitSeconds > 15 {
		req.WaitSeconds = 15
	}

	// save_config is CLI-only (SSH -> Telnet)
	if req.Action == "save_config" {
		proto, err := executePortActionCLI(ctx, target, req)
		return proto, err
	}

	var errs []string
	trySNMP := target.Protocol != models.ProtoSSH && target.Protocol != models.ProtoTelnet
	if trySNMP {
		if err := executePortActionSNMP(ctx, target, req); err == nil {
			// If user also requested SaveConfig and CLI creds are present, attempt best-effort save
			if req.SaveConfig && target.Password != "" {
				_, _ = executePortActionCLI(ctx, target, models.PortActionRequest{Action: "save_config"})
			}
			return "SNMP", nil
		} else {
			errs = append(errs, "SNMP SET: "+err.Error())
		}
	}

	if target.Protocol != models.ProtoSNMP {
		if target.Password != "" || target.Protocol == models.ProtoSSH || target.Protocol == models.ProtoTelnet {
			if proto, err := executePortActionCLI(ctx, target, req); err == nil {
				return proto, nil
			} else {
				errs = append(errs, err.Error())
			}
		} else if len(errs) > 0 {
			errs = append(errs, "SSH/Telnet skipped (no password configured; enter Write Credentials to retry)")
		}
	}

	if len(errs) == 0 {
		return "", fmt.Errorf("no write protocol available for %s", target.Host)
	}
	return "", fmt.Errorf("%s", strings.Join(errs, " | "))
}

// ExecuteBulkLabels applies port descriptions across multiple ports on one switch in a single session.
func ExecuteBulkLabels(ctx context.Context, target models.SwitchTarget, req models.BulkLabelRequest) (applied int, failed int, proto string, errs []string) {
	if len(req.Items) == 0 {
		return 0, 0, "", nil
	}
	if strings.TrimSpace(req.SNMPWriteCommunity) != "" {
		target.SNMPWriteCommunity = strings.TrimSpace(req.SNMPWriteCommunity)
	}
	if strings.TrimSpace(req.Username) != "" {
		target.Username = strings.TrimSpace(req.Username)
	}
	if req.Password != "" {
		target.Password = req.Password
	}
	if req.EnablePass != "" {
		target.EnablePass = req.EnablePass
	}

	// Sanitize all descriptions up front
	items := make([]models.BulkLabelItem, len(req.Items))
	for i, it := range req.Items {
		it.Description = SanitizePortDescription(it.Description)
		items[i] = it
	}

	// 1. Try single SNMP SET session first
	if target.Protocol != models.ProtoSSH && target.Protocol != models.ProtoTelnet {
		a, f, snmpErrs := bulkLabelSNMP(ctx, target, items)
		if a > 0 {
			if req.SaveConfig && target.Password != "" {
				_, _ = executePortActionCLI(ctx, target, models.PortActionRequest{Action: "save_config"})
			}
			return a, f, "SNMP", snmpErrs
		}
		if len(snmpErrs) > 0 {
			errs = append(errs, "SNMP SET: "+snmpErrs[0])
		}
	}

	// 2. Fall back to single SSH / Telnet CLI session
	if target.Protocol != models.ProtoSNMP && (target.Password != "" || target.Protocol == models.ProtoSSH || target.Protocol == models.ProtoTelnet) {
		a, f, p, cliErrs := bulkLabelCLI(ctx, target, items, req.SaveConfig)
		if a > 0 {
			return a, f, p, cliErrs
		}
		errs = append(errs, cliErrs...)
		return 0, len(items), p, errs
	}

	return 0, len(items), "", errs
}

func snmpWriteCommunity(target models.SwitchTarget) string {
	if strings.TrimSpace(target.SNMPWriteCommunity) != "" {
		return strings.TrimSpace(target.SNMPWriteCommunity)
	}
	if target.SNMPCommunity != "" && !strings.EqualFold(target.SNMPCommunity, "public") {
		return target.SNMPCommunity
	}
	return "private"
}

func openSNMPWriteClient(ctx context.Context, target models.SwitchTarget) (*gosnmp.GoSNMP, error) {
	comm := snmpWriteCommunity(target)
	client := buildSNMPClient(
		target.Host, target.SNMPPort, target.SNMPVersion, comm,
		target.SNMPv3User, target.SNMPv3Auth, target.SNMPv3AuthKey, target.SNMPv3Priv, target.SNMPv3PrivKey,
		3*time.Second,
	)
	client.Context = ctx
	if err := client.Connect(); err != nil {
		return nil, err
	}
	return client, nil
}

func snmpSetSingle(client *gosnmp.GoSNMP, pdu gosnmp.SnmpPDU) error {
	res, err := client.Set([]gosnmp.SnmpPDU{pdu})
	if err != nil {
		return err
	}
	if res.Error != gosnmp.NoError {
		return fmt.Errorf("SNMP error: %s", res.Error.String())
	}
	return nil
}

func executePortActionSNMP(ctx context.Context, target models.SwitchTarget, req models.PortActionRequest) error {
	client, err := openSNMPWriteClient(ctx, target)
	if err != nil {
		return err
	}
	defer client.Conn.Close()

	ifIdx := req.IfIndex
	if ifIdx <= 0 {
		ifIdx = req.PortNumber
	}
	portNum := req.PortNumber
	if portNum <= 0 {
		portNum = ifIdx
	}

	switch req.Action {
	case "port_enable":
		return snmpSetSingle(client, gosnmp.SnmpPDU{
			Name:  fmt.Sprintf("%s.%d", oidIfAdminStatusBase, ifIdx),
			Type:  gosnmp.Integer,
			Value: 1,
		})
	case "port_disable":
		return snmpSetSingle(client, gosnmp.SnmpPDU{
			Name:  fmt.Sprintf("%s.%d", oidIfAdminStatusBase, ifIdx),
			Type:  gosnmp.Integer,
			Value: 2,
		})
	case "set_description":
		return snmpSetSingle(client, gosnmp.SnmpPDU{
			Name:  fmt.Sprintf("%s.%d", oidIfAliasBase, ifIdx),
			Type:  gosnmp.OctetString,
			Value: req.Description,
		})
	case "set_vlan":
		return snmpSetSingle(client, gosnmp.SnmpPDU{
			Name:  fmt.Sprintf("%s.%d", oidDot1qPvidBase, portNum),
			Type:  gosnmp.Gauge32,
			Value: uint(req.VLAN),
		})
	case "poe_enable":
		return setPoEStateSNMP(client, portNum, true)
	case "poe_disable":
		return setPoEStateSNMP(client, portNum, false)
	case "poe_restart":
		if err := setPoEStateSNMP(client, portNum, false); err != nil {
			return err
		}
		select {
		case <-ctx.Done():
			// Best effort to re-enable before returning
			_ = setPoEStateSNMP(client, portNum, true)
			return ctx.Err()
		case <-time.After(time.Duration(req.WaitSeconds) * time.Second):
		}
		return setPoEStateSNMP(client, portNum, true)
	default:
		return fmt.Errorf("unsupported action %q", req.Action)
	}
}

func setPoEStateSNMP(client *gosnmp.GoSNMP, portNum int, enable bool) error {
	val := 2 // RFC 3621 TruthValue: 1=true, 2=false
	if enable {
		val = 1
	}
	// 1. Standard RFC 3621 POWER-ETHERNET-MIB (pethPsePortAdminEnable.1.<port>)
	errRFC := snmpSetSingle(client, gosnmp.SnmpPDU{
		Name:  fmt.Sprintf("%s.%d", oidPethAdminBase, portNum),
		Type:  gosnmp.Integer,
		Value: val,
	})
	if errRFC == nil {
		return nil
	}

	// 2. Advice / KTI / SparX enterprise PoE admin OID (<sysObjectID>.2.13.1.1.1.2.<port>)
	if sysRes, gErr := client.Get([]string{oidSysObjectID}); gErr == nil && len(sysRes.Variables) > 0 {
		sysObjID := pduString(sysRes.Variables[0])
		if strings.HasPrefix(sysObjID, ".1.3.6.1.4.1.5205.") {
			entVal := 0 // enterprise PoE enable: 1=enable, 0=disable (also try 2=disable if needed)
			if enable {
				entVal = 1
			}
			if errEnt := snmpSetSingle(client, gosnmp.SnmpPDU{
				Name:  fmt.Sprintf("%s.2.13.1.1.1.2.%d", sysObjID, portNum),
				Type:  gosnmp.Integer,
				Value: entVal,
			}); errEnt == nil {
				return nil
			}
		}
	}
	return errRFC
}

func bulkLabelSNMP(ctx context.Context, target models.SwitchTarget, items []models.BulkLabelItem) (applied, failed int, errs []string) {
	client, err := openSNMPWriteClient(ctx, target)
	if err != nil {
		return 0, len(items), []string{err.Error()}
	}
	defer client.Conn.Close()

	for _, it := range items {
		if ctx.Err() != nil {
			errs = append(errs, ctx.Err().Error())
			failed += len(items) - applied - failed
			break
		}
		ifIdx := it.IfIndex
		if ifIdx <= 0 {
			ifIdx = it.PortNumber
		}
		if err := snmpSetSingle(client, gosnmp.SnmpPDU{
			Name:  fmt.Sprintf("%s.%d", oidIfAliasBase, ifIdx),
			Type:  gosnmp.OctetString,
			Value: it.Description,
		}); err != nil {
			failed++
			errs = append(errs, fmt.Sprintf("Port %d: %v", it.PortNumber, err))
			// If very first port fails with access/auth/timeout, abort SNMP so CLI fallback runs immediately
			if applied == 0 && failed == 1 {
				return 0, len(items), errs
			}
		} else {
			applied++
		}
	}
	return applied, failed, errs
}

func openWriteCLISession(ctx context.Context, target models.SwitchTarget) (cliSession, string, error) {
	timeout := 8 * time.Second
	if target.Protocol == models.ProtoTelnet {
		s, err := dialTelnetCLI(ctx, target.Host, target.TelnetPort, target.Username, target.Password, target.EnablePass, timeout)
		return s, "Telnet", err
	}
	var errs []string
	if s, err := dialSSHCLI(ctx, target.Host, target.SSHPort, target.Username, target.Password, target.EnablePass, timeout); err == nil {
		return s, "SSH", nil
	} else {
		errs = append(errs, "SSH: "+err.Error())
	}
	if target.Protocol != models.ProtoSSH {
		if s, err := dialTelnetCLI(ctx, target.Host, target.TelnetPort, target.Username, target.Password, target.EnablePass, timeout); err == nil {
			return s, "Telnet", nil
		} else {
			errs = append(errs, "Telnet: "+err.Error())
		}
	}
	return nil, "", fmt.Errorf("%s", strings.Join(errs, " | "))
}

// interfaceCLICandidates returns candidate CLI interface names to try when entering interface config mode.
func interfaceCLICandidates(portName string, portNum int) []string {
	var cands []string
	add := func(s string) {
		s = strings.TrimSpace(s)
		if s == "" {
			return
		}
		for _, ex := range cands {
			if strings.EqualFold(ex, s) {
				return
			}
		}
		cands = append(cands, s)
	}
	if portName != "" {
		add(portName)
	}
	if portNum > 0 {
		add(fmt.Sprintf("GigabitEthernet 1/%d", portNum))
		add(fmt.Sprintf("Gi1/0/%d", portNum))
		add(fmt.Sprintf("1/0/%d", portNum))
		add(fmt.Sprintf("ethernet 1/0/%d", portNum))
		add(fmt.Sprintf("1/%d", portNum))
		add(strconv.Itoa(portNum))
	}
	return cands
}

func enterInterfaceConfig(sess cliSession, portName string, portNum int) (string, error) {
	_, _ = sess.SendCommand("configure terminal", 900*time.Millisecond)
	var lastOut string
	for _, ifName := range interfaceCLICandidates(portName, portNum) {
		out, err := sess.SendCommand("interface "+ifName, 800*time.Millisecond)
		if err != nil {
			return "", err
		}
		lastOut = out
		if !cliErrRe.MatchString(out) {
			return ifName, nil
		}
	}
	return "", fmt.Errorf("could not enter interface config for port %d (%s): %s", portNum, portName, strings.TrimSpace(lastOut))
}

func runFirstAccepted(sess cliSession, cmds []string, wait time.Duration) error {
	var lastOut string
	for _, cmd := range cmds {
		out, err := sess.SendCommand(cmd, wait)
		if err != nil {
			return err
		}
		lastOut = out
		if !cliErrRe.MatchString(out) {
			return nil
		}
	}
	return fmt.Errorf("switch rejected command (%s): %s", strings.Join(cmds, " / "), strings.TrimSpace(lastOut))
}

func saveConfigCLI(sess cliSession) error {
	_, _ = sess.SendCommand("end", 600*time.Millisecond)
	out, err := sess.SendCommand("copy running-config startup-config", 2500*time.Millisecond)
	if err == nil && !cliErrRe.MatchString(out) {
		low := strings.ToLower(out)
		if strings.Contains(low, "[y/n]") || strings.Contains(low, "overwrite") || strings.Contains(low, "confirm") || strings.Contains(low, "destination") {
			_, _ = sess.SendCommand("y", 2500*time.Millisecond)
		}
		return nil
	}
	return runFirstAccepted(sess, []string{"write memory", "save", "copy running-config flash:startup-config"}, 2500*time.Millisecond)
}

func executePortActionCLI(ctx context.Context, target models.SwitchTarget, req models.PortActionRequest) (string, error) {
	sess, proto, err := openWriteCLISession(ctx, target)
	if err != nil {
		return "", err
	}
	defer sess.Close()

	if req.Action == "save_config" {
		if err := saveConfigCLI(sess); err != nil {
			return proto, err
		}
		return proto, nil
	}

	if _, err := enterInterfaceConfig(sess, req.PortName, req.PortNumber); err != nil {
		return proto, err
	}

	var actErr error
	switch req.Action {
	case "port_enable":
		actErr = runFirstAccepted(sess, []string{"no shutdown", "enable"}, 1000*time.Millisecond)
	case "port_disable":
		actErr = runFirstAccepted(sess, []string{"shutdown", "disable"}, 1000*time.Millisecond)
	case "poe_enable":
		actErr = runFirstAccepted(sess, []string{"poe mode standard", "poe", "power inline auto", "poe enable"}, 1200*time.Millisecond)
	case "poe_disable":
		actErr = runFirstAccepted(sess, []string{"no poe", "power inline never", "poe disable"}, 1200*time.Millisecond)
	case "poe_restart":
		actErr = runFirstAccepted(sess, []string{"no poe", "power inline never", "poe disable"}, 1200*time.Millisecond)
		if actErr == nil {
			select {
			case <-ctx.Done():
				_ = runFirstAccepted(sess, []string{"poe mode standard", "poe", "power inline auto", "poe enable"}, 1200*time.Millisecond)
				return proto, ctx.Err()
			case <-time.After(time.Duration(req.WaitSeconds) * time.Second):
			}
			actErr = runFirstAccepted(sess, []string{"poe mode standard", "poe", "power inline auto", "poe enable"}, 1200*time.Millisecond)
		}
	case "set_description":
		if req.Description == "" {
			actErr = runFirstAccepted(sess, []string{"no description"}, 900*time.Millisecond)
		} else {
			actErr = runFirstAccepted(sess, []string{"description " + req.Description, fmt.Sprintf("description \"%s\"", req.Description)}, 900*time.Millisecond)
		}
	case "set_vlan":
		_ = runFirstAccepted(sess, []string{"switchport mode access"}, 700*time.Millisecond)
		actErr = runFirstAccepted(sess, []string{
			fmt.Sprintf("switchport access vlan %d", req.VLAN),
			fmt.Sprintf("switchport pvid %d", req.VLAN),
		}, 1000*time.Millisecond)
	default:
		actErr = fmt.Errorf("unsupported action %q", req.Action)
	}

	_, _ = sess.SendCommand("end", 600*time.Millisecond)
	if actErr != nil {
		return proto, actErr
	}
	if req.SaveConfig {
		_ = saveConfigCLI(sess)
	}
	return proto, nil
}

func bulkLabelCLI(ctx context.Context, target models.SwitchTarget, items []models.BulkLabelItem, saveCfg bool) (applied, failed int, proto string, errs []string) {
	sess, proto, err := openWriteCLISession(ctx, target)
	if err != nil {
		return 0, len(items), "", []string{err.Error()}
	}
	defer sess.Close()

	_, _ = sess.SendCommand("configure terminal", 900*time.Millisecond)
	for _, it := range items {
		if ctx.Err() != nil {
			errs = append(errs, ctx.Err().Error())
			failed += len(items) - applied - failed
			break
		}
		if _, err := enterInterfaceConfig(sess, it.PortName, it.PortNumber); err != nil {
			failed++
			errs = append(errs, fmt.Sprintf("Port %d: %v", it.PortNumber, err))
			continue
		}
		var cmdErr error
		if it.Description == "" {
			cmdErr = runFirstAccepted(sess, []string{"no description"}, 800*time.Millisecond)
		} else {
			cmdErr = runFirstAccepted(sess, []string{"description " + it.Description, fmt.Sprintf("description \"%s\"", it.Description)}, 800*time.Millisecond)
		}
		_, _ = sess.SendCommand("exit", 500*time.Millisecond)
		if cmdErr != nil {
			failed++
			errs = append(errs, fmt.Sprintf("Port %d: %v", it.PortNumber, cmdErr))
		} else {
			applied++
		}
	}
	_, _ = sess.SendCommand("end", 600*time.Millisecond)
	if saveCfg && applied > 0 {
		_ = saveConfigCLI(sess)
	}
	return applied, failed, proto, errs
}

// RefreshSwitchPortSNMP quickly re-reads live admin/oper status, description, PVID, and PoE state for a single port.
func RefreshSwitchPortSNMP(ctx context.Context, target models.SwitchTarget, port *models.PortInfo) {
	if port == nil || target.Host == "" {
		return
	}
	client := buildSNMPClient(
		target.Host, target.SNMPPort, target.SNMPVersion, target.SNMPCommunity,
		target.SNMPv3User, target.SNMPv3Auth, target.SNMPv3AuthKey, target.SNMPv3Priv, target.SNMPv3PrivKey,
		2*time.Second,
	)
	client.Context = ctx
	if err := client.Connect(); err != nil {
		return
	}
	defer client.Conn.Close()

	ifIdx := port.IfIndex
	if ifIdx <= 0 {
		ifIdx = port.PortNumber
	}
	portNum := port.PortNumber
	if portNum <= 0 {
		portNum = ifIdx
	}

	oids := []string{
		fmt.Sprintf("%s.%d", oidIfAdminStatusBase, ifIdx),
		fmt.Sprintf("%s.%d", oidIfOperStatus, ifIdx),
		fmt.Sprintf("%s.%d", oidIfAliasBase, ifIdx),
		fmt.Sprintf("%s.%d", oidDot1qPvidBase, portNum),
		fmt.Sprintf("%s.%d", oidPethAdminBase, portNum),
		oidSysObjectID,
	}
	if res, err := client.Get(oids); err == nil {
		var sysObjID string
		for _, pdu := range res.Variables {
			if pdu.Type == gosnmp.NoSuchObject || pdu.Type == gosnmp.NoSuchInstance {
				continue
			}
			switch pdu.Name {
			case oids[0]:
				if gosnmp.ToBigInt(pdu.Value).Int64() == 1 {
					port.AdminStatus = "Up"
				} else {
					port.AdminStatus = "Down"
				}
			case oids[1]:
				if gosnmp.ToBigInt(pdu.Value).Int64() == 1 {
					port.OperStatus = "Up"
				} else {
					port.OperStatus = "Down"
					port.SpeedLabel = "Down"
				}
			case oids[2]:
				port.Description = strings.TrimSpace(pduString(pdu))
			case oids[3]:
				if v := gosnmp.ToBigInt(pdu.Value).Int64(); v > 0 {
					port.VLAN = strconv.FormatInt(v, 10)
				}
			case oids[4]:
				port.PoEEnabled = gosnmp.ToBigInt(pdu.Value).Int64() == 1
			case oids[5]:
				sysObjID = pduString(pdu)
			}
		}
		if strings.HasPrefix(sysObjID, ".1.3.6.1.4.1.5205.") {
			wOID := fmt.Sprintf("%s.2.13.1.1.1.5.%d", sysObjID, portNum)
			cOID := fmt.Sprintf("%s.2.13.1.1.1.6.%d", sysObjID, portNum)
			sOID := fmt.Sprintf("%s.2.13.1.1.1.8.%d", sysObjID, portNum)
			if pr, pe := client.Get([]string{wOID, cOID, sOID}); pe == nil {
				for _, pdu := range pr.Variables {
					if pdu.Type == gosnmp.NoSuchObject || pdu.Type == gosnmp.NoSuchInstance {
						continue
					}
					switch pdu.Name {
					case wOID:
						if w, ok := parseNumberPrefix(pduString(pdu)); ok {
							port.PoEWatts = w
							port.PoEActive = w > 0.05
						}
					case cOID:
						if ma, ok := parseNumberPrefix(pduString(pdu)); ok {
							port.PoECurrentMa = int(ma)
						}
					case sOID:
						port.PoEStatus = pduString(pdu)
					}
				}
			}
		}
	}
}

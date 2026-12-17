package server

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"adviceportmap/internal/collector"
	"adviceportmap/internal/models"
)

func (s *AppServer) storeSwitchTargetsLocked(list []models.SwitchTarget) {
	if s.lastTargets == nil {
		s.lastTargets = make(map[string]models.SwitchTarget)
	}
	for _, t := range list {
		if t.ID != "" {
			s.lastTargets[t.ID] = t
		}
	}
}

func (s *AppServer) resolveSwitchTargetLocked(switchID string, sw *models.SwitchResult) models.SwitchTarget {
	if t, ok := s.lastTargets[switchID]; ok && t.Host != "" {
		return t
	}
	return models.SwitchTarget{
		ID:            sw.ID,
		Name:          sw.Name,
		Host:          sw.Host,
		Protocol:      models.ProtoAuto,
		SNMPVersion:   models.SNMPv2c,
		SNMPCommunity: "public",
		Username:      sw.Username,
	}
}

func recalcSwitchStats(sw *models.SwitchResult) {
	active := 0
	poePorts := 0
	totalW := 0.0
	for _, p := range sw.Ports {
		if strings.EqualFold(p.OperStatus, "Up") || len(p.Devices) > 0 {
			active++
		}
		if p.PoEActive || p.PoEWatts > 0 {
			poePorts++
			totalW += p.PoEWatts
		}
	}
	sw.ActivePorts = active
	sw.PoEPorts = poePorts
	sw.TotalPoEWatts = totalW
}

func (s *AppServer) handlePortAction(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "POST required", http.StatusMethodNotAllowed)
		return
	}
	var req models.PortActionRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, models.PortActionResult{OK: false, Error: err.Error()})
		return
	}
	if strings.TrimSpace(req.SwitchID) == "" || strings.TrimSpace(req.Action) == "" {
		writeJSON(w, http.StatusBadRequest, models.PortActionResult{OK: false, Error: "switchId and action are required"})
		return
	}

	s.mu.RLock()
	sum := s.lastSummary
	if sum == nil {
		s.mu.RUnlock()
		writeJSON(w, http.StatusBadRequest, models.PortActionResult{OK: false, Error: "No active scan loaded"})
		return
	}
	isDemo := sum.IsDemo
	swIdx := -1
	for i := range sum.Switches {
		if sum.Switches[i].ID == req.SwitchID {
			swIdx = i
			break
		}
	}
	if swIdx == -1 {
		s.mu.RUnlock()
		writeJSON(w, http.StatusNotFound, models.PortActionResult{OK: false, Error: "Switch not found"})
		return
	}
	swCopy := sum.Switches[swIdx]
	target := s.resolveSwitchTargetLocked(req.SwitchID, &swCopy)
	pIdx := -1
	if req.Action != "save_config" {
		for i := range swCopy.Ports {
			if (req.PortNumber > 0 && swCopy.Ports[i].PortNumber == req.PortNumber) ||
				(req.PortName != "" && swCopy.Ports[i].Name == req.PortName) {
				pIdx = i
				break
			}
		}
		if pIdx == -1 {
			s.mu.RUnlock()
			writeJSON(w, http.StatusNotFound, models.PortActionResult{OK: false, Error: "Port not found on switch"})
			return
		}
		if req.PortName == "" {
			req.PortName = swCopy.Ports[pIdx].Name
		}
		if req.PortNumber <= 0 {
			req.PortNumber = swCopy.Ports[pIdx].PortNumber
		}
		if req.IfIndex <= 0 {
			req.IfIndex = swCopy.Ports[pIdx].IfIndex
		}
	}
	s.mu.RUnlock()

	// Remember any session write credentials supplied by the user so they don't have to re-type them
	if req.SNMPWriteCommunity != "" || req.Password != "" || req.Username != "" {
		s.mu.Lock()
		t := s.resolveSwitchTargetLocked(req.SwitchID, &swCopy)
		if strings.TrimSpace(req.SNMPWriteCommunity) != "" {
			t.SNMPWriteCommunity = strings.TrimSpace(req.SNMPWriteCommunity)
		}
		if strings.TrimSpace(req.Username) != "" {
			t.Username = strings.TrimSpace(req.Username)
		}
		if req.Password != "" {
			t.Password = req.Password
		}
		if req.EnablePass != "" {
			t.EnablePass = req.EnablePass
		}
		s.storeSwitchTargetsLocked([]models.SwitchTarget{t})
		target = t
		s.mu.Unlock()
	}

	// Demo Mode simulation: apply realistic state transition in-memory!
	if isDemo {
		if req.Action == "poe_restart" {
			time.Sleep(650 * time.Millisecond)
		}
		s.mu.Lock()
		defer s.mu.Unlock()
		sw := &s.lastSummary.Switches[swIdx]
		var updatedPort *models.PortInfo
		if pIdx >= 0 && pIdx < len(sw.Ports) {
			p := &sw.Ports[pIdx]
			applyPortStateLocally(p, req)
			cp := *p
			updatedPort = &cp
		}
		recalcSwitchStats(sw)
		swOut := *sw
		writeJSON(w, http.StatusOK, models.PortActionResult{
			OK:            true,
			Action:        req.Action,
			ProtocolUsed:  "Demo",
			Message:       formatActionSuccessMsg(req, sw.Name, "Demo"),
			UpdatedPort:   updatedPort,
			UpdatedSwitch: &swOut,
		})
		return
	}

	// Real hardware execution (SNMP SET -> SSH -> Telnet)
	ctx, cancel := context.WithTimeout(r.Context(), 35*time.Second)
	defer cancel()

	proto, err := collector.ExecutePortAction(ctx, target, req)
	if err != nil {
		writeJSON(w, http.StatusOK, models.PortActionResult{
			OK:     false,
			Action: req.Action,
			Error:  err.Error(),
		})
		return
	}

	// Update local in-memory port state and refresh live SNMP telemetry (e.g. PoE draw after restart)
	s.mu.Lock()
	defer s.mu.Unlock()
	sw := &s.lastSummary.Switches[swIdx]
	var updatedPort *models.PortInfo
	if pIdx >= 0 && pIdx < len(sw.Ports) {
		p := &sw.Ports[pIdx]
		applyPortStateLocally(p, req)
		if req.Action == "poe_restart" {
			// Give powered device a brief moment to begin drawing PoE before live readback
			s.mu.Unlock()
			time.Sleep(1500 * time.Millisecond)
			pSnap := *p
			collector.RefreshSwitchPortSNMP(ctx, target, &pSnap)
			s.mu.Lock()
			sw = &s.lastSummary.Switches[swIdx]
			sw.Ports[pIdx] = pSnap
			p = &sw.Ports[pIdx]
		} else {
			pSnap := *p
			s.mu.Unlock()
			collector.RefreshSwitchPortSNMP(ctx, target, &pSnap)
			s.mu.Lock()
			sw = &s.lastSummary.Switches[swIdx]
			sw.Ports[pIdx] = pSnap
			p = &sw.Ports[pIdx]
		}
		cp := *p
		updatedPort = &cp
	}
	recalcSwitchStats(sw)
	swOut := *sw
	writeJSON(w, http.StatusOK, models.PortActionResult{
		OK:            true,
		Action:        req.Action,
		ProtocolUsed:  proto,
		Message:       formatActionSuccessMsg(req, sw.Name, proto),
		UpdatedPort:   updatedPort,
		UpdatedSwitch: &swOut,
	})
}

func (s *AppServer) handleBulkLabel(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "POST required", http.StatusMethodNotAllowed)
		return
	}
	var req models.BulkLabelRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, models.BulkLabelResult{OK: false, Error: err.Error()})
		return
	}
	if strings.TrimSpace(req.SwitchID) == "" || len(req.Items) == 0 {
		writeJSON(w, http.StatusBadRequest, models.BulkLabelResult{OK: false, Error: "switchId and at least one port label are required"})
		return
	}

	s.mu.RLock()
	sum := s.lastSummary
	if sum == nil {
		s.mu.RUnlock()
		writeJSON(w, http.StatusBadRequest, models.BulkLabelResult{OK: false, Error: "No active scan loaded"})
		return
	}
	isDemo := sum.IsDemo
	swIdx := -1
	for i := range sum.Switches {
		if sum.Switches[i].ID == req.SwitchID {
			swIdx = i
			break
		}
	}
	if swIdx == -1 {
		s.mu.RUnlock()
		writeJSON(w, http.StatusNotFound, models.BulkLabelResult{OK: false, Error: "Switch not found"})
		return
	}
	swCopy := sum.Switches[swIdx]
	target := s.resolveSwitchTargetLocked(req.SwitchID, &swCopy)
	// Fill missing ifIndex / portName from switch ports
	for i := range req.Items {
		for _, p := range swCopy.Ports {
			if p.PortNumber == req.Items[i].PortNumber {
				if req.Items[i].IfIndex <= 0 {
					req.Items[i].IfIndex = p.IfIndex
				}
				if req.Items[i].PortName == "" {
					req.Items[i].PortName = p.Name
				}
				break
			}
		}
	}
	s.mu.RUnlock()

	if isDemo {
		s.mu.Lock()
		defer s.mu.Unlock()
		sw := &s.lastSummary.Switches[swIdx]
		applied := 0
		for _, it := range req.Items {
			clean := collector.SanitizePortDescription(it.Description)
			for pi := range sw.Ports {
				if sw.Ports[pi].PortNumber == it.PortNumber {
					sw.Ports[pi].Description = clean
					applied++
					break
				}
			}
		}
		swOut := *sw
		writeJSON(w, http.StatusOK, models.BulkLabelResult{
			OK:            true,
			ProtocolUsed:  "Demo",
			AppliedCount:  applied,
			Message:       fmt.Sprintf("Labeled %d port(s) on %s (Demo)", applied, sw.Name),
			UpdatedSwitch: &swOut,
		})
		return
	}

	ctx, cancel := context.WithTimeout(r.Context(), 45*time.Second)
	defer cancel()

	applied, failed, proto, errs := collector.ExecuteBulkLabels(ctx, target, req)
	if applied == 0 {
		errMsg := "Failed to apply port labels"
		if len(errs) > 0 {
			errMsg = strings.Join(errs, " | ")
		}
		writeJSON(w, http.StatusOK, models.BulkLabelResult{
			OK:          false,
			FailedCount: failed,
			Errors:      errs,
			Error:       errMsg,
		})
		return
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	sw := &s.lastSummary.Switches[swIdx]
	for _, it := range req.Items {
		clean := collector.SanitizePortDescription(it.Description)
		for pi := range sw.Ports {
			if sw.Ports[pi].PortNumber == it.PortNumber {
				sw.Ports[pi].Description = clean
				break
			}
		}
	}
	swOut := *sw
	writeJSON(w, http.StatusOK, models.BulkLabelResult{
		OK:            true,
		ProtocolUsed:  proto,
		AppliedCount:  applied,
		FailedCount:   failed,
		Errors:        errs,
		Message:       fmt.Sprintf("Labeled %d port(s) on %s via %s", applied, sw.Name, proto),
		UpdatedSwitch: &swOut,
	})
}

func applyPortStateLocally(p *models.PortInfo, req models.PortActionRequest) {
	switch req.Action {
	case "port_disable":
		p.AdminStatus = "Down"
		p.OperStatus = "Down"
		p.SpeedLabel = "Down"
	case "port_enable":
		p.AdminStatus = "Up"
		if len(p.Devices) > 0 {
			p.OperStatus = "Up"
			if p.SpeedLabel == "Down" {
				p.SpeedLabel = "1G"
			}
		}
	case "poe_disable":
		p.PoEEnabled = false
		p.PoEActive = false
		p.PoEWatts = 0
		p.PoECurrentMa = 0
		p.PoEStatus = "Disabled"
	case "poe_enable":
		p.PoEEnabled = true
		if len(p.Devices) > 0 && p.MediaType != "SFP" {
			p.PoEActive = true
			if p.PoEWatts <= 0 {
				p.PoEWatts = 6.5
			}
			p.PoEStatus = "Delivering"
		}
	case "poe_restart":
		p.PoEEnabled = true
		if len(p.Devices) > 0 && p.MediaType != "SFP" {
			p.PoEActive = true
			p.PoEStatus = "Delivering (Restarted)"
		}
	case "set_description":
		p.Description = collector.SanitizePortDescription(req.Description)
	case "set_vlan":
		p.VLAN = strconv.Itoa(req.VLAN)
	}
}

func formatActionSuccessMsg(req models.PortActionRequest, swName, proto string) string {
	pLabel := req.PortName
	if pLabel == "" {
		pLabel = fmt.Sprintf("Port %d", req.PortNumber)
	}
	switch req.Action {
	case "poe_restart":
		return fmt.Sprintf("Power-cycled PoE on %s %s via %s", swName, pLabel, proto)
	case "poe_enable":
		return fmt.Sprintf("Enabled PoE on %s %s via %s", swName, pLabel, proto)
	case "poe_disable":
		return fmt.Sprintf("Disabled PoE on %s %s via %s", swName, pLabel, proto)
	case "port_enable":
		return fmt.Sprintf("Enabled %s %s via %s", swName, pLabel, proto)
	case "port_disable":
		return fmt.Sprintf("Disabled %s %s via %s", swName, pLabel, proto)
	case "set_description":
		return fmt.Sprintf("Updated description on %s %s to %q via %s", swName, pLabel, collector.SanitizePortDescription(req.Description), proto)
	case "set_vlan":
		return fmt.Sprintf("Changed %s %s to VLAN %d via %s", swName, pLabel, req.VLAN, proto)
	case "save_config":
		return fmt.Sprintf("Saved running config to flash on %s via %s", swName, proto)
	default:
		return fmt.Sprintf("Action %s completed on %s via %s", req.Action, swName, proto)
	}
}

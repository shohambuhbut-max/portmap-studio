package server

import (
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"adviceportmap/internal/discovery"
	"adviceportmap/internal/models"
)

var slugCleanRe = regexp.MustCompile(`[^a-zA-Z0-9_-]+`)

func sanitizeNetworkID(name string) string {
	s := strings.TrimSpace(strings.ToLower(name))
	s = strings.ReplaceAll(s, " ", "-")
	s = slugCleanRe.ReplaceAllString(s, "-")
	s = strings.Trim(s, "-")
	if s == "" {
		s = fmt.Sprintf("site-%d", time.Now().Unix())
	}
	if len(s) > 48 {
		s = s[:48]
	}
	return s
}

func (s *AppServer) networkFilePath(id string) string {
	safe := sanitizeNetworkID(id)
	return filepath.Join(s.networksDir, safe+".json")
}

func (s *AppServer) listSavedNetworks() []models.SavedNetworkMeta {
	entries, err := os.ReadDir(s.networksDir)
	if err != nil {
		return []models.SavedNetworkMeta{}
	}
	out := make([]models.SavedNetworkMeta, 0, len(entries))
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(strings.ToLower(e.Name()), ".json") {
			continue
		}
		b, err := os.ReadFile(filepath.Join(s.networksDir, e.Name()))
		if err != nil {
			continue
		}
		var snap models.SavedNetwork
		if err := json.Unmarshal(b, &snap); err != nil || snap.Summary == nil {
			continue
		}
		if snap.ID == "" {
			snap.ID = strings.TrimSuffix(e.Name(), filepath.Ext(e.Name()))
		}
		out = append(out, snap.SavedNetworkMeta)
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].SavedAt.After(out[j].SavedAt)
	})
	return out
}

func (s *AppServer) writeSavedNetwork(snap *models.SavedNetwork) error {
	if err := os.MkdirAll(s.networksDir, 0755); err != nil {
		return err
	}
	b, err := json.MarshalIndent(snap, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(s.networkFilePath(snap.ID), b, 0600)
}

func computeNetworkMeta(id, name, notes string, sum *models.ScanSummary) models.SavedNetworkMeta {
	totalPoE := 0.0
	for _, sw := range sum.Switches {
		totalPoE += sw.TotalPoEWatts
	}
	scannedAt := sum.CompletedAt
	if scannedAt.IsZero() {
		scannedAt = time.Now()
	}
	return models.SavedNetworkMeta{
		ID:            id,
		Name:          name,
		Notes:         notes,
		SavedAt:       time.Now(),
		ScannedAt:     scannedAt,
		SwitchCount:   len(sum.Switches),
		AccessDevices: sum.AccessDevices,
		TotalPoEWatts: totalPoE,
	}
}

func (s *AppServer) handleNetworks(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		writeJSON(w, http.StatusOK, s.listSavedNetworks())

	case http.MethodPost:
		var req struct {
			Name     string                `json:"name"`
			Notes    string                `json:"notes"`
			Switches []models.SwitchTarget `json:"switches"`
			Options  *models.ScanOptions   `json:"options"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
			return
		}
		s.mu.RLock()
		sum := s.lastSummary
		s.mu.RUnlock()
		if sum == nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": "No scan results to save yet — run a scan first."})
			return
		}
		name := strings.TrimSpace(req.Name)
		if name == "" {
			name = "Network " + time.Now().Format("2006-01-02 15:04")
		}
		id := sanitizeNetworkID(name)
		// Strip plaintext switch passwords unless explicitly kept? Keep structure intact as user's local portable snapshot
		snap := &models.SavedNetwork{
			SavedNetworkMeta: computeNetworkMeta(id, name, strings.TrimSpace(req.Notes), sum),
			Switches:         req.Switches,
			Options:          req.Options,
			Summary:          sum,
		}
		if err := s.writeSavedNetwork(snap); err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"saved":    snap.SavedNetworkMeta,
			"networks": s.listSavedNetworks(),
		})

	case http.MethodDelete:
		id := strings.TrimSpace(r.URL.Query().Get("id"))
		if id == "" {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": "id required"})
			return
		}
		_ = os.Remove(s.networkFilePath(id))
		writeJSON(w, http.StatusOK, s.listSavedNetworks())

	default:
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
	}
}

func (s *AppServer) handleNetworkLoad(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "POST required", http.StatusMethodNotAllowed)
		return
	}
	var body struct {
		ID string `json:"id"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil || strings.TrimSpace(body.ID) == "" {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "Network id required"})
		return
	}
	b, err := os.ReadFile(s.networkFilePath(body.ID))
	if err != nil {
		writeJSON(w, http.StatusNotFound, map[string]any{"error": "Saved network not found"})
		return
	}
	var snap models.SavedNetwork
	if err := json.Unmarshal(b, &snap); err != nil || snap.Summary == nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "Saved network file is corrupted"})
		return
	}

	if len(snap.Summary.Subnets) == 0 {
		snap.Summary.Subnets = discovery.BuildSubnetAvailability(discovery.AvailabilityInput{
			Switches: snap.Summary.Switches,
		})
	}

	s.mu.Lock()
	s.lastSummary = snap.Summary
	s.storeSwitchTargetsLocked(snap.Switches)
	s.mu.Unlock()

	writeJSON(w, http.StatusOK, snap)
}

func (s *AppServer) handleNetworkExportFile(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "POST required", http.StatusMethodNotAllowed)
		return
	}
	var req struct {
		Name     string                `json:"name"`
		Notes    string                `json:"notes"`
		Switches []models.SwitchTarget `json:"switches"`
		Options  *models.ScanOptions   `json:"options"`
	}
	_ = json.NewDecoder(r.Body).Decode(&req)

	s.mu.RLock()
	sum := s.lastSummary
	ownerHwnd := s.ownerHwnd
	s.mu.RUnlock()
	if sum == nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "No scan results to export yet."})
		return
	}
	name := strings.TrimSpace(req.Name)
	if name == "" {
		name = "Network_Snapshot_" + time.Now().Format("2006-01-02_1504")
	}
	snap := &models.SavedNetwork{
		SavedNetworkMeta: computeNetworkMeta(sanitizeNetworkID(name), name, strings.TrimSpace(req.Notes), sum),
		Switches:         req.Switches,
		Options:          req.Options,
		Summary:          sum,
	}
	data, err := json.MarshalIndent(snap, "", "  ")
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
		return
	}
	defName := sanitizeNetworkID(name) + ".pmap.json"
	savePath, cancelled, dlgErr := ShowSaveFileDialog(
		ownerHwnd,
		"Export Saved Network Snapshot",
		defName,
		"PortMap Snapshot (*.pmap.json;*.json)\x00*.pmap.json;*.json\x00All Files (*.*)\x00*.*\x00\x00",
		"json",
	)
	if cancelled {
		writeJSON(w, http.StatusOK, map[string]any{"cancelled": true})
		return
	}
	if dlgErr != nil {
		savePath = defaultExportPath(defName)
	}
	if err := os.WriteFile(savePath, data, 0644); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"saved": true, "path": savePath, "bytes": len(data)})
}

func (s *AppServer) handleNetworkImportFile(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "POST required", http.StatusMethodNotAllowed)
		return
	}
	s.mu.RLock()
	ownerHwnd := s.ownerHwnd
	s.mu.RUnlock()

	openPath, cancelled, dlgErr := ShowOpenFileDialog(
		ownerHwnd,
		"Open Saved Network Snapshot",
		"PortMap Snapshot (*.pmap.json;*.apm.json;*.json)\x00*.pmap.json;*.apm.json;*.json\x00All Files (*.*)\x00*.*\x00\x00",
	)
	if cancelled {
		writeJSON(w, http.StatusOK, map[string]any{"cancelled": true})
		return
	}
	if dlgErr != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": dlgErr.Error()})
		return
	}
	b, err := os.ReadFile(openPath)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
		return
	}
	var snap models.SavedNetwork
	if err := json.Unmarshal(b, &snap); err != nil || snap.Summary == nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "Selected file is not a valid PortMap network snapshot."})
		return
	}
	if snap.Name == "" {
		snap.Name = strings.TrimSuffix(filepath.Base(openPath), filepath.Ext(openPath))
	}
	if snap.ID == "" {
		snap.ID = sanitizeNetworkID(snap.Name)
	}
	if snap.SavedAt.IsZero() {
		snap.SavedAt = time.Now()
	}

	if len(snap.Summary.Subnets) == 0 {
		snap.Summary.Subnets = discovery.BuildSubnetAvailability(discovery.AvailabilityInput{
			Switches: snap.Summary.Switches,
		})
	}

	// Save into local library too & activate immediately
	_ = s.writeSavedNetwork(&snap)
	s.mu.Lock()
	s.lastSummary = snap.Summary
	s.storeSwitchTargetsLocked(snap.Switches)
	s.mu.Unlock()

	writeJSON(w, http.StatusOK, map[string]any{
		"loaded":   snap,
		"networks": s.listSavedNetworks(),
	})
}

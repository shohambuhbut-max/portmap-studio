package server

import (
	"context"
	"embed"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io/fs"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"adviceportmap/internal/collector"
	"adviceportmap/internal/demo"
	"adviceportmap/internal/discovery"
	"adviceportmap/internal/export"
	"adviceportmap/internal/models"
	"adviceportmap/internal/topology"
)

//go:embed ui/*
var uiFS embed.FS

// AppServer serves the embedded frontend and local REST/SSE scan & export APIs.
type AppServer struct {
	mu          sync.RWMutex
	ownerHwnd   uintptr
	lastSummary *models.ScanSummary
	lastTargets map[string]models.SwitchTarget
	scanning    bool
	cancelScan  context.CancelFunc
	subscribers map[chan models.ScanEvent]struct{}
	profilePath string
	networksDir string
}

// SetOwnerWindow stores the native Win32 HWND so Save As dialogs open modally on top of the app window.
func (s *AppServer) SetOwnerWindow(hwnd uintptr) {
	s.mu.Lock()
	s.ownerHwnd = hwnd
	s.mu.Unlock()
}

func NewAppServer() *AppServer {
	exePath, err := os.Executable()
	dir := "."
	if err == nil {
		dir = filepath.Dir(exePath)
	}
	return &AppServer{
		subscribers: make(map[chan models.ScanEvent]struct{}),
		profilePath: filepath.Join(dir, "portmap-profiles.json"),
		networksDir: filepath.Join(dir, "saved-networks"),
	}
}

// Start binds to a random localhost port and starts serving HTTP in the background.
func (s *AppServer) Start() (string, *http.Server, error) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return "", nil, err
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/api/subnets", s.handleSubnets)
	mux.HandleFunc("/api/subnets/probe", s.handleProbeSubnet)
	mux.HandleFunc("/api/discover-switches", s.handleDiscoverSwitches)
	mux.HandleFunc("/api/test-switch", s.handleTestSwitch)
	mux.HandleFunc("/api/scan", s.handleStartScan)
	mux.HandleFunc("/api/scan/cancel", s.handleCancelScan)
	mux.HandleFunc("/api/scan/events", s.handleScanEvents)
	mux.HandleFunc("/api/demo", s.handleDemo)
	mux.HandleFunc("/api/results", s.handleResults)
	mux.HandleFunc("/api/port/action", s.handlePortAction)
	mux.HandleFunc("/api/port/auto-label", s.handleBulkLabel)
	mux.HandleFunc("/api/topology", s.handleTopology)
	mux.HandleFunc("/api/topology/save", s.handleTopologySave)
	mux.HandleFunc("/api/export/save", s.handleExportSave)
	mux.HandleFunc("/api/export/quicksave", s.handleExportQuickSave)
	mux.HandleFunc("/api/export/download", s.handleExportDownload)
	mux.HandleFunc("/api/open-file", s.handleOpenFile)
	mux.HandleFunc("/api/profiles", s.handleProfiles)
	mux.HandleFunc("/api/networks", s.handleNetworks)
	mux.HandleFunc("/api/networks/load", s.handleNetworkLoad)
	mux.HandleFunc("/api/networks/export-file", s.handleNetworkExportFile)
	mux.HandleFunc("/api/networks/import-file", s.handleNetworkImportFile)

	subUI, err := fs.Sub(uiFS, "ui")
	if err != nil {
		return "", nil, err
	}
	fileSrv := http.FileServer(http.FS(subUI))
	mux.Handle("/", fileSrv)

	srv := &http.Server{Handler: mux}
	go func() {
		_ = srv.Serve(ln)
	}()

	url := "http://" + ln.Addr().String()
	return url, srv, nil
}

func (s *AppServer) broadcast(ev models.ScanEvent) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	for ch := range s.subscribers {
		select {
		case ch <- ev:
		default:
		}
	}
}

func (s *AppServer) handleSubnets(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, discovery.DetectLocalSubnets())
}

// handleProbeSubnet runs a fresh paced ARP + ICMP sweep on a single CIDR subnet,
// merges results with the active scan summary's switches/devices, and updates summary.Subnets.
func (s *AppServer) handleProbeSubnet(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "POST required", http.StatusMethodNotAllowed)
		return
	}
	var body struct {
		CIDR string `json:"cidr"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil || strings.TrimSpace(body.CIDR) == "" {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "CIDR is required"})
		return
	}
	cidr := strings.TrimSpace(body.CIDR)
	ctx, cancel := context.WithTimeout(r.Context(), 50*time.Second)
	defer cancel()

	res, err := discovery.SweepSubnetThorough(ctx, cidr, nil)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}

	arpStore := discovery.NewARPStore()
	arpStore.AddBatch(res.ARPEntries)
	if localEntries, err := discovery.ReadLocalARPTable(ctx); err == nil {
		arpStore.AddBatch(localEntries)
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	var switches []models.SwitchResult
	var existingUsed []models.UsedIPInfo
	if s.lastSummary != nil {
		switches = s.lastSummary.Switches
		for _, sub := range s.lastSummary.Subnets {
			if sub.CIDR == cidr {
				existingUsed = sub.UsedIPs
				break
			}
		}
	}

	rebuilt := discovery.BuildSubnetAvailability(discovery.AvailabilityInput{
		SweptCIDRs:      []string{cidr},
		ARPStore:        arpStore,
		AliveIPs:        res.AliveIPs,
		Switches:        switches,
		LocalSubnets:    discovery.DetectLocalSubnets(),
		DefaultGateways: discovery.DetectDefaultGateways(),
		ExistingUsed:    existingUsed,
	})

	var updated *models.SubnetAvailability
	for i := range rebuilt {
		if rebuilt[i].CIDR == cidr {
			cp := rebuilt[i]
			updated = &cp
			break
		}
	}
	if updated == nil && len(rebuilt) > 0 {
		cp := rebuilt[0]
		updated = &cp
	}
	if updated == nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "Could not analyze subnet"})
		return
	}

	if s.lastSummary != nil {
		replaced := false
		for i := range s.lastSummary.Subnets {
			if s.lastSummary.Subnets[i].CIDR == updated.CIDR {
				s.lastSummary.Subnets[i] = *updated
				replaced = true
				break
			}
		}
		if !replaced {
			s.lastSummary.Subnets = append([]models.SubnetAvailability{*updated}, s.lastSummary.Subnets...)
		}
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"subnet":  updated,
		"subnets": func() []models.SubnetAvailability { if s.lastSummary != nil { return s.lastSummary.Subnets }; return rebuilt }(),
	})
}

func (s *AppServer) handleDiscoverSwitches(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "POST required", http.StatusMethodNotAllowed)
		return
	}
	var body struct {
		Subnets   []string `json:"subnets"`
		Community string   `json:"community"`
	}
	_ = json.NewDecoder(r.Body).Decode(&body)
	if len(body.Subnets) == 0 {
		for _, sub := range discovery.DetectLocalSubnets() {
			body.Subnets = append(body.Subnets, sub.CIDR)
		}
	}
	ctx, cancel := context.WithTimeout(r.Context(), 40*time.Second)
	defer cancel()
	found := collector.DiscoverSwitches(ctx, body.Subnets, body.Community)
	writeJSON(w, http.StatusOK, found)
}

func (s *AppServer) handleTestSwitch(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "POST required", http.StatusMethodNotAllowed)
		return
	}
	var target models.SwitchTarget
	if err := json.NewDecoder(r.Body).Decode(&target); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": err.Error()})
		return
	}
	if strings.TrimSpace(target.Host) == "" {
		writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "Host IP is required"})
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 12*time.Second)
	defer cancel()
	proto, info, err := collector.TestSwitchConnection(ctx, target)
	if err != nil {
		writeJSON(w, http.StatusOK, map[string]any{"ok": false, "error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "protocol": proto, "info": info})
}

func (s *AppServer) handleStartScan(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "POST required", http.StatusMethodNotAllowed)
		return
	}
	var req models.ScanRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}
	if len(req.Switches) == 0 {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "Add at least one switch before scanning"})
		return
	}

	s.mu.Lock()
	if s.scanning {
		s.mu.Unlock()
		writeJSON(w, http.StatusConflict, map[string]any{"error": "A scan is already running"})
		return
	}
	ctx, cancel := context.WithCancel(context.Background())
	s.scanning = true
	s.cancelScan = cancel
	s.storeSwitchTargetsLocked(req.Switches)
	s.mu.Unlock()

	go func() {
		defer func() {
			s.mu.Lock()
			s.scanning = false
			s.cancelScan = nil
			s.mu.Unlock()
			cancel()
		}()

		summary := collector.RunScan(ctx, req, func(ev models.ScanEvent) {
			s.broadcast(ev)
		})

		s.mu.Lock()
		s.lastSummary = summary
		s.mu.Unlock()

		s.broadcast(models.ScanEvent{
			Type:      "complete",
			Timestamp: time.Now().Format("15:04:05"),
			Percent:   100,
			Stage:     "Complete",
			Summary:   summary,
		})
	}()

	writeJSON(w, http.StatusAccepted, map[string]any{"started": true})
}

func (s *AppServer) handleCancelScan(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	if s.cancelScan != nil {
		s.cancelScan()
	}
	s.mu.Unlock()
	writeJSON(w, http.StatusOK, map[string]any{"cancelled": true})
}

func (s *AppServer) handleScanEvents(w http.ResponseWriter, r *http.Request) {
	flusher, ok := w.(http.Flusher)
	if !ok {
		http.Error(w, "SSE unsupported", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Connection", "keep-alive")

	ch := make(chan models.ScanEvent, 64)
	s.mu.Lock()
	s.subscribers[ch] = struct{}{}
	s.mu.Unlock()

	defer func() {
		s.mu.Lock()
		delete(s.subscribers, ch)
		s.mu.Unlock()
	}()

	// Initial ping
	_, _ = fmt.Fprintf(w, "event: ready\ndata: {}\n\n")
	flusher.Flush()

	ctx := r.Context()
	for {
		select {
		case <-ctx.Done():
			return
		case ev := <-ch:
			b, err := json.Marshal(ev)
			if err != nil {
				continue
			}
			_, _ = fmt.Fprintf(w, "data: %s\n\n", b)
			flusher.Flush()
		}
	}
}

func (s *AppServer) handleDemo(w http.ResponseWriter, r *http.Request) {
	summary := demo.BuildDemoSummary()
	s.mu.Lock()
	s.lastSummary = summary
	s.mu.Unlock()
	writeJSON(w, http.StatusOK, summary)
}

func (s *AppServer) handleResults(w http.ResponseWriter, r *http.Request) {
	s.mu.RLock()
	sum := s.lastSummary
	scanning := s.scanning
	s.mu.RUnlock()
	writeJSON(w, http.StatusOK, map[string]any{
		"scanning": scanning,
		"summary":  sum,
	})
}

func (s *AppServer) handleTopology(w http.ResponseWriter, r *http.Request) {
	s.mu.RLock()
	sum := s.lastSummary
	s.mu.RUnlock()
	writeJSON(w, http.StatusOK, topology.Build(sum))
}

func (s *AppServer) handleTopologySave(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "POST required", http.StatusMethodNotAllowed)
		return
	}
	var body struct {
		Format string `json:"format"` // "svg" or "png"
		Data   string `json:"data"`   // raw SVG text or base64 PNG (with or without data URL prefix)
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}
	ext := strings.ToLower(strings.TrimSpace(body.Format))
	if ext != "png" {
		ext = "svg"
	}

	var payload []byte
	if ext == "png" {
		raw := body.Data
		if idx := strings.Index(raw, ","); idx != -1 {
			raw = raw[idx+1:]
		}
		var err error
		payload, err = base64.StdEncoding.DecodeString(raw)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid PNG payload: " + err.Error()})
			return
		}
	} else {
		payload = []byte(body.Data)
	}

	s.mu.RLock()
	ownerHwnd := s.ownerHwnd
	s.mu.RUnlock()

	defName := fmt.Sprintf("Network_Topology_%s.%s", time.Now().Format("2006-01-02_1504"), ext)
	filter := "SVG Vector Graphic (*.svg)\x00*.svg\x00All Files (*.*)\x00*.*\x00\x00"
	title := "Export Network Topology (SVG)"
	if ext == "png" {
		filter = "PNG Image (*.png)\x00*.png\x00All Files (*.*)\x00*.*\x00\x00"
		title = "Export Network Topology (PNG)"
	}

	savePath, cancelled, dlgErr := ShowSaveFileDialog(ownerHwnd, title, defName, filter, ext)
	if cancelled {
		writeJSON(w, http.StatusOK, map[string]any{"cancelled": true})
		return
	}
	if dlgErr != nil {
		savePath = defaultExportPath(defName)
	}
	if !strings.HasSuffix(strings.ToLower(savePath), "."+ext) {
		savePath += "." + ext
	}
	if err := os.WriteFile(savePath, payload, 0644); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"saved": true,
		"path":  savePath,
		"bytes": len(payload),
	})
}

func (s *AppServer) handleExportSave(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "POST required", http.StatusMethodNotAllowed)
		return
	}
	var opts models.ExportOptions
	_ = json.NewDecoder(r.Body).Decode(&opts)

	s.mu.RLock()
	sum := s.lastSummary
	ownerHwnd := s.ownerHwnd
	s.mu.RUnlock()
	if sum == nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "No scan results to export yet — click Scan Switches first."})
		return
	}

	xlsxBytes, err := export.BuildExcel(sum, opts)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
		return
	}

	defName := fmt.Sprintf("Switch_Port_Map_%s.xlsx", time.Now().Format("2006-01-02_1504"))
	savePath, cancelled, dlgErr := ShowSaveExcelDialog(ownerHwnd, defName)
	if cancelled {
		writeJSON(w, http.StatusOK, map[string]any{"cancelled": true})
		return
	}
	if dlgErr != nil {
		// Fallback: save cleanly to Desktop (or next to exe) if Windows dialog fails
		savePath = defaultExportPath(defName)
	}
	if !strings.HasSuffix(strings.ToLower(savePath), ".xlsx") {
		savePath += ".xlsx"
	}
	if err := os.WriteFile(savePath, xlsxBytes, 0644); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"saved": true,
		"path":  savePath,
		"bytes": len(xlsxBytes),
	})
}

func (s *AppServer) handleExportQuickSave(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "POST required", http.StatusMethodNotAllowed)
		return
	}
	var opts models.ExportOptions
	_ = json.NewDecoder(r.Body).Decode(&opts)

	s.mu.RLock()
	sum := s.lastSummary
	s.mu.RUnlock()
	if sum == nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "No scan results to export yet — click Scan Switches first."})
		return
	}

	xlsxBytes, err := export.BuildExcel(sum, opts)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
		return
	}

	defName := fmt.Sprintf("Switch_Port_Map_%s.xlsx", time.Now().Format("2006-01-02_1504"))
	savePath := defaultExportPath(defName)
	if err := os.WriteFile(savePath, xlsxBytes, 0644); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"saved": true,
		"path":  savePath,
		"bytes": len(xlsxBytes),
	})
}

func defaultExportPath(fileName string) string {
	if home, err := os.UserHomeDir(); err == nil && home != "" {
		desktop := filepath.Join(home, "Desktop")
		if st, err := os.Stat(desktop); err == nil && st.IsDir() {
			return filepath.Join(desktop, fileName)
		}
		downloads := filepath.Join(home, "Downloads")
		if st, err := os.Stat(downloads); err == nil && st.IsDir() {
			return filepath.Join(downloads, fileName)
		}
	}
	if exe, err := os.Executable(); err == nil {
		return filepath.Join(filepath.Dir(exe), fileName)
	}
	return fileName
}

func (s *AppServer) handleExportDownload(w http.ResponseWriter, r *http.Request) {
	var opts models.ExportOptions
	_ = json.NewDecoder(r.Body).Decode(&opts)
	if r.Method == http.MethodGet {
		opts = models.ExportOptions{
			IncludeEmptyPorts:  true,
			IncludeUplinkMACs:  false,
			PerSwitchSheets:    true,
			IncludeDiagnostics: true,
		}
	}

	s.mu.RLock()
	sum := s.lastSummary
	s.mu.RUnlock()
	if sum == nil {
		http.Error(w, "No scan results available", http.StatusBadRequest)
		return
	}

	xlsxBytes, err := export.BuildExcel(sum, opts)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}

	filename := fmt.Sprintf("Switch_Port_Map_%s.xlsx", time.Now().Format("2006-01-02_1504"))
	w.Header().Set("Content-Type", "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet")
	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="%s"`, filename))
	_, _ = w.Write(xlsxBytes)
}

func (s *AppServer) handleOpenFile(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Path   string `json:"path"`
		Reveal bool   `json:"reveal"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil || body.Path == "" {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "Path required"})
		return
	}
	if err := OpenPathInOS(body.Path, body.Reveal); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *AppServer) handleProfiles(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		profiles := s.loadProfiles()
		writeJSON(w, http.StatusOK, profiles)
	case http.MethodPost:
		var prof models.SavedProfile
		if err := json.NewDecoder(r.Body).Decode(&prof); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
			return
		}
		prof.Name = strings.TrimSpace(prof.Name)
		if prof.Name == "" {
			prof.Name = "Default Site"
		}
		prof.UpdatedAt = time.Now()
		profiles := s.loadProfiles()
		replaced := false
		for i := range profiles {
			if strings.EqualFold(profiles[i].Name, prof.Name) {
				profiles[i] = prof
				replaced = true
				break
			}
		}
		if !replaced {
			profiles = append(profiles, prof)
		}
		if err := s.saveProfiles(profiles); err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, profiles)
	case http.MethodDelete:
		name := r.URL.Query().Get("name")
		profiles := s.loadProfiles()
		out := make([]models.SavedProfile, 0, len(profiles))
		for _, p := range profiles {
			if !strings.EqualFold(p.Name, name) {
				out = append(out, p)
			}
		}
		_ = s.saveProfiles(out)
		writeJSON(w, http.StatusOK, out)
	default:
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
	}
}

func (s *AppServer) loadProfiles() []models.SavedProfile {
	b, err := os.ReadFile(s.profilePath)
	if err != nil {
		return []models.SavedProfile{}
	}
	var list []models.SavedProfile
	if err := json.Unmarshal(b, &list); err != nil {
		return []models.SavedProfile{}
	}
	return list
}

func (s *AppServer) saveProfiles(list []models.SavedProfile) error {
	b, err := json.MarshalIndent(list, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(s.profilePath, b, 0600)
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

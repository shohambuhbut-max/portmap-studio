package fingerprint

import (
	"bytes"
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/gosnmp/gosnmp"

	"adviceportmap/internal/models"
	"adviceportmap/internal/oui"
)

// DeviceIdentity holds auto-detected manufacturer, exact model, device class, and optional firmware/name.
type DeviceIdentity struct {
	IP           string
	MAC          string
	Manufacturer string
	Model        string
	DeviceType   string // e.g. "PTZ Camera", "IP Camera", "ADAM Relay Module", "Horn Speaker", "Intercom", "DVR / NVR", "Switch"
	FriendlyName string
	Firmware     string
	Source       string // onvif, sadp, http, snmp, lldp
}

// Store indexes discovered device identities by both IP and normalized MAC.
type Store struct {
	mu    sync.RWMutex
	byIP  map[string]DeviceIdentity
	byMAC map[string]DeviceIdentity
}

func NewStore() *Store {
	return &Store{
		byIP:  make(map[string]DeviceIdentity),
		byMAC: make(map[string]DeviceIdentity),
	}
}

func (s *Store) Merge(id DeviceIdentity) {
	id.MAC = oui.NormalizeMAC(id.MAC)
	id.IP = strings.TrimSpace(id.IP)
	if id.IP == "" && id.MAC == "" {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	if id.IP != "" {
		s.byIP[id.IP] = mergeIdentity(s.byIP[id.IP], id)
	}
	if id.MAC != "" {
		s.byMAC[id.MAC] = mergeIdentity(s.byMAC[id.MAC], id)
	}
}

func (s *Store) Lookup(ip, mac string) (DeviceIdentity, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	var merged DeviceIdentity
	var found bool
	if norm := oui.NormalizeMAC(mac); norm != "" {
		if v, ok := s.byMAC[norm]; ok {
			merged = mergeIdentity(merged, v)
			found = true
		}
	}
	if ip != "" {
		if v, ok := s.byIP[ip]; ok {
			merged = mergeIdentity(merged, v)
			found = true
		}
	}
	return merged, found
}

func (s *Store) Count() int {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if len(s.byIP) > len(s.byMAC) {
		return len(s.byIP)
	}
	return len(s.byMAC)
}

func mergeIdentity(cur, incoming DeviceIdentity) DeviceIdentity {
	if cur.IP == "" {
		cur.IP = incoming.IP
	}
	if cur.MAC == "" {
		cur.MAC = incoming.MAC
	}
	if cur.Manufacturer == "" && incoming.Manufacturer != "" {
		cur.Manufacturer = incoming.Manufacturer
	}
	// Prefer a more specific model (e.g. ONVIF "DS-2DF8242I5X-AELW" or MNDP "RB CubeG-5ac60ay") over generic
	if incoming.Model != "" && !strings.EqualFold(incoming.Model, "RouterOS") {
		if cur.Model == "" || cur.Model == "ADAM-6000" || strings.EqualFold(cur.Model, "RouterOS") || (len(incoming.Model) > len(cur.Model) && cur.Source != "onvif") {
			cur.Model = incoming.Model
		}
	} else if incoming.Model != "" && cur.Model == "" {
		cur.Model = incoming.Model
	}
	if incoming.DeviceType != "" {
		if cur.DeviceType == "" ||
			(cur.DeviceType == "IP Camera" && incoming.DeviceType != "IP Camera") ||
			((cur.DeviceType == "Router" || cur.DeviceType == "Ubiquiti Device") && incoming.DeviceType == "Wireless Link") {
			cur.DeviceType = incoming.DeviceType
		}
	}
	if cur.FriendlyName == "" && cleanGenericWord(incoming.FriendlyName) != "" {
		cur.FriendlyName = cleanGenericWord(incoming.FriendlyName)
	}
	if cur.Firmware == "" && incoming.Firmware != "" {
		cur.Firmware = incoming.Firmware
	}
	if cur.Source == "" {
		cur.Source = incoming.Source
	} else if incoming.Source != "" && !strings.Contains(cur.Source, incoming.Source) {
		cur.Source = cur.Source + "+" + incoming.Source
	}
	return cur
}

// DiscoverMulticast runs fast, zero-credential LAN discovery (ONVIF, SADP, Ubiquiti UDP 10001,
// MikroTik MNDP UDP 5678, and SSDP/UPnP UDP 1900) in parallel across all active local IPv4 interfaces.
// Also returns any discovered IP-MAC pairs for ARP enrichment!
func DiscoverMulticast(ctx context.Context, store *Store) (discovered int, arpPairs []models.ARPEntry) {
	localIPs := activeLocalIPv4s()
	if len(localIPs) == 0 {
		return 0, nil
	}

	var (
		wg    sync.WaitGroup
		arpMu sync.Mutex
		seen  = make(map[string]bool)
	)
	addARP := func(ip, mac, src string) {
		norm := oui.NormalizeMAC(mac)
		if ip == "" || norm == "" {
			return
		}
		k := ip + "|" + norm
		arpMu.Lock()
		if !seen[k] {
			seen[k] = true
			arpPairs = append(arpPairs, models.ARPEntry{IP: ip, MAC: norm, Source: src})
		}
		arpMu.Unlock()
	}

	for _, lip := range localIPs {
		wg.Add(5)
		go func(ip net.IP) {
			defer wg.Done()
			probeONVIFOnIface(ctx, ip, store, addARP)
		}(lip)
		go func(ip net.IP) {
			defer wg.Done()
			probeSADPOnIface(ctx, ip, store, addARP)
		}(lip)
		go func(ip net.IP) {
			defer wg.Done()
			probeUbiquitiOnIface(ctx, ip, store, addARP)
		}(lip)
		go func(ip net.IP) {
			defer wg.Done()
			probeMNDPOnIface(ctx, ip, store, addARP)
		}(lip)
		go func(ip net.IP) {
			defer wg.Done()
			probeSSDPOnIface(ctx, ip, store)
		}(lip)
	}
	wg.Wait()
	return store.Count(), arpPairs
}

// ProbeHosts fingerprints a list of matched device IPs in parallel using:
//   - NetBIOS (UDP 137) & mDNS reverse PTR (UDP 5353) for computer/device names without DNS
//   - Unicast ONVIF (UDP 3702) & Ubiquiti (UDP 10001) for routed/IGMP-filtered networks
//   - HTTP & HTTPS banners + TLS certificate CN/Org inspection
//   - SNMP sysDescr + sysName + entPhysicalModelName
//   - RTSP OPTIONS banner (TCP 554) & Windows RDP/SMB (3389/445) role detection
func ProbeHosts(ctx context.Context, ips []string, store *Store) int {
	type probeTarget struct {
		ip        string
		needModel bool
		needName  bool
	}
	var targets []probeTarget
	seen := make(map[string]bool)
	for _, ip := range ips {
		ip = strings.TrimSpace(ip)
		if ip == "" || seen[ip] {
			continue
		}
		seen[ip] = true
		existing, ok := store.Lookup(ip, "")
		needModel := !ok || existing.Model == "" || existing.DeviceType == ""
		needName := !ok || existing.FriendlyName == ""
		if !needModel && !needName {
			continue
		}
		targets = append(targets, probeTarget{ip: ip, needModel: needModel, needName: needName})
	}
	if len(targets) == 0 {
		return 0
	}

	client := &http.Client{
		Timeout: 1300 * time.Millisecond,
		Transport: &http.Transport{
			TLSClientConfig:     &tls.Config{InsecureSkipVerify: true},
			DisableKeepAlives:   true,
			MaxIdleConnsPerHost: 2,
		},
	}

	jobs := make(chan probeTarget, len(targets))
	for _, t := range targets {
		jobs <- t
	}
	close(jobs)

	workers := 24
	if len(targets) < workers {
		workers = len(targets)
	}

	var (
		wg    sync.WaitGroup
		mu    sync.Mutex
		found int
	)
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for t := range jobs {
				if ctx.Err() != nil {
					return
				}
				if id, ok := probeSingleHost(ctx, client, t.ip, t.needModel, t.needName); ok {
					store.Merge(id)
					mu.Lock()
					found++
					mu.Unlock()
				}
			}
		}()
	}
	wg.Wait()
	return found
}

// ==================== ONVIF WS-DISCOVERY (UDP 239.255.255.250:3702) ====================

var (
	onvifScopesRe = regexp.MustCompile(`(?is)<[^>]*Scopes[^>]*>(.*?)</[^>]*Scopes>`)
	onvifXAddrsRe = regexp.MustCompile(`(?is)<[^>]*XAddrs[^>]*>(.*?)</[^>]*XAddrs>`)
)

func probeONVIFOnIface(ctx context.Context, localIP net.IP, store *Store, addARP func(ip, mac, src string)) {
	conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: localIP, Port: 0})
	if err != nil {
		return
	}
	defer conn.Close()

	// Send both NVT (camera/encoder) and generic Device probes so cameras, NVRs, and audio devices all respond
	probes := []string{
		`<?xml version="1.0" encoding="UTF-8"?><e:Envelope xmlns:e="http://www.w3.org/2003/05/soap-envelope" xmlns:w="http://schemas.xmlsoap.org/ws/2004/08/addressing" xmlns:d="http://schemas.xmlsoap.org/ws/2005/04/discovery" xmlns:dn="http://www.onvif.org/ver10/network/wsdl"><e:Header><w:MessageID>uuid:a1b2c3d4-1111-2222-3333-444455556666</w:MessageID><w:To e:mustUnderstand="true">urn:schemas-xmlsoap-org:ws:2005:04:discovery</w:To><w:Action a:mustUnderstand="true" xmlns:a="http://schemas.xmlsoap.org/ws/2004/08/addressing">http://schemas.xmlsoap.org/ws/2005/04/discovery/Probe</w:Action></e:Header><e:Body><d:Probe><d:Types>dn:NetworkVideoTransmitter</d:Types></d:Probe></e:Body></e:Envelope>`,
		`<?xml version="1.0" encoding="UTF-8"?><e:Envelope xmlns:e="http://www.w3.org/2003/05/soap-envelope" xmlns:w="http://schemas.xmlsoap.org/ws/2004/08/addressing" xmlns:d="http://schemas.xmlsoap.org/ws/2005/04/discovery" xmlns:tds="http://www.onvif.org/ver10/device/wsdl"><e:Header><w:MessageID>uuid:a1b2c3d4-1111-2222-3333-777788889999</w:MessageID><w:To e:mustUnderstand="true">urn:schemas-xmlsoap-org:ws:2005:04:discovery</w:To><w:Action a:mustUnderstand="true" xmlns:a="http://schemas.xmlsoap.org/ws/2004/08/addressing">http://schemas.xmlsoap.org/ws/2005/04/discovery/Probe</w:Action></e:Header><e:Body><d:Probe><d:Types>tds:Device</d:Types></d:Probe></e:Body></e:Envelope>`,
	}
	dst := &net.UDPAddr{IP: net.ParseIP("239.255.255.250"), Port: 3702}
	for _, p := range probes {
		_, _ = conn.WriteToUDP([]byte(p), dst)
	}

	deadline := time.Now().Add(2200 * time.Millisecond)
	_ = conn.SetReadDeadline(deadline)
	buf := make([]byte, 8192)
	for {
		if ctx.Err() != nil {
			return
		}
		n, addr, err := conn.ReadFromUDP(buf)
		if err != nil {
			return
		}
		id, ok := ParseONVIFProbeMatch(addr.IP.String(), string(bytes.TrimSpace(buf[:n])))
		if ok {
			store.Merge(id)
			if id.MAC != "" {
				addARP(id.IP, id.MAC, "onvif")
			}
		}
	}
}

// ParseONVIFProbeMatch extracts exact hardware model, manufacturer, MAC, and device type from an ONVIF WS-Discovery XML response.
func ParseONVIFProbeMatch(senderIP, xmlBody string) (DeviceIdentity, bool) {
	m := onvifScopesRe.FindStringSubmatch(xmlBody)
	if len(m) != 2 {
		return DeviceIdentity{}, false
	}
	scopes := strings.Fields(m[1])
	var (
		hardware   string
		scopeModel string
		scopeMfg   string
		name       string
		mac        string
		isPTZ      bool
		isNVR      bool
		isVideo    bool
		isAudio    bool
	)
	for _, sc := range scopes {
		low := strings.ToLower(sc)
		switch {
		case strings.Contains(low, "/model/"):
			if v := unescapeScope(afterMarker(sc, "/model/")); v != "" {
				scopeModel = v
			}
		case strings.Contains(low, "/manufacturer/"):
			if v := unescapeScope(afterMarker(sc, "/manufacturer/")); v != "" && !strings.EqualFold(v, "general") {
				scopeMfg = v
			}
		case strings.Contains(low, "/hardware/"):
			if v := unescapeScope(afterMarker(sc, "/hardware/")); v != "" {
				if hardware == "" || strings.EqualFold(hardware, "ipcamera") {
					hardware = v
				} else if !strings.EqualFold(v, "ipcamera") {
					hardware = v
				}
			}
		case strings.Contains(low, "/name/"):
			if v := unescapeScope(afterMarker(sc, "/name/")); v != "" {
				name = v
			}
		case strings.Contains(low, "/mac/"):
			mac = oui.NormalizeMAC(afterMarker(sc, "/mac/"))
		case strings.Contains(low, "/type/ptz"):
			isPTZ = true
		case strings.Contains(low, "/type/network%20video%20storage") || strings.Contains(low, "/type/nvr"):
			isNVR = true
		case strings.Contains(low, "/type/video_encoder"):
			isVideo = true
		case strings.Contains(low, "/type/audio"):
			isAudio = true
		}
	}

	if scopeModel == "" && hardware == "" && name == "" {
		return DeviceIdentity{}, false
	}

	mfg := scopeMfg
	model := strings.TrimSpace(scopeModel)
	if model == "" {
		model = strings.TrimSpace(hardware)
	}
	nameClean := strings.TrimSpace(name)

	// Infer manufacturer from name/model/MAC
	combinedUpper := strings.ToUpper(nameClean + " " + model)
	switch {
	case strings.Contains(combinedUpper, "HIKVISION") || strings.HasPrefix(strings.ToUpper(model), "DS-") || strings.HasPrefix(strings.ToUpper(model), "IDS-"):
		mfg = "Hikvision"
	case strings.Contains(combinedUpper, "DAHUA") || strings.HasPrefix(strings.ToUpper(model), "IPC-H") || strings.HasPrefix(strings.ToUpper(model), "SD"):
		mfg = "Dahua"
	case strings.Contains(combinedUpper, "AXIS"):
		mfg = "Axis"
	case strings.Contains(combinedUpper, "UNIVIEW") || strings.HasPrefix(strings.ToUpper(model), "TIC") || (strings.HasPrefix(strings.ToUpper(model), "IPC") && strings.Contains(combinedUpper, "UNV")):
		mfg = "Uniview"
	case strings.Contains(combinedUpper, "HANWHA") || strings.Contains(combinedUpper, "WISENET") || strings.HasPrefix(strings.ToUpper(model), "XNO-") || strings.HasPrefix(strings.ToUpper(model), "QNO-"):
		mfg = "Hanwha / Wisenet"
	case strings.Contains(combinedUpper, "BOSCH"):
		mfg = "Bosch"
	case strings.Contains(combinedUpper, "VIVOTEK"):
		mfg = "Vivotek"
	case strings.Contains(combinedUpper, "PROVISION"):
		mfg = "Provision-ISR"
	case strings.Contains(combinedUpper, "RHODIUM") || strings.HasPrefix(strings.ToUpper(model), "RPZ"):
		mfg = "Rhodium"
	case strings.Contains(combinedUpper, "RAYTHINK") || strings.HasPrefix(strings.ToUpper(model), "PC464"):
		mfg = "Raythink"
	case strings.Contains(combinedUpper, "SII-OP") || strings.Contains(combinedUpper, "OPGAL"):
		mfg = "Opgal"
	case strings.Contains(combinedUpper, "BALTER") || strings.HasPrefix(strings.ToUpper(model), "IP-T"):
		mfg = "Balter"
	}
	if mfg == "" && mac != "" {
		v := oui.Lookup(mac)
		if v.Vendor != "" && v.Vendor != "Unknown" {
			mfg = v.Vendor
		}
	}

	if model == "" && nameClean != "" {
		model = nameClean
	}
	// Strip duplicate leading brand from model (e.g. "HIKVISION DS-2CD..." -> "DS-2CD...")
	for _, pref := range []string{"HIKVISION ", "Hikvision ", "DAHUA ", "Dahua ", "UNIVIEW "} {
		if strings.HasPrefix(model, pref) {
			model = strings.TrimSpace(strings.TrimPrefix(model, pref))
		}
	}

	// Classify exact camera/video device type
	devType := classifyVideoDevice(model, nameClean, isPTZ, isNVR, isVideo, isAudio)

	return DeviceIdentity{
		IP:           senderIP,
		MAC:          mac,
		Manufacturer: mfg,
		Model:        model,
		DeviceType:   devType,
		FriendlyName: nameClean,
		Source:       "onvif",
	}, true
}

func classifyVideoDevice(model, name string, isPTZ, isNVR, isVideo, isAudio bool) string {
	mu := strings.ToUpper(model)
	nu := strings.ToUpper(name)
	switch {
	case isNVR || strings.Contains(nu, "DVR") || strings.Contains(nu, "NVR") || strings.HasPrefix(mu, "DS-7") || strings.HasPrefix(mu, "DS-8") || strings.HasPrefix(mu, "DS-9"):
		return "DVR / NVR"
	case strings.Contains(nu, "THERMAL") || strings.HasPrefix(mu, "DS-2TD") || strings.HasPrefix(mu, "TIC") || strings.Contains(nu, "SII-OP"):
		return "Thermal Camera"
	case strings.HasPrefix(mu, "DS-2DF") || strings.HasPrefix(mu, "DS-2DE") || strings.HasPrefix(mu, "RPZ") || strings.Contains(nu, "PTZ"):
		return "Cam-PTZ"
	case strings.HasPrefix(mu, "DS-2CD") || strings.HasPrefix(mu, "IP-T"):
		return "IP Camera"
	case isPTZ && !strings.HasPrefix(mu, "DS-2CD"):
		return "Cam-PTZ"
	case isVideo:
		return "IP Camera"
	case isAudio:
		return "Audio / Speaker"
	default:
		return "IP Camera"
	}
}

// ==================== HIKVISION SADP DISCOVERY (UDP 239.255.255.250:37020) ====================

var (
	sadpTagModel = regexp.MustCompile(`(?is)<DeviceDescription>(.*?)</DeviceDescription>`)
	sadpTagMAC   = regexp.MustCompile(`(?is)<MAC>(.*?)</MAC>`)
	sadpTagIP    = regexp.MustCompile(`(?is)<IPv4Address>(.*?)</IPv4Address>`)
	sadpTagFW    = regexp.MustCompile(`(?is)<SoftwareVersion>(.*?)</SoftwareVersion>`)
)

func probeSADPOnIface(ctx context.Context, localIP net.IP, store *Store, addARP func(ip, mac, src string)) {
	conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: localIP, Port: 0})
	if err != nil {
		return
	}
	defer conn.Close()

	probe := `<?xml version="1.0" encoding="utf-8"?><Probe><Uuid>12345678-1234-1234-1234-1234567890AB</Uuid><Types>inquiry</Types></Probe>`
	dst := &net.UDPAddr{IP: net.ParseIP("239.255.255.250"), Port: 37020}
	_, _ = conn.WriteToUDP([]byte(probe), dst)

	_ = conn.SetReadDeadline(time.Now().Add(1800 * time.Millisecond))
	buf := make([]byte, 8192)
	for {
		if ctx.Err() != nil {
			return
		}
		n, addr, err := conn.ReadFromUDP(buf)
		if err != nil {
			return
		}
		body := string(buf[:n])
		model := firstSubmatch(sadpTagModel, body)
		mac := oui.NormalizeMAC(firstSubmatch(sadpTagMAC, body))
		ip := firstSubmatch(sadpTagIP, body)
		if ip == "" {
			ip = addr.IP.String()
		}
		fw := firstSubmatch(sadpTagFW, body)
		if model == "" && mac == "" {
			continue
		}
		mfg := "Hikvision"
		if strings.HasPrefix(strings.ToUpper(strings.TrimSpace(model)), "RPZ") {
			mfg = "Rhodium"
		}
		store.Merge(DeviceIdentity{
			IP:           ip,
			MAC:          mac,
			Manufacturer: mfg,
			Model:        model,
			DeviceType:   classifyVideoDevice(model, model, false, false, true, false),
			Firmware:     fw,
			Source:       "sadp",
		})
		if mac != "" {
			addARP(ip, mac, "sadp")
		}
	}
}

// ==================== HTTP / SNMP PER-HOST FINGERPRINTING ====================

var (
	htmlTitleRe = regexp.MustCompile(`(?is)<title[^>]*>(.*?)</title>`)
	adamModelRe = regexp.MustCompile(`(?i)\b(ADAM[- ]?\d{4}[A-Z0-9-]*)\b`)
	adamJarRe   = regexp.MustCompile(`(?i)Adam(\d{4}[A-Z0-9]*)`)
	realmRe     = regexp.MustCompile(`(?i)realm="([^"]+)"`)
)

func probeSingleHost(ctx context.Context, client *http.Client, ip string, needModel, needName bool) (DeviceIdentity, bool) {
	var merged DeviceIdentity
	var anyFound bool
	add := func(id DeviceIdentity) {
		merged = mergeIdentity(merged, id)
		anyFound = true
	}

	// 1. Fast zero-DNS name resolution: NetBIOS (UDP 137) + unicast mDNS PTR (UDP 5353)
	if needName {
		if nbName, _ := probeNetBIOSName(ctx, ip); nbName != "" {
			devType := ClassifyHostByName(nbName)
			if devType == "" {
				devType = "Windows PC / Server"
			}
			add(DeviceIdentity{
				IP:           ip,
				FriendlyName: nbName,
				DeviceType:   devType,
				Source:       "netbios",
			})
		} else if mdnsName := probeMDNSName(ctx, ip); mdnsName != "" {
			add(DeviceIdentity{
				IP:           ip,
				FriendlyName: mdnsName,
				DeviceType:   ClassifyHostByName(mdnsName),
				Source:       "mdns",
			})
		}
	}

	if !needModel {
		return merged, anyFound
	}

	// 2. Unicast ONVIF & Ubiquiti (catches cameras/bridges across routed VLANs or IGMP-snooped switches)
	if id, ok := probeONVIFUnicast(ctx, ip); ok {
		add(id)
		if merged.Model != "" && merged.DeviceType != "" {
			return merged, true
		}
	}
	if id, ok := probeUbiquitiUnicast(ctx, ip); ok {
		add(id)
		return merged, true
	}

	// 3. HTTP GET / (fast, unauthenticated)
	gotHTTP := false
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://"+ip+"/", nil)
	if err == nil {
		resp, err := client.Do(req)
		if err == nil {
			bodyBytes, _ := io.ReadAll(io.LimitReader(resp.Body, 8192))
			resp.Body.Close()
			body := string(bodyBytes)
			srv := resp.Header.Get("Server")
			auth := resp.Header.Get("WWW-Authenticate")
			if resp.TLS != nil && len(resp.TLS.PeerCertificates) > 0 {
				if tlsID, ok := ParseTLSCertificate(ip, resp.TLS.PeerCertificates[0]); ok {
					add(tlsID)
				}
			}
			if id, ok := ParseHTTPFingerprint(ip, srv, auth, body); ok {
				add(id)
				gotHTTP = true
			}
		}
	}

	// 4. HTTPS GET / + TLS certificate inspection (when HTTP failed or gave no model/brand)
	if !gotHTTP || (merged.Manufacturer == "" && merged.Model == "") {
		if hreq, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://"+ip+"/", nil); err == nil {
			if resp, err := client.Do(hreq); err == nil {
				bodyBytes, _ := io.ReadAll(io.LimitReader(resp.Body, 8192))
				resp.Body.Close()
				if resp.TLS != nil && len(resp.TLS.PeerCertificates) > 0 {
					if tlsID, ok := ParseTLSCertificate(ip, resp.TLS.PeerCertificates[0]); ok {
						add(tlsID)
					}
				}
				if id, ok := ParseHTTPFingerprint(ip, resp.Header.Get("Server"), resp.Header.Get("WWW-Authenticate"), string(bodyBytes)); ok {
					add(id)
				}
			}
		}
	}

	// 5. SNMP sysDescr + sysName + entPhysicalModelName (catches switches, routers, printers, UPS, NAS, ADAM)
	if merged.Model == "" || merged.FriendlyName == "" {
		if snmpID, ok := probeSNMPIdentity(ctx, ip); ok {
			add(snmpID)
		}
	}

	// 6. RTSP OPTIONS banner (TCP 554) for cameras/NVRs with HTTP disabled
	if merged.Model == "" && merged.DeviceType == "" {
		if rtspID, ok := probeRTSP(ctx, ip); ok {
			add(rtspID)
		}
	}

	// 7. Windows PC / Server TCP heuristic (RDP 3389 / SMB 445) if still unclassified
	if merged.DeviceType == "" && merged.Model == "" {
		if probeTCPPortOpen(ctx, ip, 3389, 250*time.Millisecond) || probeTCPPortOpen(ctx, ip, 445, 250*time.Millisecond) {
			role := ClassifyHostByName(merged.FriendlyName)
			if role == "" {
				role = "Windows PC / Server"
			}
			add(DeviceIdentity{
				IP:         ip,
				DeviceType: role,
				Source:     "tcp",
			})
		}
	}

	return merged, anyFound
}

// ParseHTTPFingerprint identifies exact device models & types from unauthenticated HTTP headers & HTML body.
func ParseHTTPFingerprint(ip, serverHdr, authHdr, body string) (DeviceIdentity, bool) {
	srvL := strings.ToLower(serverHdr)
	bodyL := strings.ToLower(body)
	authL := strings.ToLower(authHdr)
	title := strings.TrimSpace(strings.Join(strings.Fields(firstSubmatch(htmlTitleRe, body)), " "))

	// 1. Advantech ADAM-6000 series (e.g. Adam6060.class -> ADAM-6060)
	if strings.Contains(srvL, "adam-") || strings.Contains(bodyL, "adam-6000") || strings.Contains(bodyL, "adam60") {
		model := "ADAM-6000"
		if m := adamJarRe.FindStringSubmatch(body); len(m) == 2 {
			model = "ADAM-" + strings.ToUpper(m[1])
		} else if m := adamModelRe.FindStringSubmatch(body); len(m) == 2 {
			model = strings.ToUpper(strings.ReplaceAll(m[1], " ", "-"))
		}
		devType := "ADAM"
		if strings.Contains(bodyL, "relay") {
			devType = "ADAM Relay Module"
		}
		return DeviceIdentity{
			IP:           ip,
			Manufacturer: "Advantech",
			Model:        model,
			DeviceType:   devType,
			Source:       "http",
		}, true
	}

	// 2. Axis Audio / Camera (redirect.js data-subfolder="audio" or AXIS realm)
	if strings.Contains(authL, "axis_") || strings.Contains(bodyL, `data-subfolder="audio"`) || strings.Contains(bodyL, "/axis-cgi/") {
		devType := "IP Camera"
		if strings.Contains(bodyL, `data-subfolder="audio"`) {
			devType = "Network Speaker"
		}
		return DeviceIdentity{
			IP:           ip,
			Manufacturer: "Axis",
			DeviceType:   devType,
			Source:       "http",
		}, true
	}

	// 3. Fanvil VoIP Intercom / PA (Rapid Logic/1.1 + XSTR_WZD_LBL_USR)
	if strings.Contains(srvL, "rapid logic") && (strings.Contains(bodyL, "xstr_wzd") || strings.Contains(bodyL, "xmlutil.js")) {
		return DeviceIdentity{
			IP:           ip,
			Manufacturer: "Fanvil",
			DeviceType:   "SIP Intercom / VoIP",
			Source:       "http",
		}, true
	}

	// 4. Hikvision / OEM ISAPI camera login page
	if strings.Contains(bodyL, "/doc/page/login.asp") || strings.Contains(bodyL, "hikvision") || strings.Contains(bodyL, "webcomponent") {
		return DeviceIdentity{
			IP:           ip,
			Manufacturer: "Hikvision",
			DeviceType:   "IP Camera",
			Source:       "http",
		}, true
	}

	// 5. Magos Radar / Security Sensor
	if strings.Contains(bodyL, "magos") || strings.Contains(strings.ToLower(title), "magos") {
		return DeviceIdentity{
			IP:           ip,
			Manufacturer: "Magos Systems",
			DeviceType:   "Radar",
			Model:        title,
			Source:       "http",
		}, true
	}

	// 6. Uniview / Dahua / Barix / Netgear / HPE Aruba / IIS Server
	switch {
	case strings.Contains(bodyL, "barix") || strings.Contains(strings.ToLower(title), "barix"):
		return DeviceIdentity{IP: ip, Manufacturer: "Barix", DeviceType: "Audio Streamer", Model: title, Source: "http"}, true
	case strings.Contains(bodyL, "hewlett packard enterprise") && strings.Contains(srvL, "nginx"):
		return DeviceIdentity{IP: ip, Manufacturer: "HPE / Aruba", DeviceType: "Switch", Source: "http"}, true
	case strings.Contains(strings.ToLower(title), "netgear"):
		return DeviceIdentity{IP: ip, Manufacturer: "Netgear", DeviceType: "Switch", Model: strings.TrimPrefix(title, "NetGear "), Source: "http"}, true
	case strings.Contains(srvL, "microsoft-iis"):
		return DeviceIdentity{IP: ip, Manufacturer: "Microsoft", DeviceType: "Windows Server", Model: serverHdr, Source: "http"}, true
	case strings.Contains(bodyL, "dahua") || strings.Contains(bodyL, "webservice/js"):
		return DeviceIdentity{IP: ip, Manufacturer: "Dahua", DeviceType: "IP Camera", Source: "http"}, true
	case strings.Contains(bodyL, "uniview") || strings.Contains(bodyL, "ezstation"):
		return DeviceIdentity{IP: ip, Manufacturer: "Uniview", DeviceType: "IP Camera", Source: "http"}, true
	case strings.Contains(strings.ToLower(title), "routeros") || strings.Contains(bodyL, "mikrotik"):
		return DeviceIdentity{IP: ip, Manufacturer: "MikroTik", DeviceType: "Router", Model: "RouterOS", Source: "http"}, true
	case strings.Contains(bodyL, "nelly") || strings.Contains(strings.ToLower(title), "nelly"):
		return DeviceIdentity{IP: ip, Manufacturer: "Nellysis", DeviceType: "Nellysis", Model: cleanGenericWord(title), Source: "http"}, true
	case strings.Contains(bodyL, "synology") || strings.Contains(strings.ToLower(title), "diskstation") || strings.Contains(strings.ToLower(title), "synology"):
		return DeviceIdentity{IP: ip, Manufacturer: "Synology", DeviceType: "NAS / Storage", FriendlyName: cleanGenericWord(title), Source: "http"}, true
	case strings.Contains(bodyL, "qnap") || strings.Contains(strings.ToLower(title), "qnap"):
		return DeviceIdentity{IP: ip, Manufacturer: "QNAP", DeviceType: "NAS / Storage", FriendlyName: cleanGenericWord(title), Source: "http"}, true
	case strings.Contains(bodyL, "airos") || strings.Contains(bodyL, "ubnt") || strings.Contains(bodyL, "waveos") || strings.Contains(bodyL, "uisp") || strings.Contains(strings.ToLower(title), "ubiquiti") || strings.Contains(strings.ToLower(title), "unifi") || strings.Contains(strings.ToLower(title), "wave"):
		devType := "Ubiquiti Device"
		model := ""
		tl := strings.ToLower(title)
		if strings.Contains(bodyL, "airos") || strings.Contains(bodyL, "airmax") || strings.Contains(bodyL, "airfiber") || strings.Contains(bodyL, "waveos") || strings.Contains(bodyL, "uisp") || strings.Contains(tl, "wave") || strings.Contains(tl, "nano") || strings.Contains(tl, "beam") || strings.Contains(tl, "ltu") {
			devType = "Wireless Link"
		}
		if strings.Contains(tl, "wave") || strings.Contains(tl, "nano") || strings.Contains(tl, "beam") || strings.Contains(tl, "airfiber") || strings.Contains(tl, "ltu") {
			model = cleanGenericWord(title)
		}
		return DeviceIdentity{IP: ip, Manufacturer: "Ubiquiti", Model: model, DeviceType: devType, FriendlyName: cleanGenericWord(title), Source: "http"}, true
	case strings.Contains(bodyL, "fortigate") || strings.Contains(strings.ToLower(title), "fortigate") || strings.Contains(bodyL, "fortinet"):
		return DeviceIdentity{IP: ip, Manufacturer: "Fortinet", DeviceType: "Firewall", Model: cleanGenericWord(title), Source: "http"}, true
	case strings.Contains(strings.ToLower(title), "proxmox"):
		return DeviceIdentity{IP: ip, Manufacturer: "Proxmox", DeviceType: "Virtualization Server", FriendlyName: cleanGenericWord(title), Source: "http"}, true
	case strings.Contains(strings.ToLower(title), "esxi") || strings.Contains(bodyL, "vmware esxi"):
		return DeviceIdentity{IP: ip, Manufacturer: "VMware", DeviceType: "ESXi Server", Source: "http"}, true
	case strings.Contains(bodyL, "moxa") || strings.Contains(strings.ToLower(title), "moxa"):
		return DeviceIdentity{IP: ip, Manufacturer: "Moxa", DeviceType: "Industrial I/O", Model: cleanGenericWord(title), Source: "http"}, true
	case strings.Contains(bodyL, "wiznet") || strings.Contains(strings.ToLower(title), "wiznet"):
		return DeviceIdentity{IP: ip, Manufacturer: "WIZnet", DeviceType: "Embedded Controller", Source: "http"}, true
	case (strings.Contains(bodyL, "admin_time.html") && strings.Contains(bodyL, "/cgi-bin/config.cgi")) ||
		strings.Contains(bodyL, "radar_version") || strings.Contains(bodyL, "rf_frequency.html"):
		return DeviceIdentity{IP: ip, Manufacturer: "CRISP", Model: "CRISP Radar", DeviceType: "Radar", Source: "http"}, true
	}

	// Generic meaningful title / realm fallback
	if realm := firstSubmatch(realmRe, authHdr); realm != "" && !strings.EqualFold(realm, "login") {
		return DeviceIdentity{IP: ip, DeviceType: realm, Source: "http"}, true
	}
	if clean := cleanGenericWord(title); clean != "" && len(clean) <= 48 {
		return DeviceIdentity{IP: ip, FriendlyName: clean, Source: "http"}, true
	}

	return DeviceIdentity{}, false
}

func probeSNMPIdentity(ctx context.Context, ip string) (DeviceIdentity, bool) {
	g := &gosnmp.GoSNMP{
		Target:    ip,
		Port:      161,
		Community: "public",
		Version:   gosnmp.Version2c,
		Timeout:   550 * time.Millisecond,
		Retries:   0,
		Context:   ctx,
	}
	if err := g.Connect(); err != nil {
		return DeviceIdentity{}, false
	}
	defer g.Conn.Close()

	const (
		oidDescr = ".1.3.6.1.2.1.1.1.0"
		oidName  = ".1.3.6.1.2.1.1.5.0"
		oidModel = ".1.3.6.1.2.1.47.1.1.1.1.13.1"
	)
	res, err := g.Get([]string{oidDescr, oidName, oidModel})
	if err != nil || len(res.Variables) == 0 {
		return DeviceIdentity{}, false
	}

	var sd, sn, entModel string
	for _, v := range res.Variables {
		if v.Type == gosnmp.NoSuchObject || v.Type == gosnmp.NoSuchInstance || v.Value == nil {
			continue
		}
		var str string
		if b, ok := v.Value.([]byte); ok {
			str = sanitizePrintable(string(b))
		} else {
			str = sanitizePrintable(fmt.Sprintf("%v", v.Value))
		}
		switch v.Name {
		case oidDescr:
			sd = str
		case oidName:
			sn = str
		case oidModel:
			entModel = str
		}
	}
	if sd == "" && sn == "" && entModel == "" {
		return DeviceIdentity{}, false
	}
	id := parseSNMPDeviceDescr(ip, sd)
	if cleanGenericWord(sn) != "" {
		id.FriendlyName = cleanGenericWord(sn)
		if id.DeviceType == "" {
			id.DeviceType = ClassifyHostByName(sn)
		}
	}
	if cleanGenericWord(entModel) != "" && (id.Model == "" || len(entModel) < len(id.Model)) {
		id.Model = cleanGenericWord(entModel)
	}
	return id, true
}

var mikroTikPrefixRe = regexp.MustCompile(`(?i)^(?:mikrotik\s+)?routeros\s+[0-9][^\s]*(?:\s*\([^)]*\))?\s*`)

// CleanMikroTikModel strips verbose "MikroTik RouterOS 6.49.19 (stable) " prefixes
// to leave the concise board model (e.g. "RB CubeG-5ac60ay").
func CleanMikroTikModel(desc string) string {
	s := strings.TrimSpace(strings.Split(desc, ",")[0])
	s = strings.TrimSpace(mikroTikPrefixRe.ReplaceAllString(s, ""))
	if strings.HasPrefix(strings.ToLower(s), "mikrotik ") {
		s = strings.TrimSpace(s[len("mikrotik "):])
	}
	return s
}

// IsMikroTikWirelessModel reports whether a MikroTik hardware model is a wireless bridge/link/AP.
func IsMikroTikWirelessModel(model string) bool {
	ml := strings.ToLower(model)
	for _, kw := range []string{"cube", "sxt", "lhg", "disc", "wap", "cap", "nray", "wireless wire", "dynadish", "netmetal", "mantbox", "qtr", "lhgg", "groove", "omnitik"} {
		if strings.Contains(ml, kw) {
			return true
		}
	}
	return false
}

func parseSNMPDeviceDescr(ip, sd string) DeviceIdentity {
	sdl := strings.ToLower(sd)
	id := DeviceIdentity{IP: ip, Source: "snmp"}
	switch {
	case strings.Contains(sdl, "adam-6000"):
		id.Manufacturer = "Advantech"
		id.Model = "ADAM-6000"
		id.DeviceType = "ADAM"
	case strings.Contains(sdl, "mikrotik") || strings.Contains(sdl, "routeros"):
		id.Manufacturer = "MikroTik"
		model := CleanMikroTikModel(sd)
		id.Model = truncateStr(model, 48)
		ml := strings.ToLower(model)
		switch {
		case strings.HasPrefix(ml, "crs") || strings.HasPrefix(ml, "css"):
			id.DeviceType = "Switch"
		case IsMikroTikWirelessModel(model):
			id.DeviceType = "Wireless Link"
		default:
			id.DeviceType = "Router"
		}
	case strings.Contains(sdl, "ubiquiti") || strings.Contains(sdl, "ubnt") || strings.Contains(sdl, "airos") || strings.Contains(sdl, "wave nano") || strings.Contains(sdl, "airfiber") || strings.Contains(sdl, "airmax"):
		id.Manufacturer = "Ubiquiti"
		id.Model = truncateStr(sd, 48)
		if strings.Contains(sdl, "wave") || strings.Contains(sdl, "nano") || strings.Contains(sdl, "beam") || strings.Contains(sdl, "airmax") || strings.Contains(sdl, "airfiber") || strings.Contains(sdl, "airos") || strings.Contains(sdl, "ltu") {
			id.DeviceType = "Wireless Link"
		} else {
			id.DeviceType = "Ubiquiti Device"
		}
	case strings.Contains(sdl, "hp ") || strings.Contains(sdl, "laserjet") || strings.Contains(sdl, "officejet"):
		id.Manufacturer = "HP"
		id.DeviceType = "Printer"
		id.Model = truncateStr(sd, 40)
	case strings.Contains(sdl, "brother"):
		id.Manufacturer = "Brother"
		id.DeviceType = "Printer"
		id.Model = truncateStr(sd, 40)
	case strings.Contains(sdl, "ups") || strings.Contains(sdl, "apc"):
		id.DeviceType = "UPS"
		id.Model = truncateStr(sd, 40)
	case strings.Contains(sdl, "switch"):
		id.DeviceType = "Switch"
		id.Model = truncateStr(sd, 40)
	default:
		id.Model = truncateStr(sd, 40)
	}
	return id
}

func activeLocalIPv4s() []net.IP {
	ifaces, err := net.Interfaces()
	if err != nil {
		return nil
	}
	var out []net.IP
	for _, iface := range ifaces {
		if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagLoopback != 0 {
			continue
		}
		addrs, err := iface.Addrs()
		if err != nil {
			continue
		}
		for _, a := range addrs {
			if ipNet, ok := a.(*net.IPNet); ok {
				if v4 := ipNet.IP.To4(); v4 != nil && !v4.IsLoopback() && !v4.IsLinkLocalUnicast() {
					out = append(out, v4)
				}
			}
		}
	}
	return out
}

func afterMarker(s, marker string) string {
	idx := strings.Index(strings.ToLower(s), strings.ToLower(marker))
	if idx == -1 {
		return ""
	}
	return s[idx+len(marker):]
}

func unescapeScope(s string) string {
	u, err := url.PathUnescape(s)
	if err != nil {
		return s
	}
	return u
}

func firstSubmatch(re *regexp.Regexp, s string) string {
	m := re.FindStringSubmatch(s)
	if len(m) >= 2 {
		return strings.TrimSpace(m[1])
	}
	return ""
}

func truncateStr(s string, max int) string {
	s = strings.Join(strings.Fields(s), " ")
	if len(s) > max {
		return s[:max]
	}
	return s
}

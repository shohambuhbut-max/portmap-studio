package fingerprint

import (
	"bytes"
	"context"
	"crypto/rand"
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
	localIFs := activeLocalIFIPs()
	if len(localIFs) == 0 {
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

	for _, lif := range localIFs {
		wg.Add(5)
		go func(ip net.IP) {
			defer wg.Done()
			probeONVIFOnIface(ctx, ip, store, addARP)
		}(lif.ip)
		go func(info localIFIP) {
			defer wg.Done()
			probeSADPOnIface(ctx, info, store, addARP)
		}(lif)
		go func(ip net.IP) {
			defer wg.Done()
			probeUbiquitiOnIface(ctx, ip, store, addARP)
		}(lif.ip)
		go func(ip net.IP) {
			defer wg.Done()
			probeMNDPOnIface(ctx, ip, store, addARP)
		}(lif.ip)
		go func(ip net.IP) {
			defer wg.Done()
			probeSSDPOnIface(ctx, ip, store)
		}(lif.ip)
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

	// Fast batch Unicast SADP probe (UDP 37020) for hosts still missing a model:
	// catches Hikvision cameras across IGMP-snooped switches or routed subnets where multicast didn't reach.
	var sadpIPs []string
	for _, t := range targets {
		if t.needModel {
			sadpIPs = append(sadpIPs, t.ip)
		}
	}
	sadpFound := 0
	if len(sadpIPs) > 0 {
		sadpFound = probeSADPUnicastBatch(ctx, sadpIPs, store)
		// Refresh target flags so cameras already identified by unicast SADP skip slower HTTP/SNMP probing
		refreshed := targets[:0]
		for _, t := range targets {
			existing, ok := store.Lookup(t.ip, "")
			t.needModel = !ok || existing.Model == "" || existing.DeviceType == ""
			t.needName = !ok || existing.FriendlyName == ""
			if t.needModel || t.needName {
				refreshed = append(refreshed, t)
			}
		}
		targets = refreshed
		if len(targets) == 0 {
			return sadpFound
		}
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
	return found + sadpFound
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
	case isNVR || strings.Contains(nu, "DVR") || strings.Contains(nu, "NVR") ||
		strings.HasPrefix(mu, "DS-7") || strings.HasPrefix(mu, "DS-8") || strings.HasPrefix(mu, "DS-9") ||
		strings.HasPrefix(mu, "IDS-7") || strings.HasPrefix(mu, "IDS-8") || strings.HasPrefix(mu, "IDS-9"):
		return "DVR / NVR"
	case strings.Contains(nu, "THERMAL") || strings.HasPrefix(mu, "DS-2TD") || strings.HasPrefix(mu, "DS-2TP") ||
		strings.HasPrefix(mu, "DS-2TR") || strings.HasPrefix(mu, "DS-2TX") || strings.HasPrefix(mu, "TIC") || strings.Contains(nu, "SII-OP"):
		return "Thermal Camera"
	case strings.HasPrefix(mu, "DS-2DF") || strings.HasPrefix(mu, "DS-2DE") || strings.HasPrefix(mu, "DS-2DY") ||
		strings.HasPrefix(mu, "DS-2SE") || strings.HasPrefix(mu, "IDS-2DF") || strings.HasPrefix(mu, "IDS-2DE") ||
		strings.HasPrefix(mu, "RPZ") || strings.Contains(nu, "PTZ"):
		return "Cam-PTZ"
	case strings.HasPrefix(mu, "DS-2CD") || strings.HasPrefix(mu, "IDS-2CD") || strings.HasPrefix(mu, "IP-T"):
		return "IP Camera"
	case isPTZ && !strings.HasPrefix(mu, "DS-2CD") && !strings.HasPrefix(mu, "IDS-2CD"):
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
	sadpTagModel      = regexp.MustCompile(`(?is)<DeviceDescription[^>]*>(.*?)</DeviceDescription>`)
	sadpTagSN         = regexp.MustCompile(`(?is)<DeviceSN[^>]*>(.*?)</DeviceSN>`)
	sadpTagName       = regexp.MustCompile(`(?is)<DeviceName[^>]*>(.*?)</DeviceName>`)
	sadpTagMAC        = regexp.MustCompile(`(?is)<MAC[^>]*>(.*?)</MAC>`)
	sadpTagIP         = regexp.MustCompile(`(?is)<IPv4Address[^>]*>(.*?)</IPv4Address>`)
	sadpTagFW         = regexp.MustCompile(`(?is)<SoftwareVersion[^>]*>(.*?)</SoftwareVersion>`)
	hikSNModelRe      = regexp.MustCompile(`(?i)^((?:i?DS|IDS|HWI|IPC|NVR|DVR)-[0-9A-Z][0-9A-Z/().+-]{2,26}?)(?:20[12]\d[01]\d[0-3]\d)`)
	hikModelRe        = regexp.MustCompile(`(?i)\b((?:i?DS|IDS)-[0-9][A-Z0-9/().+-]{3,28})\b`)
	isapiTagModel     = regexp.MustCompile(`(?is)<model[^>]*>(.*?)</model>`)
	isapiTagDevName   = regexp.MustCompile(`(?is)<deviceName[^>]*>(.*?)</deviceName>`)
	isapiTagSerial    = regexp.MustCompile(`(?is)<serialNumber[^>]*>(.*?)</serialNumber>`)
	isapiTagMAC       = regexp.MustCompile(`(?is)<macAddress[^>]*>(.*?)</macAddress>`)
	isapiTagFirmware  = regexp.MustCompile(`(?is)<firmwareVersion[^>]*>(.*?)</firmwareVersion>`)
)

func newSADPUUID() string {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "13A888A9-F1B1-4020-AE9F-05607682D23B"
	}
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	return fmt.Sprintf("%08X-%04X-%04X-%04X-%012X", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}

func buildSADPProbePacket() []byte {
	return []byte(fmt.Sprintf(`<?xml version="1.0" encoding="utf-8"?><Probe><Uuid>%s</Uuid><Types>inquiry</Types></Probe>`, newSADPUUID()))
}

// extractModelFromHikSN recovers the exact model prefix (e.g. "DS-2CD2T47G2-L") from a Hikvision serial
// number like "DS-2CD2T47G2-L20230512AAWRK12345678".
func extractModelFromHikSN(sn string) string {
	sn = strings.TrimSpace(sn)
	if m := hikSNModelRe.FindStringSubmatch(sn); len(m) == 2 {
		return strings.TrimRight(strings.TrimSpace(m[1]), "-_")
	}
	return ""
}

func isGenericHikModel(s string) bool {
	low := strings.ToLower(strings.TrimSpace(s))
	switch low {
	case "", "hikvision", "ip camera", "ipcamera", "ipc", "network camera", "camera", "nvr", "dvr", "general", "unknown", "none":
		return true
	}
	return false
}

// ParseSADPResponse decodes a Hikvision SADP <ProbeMatch> XML response.
func ParseSADPResponse(senderIP, body string) (DeviceIdentity, bool) {
	// Ignore our own looped-back <Probe> requests
	if strings.Contains(body, "<Probe>") && !strings.Contains(body, "<ProbeMatch") {
		return DeviceIdentity{}, false
	}
	model := sanitizePrintable(firstSubmatch(sadpTagModel, body))
	sn := sanitizePrintable(firstSubmatch(sadpTagSN, body))
	devName := sanitizePrintable(firstSubmatch(sadpTagName, body))
	mac := oui.NormalizeMAC(firstSubmatch(sadpTagMAC, body))
	ip := strings.TrimSpace(firstSubmatch(sadpTagIP, body))
	if ip == "" {
		ip = senderIP
	}
	fw := sanitizePrintable(firstSubmatch(sadpTagFW, body))

	// Strip duplicate brand prefix from model
	for _, pref := range []string{"HIKVISION ", "Hikvision "} {
		if strings.HasPrefix(model, pref) {
			model = strings.TrimSpace(strings.TrimPrefix(model, pref))
		}
	}
	// If DeviceDescription is empty or generic ("IP Camera", "HIKVISION"), extract exact model from DeviceSN!
	if isGenericHikModel(model) && sn != "" {
		if snModel := extractModelFromHikSN(sn); snModel != "" {
			model = snModel
		}
	}
	if model == "" && mac == "" && sn == "" {
		return DeviceIdentity{}, false
	}

	mfg := "Hikvision"
	mu := strings.ToUpper(strings.TrimSpace(model))
	if strings.HasPrefix(mu, "RPZ") {
		mfg = "Rhodium"
	} else if strings.HasPrefix(mu, "IP-T") {
		mfg = "Balter"
	} else if strings.HasPrefix(mu, "PC464") {
		mfg = "Raythink"
	}

	friendly := cleanGenericWord(devName)
	if strings.EqualFold(friendly, "hikvision") || strings.EqualFold(friendly, model) {
		friendly = ""
	}

	return DeviceIdentity{
		IP:           ip,
		MAC:          mac,
		Manufacturer: mfg,
		Model:        model,
		DeviceType:   classifyVideoDevice(model, devName+" "+model, false, false, true, false),
		FriendlyName: friendly,
		Firmware:     fw,
		Source:       "sadp",
	}, true
}

// ParseHikvisionDeviceInfoXML extracts model, friendly name, MAC, and firmware from /ISAPI/System/deviceInfo XML.
func ParseHikvisionDeviceInfoXML(ip, body string) (DeviceIdentity, bool) {
	if !strings.Contains(strings.ToLower(body), "<deviceinfo") {
		return DeviceIdentity{}, false
	}
	model := sanitizePrintable(firstSubmatch(isapiTagModel, body))
	sn := sanitizePrintable(firstSubmatch(isapiTagSerial, body))
	devName := sanitizePrintable(firstSubmatch(isapiTagDevName, body))
	mac := oui.NormalizeMAC(firstSubmatch(isapiTagMAC, body))
	fw := sanitizePrintable(firstSubmatch(isapiTagFirmware, body))
	if isGenericHikModel(model) && sn != "" {
		if snModel := extractModelFromHikSN(sn); snModel != "" {
			model = snModel
		}
	}
	if model == "" && devName == "" && mac == "" {
		return DeviceIdentity{}, false
	}
	mfg := "Hikvision"
	if strings.HasPrefix(strings.ToUpper(model), "RPZ") {
		mfg = "Rhodium"
	}
	return DeviceIdentity{
		IP:           ip,
		MAC:          mac,
		Manufacturer: mfg,
		Model:        model,
		DeviceType:   classifyVideoDevice(model, devName+" "+model, false, false, true, false),
		FriendlyName: cleanGenericWord(devName),
		Firmware:     fw,
		Source:       "isapi",
	}, true
}

func probeSADPOnIface(ctx context.Context, lif localIFIP, store *Store, addARP func(ip, mac, src string)) {
	const sadpPort = 37020
	mcastAddr := &net.UDPAddr{IP: net.ParseIP("239.255.255.250"), Port: sadpPort}

	// Bind directly to localIP:37020 (with SO_REUSEADDR) because Hikvision cameras reply unicast
	// back to UDP port 37020 (and some newer firmwares reply multicast to 239.255.255.250:37020).
	ucConn, err := listenReuseUDP(lif.ip, sadpPort)
	if err != nil {
		// Fallback to ephemeral port if 37020 is unavailable on this interface
		ucConn, err = net.ListenUDP("udp4", &net.UDPAddr{IP: lif.ip, Port: 0})
		if err != nil {
			return
		}
	}
	defer ucConn.Close()

	// Also join multicast group 239.255.255.250:37020 on this interface to capture multicast <ProbeMatch> replies
	var mcConn *net.UDPConn
	if lif.iface != nil {
		if c, merr := net.ListenMulticastUDP("udp4", lif.iface, mcastAddr); merr == nil {
			mcConn = c
			defer mcConn.Close()
		}
	}

	deadline := time.Now().Add(2200 * time.Millisecond)
	_ = ucConn.SetReadDeadline(deadline)
	if mcConn != nil {
		_ = mcConn.SetReadDeadline(deadline)
	}

	handlePacket := func(senderIP string, data []byte) {
		if id, ok := ParseSADPResponse(senderIP, string(data)); ok {
			store.Merge(id)
			if id.MAC != "" {
				addARP(id.IP, id.MAC, "sadp")
			}
		}
	}

	var readWG sync.WaitGroup
	readLoop := func(c *net.UDPConn) {
		defer readWG.Done()
		buf := make([]byte, 8192)
		for {
			if ctx.Err() != nil {
				return
			}
			n, addr, rerr := c.ReadFromUDP(buf)
			if rerr != nil {
				return
			}
			if n > 0 && addr != nil {
				handlePacket(addr.IP.String(), buf[:n])
			}
		}
	}

	readWG.Add(1)
	go readLoop(ucConn)
	if mcConn != nil {
		readWG.Add(1)
		go readLoop(mcConn)
	}

	// Send two probes spaced 350ms apart (fresh UUID each time) to survive UDP drops over wireless links
	for attempt := 0; attempt < 2; attempt++ {
		if ctx.Err() != nil {
			break
		}
		pkt := buildSADPProbePacket()
		_, _ = ucConn.WriteToUDP(pkt, mcastAddr)
		if lif.bcast != nil {
			_, _ = ucConn.WriteToUDP(pkt, &net.UDPAddr{IP: lif.bcast, Port: sadpPort})
		}
		if attempt == 0 {
			select {
			case <-ctx.Done():
			case <-time.After(350 * time.Millisecond):
			}
		}
	}

	readWG.Wait()
}

// probeSADPUnicastBatch sends direct unicast SADP probes (UDP 37020) to every candidate IP from source port 37020
// so Hikvision cameras behind IGMP-snooped switches or routed VLANs still report their exact model.
func probeSADPUnicastBatch(ctx context.Context, ips []string, store *Store) int {
	if len(ips) == 0 || ctx.Err() != nil {
		return 0
	}
	const sadpPort = 37020
	conn, err := listenReuseUDP(nil, sadpPort)
	if err != nil {
		conn, err = net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4zero, Port: 0})
		if err != nil {
			return 0
		}
	}
	defer conn.Close()

	// Also listen on multicast 239.255.255.250:37020 in case a camera responds multicast to a unicast probe
	var mcConns []*net.UDPConn
	mcastAddr := &net.UDPAddr{IP: net.ParseIP("239.255.255.250"), Port: sadpPort}
	for _, lif := range activeLocalIFIPs() {
		if lif.iface != nil {
			if mc, merr := net.ListenMulticastUDP("udp4", lif.iface, mcastAddr); merr == nil {
				mcConns = append(mcConns, mc)
				defer mc.Close()
			}
		}
	}

	deadline := time.Now().Add(1100 * time.Millisecond)
	_ = conn.SetReadDeadline(deadline)
	for _, mc := range mcConns {
		_ = mc.SetReadDeadline(deadline)
	}

	var (
		mu    sync.Mutex
		found = make(map[string]bool)
		wg    sync.WaitGroup
	)
	readLoop := func(c *net.UDPConn) {
		defer wg.Done()
		buf := make([]byte, 8192)
		for {
			if ctx.Err() != nil {
				return
			}
			n, addr, rerr := c.ReadFromUDP(buf)
			if rerr != nil {
				return
			}
			if n > 0 && addr != nil {
				if id, ok := ParseSADPResponse(addr.IP.String(), string(buf[:n])); ok && id.Model != "" {
					store.Merge(id)
					mu.Lock()
					found[id.IP] = true
					mu.Unlock()
				}
			}
		}
	}

	wg.Add(1)
	go readLoop(conn)
	for _, mc := range mcConns {
		wg.Add(1)
		go readLoop(mc)
	}

	pkt := buildSADPProbePacket()
	for _, ipStr := range ips {
		if ctx.Err() != nil {
			break
		}
		ip := net.ParseIP(strings.TrimSpace(ipStr)).To4()
		if ip == nil {
			continue
		}
		_, _ = conn.WriteToUDP(pkt, &net.UDPAddr{IP: ip, Port: sadpPort})
	}

	wg.Wait()
	return len(found)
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

	// 4. HTTPS GET / + TLS certificate inspection (when HTTP failed or gave no exact model yet)
	gotHTTPS := false
	if !gotHTTP || merged.Model == "" {
		if hreq, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://"+ip+"/", nil); err == nil {
			if resp, err := client.Do(hreq); err == nil {
				gotHTTPS = true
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

	// 4b. If HTTP/HTTPS identified a Hikvision device without a model, check unauthenticated UPnP /description.xml
	// and /ISAPI/System/deviceInfo endpoints for exact DS-/iDS- hardware model.
	if merged.Manufacturer == "Hikvision" && merged.Model == "" {
		scheme := "http://"
		if !gotHTTP && gotHTTPS {
			scheme = "https://"
		}
		for _, ep := range []string{"/description.xml", "/ISAPI/System/deviceInfo"} {
			if ctx.Err() != nil {
				break
			}
			ereq, eerr := http.NewRequestWithContext(ctx, http.MethodGet, scheme+ip+ep, nil)
			if eerr != nil {
				continue
			}
			eresp, eerr := client.Do(ereq)
			if eerr != nil {
				continue
			}
			eb, _ := io.ReadAll(io.LimitReader(eresp.Body, 16384))
			eresp.Body.Close()
			if eresp.StatusCode != http.StatusOK || len(eb) == 0 {
				continue
			}
			s := string(eb)
			if ep == "/description.xml" {
				if id, ok := ParseSSDPDeviceXML(ip, s); ok && id.Model != "" {
					add(id)
					break
				}
			} else {
				if id, ok := ParseHikvisionDeviceInfoXML(ip, s); ok && id.Model != "" {
					add(id)
					break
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
	if strings.Contains(bodyL, "/doc/page/login.asp") || strings.Contains(bodyL, "hikvision") || strings.Contains(bodyL, "webcomponent") || strings.Contains(srvL, "dnvrs-webs") || strings.Contains(srvL, "app-webs") {
		model := firstSubmatch(hikModelRe, title+" "+authHdr+" "+body)
		devType := "IP Camera"
		if model != "" {
			devType = classifyVideoDevice(model, title+" "+model, false, false, true, false)
		}
		return DeviceIdentity{
			IP:           ip,
			Manufacturer: "Hikvision",
			Model:        model,
			DeviceType:   devType,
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
	case strings.Contains(bodyL, "fortiswitch") || strings.Contains(strings.ToLower(title), "fortiswitch"):
		role, model := ParseFortinetModel(title + " " + body)
		if model == "" {
			model = cleanGenericWord(title)
		}
		devType := "FortiSwitch"
		if role == "firewall" {
			devType = "Firewall"
		}
		return DeviceIdentity{IP: ip, Manufacturer: "Fortinet", DeviceType: devType, Model: model, Source: "http"}, true
	case strings.Contains(bodyL, "fortigate") || strings.Contains(strings.ToLower(title), "fortigate") || strings.Contains(bodyL, "fortinet") || strings.Contains(bodyL, "fortios"):
		role, model := ParseFortinetModel(title + " " + body)
		if model == "" {
			model = cleanGenericWord(title)
		}
		devType := "Firewall"
		if role == "fortiswitch" {
			devType = "FortiSwitch"
		}
		return DeviceIdentity{IP: ip, Manufacturer: "Fortinet", DeviceType: devType, Model: model, Source: "http"}, true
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

var (
	fortiGateSerialRe   = regexp.MustCompile(`(?i)\b(FG[TR]?|FWF|FGVM|FGD)[-_]?([0-9]{2,4}[A-Z](?:-(?:POE|DC|2R|3G4G|DSL|SFP|LENC))?)`)
	fortiSwitchSerialRe = regexp.MustCompile(`(?i)\b(?:FSW?|FS)[-_]?([0-9]{3,4}[A-Z](?:-(?:POE|FPOE|DC|FIBER))?)|\bS([1-9][0-9]{2}[A-Z])(FP|FF|FN|EP|EF|EN|DP|DF|DN|P|F|N)?[0-9A-Z]{6,}`)
	fortiTextModelRe    = regexp.MustCompile(`(?i)\b(FortiGate[- ]?(?:Rugged[- ]?)?[0-9]{2,4}[A-Z](?:-(?:POE|DC|2R|3G4G|DSL|SFP))?|FortiWiFi[- ]?[0-9]{2,4}[A-Z](?:-(?:POE|3G4G))?|FortiSwitch[- ]?(?:Rugged[- ]?)?[0-9]{3,4}[A-Z](?:-(?:POE|FPOE|DC|FIBER))?)\b`)
)

// ParseFortinetModel extracts the Fortinet role ("firewall" or "fortiswitch") and human-readable
// hardware model (e.g. "FortiGate 100F", "FortiSwitch 124F-FPOE") from serial numbers, sysDescr,
// HTTP titles, LLDP descriptions, or TLS certificate CNs.
func ParseFortinetModel(raw string) (role, model string) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", ""
	}
	if m := fortiTextModelRe.FindStringSubmatch(s); len(m) == 2 {
		cleaned := strings.Join(strings.Fields(strings.ReplaceAll(m[1], "_", " ")), " ")
		low := strings.ToLower(cleaned)
		if strings.Contains(low, "fortiswitch") {
			return "fortiswitch", cleaned
		}
		return "firewall", cleaned
	}
	if m := fortiSwitchSerialRe.FindStringSubmatch(s); len(m) >= 2 {
		if m[1] != "" {
			return "fortiswitch", "FortiSwitch " + strings.ToUpper(m[1])
		}
		if len(m) >= 4 && m[2] != "" {
			base := strings.ToUpper(m[2])
			sfx := strings.ToUpper(m[3])
			switch sfx {
			case "FP", "EP", "DP", "P":
				return "fortiswitch", "FortiSwitch " + base + "-POE"
			case "FF", "EF", "DF", "F":
				return "fortiswitch", "FortiSwitch " + base + "-FPOE"
			default:
				return "fortiswitch", "FortiSwitch " + base
			}
		}
	}
	if m := fortiGateSerialRe.FindStringSubmatch(s); len(m) == 3 {
		pfx := strings.ToUpper(m[1])
		num := strings.ToUpper(m[2])
		switch pfx {
		case "FWF":
			return "firewall", "FortiWiFi " + num
		case "FGR":
			return "firewall", "FortiGate Rugged " + num
		case "FGVM":
			return "firewall", "FortiGate-VM"
		default:
			return "firewall", "FortiGate " + num
		}
	}
	low := strings.ToLower(s)
	switch {
	case strings.Contains(low, "fortiswitch"):
		return "fortiswitch", "FortiSwitch"
	case strings.Contains(low, "fortigate") || strings.Contains(low, "fortiwifi") || strings.Contains(low, "fortios"):
		return "firewall", "FortiGate"
	}
	return "", ""
}

func parseSNMPDeviceDescr(ip, sd string) DeviceIdentity {
	sdl := strings.ToLower(sd)
	id := DeviceIdentity{IP: ip, Source: "snmp"}
	switch {
	case strings.Contains(sdl, "adam-6000"):
		id.Manufacturer = "Advantech"
		id.Model = "ADAM-6000"
		id.DeviceType = "ADAM"
	case strings.Contains(sdl, "fortiswitch") || strings.Contains(sdl, "fortigate") || strings.Contains(sdl, "fortinet") || strings.Contains(sdl, "fortios"):
		id.Manufacturer = "Fortinet"
		role, model := ParseFortinetModel(sd)
		id.Model = model
		if id.Model == "" {
			id.Model = truncateStr(sd, 40)
		}
		if role == "fortiswitch" {
			id.DeviceType = "FortiSwitch"
		} else {
			id.DeviceType = "Firewall"
		}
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

type localIFIP struct {
	iface *net.Interface
	ip    net.IP
	bcast net.IP
}

func activeLocalIFIPs() []localIFIP {
	ifaces, err := net.Interfaces()
	if err != nil {
		return nil
	}
	var out []localIFIP
	for i := range ifaces {
		iface := ifaces[i]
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
					var bcast net.IP
					if len(ipNet.Mask) == 4 {
						bcast = make(net.IP, 4)
						for j := 0; j < 4; j++ {
							bcast[j] = v4[j] | ^ipNet.Mask[j]
						}
					}
					ifaceCopy := iface
					out = append(out, localIFIP{iface: &ifaceCopy, ip: v4, bcast: bcast})
				}
			}
		}
	}
	return out
}

func activeLocalIPv4s() []net.IP {
	lifs := activeLocalIFIPs()
	out := make([]net.IP, 0, len(lifs))
	for _, l := range lifs {
		out = append(out, l.ip)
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

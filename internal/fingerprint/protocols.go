package fingerprint

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/http"
	"regexp"
	"strings"
	"sync"
	"time"

	"adviceportmap/internal/oui"
)

// ==================== NETBIOS NAME SERVICE (UDP 137) ====================

// Standard NetBIOS Node Status (NBSTAT) wildcard query packet (50 bytes).
var nbstatQuery = []byte{
	0xAB, 0xCD, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
	0x20,
	'C', 'K', 'A', 'A', 'A', 'A', 'A', 'A', 'A', 'A', 'A', 'A', 'A', 'A', 'A', 'A',
	'A', 'A', 'A', 'A', 'A', 'A', 'A', 'A', 'A', 'A', 'A', 'A', 'A', 'A', 'A', 'A',
	0x00,
	0x00, 0x21, // QTYPE = NBSTAT (33)
	0x00, 0x01, // QCLASS = IN (1)
}

// ParseNetBIOSNodeStatus extracts the unique NetBIOS computer name and workgroup from a UDP 137 NBSTAT reply.
func ParseNetBIOSNodeStatus(resp []byte) (computerName, workgroup string) {
	if len(resp) < 57 {
		return "", ""
	}
	// Skip 12-byte DNS-like header + answer name
	pos := 12
	for pos < len(resp) {
		l := resp[pos]
		if l == 0 {
			pos++
			break
		}
		if l&0xC0 == 0xC0 {
			pos += 2
			break
		}
		pos += int(l) + 1
	}
	// Skip TYPE(2), CLASS(2), TTL(4), RDLENGTH(2)
	pos += 10
	if pos >= len(resp) {
		return "", ""
	}
	numNames := int(resp[pos])
	pos++
	for i := 0; i < numNames && pos+18 <= len(resp); i++ {
		rawName := strings.TrimSpace(string(resp[pos : pos+15]))
		suffix := resp[pos+15]
		flags := binary.BigEndian.Uint16(resp[pos+16 : pos+18])
		pos += 18

		isGroup := (flags & 0x8000) != 0
		if rawName == "" || strings.HasPrefix(rawName, "\x01") || strings.Contains(rawName, "__MSBROWSE__") {
			continue
		}
		if suffix == 0x00 && !isGroup && computerName == "" {
			computerName = sanitizePrintable(rawName)
		} else if suffix == 0x00 && isGroup && workgroup == "" {
			workgroup = sanitizePrintable(rawName)
		} else if suffix == 0x20 && !isGroup && computerName == "" {
			computerName = sanitizePrintable(rawName)
		}
	}
	return computerName, workgroup
}

func probeNetBIOSName(ctx context.Context, ip string) (string, string) {
	if ctx.Err() != nil {
		return "", ""
	}
	d := net.Dialer{Timeout: 350 * time.Millisecond}
	conn, err := d.DialContext(ctx, "udp4", net.JoinHostPort(ip, "137"))
	if err != nil {
		return "", ""
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(400 * time.Millisecond))
	if _, err := conn.Write(nbstatQuery); err != nil {
		return "", ""
	}
	buf := make([]byte, 1024)
	n, err := conn.Read(buf)
	if err != nil || n < 57 {
		return "", ""
	}
	return ParseNetBIOSNodeStatus(buf[:n])
}

// ==================== UNICAST mDNS REVERSE PTR (UDP 5353) ====================

func buildMDNSPTRQuery(ipStr string) []byte {
	v4 := net.ParseIP(ipStr).To4()
	if v4 == nil {
		return nil
	}
	labels := []string{
		fmt.Sprintf("%d", v4[3]),
		fmt.Sprintf("%d", v4[2]),
		fmt.Sprintf("%d", v4[1]),
		fmt.Sprintf("%d", v4[0]),
		"in-addr",
		"arpa",
	}
	var buf bytes.Buffer
	// 12-byte DNS header: ID=0, Flags=0, QDCOUNT=1
	buf.Write([]byte{0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00})
	for _, lbl := range labels {
		buf.WriteByte(byte(len(lbl)))
		buf.WriteString(lbl)
	}
	buf.WriteByte(0x00)
	// QTYPE = PTR (12), QCLASS = IN with QU (unicast response requested: 0x8001)
	buf.Write([]byte{0x00, 0x0C, 0x80, 0x01})
	return buf.Bytes()
}

// ParseMDNSPTRResponse extracts the target hostname from a DNS/mDNS PTR response packet.
func ParseMDNSPTRResponse(resp []byte) string {
	if len(resp) < 12 {
		return ""
	}
	qdCount := int(binary.BigEndian.Uint16(resp[4:6]))
	anCount := int(binary.BigEndian.Uint16(resp[6:8]))
	if anCount == 0 {
		return ""
	}
	pos := 12
	// Skip questions
	for i := 0; i < qdCount && pos < len(resp); i++ {
		_, next := readDNSName(resp, pos, 0)
		if next <= pos || next+4 > len(resp) {
			return ""
		}
		pos = next + 4
	}
	// Parse answers looking for PTR (type 12)
	for i := 0; i < anCount && pos < len(resp); i++ {
		_, next := readDNSName(resp, pos, 0)
		if next <= pos || next+10 > len(resp) {
			break
		}
		rtype := binary.BigEndian.Uint16(resp[next : next+2])
		rdlen := int(binary.BigEndian.Uint16(resp[next+8 : next+10]))
		rdataStart := next + 10
		if rdataStart+rdlen > len(resp) {
			break
		}
		if rtype == 12 {
			target, _ := readDNSName(resp, rdataStart, 0)
			target = strings.TrimSuffix(strings.TrimSpace(target), ".")
			target = strings.TrimSuffix(target, ".local")
			if target != "" && !strings.HasSuffix(target, ".in-addr.arpa") {
				return sanitizePrintable(target)
			}
		}
		pos = rdataStart + rdlen
	}
	return ""
}

func readDNSName(pkt []byte, offset, depth int) (string, int) {
	if depth > 8 || offset >= len(pkt) {
		return "", offset
	}
	var parts []string
	pos := offset
	jumped := false
	endPos := offset
	for pos < len(pkt) {
		l := int(pkt[pos])
		if l == 0 {
			if !jumped {
				endPos = pos + 1
			}
			break
		}
		if l&0xC0 == 0xC0 {
			if pos+1 >= len(pkt) {
				break
			}
			ptr := int(binary.BigEndian.Uint16(pkt[pos:pos+2]) & 0x3FFF)
			if !jumped {
				endPos = pos + 2
			}
			sub, _ := readDNSName(pkt, ptr, depth+1)
			if sub != "" {
				parts = append(parts, sub)
			}
			jumped = true
			break
		}
		pos++
		if pos+l > len(pkt) {
			break
		}
		parts = append(parts, string(pkt[pos:pos+l]))
		pos += l
		if !jumped {
			endPos = pos
		}
	}
	return strings.Join(parts, "."), endPos
}

func probeMDNSName(ctx context.Context, ip string) string {
	if ctx.Err() != nil {
		return ""
	}
	q := buildMDNSPTRQuery(ip)
	if q == nil {
		return ""
	}
	d := net.Dialer{Timeout: 300 * time.Millisecond}
	conn, err := d.DialContext(ctx, "udp4", net.JoinHostPort(ip, "5353"))
	if err != nil {
		return ""
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(350 * time.Millisecond))
	if _, err := conn.Write(q); err != nil {
		return ""
	}
	buf := make([]byte, 1024)
	n, err := conn.Read(buf)
	if err != nil || n < 12 {
		return ""
	}
	return ParseMDNSPTRResponse(buf[:n])
}

// ==================== UBIQUITI DISCOVERY PROTOCOL (UDP 10001) ====================

var (
	ubntProbe   = []byte{0x01, 0x00, 0x00, 0x00}
	ubntProbeV2 = []byte{0x02, 0x08, 0x00, 0x00}
)

// ParseUbiquitiPacket parses a Ubiquiti V1 or V2 discovery response TLV payload.
func ParseUbiquitiPacket(senderIP string, data []byte) (DeviceIdentity, bool) {
	if len(data) < 8 || (data[0] != 0x01 && data[0] != 0x02) {
		return DeviceIdentity{}, false
	}
	var mac, ip, hostname, shortModel, mktModel, fullModel, fw string
	pos := 4
	for pos+3 <= len(data) {
		tlvType := data[pos]
		tlvLen := int(binary.BigEndian.Uint16(data[pos+1 : pos+3]))
		pos += 3
		if pos+tlvLen > len(data) {
			break
		}
		val := data[pos : pos+tlvLen]
		pos += tlvLen

		switch tlvType {
		case 0x01: // MAC (6 bytes)
			if len(val) == 6 && mac == "" {
				mac = fmt.Sprintf("%02X:%02X:%02X:%02X:%02X:%02X", val[0], val[1], val[2], val[3], val[4], val[5])
			}
		case 0x02: // MAC (6) + IPv4 (4)
			if len(val) == 10 {
				if mac == "" {
					mac = fmt.Sprintf("%02X:%02X:%02X:%02X:%02X:%02X", val[0], val[1], val[2], val[3], val[4], val[5])
				}
				if ip == "" {
					ip = net.IPv4(val[6], val[7], val[8], val[9]).String()
				}
			}
		case 0x03: // Firmware
			fw = sanitizePrintable(string(val))
		case 0x0B: // Hostname
			hostname = sanitizePrintable(string(val))
		case 0x0C: // Short platform/model
			shortModel = sanitizePrintable(string(val))
		case 0x14: // Full model name (e.g. "NanoBeam 5AC Gen2", "Wave Nano")
			fullModel = sanitizePrintable(string(val))
		case 0x15: // Marketing / product model (e.g. "Wave-Nano", "UAP-AC-Pro")
			mktModel = sanitizePrintable(string(val))
		}
	}

	model := fullModel
	if model == "" {
		model = mktModel
	}
	if model == "" {
		model = shortModel
	}
	if ip == "" {
		ip = senderIP
	}
	if model == "" && hostname == "" && mac == "" {
		return DeviceIdentity{}, false
	}

	devType := "Ubiquiti Device"
	ml := strings.ToLower(model + " " + mktModel + " " + shortModel + " " + hostname)
	switch {
	case strings.Contains(ml, "wave") || strings.Contains(ml, "nano") || strings.Contains(ml, "beam") ||
		strings.Contains(ml, "airfiber") || strings.Contains(ml, "airmax") || strings.Contains(ml, "rocket") ||
		strings.Contains(ml, "bullet") || strings.Contains(ml, "prism") || strings.Contains(ml, "ltu") ||
		strings.Contains(ml, "af60") || strings.Contains(ml, "af5") || strings.Contains(ml, "af24") ||
		strings.Contains(ml, "loco") || strings.Contains(ml, "pbe") || strings.Contains(ml, "lbe") ||
		strings.Contains(ml, "link"):
		devType = "Wireless Link"
	case strings.Contains(ml, "usw") || strings.Contains(ml, "edgeswitch") || strings.Contains(ml, "switch"):
		devType = "Switch"
	case strings.Contains(ml, "uap") || strings.Contains(ml, "u6-") || strings.Contains(ml, "u7-") || strings.Contains(ml, "unifi"):
		devType = "Access Point"
	case strings.Contains(ml, "edgerouter") || strings.Contains(ml, "usg") || strings.Contains(ml, "udm"):
		devType = "Router"
	case strings.Contains(ml, "uvc") || strings.Contains(ml, "g3") || strings.Contains(ml, "g4") || strings.Contains(ml, "g5"):
		devType = "IP Camera"
	}

	return DeviceIdentity{
		IP:           ip,
		MAC:          oui.NormalizeMAC(mac),
		Manufacturer: "Ubiquiti",
		Model:        model,
		DeviceType:   devType,
		FriendlyName: hostname,
		Firmware:     fw,
		Source:       "ubnt",
	}, true
}

func probeUbiquitiOnIface(ctx context.Context, localIP net.IP, store *Store, addARP func(ip, mac, src string)) {
	conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: localIP, Port: 0})
	if err != nil {
		return
	}
	defer conn.Close()
	_, _ = conn.WriteToUDP(ubntProbe, &net.UDPAddr{IP: net.IPv4bcast, Port: 10001})
	_, _ = conn.WriteToUDP(ubntProbeV2, &net.UDPAddr{IP: net.IPv4bcast, Port: 10001})
	_ = conn.SetReadDeadline(time.Now().Add(1400 * time.Millisecond))
	buf := make([]byte, 4096)
	for {
		if ctx.Err() != nil {
			return
		}
		n, addr, err := conn.ReadFromUDP(buf)
		if err != nil {
			return
		}
		if id, ok := ParseUbiquitiPacket(addr.IP.String(), buf[:n]); ok {
			store.Merge(id)
			if id.MAC != "" {
				addARP(id.IP, id.MAC, "ubnt")
			}
		}
	}
}

func probeUbiquitiUnicast(ctx context.Context, ip string) (DeviceIdentity, bool) {
	if ctx.Err() != nil {
		return DeviceIdentity{}, false
	}
	d := net.Dialer{Timeout: 300 * time.Millisecond}
	conn, err := d.DialContext(ctx, "udp4", net.JoinHostPort(ip, "10001"))
	if err != nil {
		return DeviceIdentity{}, false
	}
	defer conn.Close()
	buf := make([]byte, 2048)
	for _, probe := range [][]byte{ubntProbe, ubntProbeV2} {
		_ = conn.SetDeadline(time.Now().Add(350 * time.Millisecond))
		if _, err := conn.Write(probe); err != nil {
			return DeviceIdentity{}, false
		}
		n, err := conn.Read(buf)
		if err == nil && n >= 8 {
			if id, ok := ParseUbiquitiPacket(ip, buf[:n]); ok {
				return id, true
			}
		}
	}
	return DeviceIdentity{}, false
}

// ==================== MIKROTIK MNDP DISCOVERY (UDP 5678) ====================

// ParseMNDPPacket decodes a MikroTik Neighbor Discovery Protocol (UDP 5678) TLV packet.
func ParseMNDPPacket(senderIP string, data []byte) (DeviceIdentity, bool) {
	if len(data) < 8 {
		return DeviceIdentity{}, false
	}
	var mac, identity, version, platform, board, ip string
	pos := 4
	for pos+4 <= len(data) {
		tlvType := binary.BigEndian.Uint16(data[pos : pos+2])
		tlvLen := int(binary.BigEndian.Uint16(data[pos+2 : pos+4]))
		pos += 4
		if pos+tlvLen > len(data) {
			break
		}
		val := data[pos : pos+tlvLen]
		pos += tlvLen

		switch tlvType {
		case 0x0001: // MAC
			if len(val) == 6 {
				mac = fmt.Sprintf("%02X:%02X:%02X:%02X:%02X:%02X", val[0], val[1], val[2], val[3], val[4], val[5])
			}
		case 0x0005: // Identity (hostname)
			identity = sanitizePrintable(string(val))
		case 0x0007: // Version
			version = sanitizePrintable(string(val))
		case 0x0008: // Platform ("MikroTik")
			platform = sanitizePrintable(string(val))
		case 0x000C: // Board / Model
			board = sanitizePrintable(string(val))
		case 0x0011: // IPv4
			if len(val) == 4 {
				ip = net.IPv4(val[0], val[1], val[2], val[3]).String()
			}
		}
	}
	if identity == "" && board == "" && platform == "" {
		return DeviceIdentity{}, false
	}
	if ip == "" {
		ip = senderIP
	}
	mfg := platform
	if mfg == "" {
		mfg = "MikroTik"
	}
	devType := "Router"
	bl := strings.ToLower(board)
	if strings.HasPrefix(bl, "crs") || strings.HasPrefix(bl, "css") {
		devType = "Switch"
	} else if IsMikroTikWirelessModel(board) {
		devType = "Wireless Link"
	}
	return DeviceIdentity{
		IP:           ip,
		MAC:          oui.NormalizeMAC(mac),
		Manufacturer: mfg,
		Model:        board,
		DeviceType:   devType,
		FriendlyName: identity,
		Firmware:     version,
		Source:       "mndp",
	}, true
}

func probeMNDPOnIface(ctx context.Context, localIP net.IP, store *Store, addARP func(ip, mac, src string)) {
	conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: localIP, Port: 0})
	if err != nil {
		return
	}
	defer conn.Close()
	_, _ = conn.WriteToUDP([]byte{0, 0, 0, 0}, &net.UDPAddr{IP: net.IPv4bcast, Port: 5678})
	_ = conn.SetReadDeadline(time.Now().Add(1400 * time.Millisecond))
	buf := make([]byte, 4096)
	for {
		if ctx.Err() != nil {
			return
		}
		n, addr, err := conn.ReadFromUDP(buf)
		if err != nil {
			return
		}
		if id, ok := ParseMNDPPacket(addr.IP.String(), buf[:n]); ok {
			store.Merge(id)
			if id.MAC != "" {
				addARP(id.IP, id.MAC, "mndp")
			}
		}
	}
}

// ==================== SSDP / UPnP DISCOVERY (UDP 239.255.255.250:1900) ====================

var (
	ssdpLocationRe = regexp.MustCompile(`(?im)^LOCATION:\s*(\S+)`)
	xmlFriendlyRe  = regexp.MustCompile(`(?is)<friendlyName[^>]*>(.*?)</friendlyName>`)
	xmlMfgRe       = regexp.MustCompile(`(?is)<manufacturer[^>]*>(.*?)</manufacturer>`)
	xmlModelNameRe = regexp.MustCompile(`(?is)<modelName[^>]*>(.*?)</modelName>`)
	xmlModelNumRe  = regexp.MustCompile(`(?is)<modelNumber[^>]*>(.*?)</modelNumber>`)
	xmlModelDescRe = regexp.MustCompile(`(?is)<modelDescription[^>]*>(.*?)</modelDescription>`)
	xmlSerialRe    = regexp.MustCompile(`(?is)<serialNumber[^>]*>(.*?)</serialNumber>`)
)

// ParseSSDPDeviceXML extracts device name, manufacturer, and model from a UPnP device description XML.
func ParseSSDPDeviceXML(ip, xmlBody string) (DeviceIdentity, bool) {
	friendly := sanitizePrintable(firstSubmatch(xmlFriendlyRe, xmlBody))
	mfg := sanitizePrintable(firstSubmatch(xmlMfgRe, xmlBody))
	model := sanitizePrintable(firstSubmatch(xmlModelNameRe, xmlBody))
	modelNum := sanitizePrintable(firstSubmatch(xmlModelNumRe, xmlBody))
	modelDesc := sanitizePrintable(firstSubmatch(xmlModelDescRe, xmlBody))
	serial := sanitizePrintable(firstSubmatch(xmlSerialRe, xmlBody))

	// Normalize generic manufacturer-only modelName (e.g. Hikvision puts <modelName>HIKVISION</modelName>
	// and puts the actual model like "DS-2CD2T47G2-L" in <modelNumber> / <modelDescription>).
	if isGenericHikModel(model) || (mfg != "" && strings.EqualFold(model, mfg)) {
		model = ""
	}
	if model == "" {
		if !isGenericHikModel(modelNum) {
			model = modelNum
		} else if !isGenericHikModel(modelDesc) && len(modelDesc) <= 40 {
			model = modelDesc
		}
	} else if !isGenericHikModel(modelNum) && !strings.Contains(strings.ToLower(model), strings.ToLower(modelNum)) && len(modelNum) <= 28 {
		// Prefer concise hardware model code if modelName is generic or verbose
		if len(model) > 28 || strings.Contains(strings.ToLower(model), "camera") || hikModelRe.MatchString(modelNum) {
			model = modelNum
		}
	}
	if model == "" && serial != "" {
		if snModel := extractModelFromHikSN(serial); snModel != "" {
			model = snModel
		}
	}
	for _, pref := range []string{"HIKVISION ", "Hikvision "} {
		if strings.HasPrefix(model, pref) {
			model = strings.TrimSpace(strings.TrimPrefix(model, pref))
		}
	}
	if friendly == "" && mfg == "" && model == "" {
		return DeviceIdentity{}, false
	}

	hay := strings.ToLower(friendly + " " + mfg + " " + model)
	if strings.Contains(hay, "hikvision") || hikModelRe.MatchString(model) {
		mfg = "Hikvision"
	}
	devType := ""
	switch {
	case strings.Contains(hay, "speaker") || strings.Contains(hay, "horn"):
		devType = "Network Speaker"
	case strings.EqualFold(mfg, "Hikvision") || hikModelRe.MatchString(model):
		devType = classifyVideoDevice(model, friendly+" "+model, false, false, true, false)
	case strings.Contains(hay, "ptz"):
		devType = "Cam-PTZ"
	case strings.Contains(hay, "camera") || strings.Contains(hay, "ipcam") || strings.Contains(hay, "dahua") || strings.Contains(hay, "axis"):
		devType = "IP Camera"
	case strings.Contains(hay, "synology") || strings.Contains(hay, "qnap") || strings.Contains(hay, "diskstation") || strings.Contains(hay, "nas"):
		devType = "NAS / Storage"
	case strings.Contains(hay, "nvr") || strings.Contains(hay, "dvr"):
		devType = "DVR / NVR"
	case strings.Contains(hay, "printer") || strings.Contains(hay, "laserjet") || strings.Contains(hay, "officejet"):
		devType = "Printer"
	case strings.Contains(hay, "router") || strings.Contains(hay, "gateway"):
		devType = "Router"
	}

	return DeviceIdentity{
		IP:           ip,
		Manufacturer: cleanGenericWord(mfg),
		Model:        cleanGenericWord(model),
		DeviceType:   devType,
		FriendlyName: cleanGenericWord(friendly),
		Source:       "ssdp",
	}, true
}

func probeSSDPOnIface(ctx context.Context, localIP net.IP, store *Store) {
	conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: localIP, Port: 0})
	if err != nil {
		return
	}
	defer conn.Close()

	msearch := "M-SEARCH * HTTP/1.1\r\n" +
		"HOST: 239.255.255.250:1900\r\n" +
		"MAN: \"ssdp:discover\"\r\n" +
		"MX: 1\r\n" +
		"ST: ssdp:all\r\n\r\n"
	_, _ = conn.WriteToUDP([]byte(msearch), &net.UDPAddr{IP: net.ParseIP("239.255.255.250"), Port: 1900})

	_ = conn.SetReadDeadline(time.Now().Add(1500 * time.Millisecond))
	locations := make(map[string]string) // ip -> url
	buf := make([]byte, 4096)
	for {
		if ctx.Err() != nil {
			break
		}
		n, addr, err := conn.ReadFromUDP(buf)
		if err != nil {
			break
		}
		ip := addr.IP.String()
		if _, seen := locations[ip]; seen {
			continue
		}
		if m := ssdpLocationRe.FindStringSubmatch(string(buf[:n])); len(m) == 2 {
			loc := strings.TrimSpace(m[1])
			if strings.HasPrefix(loc, "http://") || strings.HasPrefix(loc, "https://") {
				locations[ip] = loc
			}
		}
	}

	if len(locations) == 0 || ctx.Err() != nil {
		return
	}
	client := &http.Client{
		Timeout:   900 * time.Millisecond,
		Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}},
	}
	var wg sync.WaitGroup
	sem := make(chan struct{}, 12)
	for ip, loc := range locations {
		wg.Add(1)
		go func(ip, urlStr string) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			req, err := http.NewRequestWithContext(ctx, http.MethodGet, urlStr, nil)
			if err != nil {
				return
			}
			resp, err := client.Do(req)
			if err != nil {
				return
			}
			b, _ := io.ReadAll(io.LimitReader(resp.Body, 16384))
			resp.Body.Close()
			if id, ok := ParseSSDPDeviceXML(ip, string(b)); ok {
				store.Merge(id)
			}
		}(ip, loc)
	}
	wg.Wait()
}

// ==================== UNICAST ONVIF PROBE (UDP 3702) ====================

func probeONVIFUnicast(ctx context.Context, ip string) (DeviceIdentity, bool) {
	if ctx.Err() != nil {
		return DeviceIdentity{}, false
	}
	d := net.Dialer{Timeout: 350 * time.Millisecond}
	conn, err := d.DialContext(ctx, "udp4", net.JoinHostPort(ip, "3702"))
	if err != nil {
		return DeviceIdentity{}, false
	}
	defer conn.Close()
	probes := []string{
		fmt.Sprintf(`<?xml version="1.0" encoding="UTF-8"?><e:Envelope xmlns:e="http://www.w3.org/2003/05/soap-envelope" xmlns:w="http://schemas.xmlsoap.org/ws/2004/08/addressing" xmlns:d="http://schemas.xmlsoap.org/ws/2005/04/discovery" xmlns:dn="http://www.onvif.org/ver10/network/wsdl"><e:Header><w:MessageID>uuid:%s</w:MessageID><w:To e:mustUnderstand="true">urn:schemas-xmlsoap-org:ws:2005:04:discovery</w:To><w:Action a:mustUnderstand="true" xmlns:a="http://schemas.xmlsoap.org/ws/2004/08/addressing">http://schemas.xmlsoap.org/ws/2005/04/discovery/Probe</w:Action></e:Header><e:Body><d:Probe><d:Types>dn:NetworkVideoTransmitter</d:Types></d:Probe></e:Body></e:Envelope>`, newSADPUUID()),
		fmt.Sprintf(`<?xml version="1.0" encoding="UTF-8"?><e:Envelope xmlns:e="http://www.w3.org/2003/05/soap-envelope" xmlns:w="http://schemas.xmlsoap.org/ws/2004/08/addressing" xmlns:d="http://schemas.xmlsoap.org/ws/2005/04/discovery" xmlns:tds="http://www.onvif.org/ver10/device/wsdl"><e:Header><w:MessageID>uuid:%s</w:MessageID><w:To e:mustUnderstand="true">urn:schemas-xmlsoap-org:ws:2005:04:discovery</w:To><w:Action a:mustUnderstand="true" xmlns:a="http://schemas.xmlsoap.org/ws/2004/08/addressing">http://schemas.xmlsoap.org/ws/2005/04/discovery/Probe</w:Action></e:Header><e:Body><d:Probe><d:Types>tds:Device</d:Types></d:Probe></e:Body></e:Envelope>`, newSADPUUID()),
	}
	buf := make([]byte, 8192)
	for _, probe := range probes {
		_ = conn.SetDeadline(time.Now().Add(400 * time.Millisecond))
		if _, err := conn.Write([]byte(probe)); err != nil {
			return DeviceIdentity{}, false
		}
		n, err := conn.Read(buf)
		if err == nil && n > 0 {
			if id, ok := ParseONVIFProbeMatch(ip, string(bytes.TrimSpace(buf[:n]))); ok {
				return id, true
			}
		}
	}
	return DeviceIdentity{}, false
}

// ==================== TLS CERTIFICATE INSPECTOR (TCP 443) ====================

// ParseTLSCertificate extracts useful device hostname, manufacturer, or model from a peer TLS certificate.
func ParseTLSCertificate(ip string, cert *x509.Certificate) (DeviceIdentity, bool) {
	if cert == nil {
		return DeviceIdentity{}, false
	}
	cn := sanitizePrintable(cert.Subject.CommonName)
	org := ""
	if len(cert.Subject.Organization) > 0 {
		org = sanitizePrintable(cert.Subject.Organization[0])
	}

	var id DeviceIdentity
	id.IP = ip
	id.Source = "tls"

	// Filter out meaningless default CNs and bare IPs
	if isMeaningfulCertName(cn, ip) {
		id.FriendlyName = strings.TrimSuffix(cn, ".local")
	} else {
		for _, san := range cert.DNSNames {
			san = sanitizePrintable(san)
			if isMeaningfulCertName(san, ip) {
				id.FriendlyName = strings.TrimSuffix(san, ".local")
				break
			}
		}
	}

	combined := strings.ToLower(cn + " " + org + " " + strings.Join(cert.Subject.OrganizationalUnit, " ") + " " + strings.Join(cert.DNSNames, " "))
	if m := firstSubmatch(hikModelRe, cn+" "+strings.Join(cert.DNSNames, " ")+" "+strings.Join(cert.Subject.OrganizationalUnit, " ")); m != "" {
		id.Manufacturer = "Hikvision"
		id.Model = m
		id.DeviceType = classifyVideoDevice(m, cn+" "+m, false, false, true, false)
	}
	switch {
	case strings.Contains(combined, "hikvision"):
		id.Manufacturer = "Hikvision"
		if id.DeviceType == "" {
			id.DeviceType = "IP Camera"
		}
	case strings.Contains(combined, "dahua"):
		id.Manufacturer = "Dahua"
		id.DeviceType = "IP Camera"
	case strings.Contains(combined, "axis"):
		id.Manufacturer = "Axis"
	case strings.Contains(combined, "ubiquiti") || strings.Contains(combined, "ubnt"):
		id.Manufacturer = "Ubiquiti"
	case strings.Contains(combined, "fortiswitch"):
		id.Manufacturer = "Fortinet"
		id.DeviceType = "FortiSwitch"
		if _, m := ParseFortinetModel(cn + " " + org + " " + strings.Join(cert.DNSNames, " ")); m != "" {
			id.Model = m
		}
	case strings.Contains(combined, "fortinet") || strings.Contains(combined, "fortigate"):
		id.Manufacturer = "Fortinet"
		role, m := ParseFortinetModel(cn + " " + org + " " + strings.Join(cert.DNSNames, " "))
		if m != "" {
			id.Model = m
		}
		if role == "fortiswitch" {
			id.DeviceType = "FortiSwitch"
		} else {
			id.DeviceType = "Firewall"
		}
	case strings.Contains(combined, "synology"):
		id.Manufacturer = "Synology"
		id.DeviceType = "NAS / Storage"
	case strings.Contains(combined, "qnap"):
		id.Manufacturer = "QNAP"
		id.DeviceType = "NAS / Storage"
	case strings.Contains(combined, "vmware") || strings.Contains(combined, "esxi"):
		id.Manufacturer = "VMware"
		id.DeviceType = "ESXi Server"
	case strings.Contains(combined, "proxmox"):
		id.Manufacturer = "Proxmox"
		id.DeviceType = "Virtualization Server"
	case strings.Contains(combined, "mikrotik"):
		id.Manufacturer = "MikroTik"
		id.DeviceType = "Router"
	case strings.Contains(combined, "magos"):
		id.Manufacturer = "Magos Systems"
		id.DeviceType = "Radar"
	case strings.Contains(combined, "nelly"):
		id.Manufacturer = "Nellysis"
		id.DeviceType = "Nellysis"
	case strings.Contains(combined, "rhodium"):
		id.Manufacturer = "Rhodium"
		id.DeviceType = "Cam-PTZ"
	case strings.Contains(combined, "uniview"):
		id.Manufacturer = "Uniview"
		id.DeviceType = "IP Camera"
	case strings.Contains(combined, "hanwha") || strings.Contains(combined, "wisenet"):
		id.Manufacturer = "Hanwha / Wisenet"
		id.DeviceType = "IP Camera"
	case isMeaningfulOrg(org):
		id.Manufacturer = org
	}

	if id.FriendlyName == "" && id.Manufacturer == "" && id.DeviceType == "" {
		return DeviceIdentity{}, false
	}
	return id, true
}

func isMeaningfulCertName(name, ip string) bool {
	if name == "" || name == ip || net.ParseIP(name) != nil || len(name) > 48 || strings.HasPrefix(name, "*") {
		return false
	}
	low := strings.ToLower(strings.TrimSpace(name))
	for _, junk := range []string{
		"localhost", "localdomain", "default", "self-signed", "selfsigned", "example",
		"ipcamera", "ip camera", "camera", "nvr", "dvr", "server", "web", "device",
		"switch", "router", "ssl", "cert", "test", "unknown", "none", "ubnt",
	} {
		if low == junk || strings.HasPrefix(low, "localhost.") {
			return false
		}
	}
	return true
}

func isMeaningfulOrg(org string) bool {
	if org == "" || len(org) > 40 {
		return false
	}
	low := strings.ToLower(strings.TrimSpace(org))
	for _, junk := range []string{"default", "example", "company", "organization", "internet widgits", "my company", "none", "n/a", "test", "unknown"} {
		if strings.Contains(low, junk) {
			return false
		}
	}
	return true
}

// ==================== RTSP BANNER PROBE (TCP 554) ====================

var rtspServerRe = regexp.MustCompile(`(?im)^Server:\s*(.+)$`)

// ParseRTSPBanner extracts camera/NVR brand hints from an RTSP OPTIONS response.
func ParseRTSPBanner(ip, resp string) (DeviceIdentity, bool) {
	if !strings.HasPrefix(resp, "RTSP/") {
		return DeviceIdentity{}, false
	}
	srv := sanitizePrintable(firstSubmatch(rtspServerRe, resp))
	sl := strings.ToLower(srv)
	id := DeviceIdentity{
		IP:         ip,
		DeviceType: "IP Camera",
		Source:     "rtsp",
	}
	switch {
	case strings.Contains(sl, "hikvision"):
		id.Manufacturer = "Hikvision"
	case strings.Contains(sl, "dahua"):
		id.Manufacturer = "Dahua"
	case strings.Contains(sl, "axis"):
		id.Manufacturer = "Axis"
	case strings.Contains(sl, "uniview"):
		id.Manufacturer = "Uniview"
	case strings.Contains(sl, "vivotek"):
		id.Manufacturer = "Vivotek"
	case strings.Contains(sl, "rhodium"):
		id.Manufacturer = "Rhodium"
		id.DeviceType = "Cam-PTZ"
	case strings.Contains(sl, "sunell"):
		id.Manufacturer = "Sunell"
	case strings.Contains(sl, "bosch"):
		id.Manufacturer = "Bosch"
	case strings.Contains(sl, "hanwha") || strings.Contains(sl, "samsung"):
		id.Manufacturer = "Hanwha / Wisenet"
	}
	return id, true
}

func probeRTSP(ctx context.Context, ip string) (DeviceIdentity, bool) {
	if ctx.Err() != nil {
		return DeviceIdentity{}, false
	}
	d := net.Dialer{Timeout: 350 * time.Millisecond}
	conn, err := d.DialContext(ctx, "tcp", net.JoinHostPort(ip, "554"))
	if err != nil {
		return DeviceIdentity{}, false
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(500 * time.Millisecond))
	req := fmt.Sprintf("OPTIONS rtsp://%s/ RTSP/1.0\r\nCSeq: 1\r\nUser-Agent: PortMap\r\n\r\n", ip)
	if _, err := conn.Write([]byte(req)); err != nil {
		return DeviceIdentity{}, false
	}
	buf := make([]byte, 1024)
	n, err := conn.Read(buf)
	if err != nil || n == 0 {
		return DeviceIdentity{}, false
	}
	return ParseRTSPBanner(ip, string(buf[:n]))
}

// ==================== HOSTNAME & WINDOWS PC HEURISTICS ====================

func probeTCPPortOpen(ctx context.Context, ip string, port int, timeout time.Duration) bool {
	if ctx.Err() != nil {
		return false
	}
	d := net.Dialer{Timeout: timeout}
	c, err := d.DialContext(ctx, "tcp", fmt.Sprintf("%s:%d", ip, port))
	if err != nil {
		return false
	}
	c.Close()
	return true
}

// ClassifyHostByName infers a clean human-readable device role from a real hostname (NetBIOS/DNS/mDNS/SNMP).
func ClassifyHostByName(name string) string {
	n := strings.ToLower(strings.TrimSpace(name))
	if n == "" {
		return ""
	}
	switch {
	case strings.HasPrefix(n, "rec-") || strings.Contains(n, "-rec") || strings.Contains(n, "nvr"):
		return "Recording Server"
	case strings.HasPrefix(n, "anl-") || strings.Contains(n, "-anl") || strings.Contains(n, "analyt"):
		return "Analysis Server"
	case strings.HasPrefix(n, "srv-") || strings.Contains(n, "server") || strings.HasPrefix(n, "dc-"):
		return "Server"
	case strings.HasPrefix(n, "client-") || strings.HasPrefix(n, "desktop-") || strings.HasPrefix(n, "laptop-") || strings.HasPrefix(n, "ws-") || strings.HasPrefix(n, "pc-"):
		return "Client PC"
	case strings.HasPrefix(n, "ptz-") || strings.Contains(n, "-ptz"):
		return "Cam-PTZ"
	case strings.HasPrefix(n, "cam-"):
		return "IP Camera"
	case strings.HasPrefix(n, "prn-") || strings.Contains(n, "printer"):
		return "Printer"
	case strings.HasPrefix(n, "nas-") || strings.Contains(n, "synology") || strings.Contains(n, "qnap"):
		return "NAS / Storage"
	case strings.HasPrefix(n, "ap-") || strings.Contains(n, "unifi"):
		return "Access Point"
	case strings.HasPrefix(n, "ups-"):
		return "UPS"
	case strings.HasPrefix(n, "fsw-") || strings.HasPrefix(n, "fs-") || strings.Contains(n, "fortiswitch"):
		return "FortiSwitch"
	case strings.HasPrefix(n, "fw-") || strings.HasPrefix(n, "fg-") || strings.HasPrefix(n, "fgt-") || strings.Contains(n, "fortigate"):
		return "Firewall"
	}
	return ""
}

func sanitizePrintable(s string) string {
	var b strings.Builder
	for _, r := range strings.TrimSpace(s) {
		if r >= 0x20 && r != 0x7F {
			b.WriteRune(r)
		}
	}
	return strings.TrimSpace(strings.Join(strings.Fields(b.String()), " "))
}

func cleanGenericWord(s string) string {
	s = strings.TrimSpace(s)
	low := strings.ToLower(s)
	switch low {
	case "", "general", "unknown", "default", "none", "n/a", "ipcamera", "ip camera", "login", "index", "web ui", "webserver":
		return ""
	}
	return s
}

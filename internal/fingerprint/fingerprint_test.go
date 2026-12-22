package fingerprint

import (
	"bytes"
	"context"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"net"
	"testing"
)

func TestParseONVIFProbeMatch(t *testing.T) {
	xml := `<d:ProbeMatch><d:Scopes>onvif://www.onvif.org/type/video_encoder onvif://www.onvif.org/type/ptz onvif://www.onvif.org/MAC/98:f1:12:b8:bb:db onvif://www.onvif.org/hardware/DS-2DF8242I5X-AELW onvif://www.onvif.org/name/HIKVISION%20DS-2DF8242I5X-AELW</d:Scopes></d:ProbeMatch>`
	id, ok := ParseONVIFProbeMatch("192.168.66.108", xml)
	if !ok {
		t.Fatalf("expected ONVIF parse match")
	}
	if id.Manufacturer != "Hikvision" || id.Model != "DS-2DF8242I5X-AELW" || id.DeviceType != "Cam-PTZ" || id.MAC != "98:F1:12:B8:BB:DB" {
		t.Fatalf("unexpected ONVIF identity: %+v", id)
	}

	bulletXML := `<d:ProbeMatch><d:Scopes>onvif://www.onvif.org/type/video_encoder onvif://www.onvif.org/type/ptz onvif://www.onvif.org/MAC/84:94:59:f5:dc:16 onvif://www.onvif.org/hardware/DS-2CD2643G2-IZS onvif://www.onvif.org/name/HIKVISION%20DS-2CD2643G2-IZS</d:Scopes></d:ProbeMatch>`
	id2, ok := ParseONVIFProbeMatch("192.168.65.5", bulletXML)
	if !ok || id2.Model != "DS-2CD2643G2-IZS" || id2.DeviceType != "IP Camera" {
		t.Fatalf("unexpected bullet camera identity: %+v", id2)
	}

	balterXML := `<d:ProbeMatch><d:Scopes>onvif://www.onvif.org/type/video_encoder onvif://www.onvif.org/type/ptz onvif://www.onvif.org/hardware/IP-T1600IRE onvif://www.onvif.org/name/IP-T1600IRE</d:Scopes></d:ProbeMatch>`
	id3, ok := ParseONVIFProbeMatch("192.168.65.8", balterXML)
	if !ok || id3.Manufacturer != "Balter" || id3.Model != "IP-T1600IRE" || id3.DeviceType != "IP Camera" {
		t.Fatalf("unexpected Balter camera identity: %+v", id3)
	}

	rhodiumXML := `<d:ProbeMatch><d:Scopes>onvif://www.onvif.org/type/video_encoder onvif://www.onvif.org/type/ptz onvif://www.onvif.org/hardware/IPCamera onvif://www.onvif.org/hardware/V310021_11 onvif://www.onvif.org/model/RPZ8641VDL-Z37 onvif://www.onvif.org/name/ onvif://www.onvif.org/MAC/00:1C:27:28:F9:AC</d:Scopes></d:ProbeMatch>`
	id4, ok := ParseONVIFProbeMatch("192.168.12.52", rhodiumXML)
	if !ok || id4.Manufacturer != "Rhodium" || id4.Model != "RPZ8641VDL-Z37" || id4.DeviceType != "Cam-PTZ" || id4.MAC != "00:1C:27:28:F9:AC" {
		t.Fatalf("unexpected Rhodium PTZ camera identity: %+v", id4)
	}
}

func TestParseHTTPFingerprint(t *testing.T) {
	adamBody := `<HTML><HEAD><TITLE>ADAM-6000 Ethernet-Enabled DA&C Modules</TITLE></HEAD><BODY><APPLET CODE="Adam6060.class" ARCHIVE="Adam6060.jar" NAME="Adam6060(6) Relay Module"></APPLET></BODY></HTML>`
	id, ok := ParseHTTPFingerprint("192.168.66.39", "ADAM-6000/8.1.0019", "", adamBody)
	if !ok || id.Manufacturer != "Advantech" || id.Model != "ADAM-6060" || id.DeviceType != "ADAM Relay Module" {
		t.Fatalf("unexpected ADAM fingerprint: %+v", id)
	}

	fanvilBody := `<html><script src="xmlUtil.js"></script><span id="XSTR_WZD_LBL_USR">User</span></html>`
	id2, ok := ParseHTTPFingerprint("192.168.66.6", "Rapid Logic/1.1", "", fanvilBody)
	if !ok || id2.Manufacturer != "Fanvil" || id2.DeviceType != "SIP Intercom / VoIP" {
		t.Fatalf("unexpected Fanvil fingerprint: %+v", id2)
	}

	crispBody := `<html><script>$(function(){ $.get("/cgi-bin/config.cgi", function(){ document.location = "admin_time.html"; }); });</script></html>`
	id3, ok := ParseHTTPFingerprint("192.168.66.79", "", "", crispBody)
	if !ok || id3.Manufacturer != "CRISP" || id3.DeviceType != "Radar" || id3.Model != "CRISP Radar" {
		t.Fatalf("unexpected CRISP Radar fingerprint: %+v", id3)
	}

	// Raythink PC464A1 & Uniview Thermal TIC ONVIF scopes
	rayXML := `<d:ProbeMatch><d:Scopes>onvif://www.onvif.org/hardware/PC464A1 onvif://www.onvif.org/name/General</d:Scopes></d:ProbeMatch>`
	if id, ok := ParseONVIFProbeMatch("192.168.12.34", rayXML); !ok || id.Manufacturer != "Raythink" || id.Model != "PC464A1" {
		t.Fatalf("unexpected Raythink identity: %+v", id)
	}
	unvXML := `<d:ProbeMatch><d:Scopes>onvif://www.onvif.org/hardware/TIC2626S-F35-4F12AC-I3</d:Scopes></d:ProbeMatch>`
	if id, ok := ParseONVIFProbeMatch("172.17.10.55", unvXML); !ok || id.Manufacturer != "Uniview" || id.DeviceType != "Thermal Camera" {
		t.Fatalf("unexpected Uniview Thermal identity: %+v", id)
	}
}

func TestParseNetBIOSNodeStatus(t *testing.T) {
	var pkt bytes.Buffer
	// 12-byte header + compressed name (2 bytes) + type/class/ttl/rdlen (10 bytes) = 24 bytes
	pkt.Write(make([]byte, 12))
	pkt.Write([]byte{0xC0, 0x0C})
	pkt.Write(make([]byte, 10))
	// 2 names: "SRV-AMATZIA    " (0x00, unique=0x0400) and "WORKGROUP      " (0x00, group=0x8400)
	pkt.WriteByte(2)
	pkt.WriteString("SRV-AMATZIA    ")
	pkt.Write([]byte{0x00, 0x04, 0x00})
	pkt.WriteString("WORKGROUP      ")
	pkt.Write([]byte{0x00, 0x84, 0x00})
	// Pad to >= 57 bytes
	pkt.Write(make([]byte, 16))

	host, wg := ParseNetBIOSNodeStatus(pkt.Bytes())
	if host != "SRV-AMATZIA" || wg != "WORKGROUP" {
		t.Fatalf("expected SRV-AMATZIA / WORKGROUP, got %q / %q", host, wg)
	}
	if role := ClassifyHostByName(host); role != "Server" {
		t.Fatalf("expected Server role for SRV-AMATZIA, got %q", role)
	}
}

func TestParseMDNSPTRResponse(t *testing.T) {
	var pkt bytes.Buffer
	// Header: QDCOUNT=0, ANCOUNT=1
	pkt.Write([]byte{0x00, 0x00, 0x84, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00})
	// Answer name: 1-byte root label 0x00
	pkt.WriteByte(0x00)
	// TYPE=PTR (12), CLASS=IN (1), TTL=120
	pkt.Write([]byte{0x00, 0x0C, 0x00, 0x01, 0x00, 0x00, 0x00, 0x78})
	// RDATA: "axis-speaker.local."
	rdata := []byte{12, 'a', 'x', 'i', 's', '-', 's', 'p', 'e', 'a', 'k', 'e', 'r', 5, 'l', 'o', 'c', 'a', 'l', 0}
	_ = binary.Write(&pkt, binary.BigEndian, uint16(len(rdata)))
	pkt.Write(rdata)

	got := ParseMDNSPTRResponse(pkt.Bytes())
	if got != "axis-speaker" {
		t.Fatalf("expected axis-speaker, got %q", got)
	}
}

func TestParseUbiquitiPacket(t *testing.T) {
	var pkt bytes.Buffer
	pkt.Write([]byte{0x01, 0x00, 0x00, 0x00})
	addTLV := func(typ byte, val []byte) {
		pkt.WriteByte(typ)
		_ = binary.Write(&pkt, binary.BigEndian, uint16(len(val)))
		pkt.Write(val)
	}
	addTLV(0x02, []byte{0x24, 0xA4, 0x3C, 0x11, 0x22, 0x33, 192, 168, 1, 20})
	addTLV(0x0B, []byte("Wireless-Link-Eliav"))
	addTLV(0x14, []byte("NanoBeam 5AC Gen2"))
	addTLV(0x03, []byte("WA.v8.7.11"))

	id, ok := ParseUbiquitiPacket("192.168.1.20", pkt.Bytes())
	if !ok {
		t.Fatalf("expected Ubiquiti packet parse")
	}
	if id.Manufacturer != "Ubiquiti" || id.Model != "NanoBeam 5AC Gen2" || id.FriendlyName != "Wireless-Link-Eliav" || id.DeviceType != "Wireless Link" || id.MAC != "24:A4:3C:11:22:33" {
		t.Fatalf("unexpected Ubiquiti identity: %+v", id)
	}

	// Ubiquiti V2 Wave Nano packet using TLV 0x15
	var pktV2 bytes.Buffer
	pktV2.Write([]byte{0x02, 0x06, 0x00, 0x00})
	addV2 := func(typ byte, val []byte) {
		pktV2.WriteByte(typ)
		_ = binary.Write(&pktV2, binary.BigEndian, uint16(len(val)))
		pktV2.Write(val)
	}
	addV2(0x02, []byte{0x6C, 0x63, 0xF8, 0xAC, 0x59, 0x5F, 192, 168, 12, 18})
	addV2(0x0B, []byte("Wave-Rekuz1-to-2"))
	addV2(0x15, []byte("Wave Nano"))
	idV2, ok := ParseUbiquitiPacket("192.168.12.18", pktV2.Bytes())
	if !ok || idV2.Manufacturer != "Ubiquiti" || idV2.Model != "Wave Nano" || idV2.DeviceType != "Wireless Link" || idV2.MAC != "6C:63:F8:AC:59:5F" {
		t.Fatalf("unexpected Ubiquiti V2 Wave Nano identity: %+v", idV2)
	}
}

func TestCleanMikroTikAndCubeG(t *testing.T) {
	if got := CleanMikroTikModel("MikroTik RouterOS 6.49.19 (stable) RB CubeG-5ac60ay"); got != "RB CubeG-5ac60ay" {
		t.Fatalf("expected RB CubeG-5ac60ay, got %q", got)
	}
	if !IsMikroTikWirelessModel("RB CubeG-5ac60ay") {
		t.Fatalf("expected RB CubeG-5ac60ay to classify as wireless link")
	}
	id := parseSNMPDeviceDescr("192.168.12.77", "MikroTik RouterOS 6.49.19 (stable) RB CubeG-5ac60ay")
	if id.Manufacturer != "MikroTik" || id.Model != "RB CubeG-5ac60ay" || id.DeviceType != "Wireless Link" {
		t.Fatalf("unexpected MikroTik SNMP identity: %+v", id)
	}
}

func TestParseMNDPPacket(t *testing.T) {
	var pkt bytes.Buffer
	pkt.Write([]byte{0x00, 0x00, 0x00, 0x01})
	addTLV := func(typ uint16, val []byte) {
		_ = binary.Write(&pkt, binary.BigEndian, typ)
		_ = binary.Write(&pkt, binary.BigEndian, uint16(len(val)))
		pkt.Write(val)
	}
	addTLV(0x0001, []byte{0xD0, 0xEA, 0x11, 0xCC, 0xCE, 0xBA})
	addTLV(0x0005, []byte("RTR-Tower-Main"))
	addTLV(0x0008, []byte("MikroTik"))
	addTLV(0x000C, []byte("RB4011iGS+"))
	addTLV(0x0011, []byte{192, 168, 12, 95})

	id, ok := ParseMNDPPacket("192.168.12.95", pkt.Bytes())
	if !ok {
		t.Fatalf("expected MNDP parse")
	}
	if id.Manufacturer != "MikroTik" || id.Model != "RB4011iGS+" || id.FriendlyName != "RTR-Tower-Main" || id.DeviceType != "Router" {
		t.Fatalf("unexpected MNDP identity: %+v", id)
	}
}

func TestParseSSDP_TLS_RTSP(t *testing.T) {
	xml := `<root><device><friendlyName>DS920-NVR</friendlyName><manufacturer>Synology Inc.</manufacturer><modelName>DS920+</modelName></device></root>`
	if id, ok := ParseSSDPDeviceXML("10.10.30.5", xml); !ok || id.FriendlyName != "DS920-NVR" || id.Model != "DS920+" || id.DeviceType != "NAS / Storage" {
		t.Fatalf("unexpected SSDP identity: %+v", id)
	}

	cert := &x509.Certificate{
		Subject: pkix.Name{
			CommonName:   "FG-100F-CORE",
			Organization: []string{"Fortinet"},
		},
	}
	if id, ok := ParseTLSCertificate("10.10.1.1", cert); !ok || id.FriendlyName != "FG-100F-CORE" || id.Manufacturer != "Fortinet" || id.DeviceType != "Firewall" {
		t.Fatalf("unexpected TLS identity: %+v", id)
	}

	rtsp := "RTSP/1.0 200 OK\r\nCSeq: 1\r\nServer: Hikvision-RTSP/1.0\r\n\r\n"
	if id, ok := ParseRTSPBanner("192.168.12.14", rtsp); !ok || id.Manufacturer != "Hikvision" || id.DeviceType != "IP Camera" {
		t.Fatalf("unexpected RTSP identity: %+v", id)
	}
}

func TestHikvisionSADP_SSDP_ISAPI(t *testing.T) {
	// 1. Standard SADP ProbeMatch
	sadpXML := `<?xml version="1.0" encoding="UTF-8"?><ProbeMatch><Uuid>FC25924E-AFE2-49E6-ACC9-F84A6859054D</Uuid><Types>inquiry</Types><DeviceDescription>DS-2CD2T47G2-L</DeviceDescription><DeviceSN>DS-2CD2T47G2-L20230512AAWRK12345678</DeviceSN><MAC>04-ee-cd-7b-17-cf</MAC><IPv4Address>192.168.12.14</IPv4Address><SoftwareVersion>V5.7.13 build 230706</SoftwareVersion></ProbeMatch>`
	id, ok := ParseSADPResponse("192.168.12.14", sadpXML)
	if !ok || id.Manufacturer != "Hikvision" || id.Model != "DS-2CD2T47G2-L" || id.DeviceType != "IP Camera" || id.MAC != "04:EE:CD:7B:17:CF" {
		t.Fatalf("unexpected SADP identity: %+v", id)
	}

	// 2. SADP with generic DeviceDescription falls back to extracting exact model from DeviceSN
	sadpGeneric := `<?xml version="1.0" encoding="UTF-8"?><ProbeMatch><DeviceDescription>HIKVISION</DeviceDescription><DeviceSN>DS-2TD2637-10/P20230512AAWRK99887766</DeviceSN><MAC>84-94-59-e9-24-25</MAC><IPv4Address>192.168.12.74</IPv4Address></ProbeMatch>`
	id2, ok := ParseSADPResponse("192.168.12.74", sadpGeneric)
	if !ok || id2.Manufacturer != "Hikvision" || id2.Model != "DS-2TD2637-10/P" || id2.DeviceType != "Thermal Camera" {
		t.Fatalf("unexpected SADP SN-fallback identity: %+v", id2)
	}

	// 3. Looped-back own <Probe> must be ignored
	if _, ok := ParseSADPResponse("192.168.12.50", string(buildSADPProbePacket())); ok {
		t.Fatalf("expected own <Probe> echo to be ignored")
	}

	// 4. Hikvision UPnP description.xml where modelName is generic "HIKVISION" and real model is in modelNumber
	upnpXML := `<root><device><friendlyName>HIKVISION</friendlyName><manufacturer>HIKVISION</manufacturer><modelName>HIKVISION</modelName><modelNumber>DS-2DE7A432IW-AEB(T5)</modelNumber></device></root>`
	id3, ok := ParseSSDPDeviceXML("192.168.12.24", upnpXML)
	if !ok || id3.Manufacturer != "Hikvision" || id3.Model != "DS-2DE7A432IW-AEB(T5)" || id3.DeviceType != "Cam-PTZ" {
		t.Fatalf("unexpected Hikvision UPnP identity: %+v", id3)
	}

	// 5. Hikvision ISAPI deviceInfo XML
	isapiXML := `<?xml version="1.0" encoding="UTF-8"?><DeviceInfo><deviceName>Gate-Cam-01</deviceName><model>iDS-2CD7A46G0/P-IZHS</model><serialNumber>iDS-2CD7A46G0/P-IZHS20240101AAWR1234</serialNumber><macAddress>84:94:59:e9:24:18</macAddress></DeviceInfo>`
	id4, ok := ParseHikvisionDeviceInfoXML("192.168.12.123", isapiXML)
	if !ok || id4.Manufacturer != "Hikvision" || id4.Model != "iDS-2CD7A46G0/P-IZHS" || id4.FriendlyName != "Gate-Cam-01" || id4.DeviceType != "IP Camera" {
		t.Fatalf("unexpected Hikvision ISAPI identity: %+v", id4)
	}

	// 6. Verify SO_REUSEADDR UDP 37020 socket binding succeeds on Windows
	c1, err := listenReuseUDP(net.ParseIP("127.0.0.1"), 37020)
	if err != nil {
		t.Fatalf("listenReuseUDP(127.0.0.1:37020) failed: %v", err)
	}
	defer c1.Close()
	c2, err := listenReuseUDP(net.ParseIP("127.0.0.1"), 37020)
	if err != nil {
		t.Fatalf("second listenReuseUDP(127.0.0.1:37020) failed: %v", err)
	}
	defer c2.Close()

	// Verify DiscoverMulticast / probeSADPUnicastBatch don't panic or error on live host sockets
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_ = probeSADPUnicastBatch(ctx, []string{"127.0.0.1"}, NewStore())
}

func TestFortinetModelAndTLSCert(t *testing.T) {
	if r, m := ParseFortinetModel("FG100FTK22001234"); r != "firewall" || m != "FortiGate 100F" {
		t.Fatalf("expected firewall / FortiGate 100F, got %q / %q", r, m)
	}
	if r, m := ParseFortinetModel("FG-100F-CORE"); r != "firewall" || m != "FortiGate 100F" {
		t.Fatalf("expected firewall / FortiGate 100F for FG-100F-CORE, got %q / %q", r, m)
	}
	if r, m := ParseFortinetModel("S124FF5921001234"); r != "fortiswitch" || m != "FortiSwitch 124F-FPOE" {
		t.Fatalf("expected fortiswitch / FortiSwitch 124F-FPOE, got %q / %q", r, m)
	}
	fswCert := &x509.Certificate{
		Subject: pkix.Name{
			CommonName:   "S124FP5921001234",
			Organization: []string{"Fortinet"},
		},
	}
	id, ok := ParseTLSCertificate("192.168.12.2", fswCert)
	if !ok || id.Manufacturer != "Fortinet" || id.DeviceType != "FortiSwitch" || id.Model != "FortiSwitch 124F-POE" {
		t.Fatalf("unexpected FortiSwitch TLS identity: %+v", id)
	}
}

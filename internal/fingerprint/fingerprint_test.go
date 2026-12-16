package fingerprint

import "testing"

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
}

package oui

import (
	"regexp"
	"strings"
)

var macStripRe = regexp.MustCompile(`[^0-9a-fA-F]`)

// NormalizeMAC converts any MAC format (aa-bb-cc-dd-ee-ff, aabb.ccdd.eeff, AA:BB:CC:DD:EE:FF)
// into uppercase colon-separated AA:BB:CC:DD:EE:FF. Returns "" if invalid.
func NormalizeMAC(raw string) string {
	hex := macStripRe.ReplaceAllString(raw, "")
	if len(hex) != 12 {
		return ""
	}
	hex = strings.ToUpper(hex)
	return hex[0:2] + ":" + hex[2:4] + ":" + hex[4:6] + ":" + hex[6:8] + ":" + hex[8:10] + ":" + hex[10:12]
}

// VendorInfo returns a human-readable vendor name and a device category hint.
type VendorInfo struct {
	Vendor string
	Hint   string
}

// Lookup returns the manufacturer and likely device type for a normalized or raw MAC address.
func Lookup(mac string) VendorInfo {
	norm := NormalizeMAC(mac)
	if len(norm) < 8 {
		return VendorInfo{Vendor: "Unknown", Hint: ""}
	}
	// Check 36-bit IEEE MA-S prefixes first (e.g. "8C:1F:64:66:3" = CRISP Radar)
	if len(norm) >= 13 {
		if info, ok := maSDB[norm[0:13]]; ok {
			return info
		}
	}
	// Check 32-bit vendor sub-blocks (e.g. "7C:83:34:E0" = Balter IP Cameras)
	if len(norm) >= 11 {
		if info, ok := subBlockDB[norm[0:11]]; ok {
			return info
		}
	}
	prefix := norm[0:8]
	if info, ok := db[prefix]; ok {
		return info
	}
	// Check locally administered bit (2nd hex digit in {2,6,A,E})
	second := norm[1]
	if second == '2' || second == '6' || second == 'A' || second == 'E' {
		return VendorInfo{Vendor: "Private / Randomized MAC", Hint: "Mobile / Virtual"}
	}
	return VendorInfo{Vendor: "Unknown", Hint: ""}
}

// 36-bit IEEE MA-S sub-allocated blocks (checked before 24-bit OUI).
var maSDB = map[string]VendorInfo{
	"8C:1F:64:66:3": {"CRISP", "Radar"},
	"7C:83:34:E0:1": {"Balter", "IP Camera"},
}

// 32-bit vendor sub-blocks (checked before 24-bit OUI).
var subBlockDB = map[string]VendorInfo{
	"7C:83:34:E0": {"Balter", "IP Camera"},
}

// Curated offline OUI table covering common enterprise, security camera, VoIP, AP, switch, PC & IoT vendors.
var db = map[string]VendorInfo{
	// Advice / OEM switch chipsets & partners (Advice/Wonders, Planet, Edgecore, Realtek, Vitesse, Microsemi)
	"54:A4:93": {"Advice Electronics", "Switch"},
	"00:30:4F": {"Planet Technology", "Switch"},
	"A8:F7:E0": {"Planet Technology", "Switch"},
	"00:12:CF": {"Edgecore / Accton", "Switch"},
	"00:10:B5": {"Accton Technology", "Switch"},
	"70:72:CF": {"Edgecore Networks", "Switch"},
	"CC:37:AB": {"Edgecore Networks", "Switch"},
	"00:E0:4C": {"Realtek Semiconductor", "Workstation"},
	"52:54:00": {"QEMU / KVM Virtual", "VM"},
	"00:01:C1": {"Vitesse Semiconductor", "Switch"},
	"7C:A8:EC": {"HPE / Aruba", "Switch"},
	"20:E5:2A": {"Netgear", "Switch"},

	// Industrial I/O, Controllers & Audio
	"74:FE:48": {"Advantech (ADAM)", "I/O Module"},
	"00:D0:C9": {"Advantech (ADAM)", "I/O Module"},
	"00:0B:AB": {"Advantech", "Industrial PC / I/O"},
	"C4:00:AD": {"Advantech", "Industrial PC / I/O"},
	"00:90:E8": {"Moxa", "Industrial I/O"},
	"00:08:DC": {"WIZnet", "Embedded Controller"},
	"00:0A:35": {"AMD / Xilinx", "Embedded / FPGA"},
	"00:08:E1": {"Barix", "Audio Streamer"},

	// Security Cameras / NVR / Access Control
	"04:EE:CD": {"Hikvision", "IP Camera"},
	"84:94:59": {"Hikvision", "IP Camera"},
	"08:CC:81": {"Hikvision", "IP Camera"},
	"0C:75:D2": {"Hikvision", "IP Camera"},
	"98:F1:12": {"Hikvision", "IP Camera"},
	"74:3F:C2": {"Hikvision", "IP Camera"},
	"54:8C:81": {"Hikvision", "IP Camera"},
	"24:32:AE": {"Hikvision", "IP Camera"},
	"BC:5E:33": {"Hikvision", "IP Camera"},
	"C0:6D:ED": {"Hikvision", "IP Camera"},
	"E8:27:25": {"Axis Communications", "IP Camera"},
	"28:57:BE": {"Hikvision", "IP Camera"},
	"44:19:B6": {"Hikvision", "IP Camera"},
	"4C:BD:8F": {"Hikvision", "IP Camera"},
	"54:C4:15": {"Hikvision", "IP Camera"},
	"80:7C:62": {"Hikvision", "IP Camera"},
	"A4:14:37": {"Hikvision", "IP Camera"},
	"B4:A3:82": {"Hikvision", "IP Camera"},
	"BC:AD:28": {"Hikvision", "IP Camera"},
	"C0:56:E3": {"Hikvision", "IP Camera"},
	"C4:2F:90": {"Hikvision", "IP Camera"},
	"E0:50:8B": {"Dahua Technology", "IP Camera"},
	"3C:EF:8C": {"Dahua Technology", "IP Camera"},
	"4C:11:BF": {"Dahua Technology", "IP Camera"},
	"90:02:A9": {"Dahua Technology", "IP Camera"},
	"A0:BD:1D": {"Dahua Technology", "IP Camera"},
	"B4:4C:3B": {"Dahua Technology", "IP Camera"},
	"E4:24:6C": {"Dahua Technology", "IP Camera"},
	"00:40:8C": {"Axis Communications", "IP Camera"},
	"AC:CC:8E": {"Axis Communications", "IP Camera"},
	"B8:A4:4F": {"Axis Communications", "IP Camera"},
	"00:0F:7C": {"ACTi Corporation", "IP Camera"},
	"00:02:D1": {"Vivotek", "IP Camera"},
	"00:13:E2": {"GeoVision", "IP Camera"},
	"00:1C:27": {"Provision-ISR / Sunell", "IP Camera"},
	"BC:74:D7": {"Raythink", "Thermal / IP Camera"},
	"20:0D:B0": {"Shenzhen TVT / Provision-ISR", "IP Camera"},
	"00:18:AE": {"TVT Digital", "IP Camera"},
	"6C:F1:7E": {"Hanwha / Wisenet", "IP Camera"},
	"00:09:18": {"Hanwha Techwin", "IP Camera"},
	"00:16:6C": {"Samsung Techwin", "IP Camera"},
	"00:07:5F": {"Bosch Security", "IP Camera"},
	"00:04:63": {"Bosch Security", "IP Camera"},
	"48:EA:63": {"Uniview (UNV)", "IP Camera"},
	"6C:F7:84": {"Uniview (UNV)", "IP Camera"},
	"00:1A:07": {"Arecont Vision", "IP Camera"},
	"00:0E:53": {"AVTECH", "IP Camera"},
	"EC:71:DB": {"Reolink", "IP Camera"},

	// Wi-Fi Access Points & Networking
	"00:15:6D": {"Ubiquiti Networks", "Access Point"},
	"04:18:D6": {"Ubiquiti Networks", "Access Point"},
	"18:E8:29": {"Ubiquiti Networks", "Access Point"},
	"24:5A:4C": {"Ubiquiti Networks", "Access Point"},
	"24:A4:3C": {"Ubiquiti Networks", "Access Point"},
	"44:D9:E7": {"Ubiquiti Networks", "Access Point"},
	"68:72:51": {"Ubiquiti Networks", "Access Point"},
	"70:A7:41": {"Ubiquiti Networks", "Access Point"},
	"74:83:C2": {"Ubiquiti Networks", "Access Point"},
	"78:8A:20": {"Ubiquiti Networks", "Access Point"},
	"80:2A:A8": {"Ubiquiti Networks", "Access Point"},
	"B4:FB:E4": {"Ubiquiti Networks", "Access Point"},
	"DC:9F:DB": {"Ubiquiti Networks", "Access Point"},
	"E0:63:DA": {"Ubiquiti Networks", "Access Point"},
	"F0:9F:C2": {"Ubiquiti Networks", "Access Point"},
	"FC:EC:DA": {"Ubiquiti Networks", "Access Point"},
	"00:0B:86": {"Aruba / HPE", "Access Point"},
	"00:1A:1E": {"Aruba / HPE", "Access Point"},
	"20:4C:03": {"Aruba / HPE", "Access Point"},
	"24:DE:C6": {"Aruba / HPE", "Access Point"},
	"6C:F3:7F": {"Aruba / HPE", "Access Point"},
	"9C:1C:12": {"Aruba / HPE", "Access Point"},
	"D8:C7:C8": {"Aruba / HPE", "Access Point"},
	"00:0C:42": {"MikroTik", "Router / Switch"},
	"18:FD:74": {"MikroTik", "Router / Switch"},
	"2C:C8:1B": {"MikroTik", "Router / Switch"},
	"48:8F:5A": {"MikroTik", "Router / Switch"},
	"4C:5E:0C": {"MikroTik", "Router / Switch"},
	"64:D1:54": {"MikroTik", "Router / Switch"},
	"6C:3B:6B": {"MikroTik", "Router / Switch"},
	"74:4D:28": {"MikroTik", "Router / Switch"},
	"B8:69:F4": {"MikroTik", "Router / Switch"},
	"CC:2D:E0": {"MikroTik", "Router / Switch"},
	"D4:CA:6D": {"MikroTik", "Router / Switch"},
	"DC:2C:6E": {"MikroTik", "Router / Switch"},
	"E4:8D:8C": {"MikroTik", "Router / Switch"},
	"00:09:0F": {"Fortinet", "Firewall"},
	"08:5B:0E": {"Fortinet", "Firewall"},
	"70:4C:A5": {"Fortinet", "Firewall"},
	"80:80:2C": {"Fortinet", "Firewall"},
	"90:6C:AC": {"Fortinet", "Firewall"},
	"AC:71:2E": {"Fortinet", "Firewall"},
	"D4:76:A0": {"Fortinet", "Firewall"},
	"E8:1C:BA": {"Fortinet", "Firewall"},
	"00:1C:7F": {"Check Point", "Firewall"},
	"00:0C:29": {"VMware", "Server / VM"},
	"00:50:56": {"VMware", "Server / VM"},
	"00:15:5D": {"Microsoft Hyper-V", "Server / VM"},
	"00:1B:21": {"Intel Corporate", "Server / NIC"},
	"00:1E:67": {"Intel Corporate", "Server / NIC"},
	"3C:FD:FE": {"Intel Corporate", "Server / NIC"},
	"A0:36:9F": {"Intel Corporate", "Server / NIC"},
	"B4:96:91": {"Intel Corporate", "Workstation"},
	"F4:4D:30": {"Intel Corporate", "Workstation"},
	"00:1A:A0": {"Dell Inc.", "Workstation"},
	"18:03:73": {"Dell Inc.", "Workstation"},
	"24:6E:96": {"Dell Inc.", "Server"},
	"34:17:EB": {"Dell Inc.", "Workstation"},
	"54:BF:64": {"Dell Inc.", "Workstation"},
	"74:86:7A": {"Dell Inc.", "Workstation"},
	"B0:83:FE": {"Dell Inc.", "Workstation"},
	"D4:BE:D9": {"Dell Inc.", "Workstation"},
	"F0:1F:AF": {"Dell Inc.", "Workstation"},
	"F8:B1:56": {"Dell Inc.", "Workstation"},
	"00:17:A4": {"HP / HPE", "Server / Switch"},
	"00:21:5A": {"HP / HPE", "Server / Switch"},
	"10:60:4B": {"HP Inc.", "Workstation"},
	"2C:44:FD": {"HP Inc.", "Printer"},
	"3C:D9:2B": {"HP / HPE", "Switch / Server"},
	"58:20:B1": {"HP Inc.", "Printer"},
	"70:5A:0F": {"HP Inc.", "Workstation"},
	"94:57:A5": {"HP / HPE", "Server"},
	"98:E7:F4": {"HP Inc.", "Workstation"},
	"A0:D3:C1": {"HP Inc.", "Workstation"},
	"EC:B1:D7": {"HP Inc.", "Printer"},
	"00:00:0C": {"Cisco Systems", "Network"},
	"00:1B:D5": {"Cisco Systems", "Network"},
	"00:26:0B": {"Cisco Systems", "Network"},
	"38:ED:18": {"Cisco Systems", "Network"},
	"68:CA:E4": {"Cisco Systems", "Network"},
	"70:DF:2F": {"Cisco Systems", "Network"},
	"C8:9C:1D": {"Cisco Systems", "Network"},
	"00:1F:CA": {"Cisco Meraki", "Network"},
	"0C:8D:DB": {"Cisco Meraki", "Network"},
	"E0:55:3D": {"Cisco Meraki", "Network"},
	"00:0F:B5": {"Netgear", "Network"},
	"28:C6:8E": {"Netgear", "Network"},
	"A0:40:A0": {"Netgear", "Network"},
	"14:CC:20": {"TP-Link", "Network"},
	"50:C7:BF": {"TP-Link", "Network"},
	"60:E3:27": {"TP-Link", "Network"},
	"98:DA:C4": {"TP-Link", "Network"},
	"B0:BE:76": {"TP-Link", "Network"},
	"C0:25:E9": {"TP-Link", "Network"},
	"D8:07:B6": {"TP-Link", "Network"},
	"E8:DE:27": {"TP-Link", "Network"},
	"00:18:E7": {"D-Link", "Network"},
	"1C:7E:E5": {"D-Link", "Network"},
	"C8:BE:19": {"D-Link", "Network"},
	"00:17:C5": {"SonicWall", "Firewall"},
	"C0:EA:E4": {"SonicWall", "Firewall"},
	"00:26:B9": {"Dell Inc.", "Workstation"},
	"74:AC:B9": {"Ubiquiti Networks", "Access Point"},
	"E4:38:83": {"Ubiquiti Networks", "Access Point"},
	"00:27:22": {"Ubiquiti Networks", "Wireless Link"},
	"6C:63:F8": {"Ubiquiti Networks", "Wireless Link"},
	"D0:21:F9": {"Ubiquiti Networks", "Wireless Link"},
	"00:04:56": {"Cambium Networks", "Wireless Link"},
	"58:C1:7A": {"Cambium Networks", "Wireless Link"},
	"00:24:A4": {"Siklu", "Wireless Link"},
	"C4:B2:5B": {"Ruijie Networks", "Switch / Router"},
	"D0:EA:11": {"MikroTik", "Router"},
	"08:55:31": {"MikroTik", "Router"},
	"48:A9:8A": {"MikroTik", "Router"},
	"78:9A:18": {"MikroTik", "Router"},
	"C4:AD:34": {"MikroTik", "Router"},
	"00:1E:42": {"Teltonika", "Cellular Router"},
	"0C:C4:7A": {"Supermicro", "Server"},

	// VoIP Phones & Intercoms
	"00:15:65": {"Yealink", "VoIP Phone"},
	"80:5E:C0": {"Yealink", "VoIP Phone"},
	"80:5E:0C": {"Yealink", "VoIP Phone"},
	"24:9A:D8": {"Yealink", "VoIP Phone"},
	"00:0B:82": {"Grandstream", "VoIP Phone"},
	"C0:74:AD": {"Grandstream", "VoIP Phone"},
	"EC:74:D7": {"Grandstream", "VoIP Phone"},
	"00:04:F2": {"Polycom / Poly", "VoIP Phone"},
	"64:16:7F": {"Polycom / Poly", "VoIP Phone"},
	"00:04:13": {"Snom Technology", "VoIP Phone"},
	"00:08:5D": {"Mitel / Aastra", "VoIP Phone"},
	"00:1F:9F": {"Audiocodes", "VoIP Gateway"},
	"00:90:8F": {"AudioCodes", "VoIP Phone"},
	"00:A8:59": {"Fanvil", "VoIP Phone"},
	"0C:38:3E": {"Fanvil", "VoIP Phone"},
	"00:1B:63": {"Apple Inc.", "Mac / iOS"},
	"3C:07:54": {"Apple Inc.", "Mac / iOS"},
	"A4:83:E7": {"Apple Inc.", "Mac / iOS"},
	"AC:DE:48": {"Apple Inc.", "Mac / iOS"},
	"DC:A9:04": {"Apple Inc.", "Mac / iOS"},
	"F0:18:98": {"Apple Inc.", "Mac / iOS"},

	// Workstations / Laptops / Printers / NAS / IoT
	"10:FF:E0": {"Gigabyte", "Client PC / Server"},
	"30:56:0F": {"Gigabyte", "Client PC / Server"},
	"D8:5E:D3": {"Gigabyte", "Client PC / Server"},
	"28:D2:44": {"Lenovo", "Workstation"},
	"54:EE:75": {"Lenovo", "Workstation"},
	"68:F7:28": {"Lenovo", "Workstation"},
	"98:FA:9B": {"Lenovo", "Workstation"},
	"C8:5B:76": {"Lenovo", "Workstation"},
	"E8:6A:64": {"Lenovo", "Workstation"},
	"04:D4:C4": {"ASUSTek", "Workstation"},
	"1C:87:2C": {"ASUSTek", "Workstation"},
	"2C:FD:A1": {"ASUSTek", "Workstation"},
	"70:8B:CD": {"ASUSTek", "Workstation"},
	"B0:6E:BF": {"ASUSTek", "Workstation"},
	"00:11:32": {"Synology", "NAS"},
	"90:09:D0": {"Synology", "NAS"},
	"00:08:9B": {"QNAP Systems", "NAS"},
	"24:5E:BE": {"QNAP Systems", "NAS"},
	"00:80:77": {"Brother Industries", "Printer"},
	"30:05:5C": {"Brother Industries", "Printer"},
	"00:00:48": {"Seiko Epson", "Printer"},
	"00:26:AB": {"Seiko Epson", "Printer"},
	"00:00:85": {"Canon Inc.", "Printer"},
	"18:0C:AC": {"Canon Inc.", "Printer"},
	"00:00:74": {"Ricoh Company", "Printer"},
	"00:26:73": {"Ricoh Company", "Printer"},
	"00:00:AA": {"Xerox Corporation", "Printer"},
	"9C:93:4E": {"Xerox Corporation", "Printer"},
	"B8:27:EB": {"Raspberry Pi", "IoT / Embedded"},
	"DC:A6:32": {"Raspberry Pi", "IoT / Embedded"},
	"E4:5F:01": {"Raspberry Pi", "IoT / Embedded"},
	"2C:CF:67": {"Raspberry Pi", "IoT / Embedded"},
	"00:C0:B7": {"APC / Schneider UPS", "UPS"},
	"00:0C:15": {"Advice / CyberPower UPS", "UPS"},
	"00:17:61": {"ZKTeco", "Access Control"},
	"00:1B:A9": {"Brother Industries", "Printer"},
	"00:25:90": {"Super Micro Computer", "Server"},
	"AC:1F:6B": {"Super Micro Computer", "Server"},
}

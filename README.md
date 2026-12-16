# PortMap Studio

A standalone, zero-install portable Windows desktop application for mapping managed Ethernet & PoE switches (SNMP, SSH, Telnet): discovers switches automatically, harvests MAC/port/PoE/LLDP tables, matches MACs to IPs & exact device models, draws an interactive network topology map, saves site snapshots offline, and exports clean switch-sectioned Excel (`.xlsx`) workbooks.

## Distribution (Send to Anyone)

Just send the single file:

- **`PortMap.exe`** (~13.6 MB)

No Python, Node, .NET, or installer is needed — double-click `PortMap.exe` and a native desktop window opens immediately. (WebView2 cache is stored cleanly in `%LOCALAPPDATA%\PortMapStudio`; if WebView2 isn't installed on an older machine, it automatically falls back to the default browser, or run `PortMap.exe --browser`.)

## Key Features

- **Multi-Protocol Auto-Connect (`Auto`, `SNMP`, `SSH`, `Telnet`)** with one-click **Auto-Discover** across local subnets.
- **Hybrid MAC-to-IP Matching**: Parallel Win32 `SendARP`, Windows local ARP cache, ONVIF/SADP IP-MAC harvesting, optional Core Router ARP, and Reverse DNS.
- **Automatic Device Model Fingerprinting**: Zero-password detection of cameras (Hikvision, Balter, Axis, Dahua, Uniview), CRISP/Magos radars, Advantech ADAM modules, Fanvil intercoms, and upstream switches via ONVIF WS-Discovery, SADP, HTTP banners, LLDP, and SNMP.
- **Live PoE Monitoring**: Per-port live wattage (`W`), current (`mA`), active amber faceplate LEDs, and visual switch PoE budget meter.
- **Interactive 1U Rack Faceplate & Sectioned Port Table**: Click any RJ45/SFP jack to inspect connected devices, search instantly, and export switch-sectioned port-ordered Excel (`.xlsx`) sheets.
- **Interactive Network Topology Map (`03 Topology`)**: Dynamic overlap-free tower layout, drag/zoom/pan, search spotlighting, Node Inspector, and native SVG / high-DPI PNG export.
- **Available / Empty IP Addresses (`04 Free IPs`)**: Paced ARP + ICMP Echo subnet verification, visual `.1`–`.254` subnet map, free contiguous range filters, 1-click copy, live subnet re-verify, and dedicated `Available IPs` Excel tab.
- **Saved Network Snapshots**: Save completed site scans to the built-in library or portable `.pmap.json` files to reopen and export anytime offline without re-scanning.

## Rebuilding from Source

```powershell
.\build.ps1
```

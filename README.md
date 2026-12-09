# Advice PortMap

A standalone, zero-install portable Windows application for mapping **Advice managed switches** (`ADV-SWM` / `ADV-SWP` and standard L2/L3 Ethernet switches): connects to switches, harvests port & MAC address tables, matches MACs to IP addresses & hostnames, visualizes each switch front panel interactively, and exports a richly formatted multi-sheet Excel (`.xlsx`) workbook.

## Distribution (Send to Anyone)

Just send the single file:

- **`AdvicePortMap.exe`** (~13.6 MB)

No Python, Node, .NET, or installer is needed — recipients double-click `AdvicePortMap.exe` and a native desktop window opens immediately. (WebView2 cache is stored cleanly in `%LOCALAPPDATA%\AdvicePortMap` so the `.exe` folder stays clean; if a machine lacks WebView2, it automatically falls back to the default web browser, or you can run `AdvicePortMap.exe --browser`.)

## Features

- **Multi-Protocol Auto-Connect (`Auto`, `SNMP`, `SSH`, `Telnet`)**
  - **SNMP v1 / v2c / v3**: Walks `IF-MIB`, `Q-BRIDGE-MIB` (multi-VLAN MAC table), `BRIDGE-MIB`, `LLDP-MIB`, `POWER-ETHERNET-MIB` (PoE), and `IP-MIB` (ARP).
  - **SSHv2 & Telnet CLI**: Includes legacy switch cipher/KEX support (`diffie-hellman-group14-sha1`, `group1-sha1`, `aes128-cbc`, `keyboard-interactive`), automatic `enable` escalation, pagination handling (`--More--`), and multi-dialect parsing for Advice / Planet / Edgecore / Realtek / Vitesse / Cisco-style CLIs.
- **Hybrid IP-to-MAC Matching**
  - Reads Windows local ARP cache.
  - Runs fast parallel Win32 `SendARP` L2 sweeps across selected local subnets (discovers hosts even if ICMP ping is firewalled).
  - Optional **Core Router / Gateway / L3 Switch ARP** harvesting (via SNMP, SSH, or Telnet) for cross-VLAN IP resolution.
  - Merges switch-local ARP tables, LLDP management IPs, reverse DNS hostnames, and offline OUI vendor/device-type detection (cameras, VoIP phones, APs, switches, workstations, NAS, printers, UPS).
- **Interactive 1U Rack Faceplate Visualizer**
  - Inspect RJ45 and SFP ports visually with live Access / PoE / Uplink / Empty LEDs.
  - Click any port to filter and inspect connected devices, PoE wattage, speed, VLAN, and LLDP neighbor.
  - Automatic Uplink/Trunk detection with 1-click collapse/expand.
- **Styled Multi-Sheet Excel Export (`.xlsx`)**
  - **Overview**: Executive KPIs & switch health table.
  - **All Connections**: Filterable master port-by-port table across all switches.
  - **Per-Switch Tabs**: Dedicated patch-panel sheet per switch ordered Port 1..N (including empty ports).
  - **Unmatched & Notes**: Any unmatched MACs with remediation guidance and switch warnings.
- **Built-In 3-Switch Demo Mode**: Click **Demo** in the top bar to preview the UI, faceplate visualizer, and export a real `.xlsx` file before scanning live switches.

## Rebuilding from Source

```powershell
.\build.ps1
```

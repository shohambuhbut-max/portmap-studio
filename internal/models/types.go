package models

import "time"

// ProtocolType defines how to connect to a switch or router.
type ProtocolType string

const (
	ProtoAuto   ProtocolType = "auto"
	ProtoSNMP   ProtocolType = "snmp"
	ProtoSSH    ProtocolType = "ssh"
	ProtoTelnet ProtocolType = "telnet"
)

// SNMPVersion defines SNMP protocol version.
type SNMPVersion string

const (
	SNMPv1  SNMPVersion = "1"
	SNMPv2c SNMPVersion = "2c"
	SNMPv3  SNMPVersion = "3"
)

// SwitchTarget is a user-configured Advice (or generic managed) switch to query.
type SwitchTarget struct {
	ID            string       `json:"id"`
	Name          string       `json:"name"`
	Host          string       `json:"host"`
	Protocol      ProtocolType `json:"protocol"`
	SSHPort       int          `json:"sshPort,omitempty"`
	TelnetPort    int          `json:"telnetPort,omitempty"`
	SNMPPort      int          `json:"snmpPort,omitempty"`
	Username      string       `json:"username,omitempty"`
	Password      string       `json:"password,omitempty"`
	EnablePass    string       `json:"enablePassword,omitempty"`
	SNMPVersion        SNMPVersion  `json:"snmpVersion,omitempty"`
	SNMPCommunity      string       `json:"snmpCommunity,omitempty"`
	SNMPWriteCommunity string       `json:"snmpWriteCommunity,omitempty"`
	SNMPv3User         string       `json:"snmpv3User,omitempty"`
	SNMPv3Auth    string       `json:"snmpv3Auth,omitempty"`     // MD5, SHA, SHA256
	SNMPv3AuthKey string       `json:"snmpv3AuthKey,omitempty"`
	SNMPv3Priv    string       `json:"snmpv3Priv,omitempty"`     // DES, AES, AES256
	SNMPv3PrivKey string       `json:"snmpv3PrivKey,omitempty"`
}

// RouterARPConfig is an optional core router / gateway / L3 switch used to harvest ARP entries across VLANs.
type RouterARPConfig struct {
	Enabled       bool         `json:"enabled"`
	Host          string       `json:"host"`
	Protocol      ProtocolType `json:"protocol"`
	SSHPort       int          `json:"sshPort,omitempty"`
	TelnetPort    int          `json:"telnetPort,omitempty"`
	SNMPPort      int          `json:"snmpPort,omitempty"`
	Username      string       `json:"username,omitempty"`
	Password      string       `json:"password,omitempty"`
	EnablePass    string       `json:"enablePassword,omitempty"`
	SNMPVersion        SNMPVersion  `json:"snmpVersion,omitempty"`
	SNMPCommunity      string       `json:"snmpCommunity,omitempty"`
	SNMPWriteCommunity string       `json:"snmpWriteCommunity,omitempty"`
	SNMPv3User         string       `json:"snmpv3User,omitempty"`
	SNMPv3Auth    string       `json:"snmpv3Auth,omitempty"`
	SNMPv3AuthKey string       `json:"snmpv3AuthKey,omitempty"`
	SNMPv3Priv    string       `json:"snmpv3Priv,omitempty"`
	SNMPv3PrivKey string       `json:"snmpv3PrivKey,omitempty"`
}

// ScanOptions controls hybrid IP resolution and switch polling behavior.
type ScanOptions struct {
	Subnets           []string        `json:"subnets"`           // CIDR subnets to actively ARP-sweep (e.g. 192.168.1.0/24)
	UseLocalARP        bool            `json:"useLocalArp"`        // Read local Windows ARP table
	ActiveARPSweep     bool            `json:"activeArpSweep"`     // Run parallel SendARP on selected subnets
	ResolveDNS         bool            `json:"resolveDns"`         // Reverse DNS lookup for matched IPs
	FingerprintDevices bool            `json:"fingerprintDevices"` // Auto-detect exact device models via ONVIF/SADP/HTTP
	UplinkThreshold    int             `json:"uplinkThreshold"`    // Ports with >= N MACs flagged as uplink (default 4)
	TimeoutSeconds    int             `json:"timeoutSeconds"`    // Per-switch connection timeout (default 10)
	RouterARP         RouterARPConfig `json:"routerArp"`         // Optional router/L3 ARP source
}

// ScanRequest is sent from the UI to start a scan job.
type ScanRequest struct {
	Switches []SwitchTarget `json:"switches"`
	Options  ScanOptions    `json:"options"`
}

// ARPEntry represents a known IP <-> MAC mapping from any source.
type ARPEntry struct {
	IP       string `json:"ip"`
	MAC      string `json:"mac"`      // Normalized AA:BB:CC:DD:EE:FF
	Hostname string `json:"hostname"`
	Source   string `json:"source"`   // local-arp, sendarp, switch-arp, router-snmp, router-cli, lldp
	VLAN     string `json:"vlan,omitempty"`
}

// LLDPNeighbor represents a neighbor discovered via LLDP/CDP on a switch port.
type LLDPNeighbor struct {
	PortName     string `json:"portName"`
	PortIndex    int    `json:"portIndex"`
	SystemName   string `json:"systemName"`
	SystemDesc   string `json:"systemDesc"`
	RemotePort   string `json:"remotePort"`
	ChassisID    string `json:"chassisId"`
	ManagementIP string `json:"managementIp"`
}

// ConnectedDevice represents a single MAC (and matched IP/host) learned on a switch port.
type ConnectedDevice struct {
	MAC            string   `json:"mac"`
	Vendor         string   `json:"vendor"`
	Model          string   `json:"model,omitempty"`
	IPs            []string `json:"ips"`
	PrimaryIP      string   `json:"primaryIp"`
	Hostname       string   `json:"hostname"`
	VLAN           string   `json:"vlan"`
	LearnType      string   `json:"learnType"`             // Dynamic, Static, Self
	MatchSrc       string   `json:"matchSource"`           // Where the IP match came from
	DeviceHint     string   `json:"deviceHint"`            // Cam-PTZ, IP Camera, ADAM Relay Module, etc.
	FingerprintSrc string   `json:"fingerprintSource,omitempty"` // onvif, sadp, http, lldp, snmp
}

// PortInfo represents one physical port on a switch and everything connected to it.
type PortInfo struct {
	PortNumber  int               `json:"portNumber"`   // Numeric sort key (1..52)
	IfIndex     int               `json:"ifIndex"`      // SNMP ifIndex if known
	Name        string            `json:"name"`         // e.g. "Gi1/0/1", "Port 1", "Ethernet1/1", "SFP 25"
	ShortLabel  string            `json:"shortLabel"`   // e.g. "1", "25F"
	Description string            `json:"description"`  // Configured port alias/description
	AdminStatus string            `json:"adminStatus"`  // Up, Down
	OperStatus  string            `json:"operStatus"`   // Up, Down
	SpeedMbps   int               `json:"speedMbps"`    // 10, 100, 1000, 2500, 10000
	SpeedLabel  string            `json:"speedLabel"`   // "1G", "100M", "10G", "Down"
	MediaType   string            `json:"mediaType"`    // "RJ45", "SFP", "Combo"
	VLAN        string            `json:"vlan"`         // Native / access VLAN
	PoEEnabled   bool              `json:"poeEnabled"`
	PoEActive    bool              `json:"poeActive"`
	PoEWatts     float64           `json:"poeWatts"`
	PoECurrentMa int               `json:"poeCurrentMa,omitempty"`
	PoEStatus    string            `json:"poeStatus,omitempty"`
	IsUplink     bool              `json:"isUplink"`
	UplinkNote  string            `json:"uplinkNote,omitempty"`
	LLDP        *LLDPNeighbor     `json:"lldp,omitempty"`
	Devices     []ConnectedDevice `json:"devices"`
}

// SwitchResult holds the complete collected inventory for a single switch (or managed Fortinet firewall/switch).
type SwitchResult struct {
	ID             string     `json:"id"`
	Name           string     `json:"name"`
	Host           string     `json:"host"`
	DeviceRole     string     `json:"deviceRole,omitempty"` // "firewall", "fortiswitch", "switch"
	IsFortinet     bool       `json:"isFortinet,omitempty"`
	ProtocolUsed   string     `json:"protocolUsed"`
	Success        bool       `json:"success"`
	Error          string     `json:"error,omitempty"`
	Warnings       []string   `json:"warnings,omitempty"`
	SysName        string     `json:"sysName"`
	SysDescr       string     `json:"sysDescr"`
	Manufacturer   string     `json:"manufacturer,omitempty"`
	Model          string     `json:"model"`
	Firmware       string     `json:"firmware"`
	Username       string     `json:"username,omitempty"`
	Uptime         string     `json:"uptime"`
	BaseMAC        string     `json:"baseMac"`
	Location       string     `json:"location"`
	TotalPorts     int        `json:"totalPorts"`
	ActivePorts    int        `json:"activePorts"`
	PoEPorts       int        `json:"poePorts"`
	TotalPoEWatts  float64    `json:"totalPoeWatts"`
	PoEBudgetWatts float64    `json:"poeBudgetWatts,omitempty"`
	TotalMACs      int        `json:"totalMacs"`
	MatchedMACs    int        `json:"matchedMacs"`
	UnmatchedMACs  int        `json:"unmatchedMacs"`
	AccessMACs     int        `json:"accessMacs"`
	AccessMatched  int        `json:"accessMatched"`
	UplinkPorts    int        `json:"uplinkPorts"`
	SerialNumber   string     `json:"serialNumber,omitempty"`
	ScanDurationMs int64      `json:"scanDurationMs"`
	ScannedAt      time.Time  `json:"scannedAt"`
	Ports          []PortInfo `json:"ports"`
}

// ScanSummary aggregates stats across all scanned switches.
type ScanSummary struct {
	ScanID         string         `json:"scanId"`
	StartedAt      time.Time      `json:"startedAt"`
	CompletedAt    time.Time      `json:"completedAt"`
	DurationMs     int64          `json:"durationMs"`
	IsDemo         bool           `json:"isDemo"`
	TotalSwitches  int            `json:"totalSwitches"`
	SuccessCount   int            `json:"successCount"`
	FailedCount    int            `json:"failedCount"`
	TotalPorts     int            `json:"totalPorts"`
	ActivePorts    int            `json:"activePorts"`
	TotalDevices   int            `json:"totalDevices"`
	UniqueMACs     int            `json:"uniqueMacs"`
	MatchedDevices int            `json:"matchedDevices"`
	AccessDevices  int                  `json:"accessDevices"`
	AccessMatched  int                  `json:"accessMatched"`
	ARPCacheSize   int                  `json:"arpCacheSize"`
	FortiDevices   []FortiDevice        `json:"fortiDevices,omitempty"`
	Switches       []SwitchResult       `json:"switches"`
	Subnets        []SubnetAvailability `json:"subnets,omitempty"`
}

// FortiDevice represents a Fortinet core management device (FortiGate Firewall, FortiSwitch, etc.)
// discovered either via direct SNMP/SSH scan, FortiLink managed-switch table, or passive LLDP/OUI/TLS detection.
type FortiDevice struct {
	ID            string  `json:"id"`
	Name          string  `json:"name"`
	Role          string  `json:"role"`    // "Firewall (FortiGate)", "FortiSwitch", "FortiAP", "Fortinet Device"
	RoleKey       string  `json:"roleKey"` // "firewall", "fortiswitch", "fortiap", "other"
	Host          string  `json:"host"`
	MAC           string  `json:"mac,omitempty"`
	Manufacturer  string  `json:"manufacturer"`
	Model         string  `json:"model,omitempty"`
	Firmware      string  `json:"firmware,omitempty"`
	SerialNumber  string  `json:"serialNumber,omitempty"`
	Uptime        string  `json:"uptime,omitempty"`
	Location      string  `json:"location,omitempty"`
	Status        string  `json:"status,omitempty"`       // "Scanned", "Online (FortiLink)", "Detected (LLDP)", "Detected (Network)"
	SwitchID      string  `json:"switchId,omitempty"`     // Links to SwitchResult.ID when directly scanned
	ConnectedVia  string  `json:"connectedVia,omitempty"` // e.g. "SW-CORE-01 Port 1 (1G)" or "FortiLink via FG-100F"
	TotalPorts    int     `json:"totalPorts,omitempty"`
	ActivePorts   int     `json:"activePorts,omitempty"`
	TotalPoEWatts float64 `json:"totalPoeWatts,omitempty"`
	Notes         string  `json:"notes,omitempty"`
}

// UsedIPInfo describes an occupied IPv4 address within an analyzed subnet.
type UsedIPInfo struct {
	IP    string `json:"ip"`
	Label string `json:"label,omitempty"`
	MAC   string `json:"mac,omitempty"`
	Kind  string `json:"kind,omitempty"` // "switch", "device", "gateway", "local", "arp"
}

// IPRange represents a contiguous block of available IPv4 addresses.
type IPRange struct {
	Start string `json:"start"`
	End   string `json:"end"`
	Count int    `json:"count"`
}

// SubnetAvailability summarizes occupied and empty/available IPv4 addresses in a subnet.
type SubnetAvailability struct {
	CIDR           string       `json:"cidr"`
	Swept          bool         `json:"swept"` // True if actively L2 ARP-swept during scan
	TotalUsable    int          `json:"totalUsable"`
	UsedCount      int          `json:"usedCount"`
	AvailableCount int          `json:"availableCount"`
	AvailableIPs   []string     `json:"availableIps"`
	UsedIPs        []UsedIPInfo `json:"usedIps,omitempty"`
	FreeRanges     []IPRange    `json:"freeRanges,omitempty"`
}

// DiscoveredSwitch represents a switch or Fortinet management device found via Auto-Discover.
type DiscoveredSwitch struct {
	Host         string `json:"host"`
	Name         string `json:"name"`
	MAC          string `json:"mac"`
	Manufacturer string `json:"manufacturer,omitempty"`
	DeviceRole   string `json:"deviceRole,omitempty"` // "firewall", "fortiswitch", "switch"
	Model        string `json:"model"`
	Location     string `json:"location"`
	SysDescr     string `json:"sysDescr"`
	ProtocolHint string `json:"protocolHint"`
}

// ScanEvent is streamed via SSE to the UI during scanning.
type ScanEvent struct {
	Type      string       `json:"type"` // "log", "progress", "switch_done", "complete", "error"
	Timestamp string       `json:"timestamp"`
	Level     string       `json:"level,omitempty"` // "info", "ok", "warn", "err"
	Message   string       `json:"message,omitempty"`
	Percent   int          `json:"percent,omitempty"`
	Stage     string       `json:"stage,omitempty"`
	Summary   *ScanSummary `json:"summary,omitempty"`
}

// LocalSubnetInfo describes an active IPv4 subnet on the user's Windows PC.
type LocalSubnetInfo struct {
	InterfaceName string `json:"interfaceName"`
	LocalIP       string `json:"localIp"`
	CIDR          string `json:"cidr"`
	HostCount     int    `json:"hostCount"`
}

// CredPair holds an optional username/password pair for Excel auto-fill.
type CredPair struct {
	Username string `json:"username,omitempty"`
	Password string `json:"password,omitempty"`
}

// ExportCredentials lets users auto-fill Username and Password columns in Excel exports
// globally (Default) and/or per device category (Forti, Switch, Camera, ADAM, Radar, PC, Link).
type ExportCredentials struct {
	Default CredPair `json:"default,omitempty"`
	Forti   CredPair `json:"forti,omitempty"`
	Switch  CredPair `json:"switch,omitempty"`
	Camera  CredPair `json:"camera,omitempty"`
	ADAM    CredPair `json:"adam,omitempty"`
	Radar   CredPair `json:"radar,omitempty"`
	PC      CredPair `json:"pc,omitempty"`
	Link    CredPair `json:"link,omitempty"`
}

// ExportOptions customizes the exported Excel workbook.
type ExportOptions struct {
	IncludeEmptyPorts   bool              `json:"includeEmptyPorts"`
	IncludeUplinks      bool              `json:"includeUplinks"`      // Include uplink/trunk summary rows (default false for physical-only tables)
	IncludeUplinkMACs   bool              `json:"includeUplinkMacs"`   // Expand remaining non-duplicate MACs on uplink ports
	PerSwitchSheets     bool              `json:"perSwitchSheets"`
	IncludeDiagnostics  bool              `json:"includeDiagnostics"`
	IncludeAvailableIPs bool              `json:"includeAvailableIps"`
	Credentials         ExportCredentials `json:"credentials,omitempty"`
}

// SavedProfile lets users save & reload switch inventories.
type SavedProfile struct {
	Name      string         `json:"name"`
	UpdatedAt time.Time      `json:"updatedAt"`
	Switches  []SwitchTarget `json:"switches"`
	Options   ScanOptions    `json:"options"`
}

// SavedNetworkMeta is the lightweight list entry for a saved network scan snapshot.
type SavedNetworkMeta struct {
	ID            string    `json:"id"`
	Name          string    `json:"name"`
	Notes         string    `json:"notes,omitempty"`
	SavedAt       time.Time `json:"savedAt"`
	ScannedAt     time.Time `json:"scannedAt"`
	SwitchCount   int       `json:"switchCount"`
	AccessDevices int       `json:"accessDevices"`
	TotalPoEWatts float64   `json:"totalPoeWatts"`
}

// SavedNetwork stores a complete scanned network snapshot along with its switch targets and options
// so it can be reopened offline for viewing/exporting OR re-scanned later in one click.
type SavedNetwork struct {
	SavedNetworkMeta
	Switches []SwitchTarget `json:"switches,omitempty"`
	Options  *ScanOptions   `json:"options,omitempty"`
	Summary  *ScanSummary   `json:"summary"`
}

// PortActionRequest describes a control operation on a single switch port (or switch-wide save_config).
type PortActionRequest struct {
	SwitchID           string `json:"switchId"`
	PortNumber         int    `json:"portNumber"`
	PortName           string `json:"portName,omitempty"`
	IfIndex            int    `json:"ifIndex,omitempty"`
	Action             string `json:"action"` // poe_restart, poe_enable, poe_disable, port_enable, port_disable, set_description, set_vlan, save_config
	Description        string `json:"description,omitempty"`
	VLAN               int    `json:"vlan,omitempty"`
	WaitSeconds        int    `json:"waitSeconds,omitempty"` // PoE restart off-time in seconds (default 4)
	SaveConfig         bool   `json:"saveConfig,omitempty"`  // Persist running-config after change
	SNMPWriteCommunity string `json:"snmpWriteCommunity,omitempty"`
	Username           string `json:"username,omitempty"`
	Password           string `json:"password,omitempty"`
	EnablePass         string `json:"enablePassword,omitempty"`
}

// PortActionResult returns the outcome of a port control action and refreshed port/switch state.
type PortActionResult struct {
	OK            bool          `json:"ok"`
	Action        string        `json:"action"`
	ProtocolUsed  string        `json:"protocolUsed,omitempty"` // SNMP, SSH, Telnet, Demo
	Message       string        `json:"message,omitempty"`
	Error         string        `json:"error,omitempty"`
	UpdatedPort   *PortInfo     `json:"updatedPort,omitempty"`
	UpdatedSwitch *SwitchResult `json:"updatedSwitch,omitempty"`
}

// BulkLabelItem specifies a desired description for one port during Auto-Label Switch Ports.
type BulkLabelItem struct {
	PortNumber  int    `json:"portNumber"`
	PortName    string `json:"portName,omitempty"`
	IfIndex     int    `json:"ifIndex,omitempty"`
	Description string `json:"description"`
}

// BulkLabelRequest applies port descriptions across multiple ports on one switch.
type BulkLabelRequest struct {
	SwitchID           string          `json:"switchId"`
	Items              []BulkLabelItem `json:"items"`
	SaveConfig         bool            `json:"saveConfig,omitempty"`
	SNMPWriteCommunity string          `json:"snmpWriteCommunity,omitempty"`
	Username           string          `json:"username,omitempty"`
	Password           string          `json:"password,omitempty"`
	EnablePass         string          `json:"enablePassword,omitempty"`
}

// BulkLabelResult summarizes how many ports were successfully labeled.
type BulkLabelResult struct {
	OK            bool          `json:"ok"`
	ProtocolUsed  string        `json:"protocolUsed,omitempty"`
	AppliedCount  int           `json:"appliedCount"`
	FailedCount   int           `json:"failedCount"`
	Errors        []string      `json:"errors,omitempty"`
	Message       string        `json:"message,omitempty"`
	Error         string        `json:"error,omitempty"`
	UpdatedSwitch *SwitchResult `json:"updatedSwitch,omitempty"`
}

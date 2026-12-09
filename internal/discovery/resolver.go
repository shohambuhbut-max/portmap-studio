package discovery

import (
	"context"
	"encoding/binary"
	"fmt"
	"net"
	"sort"
	"strings"
	"sync"
	"time"

	"adviceportmap/internal/models"
	"adviceportmap/internal/oui"
)

// ARPStore maintains a thread-safe, deduplicated index of MAC -> []ARPEntry and IP -> Hostname.
type ARPStore struct {
	mu        sync.RWMutex
	byMAC     map[string][]models.ARPEntry
	hostnames map[string]string
}

func NewARPStore() *ARPStore {
	return &ARPStore{
		byMAC:     make(map[string][]models.ARPEntry),
		hostnames: make(map[string]string),
	}
}

func (s *ARPStore) Add(entry models.ARPEntry) {
	mac := oui.NormalizeMAC(entry.MAC)
	if mac == "" || mac == "00:00:00:00:00:00" || mac == "FF:FF:FF:FF:FF:FF" {
		return
	}
	ip := strings.TrimSpace(entry.IP)
	if ip == "" {
		return
	}
	if parsed := net.ParseIP(ip); parsed == nil || parsed.IsMulticast() || parsed.IsLoopback() {
		return
	}
	entry.MAC = mac
	entry.IP = ip

	s.mu.Lock()
	defer s.mu.Unlock()

	existing := s.byMAC[mac]
	for i := range existing {
		if existing[i].IP == ip {
			// Prefer richer source / hostname if missing
			if existing[i].Hostname == "" && entry.Hostname != "" {
				existing[i].Hostname = entry.Hostname
			}
			if existing[i].Source == "local-arp" && entry.Source != "local-arp" {
				existing[i].Source = entry.Source
			}
			s.byMAC[mac] = existing
			return
		}
	}
	s.byMAC[mac] = append(existing, entry)
	if entry.Hostname != "" {
		s.hostnames[ip] = entry.Hostname
	}
}

func (s *ARPStore) AddBatch(entries []models.ARPEntry) {
	for _, e := range entries {
		s.Add(e)
	}
}

func (s *ARPStore) Lookup(mac string) []models.ARPEntry {
	norm := oui.NormalizeMAC(mac)
	if norm == "" {
		return nil
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	list := s.byMAC[norm]
	if len(list) == 0 {
		return nil
	}
	out := make([]models.ARPEntry, len(list))
	copy(out, list)
	for i := range out {
		if out[i].Hostname == "" {
			if hn, ok := s.hostnames[out[i].IP]; ok {
				out[i].Hostname = hn
			}
		}
	}
	return out
}

func (s *ARPStore) Count() int {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return len(s.byMAC)
}

func (s *ARPStore) AllIPs() []string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	seen := make(map[string]bool)
	var ips []string
	for _, list := range s.byMAC {
		for _, e := range list {
			if !seen[e.IP] {
				seen[e.IP] = true
				ips = append(ips, e.IP)
			}
		}
	}
	return ips
}

// AllEntries returns a deduplicated snapshot of all IP -> ARPEntry pairs in the store.
func (s *ARPStore) AllEntries() []models.ARPEntry {
	s.mu.RLock()
	defer s.mu.RUnlock()
	byIP := make(map[string]models.ARPEntry)
	for _, list := range s.byMAC {
		for _, e := range list {
			if e.Hostname == "" {
				if hn, ok := s.hostnames[e.IP]; ok {
					e.Hostname = hn
				}
			}
			prev, exists := byIP[e.IP]
			if !exists || (prev.Source == "local-arp" && e.Source != "local-arp") || (prev.Hostname == "" && e.Hostname != "") {
				byIP[e.IP] = e
			}
		}
	}
	out := make([]models.ARPEntry, 0, len(byIP))
	for _, e := range byIP {
		out = append(out, e)
	}
	return out
}

// ResolveHostnames performs fast parallel reverse DNS (PTR) lookups for all matched IPs.
func (s *ARPStore) ResolveHostnames(ctx context.Context, ips []string) int {
	if len(ips) == 0 {
		return 0
	}
	jobs := make(chan string, len(ips))
	for _, ip := range ips {
		jobs <- ip
	}
	close(jobs)

	var (
		wg       sync.WaitGroup
		mu       sync.Mutex
		resolved int
	)
	resolver := &net.Resolver{}
	workers := 24
	if len(ips) < workers {
		workers = len(ips)
	}
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for ip := range jobs {
				if ctx.Err() != nil {
					return
				}
				lctx, cancel := context.WithTimeout(ctx, 650*time.Millisecond)
				names, err := resolver.LookupAddr(lctx, ip)
				cancel()
				if err == nil && len(names) > 0 {
					host := strings.TrimSuffix(names[0], ".")
					if host != "" {
						s.mu.Lock()
						s.hostnames[ip] = host
						s.mu.Unlock()
						mu.Lock()
						resolved++
						mu.Unlock()
					}
				}
			}
		}()
	}
	wg.Wait()
	return resolved
}

// DetectLocalSubnets inspects active IPv4 network adapters on the local PC.
func DetectLocalSubnets() []models.LocalSubnetInfo {
	ifaces, err := net.Interfaces()
	if err != nil {
		return nil
	}
	var out []models.LocalSubnetInfo
	seenCIDR := make(map[string]bool)

	for _, iface := range ifaces {
		if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagLoopback != 0 {
			continue
		}
		addrs, err := iface.Addrs()
		if err != nil {
			continue
		}
		for _, addr := range addrs {
			ipNet, ok := addr.(*net.IPNet)
			if !ok {
				continue
			}
			v4 := ipNet.IP.To4()
			if v4 == nil || v4.IsLoopback() || v4.IsLinkLocalUnicast() {
				continue
			}
			ones, bits := ipNet.Mask.Size()
			if bits != 32 || ones < 16 || ones > 30 {
				continue
			}
			// Clamp huge networks (e.g., /16) to practical /24 blocks around the local IP (and adjacent +1 /24)
			scanMask := ipNet.Mask
			scanOnes := ones
			isWideNet := ones < 22
			if isWideNet {
				scanMask = net.CIDRMask(24, 32)
				scanOnes = 24
			}
			addCIDR := func(ip4 net.IP, mask net.IPMask, prefixLen int, label string) {
				netIP := ip4.Mask(mask)
				cidr := fmt.Sprintf("%s/%d", netIP.String(), prefixLen)
				if seenCIDR[cidr] {
					return
				}
				seenCIDR[cidr] = true
				hostCount := (1 << (32 - prefixLen)) - 2
				if hostCount < 0 {
					hostCount = 0
				}
				out = append(out, models.LocalSubnetInfo{
					InterfaceName: label,
					LocalIP:       v4.String(),
					CIDR:          cidr,
					HostCount:     hostCount,
				})
			}

			addCIDR(v4, scanMask, scanOnes, iface.Name)
			if isWideNet && v4[2] < 255 {
				nextIP := net.IPv4(v4[0], v4[1], v4[2]+1, 0).To4()
				if ipNet.Contains(nextIP) {
					addCIDR(nextIP, scanMask, scanOnes, iface.Name+" (+1)")
				}
			}
		}
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].CIDR < out[j].CIDR
	})
	return out
}

func expandCIDR(cidr string, maxHosts int) ([]net.IP, error) {
	cidr = strings.TrimSpace(cidr)
	if !strings.Contains(cidr, "/") {
		cidr += "/24"
	}
	ip, ipNet, err := net.ParseCIDR(cidr)
	if err != nil {
		return nil, err
	}
	v4 := ip.To4()
	if v4 == nil {
		return nil, fmt.Errorf("IPv4 CIDR required: %s", cidr)
	}
	netIP := v4.Mask(ipNet.Mask)
	start := binary.BigEndian.Uint32(netIP)
	ones, _ := ipNet.Mask.Size()
	total := uint32(1) << uint32(32-ones)
	if total <= 2 {
		return []net.IP{v4}, nil
	}
	count := int(total - 2)
	if count > maxHosts {
		count = maxHosts
	}
	ips := make([]net.IP, 0, count)
	for i := uint32(1); i <= uint32(count); i++ {
		buf := make(net.IP, 4)
		binary.BigEndian.PutUint32(buf, start+i)
		ips = append(ips, buf)
	}
	return ips, nil
}

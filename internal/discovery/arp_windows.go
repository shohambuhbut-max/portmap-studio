//go:build windows

package discovery

import (
	"context"
	"encoding/binary"
	"fmt"
	"net"
	"os/exec"
	"regexp"
	"sort"
	"strings"
	"sync"
	"syscall"
	"time"
	"unsafe"

	"adviceportmap/internal/models"
	"adviceportmap/internal/oui"
)

var (
	modiphlpapi         = syscall.NewLazyDLL("iphlpapi.dll")
	procSendARP         = modiphlpapi.NewProc("SendARP")
	procIcmpCreateFile  = modiphlpapi.NewProc("IcmpCreateFile")
	procIcmpCloseHandle = modiphlpapi.NewProc("IcmpCloseHandle")
	procIcmpSendEcho    = modiphlpapi.NewProc("IcmpSendEcho")
	procGetIpFwdTable   = modiphlpapi.NewProc("GetIpForwardTable")
)

// SweepSubnetResult holds both IP-MAC pairs and ping-reachable IPs (including routed hosts without L2 MAC).
type SweepSubnetResult struct {
	ARPEntries []models.ARPEntry
	AliveIPs   []string
}

// SendARPIP performs a native Windows L2 ARP request for a single IPv4 address.
// Returns normalized MAC (AA:BB:CC:DD:EE:FF) if host responds on the local L2 segment.
func SendARPIP(ip net.IP) (string, bool) {
	v4 := ip.To4()
	if v4 == nil {
		return "", false
	}
	destIP := binary.LittleEndian.Uint32(v4)
	var mac [8]byte
	macLen := uint32(6)

	r0, _, _ := procSendARP.Call(
		uintptr(destIP),
		0,
		uintptr(unsafe.Pointer(&mac[0])),
		uintptr(unsafe.Pointer(&macLen)),
	)
	if r0 != 0 || macLen < 6 {
		return "", false
	}
	raw := fmt.Sprintf("%02X:%02X:%02X:%02X:%02X:%02X", mac[0], mac[1], mac[2], mac[3], mac[4], mac[5])
	if raw == "00:00:00:00:00:00" || raw == "FF:FF:FF:FF:FF:FF" {
		return "", false
	}
	return raw, true
}

// PingIP sends a native Windows ICMP Echo request (IcmpSendEcho) to an IPv4 address.
// Works across L3 routers AND triggers OS ARP resolution for slow/policed L2 hosts.
func PingIP(ip net.IP, timeoutMs uint32) bool {
	v4 := ip.To4()
	if v4 == nil {
		return false
	}
	h, _, _ := procIcmpCreateFile.Call()
	if h == 0 || h == ^uintptr(0) {
		return false
	}
	defer procIcmpCloseHandle.Call(h)

	destIP := binary.LittleEndian.Uint32(v4)
	req := [8]byte{'P', 'O', 'R', 'T', 'M', 'A', 'P', '!'}
	var reply [128]byte
	r0, _, _ := procIcmpSendEcho.Call(
		h,
		uintptr(destIP),
		uintptr(unsafe.Pointer(&req[0])),
		uintptr(len(req)),
		0,
		uintptr(unsafe.Pointer(&reply[0])),
		uintptr(len(reply)),
		uintptr(timeoutMs),
	)
	if r0 == 0 {
		return false
	}
	// ICMP_ECHO_REPLY.Status at byte offset 4 (0 == IP_SUCCESS)
	status := binary.LittleEndian.Uint32(reply[4:8])
	return status == 0
}

// SweepSubnetThorough performs a gentle, switch-friendly 2-pass sweep on a CIDR subnet:
//  1. Paced L2 SendARP (24 workers, 5ms dispatch stagger) to avoid triggering switch ARP storm control.
//  2. Paced ICMP Echo (32 workers, 700ms timeout) on all Pass-1 misses to catch rate-limited L2 switches/devices
//     AND routed L3 hosts behind gateways, recovering MACs from Windows' freshly populated ARP cache.
//  3. Final local ARP table harvest for this CIDR (catches ICMP-blocked hosts that answered Pass-2 OS ARP).
func SweepSubnetThorough(ctx context.Context, cidr string, onProgress func(done, total int)) (*SweepSubnetResult, error) {
	cidrNorm := strings.TrimSpace(cidr)
	if !strings.Contains(cidrNorm, "/") {
		cidrNorm += "/24"
	}
	_, ipNet, err := net.ParseCIDR(cidrNorm)
	if err != nil {
		return nil, err
	}
	ips, err := expandCIDR(cidrNorm, 1024)
	if err != nil {
		return nil, err
	}
	if len(ips) == 0 {
		return &SweepSubnetResult{}, nil
	}

	var (
		mu       sync.Mutex
		arpByIP  = make(map[string]models.ARPEntry)
		aliveMap = make(map[string]bool)
		doneCnt  int
		wg       sync.WaitGroup
	)
	total := len(ips)

	// Pass 1: Paced L2 SendARP (36 workers, 5ms dispatch stagger keeps burst low while finishing in ~9s)
	sem1 := make(chan struct{}, 36)
	for _, ip := range ips {
		if ctx.Err() != nil {
			break
		}
		wg.Add(1)
		go func(target net.IP) {
			defer wg.Done()
			sem1 <- struct{}{}
			defer func() { <-sem1 }()
			if ctx.Err() != nil {
				return
			}
			if mac, ok := SendARPIP(target); ok {
				ipStr := target.String()
				mu.Lock()
				arpByIP[ipStr] = models.ARPEntry{
					IP:     ipStr,
					MAC:    mac,
					Source: "sendarp",
				}
				aliveMap[ipStr] = true
				mu.Unlock()
			}
			mu.Lock()
			doneCnt++
			c := doneCnt
			mu.Unlock()
			if onProgress != nil && (c%20 == 0 || c == total) {
				onProgress(c, total)
			}
		}(ip)
		select {
		case <-ctx.Done():
		case <-time.After(5 * time.Millisecond):
		}
	}
	wg.Wait()

	// Pass 2: Paced ICMP Echo on all Pass-1 misses (catches ARP-policed switches & L3 routed hosts)
	var misses []net.IP
	for _, ip := range ips {
		if !aliveMap[ip.String()] {
			misses = append(misses, ip)
		}
	}
	if len(misses) > 0 && ctx.Err() == nil {
		// Brief breather so switch ARP storm limiters reset after Pass 1
		select {
		case <-ctx.Done():
		case <-time.After(200 * time.Millisecond):
		}

		sem2 := make(chan struct{}, 48)
		for _, ip := range misses {
			if ctx.Err() != nil {
				break
			}
			wg.Add(1)
			go func(target net.IP) {
				defer wg.Done()
				sem2 <- struct{}{}
				defer func() { <-sem2 }()
				if ctx.Err() != nil {
					return
				}
				if PingIP(target, 650) {
					ipStr := target.String()
					mu.Lock()
					aliveMap[ipStr] = true
					mu.Unlock()
					// If on local L2, Windows just cached its MAC during PingIP -> instant lookup
					if mac, ok := SendARPIP(target); ok {
						mu.Lock()
						arpByIP[ipStr] = models.ARPEntry{
							IP:     ipStr,
							MAC:    mac,
							Source: "icmp+arp",
						}
						mu.Unlock()
					}
				}
			}(ip)
			select {
			case <-ctx.Done():
			case <-time.After(4 * time.Millisecond):
			}
		}
		wg.Wait()
	}

	// Pass 3: Re-read local ARP table for this CIDR to capture hosts that replied to Pass-2 OS ARP even if ICMP was blocked
	if ctx.Err() == nil {
		if localEntries, err := ReadLocalARPTable(ctx); err == nil {
			for _, e := range localEntries {
				if parsed := net.ParseIP(e.IP); parsed != nil && ipNet.Contains(parsed) {
					if _, exists := arpByIP[e.IP]; !exists {
						e.Source = "sendarp"
						arpByIP[e.IP] = e
					}
					aliveMap[e.IP] = true
				}
			}
		}
	}

	res := &SweepSubnetResult{
		ARPEntries: make([]models.ARPEntry, 0, len(arpByIP)),
		AliveIPs:   make([]string, 0, len(aliveMap)),
	}
	for _, e := range arpByIP {
		res.ARPEntries = append(res.ARPEntries, e)
	}
	for ipStr := range aliveMap {
		res.AliveIPs = append(res.AliveIPs, ipStr)
	}
	sort.Strings(res.AliveIPs)
	return res, nil
}

// SweepSubnetARP actively discovers live IP-MAC pairs in a CIDR subnet using paced ARP + ICMP retry.
func SweepSubnetARP(ctx context.Context, cidr string, onProgress func(done, total int)) ([]models.ARPEntry, error) {
	res, err := SweepSubnetThorough(ctx, cidr, onProgress)
	if err != nil {
		return nil, err
	}
	return res.ARPEntries, nil
}

// DetectDefaultGateways queries Windows' IPv4 routing table (GetIpForwardTable) for configured default gateways.
func DetectDefaultGateways() []string {
	var size uint32
	r0, _, _ := procGetIpFwdTable.Call(0, uintptr(unsafe.Pointer(&size)), 0)
	if size == 0 || (r0 != 122 && r0 != 0) { // 122 == ERROR_INSUFFICIENT_BUFFER
		return nil
	}
	buf := make([]byte, size)
	r0, _, _ = procGetIpFwdTable.Call(uintptr(unsafe.Pointer(&buf[0])), uintptr(unsafe.Pointer(&size)), 0)
	if r0 != 0 || len(buf) < 4 {
		return nil
	}
	numEntries := int(binary.LittleEndian.Uint32(buf[0:4]))
	const rowSize = 56 // sizeof(MIB_IPFORWARDROW) = 14 DWORDs
	seen := make(map[string]bool)
	var out []string
	for i := 0; i < numEntries; i++ {
		off := 4 + i*rowSize
		if off+16 > len(buf) {
			break
		}
		dest := binary.LittleEndian.Uint32(buf[off : off+4])
		mask := binary.LittleEndian.Uint32(buf[off+4 : off+8])
		if dest != 0 || mask != 0 {
			continue
		}
		gwIP := net.IPv4(buf[off+12], buf[off+13], buf[off+14], buf[off+15]).String()
		if gwIP == "0.0.0.0" || seen[gwIP] {
			continue
		}
		seen[gwIP] = true
		out = append(out, gwIP)
	}
	sort.Strings(out)
	return out
}

var arpLineRe = regexp.MustCompile(`(\d{1,3}(?:\.\d{1,3}){3})\s+([0-9a-fA-F]{2}[-:][0-9a-fA-F]{2}[-:][0-9a-fA-F]{2}[-:][0-9a-fA-F]{2}[-:][0-9a-fA-F]{2}[-:][0-9a-fA-F]{2})`)

// ReadLocalARPTable reads the Windows local ARP cache via `arp -a` (hidden window).
func ReadLocalARPTable(ctx context.Context) ([]models.ARPEntry, error) {
	cmd := exec.CommandContext(ctx, "arp", "-a")
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
	out, err := cmd.Output()
	if err != nil {
		return nil, err
	}
	return parseARPOutput(string(out), "local-arp"), nil
}

func parseARPOutput(output, source string) []models.ARPEntry {
	var entries []models.ARPEntry
	seen := make(map[string]bool)
	for _, line := range strings.Split(output, "\n") {
		m := arpLineRe.FindStringSubmatch(line)
		if len(m) != 3 {
			continue
		}
		ipStr := m[1]
		ip := net.ParseIP(ipStr)
		if ip == nil || ip.IsMulticast() || strings.HasSuffix(ipStr, ".255") {
			continue
		}
		mac := oui.NormalizeMAC(m[2])
		if mac == "" || mac == "FF:FF:FF:FF:FF:FF" || mac == "00:00:00:00:00:00" || strings.HasPrefix(mac, "01:00:5E") {
			continue
		}
		key := ipStr + "|" + mac
		if seen[key] {
			continue
		}
		seen[key] = true
		entries = append(entries, models.ARPEntry{
			IP:     ipStr,
			MAC:    mac,
			Source: source,
		})
	}
	return entries
}

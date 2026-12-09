//go:build windows

package discovery

import (
	"context"
	"encoding/binary"
	"fmt"
	"net"
	"os/exec"
	"regexp"
	"strings"
	"sync"
	"syscall"
	"unsafe"

	"adviceportmap/internal/models"
	"adviceportmap/internal/oui"
)

var (
	modiphlpapi = syscall.NewLazyDLL("iphlpapi.dll")
	procSendARP = modiphlpapi.NewProc("SendARP")
)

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

// SweepSubnetARP actively sends parallel L2 ARP requests to every host IP in a CIDR subnet.
func SweepSubnetARP(ctx context.Context, cidr string, onProgress func(done, total int)) ([]models.ARPEntry, error) {
	ips, err := expandCIDR(cidr, 1024)
	if err != nil {
		return nil, err
	}
	if len(ips) == 0 {
		return nil, nil
	}

	const workers = 64
	jobs := make(chan net.IP, len(ips))
	for _, ip := range ips {
		jobs <- ip
	}
	close(jobs)

	var (
		mu      sync.Mutex
		results []models.ARPEntry
		doneCnt int
		wg      sync.WaitGroup
	)
	total := len(ips)

	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for ip := range jobs {
				if ctx.Err() != nil {
					return
				}
				if mac, ok := SendARPIP(ip); ok {
					mu.Lock()
					results = append(results, models.ARPEntry{
						IP:     ip.String(),
						MAC:    mac,
						Source: "sendarp",
					})
					mu.Unlock()
				}
				mu.Lock()
				doneCnt++
				c := doneCnt
				mu.Unlock()
				if onProgress != nil && (c%20 == 0 || c == total) {
					onProgress(c, total)
				}
			}
		}()
	}
	wg.Wait()
	return results, nil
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

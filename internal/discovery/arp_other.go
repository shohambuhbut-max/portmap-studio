//go:build !windows

package discovery

import (
	"context"
	"net"
	"os/exec"
	"regexp"
	"strings"

	"adviceportmap/internal/models"
	"adviceportmap/internal/oui"
)

func SendARPIP(ip net.IP) (string, bool) {
	return "", false
}

func SweepSubnetARP(ctx context.Context, cidr string, onProgress func(done, total int)) ([]models.ARPEntry, error) {
	return nil, nil
}

var arpLineRe = regexp.MustCompile(`(\d{1,3}(?:\.\d{1,3}){3})\D+([0-9a-fA-F]{1,2}[-:][0-9a-fA-F]{1,2}[-:][0-9a-fA-F]{1,2}[-:][0-9a-fA-F]{1,2}[-:][0-9a-fA-F]{1,2}[-:][0-9a-fA-F]{1,2})`)

func ReadLocalARPTable(ctx context.Context) ([]models.ARPEntry, error) {
	cmd := exec.CommandContext(ctx, "arp", "-a")
	out, err := cmd.Output()
	if err != nil {
		return nil, err
	}
	var entries []models.ARPEntry
	for _, line := range strings.Split(string(out), "\n") {
		m := arpLineRe.FindStringSubmatch(line)
		if len(m) != 3 {
			continue
		}
		mac := oui.NormalizeMAC(m[2])
		if mac == "" || mac == "FF:FF:FF:FF:FF:FF" {
			continue
		}
		entries = append(entries, models.ARPEntry{
			IP:     m[1],
			MAC:    mac,
			Source: "local-arp",
		})
	}
	return entries, nil
}

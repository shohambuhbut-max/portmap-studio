package collector

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net"
	"regexp"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"

	"adviceportmap/internal/models"
)

// cliSession abstracts an interactive switch CLI shell (SSH or Telnet).
type cliSession interface {
	SendCommand(cmd string, wait time.Duration) (string, error)
	Close() error
}

// CollectSwitchSSH logs into an Advice / managed switch via SSHv2 (with legacy cipher/KEX compatibility).
func CollectSwitchSSH(ctx context.Context, target models.SwitchTarget, timeout time.Duration, logf func(string)) (*RawSwitchData, error) {
	sess, err := dialSSHCLI(ctx, target.Host, target.SSHPort, target.Username, target.Password, target.EnablePass, timeout)
	if err != nil {
		return nil, err
	}
	defer sess.Close()

	if logf != nil {
		logf(fmt.Sprintf("SSH authenticated to %s as %s", target.Host, target.Username))
	}
	return runSwitchCLIProfile(sess, "SSH", logf)
}

// CollectRouterARPSSH harvests ARP entries from a core router/gateway/L3 switch via SSH.
func CollectRouterARPSSH(ctx context.Context, cfg models.RouterARPConfig, timeout time.Duration) ([]models.ARPEntry, error) {
	sess, err := dialSSHCLI(ctx, cfg.Host, cfg.SSHPort, cfg.Username, cfg.Password, cfg.EnablePass, timeout)
	if err != nil {
		return nil, err
	}
	defer sess.Close()
	return runRouterARPCommands(sess, "router-ssh"), nil
}

type sshCLISession struct {
	client *ssh.Client
	sess   *ssh.Session
	stdin  io.WriteCloser
	outCh  chan string
	errCh  chan error
}

func dialSSHCLI(ctx context.Context, host string, port int, user, pass, enablePass string, timeout time.Duration) (*sshCLISession, error) {
	if port <= 0 {
		port = 22
	}
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	if user == "" {
		user = "admin"
	}

	// Include both modern and legacy KEX/Ciphers/MACs because many Advice / industrial / OEM switches use older OpenSSH/Dropbear stacks.
	cfg := ssh.Config{}
	cfg.SetDefaults()
	cfg.KeyExchanges = append(cfg.KeyExchanges,
		"diffie-hellman-group-exchange-sha256",
		"diffie-hellman-group14-sha256",
		"diffie-hellman-group14-sha1",
		"diffie-hellman-group1-sha1",
		"diffie-hellman-group-exchange-sha1",
	)
	cfg.Ciphers = append(cfg.Ciphers,
		"aes128-ctr", "aes192-ctr", "aes256-ctr",
		"aes128-cbc", "aes256-cbc", "3des-cbc",
	)

	clientCfg := &ssh.ClientConfig{
		Config: cfg,
		User:   user,
		Auth: []ssh.AuthMethod{
			ssh.Password(pass),
			ssh.KeyboardInteractive(func(u, instruction string, questions []string, echos []bool) ([]string, error) {
				answers := make([]string, len(questions))
				for i, q := range questions {
					ql := strings.ToLower(q)
					if strings.Contains(ql, "user") || strings.Contains(ql, "login") {
						answers[i] = user
					} else {
						answers[i] = pass
					}
				}
				return answers, nil
			}),
		},
		HostKeyCallback: ssh.InsecureIgnoreHostKey(),
		HostKeyAlgorithms: []string{
			ssh.KeyAlgoED25519,
			ssh.KeyAlgoECDSA256,
			ssh.KeyAlgoECDSA384,
			ssh.KeyAlgoECDSA521,
			ssh.KeyAlgoRSASHA256,
			ssh.KeyAlgoRSASHA512,
			ssh.KeyAlgoRSA,
			ssh.KeyAlgoDSA,
		},
		Timeout: timeout,
	}

	dialer := &net.Dialer{Timeout: timeout}
	addr := net.JoinHostPort(host, fmt.Sprintf("%d", port))
	rawConn, err := dialer.DialContext(ctx, "tcp", addr)
	if err != nil {
		return nil, fmt.Errorf("SSH TCP connect to %s failed: %w", addr, err)
	}

	sshConn, chans, reqs, err := ssh.NewClientConn(rawConn, addr, clientCfg)
	if err != nil {
		rawConn.Close()
		return nil, fmt.Errorf("SSH handshake/auth failed: %w", err)
	}
	client := ssh.NewClient(sshConn, chans, reqs)

	sess, err := client.NewSession()
	if err != nil {
		client.Close()
		return nil, fmt.Errorf("SSH session failed: %w", err)
	}

	modes := ssh.TerminalModes{
		ssh.ECHO:          0,
		ssh.TTY_OP_ISPEED: 14400,
		ssh.TTY_OP_OSPEED: 14400,
	}
	if err := sess.RequestPty("vt100", 40, 220, modes); err != nil {
		sess.Close()
		client.Close()
		return nil, fmt.Errorf("SSH PTY failed: %w", err)
	}

	stdin, err := sess.StdinPipe()
	if err != nil {
		sess.Close()
		client.Close()
		return nil, err
	}
	stdout, err := sess.StdoutPipe()
	if err != nil {
		sess.Close()
		client.Close()
		return nil, err
	}

	if err := sess.Shell(); err != nil {
		sess.Close()
		client.Close()
		return nil, fmt.Errorf("SSH shell failed: %w", err)
	}

	s := &sshCLISession{
		client: client,
		sess:   sess,
		stdin:  stdin,
		outCh:  make(chan string, 128),
		errCh:  make(chan error, 4),
	}

	go func() {
		buf := make([]byte, 4096)
		for {
			n, rerr := stdout.Read(buf)
			if n > 0 {
				s.outCh <- string(buf[:n])
			}
			if rerr != nil {
				s.errCh <- rerr
				return
			}
		}
	}()

	// Drain initial banner / prompt
	banner := s.readUntilIdle(1500*time.Millisecond, 500*time.Millisecond)
	if strings.Contains(strings.ToLower(banner), "username:") || strings.Contains(strings.ToLower(banner), "login:") {
		_, _ = s.SendCommand(user, 1200*time.Millisecond)
		_, _ = s.SendCommand(pass, 1500*time.Millisecond)
	}

	// Escalate to privileged mode if needed
	trimmed := strings.TrimSpace(banner)
	if strings.HasSuffix(trimmed, ">") {
		out, _ := s.SendCommand("enable", 1200*time.Millisecond)
		if strings.Contains(strings.ToLower(out), "password") {
			ep := enablePass
			if ep == "" {
				ep = pass
			}
			_, _ = s.SendCommand(ep, 1200*time.Millisecond)
		}
	}

	// Disable CLI pagination across common switch OS families
	for _, cmd := range []string{"terminal length 0", "no page", "screen-length 0 temporary", "disable clipaging"} {
		_, _ = s.SendCommand(cmd, 650*time.Millisecond)
	}

	return s, nil
}

var ansiEscapeRe = regexp.MustCompile(`\x1b\[[0-9;?]*[a-zA-Z]`)
var morePromptRe = regexp.MustCompile(`(?i)(--\s*more\s*--|more:|press any key|<space> to continue|\(q\)uit)`)
var cliPromptEndRe = regexp.MustCompile(`(?m)^[\w.\-@:/()\[\]\s]{1,48}[#>$]\s*$`)

func (s *sshCLISession) SendCommand(cmd string, maxWait time.Duration) (string, error) {
	if _, err := io.WriteString(s.stdin, cmd+"\r\n"); err != nil {
		return "", err
	}
	return s.readUntilIdle(maxWait, 450*time.Millisecond), nil
}

func (s *sshCLISession) readUntilIdle(maxWait, idleWait time.Duration) string {
	var buf bytes.Buffer
	deadline := time.NewTimer(maxWait)
	idle := time.NewTimer(idleWait)
	defer deadline.Stop()
	defer idle.Stop()

	moreCount := 0
	for {
		select {
		case chunk := <-s.outCh:
			clean := ansiEscapeRe.ReplaceAllString(chunk, "")
			buf.WriteString(clean)
			// Auto-advance pagination prompts if paging couldn't be disabled
			if morePromptRe.MatchString(clean) && moreCount < 60 {
				moreCount++
				_, _ = io.WriteString(s.stdin, " ")
				deadline.Reset(maxWait)
			}
			if !idle.Stop() {
				select {
				case <-idle.C:
				default:
				}
			}
			// If we already see a clean CLI prompt at the end, shorten idle wait
			tail := lastLine(buf.String())
			if cliPromptEndRe.MatchString(tail) && !morePromptRe.MatchString(tail) {
				idle.Reset(180 * time.Millisecond)
			} else {
				idle.Reset(idleWait)
			}
		case <-idle.C:
			return sanitizeCLIOutput(buf.String())
		case <-deadline.C:
			return sanitizeCLIOutput(buf.String())
		case <-s.errCh:
			return sanitizeCLIOutput(buf.String())
		}
	}
}

func (s *sshCLISession) Close() error {
	if s.stdin != nil {
		_, _ = io.WriteString(s.stdin, "exit\r\n")
	}
	if s.sess != nil {
		_ = s.sess.Close()
	}
	if s.client != nil {
		return s.client.Close()
	}
	return nil
}

func sanitizeCLIOutput(s string) string {
	s = strings.ReplaceAll(s, "\r\n", "\n")
	s = strings.ReplaceAll(s, "\r", "\n")
	s = morePromptRe.ReplaceAllString(s, "")
	return s
}

func lastLine(s string) string {
	s = strings.TrimRight(s, " \t")
	idx := strings.LastIndex(s, "\n")
	if idx == -1 {
		return s
	}
	return s[idx+1:]
}

func isCLIError(out string) bool {
	l := strings.ToLower(out)
	return strings.Contains(l, "invalid input") ||
		strings.Contains(l, "unknown command") ||
		strings.Contains(l, "unrecognized command") ||
		strings.Contains(l, "syntax error") ||
		strings.Contains(l, "ambiguous command") ||
		strings.Contains(l, "incomplete command") ||
		strings.Contains(l, "% error")
}

// runSwitchCLIProfile probes Advice/Cisco/Planet/Edgecore/Realtek/Vitesse CLI commands on an active session.
func runSwitchCLIProfile(sess cliSession, protoName string, logf func(string)) (*RawSwitchData, error) {
	data := &RawSwitchData{
		ProtocolUsed: protoName,
	}

	// 1. System info (try standard switch CLI first; if FortiOS/FortiSwitchOS, use dedicated Fortinet CLI profile)
	gotStdVersion := false
	for _, cmd := range []string{"show version", "show system", "display version"} {
		out, err := sess.SendCommand(cmd, 2500*time.Millisecond)
		if err == nil && len(strings.TrimSpace(out)) > 20 && !isCLIError(out) {
			data.SysDescr = firstMeaningfulLines(out, 3)
			data.Model, data.Firmware = extractModelFirmware(out)
			if hn := extractHostnameFromCLI(out); hn != "" {
				data.SysName = hn
			}
			gotStdVersion = true
			break
		}
	}
	if !gotStdVersion || strings.Contains(strings.ToLower(data.SysDescr), "forti") {
		if fortiData, ok := tryCollectFortinetCLI(sess, protoName, logf); ok {
			return fortiData, nil
		}
	}

	// 2. Interfaces / Port status
	for _, cmd := range []string{
		"show interface status",
		"show interfaces status",
		"show interfaces brief",
		"show port status",
		"display interface brief",
	} {
		out, err := sess.SendCommand(cmd, 3500*time.Millisecond)
		if err == nil && !isCLIError(out) {
			ports := ParseInterfaceStatus(out)
			if len(ports) > 0 {
				data.Ports = ports
				break
			}
		}
	}

	// 3. MAC address table (the core goal!)
	for _, cmd := range []string{
		"show mac address-table",
		"show mac-address-table",
		"show mac-address",
		"show bridge address-table",
		"show fdb",
		"display mac-address",
	} {
		out, err := sess.SendCommand(cmd, 5000*time.Millisecond)
		if err == nil && !isCLIError(out) {
			macs := ParseMACTable(out)
			if len(macs) > 0 {
				data.MACs = macs
				break
			}
		}
	}

	if len(data.MACs) == 0 && len(data.Ports) == 0 {
		return nil, fmt.Errorf("%s connected but no switch MAC/port table commands were recognized", protoName)
	}

	// 4. LLDP neighbors
	for _, cmd := range []string{
		"show lldp neighbors detail",
		"show lldp neighbor detail",
		"show lldp neighbors",
		"display lldp neighbor-information verbose",
	} {
		out, err := sess.SendCommand(cmd, 3000*time.Millisecond)
		if err == nil && !isCLIError(out) {
			lldp := ParseLLDPNeighbors(out)
			if len(lldp) > 0 {
				data.LLDP = lldp
				break
			}
		}
	}

	// 5. PoE status (optional)
	for _, cmd := range []string{"show power inline", "show poe status", "show poe interface"} {
		out, err := sess.SendCommand(cmd, 2500*time.Millisecond)
		if err == nil && !isCLIError(out) {
			poeMap := ParsePoEStatus(out)
			if len(poeMap) > 0 {
				for i := range data.Ports {
					k := NormalizePortKey(data.Ports[i].Name)
					if w, ok := poeMap[k]; ok {
						data.Ports[i].PoEEnabled = true
						data.Ports[i].PoEActive = w > 0
						data.Ports[i].PoEWatts = w
					}
				}
				break
			}
		}
	}

	// 6. Switch's own ARP table (useful on L3 switches)
	data.ARPEntries = runRouterARPCommands(sess, "switch-"+strings.ToLower(protoName))

	if logf != nil {
		logf(fmt.Sprintf("%s collected %d ports, %d MAC entries", protoName, len(data.Ports), len(data.MACs)))
	}
	return data, nil
}

func runRouterARPCommands(sess cliSession, source string) []models.ARPEntry {
	for _, cmd := range []string{"show ip arp", "show arp", "display arp", "/ip arp print", "get system arp"} {
		out, err := sess.SendCommand(cmd, 3500*time.Millisecond)
		if err == nil && !isCLIError(out) {
			entries := ParseARPTable(out, source)
			if len(entries) > 0 {
				return entries
			}
		}
	}
	return nil
}

func firstMeaningfulLines(s string, max int) string {
	var out []string
	for _, line := range strings.Split(s, "\n") {
		t := strings.TrimSpace(line)
		if t == "" || strings.HasPrefix(strings.ToLower(t), "show ") || cliPromptEndRe.MatchString(t) {
			continue
		}
		out = append(out, t)
		if len(out) >= max {
			break
		}
	}
	return strings.Join(out, " | ")
}

func extractHostnameFromCLI(out string) string {
	for _, line := range strings.Split(out, "\n") {
		l := strings.TrimSpace(line)
		ll := strings.ToLower(l)
		if strings.HasPrefix(ll, "system name") || strings.HasPrefix(ll, "hostname") {
			if val := afterColon(l); val != "" {
				return val
			}
		}
	}
	// Try extracting from trailing prompt like "SW-Core-01#"
	lines := strings.Split(strings.TrimSpace(out), "\n")
	if len(lines) > 0 {
		last := strings.TrimSpace(lines[len(lines)-1])
		if strings.HasSuffix(last, "#") || strings.HasSuffix(last, ">") {
			hn := strings.TrimRight(last, "#> ")
			if len(hn) > 0 && len(hn) <= 40 && !strings.Contains(hn, " ") {
				return hn
			}
		}
	}
	return ""
}

package collector

import (
	"bytes"
	"context"
	"fmt"
	"net"
	"strings"
	"time"

	"adviceportmap/internal/models"
)

const (
	iac  = 255
	dont = 254
	do   = 253
	wont = 252
	will = 251
	sb   = 250
	se   = 240
	optEcho = 1
	optSGA  = 3
)

type telnetCLISession struct {
	conn net.Conn
}

// CollectSwitchTelnet logs into an Advice / managed switch over Telnet and runs adaptive CLI commands.
func CollectSwitchTelnet(ctx context.Context, target models.SwitchTarget, timeout time.Duration, logf func(string)) (*RawSwitchData, error) {
	sess, err := dialTelnetCLI(ctx, target.Host, target.TelnetPort, target.Username, target.Password, target.EnablePass, timeout)
	if err != nil {
		return nil, err
	}
	defer sess.Close()

	if logf != nil {
		logf(fmt.Sprintf("Telnet authenticated to %s as %s", target.Host, target.Username))
	}
	return runSwitchCLIProfile(sess, "Telnet", logf)
}

// CollectRouterARPTelnet harvests ARP entries from a router/L3 switch over Telnet.
func CollectRouterARPTelnet(ctx context.Context, cfg models.RouterARPConfig, timeout time.Duration) ([]models.ARPEntry, error) {
	sess, err := dialTelnetCLI(ctx, cfg.Host, cfg.TelnetPort, cfg.Username, cfg.Password, cfg.EnablePass, timeout)
	if err != nil {
		return nil, err
	}
	defer sess.Close()
	return runRouterARPCommands(sess, "router-telnet"), nil
}

func dialTelnetCLI(ctx context.Context, host string, port int, user, pass, enablePass string, timeout time.Duration) (*telnetCLISession, error) {
	if port <= 0 {
		port = 23
	}
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	if user == "" {
		user = "admin"
	}

	dialer := &net.Dialer{Timeout: timeout}
	addr := net.JoinHostPort(host, fmt.Sprintf("%d", port))
	conn, err := dialer.DialContext(ctx, "tcp", addr)
	if err != nil {
		return nil, fmt.Errorf("Telnet connect to %s failed: %w", addr, err)
	}

	s := &telnetCLISession{conn: conn}

	// Read initial login prompt
	initial := s.readClean(2500*time.Millisecond, 500*time.Millisecond)
	il := strings.ToLower(initial)

	if strings.Contains(il, "user") || strings.Contains(il, "login") {
		out, err := s.SendCommand(user, 2000*time.Millisecond)
		if err != nil {
			conn.Close()
			return nil, fmt.Errorf("Telnet username failed: %w", err)
		}
		if strings.Contains(strings.ToLower(out), "pass") {
			out2, err := s.SendCommand(pass, 2200*time.Millisecond)
			if err != nil {
				conn.Close()
				return nil, fmt.Errorf("Telnet password failed: %w", err)
			}
			if strings.Contains(strings.ToLower(out2), "fail") || strings.Contains(strings.ToLower(out2), "invalid") || strings.Contains(strings.ToLower(out2), "incorrect") {
				conn.Close()
				return nil, fmt.Errorf("Telnet authentication rejected for user %q", user)
			}
			initial = out2
		}
	} else if strings.Contains(il, "pass") {
		out2, err := s.SendCommand(pass, 2200*time.Millisecond)
		if err != nil {
			conn.Close()
			return nil, err
		}
		initial = out2
	}

	// Escalate to enable mode if at user exec prompt
	if strings.HasSuffix(strings.TrimSpace(initial), ">") {
		out, _ := s.SendCommand("enable", 1200*time.Millisecond)
		if strings.Contains(strings.ToLower(out), "pass") {
			ep := enablePass
			if ep == "" {
				ep = pass
			}
			_, _ = s.SendCommand(ep, 1200*time.Millisecond)
		}
	}

	for _, cmd := range []string{"terminal length 0", "no page", "screen-length 0 temporary"} {
		_, _ = s.SendCommand(cmd, 600*time.Millisecond)
	}

	return s, nil
}

func (s *telnetCLISession) SendCommand(cmd string, wait time.Duration) (string, error) {
	_ = s.conn.SetWriteDeadline(time.Now().Add(3 * time.Second))
	if _, err := s.conn.Write([]byte(cmd + "\r\n")); err != nil {
		return "", err
	}
	return s.readClean(wait, 420*time.Millisecond), nil
}

func (s *telnetCLISession) readClean(maxWait, idleWait time.Duration) string {
	var out bytes.Buffer
	end := time.Now().Add(maxWait)
	buf := make([]byte, 4096)
	moreCount := 0

	for time.Now().Before(end) {
		rem := time.Until(end)
		step := idleWait
		if rem < step {
			step = rem
		}
		_ = s.conn.SetReadDeadline(time.Now().Add(step))
		n, err := s.conn.Read(buf)
		if n > 0 {
			cleaned := s.handleIAC(buf[:n])
			str := ansiEscapeRe.ReplaceAllString(string(cleaned), "")
			out.WriteString(str)
			if morePromptRe.MatchString(str) && moreCount < 60 {
				moreCount++
				_, _ = s.conn.Write([]byte(" "))
				end = time.Now().Add(maxWait)
			}
			tail := lastLine(out.String())
			if cliPromptEndRe.MatchString(tail) && !morePromptRe.MatchString(tail) {
				// Short quiet window to ensure no trailing bytes
				idleWait = 160 * time.Millisecond
			}
		}
		if err != nil {
			if ne, ok := err.(net.Error); ok && ne.Timeout() {
				if out.Len() > 0 {
					break
				}
				continue
			}
			break
		}
	}
	return sanitizeCLIOutput(out.String())
}

func (s *telnetCLISession) handleIAC(raw []byte) []byte {
	var clean []byte
	for i := 0; i < len(raw); i++ {
		if raw[i] != iac {
			clean = append(clean, raw[i])
			continue
		}
		if i+1 >= len(raw) {
			break
		}
		cmd := raw[i+1]
		switch cmd {
		case iac:
			clean = append(clean, iac)
			i++
		case do, dont, will, wont:
			if i+2 >= len(raw) {
				i = len(raw)
				break
			}
			opt := raw[i+2]
			switch cmd {
			case do:
				_, _ = s.conn.Write([]byte{iac, wont, opt})
			case will:
				if opt == optEcho || opt == optSGA {
					_, _ = s.conn.Write([]byte{iac, do, opt})
				} else {
					_, _ = s.conn.Write([]byte{iac, dont, opt})
				}
			}
			i += 2
		case sb:
			// Skip subnegotiation until IAC SE
			j := i + 2
			for j+1 < len(raw) {
				if raw[j] == iac && raw[j+1] == se {
					j++
					break
				}
				j++
			}
			i = j
		default:
			i++
		}
	}
	return clean
}

func (s *telnetCLISession) Close() error {
	if s.conn != nil {
		_, _ = s.conn.Write([]byte("exit\r\n"))
		return s.conn.Close()
	}
	return nil
}

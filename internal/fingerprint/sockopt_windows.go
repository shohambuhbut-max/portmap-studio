//go:build windows

package fingerprint

import (
	"context"
	"fmt"
	"net"
	"syscall"
)

// listenReuseUDP binds a UDPv4 socket with SO_REUSEADDR so SADP discovery can share UDP 37020
// cleanly alongside other tools or per-interface listeners on Windows.
func listenReuseUDP(localIP net.IP, port int) (*net.UDPConn, error) {
	lc := net.ListenConfig{
		Control: func(network, address string, c syscall.RawConn) error {
			var sockErr error
			if err := c.Control(func(fd uintptr) {
				sockErr = syscall.SetsockoptInt(syscall.Handle(fd), syscall.SOL_SOCKET, syscall.SO_REUSEADDR, 1)
			}); err != nil {
				return err
			}
			return sockErr
		},
	}
	addr := fmt.Sprintf(":%d", port)
	if localIP != nil && !localIP.IsUnspecified() {
		addr = net.JoinHostPort(localIP.String(), fmt.Sprintf("%d", port))
	}
	pc, err := lc.ListenPacket(context.Background(), "udp4", addr)
	if err != nil {
		return nil, err
	}
	uc, ok := pc.(*net.UDPConn)
	if !ok {
		pc.Close()
		return nil, fmt.Errorf("unexpected packet conn type %T", pc)
	}
	return uc, nil
}

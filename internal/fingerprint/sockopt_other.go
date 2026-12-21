//go:build !windows

package fingerprint

import "net"

func listenReuseUDP(localIP net.IP, port int) (*net.UDPConn, error) {
	return net.ListenUDP("udp4", &net.UDPAddr{IP: localIP, Port: port})
}

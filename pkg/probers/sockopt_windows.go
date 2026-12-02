//go:build windows

package probers

import (
	"net"

	"golang.org/x/sys/windows"
)

func setSocketTTL(fd uintptr, isIPv6 bool, ttl int) error {
	handle := windows.Handle(fd)
	if isIPv6 {
		return windows.SetsockoptInt(handle, windows.IPPROTO_IPV6, windows.IPV6_UNICAST_HOPS, ttl)
	}
	return windows.SetsockoptInt(handle, windows.IPPROTO_IP, windows.IP_TTL, ttl)
}

func tuneTCPSocket(conn net.Conn, fastClose bool) {
	tcpConn, ok := conn.(*net.TCPConn)
	if !ok {
		return
	}
	_ = tcpConn.SetNoDelay(true)
	if fastClose {
		_ = tcpConn.SetLinger(0)
	}
}

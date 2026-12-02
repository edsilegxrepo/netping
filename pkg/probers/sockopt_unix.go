//go:build unix && !linux

package probers

import (
	"net"

	"golang.org/x/sys/unix"
)

func setSocketTTL(fd uintptr, isIPv6 bool, ttl int) error {
	// #nosec G115 -- valid socket descriptor from syscall.RawConn.Control
	sfd := int(fd)
	if isIPv6 {
		return unix.SetsockoptInt(sfd, unix.IPPROTO_IPV6, unix.IPV6_UNICAST_HOPS, ttl)
	}
	return unix.SetsockoptInt(sfd, unix.IPPROTO_IP, unix.IP_TTL, ttl)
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

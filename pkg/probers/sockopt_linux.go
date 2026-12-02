//go:build linux

// File: pkg/probers/sockopt_linux.go
//
// Objectives:
//   - Apply Linux-specific socket options for traceroute hop limiting and low-latency TCP probing.
//
// Core Components:
//   - setSocketTTL: Sets IP_TTL or IPV6_UNICAST_HOPS on raw socket file descriptors.
//   - tuneTCPSocket: Enables TCP_NODELAY, optional SO_LINGER=0 fast RST close, and Linux TCP_QUICKACK.
//
// Functionality & Data Flow:
//
//	syscall.RawConn / net.Conn -> setSocketTTL / tuneTCPSocket -> unix.SetsockoptInt

package probers

import (
	"net"

	"golang.org/x/sys/unix"
)

// ==================================================
// Linux Socket Option Helpers
// ==================================================

// setSocketTTL sets the outgoing IPv4 TTL or IPv6 unicast hop limit on a raw socket descriptor.
func setSocketTTL(fd uintptr, isIPv6 bool, ttl int) error {
	// #nosec G115 -- valid socket descriptor from syscall.RawConn.Control
	sfd := int(fd)
	if isIPv6 {
		return unix.SetsockoptInt(sfd, unix.IPPROTO_IPV6, unix.IPV6_UNICAST_HOPS, ttl)
	}
	return unix.SetsockoptInt(sfd, unix.IPPROTO_IP, unix.IP_TTL, ttl)
}

// tuneTCPSocket disables Nagle's algorithm, optionally enables SO_LINGER=0 fast-close, and enables TCP_QUICKACK.
func tuneTCPSocket(conn net.Conn, fastClose bool) {
	tcpConn, ok := conn.(*net.TCPConn)
	if !ok {
		return
	}
	_ = tcpConn.SetNoDelay(true)
	if fastClose {
		_ = tcpConn.SetLinger(0)
	}
	if rawConn, err := tcpConn.SyscallConn(); err == nil {
		_ = rawConn.Control(func(fd uintptr) {
			// #nosec G115 -- valid socket descriptor from SyscallConn.Control
			_ = unix.SetsockoptInt(int(fd), unix.IPPROTO_TCP, unix.TCP_QUICKACK, 1)
		})
	}
}

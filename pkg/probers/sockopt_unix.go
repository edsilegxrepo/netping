//go:build unix && !linux

// File: pkg/probers/sockopt_unix.go
//
// Objectives:
//   - Apply non-Linux Unix socket options (BSD/macOS) for traceroute TTL control and TCP tuning.
//
// Core Components:
//   - setSocketTTL: Sets IP_TTL or IPV6_UNICAST_HOPS on raw socket descriptors.
//   - tuneTCPSocket: Enables TCP_NODELAY and optional SO_LINGER=0 fast RST close.
//
// Functionality & Data Flow:
//
//	syscall.RawConn / net.Conn -> setSocketTTL / tuneTCPSocket -> unix.SetsockoptInt / net.TCPConn

package probers

import (
	"net"

	"golang.org/x/sys/unix"
)

// ==================================================
// Non-Linux Unix Socket Option Helpers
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

// tuneTCPSocket disables Nagle's algorithm and optionally enables SO_LINGER=0 fast-close.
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

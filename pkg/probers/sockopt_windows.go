//go:build windows

// File: pkg/probers/sockopt_windows.go
//
// Objectives:
//   - Apply Windows Winsock socket options for traceroute TTL control and TCP tuning.
//
// Core Components:
//   - setSocketTTL: Sets IP_TTL or IPV6_UNICAST_HOPS on Windows socket handles.
//   - tuneTCPSocket: Enables TCP_NODELAY and optional SO_LINGER=0 fast RST close.
//
// Functionality & Data Flow:
//
//	syscall.RawConn / net.Conn -> setSocketTTL / tuneTCPSocket -> windows.SetsockoptInt / net.TCPConn

package probers

import (
	"net"

	"golang.org/x/sys/windows"
)

// ==================================================
// Windows Socket Option Helpers
// ==================================================

// setSocketTTL sets the outgoing IPv4 TTL or IPv6 unicast hop limit on a Winsock handle.
func setSocketTTL(fd uintptr, isIPv6 bool, ttl int) error {
	handle := windows.Handle(fd)
	if isIPv6 {
		return windows.SetsockoptInt(handle, windows.IPPROTO_IPV6, windows.IPV6_UNICAST_HOPS, ttl)
	}
	return windows.SetsockoptInt(handle, windows.IPPROTO_IP, windows.IP_TTL, ttl)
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

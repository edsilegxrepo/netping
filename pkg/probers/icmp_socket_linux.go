//go:build linux

// File: pkg/probers/icmp_socket_linux.go
//
// Objectives:
//   - Provide unprivileged ICMP/ICMPv6 socket creation on Linux via SOCK_DGRAM.
//   - Avoid requiring CAP_NET_RAW or root privileges when net.ipv4.ping_group_range permits it.
//
// Core Components:
//   - listenUnprivilegedICMP: Opens a non-blocking AF_INET/AF_INET6 SOCK_DGRAM ICMP socket wrapped as net.PacketConn.
//
// Functionality & Data Flow:
//
//	isIPv6 -> unix.Socket(SOCK_DGRAM, IPPROTO_ICMP[V6]) -> SetNonblock -> net.FilePacketConn -> net.PacketConn

package probers

import (
	"fmt"
	"net"
	"os"

	"golang.org/x/sys/unix"
)

// ==================================================
// Unprivileged Linux ICMP Socket
// ==================================================

// listenUnprivilegedICMP opens a Linux unprivileged IPPROTO_ICMP / IPPROTO_ICMPV6 datagram socket.
func listenUnprivilegedICMP(isIPv6 bool) (net.PacketConn, error) {
	domain := unix.AF_INET
	proto := unix.IPPROTO_ICMP
	if isIPv6 {
		domain = unix.AF_INET6
		proto = unix.IPPROTO_ICMPV6
	}

	fd, err := unix.Socket(domain, unix.SOCK_DGRAM, proto)
	if err != nil {
		return nil, err
	}
	// Non-blocking mode is required so net.FilePacketConn integrates with Go's runtime netpoller.
	if err := unix.SetNonblock(fd, true); err != nil {
		_ = unix.Close(fd)
		return nil, err
	}

	// FilePacketConn duplicates the underlying descriptor, so close the temporary os.File immediately.
	f := os.NewFile(uintptr(fd), fmt.Sprintf("icmp-dgram-%d", fd))
	pc, err := net.FilePacketConn(f)
	_ = f.Close()
	if err != nil {
		return nil, err
	}
	return pc, nil
}

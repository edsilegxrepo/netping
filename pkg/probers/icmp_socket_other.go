//go:build !linux

// File: pkg/probers/icmp_socket_other.go
//
// Objectives:
//   - Provide a non-Linux stub for unprivileged ICMP datagram socket creation.
//
// Core Components:
//   - listenUnprivilegedICMP: Returns syscall.EACCES so ICMPing reports the original raw socket error.
//
// Functionality & Data Flow:
//
//	openICMPSocket (raw listen failed) -> listenUnprivilegedICMP -> syscall.EACCES

package probers

import (
	"net"
	"syscall"
)

// ==================================================
// Non-Linux Unprivileged ICMP Stub
// ==================================================

// listenUnprivilegedICMP is unsupported outside Linux and always returns syscall.EACCES.
func listenUnprivilegedICMP(_ bool) (net.PacketConn, error) {
	return nil, syscall.EACCES
}

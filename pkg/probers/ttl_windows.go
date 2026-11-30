//go:build windows

package probers

import "syscall"

func setSocketTTL(fd uintptr, isIPv6 bool, ttl int) error {
	if isIPv6 {
		// IPPROTO_IPV6 (41), IPV6_UNICAST_HOPS (4) on Windows Winsock
		return syscall.SetsockoptInt(syscall.Handle(fd), syscall.IPPROTO_IPV6, 4, ttl)
	}
	return syscall.SetsockoptInt(syscall.Handle(fd), syscall.IPPROTO_IP, 4, ttl)
}

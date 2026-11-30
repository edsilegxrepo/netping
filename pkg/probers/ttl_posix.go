//go:build !windows

package probers

import "syscall"

func setSocketTTL(fd uintptr, isIPv6 bool, ttl int) error {
	if isIPv6 {
		return syscall.SetsockoptInt(int(fd), syscall.IPPROTO_IPV6, syscall.IPV6_UNICAST_HOPS, ttl)
	}
	return syscall.SetsockoptInt(int(fd), syscall.IPPROTO_IP, syscall.IP_TTL, ttl)
}

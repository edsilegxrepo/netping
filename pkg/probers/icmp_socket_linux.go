//go:build linux

package probers

import (
	"fmt"
	"net"
	"os"

	"golang.org/x/sys/unix"
)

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
	if err := unix.SetNonblock(fd, true); err != nil {
		_ = unix.Close(fd)
		return nil, err
	}

	f := os.NewFile(uintptr(fd), fmt.Sprintf("icmp-dgram-%d", fd))
	pc, err := net.FilePacketConn(f)
	_ = f.Close()
	if err != nil {
		return nil, err
	}
	return pc, nil
}

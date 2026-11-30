//go:build !linux

package probers

import (
	"net"
	"syscall"
)

func listenUnprivilegedICMP(_ bool) (net.PacketConn, error) {
	return nil, syscall.EACCES
}

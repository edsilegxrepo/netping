// Package nic provides network interface binding, source IP configuration, and dialer construction.
//
// Objectives:
//   - Bind outbound probing sockets to specific local network interfaces or source IP addresses.
//   - Construct net.Dialer instances with customized local addresses and timeouts.
//
// Core Components:
//   - NetworkInterface: Encapsulates local dialer configuration and resolved source IP.
//   - NewNetworkInterface: Resolves interface names or source IPs to configure dialers.
package nic

import (
	"fmt"
	"net"
	"net/netip"
	"time"
)

// NetworkInterface represents a network interface used for connecting to the target.
type NetworkInterface struct {
	RemoteAddr *net.TCPAddr // Remote address for the network interface.
	Dialer     net.Dialer   // Dialer used to make network connections.
	SourceIP   net.IP       // Resolved local source IP bound to the chosen interface.
	Timeout    time.Duration
	Use        bool // Flag indicating whether to use this network interface.
}

// DialerForNetwork returns a net.Dialer configured with an address type matching network ("tcp", "udp", etc.).
func (n NetworkInterface) DialerForNetwork(network string) *net.Dialer {
	if !n.Use || n.SourceIP == nil {
		return &net.Dialer{Timeout: n.Timeout}
	}
	var localAddr net.Addr
	switch network {
	case "udp", "udp4", "udp6":
		localAddr = &net.UDPAddr{IP: n.SourceIP}
	default:
		localAddr = &net.TCPAddr{IP: n.SourceIP}
	}
	return &net.Dialer{
		Timeout:   n.Timeout,
		LocalAddr: localAddr,
	}
}

// NewNetworkInterface uses the given source IP address or NIC name (to find its first IP address)
// to use as the source IP address for the probes. The given IP address must exist on a NIC.
func NewNetworkInterface(
	sourceAddress string,
	target netip.Addr,
	port uint16,
	useIPv4,
	useIPv6 bool,
	timeout time.Duration,
) (NetworkInterface, error) {
	found := false
	interfaceAddress := net.ParseIP(sourceAddress)

	if interfaceAddress != nil { // we are given an IP address
		ifaceAddrs, err := net.InterfaceAddrs()
		if err != nil {
			return NetworkInterface{}, fmt.Errorf("unable to get interface IP addresses")
		}

		for _, ifaceAddr := range ifaceAddrs {
			ipNet, ok := ifaceAddr.(*net.IPNet)
			if ok && interfaceAddress.Equal(ipNet.IP) {
				// we don't need to set anything here
				// just validating that the given IP belongs to an interface
				found = true
				break
			}
		}

		if !found {
			return NetworkInterface{}, fmt.Errorf("IP address %s is not assigned to any interfaces", sourceAddress)
		}
	} else { // we are probably given an interface name
		iface, err := net.InterfaceByName(sourceAddress)
		if err != nil {
			return NetworkInterface{}, fmt.Errorf("interface %s was not found", sourceAddress)
		}

		netAddrs, err := iface.Addrs()
		if err != nil {
			return NetworkInterface{}, fmt.Errorf("unable to get IP addresses of %s", iface.Name)
		}

		for _, netAddr := range netAddrs {
			var ip net.IP
			switch v := netAddr.(type) {
			case *net.IPNet:
				ip = v.IP
			case *net.IPAddr:
				ip = v.IP
			}

			if ip != nil {
				netIPAddr, err := netip.ParseAddr(ip.String())
				if err != nil {
					continue
				}

				if netIPAddr.Is4() && !useIPv6 {
					interfaceAddress = ip
					break
				} else if netIPAddr.Is6() && !useIPv4 {
					if netIPAddr.IsLinkLocalUnicast() {
						continue
					}
					interfaceAddress = ip
					break
				}
			}
		}

		if interfaceAddress == nil {
			return NetworkInterface{}, fmt.Errorf("unable to find an IP address associated with %s", iface.Name)
		}
	}

	var remoteAddr *net.TCPAddr
	if target.IsValid() {
		remoteAddr = &net.TCPAddr{
			IP:   target.AsSlice(),
			Port: int(port),
		}
	}

	return NetworkInterface{
		Use:        true,
		SourceIP:   interfaceAddress,
		Timeout:    timeout,
		RemoteAddr: remoteAddr,
		Dialer: net.Dialer{
			Timeout: timeout,
			LocalAddr: &net.TCPAddr{
				IP: interfaceAddress,
			},
		},
	}, nil
}

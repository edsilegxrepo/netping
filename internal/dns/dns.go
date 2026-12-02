// Package dns provides DNS resolution, custom nameserver dialing, continuous re-resolution,
// and IPv4/IPv6 address selection for netping targets.
//
// Objectives:
//   - Resolve hostnames to netip.Addr using system resolver or custom upstream nameservers.
//   - Support dynamic DNS re-resolution between probe iterations to detect target IP migrations.
//   - Enforce IPv4-only, IPv6-only, or dual-stack address filtering.
//
// Core Components:
//   - Resolver: Configurable DNS resolver instance supporting custom server endpoints, timeouts, and IP-family filters.
//   - RetryResolveHostname: Retries failed lookups and updates target statistics with newly resolved IPs.
//
// Functionality & Data Flow:
//
//	Hostname -> Resolver.LookupNetIP() -> netip.Addr IP List -> Address Selection -> Pinger.
package dns

import (
	"context"
	crand "crypto/rand"
	"errors"
	"fmt"
	"math/big"
	"net"
	"net/netip"
	"sync"
	"time"

	"github.com/edsilegx/netping/pkg/consts"
	"github.com/edsilegx/netping/pkg/stats"
)

// ==================================================
// Errors, Constants & Types
// ==================================================

// ResolutionError identifies a failure resolving a target hostname or selecting a matching IP family.
type ResolutionError struct {
	Host string
	Err  error
}

// Error returns the human-readable resolution error message.
func (e *ResolutionError) Error() string {
	if e == nil || e.Err == nil {
		return "dns resolution failed"
	}
	return e.Err.Error()
}

// Unwrap exposes the underlying lookup or IP-family selection error.
func (e *ResolutionError) Unwrap() error {
	if e == nil {
		return nil
	}
	return e.Err
}

// ExitCode maps DNS resolution failures to consts.ExitDNSResolutionFailed.
func (e *ResolutionError) ExitCode() int {
	return consts.ExitDNSResolutionFailed
}

const (
	// DefaultTimeout is the fallback DNS lookup timeout when none is specified.
	DefaultTimeout = 2 * time.Second
	// DefaultPort is the standard UDP/TCP DNS service port.
	DefaultPort = "53"
)

// IPv4OrIPv6 allows LookupNetIP to use both IPv4 and IPv6 addresses
const IPv4OrIPv6 = "ip"

var (
	// ErrNoIPv4Address indicates lookup returned no IPv4 records when IPv4 was required.
	ErrNoIPv4Address = errors.New("no ipv4 address found")
	// ErrNoIPv6Address indicates lookup returned no IPv6 records when IPv6 was required.
	ErrNoIPv6Address = errors.New("no ipv6 address found")
	// ErrNoIPAddresses indicates DNS lookup or filtering yielded zero usable IP addresses.
	ErrNoIPAddresses = errors.New("no ip addresses")
)

// Resolver wraps a net.Resolver with lookup timeout and IPv4/IPv6 family preferences.
// TODO: make use of these fields (timeout, useIPv4, and useIPv6 are applied in ResolveHostname/selectAddress)
type Resolver struct {
	Resolver *net.Resolver
	timeout  time.Duration
	useIPv4  bool
	useIPv6  bool
}

// ==================================================
// Resolver Construction & Nameserver Dialing
// ==================================================

// NewResolver constructs a Resolver targeting an optional custom DNSServer (IP or IP:port)
// with the requested lookup timeout and IP-family constraints.
func NewResolver(DNSServer string, timeout time.Duration, useIPv4, useIPv6 bool) *Resolver {
	if timeout <= 0 {
		timeout = DefaultTimeout
	}
	return &Resolver{
		Resolver: createDNSResolverWithTimeout(DNSServer, timeout),
		timeout:  timeout,
		useIPv4:  useIPv4,
		useIPv6:  useIPv6,
	}
}

// getDialAddress computes the override address for the resolver's Dial func.
// Returns "" if no override should happen.
func getDialAddress(DNSServer string) string {
	if DNSServer == "" {
		return ""
	}

	host, port := DNSServer, DefaultPort
	if h, p, err := net.SplitHostPort(DNSServer); err == nil {
		host, port = h, p
	}

	if ip, err := netip.ParseAddr(host); err == nil {
		return net.JoinHostPort(ip.String(), port)
	}

	return ""
}

// createDNSResolver creates a new net.Resolver and uses DNSServer as the DNS server IP
// or falls back to what is configured on the device if DNSServer is empty.
// It helps bypass incorrect OS DNS cache entries.
// DNSServer can be in 1.2.3.4 or 1.2.3.4:53 format.
func createDNSResolver(DNSServer string) *net.Resolver {
	return createDNSResolverWithTimeout(DNSServer, DefaultTimeout)
}

// createDNSResolverWithTimeout builds a pure-Go net.Resolver overriding its Dial target when
// DNSServer is a valid IP or IP:port, using timeout for each nameserver connection attempt.
func createDNSResolverWithTimeout(DNSServer string, timeout time.Duration) *net.Resolver {
	if timeout <= 0 {
		timeout = DefaultTimeout
	}
	dialAddress := getDialAddress(DNSServer)

	return &net.Resolver{
		PreferGo: true,
		Dial: func(ctx context.Context, network, address string) (net.Conn, error) {
			if dialAddress != "" {
				address = dialAddress
			}
			d := net.Dialer{Timeout: timeout}
			return d.DialContext(ctx, network, address)
		},
	}
}

// ==================================================
// Hostname Resolution & Retry Execution
// ==================================================

// RetryResolveHostname retries resolving a hostname after a certain number of failures
func (r *Resolver) RetryResolveHostname(s *stats.Statistics) error {
	newIP, err := r.ResolveHostname(s.HostnameCopy())
	if err != nil {
		return err
	}

	s.UpdateResolvedIP(newIP, time.Now())
	return nil
}

// ==================================================
// IP Filtering, Selection & Host Capability Detection
// ==================================================

// selectRandomIP returns an IPv4, IPv6 or a random resolved address,
// if the IP version usage is not enforced from the `net.IP` slice of received addresses
func selectRandomIP(ipAddrs []netip.Addr) (netip.Addr, error) {
	if len(ipAddrs) == 0 {
		return netip.Addr{}, ErrNoIPAddresses
	}
	n, err := crand.Int(crand.Reader, big.NewInt(int64(len(ipAddrs))))
	if err != nil {
		return netip.Addr{}, err
	}
	return ipAddrs[n.Int64()], nil
}

// filterIPv4 extracts IPv4 and unmapped IPv4-in-IPv6 addresses from ipAddrs.
func filterIPv4(ipAddrs []netip.Addr) []netip.Addr {
	var ipList []netip.Addr

	for _, ip := range ipAddrs {
		// static builds (CGO=0) return IPv4-mapped IPv6 addresses
		if ip.Is4() || ip.Is4In6() {
			ipList = append(ipList, ip.Unmap())
		}
	}
	return ipList
}

// filterIPv6 extracts native IPv6 addresses from ipAddrs, excluding IPv4-mapped entries.
func filterIPv6(ipAddrs []netip.Addr) []netip.Addr {
	var ipList []netip.Addr

	for _, ip := range ipAddrs {
		if ip.Is6() && !ip.Is4In6() {
			ipList = append(ipList, ip)
		}
	}
	return ipList
}

// unmapAddresses strips IPv4-in-IPv6 mapping prefixes across all addresses in ipAddrs.
func unmapAddresses(ipAddrs []netip.Addr) []netip.Addr {
	ipList := make([]netip.Addr, len(ipAddrs))

	for i, ip := range ipAddrs {
		ipList[i] = ip.Unmap()
	}
	return ipList
}

var (
	ipv6CacheMu   sync.Mutex
	ipv6CachedAt  time.Time
	ipv6CachedVal bool
)

// HasGlobalIPv6 checks whether the local system has at least one configured global IPv6 address (cached for 30s).
func HasGlobalIPv6() bool {
	// Cache interface scan for 30s to avoid per-probe net.InterfaceAddrs syscalls.
	ipv6CacheMu.Lock()
	defer ipv6CacheMu.Unlock()
	if !ipv6CachedAt.IsZero() && time.Since(ipv6CachedAt) < 30*time.Second {
		return ipv6CachedVal
	}
	res := detectGlobalIPv6()
	ipv6CachedVal = res
	ipv6CachedAt = time.Now()
	return res
}

// detectGlobalIPv6 inspects host network interfaces for a non-private global unicast IPv6 address.
func detectGlobalIPv6() bool {
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return false
	}
	for _, addr := range addrs {
		if ipNet, ok := addr.(*net.IPNet); ok {
			ip := ipNet.IP
			if ip.To4() == nil && ip.IsGlobalUnicast() && !ip.IsPrivate() {
				return true
			}
		}
	}
	return false
}

// ResolveHostname handles hostname resolution using the configured timeout.
func (r *Resolver) ResolveHostname(hostname string) (netip.Addr, error) {
	// Ensure the target isn't already an IP address
	ip, err := netip.ParseAddr(hostname)
	if err == nil {
		return ip, nil
	}

	ctx, cancel := context.WithTimeout(context.Background(), r.timeout)
	defer cancel()

	ipAddrs, err := r.Resolver.LookupNetIP(ctx, IPv4OrIPv6, hostname)
	if err != nil {
		return ip, &ResolutionError{Host: hostname, Err: err}
	}

	resolved, err := r.selectAddress(hostname, ipAddrs)
	if err != nil {
		return ip, &ResolutionError{Host: hostname, Err: err}
	}
	return resolved, nil
}

// selectAddress filters ipAddrs according to IPv4/IPv6 flags (or host global IPv6 availability
// in dual-stack mode) and picks a random candidate from the surviving pool.
func (r *Resolver) selectAddress(hostname string, ipAddrs []netip.Addr) (netip.Addr, error) {
	var filteredIPs []netip.Addr

	switch {
	case r.useIPv4:
		filteredIPs = filterIPv4(ipAddrs)
		if len(filteredIPs) == 0 {
			return netip.Addr{}, fmt.Errorf("%w: %s", ErrNoIPv4Address, hostname)
		}
	case r.useIPv6:
		filteredIPs = filterIPv6(ipAddrs)
		if len(filteredIPs) == 0 {
			return netip.Addr{}, fmt.Errorf("%w: %s", ErrNoIPv6Address, hostname)
		}
	default:
		v4s := filterIPv4(ipAddrs)
		v6s := filterIPv6(ipAddrs)

		// Avoid selecting unreachable IPv6 endpoints on IPv4-only hosts when both A and AAAA exist.
		if len(v4s) > 0 && len(v6s) > 0 {
			if !HasGlobalIPv6() {
				filteredIPs = v4s
			} else {
				filteredIPs = v6s
			}
		} else if len(v4s) > 0 {
			filteredIPs = v4s
		} else if len(v6s) > 0 {
			filteredIPs = v6s
		} else {
			filteredIPs = unmapAddresses(ipAddrs)
		}
	}

	return selectRandomIP(filteredIPs)
}

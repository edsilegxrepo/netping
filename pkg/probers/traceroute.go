// File: pkg/probers/traceroute.go
//
// Objectives:
//   - Perform hop-by-hop Layer-4 TCP route discovery with incrementing IP TTL / hop-limit values.
//   - Correlate intermediate ICMP Time Exceeded / Destination Unreachable replies with outbound probes.
//
// Core Components:
//   - TraceHop / TracerouteOptions: Hop telemetry record and route discovery parameters.
//   - RunTraceroute: Hop-by-hop orchestration loop invoking probeTTL and bounded reverse DNS lookups.
//   - probeTTL: Per-hop probe using net.Dialer.Control (setSocketTTL) and best-effort ICMP listener.
//   - parseTracerouteICMPReply: Embedded TCP destination-port matcher for ICMPv4 and ICMPv6 error payloads.
//
// Functionality & Data Flow:
//
//	TracerouteOptions -> RunTraceroute -> for ttl=1..MaxHops -> probeTTL (setSocketTTL + DialContext + ICMP listener)
//	-> classifyTracerouteDialError + lookupAddrBounded -> TraceHop + onHop callback

package probers

import (
	"context"
	"encoding/binary"
	"errors"
	"net"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/edsilegx/netping/pkg/consts"
	"github.com/edsilegx/netping/pkg/utils"
)

// ==================================================
// Types & Configuration
// ==================================================

// TraceHop holds per-TTL route discovery measurements, responder address, and reachability state.
type TraceHop struct {
	Hop      int
	Addr     net.Addr
	Hostname string
	RTTs     []time.Duration
	Reached  bool
	Timeout  bool
}

// TracerouteOptions configures Layer-4 traceroute execution bounds and target details.
type TracerouteOptions struct {
	Target   string
	IP       netip.Addr
	Port     uint16
	Protocol consts.Protocol
	MaxHops  int
	Probes   int
	Timeout  time.Duration
}

// ==================================================
// Route Discovery Engine
// ==================================================

// RunTraceroute executes a hop-by-hop Layer-4 route discovery to the target.
// It preserves and extends Traceroute hop-by-hop discovery, invoking onHop after each TTL completes.
func RunTraceroute(ctx context.Context, opts TracerouteOptions, onHop func(hop TraceHop)) ([]TraceHop, error) {
	maxHops := opts.MaxHops
	if maxHops <= 0 {
		maxHops = 30
	}
	numProbes := opts.Probes
	if numProbes <= 0 {
		numProbes = 3
	}
	timeout := opts.Timeout
	if timeout <= 0 {
		timeout = 1500 * time.Millisecond
	}

	targetHost := opts.Target
	if targetHost == "" {
		targetHost = opts.IP.String()
	}
	portNum := opts.Port
	if portNum == 0 {
		portNum = 80
	}
	portStr := strconv.Itoa(int(portNum))
	destAddr := net.JoinHostPort(targetHost, portStr)
	isIPv6 := opts.IP.Is6() || (opts.IP == netip.Addr{} && strings.Contains(targetHost, ":"))

	hops := make([]TraceHop, 0, maxHops)

	for ttl := 1; ttl <= maxHops; ttl++ {
		select {
		case <-ctx.Done():
			return hops, ctx.Err()
		default:
		}

		hop := TraceHop{
			Hop:  ttl,
			RTTs: make([]time.Duration, 0, numProbes),
		}

		for p := 0; p < numProbes; p++ {
			rtt, responderAddr, reached, timedOut := probeTTL(ctx, destAddr, portNum, isIPv6, ttl, timeout)
			if timedOut || rtt == 0 {
				hop.Timeout = true
			} else {
				hop.RTTs = append(hop.RTTs, rtt)
				if responderAddr != nil && hop.Addr == nil {
					hop.Addr = responderAddr
				}
				if reached {
					hop.Reached = true
				}
			}
		}

		if hop.Addr != nil {
			hop.Hostname = lookupAddrBounded(ctx, hop.Addr.String(), 250*time.Millisecond)
		}

		hops = append(hops, hop)
		if onHop != nil {
			onHop(hop)
		}

		if hop.Reached {
			break
		}
	}

	return hops, nil
}

// ==================================================
// Resolution & Error Classification Helpers
// ==================================================

// lookupAddrBounded performs a time-bounded reverse PTR lookup so slow DNS does not stall hop streaming.
func lookupAddrBounded(ctx context.Context, rawAddr string, maxWait time.Duration) string {
	ipStr := rawAddr
	if host, _, err := net.SplitHostPort(rawAddr); err == nil {
		ipStr = host
	}
	lCtx, cancel := context.WithTimeout(ctx, maxWait)
	defer cancel()
	names, err := net.DefaultResolver.LookupAddr(lCtx, ipStr)
	if err != nil || len(names) == 0 {
		return ""
	}
	return names[0]
}

// classifyTracerouteDialError distinguishes target arrival (connection refused) from timeouts and intermediate TTL errors.
func classifyTracerouteDialError(err error) (reached, timedOut bool) {
	if err == nil {
		return true, false
	}
	if os.IsTimeout(err) || errors.Is(err, context.DeadlineExceeded) {
		return false, true
	}
	if utils.IsConnectionRefused(err) {
		return true, false
	}
	var sysErr *os.SyscallError
	if errors.As(err, &sysErr) {
		return false, false
	}
	lower := strings.ToLower(err.Error())
	if strings.Contains(lower, "refused") {
		return true, false
	}
	return false, false
}

// ==================================================
// ICMP & TTL Probe Helpers
// ==================================================

// parseTracerouteICMPReply checks whether an ICMP TimeExceeded or DestinationUnreachable packet
// embeds an original IPv4/IPv6 TCP header targeting dstPort.
func parseTracerouteICMPReply(buf []byte, isIPv6 bool, dstPort uint16) bool {
	icmpMsg := buf
	if !isIPv6 && len(buf) >= 20 && (buf[0]>>4) == 4 {
		ihl := int(buf[0]&0x0f) * 4
		if ihl < 20 || len(buf) < ihl+8 {
			return false
		}
		icmpMsg = buf[ihl:]
	}
	if len(icmpMsg) < 8 {
		return false
	}

	if !isIPv6 {
		// IPv4: TimeExceeded (11) or DestinationUnreachable (3)
		if icmpMsg[0] != 11 && icmpMsg[0] != 3 {
			return false
		}
		// Embedded IPv4 + 8 bytes of TCP header starts at icmpMsg[8:]
		emb := icmpMsg[8:]
		if len(emb) < 24 || (emb[0]>>4) != 4 {
			return false
		}
		embIHL := int(emb[0]&0x0f) * 4
		if embIHL < 20 || len(emb) < embIHL+4 {
			return false
		}
		embDstPort := binary.BigEndian.Uint16(emb[embIHL+2 : embIHL+4])
		return embDstPort == dstPort
	}

	// IPv6: TimeExceeded (3) or DestinationUnreachable (1)
	if icmpMsg[0] != 3 && icmpMsg[0] != 1 {
		return false
	}
	// Embedded IPv6 header is fixed at 40 bytes; destination port sits at bytes 2..4 of the embedded TCP header.
	emb := icmpMsg[8:]
	if len(emb) < 44 || (emb[0]>>4) != 6 {
		return false
	}
	embDstPort := binary.BigEndian.Uint16(emb[42:44])
	return embDstPort == dstPort
}

// probeTTL sends a TCP connect probe with a specific IP TTL/hop-limit set on the socket
// and listens best-effort for ICMP TimeExceeded/DestUnreachable from intermediate hops.
func probeTTL(ctx context.Context, targetAddr string, dstPort uint16, isIPv6 bool, ttl int, timeout time.Duration) (time.Duration, net.Addr, bool, bool) {
	network := "ip4:icmp"
	bindAddr := "0.0.0.0"
	tcpNet := "tcp4"
	if isIPv6 {
		network = "ip6:ipv6-icmp"
		bindAddr = "::"
		tcpNet = "tcp6"
	}

	icmpCh := make(chan net.Addr, 1)
	pc, pcErr := net.ListenPacket(network, bindAddr)
	if pcErr == nil {
		_ = pc.SetReadDeadline(time.Now().Add(timeout))
		go func() {
			buf := make([]byte, 1500)
			for {
				n, peer, err := pc.ReadFrom(buf)
				if err != nil {
					return
				}
				if parseTracerouteICMPReply(buf[:n], isIPv6, dstPort) {
					select {
					case icmpCh <- peer:
					default:
					}
					return
				}
			}
		}()
		defer func() { _ = pc.Close() }()
	}

	start := time.Now()
	dialer := &net.Dialer{
		Timeout: timeout,
		Control: func(network, address string, c syscall.RawConn) error {
			var controlErr error
			err := c.Control(func(fd uintptr) {
				controlErr = setSocketTTL(fd, isIPv6, ttl)
			})
			if err != nil {
				return err
			}
			return controlErr
		},
	}

	conn, err := dialer.DialContext(ctx, tcpNet, targetAddr)
	rtt := time.Since(start)

	if err == nil {
		remoteAddr := conn.RemoteAddr()
		_ = conn.Close()
		return rtt, remoteAddr, true, false
	}

	reached, timedOut := classifyTracerouteDialError(err)
	if timedOut {
		return 0, nil, false, true
	}

	// Allow a brief drain window for the async ICMP error packet to arrive after the TCP dial fails.
	var responderAddr net.Addr
	if pcErr == nil {
		select {
		case responderAddr = <-icmpCh:
		case <-time.After(15 * time.Millisecond):
		}
	}
	return rtt, responderAddr, reached, false
}

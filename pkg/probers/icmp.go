// File: pkg/probers/icmp.go
//
// Objectives:
//   - Execute Layer-3 ICMPv4 and ICMPv6 Echo Request/Reply probes with nanosecond RTT measurement.
//   - Support both privileged raw IP sockets and unprivileged Linux ICMP datagram sockets transparently.
//
// Core Components:
//   - ICMPOptions / ICMPing: Configuration and Pinger implementation for ICMP Echo probing.
//   - openICMPSocket: Privileged raw socket dialer with unprivileged Linux dgram fallback.
//   - parseICMPEchoReply: Wire-level validator stripping IPv4 headers and matching Type/Code/ID/Seq.
//   - computeChecksum: RFC 1071 one's-complement checksum calculator for ICMPv4 packets.
//
// Functionality & Data Flow:
//
//	ICMPOptions -> NewICMPing -> ICMPing.Ping(ctx) -> openICMPSocket (raw -> unprivileged fallback)
//	-> Build Echo Request (PID + atomic seq) -> WriteTo -> ReadFrom loop -> parseICMPEchoReply -> ProbeResult

package probers

import (
	"context"
	"encoding/binary"
	"fmt"
	"net"
	"net/netip"
	"os"
	"strings"
	"sync/atomic"
	"time"

	"github.com/edsilegx/netping/pkg/consts"
	"github.com/edsilegx/netping/pkg/utils"
)

// ==================================================
// Types & Configuration
// ==================================================

var icmpSeq uint32

// ICMPOptions configures an ICMPv4 or ICMPv6 Echo probe.
type ICMPOptions struct {
	IP      netip.Addr
	Timeout time.Duration
	UseIPv6 bool
}

// ICMPing implements Pinger for Layer-3 ICMP Echo probing.
type ICMPing struct {
	ip      netip.Addr
	timeout time.Duration
	useIPv6 bool
}

// ==================================================
// Constructor & Socket Helpers
// ==================================================

// NewICMPing creates a new ICMP prober.
func NewICMPing(opts ICMPOptions) ICMPing {
	return ICMPing{
		ip:      opts.IP,
		timeout: opts.Timeout,
		useIPv6: opts.UseIPv6 || opts.IP.Is6(),
	}
}

// openICMPSocket opens a privileged raw ICMP socket and falls back to an unprivileged ICMP datagram socket on failure.
func openICMPSocket(isIPv6 bool) (conn net.PacketConn, unprivileged bool, err error) {
	network := "ip4:icmp"
	bindAddr := "0.0.0.0"
	if isIPv6 {
		network = "ip6:ipv6-icmp"
		bindAddr = "::"
	}
	pc, err := net.ListenPacket(network, bindAddr)
	if err == nil {
		return pc, false, nil
	}
	unprivPC, unprivErr := listenUnprivilegedICMP(isIPv6)
	if unprivErr == nil {
		return unprivPC, true, nil
	}
	return nil, false, err
}

// parseICMPEchoReply validates an incoming ICMP Echo Reply packet's type, code, identifier (on raw sockets), and sequence.
func parseICMPEchoReply(buf []byte, isIPv6 bool, expectedPID, expectedSeq uint16, unprivileged bool) (ttl int, ok bool) {
	icmpMsg := buf
	// Privileged IPv4 raw sockets include the outer IPv4 header; extract TTL and strip IHL bytes.
	if !isIPv6 && !unprivileged && len(buf) >= 20 && (buf[0]>>4) == 4 {
		ihl := int(buf[0]&0x0f) * 4
		if ihl < 20 || len(buf) < ihl+8 {
			return 0, false
		}
		ttl = int(buf[8])
		icmpMsg = buf[ihl:]
	}
	if len(icmpMsg) < 8 {
		return 0, false
	}

	expectedType := byte(0) // IPv4 Echo Reply
	if isIPv6 {
		expectedType = byte(129) // IPv6 Echo Reply
	}
	if icmpMsg[0] != expectedType || icmpMsg[1] != 0 {
		return 0, false
	}

	replyID := binary.BigEndian.Uint16(icmpMsg[4:6])
	replySeq := binary.BigEndian.Uint16(icmpMsg[6:8])
	// Unprivileged Linux ICMP datagram sockets overwrite the Echo ID with a kernel-assigned port, so only check PID on raw sockets.
	if !unprivileged && replyID != expectedPID {
		return 0, false
	}
	if replySeq != expectedSeq {
		return 0, false
	}
	return ttl, true
}

// ==================================================
// Probe Execution
// ==================================================

// Ping sends an ICMP Echo Request and awaits a matching Echo Reply.
func (i ICMPing) Ping(ctx context.Context) ProbeResult {
	start := time.Now()
	timeout := i.timeout
	if timeout <= 0 {
		timeout = 2 * time.Second
	}

	pc, unprivileged, err := openICMPSocket(i.useIPv6)
	if err != nil {
		sockErr := fmt.Errorf("icmp socket open failed: %w", err)
		if utils.IsPermissionError(err) {
			sockErr = consts.WithExitCode(consts.ExitPermissionError, sockErr)
		}
		return ProbeResult{
			RTT: time.Since(start),
			Err: sockErr,
		}
	}
	defer func() { _ = pc.Close() }()

	deadline := time.Now().Add(timeout)
	if ctxDeadline, has := ctx.Deadline(); has && ctxDeadline.Before(deadline) {
		deadline = ctxDeadline
	}
	_ = pc.SetDeadline(deadline)
	// Unblock ReadFrom promptly if the parent context is cancelled before the socket deadline expires.
	stopWatch := context.AfterFunc(ctx, func() {
		_ = pc.SetReadDeadline(time.Now())
	})
	defer stopWatch()

	seq := uint16(atomic.AddUint32(&icmpSeq, 1) & 0xffff)
	// #nosec G115 -- PID masked to 16-bit ICMP identifier
	pid := uint16(os.Getpid()) & 0xffff

	icmpType := byte(8)
	if i.useIPv6 {
		icmpType = byte(128)
	}

	packet := make([]byte, 40)
	packet[0] = icmpType
	packet[1] = 0
	packet[2] = 0
	packet[3] = 0
	binary.BigEndian.PutUint16(packet[4:6], pid)
	binary.BigEndian.PutUint16(packet[6:8], seq)
	copy(packet[8:], []byte("netping ICMP echo probe payload"))

	// ICMPv4 requires software checksum calculation; ICMPv6 checksums are populated by the kernel.
	if !i.useIPv6 {
		csum := computeChecksum(packet)
		binary.BigEndian.PutUint16(packet[2:4], csum)
	}

	// Linux unprivileged SOCK_DGRAM ICMP sockets require a *net.UDPAddr destination rather than *net.IPAddr.
	var dstAddr net.Addr
	if unprivileged {
		dstAddr = &net.UDPAddr{IP: i.ip.AsSlice()}
	} else {
		dstAddr = &net.IPAddr{IP: i.ip.AsSlice()}
	}

	if _, err := pc.WriteTo(packet, dstAddr); err != nil {
		return ProbeResult{
			LocalAddr: pc.LocalAddr(),
			RTT:       time.Since(start),
			Err:       fmt.Errorf("icmp send failed: %w", err),
		}
	}

	reply := make([]byte, 1500)
	for {
		n, _, err := pc.ReadFrom(reply)
		rtt := time.Since(start)
		if err != nil {
			return ProbeResult{
				LocalAddr: pc.LocalAddr(),
				RTT:       rtt,
				Err:       err,
			}
		}

		if ttl, matched := parseICMPEchoReply(reply[:n], i.useIPv6, pid, seq, unprivileged); matched {
			var diagParts []string
			diagParts = append(diagParts, fmt.Sprintf("Seq: %d", seq))
			diagParts = append(diagParts, fmt.Sprintf("Bytes: %d", n))
			if ttl > 0 {
				diagParts = append(diagParts, fmt.Sprintf("TTL: %d", ttl))
			}
			return ProbeResult{
				LocalAddr:   pc.LocalAddr(),
				RTT:         rtt,
				Diagnostics: strings.Join(diagParts, ", "),
				Err:         nil,
			}
		}
	}
}

// ==================================================
// Checksum Helper
// ==================================================

// computeChecksum computes the RFC 1071 16-bit one's-complement checksum over data.
func computeChecksum(data []byte) uint16 {
	var sum uint32
	for i := 0; i < len(data)-1; i += 2 {
		sum += uint32(data[i])<<8 | uint32(data[i+1])
	}
	if len(data)%2 == 1 {
		sum += uint32(data[len(data)-1]) << 8
	}
	for sum > 0xffff {
		sum = (sum >> 16) + (sum & 0xffff)
	}
	return ^uint16(sum)
}

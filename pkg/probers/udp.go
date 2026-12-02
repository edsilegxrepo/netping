// File: pkg/probers/udp.go
//
// Objectives:
//   - Probe Layer-4 UDP reachability and round-trip latency with custom or protocol-appropriate payloads.
//   - Distinguish silent open/filtered UDP sockets from explicit ICMP Port Unreachable refusals.
//
// Core Components:
//   - UDPOptions: Target IP, port, timeout, dialer, and optional send/expect payload strings.
//   - UDPing: Pinger implementation sending UDP datagrams and evaluating replies or timeouts.
//
// Functionality & Data Flow:
//
//	UDPOptions -> NewUDPing -> UDPing.Ping(ctx) -> DialContext ("udp")
//	-> Write payload (custom / DNS root query on port 53 / generic banner) -> Read reply or handle timeout -> ProbeResult

package probers

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"time"
)

// ==================================================
// Types & Configuration
// ==================================================

const udp = "udp"

// UDPOptions configures a UDP datagram probe.
type UDPOptions struct {
	IP         netip.Addr
	Port       uint16
	Timeout    time.Duration
	Dialer     *net.Dialer
	SendData   string
	ExpectData string
}

// UDPing implements Pinger for UDP protocol.
type UDPing struct {
	dialer     *net.Dialer
	ip         netip.Addr
	port       uint16
	timeout    time.Duration
	sendData   string
	expectData string
}

// ==================================================
// Constructor & Helpers
// ==================================================

// NewUDPing constructs a new UDP prober.
func NewUDPing(opts UDPOptions) UDPing {
	d := opts.Dialer
	if d == nil {
		d = &net.Dialer{Timeout: opts.Timeout}
	}

	return UDPing{
		dialer:     d,
		ip:         opts.IP,
		port:       opts.Port,
		timeout:    opts.Timeout,
		sendData:   opts.SendData,
		expectData: opts.ExpectData,
	}
}

// address formats the target IP and port for UDP dialing.
func (u *UDPing) address() string {
	return net.JoinHostPort(u.ip.String(), strconv.Itoa(int(u.port)))
}

// ==================================================
// Probe Execution
// ==================================================

// Ping sends a UDP probe packet and measures RTT.
func (u UDPing) Ping(ctx context.Context) ProbeResult {
	start := time.Now()
	conn, err := u.dialer.DialContext(ctx, udp, u.address())
	if err != nil {
		return ProbeResult{
			RTT: time.Since(start),
			Err: err,
		}
	}
	defer func() { _ = conn.Close() }()

	payload := []byte(u.sendData)
	if len(payload) == 0 {
		if u.port == 53 {
			// Standard minimal DNS query header for "." root NS query
			payload = []byte{
				0x12, 0x34, // ID
				0x01, 0x00, // Flags: Standard query
				0x00, 0x01, // Questions: 1
				0x00, 0x00, // Answer RRs: 0
				0x00, 0x00, // Authority RRs: 0
				0x00, 0x00, // Additional RRs: 0
				0x00,       // Root label
				0x00, 0x01, // Type: A
				0x00, 0x01, // Class: IN
			}
		} else {
			payload = []byte("netping UDP probe packet\x00\x00\x00\x00\x00\x00\x00\x00")
		}
	}

	_ = conn.SetDeadline(time.Now().Add(u.timeout))

	if _, err := conn.Write(payload); err != nil {
		return ProbeResult{
			LocalAddr: conn.LocalAddr(),
			RTT:       time.Since(start),
			Err:       fmt.Errorf("udp write failed: %w", err),
		}
	}

	buf := make([]byte, 4096)
	n, err := conn.Read(buf)
	rtt := time.Since(start)

	if err != nil {
		// Require an actual response when probing DNS (port 53) or asserting ExpectData.
		if u.expectData != "" || u.port == 53 {
			return ProbeResult{
				LocalAddr: conn.LocalAddr(),
				RTT:       rtt,
				Err:       err,
			}
		}
		// For generic UDP probes without expected data, a read timeout indicates no ICMP Port Unreachable was received.
		if netErr, ok := err.(net.Error); ok && netErr.Timeout() {
			return ProbeResult{
				LocalAddr: conn.LocalAddr(),
				RTT:       rtt,
				Err:       nil,
			}
		}
		return ProbeResult{
			LocalAddr: conn.LocalAddr(),
			RTT:       rtt,
			Err:       err,
		}
	}

	if u.expectData != "" && !strings.Contains(string(buf[:n]), u.expectData) {
		return ProbeResult{
			LocalAddr: conn.LocalAddr(),
			RTT:       rtt,
			Err:       fmt.Errorf("expected %q, received %q", u.expectData, string(buf[:n])),
		}
	}

	return ProbeResult{
		LocalAddr: conn.LocalAddr(),
		RTT:       rtt,
		Err:       nil,
	}
}

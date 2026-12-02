// File: pkg/probers/ftp.go
//
// Objectives:
//   - Implement FTP and FTPS (implicit TLS 990 and explicit AUTH TLS on port 21)
//     probing with banner validation and RFC 2389 FEAT extension harvesting.
//
// Core Components:
//   - FTPOptions: Host/IP, port, implicit/explicit TLS flags, and dialer config.
//   - FTPing: Pinger implementation driving the FTP control channel handshake.
//   - readFTPResponse: Multi-line RFC 959 FTP control-reply reader.
//
// Functionality & Data Flow:
//   - NewFTPing defaults port 990 for implicit FTPS or 21 otherwise.
//   - Ping dials TCP or implicit TLS, validates the 220 welcome banner,
//     optionally negotiates AUTH TLS (234) and re-wraps the buffered reader over
//     the upgraded TLS connection, queries FEAT (211), and sends QUIT.

package probers

import (
	"bufio"
	"context"
	"crypto/tls"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"time"
)

// ============================================================================
// Types & Constructors
// ============================================================================

// FTPOptions holds configuration for the FTP/FTPS prober.
type FTPOptions struct {
	Hostname   string
	IP         netip.Addr
	Port       uint16
	UseTLS     bool // Implicit FTPS (port 990)
	StartTLS   bool // Explicit FTPS via AUTH TLS (port 21)
	SkipVerify bool
	TLSConfig  *tls.Config
	Timeout    time.Duration
	Dialer     *net.Dialer
}

// FTPing implements Pinger for FTP and FTPS protocols with FEAT harvesting and TLS dissection.
type FTPing struct {
	hostname   string
	ip         netip.Addr
	port       uint16
	useTLS     bool
	startTLS   bool
	skipVerify bool
	tlsConfig  *tls.Config
	timeout    time.Duration
	dialer     *net.Dialer
}

// NewFTPing constructs a new FTP/FTPS prober.
func NewFTPing(opts FTPOptions) *FTPing {
	port := opts.Port
	if port == 0 {
		if opts.UseTLS {
			port = 990
		} else {
			port = 21
		}
	}

	d := opts.Dialer
	if d == nil {
		d = &net.Dialer{Timeout: opts.Timeout}
	}

	return &FTPing{
		hostname:   opts.Hostname,
		ip:         opts.IP,
		port:       port,
		useTLS:     opts.UseTLS,
		startTLS:   opts.StartTLS,
		skipVerify: opts.SkipVerify,
		tlsConfig:  opts.TLSConfig,
		timeout:    opts.Timeout,
		dialer:     d,
	}
}

// ============================================================================
// Helpers
// ============================================================================

// readFTPResponse reads a standard FTP single-line or multi-line response (e.g. "220-..." followed by "220 ...").
func readFTPResponse(reader *bufio.Reader) (string, []string, error) {
	var lines []string
	var lastLine string

	for {
		line, err := reader.ReadString('\n')
		if err != nil {
			return lastLine, lines, err
		}
		trimmed := strings.TrimSpace(line)
		lines = append(lines, trimmed)
		lastLine = trimmed

		// RFC 959 terminates a reply when the 3-digit status code is followed by a space (or EOL).
		if len(trimmed) >= 4 && trimmed[3] == ' ' && (trimmed[0] >= '1' && trimmed[0] <= '5') {
			break
		}
		if len(trimmed) == 3 && (trimmed[0] >= '1' && trimmed[0] <= '5') {
			break
		}
	}

	return lastLine, lines, nil
}

// ============================================================================
// Core Probing Logic
// ============================================================================

// Ping connects to the FTP server, harvests the 220 banner, negotiates TLS/STARTTLS, queries FEAT capabilities, and measures RTT.
func (f *FTPing) Ping(ctx context.Context) ProbeResult {
	start := time.Now()

	targetHost := f.hostname
	if targetHost == "" {
		targetHost = f.ip.String()
	}
	addr := net.JoinHostPort(targetHost, strconv.Itoa(int(f.port)))

	var conn net.Conn
	var err error

	if f.useTLS {
		tlsConfig := buildProberTLSConfig(targetHost, f.skipVerify, f.tlsConfig)
		tlsDialer := &tls.Dialer{
			NetDialer: f.dialer,
			Config:    tlsConfig,
		}
		conn, err = tlsDialer.DialContext(ctx, "tcp", addr)
	} else {
		conn, err = f.dialer.DialContext(ctx, "tcp", addr)
	}

	if err != nil {
		return ProbeResult{
			RTT: time.Since(start),
			Err: err,
		}
	}
	defer func() { _ = conn.Close() }()

	_ = conn.SetDeadline(time.Now().Add(f.timeout))
	reader := bufio.NewReader(conn)

	var diagParts []string

	if f.useTLS {
		if tc, ok := conn.(*tls.Conn); ok {
			state := tc.ConnectionState()
			tlsVerName := tls.VersionName(state.Version)
			cipherName := tls.CipherSuiteName(state.CipherSuite)
			diagParts = append(diagParts, fmt.Sprintf("TLS: %s (%s)", tlsVerName, cipherName))
		}
	}

	// Read 220 Greeting Banner
	lastLine, _, err := readFTPResponse(reader)
	if err != nil {
		return ProbeResult{
			LocalAddr: conn.LocalAddr(),
			RTT:       time.Since(start),
			Err:       fmt.Errorf("failed to read ftp banner: %w", err),
		}
	}
	if !strings.HasPrefix(lastLine, "220") {
		return ProbeResult{
			LocalAddr: conn.LocalAddr(),
			RTT:       time.Since(start),
			Err:       fmt.Errorf("unexpected ftp banner: %q", lastLine),
		}
	}

	bannerText := strings.TrimSpace(strings.TrimPrefix(lastLine, "220"))
	if bannerText != "" {
		diagParts = append(diagParts, fmt.Sprintf("Banner: %s", bannerText))
	}

	// Explicit FTPS: send AUTH TLS if requested
	if f.startTLS && !f.useTLS {
		if _, err := conn.Write([]byte("AUTH TLS\r\n")); err != nil {
			return ProbeResult{
				LocalAddr: conn.LocalAddr(),
				RTT:       time.Since(start),
				Err:       fmt.Errorf("failed to send AUTH TLS: %w", err),
			}
		}

		resp, _, err := readFTPResponse(reader)
		if err != nil || !strings.HasPrefix(resp, "234") {
			return ProbeResult{
				LocalAddr: conn.LocalAddr(),
				RTT:       time.Since(start),
				Err:       fmt.Errorf("AUTH TLS rejected by server: %q", resp),
			}
		}

		tlsConn := tls.Client(conn, buildProberTLSConfig(targetHost, f.skipVerify, f.tlsConfig))
		if err := tlsConn.HandshakeContext(ctx); err != nil {
			return ProbeResult{
				LocalAddr: conn.LocalAddr(),
				RTT:       time.Since(start),
				Err:       fmt.Errorf("AUTH TLS handshake failed: %w", err),
			}
		}
		tlsState := tlsConn.ConnectionState()
		tlsName := tls.VersionName(tlsState.Version)
		cipherName := tls.CipherSuiteName(tlsState.CipherSuite)
		diagParts = append(diagParts, fmt.Sprintf("AUTH TLS: %s (%s)", tlsName, cipherName))

		// Replace reader/conn with the TLS-wrapped control channel so FEAT/QUIT run encrypted.
		reader = bufio.NewReader(tlsConn)
		conn = tlsConn
	}

	// Send FEAT command to harvest server feature extensions (RFC 2389)
	// Use half the probe timeout so an unsupported/stalled FEAT does not fail the whole probe.
	_ = conn.SetDeadline(time.Now().Add(f.timeout / 2))
	if _, err := conn.Write([]byte("FEAT\r\n")); err == nil {
		lastFeat, featLines, err := readFTPResponse(reader)
		if err == nil && strings.HasPrefix(lastFeat, "211") {
			var feats []string
			for _, fl := range featLines {
				flTrim := strings.TrimSpace(fl)
				if strings.HasPrefix(flTrim, "211") {
					continue
				}
				if flTrim != "" {
					feats = append(feats, flTrim)
				}
			}
			if len(feats) > 0 {
				if len(feats) > 5 {
					diagParts = append(diagParts, fmt.Sprintf("Features: %s (+%d more)", strings.Join(feats[:5], "|"), len(feats)-5))
				} else {
					diagParts = append(diagParts, fmt.Sprintf("Features: %s", strings.Join(feats, "|")))
				}
			}
		}
	}

	// Send QUIT to close cleanly
	_, _ = conn.Write([]byte("QUIT\r\n"))

	rtt := time.Since(start)

	return ProbeResult{
		LocalAddr:   conn.LocalAddr(),
		RTT:         rtt,
		Diagnostics: strings.Join(diagParts, ", "),
		Err:         nil,
	}
}

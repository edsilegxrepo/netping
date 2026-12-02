// File: pkg/probers/ws.go
//
// Objectives:
//   - Implement RFC 6455 WebSocket (WS/WSS) endpoint probing by completing the
//     HTTP/1.1 Upgrade handshake and exercising control-frame Ping/Pong round-trip.
//
// Core Components:
//   - WSOptions: Target host/IP, port, TLS settings, timeout, and dialer config.
//   - WSing: Pinger implementation managing raw TCP/TLS WebSocket framing.
//
// Functionality & Data Flow:
//   - NewWSing initializes default ports (443 for WSS, 80 for WS) and dialer.
//   - Ping rejects CRLF characters in the target Host, dials TCP or TLS, sends
//     an HTTP/1.1 Upgrade request with a random Sec-WebSocket-Key, verifies 101
//     Switching Protocols, transmits a masked Ping (0x89) control frame, and
//     reads the server's Pong (0x0A) frame header.

package probers

import (
	"bufio"
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/base64"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"time"
)

// ============================================================================
// Types & Constructors
// ============================================================================

// WSOptions configures a WebSocket (WS/WSS) prober instance.
type WSOptions struct {
	Hostname   string
	IP         netip.Addr
	Port       uint16
	UseTLS     bool
	SkipVerify bool
	TLSConfig  *tls.Config
	Timeout    time.Duration
	Dialer     *net.Dialer
}

// WSing implements Pinger for WebSocket (RFC 6455) upgrade and Ping/Pong frame validation.
type WSing struct {
	hostname   string
	ip         netip.Addr
	port       uint16
	useTLS     bool
	skipVerify bool
	tlsConfig  *tls.Config
	timeout    time.Duration
	dialer     *net.Dialer
}

// NewWSing constructs a new WebSocket prober.
func NewWSing(opts WSOptions) *WSing {
	port := opts.Port
	if port == 0 {
		if opts.UseTLS {
			port = 443
		} else {
			port = 80
		}
	}

	d := opts.Dialer
	if d == nil {
		d = &net.Dialer{Timeout: opts.Timeout}
	}

	return &WSing{
		hostname:   opts.Hostname,
		ip:         opts.IP,
		port:       port,
		useTLS:     opts.UseTLS,
		skipVerify: opts.SkipVerify,
		tlsConfig:  opts.TLSConfig,
		timeout:    opts.Timeout,
		dialer:     d,
	}
}

// ============================================================================
// Core Probing Logic
// ============================================================================

// Ping connects, completes the RFC 6455 WebSocket upgrade, sends a Ping frame, and waits for a Pong frame.
func (w *WSing) Ping(ctx context.Context) ProbeResult {
	start := time.Now()

	targetHost := w.hostname
	if targetHost == "" {
		targetHost = w.ip.String()
	}
	addr := net.JoinHostPort(targetHost, strconv.Itoa(int(w.port)))

	// Reject CRLF header injection in target Host value before dialing.
	if strings.ContainsAny(addr, "\r\n") || strings.ContainsAny(w.hostname, "\r\n") {
		return ProbeResult{
			RTT: time.Since(start),
			Err: fmt.Errorf("invalid characters in websocket target address"),
		}
	}

	var conn net.Conn
	var err error

	if w.useTLS {
		tlsConfig := buildProberTLSConfig(targetHost, w.skipVerify, w.tlsConfig)
		tlsDialer := &tls.Dialer{
			NetDialer: w.dialer,
			Config:    tlsConfig,
		}
		conn, err = tlsDialer.DialContext(ctx, "tcp", addr)
	} else {
		conn, err = w.dialer.DialContext(ctx, "tcp", addr)
	}

	if err != nil {
		return ProbeResult{
			RTT: time.Since(start),
			Err: err,
		}
	}
	defer func() { _ = conn.Close() }()

	_ = conn.SetDeadline(time.Now().Add(w.timeout))

	// Generate random 16-byte Sec-WebSocket-Key
	keyBytes := make([]byte, 16)
	_, _ = rand.Read(keyBytes)
	wsKey := base64.StdEncoding.EncodeToString(keyBytes)

	// Send HTTP 1.1 WebSocket Upgrade request
	req := fmt.Sprintf(
		"GET / HTTP/1.1\r\n"+
			"Host: %s\r\n"+
			"Upgrade: websocket\r\n"+
			"Connection: Upgrade\r\n"+
			"Sec-WebSocket-Key: %s\r\n"+
			"Sec-WebSocket-Version: 13\r\n\r\n",
		addr, wsKey,
	)

	if _, err := conn.Write([]byte(req)); err != nil {
		return ProbeResult{
			LocalAddr: conn.LocalAddr(),
			RTT:       time.Since(start),
			Err:       fmt.Errorf("websocket upgrade write failed: %w", err),
		}
	}

	// Read HTTP 101 Switching Protocols response
	reader := bufio.NewReader(conn)
	resp, err := http.ReadResponse(reader, nil)
	if err != nil {
		return ProbeResult{
			LocalAddr: conn.LocalAddr(),
			RTT:       time.Since(start),
			Err:       fmt.Errorf("websocket upgrade response failed: %w", err),
		}
	}
	if resp.Body != nil {
		defer func() { _ = resp.Body.Close() }()
	}

	if resp.StatusCode != http.StatusSwitchingProtocols {
		return ProbeResult{
			LocalAddr:  conn.LocalAddr(),
			RTT:        time.Since(start),
			HTTPStatus: resp.StatusCode,
			Err:        fmt.Errorf("websocket upgrade rejected with status %d %s", resp.StatusCode, resp.Status),
		}
	}

	// Send RFC 6455 Masked Ping Frame (Opcode 0x9) using fresh CSPRNG masking key.
	maskKey := make([]byte, 4)
	if _, err := rand.Read(maskKey); err != nil {
		return ProbeResult{
			LocalAddr: conn.LocalAddr(),
			RTT:       time.Since(start),
			Err:       fmt.Errorf("failed generating websocket mask key: %w", err),
		}
	}
	pingPayload := []byte("PING")
	maskedPayload := make([]byte, 4)
	for i := 0; i < 4; i++ {
		maskedPayload[i] = pingPayload[i] ^ maskKey[i%4]
	}

	// RFC 6455 frame header: FIN=1 + Opcode=0x9 (Ping) -> 0x89; MASK=1 + len=4 -> 0x84.
	frame := []byte{0x89, 0x84}
	frame = append(frame, maskKey...)
	frame = append(frame, maskedPayload...)

	if _, err := conn.Write(frame); err != nil {
		return ProbeResult{
			LocalAddr:  conn.LocalAddr(),
			RTT:        time.Since(start),
			HTTPStatus: resp.StatusCode,
			Err:        fmt.Errorf("failed to send websocket ping frame: %w", err),
		}
	}

	// Read Pong frame (Opcode 0xA)
	header := make([]byte, 2)
	if _, err := io.ReadFull(reader, header); err != nil {
		return ProbeResult{
			LocalAddr:  conn.LocalAddr(),
			RTT:        time.Since(start),
			HTTPStatus: resp.StatusCode,
			Err:        fmt.Errorf("failed to read websocket pong frame: %w", err),
		}
	}

	opcode := header[0] & 0x0f

	var diags []string
	diags = append(diags, fmt.Sprintf("Upgrade: %d %s", resp.StatusCode, http.StatusText(resp.StatusCode)))
	if opcode == 0x0a {
		diags = append(diags, "Frame: Pong (0xA)")
	} else {
		diags = append(diags, fmt.Sprintf("Frame: Opcode 0x%x", opcode))
	}
	if w.useTLS {
		if tlsConn, ok := conn.(*tls.Conn); ok {
			state := tlsConn.ConnectionState()
			diags = append(diags, fmt.Sprintf("TLS: %s (%s)", tls.VersionName(state.Version), tls.CipherSuiteName(state.CipherSuite)))
		}
	}
	if srv := resp.Header.Get("Server"); srv != "" {
		diags = append(diags, fmt.Sprintf("Server: %s", srv))
	}

	return ProbeResult{
		LocalAddr:   conn.LocalAddr(),
		RTT:         time.Since(start),
		HTTPStatus:  resp.StatusCode,
		Diagnostics: strings.Join(diags, ", "),
		Err:         nil,
	}
}

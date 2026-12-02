// File: pkg/probers/grpc.go
//
// Objectives:
//   - Implement lightweight gRPC Health Checking Protocol (grpc.health.v1.Health/Check)
//     probing over HTTP/2 without requiring generated protobuf stubs.
//
// Core Components:
//   - GRPCOptions: Endpoint, TLS, timeout, and dialer configuration.
//   - GRPCing: Pinger implementation executing unary gRPC health checks.
//   - grpcStatusName: Maps numeric grpc-status codes to canonical status names.
//
// Functionality & Data Flow:
//   - NewGRPCing sets default ports (443 TLS / 50051 plaintext), pins dialing
//     to opts.IP when provided, and configures an HTTP/2-capable http.Client.
//   - Ping posts an empty 5-byte gRPC frame to /grpc.health.v1.Health/Check,
//     drains the body so net/http populates HTTP/2 trailers, extracts grpc-status
//     and grpc-message headers/trailers, and flags UNAVAILABLE (14) as an error.

package probers

import (
	"bytes"
	"context"
	"crypto/tls"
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

// GRPCOptions configures a gRPC health-check prober instance.
type GRPCOptions struct {
	Hostname   string
	IP         netip.Addr
	Port       uint16
	UseTLS     bool
	SkipVerify bool
	TLSConfig  *tls.Config
	Timeout    time.Duration
	Dialer     *net.Dialer
}

// GRPCing implements Pinger for gRPC service health checks.
type GRPCing struct {
	client  *http.Client
	url     string
	timeout time.Duration
}

// NewGRPCing constructs a new gRPC health check prober.
func NewGRPCing(opts GRPCOptions) *GRPCing {
	port := opts.Port
	if port == 0 {
		if opts.UseTLS {
			port = 443
		} else {
			port = 50051
		}
	}

	target := opts.Hostname
	if target == "" {
		target = opts.IP.String()
	}

	scheme := "http"
	if opts.UseTLS {
		scheme = "https"
	}

	hostPort := net.JoinHostPort(target, strconv.Itoa(int(port)))
	endpointURL := fmt.Sprintf("%s://%s/grpc.health.v1.Health/Check", scheme, hostPort)

	baseDialer := opts.Dialer
	if baseDialer == nil {
		baseDialer = &net.Dialer{Timeout: opts.Timeout}
	}
	// Pin TCP connection to pre-resolved IP while keeping Host/SNI targeting opts.Hostname.
	dialContext := func(ctx context.Context, network, addr string) (net.Conn, error) {
		if opts.IP.IsValid() {
			addr = net.JoinHostPort(opts.IP.String(), strconv.Itoa(int(port)))
		}
		return baseDialer.DialContext(ctx, network, addr)
	}

	tlsCfg := &tls.Config{
		// #nosec G402 -- user-configurable TLS verification flag for gRPC probing
		// nosemgrep: problem-based-packs.insecure-transport.go-stdlib.bypass-tls-verification.bypass-tls-verification -- user-configurable TLS verification flag
		InsecureSkipVerify: opts.SkipVerify,
		ServerName:         opts.Hostname,
		MinVersion:         tls.VersionTLS12,
	}
	if opts.TLSConfig != nil {
		tlsCfg = opts.TLSConfig.Clone()
		if tlsCfg.ServerName == "" {
			tlsCfg.ServerName = opts.Hostname
		}
		if opts.SkipVerify {
			// #nosec G402 -- explicit user opt-in via --tls-skip-verify
			tlsCfg.InsecureSkipVerify = true
		}
	}

	tr := &http.Transport{
		ForceAttemptHTTP2: opts.UseTLS,
		DisableKeepAlives: true,
		TLSClientConfig:   tlsCfg,
		DialContext:       dialContext,
	}

	client := &http.Client{
		Transport: tr,
		Timeout:   opts.Timeout,
	}

	return &GRPCing{
		client:  client,
		url:     endpointURL,
		timeout: opts.Timeout,
	}
}

// ============================================================================
// Core Probing Logic
// ============================================================================

// Ping sends a gRPC Health/Check request and measures latency.
func (g *GRPCing) Ping(ctx context.Context) ProbeResult {
	start := time.Now()

	// Empty gRPC length-prefixed frame (5 bytes: 0 compression, 0 length).
	frame := []byte{0, 0, 0, 0, 0}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, g.url, bytes.NewReader(frame))
	if err != nil {
		return ProbeResult{Err: err}
	}
	req.Header.Set("Content-Type", "application/grpc")
	req.Header.Set("TE", "trailers")

	resp, err := g.client.Do(req)
	if err != nil {
		return ProbeResult{
			RTT: time.Since(start),
			Err: err,
		}
	}
	defer func() { _ = resp.Body.Close() }()

	// Drain response body to EOF so HTTP/2 trailers are populated by net/http.
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64*1024))
	rtt := time.Since(start)

	grpcStatus := resp.Header.Get("grpc-status")
	if grpcStatus == "" {
		grpcStatus = resp.Trailer.Get("grpc-status")
	}

	var diags []string
	if grpcStatus != "" {
		diags = append(diags, fmt.Sprintf("gRPC: %s (%s)", grpcStatus, grpcStatusName(grpcStatus)))
	} else {
		diags = append(diags, fmt.Sprintf("HTTP: %d %s", resp.StatusCode, resp.Proto))
	}

	grpcMsg := resp.Header.Get("grpc-message")
	if grpcMsg == "" {
		grpcMsg = resp.Trailer.Get("grpc-message")
	}
	if grpcMsg != "" {
		diags = append(diags, fmt.Sprintf("Msg: %q", grpcMsg))
	}

	if resp.TLS != nil {
		diags = append(diags, fmt.Sprintf("TLS: %s (%s)", tls.VersionName(resp.TLS.Version), tls.CipherSuiteName(resp.TLS.CipherSuite)))
	}

	if srv := resp.Header.Get("Server"); srv != "" {
		diags = append(diags, fmt.Sprintf("Server: %s", srv))
	}

	var probeErr error
	if grpcStatus == "14" { // UNAVAILABLE
		probeErr = fmt.Errorf("grpc service unavailable: %s", grpcStatus)
	}

	return ProbeResult{
		RTT:         rtt,
		HTTPStatus:  resp.StatusCode,
		Diagnostics: strings.Join(diags, ", "),
		Err:         probeErr,
	}
}

// ============================================================================
// Helpers
// ============================================================================

// grpcStatusName maps a decimal gRPC status code string to its canonical enum name.
func grpcStatusName(code string) string {
	switch code {
	case "0":
		return "OK"
	case "1":
		return "CANCELLED"
	case "2":
		return "UNKNOWN"
	case "3":
		return "INVALID_ARGUMENT"
	case "4":
		return "DEADLINE_EXCEEDED"
	case "5":
		return "NOT_FOUND"
	case "6":
		return "ALREADY_EXISTS"
	case "7":
		return "PERMISSION_DENIED"
	case "8":
		return "RESOURCE_EXHAUSTED"
	case "9":
		return "FAILED_PRECONDITION"
	case "10":
		return "ABORTED"
	case "11":
		return "OUT_OF_RANGE"
	case "12":
		return "UNIMPLEMENTED"
	case "13":
		return "INTERNAL"
	case "14":
		return "UNAVAILABLE"
	case "15":
		return "DATA_LOSS"
	case "16":
		return "UNAUTHENTICATED"
	default:
		return "CODE_" + code
	}
}

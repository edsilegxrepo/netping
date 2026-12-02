// File: pkg/probers/winrm.go
//
// Objectives:
//   - Probe Windows Remote Management (WinRM / WS-Management) HTTP and HTTPS endpoints
//     on standard ports 5985 (HTTP) and 5986 (HTTPS).
//   - Send an unauthenticated WS-Management `Identify` SOAP 1.2 envelope and classify both
//     200 OK XML metadata and 401 `WWW-Authenticate` challenges as live service indicators.
//
// Core Components:
//   - wsmanIdentifyRequest: Standard DMTF WS-Management Identify SOAP request payload.
//   - WinRMOptions / WinRMing / WSManIdentifyResponse: Prober options, Pinger, and XML schema.
//   - Ping / buildTargetURL: Traced SOAP POST execution and `/wsman` endpoint resolution.
//   - parseDiagnostics / containsString: XML identity extraction, AuthScheme deduplication,
//     Server header reporting, and TLS telemetry formatting.
//
// Functionality & Data Flow:
//   1. `NewWinRMing` defaults ports (5986 if `UseTLS`, else 5985), timeout (5s), and a
//      non-keepalive HTTP client capped at 3 redirects with optional IP-pinned dialing.
//   2. `Ping` POSTs `wsmanIdentifyRequest` (`application/soap+xml;charset=UTF-8`) to `/wsman`
//      and accepts HTTP 200 or 401 (auth challenge) as operational responses.
//   3. `parseDiagnostics` extracts vendor/OS/protocol versions, `SecurityProfiles`, unique
//      `WWW-Authenticate` schemes, `Server` banner, and TLS details.

// Package probers implements network and application-layer diagnostic probers for netping.
package probers

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/xml"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptrace"
	"net/netip"
	"net/url"
	"strings"
	"time"

	"github.com/edsilegx/netping/pkg/consts"
)

// ==================================================
// Protocol Constants, Options & Schemas
// ==================================================

// Standard WS-Management Identify SOAP request envelope
const wsmanIdentifyRequest = `<?xml version="1.0" encoding="UTF-8"?>
<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope" xmlns:wsmid="http://schemas.dmtf.org/wbem/wsman/identity/1/wsmanidentity.xsd">
  <s:Header/>
  <s:Body>
    <wsmid:Identify/>
  </s:Body>
</s:Envelope>`

// WinRMOptions defines configuration parameters for the WinRM prober.
type WinRMOptions struct {
	Hostname   string
	IP         netip.Addr
	Port       uint16
	UseTLS     bool
	URI        string
	Timeout    time.Duration
	SkipVerify bool
	TLSConfig  *tls.Config
	Dialer     *net.Dialer
	UseIPv4    bool
	UseIPv6    bool
}

// WinRMing implements probers.Pinger for Windows Remote Management (WS-Management).
type WinRMing struct {
	hostname   string
	ip         netip.Addr
	port       uint16
	useTLS     bool
	uri        string
	timeout    time.Duration
	tlsConfig  *tls.Config
	dialer     *net.Dialer
	transport  *http.Transport
	httpClient *http.Client
}

// WSManIdentifyResponse captures the XML schema for WS-Management identify responses.
type WSManIdentifyResponse struct {
	XMLName          xml.Name `xml:"Envelope"`
	ProtocolVersion  string   `xml:"Body>IdentifyResponse>ProtocolVersion"`
	ProductVendor    string   `xml:"Body>IdentifyResponse>ProductVendor"`
	ProductVersion   string   `xml:"Body>IdentifyResponse>ProductVersion"`
	SecurityProfiles []string `xml:"Body>IdentifyResponse>SecurityProfiles>SecurityProfileName"`
}

// ==================================================
// Constructor & Probe Execution
// ==================================================

// NewWinRMing constructs an initialized WinRMing prober.
func NewWinRMing(opts WinRMOptions) *WinRMing {
	port := opts.Port
	if port == 0 {
		if opts.UseTLS {
			port = 5986
		} else {
			port = 5985
		}
	}
	timeout := opts.Timeout
	if timeout <= 0 {
		timeout = 5 * time.Second
	}
	tlsConfig := buildProberTLSConfig(opts.Hostname, opts.SkipVerify, opts.TLSConfig)
	dialer := opts.Dialer
	if dialer == nil {
		dialer = &net.Dialer{
			Timeout: timeout,
		}
	}

	w := &WinRMing{
		hostname:  opts.Hostname,
		ip:        opts.IP,
		port:      port,
		useTLS:    opts.UseTLS,
		uri:       opts.URI,
		timeout:   timeout,
		tlsConfig: tlsConfig,
		dialer:    dialer,
	}
	w.transport = &http.Transport{
		Proxy:                 nil,
		DisableKeepAlives:     true,
		ForceAttemptHTTP2:     true,
		TLSClientConfig:       w.tlsConfig.Clone(),
		ResponseHeaderTimeout: w.timeout,
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			dialAddr := addr
			if w.ip.IsValid() {
				dialAddr = net.JoinHostPort(w.ip.String(), fmt.Sprintf("%d", w.port))
			}
			return w.dialer.DialContext(ctx, network, dialAddr)
		},
	}
	w.httpClient = &http.Client{
		Transport: w.transport,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 3 {
				return fmt.Errorf("stopped after 3 redirects")
			}
			return nil
		},
	}
	return w
}

// Ping executes the WinRM WS-Management diagnostic probe.
func (w *WinRMing) Ping(ctx context.Context) ProbeResult {
	start := time.Now()

	reqURL, err := w.buildTargetURL()
	if err != nil {
		return ProbeResult{RTT: time.Since(start), Err: fmt.Errorf("invalid winrm target url: %w", err)}
	}

	tc := NewHTTPTraceCollector(start)

	reqCtx, cancel := context.WithTimeout(ctx, w.timeout)
	defer cancel()

	bodyReader := bytes.NewReader([]byte(wsmanIdentifyRequest))
	httpReq, err := http.NewRequestWithContext(httptrace.WithClientTrace(reqCtx, tc.ClientTrace()), http.MethodPost, reqURL.String(), bodyReader)
	if err != nil {
		return ProbeResult{RTT: time.Since(start), Err: fmt.Errorf("failed to create winrm http request: %w", err)}
	}

	httpReq.Header.Set("Content-Type", "application/soap+xml;charset=UTF-8")
	httpReq.Header.Set("User-Agent", consts.DefaultUserAgent("winrm"))

	resp, err := w.httpClient.Do(httpReq)
	rtt := time.Since(start)
	snap := tc.Snapshot()

	if err != nil {
		return ProbeResult{
			LocalAddr:  snap.LocalAddr,
			RTT:        rtt,
			DNSTime:    snap.DNSTime,
			TCPTime:    snap.TCPTime,
			TLSTime:    snap.TLSTime,
			TTFB:       snap.TTFB,
			CertExpiry: snap.CertExpiry,
			Err:        err,
		}
	}
	defer func() { _ = resp.Body.Close() }()

	bodyBytes, err := io.ReadAll(io.LimitReader(resp.Body, 512*1024))
	if err != nil && err != io.EOF {
		return ProbeResult{
			LocalAddr:  snap.LocalAddr,
			RTT:        rtt,
			HTTPStatus: resp.StatusCode,
			DNSTime:    snap.DNSTime,
			TCPTime:    snap.TCPTime,
			TLSTime:    snap.TLSTime,
			TTFB:       snap.TTFB,
			CertExpiry: snap.CertExpiry,
			Err:        fmt.Errorf("failed to read winrm response body: %w", err),
		}
	}

	// Status 200 OK or 401 Unauthorized (with WWW-Authenticate challenge) indicates a live, responding WinRM service
	if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusUnauthorized {
		return ProbeResult{
			LocalAddr:  snap.LocalAddr,
			RTT:        rtt,
			HTTPStatus: resp.StatusCode,
			DNSTime:    snap.DNSTime,
			TCPTime:    snap.TCPTime,
			TLSTime:    snap.TLSTime,
			TTFB:       snap.TTFB,
			CertExpiry: snap.CertExpiry,
			Err:        fmt.Errorf("winrm endpoint returned unexpected HTTP status %d %s", resp.StatusCode, resp.Status),
		}
	}

	var tlsState *tls.ConnectionState
	if snap.HasTLSState {
		st := snap.TLSState
		tlsState = &st
	}
	diags := w.parseDiagnostics(resp, bodyBytes, tlsState)

	return ProbeResult{
		LocalAddr:   snap.LocalAddr,
		RTT:         rtt,
		HTTPStatus:  resp.StatusCode,
		Diagnostics: diags,
		DNSTime:     snap.DNSTime,
		TCPTime:     snap.TCPTime,
		TLSTime:     snap.TLSTime,
		TTFB:        snap.TTFB,
		CertExpiry:  snap.CertExpiry,
		Err:         nil,
	}
}

// buildTargetURL constructs the canonical WinRM HTTP/HTTPS URL.
func (w *WinRMing) buildTargetURL() (*url.URL, error) {
	parsed, err := parseOrBuildHTTPURL(w.uri, w.hostname, w.ip, w.port, !w.useTLS, 80, 443)
	if err != nil {
		return nil, fmt.Errorf("winrm url: %w", err)
	}

	if parsed.Path == "" || parsed.Path == "/" {
		parsed.Path = "/wsman"
	}

	return parsed, nil
}

// ==================================================
// Diagnostics & Helpers
// ==================================================

// parseDiagnostics parses WS-Management XML and HTTP headers into structured diagnostic lines.
func (w *WinRMing) parseDiagnostics(resp *http.Response, body []byte, tlsState *tls.ConnectionState) string {
	var lines []string

	// 1. Check for XML IdentifyResponse
	var identify WSManIdentifyResponse
	if err := xml.Unmarshal(body, &identify); err == nil && (identify.ProductVendor != "" || identify.ProductVersion != "") {
		if identify.ProductVendor != "" {
			lines = append(lines, fmt.Sprintf("Vendor: %s", identify.ProductVendor))
		}
		if identify.ProductVersion != "" {
			lines = append(lines, fmt.Sprintf("ProductVersion: %s", identify.ProductVersion))
		}
		if identify.ProtocolVersion != "" {
			lines = append(lines, fmt.Sprintf("ProtocolVersion: %s", identify.ProtocolVersion))
		}
		if len(identify.SecurityProfiles) > 0 {
			lines = append(lines, fmt.Sprintf("SecurityProfiles: %s", strings.Join(identify.SecurityProfiles, ", ")))
		}
	}

	// 2. Extract Auth Schemes from WWW-Authenticate headers
	authHeaders := resp.Header.Values("WWW-Authenticate")
	if len(authHeaders) > 0 {
		var schemes []string
		for _, hdr := range authHeaders {
			for _, part := range strings.Split(hdr, ",") {
				fields := strings.Fields(strings.TrimSpace(part))
				if len(fields) > 0 {
					scheme := fields[0]
					if !containsString(schemes, scheme) {
						schemes = append(schemes, scheme)
					}
				}
			}
		}
		if len(schemes) > 0 {
			lines = append(lines, fmt.Sprintf("AuthSchemes: %s", strings.Join(schemes, ", ")))
		}
	}

	// 3. Server Header
	if srv := resp.Header.Get("Server"); srv != "" {
		lines = append(lines, fmt.Sprintf("Server: %s", srv))
	}

	// 4. TLS Security Info
	lines = appendTLSKVDiags(lines, tlsState)

	return strings.Join(lines, " | ")
}

// containsString performs a case-insensitive membership check for val in slice.
func containsString(slice []string, val string) bool {
	for _, s := range slice {
		if strings.EqualFold(s, val) {
			return true
		}
	}
	return false
}

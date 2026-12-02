// File: pkg/probers/o365.go
//
// Objectives:
//   - Implement Microsoft 365 / Exchange Online / Microsoft Graph / Entra ID
//     Front Door health probing over HTTPS with httptrace phase timings.
//
// Core Components:
//   - O365Options: Target endpoint, TLS, timeout, and dialer configuration.
//   - O365ing: Pinger implementation selecting service-specific unauthenticated
//     metadata/autodiscover paths and harvesting Exchange/Graph headers.
//
// Functionality & Data Flow:
//   - NewO365ing defaults to outlook.office365.com:443, chooses the appropriate
//     unauthenticated probe path (/v1.0/$metadata for Graph, OIDC discovery for
//     login.microsoftonline.com, or Autodiscover JSON otherwise), and disables
//     keep-alives and redirects.
//   - Ping traces DNS/TCP/TLS timings via HTTPTraceCollector, discards up to
//     4 KiB of response body, and extracts TLS, Server, X-FEServer,
//     X-CalculatedBETarget, request-id, and certificate expiry diagnostics.

package probers

import (
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptrace"
	"net/netip"
	"strings"
	"time"

	"github.com/edsilegx/netping/pkg/consts"
)

// ============================================================================
// Types & Constructors
// ============================================================================

// O365Options configures a Microsoft 365 service endpoint prober instance.
type O365Options struct {
	Hostname   string
	IP         netip.Addr
	Port       uint16
	SkipVerify bool
	TLSConfig  *tls.Config
	Timeout    time.Duration
	Dialer     *net.Dialer
}

// O365ing implements Pinger for Microsoft 365 / Exchange Online / Graph Front Door service health probing.
type O365ing struct {
	hostname   string
	ip         netip.Addr
	port       uint16
	timeout    time.Duration
	url        string
	httpClient *http.Client
}

// NewO365ing constructs a new Microsoft 365 service endpoint prober.
func NewO365ing(opts O365Options) *O365ing {
	port := opts.Port
	if port == 0 {
		port = 443
	}

	target := opts.Hostname
	if target == "" {
		if opts.IP.IsValid() {
			target = opts.IP.String()
		} else {
			target = "outlook.office365.com"
		}
	}

	suffix := "/autodiscover/autodiscover.json/v1.0"
	switch {
	case strings.Contains(target, "graph.microsoft.com"):
		suffix = "/v1.0/$metadata"
	case strings.Contains(target, "login.microsoftonline.com"):
		suffix = "/common/v2.0/.well-known/openid-configuration"
	}
	targetURL := buildHTTPTargetURL("https", target, port, true, suffix)

	dialContext := (&net.Dialer{Timeout: opts.Timeout}).DialContext
	if opts.Dialer != nil {
		dialContext = opts.Dialer.DialContext
	}

	tr := &http.Transport{
		DisableKeepAlives: true,
		TLSClientConfig:   buildProberTLSConfig(opts.Hostname, opts.SkipVerify, opts.TLSConfig),
		DialContext:       dialContext,
	}

	client := &http.Client{
		Transport: tr,
		Timeout:   opts.Timeout,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}

	return &O365ing{
		hostname:   target,
		ip:         opts.IP,
		port:       port,
		timeout:    opts.Timeout,
		url:        targetURL,
		httpClient: client,
	}
}

// ============================================================================
// Core Probing Logic
// ============================================================================

// Ping executes an unauthenticated HTTP GET request against Microsoft 365 Front Door and measures timing breakdown.
func (o *O365ing) Ping(ctx context.Context) ProbeResult {
	start := time.Now()
	tc := NewHTTPTraceCollector(start)

	reqCtx := httptrace.WithClientTrace(ctx, tc.ClientTrace())
	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, o.url, nil)
	if err != nil {
		return ProbeResult{Err: err}
	}
	req.Header.Set("User-Agent", consts.DefaultUserAgent("o365"))
	req.Header.Set("Accept", "*/*")

	start = time.Now()
	resp, err := o.httpClient.Do(req)
	rtt := time.Since(start)
	snap := tc.Snapshot()
	if err != nil {
		return ProbeResult{
			LocalAddr: snap.LocalAddr,
			RTT:       rtt,
			Err:       err,
		}
	}
	defer func() { _ = resp.Body.Close() }()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))

	dnsTime := snap.DNSTime
	tcpTime := snap.TCPTime
	tlsTime := snap.TLSTime

	var certExpiry time.Time
	if resp.TLS != nil && len(resp.TLS.PeerCertificates) > 0 {
		certExpiry = resp.TLS.PeerCertificates[0].NotAfter
	}

	var diagParts []string
	diagParts = append(diagParts, fmt.Sprintf("HTTP: %d %s", resp.StatusCode, http.StatusText(resp.StatusCode)))

	if resp.TLS != nil {
		diagParts = append(diagParts, fmt.Sprintf("TLS: %s (%s)", tls.VersionName(resp.TLS.Version), tls.CipherSuiteName(resp.TLS.CipherSuite)))
	}

	if srv := resp.Header.Get("Server"); srv != "" {
		diagParts = append(diagParts, fmt.Sprintf("Server: %s", srv))
	}
	if fe := resp.Header.Get("X-FEServer"); fe != "" {
		diagParts = append(diagParts, fmt.Sprintf("FE: %s", fe))
	} else if be := resp.Header.Get("X-CalculatedBETarget"); be != "" {
		diagParts = append(diagParts, fmt.Sprintf("BE: %s", be))
	} else if reqId := resp.Header.Get("request-id"); reqId != "" {
		diagParts = append(diagParts, fmt.Sprintf("ReqID: %s", reqId))
	}

	if !certExpiry.IsZero() {
		days := int(time.Until(certExpiry).Hours() / 24)
		if days > 0 {
			diagParts = append(diagParts, fmt.Sprintf("Cert: %dd left", days))
		}
	}

	return ProbeResult{
		LocalAddr:   snap.LocalAddr,
		RTT:         rtt,
		DNSTime:     dnsTime,
		TCPTime:     tcpTime,
		TLSTime:     tlsTime,
		HTTPStatus:  resp.StatusCode,
		CertExpiry:  certExpiry,
		Diagnostics: strings.Join(diagParts, ", "),
		Err:         nil,
	}
}

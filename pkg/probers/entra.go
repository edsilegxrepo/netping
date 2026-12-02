// File: pkg/probers/entra.go
//
// Objectives:
//   - Probe Microsoft Entra ID (Azure AD) v2.0 OpenID Connect discovery endpoints across
//     commercial, US Government, and China 21Vianet cloud environments.
//   - Audit tenant signing key certificates from the JWKS URI with mutex-protected TTL caching
//     and report upcoming (< 30 days) or expired certificate alerts alongside TLS telemetry.
//
// Core Components:
//   - EntraOptions / Entraing: Configuration and Pinger implementation with `jwksAuditCache`.
//   - Ping / buildTargetURL: HTTP(S) traced GET execution and tenant discovery URL resolution.
//   - parseDiagnostics / auditJWKS: Cloud environment detection, endpoint/scope extraction,
//     and 10-minute cached JWKS x5c certificate expiry inspection.
//
// Functionality & Data Flow:
//   1. `NewEntraing` defaults host to `login.microsoftonline.com`, tenant to `common`, port to 443.
//   2. `Ping` issues a traced GET against `/<tenant>/v2.0/.well-known/openid-configuration`
//      using a per-probe transport (closing idle connections on exit) and validates HTTP 2xx-3xx.
//   3. `parseDiagnostics` classifies cloud sovereign environment from `issuer`, appends TLS
//      metadata, and calls `auditJWKS`, which checks `jwksAuditCache` under `cacheMutex` before
//      fetching and caching the earliest `x5c` certificate expiration.

// Package probers implements network and application-layer diagnostic probers for netping.
package probers

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptrace"
	"net/netip"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/edsilegx/netping/pkg/consts"
)

// ==================================================
// Configuration, Prober & Schema Types
// ==================================================

// EntraOptions defines configuration parameters for the Microsoft Entra ID prober.
type EntraOptions struct {
	Hostname   string
	TenantID   string
	IP         netip.Addr
	Port       uint16
	URI        string
	Timeout    time.Duration
	SkipVerify bool
	TLSConfig  *tls.Config
	Dialer     *net.Dialer
	UseIPv4    bool
	UseIPv6    bool
}

// Entraing implements probers.Pinger for Microsoft Entra ID (Azure Active Directory) endpoints.
type Entraing struct {
	hostname   string
	tenantID   string
	ip         netip.Addr
	port       uint16
	uri        string
	timeout    time.Duration
	tlsConfig  *tls.Config
	dialer     *net.Dialer
	jwksCache  *jwksAuditCache
	cacheMutex sync.Mutex
}

// jwksAuditCache caches the nearest JWKS X.509 certificate expiration across probes to avoid redundant fetches.
type jwksAuditCache struct {
	cachedAt   time.Time
	keysCount  int
	minExpiry  time.Time
	nearestKey string
}

// entraOIDCConfig maps the Microsoft Entra ID OpenID Connect metadata document.
type entraOIDCConfig struct {
	Issuer                           string   `json:"issuer"`
	AuthorizationEndpoint            string   `json:"authorization_endpoint"`
	TokenEndpoint                    string   `json:"token_endpoint"`
	DeviceAuthorizationEndpoint      string   `json:"device_authorization_endpoint"`
	UserInfoEndpoint                 string   `json:"userinfo_endpoint"`
	JWKSURI                          string   `json:"jwks_uri"`
	ResponseModesSupported           []string `json:"response_modes_supported"`
	ResponseTypesSupported           []string `json:"response_types_supported"`
	ScopesSupported                  []string `json:"scopes_supported"`
	SubjectTypesSupported            []string `json:"subject_types_supported"`
	IDTokenSigningAlgValuesSupported []string `json:"id_token_signing_alg_values_supported"`
	CloudInstanceName                string   `json:"cloud_instance_name"`
	TenantRegionScope                string   `json:"tenant_region_scope"`
}

// entraJWKSResponse maps the JSON Web Key Set payload returned by the Entra JWKS URI.
type entraJWKSResponse struct {
	Keys []entraJWKKey `json:"keys"`
}

// entraJWKKey models a single JWK entry carrying an x5c certificate chain.
type entraJWKKey struct {
	Kty string   `json:"kty"`
	Use string   `json:"use"`
	Kid string   `json:"kid"`
	X5c []string `json:"x5c"`
	Alg string   `json:"alg"`
}

// ==================================================
// Constructor & Probe Execution
// ==================================================

// NewEntraing constructs an initialized Entraing prober.
func NewEntraing(opts EntraOptions) *Entraing {
	port := opts.Port
	if port == 0 {
		port = 443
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

	tenant := opts.TenantID
	if tenant == "" {
		tenant = "common"
	}

	host := opts.Hostname
	if host == "" {
		host = "login.microsoftonline.com"
	}

	return &Entraing{
		hostname:  host,
		tenantID:  tenant,
		ip:        opts.IP,
		port:      port,
		uri:       opts.URI,
		timeout:   timeout,
		tlsConfig: tlsConfig,
		dialer:    dialer,
	}
}

// Ping executes the Microsoft Entra ID diagnostic probe.
func (e *Entraing) Ping(ctx context.Context) ProbeResult {
	start := time.Now()

	reqURL, err := e.buildTargetURL()
	if err != nil {
		return ProbeResult{RTT: time.Since(start), Err: fmt.Errorf("invalid entra target url: %w", err)}
	}

	tc := NewHTTPTraceCollector(start)

	reqCtx, cancel := context.WithTimeout(ctx, e.timeout)
	defer cancel()

	httpReq, err := http.NewRequestWithContext(httptrace.WithClientTrace(reqCtx, tc.ClientTrace()), http.MethodGet, reqURL.String(), nil)
	if err != nil {
		return ProbeResult{RTT: time.Since(start), Err: fmt.Errorf("failed to create entra http request: %w", err)}
	}

	httpReq.Header.Set("Accept", "application/json")
	httpReq.Header.Set("User-Agent", consts.DefaultUserAgent("entra"))

	transport := &http.Transport{
		Proxy:                 nil,
		TLSClientConfig:       e.tlsConfig.Clone(),
		ResponseHeaderTimeout: e.timeout,
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			dialAddr := addr
			if e.ip.IsValid() {
				dialAddr = net.JoinHostPort(e.ip.String(), fmt.Sprintf("%d", e.port))
			}
			return e.dialer.DialContext(ctx, network, dialAddr)
		},
	}
	defer transport.CloseIdleConnections()

	client := &http.Client{
		Transport: transport,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 5 {
				return fmt.Errorf("stopped after 5 redirects")
			}
			return nil
		},
	}

	resp, err := client.Do(httpReq)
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
			Err:        fmt.Errorf("failed to read entra response body: %w", err),
		}
	}

	if resp.StatusCode < 200 || resp.StatusCode >= 400 {
		return ProbeResult{
			LocalAddr:  snap.LocalAddr,
			RTT:        rtt,
			HTTPStatus: resp.StatusCode,
			DNSTime:    snap.DNSTime,
			TCPTime:    snap.TCPTime,
			TLSTime:    snap.TLSTime,
			TTFB:       snap.TTFB,
			CertExpiry: snap.CertExpiry,
			Err:        fmt.Errorf("entra discovery returned non-success HTTP status %d %s", resp.StatusCode, resp.Status),
		}
	}

	var tlsState *tls.ConnectionState
	if snap.HasTLSState {
		st := snap.TLSState
		tlsState = &st
	}
	diags := e.parseDiagnostics(bodyBytes, client, ctx, tlsState)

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

// buildTargetURL constructs the canonical Microsoft Entra ID OpenID discovery URL.
func (e *Entraing) buildTargetURL() (*url.URL, error) {
	raw := e.uri
	if raw == "" && e.hostname == "" && !e.ip.IsValid() {
		raw = "login.microsoftonline.com"
	}
	parsed, err := parseOrBuildHTTPURL(raw, e.hostname, e.ip, e.port, e.port == 80, 80, 443)
	if err != nil {
		return nil, fmt.Errorf("entra url: %w", err)
	}

	// Auto-append discovery path if root
	if parsed.Path == "" || parsed.Path == "/" {
		tenant := e.tenantID
		if tenant == "" {
			tenant = "common"
		}
		parsed.Path = fmt.Sprintf("/%s/v2.0/.well-known/openid-configuration", tenant)
	}

	return parsed, nil
}

// ==================================================
// Diagnostics & JWKS Certificate Caching
// ==================================================

// parseDiagnostics extracts cloud environment, endpoints, JWKS certificate audits, and TLS metadata.
func (e *Entraing) parseDiagnostics(body []byte, client *http.Client, ctx context.Context, tlsState *tls.ConnectionState) string {
	var cfg entraOIDCConfig
	if err := json.Unmarshal(body, &cfg); err != nil {
		return fmt.Sprintf("Protocol: Microsoft Entra ID │ Payload: %d bytes (JSON parse error)", len(body))
	}

	var parts []string

	// 1. Identify Cloud Environment
	cloudEnv := "Microsoft Entra ID (Azure Commercial)"
	if strings.Contains(cfg.Issuer, "login.microsoftonline.us") {
		cloudEnv = "Microsoft Entra ID (Azure US Government)"
	} else if strings.Contains(cfg.Issuer, "login.chinacloudapi.cn") {
		cloudEnv = "Microsoft Entra ID (Azure China 21Vianet)"
	}
	parts = append(parts, fmt.Sprintf("CloudEnv: %s", cloudEnv))

	// 2. Token & Auth Endpoints
	if cfg.TokenEndpoint != "" {
		if u, err := url.Parse(cfg.TokenEndpoint); err == nil {
			parts = append(parts, fmt.Sprintf("TokenPath: %s", u.Path))
		}
	}

	// 3. JWKS Certificate Audit
	if cfg.JWKSURI != "" {
		jwksInfo := e.auditJWKS(cfg.JWKSURI, client, ctx)
		if jwksInfo != "" {
			parts = append(parts, jwksInfo)
		}
	}

	// 4. Signing Algorithms & Scopes
	if len(cfg.IDTokenSigningAlgValuesSupported) > 0 {
		parts = append(parts, fmt.Sprintf("SigningAlgs: [%s]", strings.Join(cfg.IDTokenSigningAlgValuesSupported, ", ")))
	}
	if len(cfg.ScopesSupported) > 0 {
		limit := 4
		if len(cfg.ScopesSupported) < limit {
			limit = len(cfg.ScopesSupported)
		}
		parts = append(parts, fmt.Sprintf("Scopes: [%s]", strings.Join(cfg.ScopesSupported[:limit], ", ")))
	}

	// 5. TLS Security
	parts = appendTLSKVDiags(parts, tlsState)

	return strings.Join(parts, " │ ")
}

// auditJWKS downloads and audits active X.509 signing certificates from the JWKS URI.
func (e *Entraing) auditJWKS(jwksURI string, client *http.Client, ctx context.Context) string {
	// Fast path: serve cached JWKS expiry summary for up to 10 minutes without holding the lock across network I/O.
	e.cacheMutex.Lock()
	if e.jwksCache != nil && time.Since(e.jwksCache.cachedAt) < 10*time.Minute {
		cached := e.jwksCache
		e.cacheMutex.Unlock()
		daysRemaining := int(time.Until(cached.minExpiry).Hours() / 24)
		if daysRemaining <= 30 {
			return fmt.Sprintf("JWKS: %d keys [CRITICAL ALERT: Key %s expires in %dd on %s]",
				cached.keysCount, cached.nearestKey, daysRemaining, cached.minExpiry.Format("2006-01-02"))
		}
		return fmt.Sprintf("JWKS: %d keys (Nearest KeyExpiry: %s, %dd remaining)",
			cached.keysCount, cached.minExpiry.Format("2006-01-02"), daysRemaining)
	}
	e.cacheMutex.Unlock()

	jwksCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()

	req, err := http.NewRequestWithContext(jwksCtx, http.MethodGet, jwksURI, nil)
	if err != nil {
		return ""
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", consts.DefaultUserAgent("entra"))

	resp, err := client.Do(req)
	if err != nil {
		return ""
	}
	defer func() { _ = resp.Body.Close() }()

	body, err := io.ReadAll(io.LimitReader(resp.Body, 256*1024))
	if err != nil {
		return ""
	}

	var jwks entraJWKSResponse
	if err := json.Unmarshal(body, &jwks); err != nil || len(jwks.Keys) == 0 {
		return ""
	}

	var minExpiry time.Time
	var nearestKid string
	var parsedCerts int

	for _, k := range jwks.Keys {
		if len(k.X5c) > 0 {
			certBytes, err := base64.StdEncoding.DecodeString(k.X5c[0])
			if err == nil {
				cert, err := x509.ParseCertificate(certBytes)
				if err == nil {
					parsedCerts++
					if minExpiry.IsZero() || cert.NotAfter.Before(minExpiry) {
						minExpiry = cert.NotAfter
						nearestKid = k.Kid
					}
				}
			}
		}
	}

	if parsedCerts > 0 && !minExpiry.IsZero() {
		// Update cache under mutex only after parsing valid x5c certificates.
		e.cacheMutex.Lock()
		e.jwksCache = &jwksAuditCache{
			cachedAt:   time.Now(),
			keysCount:  len(jwks.Keys),
			minExpiry:  minExpiry,
			nearestKey: nearestKid,
		}
		e.cacheMutex.Unlock()

		daysRemaining := int(time.Until(minExpiry).Hours() / 24)
		if daysRemaining <= 30 {
			return fmt.Sprintf("JWKS: %d keys [CRITICAL ALERT: Key %s expires in %dd on %s]",
				len(jwks.Keys), nearestKid, daysRemaining, minExpiry.Format("2006-01-02"))
		}
		return fmt.Sprintf("JWKS: %d keys (Nearest KeyExpiry: %s, %dd remaining)",
			len(jwks.Keys), minExpiry.Format("2006-01-02"), daysRemaining)
	}

	return fmt.Sprintf("JWKS: %d active keys", len(jwks.Keys))
}

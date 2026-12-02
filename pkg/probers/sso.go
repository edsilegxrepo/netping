// File: pkg/probers/sso.go
//
// Objectives:
//   - Probe Single Sign-On Identity Provider (IdP) metadata endpoints for OpenID Connect
//     (OIDC Discovery 1.0), SAML 2.0 Metadata XML, and OAuth 2.0 (RFC 8414).
//   - Audit cryptographic signing certificates (JWKS x5c and SAML KeyDescriptor) for
//     upcoming or expired validity windows and verify PKCE/endpoint configurations.
//
// Core Components:
//   - SSOType / SSOOptions / SSOing: Sub-protocol selector, configuration, and Pinger.
//   - Ping / buildTargetURL: HTTP(S) trace execution, redirect limiting, and path-based
//     auto-detection (`SSOTypeAuto`).
//   - OIDC & JWKS Inspector: `parseOIDCDiagnostics`, `validateJWKSURL` (SSRF guard), and
//     `inspectJWKS`.
//   - SAML & OAuth2 Parsers: `parseSAMLDiagnostics` and `parseOAuth2Diagnostics`.
//
// Functionality & Data Flow:
//   1. `NewSSOing` configures TLS, optional IP-pinned dialing, and a non-keepalive HTTP client.
//   2. `buildTargetURL` resolves canonical URLs and infers sub-protocol discovery paths.
//   3. `Ping` issues a traced GET (512 KiB body cap) and dispatches to the OIDC, SAML, or
//      OAuth 2.0 diagnostic parser, reporting issuer, endpoints, algorithms, PKCE, and cert expiry.

// Package probers implements network and application-layer diagnostic probers for netping.
package probers

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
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
// Protocol Types & Options
// ==================================================

// SSOType specifies the sub-protocol for Single Sign-On probing.
type SSOType string

const (
	// SSOTypeOIDC targets OpenID Connect Discovery 1.0 JSON endpoints.
	SSOTypeOIDC SSOType = "OIDC"
	// SSOTypeSAML targets OASIS SAML 2.0 XML EntityDescriptor metadata endpoints.
	SSOTypeSAML SSOType = "SAML"
	// SSOTypeOAuth2 targets RFC 8414 OAuth 2.0 Authorization Server metadata endpoints.
	SSOTypeOAuth2 SSOType = "OAUTH2"
	// SSOTypeAuto infers the SSO sub-protocol from the URL path or response payload.
	SSOTypeAuto SSOType = "SSO"
)

// SSOOptions defines configuration parameters for SSO probers.
type SSOOptions struct {
	Type       SSOType
	Hostname   string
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

// SSOing implements probers.Pinger for OpenID Connect, SAML 2.0, and OAuth 2.0 IdP endpoints.
type SSOing struct {
	ssoType    SSOType
	hostname   string
	ip         netip.Addr
	port       uint16
	uri        string
	timeout    time.Duration
	tlsConfig  *tls.Config
	dialer     *net.Dialer
	transport  *http.Transport
	httpClient *http.Client
}

// ==================================================
// Constructor & Probe Execution
// ==================================================

// NewSSOing constructs an initialized SSOing prober.
func NewSSOing(opts SSOOptions) *SSOing {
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

	sType := opts.Type
	if sType == "" {
		sType = SSOTypeAuto
	}

	s := &SSOing{
		ssoType:   sType,
		hostname:  opts.Hostname,
		ip:        opts.IP,
		port:      port,
		uri:       opts.URI,
		timeout:   timeout,
		tlsConfig: tlsConfig,
		dialer:    dialer,
	}
	s.transport = &http.Transport{
		Proxy:                 nil,
		DisableKeepAlives:     true,
		ForceAttemptHTTP2:     true,
		TLSClientConfig:       s.tlsConfig.Clone(),
		ResponseHeaderTimeout: s.timeout,
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			dialAddr := addr
			if s.ip.IsValid() {
				dialAddr = net.JoinHostPort(s.ip.String(), fmt.Sprintf("%d", s.port))
			}
			return s.dialer.DialContext(ctx, network, dialAddr)
		},
	}
	s.httpClient = &http.Client{
		Transport: s.transport,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 5 {
				return fmt.Errorf("stopped after 5 redirects")
			}
			return nil
		},
	}
	return s
}

// Ping executes the SSO diagnostic probe.
func (s *SSOing) Ping(ctx context.Context) ProbeResult {
	start := time.Now()

	reqURL, resolvedType, err := s.buildTargetURL()
	if err != nil {
		return ProbeResult{RTT: time.Since(start), Err: fmt.Errorf("invalid target url: %w", err)}
	}

	tc := NewHTTPTraceCollector(start)

	reqCtx, cancel := context.WithTimeout(ctx, s.timeout)
	defer cancel()

	httpReq, err := http.NewRequestWithContext(httptrace.WithClientTrace(reqCtx, tc.ClientTrace()), http.MethodGet, reqURL.String(), nil)
	if err != nil {
		return ProbeResult{RTT: time.Since(start), Err: fmt.Errorf("failed to create http request: %w", err)}
	}

	// Set protocol-specific Accept header
	switch resolvedType {
	case SSOTypeOIDC, SSOTypeOAuth2:
		httpReq.Header.Set("Accept", "application/json")
	case SSOTypeSAML:
		httpReq.Header.Set("Accept", "application/samlmetadata+xml, application/xml, text/xml;q=0.9, */*;q=0.8")
	default:
		httpReq.Header.Set("Accept", "application/json, application/samlmetadata+xml, application/xml;q=0.9, */*;q=0.8")
	}
	httpReq.Header.Set("User-Agent", consts.DefaultUserAgent("sso"))

	client := s.httpClient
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

	// Read body up to 512 KB to avoid unbounded buffering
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
			Err:        fmt.Errorf("failed to read response body: %w", err),
		}
	}

	// Validate status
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
			Err:        fmt.Errorf("received non-success HTTP status %d %s", resp.StatusCode, resp.Status),
		}
	}

	// Parse deep diagnostics
	diags := s.parseDiagnostics(resolvedType, bodyBytes, client, ctx)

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

// timeSubOrZero returns t2.Sub(t1) when both timestamps are non-zero and ordered, or 0 otherwise.
func timeSubOrZero(t2, t1 time.Time) time.Duration {
	if !t1.IsZero() && !t2.IsZero() && t2.After(t1) {
		return t2.Sub(t1)
	}
	return 0
}

// buildTargetURL parses the target hostname, port, and URI into a canonical URL.
func (s *SSOing) buildTargetURL() (*url.URL, SSOType, error) {
	resolvedType := s.ssoType
	parsed, err := parseOrBuildHTTPURL(s.uri, s.hostname, s.ip, s.port, s.port == 80, 80, 443)
	if err != nil {
		return nil, resolvedType, err
	}

	// Deduce default path based on resolved type
	if parsed.Path == "" || parsed.Path == "/" {
		switch resolvedType {
		case SSOTypeOIDC:
			parsed.Path = "/.well-known/openid-configuration"
		case SSOTypeOAuth2:
			parsed.Path = "/.well-known/oauth-authorization-server"
		case SSOTypeSAML:
			parsed.Path = "/FederationMetadata/2007-06/FederationMetadata.xml"
		case SSOTypeAuto:
			// Default auto path is OIDC discovery
			parsed.Path = "/.well-known/openid-configuration"
			resolvedType = SSOTypeOIDC
		}
	} else if resolvedType == SSOTypeAuto {
		// Differentiate based on path
		lowPath := strings.ToLower(parsed.Path)
		if strings.Contains(lowPath, "openid") || strings.Contains(lowPath, "oidc") {
			resolvedType = SSOTypeOIDC
		} else if strings.Contains(lowPath, "metadata") || strings.HasSuffix(lowPath, ".xml") || strings.Contains(lowPath, "saml") {
			resolvedType = SSOTypeSAML
		} else if strings.Contains(lowPath, "oauth") {
			resolvedType = SSOTypeOAuth2
		} else {
			resolvedType = SSOTypeOIDC
		}
	}

	return parsed, resolvedType, nil
}

// ==================================================
// OIDC Discovery & JWKS Auditing
// ==================================================

// parseDiagnostics orchestrates sub-protocol diagnostic dissection.
func (s *SSOing) parseDiagnostics(sType SSOType, body []byte, client *http.Client, ctx context.Context) string {
	switch sType {
	case SSOTypeOIDC:
		return s.parseOIDCDiagnostics(body, client, ctx)
	case SSOTypeSAML:
		return s.parseSAMLDiagnostics(body)
	case SSOTypeOAuth2:
		return s.parseOAuth2Diagnostics(body)
	default:
		// Attempt OIDC JSON first, then SAML XML
		if json.Valid(body) {
			return s.parseOIDCDiagnostics(body, client, ctx)
		}
		return s.parseSAMLDiagnostics(body)
	}
}

// oidcDiscoveryDoc maps RFC 8414 & OpenID Connect Discovery 1.0 JSON fields.
type oidcDiscoveryDoc struct {
	Issuer                string   `json:"issuer"`
	AuthorizationEndpoint string   `json:"authorization_endpoint"`
	TokenEndpoint         string   `json:"token_endpoint"`
	UserinfoEndpoint      string   `json:"userinfo_endpoint"`
	JwksURI               string   `json:"jwks_uri"`
	SigningAlgs           []string `json:"id_token_signing_alg_values_supported"`
	Scopes                []string `json:"scopes_supported"`
	SubjectTypes          []string `json:"subject_types_supported"`
	ResponseTypes         []string `json:"response_types_supported"`
}

// jwksDoc maps RFC 7517 JWK Key Set structures.
type jwksDoc struct {
	Keys []struct {
		Kty string   `json:"kty"`
		Use string   `json:"use"`
		Kid string   `json:"kid"`
		Alg string   `json:"alg"`
		X5c []string `json:"x5c"`
	} `json:"keys"`
}

// parseOIDCDiagnostics extracts issuer, endpoints, algorithms, scopes, and JWKS cert status from OIDC JSON.
func (s *SSOing) parseOIDCDiagnostics(body []byte, client *http.Client, ctx context.Context) string {
	var doc oidcDiscoveryDoc
	if err := json.Unmarshal(body, &doc); err != nil {
		return fmt.Sprintf("Protocol: OIDC │ RawResponse: %d bytes (JSON parse error: %v)", len(body), err)
	}

	parts := []string{"Protocol: OIDC (OpenID Connect 1.0)"}

	if doc.Issuer != "" {
		parts = append(parts, fmt.Sprintf("Issuer: %s", doc.Issuer))
	}
	if doc.TokenEndpoint != "" {
		parts = append(parts, fmt.Sprintf("TokenEndpoint: %s", doc.TokenEndpoint))
	}
	if doc.AuthorizationEndpoint != "" {
		parts = append(parts, fmt.Sprintf("AuthEndpoint: %s", doc.AuthorizationEndpoint))
	}
	if len(doc.SigningAlgs) > 0 {
		limit := 4
		if len(doc.SigningAlgs) < limit {
			limit = len(doc.SigningAlgs)
		}
		parts = append(parts, fmt.Sprintf("SigningAlgs: [%s]", strings.Join(doc.SigningAlgs[:limit], ", ")))
	}
	if len(doc.Scopes) > 0 {
		limit := 4
		if len(doc.Scopes) < limit {
			limit = len(doc.Scopes)
		}
		parts = append(parts, fmt.Sprintf("Scopes: [%s]", strings.Join(doc.Scopes[:limit], ", ")))
	}

	// Check JWKS if available
	if doc.JwksURI != "" && client != nil {
		jwksInfo := s.inspectJWKS(doc.JwksURI, client, ctx)
		if jwksInfo != "" {
			parts = append(parts, jwksInfo)
		}
	}

	return strings.Join(parts, " │ ")
}

// isNonPublicHostOrIP reports whether host or ip refers to a loopback, private, link-local, or unspecified address.
func isNonPublicHostOrIP(host string, ip netip.Addr) bool {
	if ip.IsValid() {
		return ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsUnspecified() || ip.IsMulticast()
	}
	trimmed := strings.Trim(strings.TrimSpace(host), "[]")
	if strings.EqualFold(trimmed, "localhost") {
		return true
	}
	if parsed, err := netip.ParseAddr(trimmed); err == nil {
		return parsed.IsLoopback() || parsed.IsPrivate() || parsed.IsLinkLocalUnicast() || parsed.IsLinkLocalMulticast() || parsed.IsUnspecified() || parsed.IsMulticast()
	}
	return false
}

// validateJWKSURL enforces HTTP(S) schemes and prevents public IdP metadata from redirecting JWKS fetches to non-public IPs (SSRF guard).
func validateJWKSURL(ctx context.Context, rawURL, probedHost string, probedIP netip.Addr) error {
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil {
		return err
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "https" && scheme != "http" {
		return fmt.Errorf("disallowed JWKS URI scheme %q", u.Scheme)
	}
	jwksHost := strings.Trim(u.Hostname(), "[]")
	if jwksHost == "" {
		return fmt.Errorf("missing JWKS hostname")
	}

	// Only restrict private/loopback/link-local JWKS targets when the probed IdP itself is public,
	// avoiding breakage of localhost mock tests and internal lab deployments while preventing cloud metadata/LAN SSRF.
	if isNonPublicHostOrIP(probedHost, probedIP) {
		return nil
	}

	if isNonPublicHostOrIP(jwksHost, netip.Addr{}) {
		return fmt.Errorf("JWKS host %q resolves to non-public address", jwksHost)
	}

	ips, err := net.DefaultResolver.LookupNetIP(ctx, "ip", jwksHost)
	if err != nil {
		return err
	}
	for _, resolvedIP := range ips {
		if isNonPublicHostOrIP("", resolvedIP) {
			return fmt.Errorf("JWKS host %q resolves to non-public IP %s", jwksHost, resolvedIP)
		}
	}
	return nil
}

// inspectJWKS fetches the OIDC JWKS document and audits any embedded x5c certificates for expiration.
func (s *SSOing) inspectJWKS(jwksURI string, client *http.Client, ctx context.Context) string {
	jwksCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()

	if err := validateJWKSURL(jwksCtx, jwksURI, s.hostname, s.ip); err != nil {
		return ""
	}

	jwksReq, err := http.NewRequestWithContext(jwksCtx, http.MethodGet, jwksURI, nil)
	if err != nil {
		return ""
	}
	jwksReq.Header.Set("Accept", "application/json")
	jwksReq.Header.Set("User-Agent", consts.DefaultUserAgent("sso"))

	resp, err := client.Do(jwksReq)
	if err != nil {
		return ""
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode != http.StatusOK {
		return ""
	}

	jwksBytes, err := io.ReadAll(io.LimitReader(resp.Body, 256*1024))
	if err != nil {
		return ""
	}

	var jwks jwksDoc
	if err := json.Unmarshal(jwksBytes, &jwks); err != nil {
		return ""
	}

	keyCount := len(jwks.Keys)
	if keyCount == 0 {
		return "JWKS: 0 keys"
	}

	var nearestExpiry *time.Time
	for _, key := range jwks.Keys {
		for _, rawCert := range key.X5c {
			certBytes, err := base64.StdEncoding.DecodeString(rawCert)
			if err != nil {
				continue
			}
			cert, err := x509.ParseCertificate(certBytes)
			if err != nil {
				continue
			}
			if nearestExpiry == nil || cert.NotAfter.Before(*nearestExpiry) {
				exp := cert.NotAfter
				nearestExpiry = &exp
			}
		}
	}

	if nearestExpiry != nil {
		daysLeft := int(time.Until(*nearestExpiry).Hours() / 24)
		if daysLeft < 0 {
			return fmt.Sprintf("JWKS: %d keys [CRITICAL: Cert Expired %d days ago]", keyCount, -daysLeft)
		}
		if daysLeft < 30 {
			return fmt.Sprintf("JWKS: %d keys [WARNING: Nearest Cert Expires in %d days]", keyCount, daysLeft)
		}
		return fmt.Sprintf("JWKS: %d active keys (nearest cert expires in %d days)", keyCount, daysLeft)
	}

	return fmt.Sprintf("JWKS: %d active keys", keyCount)
}

// ==================================================
// SAML 2.0 Metadata Parsing
// ==================================================

// samlEntityDescriptor maps OASIS SAML 2.0 XML metadata structures.
type samlEntityDescriptor struct {
	XMLName          xml.Name `xml:"EntityDescriptor"`
	EntityID         string   `xml:"entityID,attr"`
	ValidUntil       string   `xml:"validUntil,attr"`
	IDPSSODescriptor struct {
		SingleSignOnService []struct {
			Binding  string `xml:"Binding,attr"`
			Location string `xml:"Location,attr"`
		} `xml:"SingleSignOnService"`
		SingleLogoutService []struct {
			Binding  string `xml:"Binding,attr"`
			Location string `xml:"Location,attr"`
		} `xml:"SingleLogoutService"`
		NameIDFormat  []string `xml:"NameIDFormat"`
		KeyDescriptor []struct {
			Use             string `xml:"use,attr"`
			X509Certificate string `xml:"KeyInfo>X509Data>X509Certificate"`
		} `xml:"KeyDescriptor"`
	} `xml:"IDPSSODescriptor"`
	SPSSODescriptor struct {
		SingleLogoutService []struct {
			Binding  string `xml:"Binding,attr"`
			Location string `xml:"Location,attr"`
		} `xml:"SingleLogoutService"`
		KeyDescriptor []struct {
			Use             string `xml:"use,attr"`
			X509Certificate string `xml:"KeyInfo>X509Data>X509Certificate"`
		} `xml:"KeyDescriptor"`
	} `xml:"SPSSODescriptor"`
}

// parseSAMLDiagnostics extracts EntityID, SSO bindings, NameID formats, and signing/encryption certificate health from SAML XML.
func (s *SSOing) parseSAMLDiagnostics(body []byte) string {
	var doc samlEntityDescriptor
	if err := xml.Unmarshal(body, &doc); err != nil {
		return fmt.Sprintf("Protocol: SAML 2.0 │ RawResponse: %d bytes (XML parse notice)", len(body))
	}

	parts := []string{"Protocol: SAML 2.0 Metadata"}

	if doc.EntityID != "" {
		parts = append(parts, fmt.Sprintf("EntityID: %s", doc.EntityID))
	}

	// Bindings
	bindings := make([]string, 0, len(doc.IDPSSODescriptor.SingleSignOnService))
	for _, ssoSvc := range doc.IDPSSODescriptor.SingleSignOnService {
		bName := ssoSvc.Binding
		if idx := strings.LastIndex(bName, ":"); idx != -1 {
			bName = bName[idx+1:]
		}
		bindings = append(bindings, bName)
	}
	if len(bindings) > 0 {
		parts = append(parts, fmt.Sprintf("Bindings: [%s]", strings.Join(bindings, ", ")))
	}

	// NameID formats
	if len(doc.IDPSSODescriptor.NameIDFormat) > 0 {
		formats := make([]string, 0, len(doc.IDPSSODescriptor.NameIDFormat))
		for _, f := range doc.IDPSSODescriptor.NameIDFormat {
			fName := f
			if idx := strings.LastIndex(fName, ":"); idx != -1 {
				fName = fName[idx+1:]
			}
			formats = append(formats, fName)
		}
		parts = append(parts, fmt.Sprintf("NameID: [%s]", strings.Join(formats, ", ")))
	}

	// Certificate Audit
	keyDescriptors := doc.IDPSSODescriptor.KeyDescriptor
	if len(keyDescriptors) == 0 {
		keyDescriptors = doc.SPSSODescriptor.KeyDescriptor
	}

	hasEnc := false
	for _, kd := range keyDescriptors {
		rawCert := strings.TrimSpace(kd.X509Certificate)
		rawCert = strings.ReplaceAll(rawCert, "\n", "")
		rawCert = strings.ReplaceAll(rawCert, "\r", "")
		rawCert = strings.ReplaceAll(rawCert, " ", "")

		if kd.Use == "encryption" {
			hasEnc = true
		}

		if rawCert != "" && (kd.Use == "signing" || kd.Use == "") {
			certBytes, err := base64.StdEncoding.DecodeString(rawCert)
			if err == nil {
				cert, err := x509.ParseCertificate(certBytes)
				if err == nil {
					daysLeft := int(time.Until(cert.NotAfter).Hours() / 24)
					subjectCN := cert.Subject.CommonName
					if subjectCN == "" && len(cert.Subject.Organization) > 0 {
						subjectCN = cert.Subject.Organization[0]
					}
					if subjectCN == "" {
						subjectCN = "SAML Signing"
					}

					if daysLeft < 0 {
						parts = append(parts, fmt.Sprintf("SigningCert: CN=%s [CRITICAL: EXPIRED on %s]", subjectCN, cert.NotAfter.Format("2006-01-02")))
					} else if daysLeft < 30 {
						parts = append(parts, fmt.Sprintf("SigningCert: CN=%s, Expires: %s [WARNING: %d days left]", subjectCN, cert.NotAfter.Format("2006-01-02"), daysLeft))
					} else {
						parts = append(parts, fmt.Sprintf("SigningCert: CN=%s, Expires: %s (%d days left)", subjectCN, cert.NotAfter.Format("2006-01-02"), daysLeft))
					}
				}
			}
		}
	}

	if hasEnc {
		parts = append(parts, "EncryptionCert: Present")
	}

	return strings.Join(parts, " │ ")
}

// ==================================================
// OAuth 2.0 Metadata Parsing
// ==================================================

// oauth2MetadataDoc maps RFC 8414 OAuth 2.0 Authorization Server metadata.
type oauth2MetadataDoc struct {
	Issuer                string   `json:"issuer"`
	AuthorizationEndpoint string   `json:"authorization_endpoint"`
	TokenEndpoint         string   `json:"token_endpoint"`
	RevocationEndpoint    string   `json:"revocation_endpoint"`
	IntrospectionEndpoint string   `json:"introspection_endpoint"`
	GrantTypes            []string `json:"grant_types_supported"`
	AuthMethods           []string `json:"token_endpoint_auth_methods_supported"`
	CodeChallengeMethods  []string `json:"code_challenge_methods_supported"`
}

// parseOAuth2Diagnostics extracts issuer, token endpoint, grant/auth capabilities, PKCE S256 support, and introspection status.
func (s *SSOing) parseOAuth2Diagnostics(body []byte) string {
	var doc oauth2MetadataDoc
	if err := json.Unmarshal(body, &doc); err != nil {
		return fmt.Sprintf("Protocol: OAuth 2.0 │ RawResponse: %d bytes", len(body))
	}

	parts := []string{"Protocol: OAuth 2.0 (RFC 8414)"}

	if doc.Issuer != "" {
		parts = append(parts, fmt.Sprintf("Issuer: %s", doc.Issuer))
	}
	if doc.TokenEndpoint != "" {
		parts = append(parts, fmt.Sprintf("TokenEndpoint: %s", doc.TokenEndpoint))
	}
	if len(doc.GrantTypes) > 0 {
		limit := 4
		if len(doc.GrantTypes) < limit {
			limit = len(doc.GrantTypes)
		}
		parts = append(parts, fmt.Sprintf("Grants: [%s]", strings.Join(doc.GrantTypes[:limit], ", ")))
	}
	if len(doc.AuthMethods) > 0 {
		limit := 3
		if len(doc.AuthMethods) < limit {
			limit = len(doc.AuthMethods)
		}
		parts = append(parts, fmt.Sprintf("AuthMethods: [%s]", strings.Join(doc.AuthMethods[:limit], ", ")))
	}

	// PKCE check
	if len(doc.CodeChallengeMethods) > 0 {
		hasS256 := false
		for _, m := range doc.CodeChallengeMethods {
			if strings.EqualFold(m, "S256") {
				hasS256 = true
				break
			}
		}
		if hasS256 {
			parts = append(parts, "PKCE: [S256]")
		} else {
			parts = append(parts, "PKCE: [plain only - S256 missing]")
		}
	}

	if doc.IntrospectionEndpoint != "" {
		parts = append(parts, "Introspection: Enabled")
	}

	return strings.Join(parts, " │ ")
}

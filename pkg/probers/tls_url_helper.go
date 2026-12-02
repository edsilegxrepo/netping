// File: pkg/probers/tls_url_helper.go
//
// Objectives:
//   - Centralize TLS configuration cloning and minimum-version enforcement across all TLS-capable probers.
//   - Normalize HTTP/HTTPS URL construction and port injection with IPv6 literal bracketing.
//
// Core Components:
//   - buildProberTLSConfig: Builds per-probe tls.Config enforcing TLS 1.2+ and honoring user overrides.
//   - buildHTTPTargetURL: Formats scheme, host/IPv6 literal, optional port, and path suffix.
//   - parseOrBuildHTTPURL: Parses raw URIs or host/IP fallbacks and conditionally injects a port.
//
// Functionality & Data Flow:
//
//	Caller Options -> buildProberTLSConfig -> Cloned *tls.Config (SNI, MinVersion >= TLS 1.2, SkipVerify)
//	Raw URI / Host / IP / Port -> parseOrBuildHTTPURL / buildHTTPTargetURL -> Normalized URL

package probers

import (
	"crypto/tls"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"strings"
)

// ==================================================
// TLS Configuration Helpers
// ==================================================

// buildProberTLSConfig returns a TLS configuration enforcing TLS 1.2+ by default while honoring
// an optional user-supplied base config (custom RootCAs/client certs) and explicit SkipVerify toggle.
func buildProberTLSConfig(serverName string, skipVerify bool, base *tls.Config) *tls.Config {
	// Clone caller-supplied config so per-prober ServerName/MinVersion tweaks never mutate shared state.
	var cfg *tls.Config
	if base != nil {
		cfg = base.Clone()
	} else {
		cfg = &tls.Config{}
	}
	if cfg.ServerName == "" && serverName != "" {
		cfg.ServerName = serverName
	}
	if cfg.MinVersion == 0 {
		cfg.MinVersion = tls.VersionTLS12
	}
	if skipVerify {
		// #nosec G402 -- explicit user-requested TLS certificate verification bypass (--tls-skip-verify)
		// nosemgrep: problem-based-packs.insecure-transport.go-stdlib.bypass-tls-verification.bypass-tls-verification -- explicit user-requested verification bypass
		cfg.InsecureSkipVerify = true
	}
	return cfg
}

// ==================================================
// URL Formatting & Parsing Helpers
// ==================================================

// buildHTTPTargetURL safely formats an HTTP(S) URL including bracketed IPv6 literals.
func buildHTTPTargetURL(scheme, host string, port uint16, includePort bool, suffix string) string {
	trimmed := strings.TrimSpace(host)
	unbracketed := strings.TrimSuffix(strings.TrimPrefix(trimmed, "["), "]")
	if includePort && port > 0 {
		return fmt.Sprintf("%s://%s%s", scheme, net.JoinHostPort(unbracketed, fmt.Sprintf("%d", port)), suffix)
	}
	if strings.Contains(unbracketed, ":") {
		return fmt.Sprintf("%s://[%s]%s", scheme, unbracketed, suffix)
	}
	return fmt.Sprintf("%s://%s%s", scheme, unbracketed, suffix)
}

// parseOrBuildHTTPURL parses an explicit URL or host/IP string and safely attaches an optional port,
// properly bracketing IPv6 literals before and during port injection.
func parseOrBuildHTTPURL(rawURI, hostname string, ip netip.Addr, port uint16, useHTTPByDefault bool, omitPortA, omitPortB uint16) (*url.URL, error) {
	raw := strings.TrimSpace(rawURI)
	if raw == "" {
		raw = strings.TrimSpace(hostname)
	}
	if raw == "" && ip.IsValid() {
		raw = ip.String()
	}
	if raw == "" {
		return nil, fmt.Errorf("no target host or uri specified")
	}

	if !strings.HasPrefix(raw, "http://") && !strings.HasPrefix(raw, "https://") {
		scheme := "https"
		if useHTTPByDefault {
			scheme = "http"
		}
		// Bracket bare IPv6 address (contains ':' without ']' or port).
		if addr, err := netip.ParseAddr(strings.Trim(raw, "[]")); err == nil && addr.Is6() {
			raw = fmt.Sprintf("%s://[%s]", scheme, addr.String())
		} else {
			raw = scheme + "://" + raw
		}
	}

	parsed, err := url.Parse(raw)
	if err != nil {
		return nil, err
	}
	if parsed.Host == "" {
		return nil, fmt.Errorf("invalid url host: %s", raw)
	}

	// Only attach port if parsed.Host does not already specify a port.
	_, existingPort, splitErr := net.SplitHostPort(parsed.Host)
	hasPort := splitErr == nil && existingPort != ""
	if !hasPort && port != 0 && port != omitPortA && port != omitPortB {
		parsed.Host = net.JoinHostPort(strings.Trim(parsed.Hostname(), "[]"), fmt.Sprintf("%d", port))
	}

	return parsed, nil
}
